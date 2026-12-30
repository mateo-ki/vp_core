//! uTLS：REALITY 专用的手写 TLS 1.3 客户端。
//!
//! 服务器侧指纹（JA3/JA4 等）只看 ClientHello：本模块以 Chrome 风格构造模板，支持标准
//! `x25519` 以及可选的后量子混合密钥交换 `X25519MLKEM768`（`0x11ec`）；不含 GREASE /
//! compress_certificate / ALPS 等扩展；`client-fingerprint` 只做取值校验。
//! 随后以标准 TLS 1.3 握手完成后续（RFC 8446）。
//! 密码原语复用 ring（x25519 / HKDF-SHA256 / SHA256 / HMAC / AES-GCM / CHACHA20-POLY1305）
//! 与纯 Rust `ml-kem`（ML-KEM-768）。
//!
//! 证书校验复用 rustls 的 WebPkiServerVerifier（链 + SNI + 有效期），
//! CertificateVerify 签名用 ring 直接验证（RSA-PSS / ECDSA / Ed25519）。
//!
//! 边界（明确报错）：仅 TLS 1.3（服务器选 1.2 / HRR / 请求客户端证书时不支持）；
//! 密钥交换支持 `x25519` 与 `X25519MLKEM768`；不支持 compress_certificate / ECH / PSK 恢复。

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Buf, BufMut, BytesMut};
use tokio_rustls::rustls::client::WebPkiServerVerifier;
use tokio_rustls::rustls::client::danger::ServerCertVerifier;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};

use vp_common::{Error, Result};

pub(crate) const REC_APPDATA: u8 = 23;
pub(crate) const REC_ALERT: u8 = 21;
pub(crate) const REC_HANDSHAKE: u8 = 22;
/// TLS 1.3 记录密文上限（2^14 + 255 tag/padding）
pub(crate) const MAX_CIPHERTEXT: usize = 16_384 + 256;

// 握手消息类型
pub(crate) const HS_EE: u8 = 8;
pub(crate) const HS_CERT: u8 = 11;
pub(crate) const HS_CERT_STATUS: u8 = 22;
pub(crate) const HS_CERT_VERIFY: u8 = 15;
pub(crate) const HS_FINISHED: u8 = 20;
pub(crate) const HS_CERT_REQUEST: u8 = 13;
pub(crate) const HS_KEY_UPDATE: u8 = 24;

// HRR 随机值（RFC 8446 §4.1.3）
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// 校验 client-fingerprint 取值。ClientHello 只有一套内置模板（build_ch），取值不改变发出的报文：
/// Ok(true) 为 chrome 系；Ok(false) 为合法但未单独实现的指纹（调用方负责告警）；未知取值报错。
pub fn is_chrome_fingerprint(s: &str) -> Result<bool> {
    let lower = s.trim().to_ascii_lowercase();
    let family = |name: &str| {
        lower == name
            || lower
                .strip_prefix(name)
                .is_some_and(|rest| rest.starts_with('_'))
    };
    if family("chrome") {
        Ok(true)
    } else if ["firefox", "safari", "ios", "edge", "android"]
        .into_iter()
        .any(family)
        || matches!(lower.as_str(), "qq" | "360" | "random" | "randomized")
    {
        Ok(false)
    } else {
        Err(Error::Unsupported(format!(
            "TLS 指纹 {lower:?} 暂不支持（支持 chrome/firefox/safari/ios/edge/android/qq/360/random）"
        )))
    }
}

pub struct UtlsConfig {
    pub server_name: Option<String>,
    pub alpn: Vec<String>,
    pub skip_cert_verify: bool,
    pub reality: Option<crate::RealityConfig>,
}

// ---------------------------------------------------------------------------
// Chrome 风格 ClientHello（真实 x25519 密钥对）
// ---------------------------------------------------------------------------

/// Chrome 常用套件（与 shadow-tls CH 同表：1301/1302/1303 + 11 个 TLS1.2 套件）
const CH_SUITES: [u8; 28] = [
    0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30, 0xc0, 0x13,
    0xc0, 0x14, 0x00, 0x9c, 0x00, 0x9d, 0x00, 0x2f, 0x00, 0x35, 0x00, 0x0a,
];
/// Chrome 签名算法（ecdsa_sha256, rsa_pss_*, rsa_pkcs1_*, ed25519, …）
const CH_SIG_ALGS: [u8; 20] = [
    0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01,
    0x08, 0x07, 0x02, 0x01,
];

const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;

type MlKemKeyPair = (
    ml_kem::kem::DecapsulationKey<ml_kem::MlKem768Params>,
    x25519_dalek::StaticSecret,
);

struct ClientHello {
    record: Vec<u8>,
    priv_key: x25519_dalek::StaticSecret,
    mlkem_kp: Option<MlKemKeyPair>,
    aead_key: Option<[u8; 32]>,
}

fn ext(out: &mut Vec<u8>, ty: u16, payload: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Chrome 风格 CH（可选在 key_share 与 supported_groups 中携带 X25519MLKEM768 0x11ec）
fn build_ch(
    sni: &str,
    alpn: &[String],
    reality: Option<&crate::RealityConfig>,
) -> Result<ClientHello> {
    let mut priv_bytes = [0u8; 32];
    vp_common::rand_bytes(&mut priv_bytes);
    let priv_key = x25519_dalek::StaticSecret::from(priv_bytes);
    let pk = x25519_dalek::PublicKey::from(&priv_key);
    let share: &[u8] = pk.as_bytes();

    let (mlkem_kp, mlkem_share) = if reality.is_some_and(|r| r.support_x25519mlkem768) {
        use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        vp_common::rand_bytes(&mut d);
        vp_common::rand_bytes(&mut z);
        let (dk, ek) = MlKem768::generate_deterministic(&d.into(), &z.into());
        let mut pq_x25519_bytes = [0u8; 32];
        vp_common::rand_bytes(&mut pq_x25519_bytes);
        let pq_priv = x25519_dalek::StaticSecret::from(pq_x25519_bytes);
        let pq_pub = x25519_dalek::PublicKey::from(&pq_priv);
        // draft-ietf-tls-ecdhe-mlkem: X25519MLKEM768 = ML-KEM-768 ek (1184B) || X25519 pub (32B)
        let mut hybrid = Vec::with_capacity(MLKEM768_EK_LEN + 32);
        hybrid.extend_from_slice(ek.as_bytes().as_slice());
        hybrid.extend_from_slice(pq_pub.as_bytes());
        (Some((dk, pq_priv)), Some(hybrid))
    } else {
        (None, None)
    };

    let mut body = Vec::with_capacity(if mlkem_share.is_some() { 1800 } else { 517 });
    body.push(0x01); // ClientHello
    body.extend_from_slice(&[0, 0, 0]); // 长度占位
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    let mut rnd = [0u8; 32];
    vp_common::rand_bytes(&mut rnd);
    body.extend_from_slice(&rnd);

    // legacy_session_id：在握手体中的偏移为 39（1 + 3 + 2 + 32 + 1）
    let sid_pos = body.len() + 1;
    body.push(32);
    body.extend_from_slice(&[0u8; 32]);

    body.extend_from_slice(&(CH_SUITES.len() as u16).to_be_bytes());
    body.extend_from_slice(&CH_SUITES);
    body.extend_from_slice(&[0x01, 0x00]); // compression: null

    let mut exts: Vec<u8> = Vec::with_capacity(if mlkem_share.is_some() { 1536 } else { 256 });
    // server_name（IP 不带 SNI）
    let is_ip = sni.parse::<std::net::IpAddr>().is_ok();
    if !sni.is_empty() && !is_ip {
        let name = sni.as_bytes();
        let mut e = Vec::with_capacity(name.len() + 9);
        e.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        e.push(0x00);
        e.extend_from_slice(&(name.len() as u16).to_be_bytes());
        e.extend_from_slice(name);
        ext(&mut exts, 0, &e);
    }
    ext(&mut exts, 23, &[]); // extended_master_secret
    ext(&mut exts, 65281, &[0x00]); // renegotiation_info（初次握手：空向量）
    // supported_groups: 前缀 = 群列表字节长度（NamedGroup list<2..2^16-1>）
    if mlkem_share.is_some() {
        ext(
            &mut exts,
            10,
            &[0x00, 0x08, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
        );
    } else {
        ext(
            &mut exts,
            10,
            &[0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
        );
    }
    ext(&mut exts, 11, &[0x01, 0x00]); // ec_point_formats
    ext(&mut exts, 35, &[]); // session_ticket
    if !alpn.is_empty() {
        let mut list = Vec::new();
        for p in alpn {
            list.push(p.len() as u8);
            list.extend_from_slice(p.as_bytes());
        }
        let mut payload = (list.len() as u16).to_be_bytes().to_vec();
        payload.extend_from_slice(&list);
        ext(&mut exts, 16, &payload);
    }
    ext(&mut exts, 5, &[0x01, 0x00, 0x00, 0x00, 0x00]); // status_request (OCSP)
    // signature_algorithms: 前缀 = 方案列表字节长度（不是条目数！）
    let mut sig_payload = (CH_SIG_ALGS.len() as u16).to_be_bytes().to_vec();
    sig_payload.extend_from_slice(&CH_SIG_ALGS);
    ext(&mut exts, 13, &sig_payload);
    ext(&mut exts, 18, &[]); // signed_certificate_timestamp
    // key_share: X25519MLKEM768（如启用，须排在经典 x25519 之前）+ x25519
    {
        let classic_len = 4 + share.len();
        let total_len = match &mlkem_share {
            Some(h) => 4 + h.len() + classic_len,
            None => classic_len,
        };
        let mut payload = (total_len as u16).to_be_bytes().to_vec();
        if let Some(h) = &mlkem_share {
            payload.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
            payload.extend_from_slice(&(h.len() as u16).to_be_bytes());
            payload.extend_from_slice(h);
        }
        payload.extend_from_slice(&GROUP_X25519.to_be_bytes());
        payload.extend_from_slice(&(share.len() as u16).to_be_bytes());
        payload.extend_from_slice(share);
        ext(&mut exts, 51, &payload);
    }
    ext(&mut exts, 45, &[0x01, 0x01]); // psk_key_exchange_modes: psk_dhe_ke
    ext(&mut exts, 43, &[0x04, 0x03, 0x04, 0x03, 0x03]); // supported_versions: [1.3, 1.2]

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let total = body.len() - 4;
    body[1] = (total >> 16) as u8;
    body[2] = (total >> 8) as u8;
    body[3] = total as u8;

    let aead_key = if let Some(r) = reality {
        // REALITY 握手认证：
        // 1. auth_secret = X25519(client_eph_pri, server_static_pub)
        let server_pub = x25519_dalek::PublicKey::from(r.public_key);
        let auth_secret = priv_key.diffie_hellman(&server_pub);

        // 2. aead_key = HKDF-SHA256(secret: auth_secret, salt: rnd[0..20], info: "REALITY", len: 32)
        let prk = hkdf_extract(&rnd[0..20], auth_secret.as_bytes())?;
        let aead_key_vec = hkdf_expand_raw(&prk, b"REALITY", 32)?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&aead_key_vec);

        // 3. 16 字节明文载荷：[1, 8, 1, 0, unix_secs_be(4), short_id(8)]
        let mut payload = [0u8; 16];
        payload[0] = 1;
        payload[1] = 8;
        payload[2] = 1;
        payload[3] = 0; // reserved
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        payload[4..8].copy_from_slice(&now_secs.to_be_bytes());
        payload[8..16].copy_from_slice(&r.short_id);

        // 4. AES-256-GCM 加密，nonce = rnd[20..32]，AAD = ClientHello（此时 session_id 为 32 个零）
        let mut ct = BytesMut::from(&payload[..]);
        aes_256_gcm_seal(&key, &rnd[20..32].try_into().unwrap(), &body, &mut ct)?;
        body[sid_pos..sid_pos + 32].copy_from_slice(&ct);
        Some(key)
    } else {
        let mut sid = [0u8; 32];
        vp_common::rand_bytes(&mut sid);
        body[sid_pos..sid_pos + 32].copy_from_slice(&sid);
        None
    };

    let mut record = Vec::with_capacity(body.len() + 5);
    record.extend_from_slice(&[REC_HANDSHAKE, 0x03, 0x01]);
    record.extend_from_slice(&(body.len() as u16).to_be_bytes());
    record.extend_from_slice(&body);

    Ok(ClientHello {
        record,
        priv_key,
        mlkem_kp,
        aead_key,
    })
}

// ---------------------------------------------------------------------------
// 密钥调度（RFC 8446 §7.1，SHA256）
// ---------------------------------------------------------------------------

/// Prk::expand 的输出长度包装（ring 0.17 未内置 Len）
struct OkmLen(usize);
impl ring::hkdf::KeyType for OkmLen {
    fn len(&self) -> usize {
        self.0
    }
}

pub(crate) fn hkdf_expand_label(
    prk: &ring::hkdf::Prk,
    label: &str,
    context: &[u8],
    len: usize,
) -> Result<Vec<u8>> {
    let full_label = format!("tls13 {label}");
    let mut info = Vec::with_capacity(2 + 1 + full_label.len() + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(full_label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let mut out = vec![0u8; len];
    let info_ref: [&[u8]; 1] = [&info];
    // 注意：Prk::expand 的第二参数是输出长度（Len），不是算法
    let okm = prk
        .expand(&info_ref, OkmLen(len))
        .map_err(|_| Error::ProtoMsg(format!("utls: hkdf expand 失败 label={label} len={len}")))?;
    okm.fill(&mut out)
        .map_err(|_| Error::ProtoMsg(format!("utls: hkdf fill 失败 label={label} len={len}")))?;
    Ok(out)
}

pub(crate) fn hkdf_expand_raw(prk: &ring::hkdf::Prk, info: &[u8], len: usize) -> Result<Vec<u8>> {
    let mut out = vec![0u8; len];
    let info_ref: [&[u8]; 1] = [info];
    let okm = prk
        .expand(&info_ref, OkmLen(len))
        .map_err(|_| Error::Proto("utls: hkdf raw expand 失败"))?;
    okm.fill(&mut out)
        .map_err(|_| Error::Proto("utls: hkdf raw fill 失败"))?;
    Ok(out)
}

pub(crate) fn aes_256_gcm_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    in_out: &mut BytesMut,
) -> Result<()> {
    let uk = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, key)
        .map_err(|_| Error::Proto("utls: reality aes-gcm key 失败"))?;
    let lsk = ring::aead::LessSafeKey::new(uk);
    let n = ring::aead::Nonce::assume_unique_for_key(*nonce);
    lsk.seal_in_place_append_tag(n, ring::aead::Aad::from(aad), in_out)
        .map_err(|_| Error::Proto("utls: reality aes-gcm 加密失败"))?;
    Ok(())
}

pub(crate) fn aes_256_gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    in_out: &mut [u8],
) -> Result<Vec<u8>> {
    let uk = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, key)
        .map_err(|_| Error::Proto("utls: reality aes-gcm key 失败"))?;
    let lsk = ring::aead::LessSafeKey::new(uk);
    let n = ring::aead::Nonce::assume_unique_for_key(*nonce);
    let plain = lsk
        .open_in_place(n, ring::aead::Aad::from(aad), in_out)
        .map_err(|_| Error::Proto("utls: reality aes-gcm 解密失败"))?;
    Ok(plain.to_vec())
}

/// Extract(salt, ikm) - REALITY ClientHello auth
pub(crate) fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Result<ring::hkdf::Prk> {
    Ok(ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, salt).extract(ikm))
}

#[derive(Clone, Copy)]
pub struct SuiteDef {
    pub alg: &'static ring::aead::Algorithm,
    pub key_len: usize,
    pub hkdf_alg: ring::hkdf::Algorithm,
    pub digest_alg: &'static ring::digest::Algorithm,
    pub hmac_alg: ring::hmac::Algorithm,
    pub hash_len: usize,
}

impl SuiteDef {
    pub fn extract(&self, salt: &[u8], ikm: &[u8]) -> ring::hkdf::Prk {
        ring::hkdf::Salt::new(self.hkdf_alg, salt).extract(ikm)
    }

    pub fn digest(&self, data: &[u8]) -> Vec<u8> {
        ring::digest::digest(self.digest_alg, data)
            .as_ref()
            .to_vec()
    }

    pub fn derive_secret(
        &self,
        prk: &ring::hkdf::Prk,
        label: &str,
        transcript_hash: &[u8],
    ) -> Result<Vec<u8>> {
        hkdf_expand_label(prk, label, transcript_hash, self.hash_len)
    }
}

const SUITE_AES128: u16 = 0x1301;
const SUITE_AES256: u16 = 0x1302;
const SUITE_CHACHA: u16 = 0x1303;

pub fn suite_def(suite: u16) -> Option<SuiteDef> {
    match suite {
        SUITE_AES128 => Some(SuiteDef {
            alg: &ring::aead::AES_128_GCM,
            key_len: 16,
            hkdf_alg: ring::hkdf::HKDF_SHA256,
            digest_alg: &ring::digest::SHA256,
            hmac_alg: ring::hmac::HMAC_SHA256,
            hash_len: 32,
        }),
        SUITE_AES256 => Some(SuiteDef {
            alg: &ring::aead::AES_256_GCM,
            key_len: 32,
            hkdf_alg: ring::hkdf::HKDF_SHA384,
            digest_alg: &ring::digest::SHA384,
            hmac_alg: ring::hmac::HMAC_SHA384,
            hash_len: 48,
        }),
        SUITE_CHACHA => Some(SuiteDef {
            alg: &ring::aead::CHACHA20_POLY1305,
            key_len: 32,
            hkdf_alg: ring::hkdf::HKDF_SHA256,
            digest_alg: &ring::digest::SHA256,
            hmac_alg: ring::hmac::HMAC_SHA256,
            hash_len: 32,
        }),
        _ => None,
    }
}

/// 单方向记录层密钥
pub(crate) struct Direction {
    alg: &'static ring::aead::Algorithm,
    secret: Vec<u8>,
    key: Vec<u8>,
    iv: [u8; 12],
    seq: u64,
    suite: SuiteDef,
}

impl Direction {
    pub(crate) fn new(suite: SuiteDef, secret: &[u8]) -> Result<Self> {
        let prk = ring::hkdf::Prk::new_less_safe(suite.hkdf_alg, secret);
        let key = hkdf_expand_label(&prk, "key", &[], suite.alg.key_len())?;
        let iv = hkdf_expand_label(&prk, "iv", &[], 12)?;
        Ok(Direction {
            alg: suite.alg,
            secret: secret.to_vec(),
            key,
            iv: iv.try_into().unwrap(),
            seq: 0,
            suite,
        })
    }

    fn nonce(&self) -> [u8; 12] {
        let seq = self.seq.to_be_bytes();
        let mut n = self.iv;
        for i in 0..8 {
            n[4 + i] ^= seq[i];
        }
        n
    }

    fn key(&self) -> Result<ring::aead::LessSafeKey> {
        let uk = ring::aead::UnboundKey::new(self.alg, &self.key)
            .map_err(|_| Error::Proto("utls: aead key 失败"))?;
        Ok(ring::aead::LessSafeKey::new(uk))
    }

    pub(crate) fn seal(&mut self, aad: &[u8], content: &mut BytesMut) -> Result<()> {
        let n = ring::aead::Nonce::assume_unique_for_key(self.nonce());
        self.key()?
            .seal_in_place_append_tag(n, ring::aead::Aad::from(aad), content)
            .map_err(|_| Error::Proto("utls: 加密失败"))?;
        self.seq += 1;
        Ok(())
    }

    /// 解密密文（含 tag），返回 (inner content type, 内容)
    pub(crate) fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<(u8, Vec<u8>)> {
        let n = ring::aead::Nonce::assume_unique_for_key(self.nonce());
        let mut buf = ciphertext.to_vec();
        let plain = self
            .key()?
            .open_in_place(n, ring::aead::Aad::from(aad), &mut buf)
            .map_err(|_| {
                Error::ProtoMsg(format!(
                    "utls: 解密失败 seq={} ctlen={}",
                    self.seq,
                    ciphertext.len()
                ))
            })?;
        self.seq += 1;
        // RFC 8446 §5.2：明文 = 内容 || 内容类型(1B) || 零填充。从尾部跳过填充，第一个非零字节
        // 才是内容类型（REALITY 服务端会把握手记录填充到伪装站的长度）；内容本身可以以 0 结尾，
        // 不能当成填充剥掉，否则数据被静默截断
        let pos = plain
            .iter()
            .rposition(|&b| b != 0)
            .ok_or(Error::Proto("utls: 记录缺少内容类型"))?;
        Ok((plain[pos], plain[..pos].to_vec()))
    }

    /// 密钥更新（KeyUpdate）：RFC 8446 §7.2 从原 application_traffic_secret_N 派生 N+1
    fn update(&mut self) -> Result<()> {
        let prk = ring::hkdf::Prk::new_less_safe(self.suite.hkdf_alg, &self.secret);
        let next_secret = hkdf_expand_label(&prk, "traffic upd", &[], self.suite.hash_len)?;
        *self = Direction::new(self.suite, &next_secret)?;
        Ok(())
    }
}

/// 由流量密钥（transcript 密钥）派生 Direction
pub(crate) fn traffic_direction(suite: SuiteDef, secret: &[u8]) -> Result<Direction> {
    Direction::new(suite, secret)
}

// ---------------------------------------------------------------------------
// 记录读写
// ---------------------------------------------------------------------------

pub(crate) async fn read_record_raw<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
) -> Result<(u8, [u8; 3], Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).await.map_err(Error::Io)?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_CIPHERTEXT {
        return Err(Error::Proto("utls: 记录超长"));
    }
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await.map_err(Error::Io)?;
    Ok((hdr[0], [hdr[1], hdr[2], 0], body))
}

/// 一条记录（已解密）；Closed = 对端 close_notify（干净关闭）
pub(crate) enum Frame {
    Data { inner: u8, data: Vec<u8> },
    Closed,
}

pub(crate) async fn read_record<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
    rx: Option<&mut Direction>,
) -> Result<Frame> {
    let (outer, _ver, body) = read_record_raw(s).await?;
    match outer {
        REC_APPDATA => match rx {
            Some(dir) => {
                // AAD 为记录头（长度即密文长度）
                let h = [
                    REC_APPDATA,
                    0x03,
                    0x03,
                    (body.len() >> 8) as u8,
                    body.len() as u8,
                ];
                let (inner, data) = dir.open(&h, &body)?;
                Ok(Frame::Data { inner, data })
            }
            None => Err(Error::Proto("utls: 提前收到加密记录")),
        },
        REC_HANDSHAKE => Ok(Frame::Data {
            inner: REC_HANDSHAKE,
            data: body,
        }),
        REC_ALERT => {
            if body.len() >= 2 && body[1] == 0 {
                Ok(Frame::Closed)
            } else {
                Err(Error::ProtoMsg(format!(
                    "utls: 收到告警 {}",
                    body.get(1).copied().unwrap_or(0)
                )))
            }
        }
        // dummy ChangeCipherSpec（中间盒兼容模式）：透传，由调用方跳过
        20 => Ok(Frame::Data {
            inner: 20,
            data: body,
        }),
        t => Err(Error::ProtoMsg(format!("utls: 非法记录类型 {t}"))),
    }
}

// ---------------------------------------------------------------------------
// 握手消息解析辅助
// ---------------------------------------------------------------------------

pub(crate) struct MsgIter {
    buf: Vec<u8>,
    pos: usize,
}

impl MsgIter {
    pub(crate) fn new() -> Self {
        MsgIter {
            buf: Vec::new(),
            pos: 0,
        }
    }

    pub(crate) fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// 取一条完整消息：(type, 内容)。缓冲不足返回 None
    pub(crate) fn next_msg(&mut self) -> Option<(u8, Vec<u8>)> {
        if self.buf.len() < self.pos + 4 {
            return None;
        }
        let ty = self.buf[self.pos];
        let len = ((self.buf[self.pos + 1] as usize) << 16)
            | ((self.buf[self.pos + 2] as usize) << 8)
            | self.buf[self.pos + 3] as usize;
        if len > 128 * 1024 {
            return None; // 消息异常（调用方按错误终止）
        }
        let end = self.pos + 4 + len;
        if self.buf.len() < end {
            return None;
        }
        let msg = self.buf[self.pos + 4..end].to_vec();
        self.pos = end;
        Some((ty, msg))
    }

    pub(crate) fn compact(&mut self) {
        self.buf.drain(..self.pos);
        self.pos = 0;
    }
}

pub(crate) struct Cursor<'a> {
    pub(crate) b: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Cursor { b, pos: 0 }
    }
    pub(crate) fn u8(&mut self) -> Result<u8> {
        let v = *self.b.get(self.pos).ok_or(Error::Proto("utls: 解析越界"))?;
        self.pos += 1;
        Ok(v)
    }
    pub(crate) fn u16(&mut self) -> Result<u16> {
        let v = self
            .b
            .get(self.pos..self.pos + 2)
            .ok_or(Error::Proto("utls: 解析越界"))?;
        self.pos += 2;
        Ok(u16::from_be_bytes([v[0], v[1]]))
    }
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let v = self
            .b
            .get(self.pos..self.pos + n)
            .ok_or(Error::Proto("utls: 解析越界"))?;
        self.pos += n;
        Ok(v)
    }
    pub(crate) fn done(&self) -> bool {
        self.pos >= self.b.len()
    }
}

/// ServerHello 解析结果
#[derive(Debug)]
struct ServerHello {
    suite: u16,
    peer_group: u16,
    peer_share: Vec<u8>,
    selected_psk: bool,
}

fn parse_server_hello(msg: &[u8]) -> Result<ServerHello> {
    let mut c = Cursor::new(msg);
    if c.take(2)? != [0x03, 0x03] {
        return Err(Error::Proto("utls: SH legacy_version 异常"));
    }
    let random = c.take(32)?;
    if random == HRR_RANDOM {
        return Err(Error::Unsupported("utls: 不支持 HelloRetryRequest".into()));
    }
    let sid_len = c.u8()? as usize;
    c.take(sid_len)?;
    let suite = c.u16()?;
    // legacy_compression_methods 是带长度前缀的向量（RFC 8446 §4.1.3）：
    // 真实服务端发送 01 00（长度=1 + null 压缩），读长度后跳过方法体
    let comp_len = c.u8()? as usize;
    c.take(comp_len)?;
    let ext_len = c.u16()? as usize;
    let exts = c.take(ext_len)?;
    let mut peer_group = 0u16;
    let mut peer_share = None;
    let mut selected_psk = false;
    let mut negotiated_tls13 = false;
    let mut e = Cursor::new(exts);
    while !e.done() {
        let ty = e.u16()?;
        let len = e.u16()? as usize;
        let body = e.take(len)?;
        match ty {
            51 => {
                // ServerHello 的 ext 51 是单个 KeyShareEntry（group + key），
                // 没有客户端列表的总长前缀
                let mut k = Cursor::new(body);
                let group = k.u16()?;
                let plen = k.u16()? as usize;
                let point = k.take(plen)?;
                if !k.done() {
                    return Err(Error::Proto("utls: ServerHello key_share 存在多余尾字节"));
                }
                if group == GROUP_X25519 || group == GROUP_X25519_MLKEM768 {
                    peer_group = group;
                    peer_share = Some(point.to_vec());
                }
            }
            43 => {
                // supported_versions：ServerHello 是裸的 selected_version（2 字节，无前缀）
                if body.len() != 2 {
                    return Err(Error::Proto("utls: supported_versions 非法"));
                }
                let sel = u16::from_be_bytes([body[0], body[1]]);
                if sel != 0x0304 {
                    return Err(Error::Unsupported(
                        "utls: 服务器选择了 TLS 1.2，本指纹客户端仅支持 TLS 1.3".into(),
                    ));
                }
                negotiated_tls13 = true;
            }
            41 => selected_psk = true,
            _ => {}
        }
    }
    // TLS 1.3 服务器必须回带 supported_versions；缺失即 TLS ≤ 1.2
    if !negotiated_tls13 {
        return Err(Error::Unsupported(
            "utls: 服务器为 TLS 1.2（未协商 TLS 1.3），本指纹客户端仅支持 TLS 1.3".into(),
        ));
    }
    let peer_share = peer_share.ok_or(Error::Proto("utls: SH 缺兼容 key_share"))?;
    Ok(ServerHello {
        suite,
        peer_group,
        peer_share,
        selected_psk,
    })
}

/// Certificate 消息解析：返回 (叶子, 中间链)
fn parse_certificate(
    msg: &[u8],
) -> Result<(CertificateDer<'static>, Vec<CertificateDer<'static>>)> {
    let mut c = Cursor::new(msg);
    let ctx_len = c.u8()? as usize;
    if !c.take(ctx_len)?.is_empty() {
        return Err(Error::Proto("utls: Certificate request_context 非空"));
    }
    let total = c.u24()? as usize;
    let _ = total;
    let mut certs = Vec::new();
    while !c.done() {
        let len = c.u24()? as usize;
        let der = c.take(len)?;
        certs.push(CertificateDer::from(der.to_vec()));
        let exts_len = c.u16()? as usize;
        c.take(exts_len)?; // OCSP status / SCT：忽略
    }
    if certs.is_empty() {
        return Err(Error::Proto("utls: 空证书链"));
    }
    let leaf = certs.remove(0);
    Ok((leaf, certs))
}

impl Cursor<'_> {
    fn u24(&mut self) -> Result<u32> {
        let v = self.take(3)?;
        Ok(((v[0] as u32) << 16) | ((v[1] as u32) << 8) | v[2] as u32)
    }
}

/// 从 X.509 DER 提取 SubjectPublicKeyInfo（最小 DER 遍历：
/// Certificate.SEQ → tbs.SEQ 第 7 元素）
fn extract_spki(cert: &CertificateDer<'_>) -> Result<Vec<u8>> {
    fn header(b: &[u8], pos: usize) -> Result<(u8, usize, usize)> {
        // (tag, 头长, 内容长)
        let tag = *b.get(pos).ok_or(Error::Proto("utls: DER 越界"))?;
        let mut len = *b.get(pos + 1).ok_or(Error::Proto("utls: DER 越界"))? as usize;
        let mut hl = 2;
        if len & 0x80 != 0 {
            let n = len & 0x7f;
            if n > 3 {
                return Err(Error::Proto("utls: DER 长度异常"));
            }
            len = 0;
            for i in 0..n {
                len = (len << 8)
                    | *b.get(pos + 2 + i).ok_or(Error::Proto("utls: DER 越界"))? as usize;
            }
            hl = 2 + n;
        }
        Ok((tag, hl, len))
    }
    let raw = cert.as_ref();
    let (_, hl, clen) = header(raw, 0)?; // Certificate SEQ
    if raw.len() < hl + clen {
        return Err(Error::Proto("utls: 证书截断"));
    }
    // Certificate 内容 = [TBSCertificate SEQ, 签名算法 SEQ, 签名 BIT STRING]
    let body = &raw[hl..hl + clen];
    let (tag, hl2, tbs_len) = header(body, 0)?;
    if tag != 0x30 {
        return Err(Error::Proto("utls: DER 首元素非 SEQ"));
    }
    let tbs = body
        .get(hl2..hl2.saturating_add(tbs_len))
        .ok_or(Error::Proto("utls: TBS 截断"))?;
    // tbs 元素：[0] version（可选）、serial、sigAlg、issuer、validity、subject、spki
    let mut pos = 0usize;
    let mut spki: Option<Vec<u8>> = None;
    let mut count = 0;
    let mut has_version = false;
    while pos < tbs.len() {
        let (tag, h, l) = header(tbs, pos)?;
        if pos + h + l > tbs.len() {
            return Err(Error::Proto("utls: DER 越界"));
        }
        count += 1;
        if count == 1 && tag == 0xa0 {
            has_version = true;
        }
        let target_count = if has_version { 7 } else { 6 };
        if tag == 0x30 && count == target_count {
            spki = Some(tbs[pos..pos + h + l].to_vec());
            break;
        }
        if count > target_count {
            break;
        }
        pos += h + l;
    }
    spki.ok_or(Error::Proto("utls: 未找到 SPKI"))
}

/// 验证 CertificateVerify 签名（ring 直接验，覆盖 TLS 1.3 允许的方案）
fn verify_cert_verify(
    leaf: &CertificateDer<'_>,
    scheme: u16,
    sig: &[u8],
    message: &[u8],
) -> Result<()> {
    use ring::signature::{self, UnparsedPublicKey};
    let alg: &'static dyn signature::VerificationAlgorithm = match scheme {
        0x0403 => &signature::ECDSA_P256_SHA256_ASN1,
        0x0503 => &signature::ECDSA_P384_SHA384_ASN1,
        0x0804 => &signature::RSA_PSS_2048_8192_SHA256,
        0x0805 => &signature::RSA_PSS_2048_8192_SHA384,
        0x0806 => &signature::RSA_PSS_2048_8192_SHA512,
        0x0807 => &signature::ED25519,
        _ => {
            return Err(Error::ProtoMsg(format!(
                "utls: 不支持的 CertificateVerify 方案 {scheme:#06x}"
            )));
        }
    };
    let spki = extract_spki(leaf)?;
    // ring::signature::UnparsedPublicKey 对 RSA / ECDSA / Ed25519 均要求 SPKI 内 BIT STRING
    // 裸内容（跳过首字节 unused-bits 计数：RSA 为 RSAPublicKey DER，ECDSA/Ed25519 为裸公钥）
    let key = {
        // SPKI = SEQ { 算法 SEQ, BIT STRING }：进入外层 SEQ 内容找 BIT STRING
        let (t, h, l) = spki_header(&spki, 0)?;
        if t != 0x30 {
            return Err(Error::Proto("utls: SPKI 首元素非 SEQ"));
        }
        let mut pos = h;
        let end = h
            .checked_add(l)
            .ok_or(Error::Proto("utls: SPKI 长度溢出"))?;
        if end > spki.len() {
            return Err(Error::Proto("utls: SPKI 截断"));
        }
        let mut bits: Option<(usize, usize)> = None; // (内容起始, 长度)
        while pos < end {
            let (t2, h2, l2) = spki_header(&spki, pos)?;
            let next = pos
                .checked_add(h2)
                .and_then(|v| v.checked_add(l2))
                .ok_or(Error::Proto("utls: SPKI 元素长度溢出"))?;
            if next > end {
                return Err(Error::Proto("utls: SPKI 元素越界"));
            }
            if t2 == 0x03 {
                if l2 < 1 {
                    return Err(Error::Proto("utls: SPKI BIT STRING 为空"));
                }
                // 跳过 1 字节 unused-bits
                bits = Some((pos + h2 + 1, l2 - 1));
            }
            pos = next;
        }
        let (s, n) = bits.ok_or(Error::Proto("utls: SPKI 缺 BIT STRING"))?;
        spki.get(s..s + n)
            .ok_or(Error::Proto("utls: SPKI BIT STRING 越界"))?
            .to_vec()
    };
    UnparsedPublicKey::new(alg, key)
        .verify(message, sig)
        .map_err(|_| Error::Proto("utls: CertificateVerify 签名验证失败"))
}

/// SPKI 内部复用的 DER 头解析（与 extract_spki::header 相同逻辑）
fn spki_header(b: &[u8], pos: usize) -> Result<(u8, usize, usize)> {
    let tag = *b.get(pos).ok_or(Error::Proto("utls: DER 越界"))?;
    let mut len = *b.get(pos + 1).ok_or(Error::Proto("utls: DER 越界"))? as usize;
    let mut hl = 2;
    if len & 0x80 != 0 {
        let n = len & 0x7f;
        if n > 3 {
            return Err(Error::Proto("utls: DER 长度异常"));
        }
        len = 0;
        for i in 0..n {
            len = (len << 8) | *b.get(pos + 2 + i).ok_or(Error::Proto("utls: DER 越界"))? as usize;
        }
        hl = 2 + n;
    }
    Ok((tag, hl, len))
}

/// 从 X.509 证书 DER 中尝试提取 Ed25519 公钥（若为非 32 字节或非 Ed25519 格式返回 Ok(None)）
fn try_extract_ed25519_pubkey(leaf: &CertificateDer<'_>) -> Result<Option<Vec<u8>>> {
    let Ok(spki) = extract_spki(leaf) else {
        return Ok(None);
    };
    let Ok((t, h, l)) = spki_header(&spki, 0) else {
        return Ok(None);
    };
    if t != 0x30 {
        return Ok(None);
    }
    let mut pos = h;
    let end = h + l;
    let mut bits: Option<(usize, usize)> = None;
    while pos < end {
        let Ok((t2, h2, l2)) = spki_header(&spki, pos) else {
            return Ok(None);
        };
        if t2 == 0x03 && l2 > 1 {
            // 跳过 1 字节 unused-bits
            bits = Some((pos + h2 + 1, l2 - 1));
        }
        pos += h2 + l2;
    }
    let Some((s, n)) = bits else {
        return Ok(None);
    };
    if n != 32 || s + n > spki.len() {
        return Ok(None);
    }
    Ok(Some(spki[s..s + n].to_vec()))
}

/// 从 X.509 证书 DER 中提取 Ed25519 公钥（32 字节）
#[cfg(test)]
fn extract_ed25519_pubkey(leaf: &CertificateDer<'_>) -> Result<Vec<u8>> {
    match try_extract_ed25519_pubkey(leaf)? {
        Some(k) => Ok(k),
        None => Err(Error::Proto("utls reality: 证书非 32 字节 Ed25519 公钥")),
    }
}

/// 从 X.509 证书 DER 中提取证书签名（BIT STRING 内容，跳过 unused-bits 字节）
fn extract_cert_signature(cert: &CertificateDer<'_>) -> Result<Vec<u8>> {
    let raw = cert.as_ref();
    let (tag, hl, clen) = spki_header(raw, 0)?;
    if tag != 0x30 || raw.len() < hl + clen {
        return Err(Error::Proto("utls reality: 证书 DER 格式非法"));
    }
    let body = &raw[hl..hl + clen];
    let mut pos = 0;
    let mut element_idx = 0;
    while pos < body.len() {
        let (t, h, l) = spki_header(body, pos)?;
        if pos + h + l > body.len() {
            return Err(Error::Proto("utls reality: 证书 DER 元素越界"));
        }
        element_idx += 1;
        if element_idx == 3 {
            // 第 3 个顶层元素是 signatureValue: BIT STRING
            if t != 0x03 {
                return Err(Error::Proto("utls reality: 证书签名项非 BIT STRING"));
            }
            if l < 1 {
                return Err(Error::Proto("utls reality: 证书签名项为空"));
            }
            let sig = &body[pos + h + 1..pos + h + l];
            return Ok(sig.to_vec());
        }
        pos += h + l;
    }
    Err(Error::Proto("utls reality: 未找到证书签名项"))
}

// ---------------------------------------------------------------------------
// 握手主流程
// ---------------------------------------------------------------------------

fn global_webpki_verifier() -> Result<Arc<WebPkiServerVerifier>> {
    static VERIFIER: std::sync::OnceLock<Arc<WebPkiServerVerifier>> = std::sync::OnceLock::new();
    if let Some(v) = VERIFIER.get() {
        return Ok(v.clone());
    }
    let verifier = WebPkiServerVerifier::builder(crate::tls::global_root_store().clone())
        .build()
        .map_err(|e| Error::ProtoMsg(format!("utls: verifier 构建失败: {e}")))?;
    let _ = VERIFIER.set(verifier.clone());
    Ok(verifier)
}

/// 建立 uTLS 连接：完成完整 TLS 1.3 握手并返回可用的加密流
pub async fn utls_connect<S>(mut conn: S, host: &str, cfg: &UtlsConfig) -> Result<UtlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let sni = cfg.server_name.clone().unwrap_or_else(|| host.to_string());
    let ch = build_ch(&sni, &cfg.alpn, cfg.reality.as_ref())?;

    // 1. 发送 CH
    use tokio::io::AsyncWriteExt;
    conn.write_all(&ch.record).await.map_err(Error::Io)?;

    // transcript：CH 消息（记录体 = 握手消息）
    let mut transcript: Vec<u8> = ch.record[5..].to_vec();

    // 2. 读 ServerHello（明文握手记录，兼容跨多条 TLS 记录分片）
    #[allow(unused_assignments)] // 循环内赋值，编译器无法静态确认
    let (mut suite, mut peer_group, mut peer_share) = (0u16, 0u16, Vec::new());
    let mut sh_it = MsgIter::new();
    loop {
        let frame = read_record(&mut conn, None).await?;
        let body = match frame {
            Frame::Data { inner, data } if inner == REC_HANDSHAKE => data,
            // dummy ChangeCipherSpec（中间盒兼容模式，RFC 8446 §5）：跳过
            Frame::Data { inner: 20, .. } => continue,
            Frame::Closed => return Err(Error::Proto("utls: 握手期对端关闭")),
            Frame::Data { inner, .. } => {
                return Err(Error::ProtoMsg(format!("utls: 握手期收到记录类型 {inner}")));
            }
        };
        if sh_it.buf.len().saturating_add(body.len()) > 256 * 1024 {
            return Err(Error::Proto("utls: ServerHello 握手消息超长"));
        }
        sh_it.push(&body);
        if let Some((ty, msg)) = sh_it.next_msg() {
            if ty != 2 {
                return Err(Error::ProtoMsg(format!("utls: 首条消息非 SH（{ty}）")));
            }
            let sh = parse_server_hello(&msg)?;
            if sh.selected_psk {
                return Err(Error::Proto("utls: 未提供 PSK 但服务器选择了 PSK"));
            }
            suite = sh.suite;
            peer_group = sh.peer_group;
            peer_share = sh.peer_share;
            // transcript 需要完整握手消息（含 4 字节头）
            transcript.extend_from_slice(&[
                2,
                (msg.len() >> 16) as u8,
                (msg.len() >> 8) as u8,
                msg.len() as u8,
            ]);
            transcript.extend_from_slice(&msg);
            break;
        }
    }
    let suite = suite_def(suite)
        .ok_or_else(|| Error::ProtoMsg(format!("utls: 服务器选择了不支持的套件 {suite:#06x}")))?;

    // 3. x25519 或 X25519MLKEM768 → 握手密钥
    let shared_secret: Vec<u8> = match peer_group {
        GROUP_X25519_MLKEM768 => {
            let (dk, pq_priv) = ch.mlkem_kp.as_ref().ok_or(Error::Proto(
                "utls: 未请求 X25519MLKEM768 但服务端返回了 0x11ec key_share",
            ))?;
            if peer_share.len() != MLKEM768_CT_LEN + 32 {
                return Err(Error::ProtoMsg(format!(
                    "utls: X25519MLKEM768 peer_share 长度异常（{} 字节，预期 {}）",
                    peer_share.len(),
                    MLKEM768_CT_LEN + 32
                )));
            }
            use ml_kem::kem::Decapsulate;
            let ct =
                ml_kem::Ciphertext::<ml_kem::MlKem768>::try_from(&peer_share[..MLKEM768_CT_LEN])
                    .map_err(|_| Error::Proto("utls: ML-KEM-768 密文解析失败"))?;
            let pq_ss = dk
                .decapsulate(&ct)
                .map_err(|_| Error::Proto("utls: ML-KEM-768 解封装失败"))?;
            let peer_x_arr: [u8; 32] = peer_share[MLKEM768_CT_LEN..]
                .try_into()
                .map_err(|_| Error::Proto("utls: X25519MLKEM768 x25519 份额截断"))?;
            let x_ss = pq_priv.diffie_hellman(&x25519_dalek::PublicKey::from(peer_x_arr));
            if !x_ss.was_contributory() {
                return Err(Error::Proto("utls: X25519 对端公钥为低阶无效点"));
            }
            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(pq_ss.as_slice());
            combined.extend_from_slice(x_ss.as_bytes());
            combined
        }
        _ => {
            let peer_share_arr: [u8; 32] = peer_share
                .as_slice()
                .try_into()
                .map_err(|_| Error::Proto("utls: peer_share 必须为 32 字节"))?;
            let peer_pub = x25519_dalek::PublicKey::from(peer_share_arr);
            let x_ss = ch.priv_key.diffie_hellman(&peer_pub);
            if !x_ss.was_contributory() {
                return Err(Error::Proto("utls: X25519 对端公钥为低阶无效点"));
            }
            x_ss.as_bytes().to_vec()
        }
    };
    let zeros = vec![0u8; suite.hash_len];
    let early = suite.extract(&zeros, &zeros);
    let empty_hash = suite.digest(&[]);
    let d1 = suite.derive_secret(&early, "derived", &empty_hash)?;
    let hs = suite.extract(&d1, &shared_secret);
    let th_sh = suite.digest(&transcript);
    let c_hs_secret = suite.derive_secret(&hs, "c hs traffic", &th_sh)?;
    let s_hs_secret = suite.derive_secret(&hs, "s hs traffic", &th_sh)?;
    let mut s_dir = traffic_direction(suite, &s_hs_secret)?;

    // 4. 加密握手：EE → Certificate(→CertificateStatus) → CertificateVerify → Finished
    let mut it = MsgIter::new();
    let mut chain: Option<(CertificateDer<'static>, Vec<CertificateDer<'static>>)> = None;
    let mut fin_ok = false;
    let mut reality_verified = false;
    loop {
        let frame = read_record(&mut conn, Some(&mut s_dir)).await?;
        let data = match frame {
            Frame::Data { inner, data } if inner == REC_HANDSHAKE => data,
            Frame::Closed => return Err(Error::Proto("utls: 握手期对端关闭")),
            Frame::Data { inner, data } => {
                if inner == REC_ALERT {
                    return Err(Error::ProtoMsg(format!(
                        "utls: 握手期告警 {}",
                        data.get(1).copied().unwrap_or(0)
                    )));
                }
                if inner == 20 {
                    continue; // dummy CCS
                }
                return Err(Error::ProtoMsg(format!("utls: 握手期记录类型 {inner}")));
            }
        };
        if it.buf.len().saturating_add(data.len()) > 256 * 1024 {
            return Err(Error::Proto("utls: 握手消息缓冲超长"));
        }
        it.push(&data);
        while let Some((ty, msg)) = it.next_msg() {
            // transcript 需要完整握手消息（含 4 字节头）
            transcript.extend_from_slice(&[
                ty,
                (msg.len() >> 16) as u8,
                (msg.len() >> 8) as u8,
                msg.len() as u8,
            ]);
            transcript.extend_from_slice(&msg);
            match ty {
                HS_EE => {}
                HS_CERT_REQUEST => {
                    return Err(Error::Unsupported("utls: 不支持客户端证书请求".into()));
                }
                HS_CERT => {
                    let c = parse_certificate(&msg)?;
                    if let Some(ref aead_key) = ch.aead_key {
                        // REALITY 证书认证规范（对齐 Xray 行为）：
                        // 1. 若服务端下发定制 Ed25519 临时证书（公钥为 32 字节）：
                        //    计算 HMAC-SHA512(auth_key, ed25519_pubkey) 与证书签名比对认证。
                        //    比对成功则置 reality_verified = true，后续跳过 WebPKI 校验。
                        //    比对失败则拒绝连接（防中间人篡改）。
                        // 2. 若服务端返回目标网站真实证书（如 tesla.com 的 RSA-2048 270 字节 SPKI 或 ECDSA 证书）：
                        //    非 Ed25519 证书不直接阻断报错，保持 reality_verified = false，
                        //    在后续流程中平滑回退至标准 WebPKI 证书链与 SNI 校验。
                        if let Some(pubkey) = try_extract_ed25519_pubkey(&c.0)? {
                            let cert_sig = extract_cert_signature(&c.0)?;
                            let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA512, aead_key);
                            let expected = ring::hmac::sign(&hmac_key, &pubkey);
                            if cert_sig != expected.as_ref() {
                                return Err(Error::Proto(
                                    "utls reality: 证书 HMAC-SHA512 签名校验失败，服务端未通过认证",
                                ));
                            }
                            reality_verified = true;
                        } else {
                            tracing::debug!(
                                "utls reality: 服务端返回非 Ed25519 证书（如目标伪装站真实 RSA/ECDSA 证书），回退至 WebPKI 校验"
                            );
                        }
                    }
                    chain = Some(c);
                }
                HS_CERT_STATUS => {}
                HS_CERT_VERIFY => {
                    let leaf = chain
                        .as_ref()
                        .ok_or(Error::Proto("utls: CertificateVerify 先于 Certificate"))?;
                    let mut c = Cursor::new(&msg);
                    let scheme = c.u16()?;
                    let sig_len = c.u16()? as usize;
                    let sig = c.take(sig_len)?.to_vec();
                    // message = 64*0x20 + 上下文 + 0x00 + transcript hash（不含 CV 本身）
                    let mut cv_msg = vec![0x20u8; 64];
                    cv_msg.extend_from_slice(b"TLS 1.3, server CertificateVerify");
                    cv_msg.push(0);
                    cv_msg.extend_from_slice(
                        &suite.digest(&transcript[..transcript.len() - msg.len() - 4]),
                    );
                    verify_cert_verify(&leaf.0, scheme, &sig, &cv_msg)?;
                }
                HS_FINISHED => {
                    // verify_data = HMAC(finished_key(s_hs), hash(transcript 不含本消息))
                    let fk = hkdf_expand_label(
                        &ring::hkdf::Prk::new_less_safe(suite.hkdf_alg, &s_hs_secret),
                        "finished",
                        &[],
                        suite.hash_len,
                    )?;
                    let expected = ring::hmac::sign(
                        &ring::hmac::Key::new(suite.hmac_alg, &fk),
                        &suite.digest(&transcript[..transcript.len() - msg.len() - 4]),
                    );
                    if msg.len() != expected.as_ref().len() || msg.as_slice() != expected.as_ref() {
                        return Err(Error::Proto("utls: Finished 校验失败"));
                    }
                    fin_ok = true;
                }
                _ => return Err(Error::ProtoMsg(format!("utls: 握手期意外消息 {ty}"))),
            }
            if fin_ok {
                break;
            }
        }
        if fin_ok {
            break;
        }
    }
    it.compact();

    // 5. 证书链 + SNI 校验（rustls webpki）
    let (leaf, inter) = chain.ok_or(Error::Proto("utls: 缺证书"))?;
    if reality_verified {
        // REALITY 握手：证书已通过 HMAC-SHA512 强认证，跳过系统 WebPKI 校验
    } else if !cfg.skip_cert_verify {
        let verifier = global_webpki_verifier()?;
        // SNI 原样发送（与 Mihomo 一致）；证书校验域名在 SNI 非法时回退为服务器域名
        let verify_name = ServerName::try_from(sni.clone()).or_else(|_| {
            tracing::warn!("配置的 SNI {sni:?} 不是合法域名，证书校验回退为服务器域名 {host:?}");
            ServerName::try_from(host.to_string())
                .map_err(|_| Error::Addr(format!("非法 SNI: {sni:?}")))
        })?;
        verifier
            .verify_server_cert(&leaf, &inter, &verify_name, &[], UnixTime::now())
            .map_err(|e| Error::Io(std::io::Error::other(format!("证书校验失败: {e}"))))?;
    }

    // 6. 主密钥 → 应用流量密钥；客户端 Finished
    let d2 = suite.derive_secret(&hs, "derived", &empty_hash)?;
    let master = suite.extract(&d2, &zeros);
    let th_fin = suite.digest(&transcript);
    let c_ap_secret = suite.derive_secret(&master, "c ap traffic", &th_fin)?;
    let s_ap_secret = suite.derive_secret(&master, "s ap traffic", &th_fin)?;
    let tx_dir = traffic_direction(suite, &c_ap_secret)?;
    let rx_dir = traffic_direction(suite, &s_ap_secret)?;

    // 客户端 Finished（c_hs finished key，transcript 含服务器 Finished）
    let c_fk = hkdf_expand_label(
        &ring::hkdf::Prk::new_less_safe(suite.hkdf_alg, &c_hs_secret),
        "finished",
        &[],
        suite.hash_len,
    )?;
    let verify_data = ring::hmac::sign(&ring::hmac::Key::new(suite.hmac_alg, &c_fk), &th_fin)
        .as_ref()
        .to_vec();
    let mut fin_msg = vec![HS_FINISHED, 0, 0, verify_data.len() as u8];
    fin_msg.extend_from_slice(&verify_data);

    // 加密握手记录：外层 0x17（密文），AAD 为记录头
    // 注意：客户端 Finished 必须用 c_hs（握手）密钥加密，应用数据才用 c_ap
    let mut c_hs_dir = traffic_direction(suite, &c_hs_secret)?;
    let mut content = fin_msg.clone();
    content.push(REC_HANDSHAKE); // inner type
    let mut rec = vec![REC_APPDATA, 0x03, 0x03, 0, 0];
    let clen = content.len() + 16; // + tag
    rec[3] = (clen >> 8) as u8;
    rec[4] = clen as u8;
    let mut sealed = BytesMut::from(content.as_slice());
    c_hs_dir.seal(&rec, &mut sealed)?;
    let mut out = rec.to_vec();
    out.extend_from_slice(&sealed);
    conn.write_all(&out).await.map_err(Error::Io)?;
    conn.flush().await.map_err(Error::Io)?;

    Ok(UtlsStream {
        conn,
        tx: tx_dir,
        rx: rx_dir,
        raw: BytesMut::with_capacity(16 * 1024),
        plaintext: BytesMut::with_capacity(16 * 1024),
        tx_buf: BytesMut::with_capacity(16 * 1024),
        state: RxState::Header { need: 5, got: 0 },
        hdr: [0; 5],
        rx_closed: false,
        tx_closed: false,
        raw_read: false,
    })
}

// ---------------------------------------------------------------------------
// 加密流（AsyncRead/AsyncWrite）
// ---------------------------------------------------------------------------

enum RxState {
    /// 收集记录头（need 5 字节）
    Header { need: usize, got: usize },
    /// 收集记录体（长度已解析）
    Body { len: usize, got: usize },
}

pub struct UtlsStream<S> {
    conn: S,
    tx: Direction,
    rx: Direction,
    raw: BytesMut,
    plaintext: BytesMut,
    tx_buf: BytesMut,
    state: RxState,
    hdr: [u8; 5],
    rx_closed: bool,
    tx_closed: bool,
    /// XTLS Vision PaddingDirect 之后：读方向不再解密，原始字节直通（写方向照旧加密）
    raw_read: bool,
}

impl<S> vp_core::ProxyStream for UtlsStream<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    fn switch_to_raw_read(&mut self) -> bool {
        // 记录只在被读走时才解密，切换时尚未解密的字节都还在 raw 里；
        // 若下一条记录的头已被切走（等待记录体），把它放回原始字节最前面
        if let RxState::Body { .. } = self.state {
            let mut back = BytesMut::from(&self.hdr[..]);
            back.extend_from_slice(&self.raw);
            self.raw = back;
        }
        self.state = RxState::Header { need: 5, got: 0 };
        self.raw_read = true;
        true
    }
}

impl<S> UtlsStream<S> {
    pub(crate) fn new(conn: S, tx: Direction, rx: Direction) -> Self {
        Self {
            conn,
            tx,
            rx,
            raw: BytesMut::with_capacity(16 * 1024),
            plaintext: BytesMut::with_capacity(16 * 1024),
            tx_buf: BytesMut::with_capacity(16 * 1024),
            state: RxState::Header { need: 5, got: 0 },
            hdr: [0; 5],
            rx_closed: false,
            tx_closed: false,
            raw_read: false,
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> UtlsStream<S> {
    /// 处理一条完整记录的解密与分发；Ok(false) = 无应用数据（continue 循环）
    fn handle_record(&mut self) -> Result<bool> {
        let len = u16::from_be_bytes([self.hdr[3], self.hdr[4]]) as usize;
        let outer = self.hdr[0];
        if outer == REC_ALERT {
            // 明文告警（对端可能未加密发送——TLS 1.3 后期告警应加密，兼容处理）
            self.rx_closed = true;
            return Ok(false);
        }
        if outer == 20 {
            // RFC 8446 §5 中间盒兼容模式：部分 CDN/服务端在数据期仍可能发 dummy ChangeCipherSpec，安全跳过
            let _ = self.raw.split_to(len);
            return Ok(false);
        }
        if outer != REC_APPDATA {
            return Err(Error::ProtoMsg(format!("utls: 数据期记录类型 {outer}")));
        }
        let h = self.hdr;
        let body = self.raw.split_to(len);
        let (inner, data) = self.rx.open(&h, &body)?;
        match inner {
            REC_APPDATA => {
                self.plaintext.extend_from_slice(&data);
                Ok(true)
            }
            REC_HANDSHAKE => {
                // 数据期可能包含一条或多条 NewSessionTicket / KeyUpdate 握手消息
                let mut hs = MsgIter::new();
                hs.push(&data);
                while let Some((ty, msg)) = hs.next_msg() {
                    if ty == HS_KEY_UPDATE {
                        // RFC 8446 §4.6.3: 更新接收侧密钥；仅在已同步发送己方 KeyUpdate 时才升级 tx，
                        // 这里暂保持原 tx 密钥以免对端尚未收到响应前解码失步。
                        let _req = msg.first().copied().unwrap_or(0);
                        self.rx.update()?;
                    }
                }
                Ok(false)
            }
            REC_ALERT => {
                // 告警载荷可能只有 1 字节（截断/非标实现），一律安全取字节
                if data.len() >= 2 && data[1] == 0 {
                    self.rx_closed = true;
                    Ok(false)
                } else {
                    let code = data
                        .get(1)
                        .copied()
                        .unwrap_or(data.first().copied().unwrap_or(0));
                    if data.is_empty() {
                        self.rx_closed = true;
                        Ok(false)
                    } else {
                        Err(Error::ProtoMsg(format!("utls: 对端告警 {code}")))
                    }
                }
            }
            t => Err(Error::ProtoMsg(format!("utls: 记录内类型 {t}"))),
        }
    }

    fn try_progress(&mut self) -> Result<bool> {
        loop {
            match &self.state {
                RxState::Header { need, got } => {
                    if self.raw.len() < *need - *got {
                        return Ok(false);
                    }
                    let take = need - got;
                    let chunk = self.raw.split_to(take);
                    self.hdr[*got..*need].copy_from_slice(&chunk);
                    let len = u16::from_be_bytes([self.hdr[3], self.hdr[4]]) as usize;
                    if len > MAX_CIPHERTEXT {
                        return Err(Error::Proto("utls: 记录超长"));
                    }
                    self.state = RxState::Body { len, got: 0 };
                }
                RxState::Body { len, got } => {
                    if self.raw.len() < len - got {
                        return Ok(false);
                    }
                    // handle_record 消费整个 body
                    self.state = RxState::Header { need: 5, got: 0 };
                    match self.handle_record()? {
                        // 有应用数据：交给上层
                        true => return Ok(true),
                        // 非数据记录（NST/KeyUpdate/close_notify）：继续处理
                        // 缓冲中可能还有完整记录，不能让上层去等 socket
                        false => continue,
                    }
                }
            }
        }
    }
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> tokio::io::AsyncRead
    for UtlsStream<S>
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if !this.plaintext.is_empty() {
                let n = this.plaintext.len().min(buf.remaining());
                buf.put_slice(&this.plaintext[..n]);
                this.plaintext.advance(n);
                return Poll::Ready(Ok(()));
            }
            if this.raw_read && !this.raw.is_empty() {
                let n = this.raw.len().min(buf.remaining());
                buf.put_slice(&this.raw[..n]);
                this.raw.advance(n);
                return Poll::Ready(Ok(()));
            }
            if this.rx_closed {
                return Poll::Ready(Ok(()));
            }
            // 推进状态机（可能产出明文）
            if !this.raw_read {
                match this.try_progress() {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(e) => {
                        this.rx_closed = true;
                        return Poll::Ready(Err(io::Error::other(e.to_string())));
                    }
                }
            }
            // 如果待发缓冲区有未发出数据，在等待对端响应前主动冲刷（防止双向通信下写后未显式 flush 造成的管线死锁）
            while !this.tx_buf.is_empty() {
                match Pin::new(&mut this.conn).poll_write(cx, &this.tx_buf) {
                    Poll::Ready(Ok(0)) => break,
                    Poll::Ready(Ok(n)) => this.tx_buf.advance(n),
                    Poll::Ready(Err(_)) | Poll::Pending => break,
                }
            }
            if this.tx_buf.is_empty() {
                let _ = Pin::new(&mut this.conn).poll_flush(cx);
            }
            if this.raw_read {
                return Pin::new(&mut this.conn).poll_read(cx, buf);
            }
            // 需要更多原始字节
            this.raw.reserve(16 * 1024);
            let spare = this.raw.spare_capacity_mut();
            let mut rb = tokio::io::ReadBuf::uninit(spare);
            match Pin::new(&mut this.conn).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            let filled = rb.filled().len();
            if filled == 0 {
                this.rx_closed = true;
                return Poll::Ready(Ok(()));
            }
            unsafe { this.raw.advance_mut(filled) };
        }
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for UtlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.tx_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "utls: 已关闭",
            )));
        }

        // 1. 如果缓冲区中有待发数据，先尝试写出
        while !this.tx_buf.is_empty() {
            match Pin::new(&mut this.conn).poll_write(cx, &this.tx_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "utls: 写入 0 字节",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.tx_buf.advance(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        // 2. 如果入参为空，直接返回 0
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // 3. 一次封装最多 16KB 明文（TLS 1.3 规范单个记录上限）
        let take = buf.len().min(16 * 1024);
        let mut content = BytesMut::from(&buf[..take]);
        content.put_u8(REC_APPDATA); // inner type
        let clen = content.len() + 16;
        let mut rec = [REC_APPDATA, 0x03, 0x03, 0, 0];
        rec[3] = (clen >> 8) as u8;
        rec[4] = clen as u8;
        this.tx
            .seal(&rec, &mut content)
            .map_err(|e| io::Error::other(e.to_string()))?;

        this.tx_buf.extend_from_slice(&rec);
        this.tx_buf.extend_from_slice(&content);

        // 4. 尽力写到底层 socket（写不完保留在 tx_buf 中，由后续 poll_write/poll_flush 继续发）
        while !this.tx_buf.is_empty() {
            match Pin::new(&mut this.conn).poll_write(cx, &this.tx_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "utls: 写入 0 字节",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.tx_buf.advance(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }

        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        while !this.tx_buf.is_empty() {
            match Pin::new(&mut this.conn).poll_write(cx, &this.tx_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "utls: 写入 0 字节",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.tx_buf.advance(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.conn).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        // 1. 先排空 tx_buf
        while !this.tx_buf.is_empty() {
            match Pin::new(&mut this.conn).poll_write(cx, &this.tx_buf) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => this.tx_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        // 2. 发 close_notify：inner type 21，payload [1, 0]（尽力而为，一次）
        if !this.tx_closed {
            this.tx_closed = true;
            let mut content = BytesMut::from(&[0x01u8, 0x00][..]);
            content.put_u8(REC_ALERT);
            let clen = content.len() + 16;
            let mut rec = [REC_APPDATA, 0x03, 0x03, 0, 0];
            rec[3] = (clen >> 8) as u8;
            rec[4] = clen as u8;
            if this.tx.seal(&rec, &mut content).is_ok() {
                this.tx_buf.extend_from_slice(&rec);
                this.tx_buf.extend_from_slice(&content);
            }
        }
        // 3. 尽力排空 close_notify
        while !this.tx_buf.is_empty() {
            match Pin::new(&mut this.conn).poll_write(cx, &this.tx_buf) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => this.tx_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.conn).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn init_log() {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_test_writer()
            .try_init();
    }

    /// 解析 CH 扩展类型序列（测试辅助）
    fn ch_ext_types(ch: &ClientHello) -> Vec<u16> {
        let body = &ch.record[5..];
        let mut c = Cursor::new(body);
        let _ty = c.u8();
        let _len = ((c.b[c.pos] as usize) << 16)
            | ((c.b[c.pos + 1] as usize) << 8)
            | c.b[c.pos + 2] as usize;
        c.take(3).unwrap(); // 跳过长度字段（消息内容在后续字段里逐段消费）
        let _ = c.u16().unwrap(); // legacy_version
        c.take(32).unwrap(); // random
        let sid_len = c.u8().unwrap() as usize;
        c.take(sid_len).unwrap();
        let suites_len = c.u16().unwrap() as usize;
        c.take(suites_len).unwrap(); // 前缀即字节长度
        let _ = c.u8().unwrap(); // compression length
        let _ = c.u8().unwrap(); // null
        let ext_len = c.u16().unwrap() as usize;
        let exts = c.take(ext_len).unwrap();
        let mut e = Cursor::new(exts);
        let mut out = Vec::new();
        while !e.done() {
            let ty = e.u16().unwrap();
            let l = e.u16().unwrap() as usize;
            e.take(l).unwrap();
            out.push(ty);
        }
        out
    }

    /// 测试辅助：从 CH 记录中删除指定扩展并修正各长度

    #[test]
    fn open_strips_padding_but_keeps_trailing_zero_content() {
        // RFC 8446 §5.2：内容 || 类型 || 零填充。真实 REALITY 服务端会填充握手记录，
        // 内容本身也可能以 0 结尾——两者都必须原样还原
        let suite = suite_def(SUITE_AES128).unwrap();
        let mut tx = Direction::new(suite, &[7u8; 32]).unwrap();
        let mut rx = Direction::new(suite, &[7u8; 32]).unwrap();
        let aad = [REC_APPDATA, 0x03, 0x03, 0, 0];
        for (content, pad) in [
            (&b"abc\0\0"[..], 0usize),
            (&b"abc\0\0"[..], 5),
            (&b"x"[..], 300),
        ] {
            let mut buf = BytesMut::from(content);
            buf.put_u8(REC_HANDSHAKE);
            buf.put_bytes(0, pad);
            tx.seal(&aad, &mut buf).unwrap();
            let (inner, data) = rx.open(&aad, &buf).unwrap();
            assert_eq!(inner, REC_HANDSHAKE, "pad={pad}");
            assert_eq!(data, content, "pad={pad}");
        }
        // 全零：没有内容类型，必须报错
        let mut buf = BytesMut::from(&[0u8; 4][..]);
        tx.seal(&aad, &mut buf).unwrap();
        assert!(rx.open(&aad, &buf).is_err());
    }

    #[test]
    fn ch_profile_chrome_like() {
        let ch = build_ch("example.com", &["h2".into(), "http/1.1".into()], None).unwrap();
        // 记录头 + 握手类型
        assert_eq!(&ch.record[..4], &[REC_HANDSHAKE, 0x03, 0x01, 0x01]);
        // 扩展顺序（Chrome）
        assert_eq!(
            ch_ext_types(&ch),
            vec![0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43]
        );
        // 套件表（JA3 关键：1301 开头 + 14 项）
        assert_eq!(&CH_SUITES[..6], &[0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
        assert_eq!(CH_SUITES.len(), 28);
    }

    /// 真实服务端（Go crypto/tls，即 Xray REALITY 底层）的 ServerHello 形态：
    /// compression methods 是带长度前缀的向量 `01 00`（此前解析器把长度字节
    /// 当成方法字节校验 0，导致对一切真实服务端报"SH compression 非法"）
    #[test]
    fn parse_real_server_hello_conformant() {
        let mut sid = [0x5au8; 32];
        let mut srv_pub = [0x11u8; 32];
        vp_common::rand_bytes(&mut sid);
        vp_common::rand_bytes(&mut srv_pub);

        let mut msg = Vec::new();
        msg.extend_from_slice(&[0x03, 0x03]); // legacy_version
        msg.extend_from_slice(&[0x42u8; 32]); // random（非 HRR）
        msg.push(32);
        msg.extend_from_slice(&sid); // session_id 回显
        msg.extend_from_slice(&[0x13, 0x02]); // cipher_suite AES_256_GCM
        msg.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods：长度=1 + null
        let mut exts = Vec::new();
        ext(&mut exts, 43, &[0x03, 0x04]); // supported_versions: TLS 1.3
        let mut ks = Vec::new();
        ks.extend_from_slice(&[0x00, 0x1d]); // x25519
        ks.extend_from_slice(&32u16.to_be_bytes());
        ks.extend_from_slice(&srv_pub);
        ext(&mut exts, 51, &ks); // key_share
        ext(&mut exts, 41, &[]); // pre_shared_key（选择身份，空体）
        msg.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        msg.extend_from_slice(&exts);

        let sh = parse_server_hello(&msg).expect("真实形态 ServerHello 必须可解析");
        assert_eq!(sh.suite, 0x1302);
        assert_eq!(sh.peer_share, srv_pub.to_vec());
        assert!(sh.selected_psk);
    }

    /// TLS 1.2 ServerHello（无 supported_versions / key_share）：应报"仅支持 TLS 1.3"
    #[test]
    fn parse_server_hello_tls12_rejected() {
        let mut msg = Vec::new();
        msg.extend_from_slice(&[0x03, 0x03]);
        msg.extend_from_slice(&[0x42u8; 32]);
        msg.push(0); // 空 session_id
        msg.extend_from_slice(&[0xc0, 0x2f]); // ECDHE_RSA_AES128（TLS1.2 套件）
        msg.extend_from_slice(&[0x01, 0x00]); // compression
        msg.extend_from_slice(&[0x00, 0x00]); // 无扩展
        match parse_server_hello(&msg) {
            Err(Error::Unsupported(_)) => {}
            other => panic!("TLS 1.2 SH 应报 Unsupported，实际 {other:?}"),
        }
    }

    #[tokio::test]
    async fn e2e_echo_self_signed() {
        init_log();
        // rustls 服务端（rcgen 自签）+ echo
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = cert.cert.pem().into_bytes();
        let key_pem = cert.key_pair.serialize_pem().into_bytes();
        let _ = std::fs::write(std::env::temp_dir().join("utls_cert.pem"), &cert_pem);
        let _ = std::fs::write(std::env::temp_dir().join("utls_key.pem"), &key_pem);
        let acceptor = crate::tls::tls_acceptor(&cert_pem, &key_pem).unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { break };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(s).await else {
                        return;
                    };
                    let (mut r_tls, mut w_tls) = tokio::io::split(tls);
                    let _ = tokio::io::copy(&mut r_tls, &mut w_tls).await;
                });
            }
        });

        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let mut s = match utls_connect(
            tcp,
            "localhost",
            &UtlsConfig {
                server_name: Some("localhost".into()),
                alpn: Vec::new(),
                skip_cert_verify: true,
                reality: None,
            },
        )
        .await
        {
            Ok(s) => s,
            Err(e) => panic!("utls 握手失败: {e}"),
        };

        // 小包
        s.write_all(b"hello-utls").await.unwrap();
        let mut buf = [0u8; 10];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-utls");

        // 大包（跨多记录分帧 + 并发回读避免 TCP 缓冲区死锁）
        let payload: Vec<u8> = (0..128_000u32).map(|i| (i % 251) as u8).collect();
        let (mut rh, mut wh) = tokio::io::split(s);
        let send_payload = payload.clone();
        let send_task = tokio::spawn(async move {
            wh.write_all(&send_payload).await.unwrap();
            wh.flush().await.unwrap();
        });
        let mut got = Vec::with_capacity(payload.len());
        let mut rb = [0u8; 64 * 1024];
        while got.len() < payload.len() {
            let n = tokio::time::timeout(std::time::Duration::from_secs(30), rh.read(&mut rb))
                .await
                .expect("读取回显超时")
                .unwrap();
            assert!(n > 0, "对端提前关闭");
            got.extend_from_slice(&rb[..n]);
        }
        send_task.await.unwrap();
        assert_eq!(got, payload, "128KB 回显应逐字节一致");
    }

    #[tokio::test]
    async fn e2e_alpn_negotiated() {
        // 带 ALPN 的服务端：验证 ALPN 提议路径（EE/握手正常完成）
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = cert.cert.pem().into_bytes();
        let key_pem = cert.key_pair.serialize_pem().into_bytes();
        let certs: Vec<CertificateDer<'_>> = rustls_pemfile::certs(&mut &cert_pem[..])
            .map(|c| c.unwrap())
            .collect();
        let key = rustls_pemfile::private_key(&mut &key_pem[..])
            .unwrap()
            .unwrap();
        let mut sc = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        sc.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let mut tls = acceptor.accept(s).await.unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
            let mut b = [0u8; 64];
            let n = tls.read(&mut b).await.unwrap();
            let _ = tls.write_all(&b[..n]).await;
        });

        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let mut s = utls_connect(
            tcp,
            "localhost",
            &UtlsConfig {
                server_name: Some("localhost".into()),
                alpn: vec!["h2".into(), "http/1.1".into()],
                skip_cert_verify: true,
                reality: None,
            },
        )
        .await
        .unwrap();
        s.write_all(b"alpn-ok").await.unwrap();
        let mut buf = [0u8; 7];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"alpn-ok");
    }

    #[test]
    fn fingerprint_names_validated() {
        assert!(is_chrome_fingerprint("chrome").unwrap());
        assert!(is_chrome_fingerprint(" Chrome_120 ").unwrap());
        for other in [
            "firefox",
            "safari",
            "ios",
            "edge",
            "android",
            "qq",
            "360",
            "random",
            "randomized",
        ] {
            assert!(
                !is_chrome_fingerprint(other).unwrap(),
                "{other} 合法但未单独实现，应走告警分支"
            );
        }
        assert!(is_chrome_fingerprint("unknown_browser").is_err());
    }

    #[test]
    fn reality_client_hello_auth_roundtrip() {
        // 1. 服务端生成静态 Curve25519 密钥对
        let mut srv_pri_bytes = [0u8; 32];
        vp_common::rand_bytes(&mut srv_pri_bytes);
        let srv_pri = x25519_dalek::StaticSecret::from(srv_pri_bytes);
        let srv_pub = x25519_dalek::PublicKey::from(&srv_pri);

        let short_id = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let reality_cfg = crate::RealityConfig {
            public_key: *srv_pub.as_bytes(),
            short_id,
            spider_x: Some("/".into()),
            support_x25519mlkem768: false,
        };

        // 2. 客户端构造带 REALITY 认证的 ClientHello
        let ch = build_ch("www.apple.com", &[], Some(&reality_cfg)).unwrap();
        assert!(ch.aead_key.is_some());
        let client_aead_key = ch.aead_key.unwrap();

        // 3. 服务端解析并验证 ClientHello
        let body = &ch.record[5..];
        let mut c = Cursor::new(body);
        let _ty = c.u8().unwrap();
        c.take(3).unwrap(); // len
        c.take(2).unwrap(); // legacy_version
        let rnd = c.take(32).unwrap();
        let sid_len = c.u8().unwrap() as usize;
        assert_eq!(sid_len, 32);
        let sid = c.take(32).unwrap().to_vec();

        // 跳过 suites 和 compression 寻找 key_share
        let suites_len = c.u16().unwrap() as usize;
        c.take(suites_len).unwrap();
        c.take(2).unwrap(); // compression
        let ext_len = c.u16().unwrap() as usize;
        let exts = c.take(ext_len).unwrap();

        let mut e = Cursor::new(exts);
        let mut client_share = None;
        while !e.done() {
            let ty = e.u16().unwrap();
            let l = e.u16().unwrap() as usize;
            let val = e.take(l).unwrap();
            if ty == 51 {
                // key_share
                let mut ks = Cursor::new(val);
                let _total_len = ks.u16().unwrap();
                let group = ks.u16().unwrap();
                let plen = ks.u16().unwrap() as usize;
                let key = ks.take(plen).unwrap();
                if group == 0x001d {
                    client_share = Some(key.to_vec());
                }
            }
        }
        let client_share = client_share.expect("ClientHello 中未找到 x25519 key_share");
        assert_eq!(client_share.len(), 32);

        // 4. 服务端推导 auth_secret 与 aead_key
        let client_pub =
            x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(client_share.as_slice()).unwrap());
        let server_auth_secret = srv_pri.diffie_hellman(&client_pub);
        let srv_prk = hkdf_extract(&rnd[0..20], server_auth_secret.as_bytes()).unwrap();
        let srv_aead_key = hkdf_expand_raw(&srv_prk, b"REALITY", 32).unwrap();
        assert_eq!(srv_aead_key.as_slice(), &client_aead_key);

        // 5. 服务端解密 session_id
        let mut aad = body.to_vec();
        // AAD 规范：session_id 所在位置置零
        aad[39..71].copy_from_slice(&[0u8; 32]);

        let uk = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &srv_aead_key).unwrap();
        let lsk = ring::aead::LessSafeKey::new(uk);
        let nonce = ring::aead::Nonce::assume_unique_for_key(rnd[20..32].try_into().unwrap());
        let mut in_out = sid.clone();
        let plain = lsk
            .open_in_place(nonce, ring::aead::Aad::from(&aad[..]), &mut in_out)
            .unwrap();

        assert_eq!(plain.len(), 16);
        assert_eq!(&plain[0..3], &[1, 8, 1]);
        assert_eq!(plain[3], 0);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let ts = u32::from_be_bytes(plain[4..8].try_into().unwrap());
        assert!(
            (now as i64 - ts as i64).abs() <= 5,
            "时间戳误差应在 5 秒以内"
        );
        assert_eq!(&plain[8..16], &short_id);

        // 6. 验证：错误的公钥或被篡改的 AAD 必定解密失败
        let wrong_key = [0x55u8; 32];
        let uk_wrong = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &wrong_key).unwrap();
        let lsk_wrong = ring::aead::LessSafeKey::new(uk_wrong);
        let nonce = ring::aead::Nonce::assume_unique_for_key(rnd[20..32].try_into().unwrap());
        let mut in_out2 = sid;
        assert!(
            lsk_wrong
                .open_in_place(nonce, ring::aead::Aad::from(&aad[..]), &mut in_out2)
                .is_err()
        );
    }

    #[tokio::test]
    async fn e2e_reality_handshake_and_tamper_detection() {
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            let mut srv_pri_bytes = [0u8; 32];
            vp_common::rand_bytes(&mut srv_pri_bytes);
            let srv_pri = x25519_dalek::StaticSecret::from(srv_pri_bytes);
            let srv_pub = x25519_dalek::PublicKey::from(&srv_pri);
            let short_id = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];

            // 1. 成功通路测试
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();

            let srv_task = tokio::spawn(async move {
                let (mut conn, _) = listener.accept().await.unwrap();
                let srv_static_pri = x25519_dalek::StaticSecret::from(srv_pri_bytes);

                // 1. 读 ClientHello
                let (outer, _, ch_body) = read_record_raw(&mut conn).await.unwrap();
                assert_eq!(outer, REC_HANDSHAKE);
                let mut transcript = ch_body.clone();

                let mut c = Cursor::new(&ch_body);
                let _ = c.u8().unwrap();
                c.take(3).unwrap();
                c.take(2).unwrap();
                let rnd = c.take(32).unwrap().to_vec();
                let sid_len = c.u8().unwrap() as usize;
                let sid = c.take(sid_len).unwrap().to_vec();
                let suites_len = c.u16().unwrap() as usize;
                c.take(suites_len).unwrap();
                c.take(2).unwrap();
                let ext_len = c.u16().unwrap() as usize;
                let exts = c.take(ext_len).unwrap();

                let mut e = Cursor::new(exts);
                let mut client_share = None;
                while !e.done() {
                    let ty = e.u16().unwrap();
                    let l = e.u16().unwrap() as usize;
                    let val = e.take(l).unwrap();
                    if ty == 51 {
                        let mut ks = Cursor::new(val);
                        let _ = ks.u16().unwrap();
                        let group = ks.u16().unwrap();
                        let plen = ks.u16().unwrap() as usize;
                        let key = ks.take(plen).unwrap();
                        if group == 0x001d {
                            client_share = Some(key.to_vec());
                        }
                    }
                }
                let client_share = client_share.unwrap();
                let client_pub = x25519_dalek::PublicKey::from(
                    <[u8; 32]>::try_from(client_share.as_slice()).unwrap(),
                );

                // 认证并推导密钥
                let auth_secret = srv_static_pri.diffie_hellman(&client_pub);
                let prk = hkdf_extract(&rnd[0..20], auth_secret.as_bytes()).unwrap();
                let aead_key = hkdf_expand_raw(&prk, b"REALITY", 32).unwrap();

                // 解密 session_id 验证认证
                let mut aad = ch_body.clone();
                aad[39..71].copy_from_slice(&[0u8; 32]);
                let uk = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &aead_key).unwrap();
                let lsk = ring::aead::LessSafeKey::new(uk);
                let nonce =
                    ring::aead::Nonce::assume_unique_for_key(rnd[20..32].try_into().unwrap());
                let mut in_out = sid.clone();
                let plain = lsk
                    .open_in_place(nonce, ring::aead::Aad::from(&aad[..]), &mut in_out)
                    .unwrap();
                assert_eq!(&plain[8..16], &short_id);

                // 2. 服务端临时 x25519
                let mut srv_eph_bytes = [0u8; 32];
                vp_common::rand_bytes(&mut srv_eph_bytes);
                let srv_eph_pri = x25519_dalek::StaticSecret::from(srv_eph_bytes);
                let srv_eph_pub = x25519_dalek::PublicKey::from(&srv_eph_pri);
                let tls_shared = srv_eph_pri.diffie_hellman(&client_pub);

                // 3. 发送 ServerHello
                let mut sh_body = Vec::new();
                sh_body.push(0x02);
                sh_body.extend_from_slice(&[0, 0, 0]);
                sh_body.extend_from_slice(&[0x03, 0x03]);
                let mut srv_rnd = [0u8; 32];
                vp_common::rand_bytes(&mut srv_rnd);
                sh_body.extend_from_slice(&srv_rnd);
                sh_body.push(sid.len() as u8);
                sh_body.extend_from_slice(&sid);
                sh_body.extend_from_slice(&[0x13, 0x02]); // AES256
                // legacy_compression_methods：长度前缀 + null（RFC 8446，与真实服务端一致）
                sh_body.extend_from_slice(&[0x01, 0x00]);

                let mut sh_exts = Vec::new();
                ext(&mut sh_exts, 43, &[0x03, 0x04]); // supported_versions 1.3
                let mut ks_val = Vec::new();
                ks_val.extend_from_slice(&[0x00, 0x1d]);
                ks_val.extend_from_slice(&32u16.to_be_bytes());
                ks_val.extend_from_slice(srv_eph_pub.as_bytes());
                ext(&mut sh_exts, 51, &ks_val);

                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_len = sh_body.len() - 4;
                sh_body[1] = (sh_len >> 16) as u8;
                sh_body[2] = (sh_len >> 8) as u8;
                sh_body[3] = sh_len as u8;

                let mut sh_rec = Vec::new();
                sh_rec.extend_from_slice(&[REC_HANDSHAKE, 0x03, 0x03]);
                sh_rec.extend_from_slice(&(sh_body.len() as u16).to_be_bytes());
                sh_rec.extend_from_slice(&sh_body);
                conn.write_all(&sh_rec).await.unwrap();

                transcript.extend_from_slice(&sh_body);

                // 4. 派生握手密钥
                let suite = suite_def(0x1302).unwrap();
                let zeros = vec![0u8; suite.hash_len];
                let early = suite.extract(&zeros, &zeros);
                let empty_hash = suite.digest(&[]);
                let d1 = suite.derive_secret(&early, "derived", &empty_hash).unwrap();
                let hs = suite.extract(&d1, tls_shared.as_bytes());
                let th_sh = suite.digest(&transcript);
                let c_hs_secret = suite.derive_secret(&hs, "c hs traffic", &th_sh).unwrap();
                let s_hs_secret = suite.derive_secret(&hs, "s hs traffic", &th_sh).unwrap();
                let mut s_hs_dir = traffic_direction(suite, &s_hs_secret).unwrap();

                // 5. EncryptedHandshake 消息
                let ee = vec![HS_EE, 0, 0, 2, 0, 0];
                transcript.extend_from_slice(&ee);

                // 生成 Ed25519 密钥对
                let rcgen_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
                let pkcs8 = rcgen_kp.serialize_der();
                let ed_pair = ring::signature::Ed25519KeyPair::from_pkcs8(&pkcs8).unwrap();
                let params =
                    rcgen::CertificateParams::new(vec!["www.apple.com".to_string()]).unwrap();
                let cert = params.self_signed(&rcgen_kp).unwrap();
                let mut cert_der = cert.der().to_vec();

                // 用 HMAC-SHA512(aead_key, ed_pub) 替换证书自身签名
                let cert_obj = CertificateDer::from(cert_der.clone());
                let ed_pub = extract_ed25519_pubkey(&cert_obj).unwrap();
                let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA512, &aead_key);
                let expected_hmac = ring::hmac::sign(&hmac_key, &ed_pub).as_ref().to_vec();

                let orig_sig = extract_cert_signature(&cert_obj).unwrap();
                let sig_pos = cert_der
                    .windows(64)
                    .rposition(|w| w == orig_sig.as_slice())
                    .unwrap();
                cert_der[sig_pos..sig_pos + 64].copy_from_slice(&expected_hmac);

                // Certificate 消息封装
                let mut cert_msg = Vec::new();
                cert_msg.push(HS_CERT);
                cert_msg.extend_from_slice(&[0, 0, 0]);
                cert_msg.push(0); // request_context 长度

                let mut cert_list = Vec::new();
                let clen = cert_der.len();
                cert_list.extend_from_slice(&[(clen >> 16) as u8, (clen >> 8) as u8, clen as u8]);
                cert_list.extend_from_slice(&cert_der);
                cert_list.extend_from_slice(&[0, 0]); // extensions len = 0

                let tlen = cert_list.len();
                cert_msg.extend_from_slice(&[(tlen >> 16) as u8, (tlen >> 8) as u8, tlen as u8]);
                cert_msg.extend_from_slice(&cert_list);

                let cmsg_len = cert_msg.len() - 4;
                cert_msg[1] = (cmsg_len >> 16) as u8;
                cert_msg[2] = (cmsg_len >> 8) as u8;
                cert_msg[3] = cmsg_len as u8;

                transcript.extend_from_slice(&cert_msg);

                // CertificateVerify 签名
                let mut cv_msg = vec![0x20u8; 64];
                cv_msg.extend_from_slice(b"TLS 1.3, server CertificateVerify");
                cv_msg.push(0);
                cv_msg.extend_from_slice(&suite.digest(&transcript));
                let cv_sig = ed_pair.sign(&cv_msg);

                let mut cv = Vec::new();
                cv.push(HS_CERT_VERIFY);
                cv.extend_from_slice(&[0, 0, 0]);
                cv.extend_from_slice(&[0x08, 0x07]); // ED25519
                cv.extend_from_slice(&(cv_sig.as_ref().len() as u16).to_be_bytes());
                cv.extend_from_slice(cv_sig.as_ref());

                let cv_len = cv.len() - 4;
                cv[1] = (cv_len >> 16) as u8;
                cv[2] = (cv_len >> 8) as u8;
                cv[3] = cv_len as u8;

                transcript.extend_from_slice(&cv);

                // Server Finished
                let fk = hkdf_expand_label(
                    &ring::hkdf::Prk::new_less_safe(suite.hkdf_alg, &s_hs_secret),
                    "finished",
                    &[],
                    suite.hash_len,
                )
                .unwrap();
                let srv_verify_data = ring::hmac::sign(
                    &ring::hmac::Key::new(suite.hmac_alg, &fk),
                    &suite.digest(&transcript),
                )
                .as_ref()
                .to_vec();

                let mut fin = vec![HS_FINISHED, 0, 0, srv_verify_data.len() as u8];
                fin.extend_from_slice(&srv_verify_data);
                transcript.extend_from_slice(&fin);

                // 加密发送握手消息
                let mut hs_content = Vec::new();
                hs_content.extend_from_slice(&ee);
                hs_content.extend_from_slice(&cert_msg);
                hs_content.extend_from_slice(&cv);
                hs_content.extend_from_slice(&fin);
                hs_content.push(REC_HANDSHAKE);

                let mut enc_rec = vec![REC_APPDATA, 0x03, 0x03, 0, 0];
                let clen = hs_content.len() + 16;
                enc_rec[3] = (clen >> 8) as u8;
                enc_rec[4] = clen as u8;
                let mut sealed = BytesMut::from(hs_content.as_slice());
                s_hs_dir.seal(&enc_rec, &mut sealed).unwrap();
                enc_rec.extend_from_slice(&sealed);
                conn.write_all(&enc_rec).await.unwrap();

                // 6. 读客户端 Finished
                let mut c_hs_dir = traffic_direction(suite, &c_hs_secret).unwrap();
                let c_fin_frame = read_record(&mut conn, Some(&mut c_hs_dir)).await.unwrap();
                match c_fin_frame {
                    Frame::Data { inner, data } => {
                        assert_eq!(inner, REC_HANDSHAKE);
                        assert_eq!(data[0], HS_FINISHED);
                    }
                    _ => panic!("Expected client finished"),
                }

                // 7. 派生应用流量密钥
                let d2 = suite.derive_secret(&hs, "derived", &empty_hash).unwrap();
                let master = suite.extract(&d2, &zeros);
                let th_fin = suite.digest(&transcript);
                let s_ap_secret = suite
                    .derive_secret(&master, "s ap traffic", &th_fin)
                    .unwrap();
                let c_ap_secret = suite
                    .derive_secret(&master, "c ap traffic", &th_fin)
                    .unwrap();
                let mut s_ap_dir = traffic_direction(suite, &s_ap_secret).unwrap();
                let mut c_ap_dir = traffic_direction(suite, &c_ap_secret).unwrap();

                // 8. 双向数据收发
                let req_frame = read_record(&mut conn, Some(&mut c_ap_dir)).await.unwrap();
                let Frame::Data { inner, data } = req_frame else {
                    panic!("Expected app data")
                };
                assert_eq!(inner, REC_APPDATA);
                assert_eq!(&data, b"ping reality");

                let mut resp_content = b"pong reality".to_vec();
                resp_content.push(REC_APPDATA);
                let mut resp_rec = vec![REC_APPDATA, 0x03, 0x03, 0, 0];
                let clen = resp_content.len() + 16;
                resp_rec[3] = (clen >> 8) as u8;
                resp_rec[4] = clen as u8;
                let mut sealed = BytesMut::from(resp_content.as_slice());
                s_ap_dir.seal(&resp_rec, &mut sealed).unwrap();
                resp_rec.extend_from_slice(&sealed);
                conn.write_all(&resp_rec).await.unwrap();
                conn.flush().await.unwrap();
            });

            // 客户端连接并验证
            let client_tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            let reality_client_cfg = crate::RealityConfig {
                public_key: *srv_pub.as_bytes(),
                short_id,
                spider_x: Some("/apple".into()),
                support_x25519mlkem768: false,
            };

            // 注意：skip_cert_verify 为 false，断言系统 WebPKI 被 REALITY 机制成功绕过并完成强认证
            let mut client_stream = utls_connect(
                client_tcp,
                "www.apple.com",
                &UtlsConfig {
                    server_name: Some("www.apple.com".into()),
                    alpn: Vec::new(),
                    skip_cert_verify: false,
                    reality: Some(reality_client_cfg),
                },
            )
            .await
            .unwrap();

            client_stream.write_all(b"ping reality").await.unwrap();
            client_stream.flush().await.unwrap();
            let mut buf = [0u8; 12];
            client_stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong reality");

            srv_task.await.unwrap();

            // 2. 篡改证书签名测试：客户端必须立即识别并阻断连接
            let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port2 = listener2.local_addr().unwrap().port();

            let srv_task2 = tokio::spawn(async move {
                let (mut conn, _) = listener2.accept().await.unwrap();
                let srv_static_pri = x25519_dalek::StaticSecret::from(srv_pri_bytes);

                let (_, _, ch_body) = read_record_raw(&mut conn).await.unwrap();
                let mut transcript = ch_body.clone();
                let rnd = ch_body[6..38].to_vec();
                let sid = ch_body[39..71].to_vec();

                let mut c = Cursor::new(&ch_body[71..]);
                let suites_len = c.u16().unwrap() as usize;
                c.take(suites_len).unwrap();
                c.take(2).unwrap();
                let ext_len = c.u16().unwrap() as usize;
                let exts = c.take(ext_len).unwrap();

                let mut e = Cursor::new(exts);
                let mut client_share = None;
                while !e.done() {
                    let ty = e.u16().unwrap();
                    let l = e.u16().unwrap() as usize;
                    let val = e.take(l).unwrap();
                    if ty == 51 {
                        let mut ks = Cursor::new(val);
                        let _ = ks.u16().unwrap();
                        let group = ks.u16().unwrap();
                        let plen = ks.u16().unwrap() as usize;
                        let key = ks.take(plen).unwrap();
                        if group == 0x001d {
                            client_share = Some(key.to_vec());
                        }
                    }
                }
                let client_share = client_share.unwrap();
                let client_pub = x25519_dalek::PublicKey::from(
                    <[u8; 32]>::try_from(client_share.as_slice()).unwrap(),
                );

                let auth_secret = srv_static_pri.diffie_hellman(&client_pub);
                let prk = hkdf_extract(&rnd[0..20], auth_secret.as_bytes()).unwrap();
                let aead_key = hkdf_expand_raw(&prk, b"REALITY", 32).unwrap();

                let mut srv_eph_bytes = [0u8; 32];
                vp_common::rand_bytes(&mut srv_eph_bytes);
                let srv_eph_pri = x25519_dalek::StaticSecret::from(srv_eph_bytes);
                let srv_eph_pub = x25519_dalek::PublicKey::from(&srv_eph_pri);
                let tls_shared = srv_eph_pri.diffie_hellman(&client_pub);

                let mut sh_body = Vec::new();
                sh_body.push(0x02);
                sh_body.extend_from_slice(&[0, 0, 0]);
                sh_body.extend_from_slice(&[0x03, 0x03]);
                let mut srv_rnd = [0u8; 32];
                vp_common::rand_bytes(&mut srv_rnd);
                sh_body.extend_from_slice(&srv_rnd);
                sh_body.push(sid.len() as u8);
                sh_body.extend_from_slice(&sid);
                sh_body.extend_from_slice(&[0x13, 0x02]);
                sh_body.extend_from_slice(&[0x01, 0x00]);

                let mut sh_exts = Vec::new();
                ext(&mut sh_exts, 43, &[0x03, 0x04]);
                let mut ks_val = Vec::new();
                ks_val.extend_from_slice(&[0x00, 0x1d]);
                ks_val.extend_from_slice(&32u16.to_be_bytes());
                ks_val.extend_from_slice(srv_eph_pub.as_bytes());
                ext(&mut sh_exts, 51, &ks_val);

                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_len = sh_body.len() - 4;
                sh_body[1] = (sh_len >> 16) as u8;
                sh_body[2] = (sh_len >> 8) as u8;
                sh_body[3] = sh_len as u8;

                let mut sh_rec = Vec::new();
                sh_rec.extend_from_slice(&[REC_HANDSHAKE, 0x03, 0x03]);
                sh_rec.extend_from_slice(&(sh_body.len() as u16).to_be_bytes());
                sh_rec.extend_from_slice(&sh_body);
                conn.write_all(&sh_rec).await.unwrap();

                transcript.extend_from_slice(&sh_body);

                let suite = suite_def(0x1302).unwrap();
                let zeros = vec![0u8; suite.hash_len];
                let early = suite.extract(&zeros, &zeros);
                let empty_hash = suite.digest(&[]);
                let d1 = suite.derive_secret(&early, "derived", &empty_hash).unwrap();
                let hs = suite.extract(&d1, tls_shared.as_bytes());
                let th_sh = suite.digest(&transcript);
                let s_hs_secret = suite.derive_secret(&hs, "s hs traffic", &th_sh).unwrap();
                let mut s_hs_dir = traffic_direction(suite, &s_hs_secret).unwrap();

                let ee = vec![HS_EE, 0, 0, 2, 0, 0];
                transcript.extend_from_slice(&ee);

                let rcgen_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
                let pkcs8 = rcgen_kp.serialize_der();
                let ed_pair = ring::signature::Ed25519KeyPair::from_pkcs8(&pkcs8).unwrap();
                let params =
                    rcgen::CertificateParams::new(vec!["www.apple.com".to_string()]).unwrap();
                let cert = params.self_signed(&rcgen_kp).unwrap();
                let mut cert_der = cert.der().to_vec();

                let cert_obj = CertificateDer::from(cert_der.clone());
                let ed_pub = extract_ed25519_pubkey(&cert_obj).unwrap();
                let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA512, &aead_key);
                let mut tampered_hmac = ring::hmac::sign(&hmac_key, &ed_pub).as_ref().to_vec();
                // 故意篡改 HMAC 签名字节
                tampered_hmac[0] ^= 0xff;

                let orig_sig = extract_cert_signature(&cert_obj).unwrap();
                let sig_pos = cert_der
                    .windows(64)
                    .rposition(|w| w == orig_sig.as_slice())
                    .unwrap();
                cert_der[sig_pos..sig_pos + 64].copy_from_slice(&tampered_hmac);

                let mut cert_msg = Vec::new();
                cert_msg.push(HS_CERT);
                cert_msg.extend_from_slice(&[0, 0, 0]);
                cert_msg.push(0);

                let mut cert_list = Vec::new();
                let clen = cert_der.len();
                cert_list.extend_from_slice(&[(clen >> 16) as u8, (clen >> 8) as u8, clen as u8]);
                cert_list.extend_from_slice(&cert_der);
                cert_list.extend_from_slice(&[0, 0]);

                let tlen = cert_list.len();
                cert_msg.extend_from_slice(&[(tlen >> 16) as u8, (tlen >> 8) as u8, tlen as u8]);
                cert_msg.extend_from_slice(&cert_list);

                let cmsg_len = cert_msg.len() - 4;
                cert_msg[1] = (cmsg_len >> 16) as u8;
                cert_msg[2] = (cmsg_len >> 8) as u8;
                cert_msg[3] = cmsg_len as u8;

                transcript.extend_from_slice(&cert_msg);

                let mut cv_msg = vec![0x20u8; 64];
                cv_msg.extend_from_slice(b"TLS 1.3, server CertificateVerify");
                cv_msg.push(0);
                cv_msg.extend_from_slice(&suite.digest(&transcript));
                let cv_sig = ed_pair.sign(&cv_msg);

                let mut cv = Vec::new();
                cv.push(HS_CERT_VERIFY);
                cv.extend_from_slice(&[0, 0, 0]);
                cv.extend_from_slice(&[0x08, 0x07]);
                cv.extend_from_slice(&(cv_sig.as_ref().len() as u16).to_be_bytes());
                cv.extend_from_slice(cv_sig.as_ref());

                let cv_len = cv.len() - 4;
                cv[1] = (cv_len >> 16) as u8;
                cv[2] = (cv_len >> 8) as u8;
                cv[3] = cv_len as u8;

                transcript.extend_from_slice(&cv);

                let fk = hkdf_expand_label(
                    &ring::hkdf::Prk::new_less_safe(suite.hkdf_alg, &s_hs_secret),
                    "finished",
                    &[],
                    suite.hash_len,
                )
                .unwrap();
                let srv_verify_data = ring::hmac::sign(
                    &ring::hmac::Key::new(suite.hmac_alg, &fk),
                    &suite.digest(&transcript),
                )
                .as_ref()
                .to_vec();

                let mut fin = vec![HS_FINISHED, 0, 0, srv_verify_data.len() as u8];
                fin.extend_from_slice(&srv_verify_data);

                let mut hs_content = Vec::new();
                hs_content.extend_from_slice(&ee);
                hs_content.extend_from_slice(&cert_msg);
                hs_content.extend_from_slice(&cv);
                hs_content.extend_from_slice(&fin);
                hs_content.push(REC_HANDSHAKE);

                let mut enc_rec = vec![REC_APPDATA, 0x03, 0x03, 0, 0];
                let clen = hs_content.len() + 16;
                enc_rec[3] = (clen >> 8) as u8;
                enc_rec[4] = clen as u8;
                let mut sealed = BytesMut::from(hs_content.as_slice());
                s_hs_dir.seal(&enc_rec, &mut sealed).unwrap();
                enc_rec.extend_from_slice(&sealed);
                let _ = conn.write_all(&enc_rec).await;
                let _ = conn.flush().await;
            });

            let client_tcp2 = tokio::net::TcpStream::connect(("127.0.0.1", port2))
                .await
                .unwrap();
            let reality_client_cfg = crate::RealityConfig {
                public_key: *srv_pub.as_bytes(),
                short_id,
                spider_x: None,
                support_x25519mlkem768: false,
            };

            let err = utls_connect(
                client_tcp2,
                "www.apple.com",
                &UtlsConfig {
                    server_name: Some("www.apple.com".into()),
                    alpn: Vec::new(),
                    skip_cert_verify: false,
                    reality: Some(reality_client_cfg),
                },
            )
            .await
            .err()
            .expect("篡改证书签名必须被客户端阻断拒绝");

            assert!(
                err.to_string().contains("HMAC-SHA512"),
                "错误信息应包含 HMAC-SHA512 失败: {err}"
            );
            srv_task2.await.unwrap();
        })
        .await
        .expect("e2e_reality_handshake_and_tamper_detection 超时（15s）");
    }

    #[tokio::test]
    async fn test_reality_rsa_certificate_fallback() {
        // 1. 验证针对标准非 Ed25519 证书（如 ECDSA P-256 证书），try_extract_ed25519_pubkey 正确识别为非 Ed25519 并返回 Ok(None)
        let cert = rcgen::generate_simple_self_signed(vec!["tesla.com".into()]).unwrap();
        let cert_der = cert.cert.der().to_vec();
        let cert_obj = CertificateDer::from(cert_der);
        let res = try_extract_ed25519_pubkey(&cert_obj).unwrap();
        assert_eq!(res, None, "非 Ed25519 证书公钥不应被当作 Ed25519 处理");

        // 2. 验证针对标准 Ed25519 证书，正确提取 32 字节公钥
        let ed_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let ed_params = rcgen::CertificateParams::new(vec!["tesla.com".to_string()]).unwrap();
        let ed_cert = ed_params.self_signed(&ed_kp).unwrap();
        let ed_der = ed_cert.der().to_vec();
        let ed_obj = CertificateDer::from(ed_der);
        let ed_pub = try_extract_ed25519_pubkey(&ed_obj).unwrap();
        assert!(ed_pub.is_some());
        assert_eq!(ed_pub.unwrap().len(), 32);

        // 3. 构造真实 270 字节 RSA-2048 SPKI 证书，验证绝不报错且正确返回 None 平滑回退 WebPKI
        let mut rsa_spki = Vec::new();
        rsa_spki.extend_from_slice(&[0x30, 0x82, 0x01, 0x22]); // SEQ len 290
        rsa_spki.extend_from_slice(&[
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00,
        ]); // rsaEncryption OID + NULL
        rsa_spki.extend_from_slice(&[0x03, 0x82, 0x01, 0x0f, 0x00]); // BIT STRING len 271, 0 unused bits
        rsa_spki.extend_from_slice(&[0xaa; 270]); // 270 字节 RSA 公钥 (模数与指数)

        let mut tbs = Vec::new();
        tbs.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]); // v3 (0xa0)
        tbs.extend_from_slice(&[0x02, 0x01, 0x01]); // serial (0x02)
        tbs.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]); // sig (0x30)
        tbs.extend_from_slice(&[0x30, 0x03, 0x31, 0x01, 0x00]); // issuer (0x30)
        tbs.extend_from_slice(&[0x30, 0x06, 0x17, 0x01, 0x00, 0x17, 0x01, 0x00]); // validity (0x30)
        tbs.extend_from_slice(&[0x30, 0x03, 0x31, 0x01, 0x00]); // subject (0x30)
        tbs.extend_from_slice(&rsa_spki); // count == 7: SPKI (0x30)

        let mut fake_cert = Vec::new();
        let total_inner = tbs.len() + 10;
        fake_cert.extend_from_slice(&[0x30, 0x82]);
        fake_cert.extend_from_slice(&[(total_inner >> 8) as u8, total_inner as u8]);
        fake_cert.extend_from_slice(&[0x30, 0x82]);
        fake_cert.extend_from_slice(&[(tbs.len() >> 8) as u8, tbs.len() as u8]);
        fake_cert.extend_from_slice(&tbs);
        fake_cert.extend_from_slice(&[0x30, 0x02, 0x05, 0x00]); // sig alg
        fake_cert.extend_from_slice(&[0x03, 0x02, 0x00, 0x00]); // sig

        let fake_cert_obj = CertificateDer::from(fake_cert);
        let rsa_res = try_extract_ed25519_pubkey(&fake_cert_obj).unwrap();
        assert_eq!(
            rsa_res, None,
            "270 字节 RSA SPKI 绝不能报错，必须平滑返回 None 回退 WebPKI"
        );
    }

    #[test]
    fn reality_mlkem768_client_hello_and_decapsulate_roundtrip() {
        use ml_kem::kem::Decapsulate;
        use ml_kem::{EncodedSizeUser, KemCore, MlKem768};

        let mut srv_pri_bytes = [0u8; 32];
        vp_common::rand_bytes(&mut srv_pri_bytes);
        let srv_pri = x25519_dalek::StaticSecret::from(srv_pri_bytes);
        let srv_pub = x25519_dalek::PublicKey::from(&srv_pri);

        let short_id = [0x39, 0x85, 0xd9, 0xe8, 0x66, 0x18, 0x69, 0x7d];
        let reality_cfg = crate::RealityConfig {
            public_key: *srv_pub.as_bytes(),
            short_id,
            spider_x: None,
            support_x25519mlkem768: true,
        };

        let ch = build_ch("www.microsoft.com", &[], Some(&reality_cfg)).unwrap();
        let (dk, pq_priv) = ch
            .mlkem_kp
            .as_ref()
            .expect("support_x25519mlkem768 启用时必须生成 ML-KEM 密钥对");

        // 解析 ClientHello 扩展：验证 supported_groups 与 key_share 顺序及长度
        let body = &ch.record[5..];
        let mut c = Cursor::new(body);
        c.take(1 + 3 + 2).unwrap();
        let rnd = c.take(32).unwrap().to_vec();
        assert_eq!(c.u8().unwrap(), 32);
        let sid = c.take(32).unwrap().to_vec();
        let suites_len = c.u16().unwrap() as usize;
        c.take(suites_len).unwrap();
        c.take(2).unwrap();
        let ext_len = c.u16().unwrap() as usize;
        let exts = c.take(ext_len).unwrap();

        let mut groups = Vec::new();
        let mut key_shares: Vec<(u16, Vec<u8>)> = Vec::new();
        let mut e = Cursor::new(exts);
        while !e.done() {
            let ty = e.u16().unwrap();
            let l = e.u16().unwrap() as usize;
            let val = e.take(l).unwrap();
            if ty == 10 {
                let mut g = Cursor::new(val);
                let _ = g.u16().unwrap();
                while !g.done() {
                    groups.push(g.u16().unwrap());
                }
            } else if ty == 51 {
                let mut ks = Cursor::new(val);
                let _ = ks.u16().unwrap();
                while !ks.done() {
                    let grp = ks.u16().unwrap();
                    let klen = ks.u16().unwrap() as usize;
                    let key = ks.take(klen).unwrap().to_vec();
                    key_shares.push((grp, key));
                }
            }
        }

        assert_eq!(groups.first().copied(), Some(GROUP_X25519_MLKEM768));
        assert_eq!(key_shares.len(), 2);
        assert_eq!(key_shares[0].0, GROUP_X25519_MLKEM768);
        assert_eq!(key_shares[0].1.len(), MLKEM768_EK_LEN + 32);
        assert_eq!(key_shares[1].0, GROUP_X25519);
        assert_eq!(key_shares[1].1.len(), 32);

        // 验证服务端仍能通过 0x001d 份额完成 REALITY SessionId 解密认证
        let x_arr: [u8; 32] = key_shares[1].1.as_slice().try_into().unwrap();
        let auth_secret = srv_pri.diffie_hellman(&x25519_dalek::PublicKey::from(x_arr));
        let prk = hkdf_extract(&rnd[0..20], auth_secret.as_bytes()).unwrap();
        let aead_key: [u8; 32] = hkdf_expand_raw(&prk, b"REALITY", 32)
            .unwrap()
            .try_into()
            .unwrap();
        let mut zeroed_ch = body.to_vec();
        zeroed_ch[39..71].fill(0);
        let mut sid_buf = sid;
        let plain = aes_256_gcm_open(
            &aead_key,
            &rnd[20..32].try_into().unwrap(),
            &zeroed_ch,
            &mut sid_buf,
        )
        .unwrap();
        assert_eq!(&plain[8..16], &short_id);

        // 验证服务端封装 + 客户端解封装得到完全一致的 64 字节混合共享密钥
        let ek_bytes = ml_kem::Encoded::<<MlKem768 as KemCore>::EncapsulationKey>::try_from(
            &key_shares[0].1[..MLKEM768_EK_LEN],
        )
        .unwrap();
        let ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&ek_bytes);
        let mut enc_rng = [0u8; 32];
        vp_common::rand_bytes(&mut enc_rng);
        use ml_kem::EncapsulateDeterministic;
        let (ct, srv_pq_ss) = ek.encapsulate_deterministic(&enc_rng.into()).unwrap();

        let mut srv_ephem = [0u8; 32];
        vp_common::rand_bytes(&mut srv_ephem);
        let srv_x_pri = x25519_dalek::StaticSecret::from(srv_ephem);
        let srv_x_pub = x25519_dalek::PublicKey::from(&srv_x_pri);
        let cli_pq_x_arr: [u8; 32] = key_shares[0].1[MLKEM768_EK_LEN..].try_into().unwrap();
        let srv_x_ss = srv_x_pri.diffie_hellman(&x25519_dalek::PublicKey::from(cli_pq_x_arr));

        let mut srv_share = Vec::with_capacity(MLKEM768_CT_LEN + 32);
        srv_share.extend_from_slice(ct.as_slice());
        srv_share.extend_from_slice(srv_x_pub.as_bytes());
        assert_eq!(srv_share.len(), MLKEM768_CT_LEN + 32);

        let ct_dec =
            ml_kem::Ciphertext::<MlKem768>::try_from(&srv_share[..MLKEM768_CT_LEN]).unwrap();
        let cli_pq_ss = dk.decapsulate(&ct_dec).unwrap();
        let srv_x_arr: [u8; 32] = srv_share[MLKEM768_CT_LEN..].try_into().unwrap();
        let cli_x_ss = pq_priv.diffie_hellman(&x25519_dalek::PublicKey::from(srv_x_arr));

        assert_eq!(cli_pq_ss.as_slice(), srv_pq_ss.as_slice());
        assert_eq!(cli_x_ss.as_bytes(), srv_x_ss.as_bytes());
    }

    #[test]
    fn rsa_pss_cert_verify_uses_inner_rsa_pubkey() {
        use base64::Engine;
        // 仅含测试用自签名 RSA-2048 公钥证书与对应 RSA-PSS-SHA256 签名（无私钥）
        const CERT_B64: &str = "MIIDBjCCAb6gAwIBAgIISJ+kKjDQKzkwPQYJKoZIhvcNAQEKMDCgDTALBglghkgBZQMEAgGhGjAYBgkqhkiG9w0BAQgwCwYJYIZIAWUDBAIBogMCASAwEzERMA8GA1UEAxMIdGVzdC1yc2EwHhcNMjYxMjIxMTM0NzM4WhcNMjcwMTIxMTM0NzM4WjATMREwDwYDVQQDEwh0ZXN0LXJzYTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANAInSaqZKuVxA9uW4S6iTlpGoteUNh85Aa0xIvByTtfBvH9plLh/etHQeebJZMWwb0iXvDRCa95Iiq3tGri2xdpSKSy2LK2foCkQDMwZ9jHBX9uhsk4wF6tJ0XnTevI3QqYBTTrM2TiwDyH9gIzJNo1+w7CcyHYqLtFSFl1Rx4pG977ZbjuNjRvTKgFLE84Z8VfF4kPIzlEyTRWvvPhZTaBadyrUrkqeay0IDfd/d5PLQyNC3sgyxAw0ZdHr5nxn/ogdN67KxgN1AUZrdtAuH7ooAnpOzQE9upvGMzGuR9ZZQHrspia9Tul69/cxfWHT0Cg3WAB0u0r+eVy/Z3Y+UkCAwEAATA9BgkqhkiG9w0BAQowMKANMAsGCWCGSAFlAwQCAaEaMBgGCSqGSIb3DQEBCDALBglghkgBZQMEAgGiAwIBIAOCAQEAgMIIk6mqQpyWeXIVI3xwkuh+3N2pNtplvUeMrB8k1/t8Yz4vO0qIclmOcZqMrapRmHXmWfuEwLDBt/vlnbOADZ55/vatNXr4bdx9HxFMRsdZkEvN2ZRM5m0Jx5TVPhLB/z2G3PXUKLU5OJy0vHsd7Fqh459PM2VGaZaqrjl6STzOd6QuQTh5eKOTTlSmlBYQ0X14RXerKvMMRWatHL3Hq1NclGnmq4bn+HE5kWrQyz9fkDXzVCAK5fZXFsgs3wl//JLWGkLGc/cpckR9tBh2AUIhUPIzhVpI3MDnrBdPYENDIJcc+zCI5q5fpcSWECHgIQ+Lyc0h5s+2yTDHQ+YFbw==";
        const SIG_B64: &str = "OGCuJUzqNhF1UT2jh8eSVnL/Y7Cb3LNkMhfoqXQoKYkACUxsmbWV6J197vTsbEMRbhXZqUoktaRvg7nb7+ZrFvjQVb89krK8+wU7Oecej3xC+z48rc6jp00L1fLTYn7vHBXRu4UknrObVU0lnL+vEgbJfzhvPrTzXDlPdMulBw0mUk5ow93Fb21hwV0ho700guMsz+FW5c3lGcVT8RGGG4OAD71OB0dAqxQMeu0csOBA/VVk4l+4Rmj2KJ3oqLLApcdEL1jjQ0f+7lXPh039g4NGSv2MQRDlIE91PLNWV6VoF1G3wCtGErE3aTpInGlsjIYlCdGhoe7JPlJgBhUTpw==";

        let cert_der = base64::engine::general_purpose::STANDARD
            .decode(CERT_B64)
            .unwrap();
        let sig = base64::engine::general_purpose::STANDARD
            .decode(SIG_B64)
            .unwrap();
        let cert = CertificateDer::from(cert_der);

        verify_cert_verify(&cert, 0x0804, &sig, b"vproxy-rsa-pss-test")
            .expect("RSA-PSS-SHA256 应使用 BIT STRING 内的 RSAPublicKey 通过验签");
        assert!(
            verify_cert_verify(&cert, 0x0804, &sig, b"tampered-message").is_err(),
            "篡改消息后 RSA-PSS 验签必须拒绝"
        );
    }

    #[test]
    fn malformed_cert_der_returns_err_without_panic() {
        // 截断的 TBS 长度
        let trunc_tbs = CertificateDer::from(vec![0x30, 0x04, 0x30, 0x10, 0x02, 0x01]);
        assert!(verify_cert_verify(&trunc_tbs, 0x0804, &[0u8; 256], b"msg").is_err());

        // 空 BIT STRING（length = 0）在 SPKI 中，不应下溢或越界 panic
        let empty_bit_str_cert = CertificateDer::from(vec![
            0x30, 0x18, // Certificate SEQ
            0x30, 0x16, // TBSCertificate SEQ
            0x02, 0x01, 0x01, // serial
            0x30, 0x00, // sigAlg
            0x30, 0x00, // issuer
            0x30, 0x00, // validity
            0x30, 0x00, // subject
            0x30, 0x06, // SPKI SEQ
            0x30, 0x00, // alg SEQ
            0x03, 0x00, // empty BIT STRING (l2 = 0)
            0x30, 0x00, // outer extra padding
        ]);
        assert!(verify_cert_verify(&empty_bit_str_cert, 0x0804, &[0u8; 256], b"msg").is_err());
    }
}
