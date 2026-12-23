//! 订阅与分享链接解析：vless:// / vmess:// / trojan:// / ss:// URI → 节点配置。
//!
//! 输出为 Clash 兼容 YAML 片段（proxies），供 `vpcore sub` 生成完整配置。

use std::collections::HashMap;

use vp_common::{Error, Result};

/// 解析后的节点（Clash YAML 片段序列化形式）
pub struct SubNode {
    pub fields: Vec<(String, String)>,
}

impl SubNode {
    pub fn name(&self) -> &str {
        self.fields
            .iter()
            .find(|(k, _)| k == "name")
            .map(|(_, v)| v.trim_matches('"'))
            .unwrap_or("")
    }

    pub fn to_yaml(&self) -> String {
        // 普通字段（跳过 __ws_* 内部标记）
        let lines: Vec<String> = self
            .fields
            .iter()
            .filter(|(k, _)| !k.starts_with("__"))
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        let mut out = String::from("  - ");
        out.push_str(&lines.join("\n    "));
        // plugin-opts 块（shadow-tls，若存在）
        if let Some((_, host)) = self.fields.iter().find(|(k, _)| k == "__stls_host") {
            let password = self
                .fields
                .iter()
                .find(|(k, _)| k == "__stls_password")
                .map(|(_, v)| v.as_str())
                .unwrap_or("\"\"");
            let port = self
                .fields
                .iter()
                .find(|(k, _)| k == "__stls_port")
                .map(|(_, v)| v.trim_matches('"'))
                .unwrap_or("");
            let port_line = if port.is_empty() {
                String::new()
            } else {
                format!(
                    "
      port: {port}"
                )
            };
            out.push_str(&format!(
                "
    plugin-opts:
      host: {host}
      password: {password}{port_line}
      version: 3"
            ));
        }
        // ws-opts 块（若存在）
        if let Some((_, path)) = self.fields.iter().find(|(k, _)| k == "__ws_path") {
            let host = self
                .fields
                .iter()
                .find(|(k, _)| k == "__ws_host")
                .map(|(_, v)| v.as_str())
                .unwrap_or("\"\"");
            out.push_str(&format!(
                "\n    ws-opts:\n      path: {path}\n      headers:\n        Host: {host}"
            ));
        }
        // xhttp-opts 块（若存在）
        if let Some((_, path)) = self.fields.iter().find(|(k, _)| k == "__xhttp_path") {
            out.push_str(&format!("\n    xhttp-opts:\n      path: {path}"));
            if let Some((_, mode)) = self.fields.iter().find(|(k, _)| k == "__xhttp_mode") {
                out.push_str(&format!("\n      mode: {mode}"));
            }
            if let Some((_, host)) = self.fields.iter().find(|(k, _)| k == "__xhttp_host") {
                out.push_str(&format!("\n      headers:\n        Host: {host}"));
            }
        }
        // reality-opts 块（若存在）
        if let Some((_, pbk)) = self.fields.iter().find(|(k, _)| k == "__reality_pbk") {
            out.push_str(&format!("\n    reality-opts:\n      public-key: {pbk}"));
            if let Some((_, sid)) = self.fields.iter().find(|(k, _)| k == "__reality_sid") {
                if !sid.is_empty() {
                    out.push_str(&format!("\n      short-id: {sid}"));
                }
            }
            if let Some((_, spx)) = self.fields.iter().find(|(k, _)| k == "__reality_spx") {
                if !spx.is_empty() {
                    out.push_str(&format!("\n      spider-x: {spx}"));
                }
            }
            if let Some((_, mlkem)) = self.fields.iter().find(|(k, _)| k == "__reality_mlkem") {
                if mlkem == "true" {
                    out.push_str("\n      support-x25519mlkem768: true");
                }
            }
        }
        // ech-opts 块（若存在）：分享链接 `ech=<查询名>+<DoH URL>` 或节点自带 config
        if let Some((_, qname)) = self.fields.iter().find(|(k, _)| k == "__ech_qname") {
            out.push_str(&format!(
                "\n    ech-opts:\n      enable: true\n      query-server-name: {qname}"
            ));
            if let Some((_, doh)) = self.fields.iter().find(|(k, _)| k == "__ech_doh") {
                out.push_str(&format!("\n      doh: {doh}"));
            }
        }
        if let Some((_, cfg)) = self.fields.iter().find(|(k, _)| k == "__ech_cfg") {
            out.push_str(&format!(
                "\n    ech-opts:\n      enable: true\n      config: {cfg}"
            ));
        }
        out.push('\n');
        out
    }

    /// 将节点直转为强类型 IR OutboundSpec
    pub fn to_outbound_spec(&self) -> Result<vp_ir::OutboundSpec> {
        let yaml = format!("proxies:\n{}", self.to_yaml());
        let cfg = vp_config::parse(&yaml, vp_config::Format::Yaml)
            .map_err(|e| Error::Config(format!("订阅节点解析为 IR 失败: {e}")))?;
        let ir = cfg
            .into_ir()
            .map_err(|errs| Error::Config(errs.join("; ")))?;
        ir.outbounds
            .into_iter()
            .find(|o| o.name == self.name())
            .ok_or_else(|| Error::Config(format!("未找到节点 {}", self.name())))
    }
}

fn q(s: &str) -> String {
    serde_json::to_string(s).expect("string serialization is infallible")
}

/// 解析任意分享链接
pub fn parse_uri(line: &str) -> Result<SubNode> {
    let line = line.trim();
    if let Some(rest) = line.strip_prefix("vless://") {
        parse_vless(rest)
    } else if let Some(rest) = line.strip_prefix("vmess://") {
        parse_vmess(rest)
    } else if let Some(rest) = line.strip_prefix("trojan://") {
        parse_trojan(rest)
    } else if let Some(rest) = line.strip_prefix("ss://") {
        parse_ss(rest)
    } else if let Some(rest) = line.strip_prefix("anytls://") {
        parse_anytls(rest)
    } else if let Some(rest) = line.strip_prefix("ssh://") {
        parse_ssh(rest)
    } else if let Some(rest) = line.strip_prefix("brook://") {
        parse_brook(rest)
    } else if let Some(rest) = line.strip_prefix("mieru://") {
        parse_mieru(rest)
    } else if let Some(rest) = line.strip_prefix("snell://") {
        parse_snell(rest)
    } else if let Some(rest) = line.strip_prefix("ssr://") {
        parse_ssr(rest)
    } else if let Some(rest) = line.strip_prefix("hysteria://") {
        parse_hysteria1(rest)
    } else if let Some(rest) = line.strip_prefix("naive+https://") {
        parse_naive(rest, true)
    } else if let Some(rest) = line.strip_prefix("naive+http://") {
        parse_naive(rest, false)
    } else if let Some(rest) = line.strip_prefix("naive://") {
        parse_naive(rest, true)
    } else {
        Err(Error::Config(format!(
            "无法识别的分享链接: {}",
            &line[..line.len().min(32)]
        )))
    }
}

type UriParts = (String, String, String, HashMap<String, String>, String);

fn split_main(rest: &str) -> Result<UriParts> {
    // userinfo@host:port?params#name
    let (body, name) = match rest.split_once('#') {
        Some((b, n)) => (b, urldecode(n)),
        None => (rest, String::new()),
    };
    let (main, qs) = match body.split_once('?') {
        Some((m, q)) => (m, q),
        None => (body, ""),
    };
    let params: HashMap<String, String> = qs
        .split('&')
        .filter(|kv| !kv.is_empty())
        .filter_map(|kv| {
            kv.split_once('=')
                .map(|(k, v)| (k.to_string(), urldecode(v)))
        })
        .collect();
    let (userinfo, hostport) = main
        .rsplit_once('@')
        .ok_or(Error::Config("缺少 @".into()))?;
    let (host, port) = hostport
        .rsplit_once(':')
        .ok_or(Error::Config("缺少端口".into()))?;
    // 部分机场生成 host:443/?params 形态，端口后带路径斜杠——剥掉，否则
    // port="443/" 写进配置后加载必败（真实订阅实测炸出的兼容缺口）
    let port = port.trim_end_matches('/');
    if port.is_empty() {
        return Err(Error::Config("缺少端口".into()));
    }
    Ok((
        userinfo.to_string(),
        host.to_string(),
        port.to_string(),
        params,
        name,
    ))
}

fn parse_vless(rest: &str) -> Result<SubNode> {
    let (uuid, host, port, p, name) = split_main(rest)?;
    let network = p.get("type").cloned().unwrap_or_else(|| "tcp".into());
    let is_reality = p.get("security").map(|s| s == "reality").unwrap_or(false)
        || p.contains_key("pbk")
        || p.contains_key("publicKey");
    let tls = is_reality || p.get("security").map(|s| s != "none").unwrap_or(false);
    let mut f = vec![
        ("name".into(), q(&name)),
        ("type".into(), "vless".into()),
        ("server".into(), host),
        ("port".into(), port),
        ("uuid".into(), uuid),
        ("tls".into(), tls.to_string()),
    ];
    if let Some(flow) = p.get("flow") {
        if !flow.is_empty() {
            f.push(("flow".into(), flow.clone()));
        }
    }
    if let Some(sni) = p.get("sni").or_else(|| p.get("host")) {
        f.push(("servername".into(), sni.clone()));
    }
    if p.get("allowInsecure").map(|v| v == "1").unwrap_or(false) {
        f.push(("skip-cert-verify".into(), "true".into()));
    }
    if is_reality {
        push_reality_fields(&mut f, &p);
    }
    push_ech_fields(&mut f, &p);
    f.push(("network".into(), network.clone()));
    if network == "ws" {
        f.push(("ws-opts".into(), "{...}".into())); // 占位，由下方特化输出
        return finish_ws(f, &p);
    }
    if network == "grpc" {
        let svc = p.get("serviceName").cloned().unwrap_or_default();
        f.pop();
        f.push(("grpc-opts".into(), format!("{{grpc-service-name: {svc}}}")));
    }
    if network == "xhttp" || network == "splithttp" {
        push_xhttp_fields(
            &mut f,
            p.get("path").cloned().unwrap_or_else(|| "/".into()),
            p.get("host").cloned().unwrap_or_default(),
            p.get("mode").cloned().unwrap_or_default(),
        );
    }
    Ok(SubNode { fields: f })
}

/// `type=xhttp` 参数 → `__xhttp_*` 特殊字段（to_yaml 展开为 xhttp-opts 块）。
/// path/host/mode 分别来自链接 query（vless/trojan）或 vmess JSON 字段。
fn push_xhttp_fields(f: &mut Vec<(String, String)>, path: String, host: String, mode: String) {
    f.push(("__xhttp_path".into(), q(&path)));
    if !host.is_empty() {
        f.push(("__xhttp_host".into(), q(&host)));
    }
    if !mode.is_empty() {
        f.push(("__xhttp_mode".into(), q(&mode)));
    }
}

fn finish_ws(mut f: Vec<(String, String)>, p: &HashMap<String, String>) -> Result<SubNode> {
    // 把 ws-opts 占位替换成完整段（在 to_yaml 前处理）
    let path = p.get("path").cloned().unwrap_or_else(|| "/".into());
    let host = p.get("host").cloned().unwrap_or_default();
    // 移除占位，附加结构标记字段
    f.retain(|(k, _)| k != "ws-opts");
    // 用特殊字段承载（序列化时展开）
    f.push(("__ws_path".into(), q(&path)));
    f.push(("__ws_host".into(), q(&host)));
    Ok(SubNode { fields: f })
}

/// 分享链接 `ech=` 参数（Encrypted Client Hello）：
/// - `<HTTPS(type65) 查询名>+<DoH URL>`（Cloudflare 优选订阅常见形式，如
///   `cloudflare-ech.com+https://dns.alidns.com/dns-query`）；
/// - 可 base64 解码的裸 ECHConfigList；
/// - 仅查询名。
fn push_reality_fields(f: &mut Vec<(String, String)>, p: &HashMap<String, String>) {
    if let Some(pbk) = p.get("pbk").or_else(|| p.get("publicKey")) {
        f.push(("__reality_pbk".into(), q(pbk)));
    }
    if let Some(sid) = p.get("sid").or_else(|| p.get("shortId")) {
        f.push(("__reality_sid".into(), q(sid)));
    }
    if let Some(spx) = p.get("spx").or_else(|| p.get("spiderX")) {
        f.push(("__reality_spx".into(), q(spx)));
    }
    let mlkem_raw = p
        .get("support-x25519mlkem768")
        .or_else(|| p.get("support_x25519mlkem768"))
        .or_else(|| p.get("supportX25519Mlkem768"))
        .or_else(|| p.get("mlkem"))
        .map(|v| v.trim().to_ascii_lowercase());
    if matches!(mlkem_raw.as_deref(), Some("1" | "true" | "yes")) {
        f.push(("__reality_mlkem".into(), "true".into()));
    }
    let fp = p
        .get("fp")
        .or_else(|| p.get("fingerprint"))
        .cloned()
        .unwrap_or_else(|| "chrome".into());
    f.push(("client-fingerprint".into(), fp));
}

fn push_ech_fields(f: &mut Vec<(String, String)>, p: &HashMap<String, String>) {
    let Some(ech) = p
        .get("ech")
        .or_else(|| p.get("echConfig"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    if let Some((a, b)) = ech.split_once('+') {
        if b.contains("://") {
            if !a.trim().is_empty() {
                f.push(("__ech_qname".into(), q(a.trim())));
            }
            f.push(("__ech_doh".into(), q(b.trim())));
            return;
        }
    }
    if decode_base64_flexible(ech).is_some_and(|b| !b.is_empty() && b.starts_with(&[0xfe, 0x0d])) {
        // ECHConfigList 线格式以 0xfe0d 版本号开头，命中才当 config，避免误吞普通域名
        f.push(("__ech_cfg".into(), q(ech)));
    } else {
        f.push(("__ech_qname".into(), q(ech)));
    }
}

fn parse_vmess(rest: &str) -> Result<SubNode> {
    // vmess://base64(json)
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(rest.trim())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(rest.trim()))
        .map_err(|_| Error::Config("vmess base64 解码失败".into()))?;
    let j: serde_json::Value =
        serde_json::from_slice(&decoded).map_err(|e| Error::Config(format!("vmess json: {e}")))?;
    let get = |k: &str| j[k].as_str().unwrap_or("").to_string();
    let host = get("add");
    let port = j["port"]
        .as_u64()
        .unwrap_or_else(|| get("port").parse().unwrap_or(443));
    let mut f = vec![
        ("name".into(), q(&get("ps"))),
        ("type".into(), "vmess".into()),
        ("server".into(), host),
        ("port".into(), port.to_string()),
        ("uuid".into(), get("id")),
        ("alterId".into(), j["aid"].as_u64().unwrap_or(0).to_string()),
        (
            "cipher".into(),
            if get("scy").is_empty() {
                "auto".into()
            } else {
                get("scy")
            },
        ),
        (
            "tls".into(),
            get("tls").eq_ignore_ascii_case("tls").to_string(),
        ),
    ];
    let net = get("net");
    if !get("sni").is_empty() {
        f.push(("servername".into(), get("sni")));
    } else if !get("host").is_empty() && get("tls") == "tls" {
        f.push(("servername".into(), get("host")));
    }
    f.push(("network".into(), net.clone()));
    if net == "ws" {
        f.push(("__ws_path".into(), q(&get("path"))));
        f.push(("__ws_host".into(), q(&get("host"))));
    } else if net == "grpc" {
        f.push((
            "grpc-opts".into(),
            format!("{{grpc-service-name: {}}}", get("path")),
        ));
    } else if net == "xhttp" || net == "splithttp" {
        push_xhttp_fields(&mut f, get("path"), get("host"), get("mode"));
    }
    Ok(SubNode { fields: f })
}

fn parse_trojan(rest: &str) -> Result<SubNode> {
    let (password, host, port, p, name) = split_main(rest)?;
    let network = p.get("type").cloned().unwrap_or_else(|| "tcp".into());
    let is_reality = p.get("security").map(|s| s == "reality").unwrap_or(false)
        || p.contains_key("pbk")
        || p.contains_key("publicKey");
    let tls = is_reality || p.get("security").map(|s| s != "none").unwrap_or(true);
    let mut f = vec![
        ("name".into(), q(&name)),
        ("type".into(), "trojan".into()),
        ("server".into(), host),
        ("port".into(), port),
        ("password".into(), q(&password)),
        ("tls".into(), tls.to_string()),
    ];
    if let Some(sni) = p.get("sni").or_else(|| p.get("peer")) {
        f.push(("sni".into(), sni.clone()));
    }
    if p.get("allowInsecure").map(|v| v == "1").unwrap_or(false) {
        f.push(("skip-cert-verify".into(), "true".into()));
    }
    if is_reality {
        push_reality_fields(&mut f, &p);
    }
    push_ech_fields(&mut f, &p);
    f.push(("network".into(), network.clone()));
    if network == "ws" {
        f.push((
            "__ws_path".into(),
            q(&p.get("path").cloned().unwrap_or_else(|| "/".into())),
        ));
        f.push((
            "__ws_host".into(),
            q(&p.get("host").cloned().unwrap_or_default()),
        ));
    }
    if network == "xhttp" || network == "splithttp" {
        push_xhttp_fields(
            &mut f,
            p.get("path").cloned().unwrap_or_else(|| "/".into()),
            p.get("host").cloned().unwrap_or_default(),
            p.get("mode").cloned().unwrap_or_default(),
        );
    }
    Ok(SubNode { fields: f })
}

fn parse_ssh(rest: &str) -> Result<SubNode> {
    // ssh://user[:pass]@host:port#name
    let (userinfo, host, port, _p, name) = split_main(rest)?;
    let (username, password) = match userinfo.split_once(':') {
        Some((u, p)) => (u.to_string(), Some(p.to_string())),
        None => (userinfo, None),
    };
    let mut f = vec![
        ("name".into(), q(&name)),
        ("type".into(), "ssh".into()),
        ("server".into(), host),
        ("port".into(), port),
        ("username".into(), q(&username)),
    ];
    if let Some(pw) = password {
        f.push(("password".into(), q(&pw)));
    }
    Ok(SubNode { fields: f })
}

fn parse_anytls(rest: &str) -> Result<SubNode> {
    // anytls://password@host:port?sni=x&insecure=1&udp=1&fp=chrome&security=reality&pbk=...#name
    let (password, host, port, p, name) = split_main(rest)?;
    let is_reality = p.get("security").map(|s| s == "reality").unwrap_or(false)
        || p.contains_key("pbk")
        || p.contains_key("publicKey");
    let mut f = vec![
        ("name".into(), q(&name)),
        ("type".into(), "anytls".into()),
        ("server".into(), host),
        ("port".into(), port),
        ("password".into(), q(&password)),
    ];
    if let Some(sni) = p.get("sni").or_else(|| p.get("peer")) {
        f.push(("sni".into(), sni.clone()));
    }
    let insecure = p
        .get("insecure")
        .or_else(|| p.get("allowInsecure"))
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if insecure {
        f.push(("skip-cert-verify".into(), "true".into()));
    }
    if p.get("udp")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        f.push(("udp".into(), "true".into()));
    }
    if is_reality {
        push_reality_fields(&mut f, &p);
    } else if let Some(fp) = p.get("fp").or_else(|| p.get("client-fingerprint")) {
        f.push(("client-fingerprint".into(), q(fp)));
    }
    Ok(SubNode { fields: f })
}

fn parse_brook(rest: &str) -> Result<SubNode> {
    // 两种形式：
    // 1. 官方 BrookLink：brook://server?server=host:port&password=xxx&udpovertcp=true
    // 2. 常见订阅转换：brook://password@host:port?udp=1#name
    let has_at = rest.split(['?', '#']).next().unwrap_or(rest).contains('@');
    if !has_at {
        // 官方形式
        let (body, name) = match rest.split_once('#') {
            Some((b, n)) => (b, urldecode(n)),
            None => (rest, String::new()),
        };
        let (_kind, qs) = body.split_once('?').unwrap_or((body, ""));
        let p: HashMap<String, String> = qs
            .split('&')
            .filter_map(|kv| {
                kv.split_once('=')
                    .map(|(k, v)| (k.to_string(), urldecode(v)))
            })
            .collect();
        let server = p
            .get("server")
            .ok_or(Error::Config("brook 链接缺少 server 参数".into()))?;
        let password = p
            .get("password")
            .ok_or(Error::Config("brook 链接缺少 password 参数".into()))?;
        let (host, port) = server
            .rsplit_once(':')
            .ok_or(Error::Config("brook server 缺少端口".into()))?;
        let udp = p
            .get("udpovertcp")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let mut f = vec![
            ("name".into(), q(&name)),
            ("type".into(), "brook".into()),
            ("server".into(), host.to_string()),
            ("port".into(), port.to_string()),
            ("password".into(), q(password)),
        ];
        if udp {
            f.push(("udp".into(), "true".into()));
        }
        return Ok(SubNode { fields: f });
    }
    // password@host:port 形式
    let (password, host, port, p, name) = split_main(rest)?;
    let udp = p
        .get("udp")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut f = vec![
        ("name".into(), q(&name)),
        ("type".into(), "brook".into()),
        ("server".into(), host),
        ("port".into(), port),
        ("password".into(), q(&password)),
    ];
    if udp {
        f.push(("udp".into(), "true".into()));
    }
    Ok(SubNode { fields: f })
}

fn parse_mieru(rest: &str) -> Result<SubNode> {
    // mieru://username:password@host:port?transport=tcp#name
    let (userinfo, host, port, p, name) = split_main(rest)?;
    let (username, password) = userinfo
        .split_once(':')
        .ok_or(Error::Config("mieru 链接缺少 username:password".into()))?;
    let transport = p.get("transport").cloned().unwrap_or_else(|| "tcp".into());
    if transport != "tcp" {
        return Err(Error::Config("mieru 仅支持 tcp 传输".into()));
    }
    Ok(SubNode {
        fields: vec![
            ("name".into(), q(&name)),
            ("type".into(), "mieru".into()),
            ("server".into(), host),
            ("port".into(), port),
            ("username".into(), q(&urldecode(username))),
            ("password".into(), q(&urldecode(password))),
        ],
    })
}

fn parse_hysteria1(rest: &str) -> Result<SubNode> {
    // hysteria://host:port?auth=xxx&auth64=<base64>&peer=sni&insecure=1
    //   &upmbps=50&downmbps=200&obfs=xplus&obfsParam=<base64 密码>#name
    let (host, port, p, name) = match rest.split_once('#') {
        Some((b, n)) => {
            let (h, pt, pp) = split_hostport_q(b)?;
            (h, pt, pp, urldecode(n))
        }
        None => {
            let (h, pt, pp) = split_hostport_q(rest)?;
            (h, pt, pp, String::new())
        }
    };
    let mut f = vec![
        ("name".into(), q(&name)),
        ("type".into(), "hysteria".into()),
        ("server".into(), host),
        ("port".into(), port),
    ];
    if let Some(a) = p.get("auth") {
        f.push(("auth".into(), q(a)));
    }
    if let Some(a) = p.get("auth64") {
        let decoded = decode_base64_flexible(a).unwrap_or_default();
        f.push(("auth".into(), q(&String::from_utf8_lossy(&decoded))));
        f.push(("auth-str".into(), "str".into()));
    }
    if let Some(v) = p.get("upmbps").or_else(|| p.get("up")) {
        f.push(("up".into(), v.clone()));
    }
    if let Some(v) = p.get("downmbps").or_else(|| p.get("down")) {
        f.push(("down".into(), v.clone()));
    }
    if let Some(v) = p.get("peer") {
        f.push(("sni".into(), q(v)));
    }
    if p.get("insecure")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        f.push(("skip-cert-verify".into(), "true".into()));
    }
    if let Some(proto) = p.get("protocol") {
        if !proto.is_empty() {
            f.push(("protocol".into(), q(proto)));
        }
    }
    // obfsParam = base64 编码或明文混淆密码；obfs=xplus 为类型标记，其余视为混淆密码
    if let Some(op) = p.get("obfsParam").filter(|s| !s.is_empty()) {
        let pw = decode_base64_flexible(op)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|| op.clone());
        f.push(("obfs-password".into(), q(&pw)));
    } else if let Some(ob) = p
        .get("obfs")
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("xplus"))
    {
        f.push(("obfs".into(), q(ob)));
    }
    if let Some(alpn) = p.get("alpn") {
        if !alpn.is_empty() && !alpn.eq_ignore_ascii_case("hysteria") {
            f.push(("alpn".into(), q(alpn)));
        }
    }
    Ok(SubNode { fields: f })
}

/// "host:port?query" -> (host, port, params)
fn split_hostport_q(
    s: &str,
) -> Result<(String, String, std::collections::HashMap<String, String>)> {
    let (main, qs) = match s.split_once('?') {
        Some((m, q)) => (m, q),
        None => (s, ""),
    };
    let params: std::collections::HashMap<String, String> = qs
        .split('&')
        .filter(|kv| !kv.is_empty())
        .filter_map(|kv| {
            kv.split_once('=')
                .map(|(k, v)| (k.to_string(), urldecode(v)))
        })
        .collect();
    let (host, port) = main
        .rsplit_once(':')
        .ok_or(Error::Config("hysteria: 缺少端口".into()))?;
    Ok((host.to_string(), port.to_string(), params))
}

fn parse_snell(rest: &str) -> Result<SubNode> {
    // snell://psk@host:port?version=4&obfs=http&host=bing.com&udp=1#name
    let (psk, host, port, p, name) = split_main(rest)?;
    let mut f = vec![
        ("name".into(), q(&name)),
        ("type".into(), "snell".into()),
        ("server".into(), host),
        ("port".into(), port),
        ("psk".into(), q(&psk)),
    ];
    let version = p
        .get("version")
        .or_else(|| p.get("v"))
        .cloned()
        .unwrap_or_else(|| "4".into());
    f.push(("version".into(), version));
    if let Some(obfs) = p.get("obfs").or_else(|| p.get("mode")) {
        f.push(("obfs".into(), q(obfs)));
    }
    if let Some(h) = p.get("host").or_else(|| p.get("obfs-host")) {
        f.push(("host".into(), q(h)));
    }
    if p.get("udp")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        f.push(("udp".into(), "true".into()));
    }
    Ok(SubNode { fields: f })
}

pub(crate) fn decode_base64_flexible(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let s = s.trim();
    if s.is_empty() {
        return Some(Vec::new());
    }
    // 先尝试直接解码（避免任何内存分配与字符串拷贝）
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s))
        .or_else(|_| {
            // 兼容可能混用了 URL_SAFE 符号但尾部未补齐 pad 的非标情况
            let clean = s.replace('-', "+").replace('_', "/");
            let pad = match clean.len() % 4 {
                2 => "==",
                3 => "=",
                _ => "",
            };
            let with_pad = format!("{clean}{pad}");
            base64::engine::general_purpose::STANDARD.decode(&with_pad)
        })
        .ok()
}

fn parse_ssr(rest: &str) -> Result<SubNode> {
    // ssr://base64(host:port:protocol:method:obfs:base64pass/?obfsparam=...&protoparam=...&remarks=...&group=...)
    let decoded_bytes = decode_base64_flexible(rest)
        .ok_or_else(|| Error::Config("ssr 链接 Base64 解码失败".into()))?;
    let decoded = String::from_utf8(decoded_bytes)
        .map_err(|e| Error::Config(format!("ssr 链接非 UTF-8: {e}")))?;

    let (main_part, query_part) = match decoded.split_once("/?") {
        Some((m, q)) => (m, Some(q)),
        None => (decoded.as_str(), None),
    };

    let parts: Vec<&str> = main_part.split(':').collect();
    if parts.len() < 6 {
        return Err(Error::Config("ssr 链接格式错误：字段不足 6 项".into()));
    }

    let base64pass = parts[parts.len() - 1];
    let obfs = parts[parts.len() - 2];
    let method = parts[parts.len() - 3];
    let protocol = parts[parts.len() - 4];
    let port = parts[parts.len() - 5];
    let host = parts[..parts.len() - 5].join(":");

    let password = decode_base64_flexible(base64pass)
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_else(|| base64pass.to_string());

    let mut params = HashMap::new();
    if let Some(q) = query_part {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                params.insert(k.to_ascii_lowercase(), v);
            }
        }
    }

    let name = params
        .get("remarks")
        .and_then(|r| decode_base64_flexible(r))
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("ssr-{}:{}", host, port));

    let obfs_param = params
        .get("obfsparam")
        .and_then(|r| decode_base64_flexible(r))
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| !s.is_empty());

    let proto_param = params
        .get("protoparam")
        .and_then(|r| decode_base64_flexible(r))
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| !s.is_empty());

    let mut f = vec![
        ("name".into(), q(&name)),
        ("type".into(), "ssr".into()),
        ("server".into(), host),
        ("port".into(), port.to_string()),
        ("password".into(), q(&password)),
        ("cipher".into(), method.to_string()),
        ("protocol".into(), protocol.to_string()),
        ("obfs".into(), obfs.to_string()),
    ];

    if let Some(op) = obfs_param {
        f.push(("obfs-param".into(), q(&op)));
    }
    if let Some(pp) = proto_param {
        f.push(("protocol-param".into(), q(&pp)));
    }
    if params.contains_key("udpport") || params.get("uot").map(|v| *v == "1").unwrap_or(false) {
        f.push(("udp".into(), "true".into()));
    }

    Ok(SubNode { fields: f })
}

fn parse_naive(rest: &str, default_tls: bool) -> Result<SubNode> {
    let (userinfo, host, port, p, name) = split_main(rest)?;
    let (username, password) = match userinfo.split_once(':') {
        Some((u, p)) => (u.to_string(), p.to_string()),
        None => (userinfo, String::new()),
    };
    let tls = p
        .get("tls")
        .map(|v| v != "0" && v != "false")
        .unwrap_or(default_tls);
    let sni = p
        .get("sni")
        .or_else(|| p.get("peer"))
        .or_else(|| p.get("servername"))
        .cloned();
    let insecure = p
        .get("insecure")
        .map(|v| v == "1" || v == "true")
        .or_else(|| p.get("allowInsecure").map(|v| v == "1" || v == "true"))
        .unwrap_or(false);
    let fp = p.get("fp").or_else(|| p.get("fingerprint")).cloned();
    let udp = p
        .get("udp")
        .map(|v| v == "1" || v == "true")
        .unwrap_or(false);

    let mut fields = vec![
        ("name".into(), q(&name)),
        ("type".into(), "naive".into()),
        ("server".into(), host),
        ("port".into(), port),
        ("username".into(), q(&username)),
        ("password".into(), q(&password)),
    ];
    if !tls {
        fields.push(("tls".into(), "false".into()));
    }
    if let Some(s) = sni {
        fields.push(("sni".into(), q(&s)));
    }
    if insecure {
        fields.push(("skip-cert-verify".into(), "true".into()));
    }
    if let Some(f) = fp {
        fields.push(("client-fingerprint".into(), q(&f)));
    }
    if udp {
        fields.push(("udp".into(), "true".into()));
    }
    Ok(SubNode { fields })
}

fn parse_ss(rest: &str) -> Result<SubNode> {
    // ss://base64(method:pass)@host:port#name 或 SIP002
    // 兼容直接调用（可能仍带 ss:// 前缀）
    let rest = rest.strip_prefix("ss://").unwrap_or(rest);
    let (body, name) = match rest.split_once('#') {
        Some((b, n)) => (b, urldecode(n)),
        None => (rest, String::new()),
    };
    let (main, qs) = body.split_once('?').unwrap_or((body, ""));
    let (encoded, hostport) = main
        .rsplit_once('@')
        .ok_or(Error::Config("ss 缺少 @".into()))?;
    // SIP002: plugin=shadow-tls;mode=v3;host=xx;password=yy（urlencoded）
    let mut stls: Option<Vec<(String, String)>> = None;
    for kv in qs.split('&') {
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        if urldecode(k) != "plugin" {
            continue;
        }
        let p = urldecode(v);
        let mut parts = p.split(';');
        let name = parts.next().unwrap_or_default().to_string();
        let opts: Vec<(String, String)> = parts
            .filter_map(|o| {
                o.split_once('=')
                    .map(|(a, b)| (a.to_string(), b.to_string()))
            })
            .collect();
        if name.contains("shadow-tls") {
            stls = Some(opts);
        }
    }
    use base64::Engine;
    let userinfo = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(encoded))
        .map_err(|_| Error::Config("ss userinfo base64".into()))?;
    let userinfo = String::from_utf8_lossy(&userinfo).to_string();
    let (method, password) = userinfo
        .split_once(':')
        .ok_or(Error::Config("ss userinfo 格式".into()))?;
    let (host, port) = hostport
        .rsplit_once(':')
        .ok_or(Error::Config("ss 缺端口".into()))?;
    let mut fields = vec![
        ("name".into(), q(&name)),
        ("type".into(), "ss".into()),
        ("server".into(), host.to_string()),
        ("port".into(), port.to_string()),
        ("cipher".into(), method.to_string()),
        ("password".into(), q(password)),
    ];
    if let Some(opts) = stls {
        let get = |k: &str| {
            opts.iter()
                .find(|(a, _)| a == k)
                .map(|(_, b)| b.clone())
                .unwrap_or_default()
        };
        fields.push(("plugin".into(), "shadow-tls".into()));
        fields.push(("__stls_host".into(), q(&get("host"))));
        fields.push(("__stls_password".into(), q(&get("password"))));
        fields.push(("__stls_port".into(), q(&get("port"))));
    }
    Ok(SubNode { fields })
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    if !bytes.iter().any(|&b| b == b'%' || b == b'+') {
        return s.to_string();
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h1), Some(h2)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((h1 << 4) | h2);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 订阅内容 → 节点列表（自动识别 base64 包装）
pub fn parse_subscription(text: &str) -> Vec<SubNode> {
    let body = text.trim();
    if body.is_empty() {
        return Vec::new();
    }
    // 尝试识别是否为明文链接或 base64
    let lines: Vec<String> = if body.contains("://") {
        body.lines().map(|l| l.trim().to_string()).collect()
    } else {
        match decode_base64_flexible(body) {
            Some(bytes) => {
                let s = String::from_utf8_lossy(&bytes);
                s.lines().map(|l| l.trim().to_string()).collect()
            }
            None => Vec::new(),
        }
    };
    let mut out = Vec::with_capacity(lines.len());
    let mut skipped = 0usize;
    for l in lines.into_iter().filter(|l| l.contains("://")) {
        match parse_uri(&l) {
            Ok(n) => {
                // 只保留本内核支持的传输（tcp/ws/grpc/xhttp）；无 network 字段的协议（ss/trojan/anytls）直接接受
                let net_ok = match n.fields.iter().find(|(k, _)| k == "network") {
                    None => true,
                    Some((_, v)) => {
                        matches!(
                            v.trim_matches('"'),
                            "tcp" | "ws" | "grpc" | "xhttp" | "splithttp"
                        )
                    }
                };
                if net_ok {
                    out.push(n);
                } else {
                    skipped += 1;
                }
            }
            Err(_) => skipped += 1,
        }
    }
    if skipped > 0 {
        tracing::debug!("订阅：跳过 {skipped} 个不支持的节点/传输");
    }
    out
}

/// 直接将订阅文本（Base64 或逐行 URI）转换为强类型 IR OutboundSpec 列表
pub fn parse_subscription_to_outbounds(text: &str) -> Vec<vp_ir::OutboundSpec> {
    let nodes = parse_subscription(text);
    if nodes.is_empty() {
        if let Ok(cfg) = vp_config::parse(text, vp_config::Format::Yaml) {
            if let Ok(ir) = cfg.into_ir() {
                return ir
                    .outbounds
                    .into_iter()
                    .filter(|o| o.name != "DIRECT" && o.name != "REJECT")
                    .collect();
            }
        }
        return Vec::new();
    }
    nodes
        .into_iter()
        .filter_map(|n| n.to_outbound_spec().ok())
        .collect()
}

/// 生成完整可运行配置
pub fn build_config(nodes: &[SubNode], port: u16) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "mixed-port: {port}\nmode: rule\nlog-level: info\n\nproxies:\n"
    ));
    for n in nodes {
        // ws-opts 展开已在 SubNode::to_yaml 内完成
        out.push_str(&n.to_yaml());
    }
    let names: Vec<String> = nodes.iter().map(|n| n.name().to_string()).collect();
    out.push_str("\nproxy-groups:\n");
    out.push_str("  - name: PROXY\n    type: select\n    proxies: [自动选择");
    for n in &names {
        out.push_str(&format!(", \"{}\"", n));
    }
    out.push_str("]\n");
    out.push_str("  - name: 自动选择\n    type: url-test\n    url: http://www.gstatic.com/generate_204\n    interval: 300\n    proxies: [");
    out.push_str(
        &names
            .iter()
            .map(|n| format!("\"{n}\""))
            .collect::<Vec<_>>()
            .join(", "),
    );
    out.push_str("]\n");
    out.push_str("\nrules:\n  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n  - MATCH,PROXY\n");
    out
}

#[derive(serde::Deserialize)]
struct ProviderContainer {
    proxies: Option<Vec<vp_config::ProxyCfg>>,
    payload: Option<Vec<vp_config::ProxyCfg>>,
}

/// 解析 proxy-provider 载荷（支持 Clash YAML proxies 段，或 Base64 / URI 列表）
pub fn parse_provider_proxies(
    text: &str,
    filter: Option<&str>,
) -> std::result::Result<Vec<vp_config::ProxyCfg>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(Vec::new());
    }

    // 1. 快速路径：直接尝试强类型反序列化带有 proxies/payload 的 YAML 对象或顶层数组
    let mut proxies: Vec<vp_config::ProxyCfg> =
        if let Ok(c) = serde_yaml::from_str::<ProviderContainer>(text) {
            c.proxies.or(c.payload).unwrap_or_default()
        } else {
            serde_yaml::from_str::<Vec<vp_config::ProxyCfg>>(text).unwrap_or_default()
        };

    // 容错兜底：若强类型直接反序列化因部分非标/未知字段报错，降级为逐项宽容解析
    if proxies.is_empty() {
        if let Ok(val) = serde_yaml::from_str::<serde_yaml::Value>(text) {
            if let Some(map) = val.as_mapping() {
                let list_val = map.get("proxies").or_else(|| map.get("payload"));
                if let Some(lv) = list_val {
                    if let Some(seq) = lv.as_sequence() {
                        for item in seq {
                            match serde_yaml::from_value::<vp_config::ProxyCfg>(item.clone()) {
                                Ok(p) => proxies.push(p),
                                Err(e) => tracing::warn!("proxy-provider 跳过无法识别的节点: {e}"),
                            }
                        }
                    }
                }
            } else if let Some(seq) = val.as_sequence() {
                for item in seq {
                    match serde_yaml::from_value::<vp_config::ProxyCfg>(item.clone()) {
                        Ok(p) => proxies.push(p),
                        Err(e) => tracing::warn!("proxy-provider 跳过无法识别的节点: {e}"),
                    }
                }
            }
        }
    }

    // 2. 如果 YAML 未解析出节点，尝试作为订阅节点链接（Base64 或 raw URI 列表）解析
    if proxies.is_empty() {
        let nodes = parse_subscription(text);
        if !nodes.is_empty() {
            let mut y = String::with_capacity(nodes.len() * 256);
            y.push_str("proxies:\n");
            for n in &nodes {
                y.push_str(&n.to_yaml());
                y.push('\n');
            }
            if let Ok(c) = serde_yaml::from_str::<ProviderContainer>(&y) {
                if let Some(list) = c.proxies {
                    proxies = list;
                }
            }
            if proxies.is_empty() {
                if let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(&y) {
                    if let Some(seq) = doc.get("proxies").and_then(|v| v.as_sequence()) {
                        for item in seq {
                            match serde_yaml::from_value::<vp_config::ProxyCfg>(item.clone()) {
                                Ok(p) => proxies.push(p),
                                Err(e) => tracing::warn!("订阅节点转换配置跳过: {e}"),
                            }
                        }
                    }
                }
            }
        }
    }

    if proxies.is_empty() {
        return Err("无法解析为 YAML 节点列表或订阅链接".into());
    }

    // 3. 正则过滤 (filter)
    if let Some(f) = filter {
        let trimmed = f.trim();
        if !trimmed.is_empty() {
            let re =
                regex::Regex::new(trimmed).map_err(|e| format!("无效的 filter 正则表达式: {e}"))?;
            proxies.retain(|p| re.is_match(&p.name));
        }
    }

    Ok(proxies)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hysteria1_uri() {
        let n = parse_uri(
            "hysteria://1.2.3.4:36712?auth=s3cret&peer=h.example.com&insecure=1&upmbps=50&downmbps=200&obfs=xplus&obfsParam=b2Jmc3Bhc3M=#HK-01",
        )
        .unwrap();
        assert_eq!(n.name(), "HK-01");
        let y = n.to_yaml();
        assert!(y.contains("type: hysteria"), "{y}");
        assert!(y.contains("auth: \"s3cret\""), "{y}");
        assert!(y.contains("up: 50"), "{y}");
        assert!(y.contains("down: 200"), "{y}");
        assert!(y.contains("sni: \"h.example.com\""), "{y}");
        assert!(y.contains("skip-cert-verify: true"), "{y}");
        assert!(y.contains("obfs-password: \"obfspass\""), "{y}");
        // 反序列化为 ProxyCfg 验证字段映射（to_yaml 自带列表标记，需补 proxies: 头）
        let full = format!(
            "proxies:
{y}"
        );
        let doc: serde_yaml::Value = serde_yaml::from_str(&full).unwrap();
        let cfg: vp_config::ProxyCfg = serde_yaml::from_value(
            doc.get("proxies").and_then(|v| v.as_sequence()).unwrap()[0].clone(),
        )
        .unwrap();
        match cfg.kind {
            vp_config::ProxyKind::Hysteria(h) => {
                assert_eq!(h.server, "1.2.3.4");
                assert_eq!(h.port, 36712);
                assert_eq!(h.auth.as_deref(), Some("s3cret"));
                assert_eq!(h.up, Some(50));
                assert_eq!(h.down, Some(200));
                assert_eq!(h.obfs_password.as_deref(), Some("obfspass"));
            }
            other => panic!("应为 hysteria 节点: {other:?}"),
        }
    }

    #[test]
    fn anytls_uri() {
        let n = parse_uri("anytls://pw123@a.com:8388?sni=a.com&insecure=1&udp=1&fp=chrome#at1")
            .unwrap();
        assert_eq!(n.name(), "at1");
        let y = n.to_yaml();
        assert!(y.contains("type: anytls"), "{y}");
        assert!(y.contains("password: \"pw123\""));
        assert!(y.contains("sni: a.com"));
        assert!(y.contains("skip-cert-verify: true"));
        assert!(y.contains("udp: true"));
        assert!(y.contains("client-fingerprint: \"chrome\""));
        // 订阅打包不被 network 过滤丢弃
        let nodes = parse_subscription("anytls://pw@a.com:443#n1");
        assert_eq!(nodes.len(), 1);
    }

    #[test]
    fn brook_uri() {
        // 常见形式：brook://password@host:port?udp=1#name
        let n = parse_uri("brook://pw123@b.com:9999?udp=1#bk1").unwrap();
        assert_eq!(n.name(), "bk1");
        let y = n.to_yaml();
        assert!(y.contains("type: brook"), "{y}");
        assert!(y.contains("password: \"pw123\""));
        assert!(y.contains("udp: true"));
        // 官方 BrookLink 形式：brook://server?server=host:port&password=xxx
        let n =
            parse_uri("brook://server?server=b.com%3A9999&password=pw456&udpovertcp=true").unwrap();
        let y = n.to_yaml();
        assert!(y.contains("server: b.com"), "{y}");
        assert!(y.contains("port: 9999"), "{y}");
        assert!(y.contains("password: \"pw456\""), "{y}");
        assert!(y.contains("udp: true"), "{y}");
        // 订阅打包
        let nodes = parse_subscription("brook://pw@b.com:443#n1");
        assert_eq!(nodes.len(), 1);
    }

    #[test]
    fn mieru_uri() {
        let n = parse_uri("mieru://alice:pw123@m.com:8964?transport=tcp#mu1").unwrap();
        assert_eq!(n.name(), "mu1");
        let y = n.to_yaml();
        assert!(y.contains("type: mieru"), "{y}");
        assert!(y.contains("username: \"alice\""), "{y}");
        assert!(y.contains(&format!("password: {}", q("pw123"))), "{y}");
        assert!(parse_uri("mieru://alice:pw@m.com:1?transport=udp#x").is_err());
        // 订阅打包
        let nodes = parse_subscription("mieru://alice:pw@m.com:443#n1");
        assert_eq!(nodes.len(), 1);
    }

    #[test]
    fn snell_uri() {
        let n = parse_uri("snell://psk123@s.com:8388?version=4&obfs=http&host=bing.com&udp=1#sn1")
            .unwrap();
        assert_eq!(n.name(), "sn1");
        let y = n.to_yaml();
        assert!(y.contains("type: snell"), "{y}");
        assert!(y.contains("psk: \"psk123\""), "{y}");
        assert!(y.contains("version: 4"), "{y}");
        assert!(y.contains("obfs: \"http\""), "{y}");
        assert!(y.contains("host: \"bing.com\""), "{y}");
        assert!(y.contains("udp: true"), "{y}");

        let nodes = parse_subscription("snell://psk@s.com:443#n1");
        assert_eq!(nodes.len(), 1);
    }

    #[test]
    fn ssr_uri() {
        let uri = "ssr://MTI3LjAuMC4xOjg4ODg6YXV0aF9hZXMxMjhfbWQ1OmFlcy0xMjgtY2ZiOmh0dHBfc2ltcGxlOmNHRnpjM2R2Y21ReE1qTT0vP29iZnNwYXJhbT1kM2QzTG1KcGJtY3VZMjl0JnJlbWFya3M9VTFOU0xVNXZaR1U9";
        let n = parse_uri(uri).unwrap();
        assert_eq!(n.name(), "SSR-Node");
        let y = n.to_yaml();
        assert!(y.contains("type: ssr"), "{y}");
        assert!(y.contains("server: 127.0.0.1"), "{y}");
        assert!(y.contains("port: 8888"), "{y}");
        assert!(y.contains("password: \"password123\""), "{y}");
        assert!(y.contains("cipher: aes-128-cfb"), "{y}");
        assert!(y.contains("protocol: auth_aes128_md5"), "{y}");
        assert!(y.contains("obfs: http_simple"), "{y}");
        assert!(y.contains("obfs-param: \"www.bing.com\""), "{y}");

        let nodes = parse_subscription(uri);
        assert_eq!(nodes.len(), 1);
    }

    #[test]
    fn vless_uri_ech_name_plus_doh() {
        // Cloudflare 优选 + ECH 的典型订阅行：ech=查询名+DoH URL
        let uri = "vless://dffc2650-0fc4-450e-8c0e-19de6d5345b1@www.visa.cn:443?security=tls&type=ws&ech=cloudflare-ech.com%2Bhttps%3A%2F%2Fdns.alidns.com%2Fdns-query&host=loukas.ccwu.cc&fp=chrome&sni=loukas.ccwu.cc&path=%2F&encryption=none&alpn=#visa";
        let n = parse_uri(uri).unwrap();
        let y = n.to_yaml();
        assert!(y.contains("type: vless"), "{y}");
        assert!(y.contains("servername: loukas.ccwu.cc"), "{y}");
        assert!(y.contains("ech-opts:"), "{y}");
        assert!(y.contains("enable: true"), "{y}");
        assert!(
            y.contains("query-server-name: \"cloudflare-ech.com\""),
            "{y}"
        );
        assert!(
            y.contains("doh: \"https://dns.alidns.com/dns-query\""),
            "{y}"
        );
        assert!(y.contains("Host: \"loukas.ccwu.cc\""), "{y}");
    }

    #[test]
    fn vless_uri_ech_bare_query_name() {
        let uri = "vless://11111111-2222-4333-8444-555555555555@cf.example.com:443?security=tls&type=tcp&ech=cloudflare-ech.com&sni=cf.example.com#t";
        let y = parse_uri(uri).unwrap().to_yaml();
        assert!(
            y.contains("query-server-name: \"cloudflare-ech.com\""),
            "{y}"
        );
        assert!(!y.contains("doh:"), "{y}");
    }

    #[test]
    fn naive_uri() {
        let n = parse_uri(
            "naive+https://bob:nvpw123@n.com:443?sni=n.com&insecure=1&udp=1&fp=chrome#nv1",
        )
        .unwrap();
        assert_eq!(n.name(), "nv1");
        let y = n.to_yaml();
        assert!(y.contains("type: naive"), "{y}");
        assert!(y.contains("username: \"bob\""), "{y}");
        assert!(y.contains("password: \"nvpw123\""), "{y}");
        assert!(y.contains("sni: \"n.com\""), "{y}");
        assert!(y.contains("skip-cert-verify: true"), "{y}");
        assert!(y.contains("udp: true"), "{y}");
        assert!(y.contains("client-fingerprint: \"chrome\""), "{y}");

        // naive+http://
        let n2 = parse_uri("naive+http://user:pass@127.0.0.1:8080#nv2").unwrap();
        assert_eq!(n2.name(), "nv2");
        let y2 = n2.to_yaml();
        assert!(y2.contains("tls: false"), "{y2}");

        // 订阅打包
        let nodes = parse_subscription("naive+https://u:p@n.com:443#n1");
        assert_eq!(nodes.len(), 1);
    }

    #[test]
    fn vless_uri() {
        let n = parse_uri("vless://uuid-123@1.2.3.4:443?security=tls&sni=ex.com&type=ws&path=%2Fabc%3Fed%3D2048&host=ex.com#%E9%A6%99%E6%B8%AF-01").unwrap();
        assert_eq!(n.name(), "香港-01");
        let y = n.to_yaml();
        assert!(y.contains("type: vless"));
        assert!(y.contains("tls: true"));
    }

    #[test]
    fn vless_uri_trailing_slash_port() {
        // 部分机场生成 host:443/?params 形态（端口后带斜杠）——
        // 此前 port="443/" 写进配置后加载必败（真实订阅实测炸出）
        let n =
            parse_uri("vless://uuid-123@1.2.3.4:443/?security=tls&sni=cdn.com#SLASH-01").unwrap();
        assert_eq!(n.name(), "SLASH-01");
        let spec = n.to_outbound_spec().unwrap();
        let vp_ir::outbound::OutboundKind::Vless { port, .. } = spec.kind else {
            panic!("应为 vless 节点");
        };
        assert_eq!(port, 443, "端口不得携带斜杠");
    }

    #[test]
    fn vless_xhttp_uri() {
        // Xray xhttp 分享链接：type=xhttp + path/host/mode query 参数
        let n = parse_uri(
            "vless://uuid-123@1.2.3.4:443?security=tls&sni=cdn.com&type=xhttp&path=%2Fxhttp-upload&host=cdn.com&mode=stream-up#XHTTP-01",
        )
        .unwrap();
        assert_eq!(n.name(), "XHTTP-01");
        let y = n.to_yaml();
        assert!(y.contains("network: xhttp"), "{y}");
        assert!(y.contains("xhttp-opts:"), "{y}");
        assert!(y.contains("path: \"/xhttp-upload\""), "{y}");
        assert!(y.contains("mode: \"stream-up\""), "{y}");
        assert!(y.contains("Host: \"cdn.com\""), "{y}");
        // 直转 IR 出站（含 xhttp 传输）
        let spec = n.to_outbound_spec().unwrap();
        let x = spec.transport.xhttp.as_ref().expect("IR xhttp spec");
        assert_eq!(x.path, "/xhttp-upload");
        assert_eq!(x.mode.as_deref(), Some("stream-up"));
    }

    #[test]
    fn vmess_xhttp_json() {
        use base64::Engine;
        let payload = serde_json::json!({
            "ps": "VM-XHTTP", "add": "5.6.7.8", "port": "443",
            "id": "11111111-2222-3333-4444-555555555555", "aid": "0",
            "net": "xhttp", "path": "/vm-xhttp", "host": "vm.com",
            "mode": "auto", "tls": "tls", "sni": "vm.com"
        });
        let uri = format!(
            "vmess://{}",
            base64::engine::general_purpose::STANDARD.encode(payload.to_string())
        );
        let n = parse_uri(&uri).unwrap();
        let y = n.to_yaml();
        assert!(y.contains("network: xhttp"), "{y}");
        assert!(y.contains("xhttp-opts:"), "{y}");
        assert!(y.contains("path: \"/vm-xhttp\""), "{y}");
    }

    #[test]
    fn trojan_and_ss() {
        let n = parse_uri("trojan://pw123@h.com:443?sni=h.com#t1").unwrap();
        assert_eq!(n.name(), "t1");
        assert!(n.to_yaml().contains("password: \"pw123\""));
        let s = parse_ss("ss://YWVzLTI1Ni1nY206cGFzcw@a.com:8388#s1").unwrap();
        assert!(s.to_yaml().contains("cipher: aes-256-gcm"));
    }

    #[test]
    fn ss_shadowtls_plugin() {
        // SIP002: plugin 参数 urlencoded，分号分隔
        let uri = "ss://YWVzLTI1Ni1nY206cGFzcw@a.com:8388?plugin=shadow-tls%3Bmode%3Dv3%3Bhost%3Dwww.apple.com%3Bpassword%3Dstls-pw#s1";
        let n = parse_uri(uri).unwrap();
        let y = n.to_yaml();
        assert!(y.contains("plugin: shadow-tls"), "{y}");
        assert!(y.contains("plugin-opts:"));
        assert!(y.contains("host: \"www.apple.com\""));
        assert!(y.contains("password: \"stls-pw\""));
        assert!(y.contains("version: 3"));
        // 无 plugin 的 ss 不应生成 plugin 段
        let plain = parse_ss("ss://YWVzLTI1Ni1nY206cGFzcw@a.com:8388#s2").unwrap();
        assert!(!plain.to_yaml().contains("plugin"));
    }

    #[test]
    fn vmess_uri() {
        use base64::Engine;
        let j = r#"{"v":"2","ps":"vm","add":"h.com","port":"443","id":"u1","aid":"0","scy":"auto","net":"ws","host":"h.com","path":"/w","tls":"tls","sni":"h.com"}"#;
        let enc = base64::engine::general_purpose::STANDARD.encode(j);
        let n = parse_uri(&format!("vmess://{enc}")).unwrap();
        assert_eq!(n.name(), "vm");
        assert!(n.to_yaml().contains("uuid: u1"));
    }

    #[test]
    fn vless_reality_uri() {
        let uri = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?security=reality&sni=www.apple.com&fp=chrome&pbk=1111222233334444555566667777888899990000111&sid=0123456789abcdef&spx=%2F#reality-node";
        let n = parse_uri(uri).unwrap();
        assert_eq!(n.name(), "reality-node");
        let y = n.to_yaml();
        assert!(y.contains("type: vless"), "{y}");
        assert!(y.contains("tls: true"), "{y}");
        assert!(y.contains("servername: www.apple.com"), "{y}");
        assert!(y.contains("client-fingerprint: chrome"), "{y}");
        assert!(y.contains("reality-opts:"), "{y}");
        assert!(
            y.contains("public-key: \"1111222233334444555566667777888899990000111\""),
            "{y}"
        );
        assert!(y.contains("short-id: \"0123456789abcdef\""), "{y}");
        assert!(y.contains("spider-x: \"/\""), "{y}");

        // 反序列化为 ProxyCfg 确认格式完全兼容
        let doc = format!("proxies:\n{y}");
        let mut map: std::collections::HashMap<String, Vec<vp_config::ProxyCfg>> =
            serde_yaml::from_str(&doc).unwrap();
        let cfg = map.remove("proxies").unwrap().pop().unwrap();
        match cfg.kind {
            vp_config::ProxyKind::Vless(v) => {
                let ro = v.reality_opts.unwrap();
                assert_eq!(ro.public_key, "1111222233334444555566667777888899990000111");
                assert_eq!(ro.short_id.as_deref(), Some("0123456789abcdef"));
                assert_eq!(ro.spider_x.as_deref(), Some("/"));
                assert!(!ro.support_x25519mlkem768);
            }
            _ => panic!("Expected VLESS kind"),
        }
    }

    #[test]
    fn vless_reality_uri_with_support_x25519mlkem768() {
        let uri = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=s0hXtCTBbjbGRrtgisq3riJfq43iWUvtVKKC4LfQdGg&sid=3985d9e86618697d&support-x25519mlkem768=1#mlkem-node";
        let n = parse_uri(uri).unwrap();
        let y = n.to_yaml();
        assert!(y.contains("support-x25519mlkem768: true"), "{y}");
        let doc = format!("proxies:\n{y}");
        let mut map: std::collections::HashMap<String, Vec<vp_config::ProxyCfg>> =
            serde_yaml::from_str(&doc).unwrap();
        let cfg = map.remove("proxies").unwrap().pop().unwrap();
        match cfg.kind {
            vp_config::ProxyKind::Vless(v) => {
                let ro = v.reality_opts.unwrap();
                assert!(ro.support_x25519mlkem768);
            }
            _ => panic!("Expected VLESS kind"),
        }
    }

    #[test]
    fn trojan_reality_uri() {
        let uri = "trojan://password123@1.2.3.4:443?security=reality&sni=www.apple.com&fp=chrome&pbk=aabbccdd11223344&sid=1234#tr-reality";
        let n = parse_uri(uri).unwrap();
        assert_eq!(n.name(), "tr-reality");
        let y = n.to_yaml();
        assert!(y.contains("type: trojan"), "{y}");
        assert!(y.contains("tls: true"), "{y}");
        assert!(y.contains("reality-opts:"), "{y}");
        assert!(y.contains("public-key: \"aabbccdd11223344\""), "{y}");
        assert!(y.contains("short-id: \"1234\""), "{y}");

        let doc = format!("proxies:\n{y}");
        let mut map: std::collections::HashMap<String, Vec<vp_config::ProxyCfg>> =
            serde_yaml::from_str(&doc).unwrap();
        let cfg = map.remove("proxies").unwrap().pop().unwrap();
        match cfg.kind {
            vp_config::ProxyKind::Trojan(t) => {
                let ro = t.reality_opts.unwrap();
                assert_eq!(ro.public_key, "aabbccdd11223344");
                assert_eq!(ro.short_id.as_deref(), Some("1234"));
            }
            _ => panic!("Expected Trojan kind"),
        }
    }

    #[test]
    fn anytls_reality_uri() {
        let uri = "anytls://password123@1.2.3.4:443?security=reality&sni=www.apple.com&fp=chrome&pbk=aabbccdd11223344&sid=1234&udp=1#at-reality";
        let n = parse_uri(uri).unwrap();
        assert_eq!(n.name(), "at-reality");
        let y = n.to_yaml();
        assert!(y.contains("type: anytls"), "{y}");
        assert!(y.contains("reality-opts:"), "{y}");
        assert!(y.contains("public-key: \"aabbccdd11223344\""), "{y}");
        assert!(y.contains("short-id: \"1234\""), "{y}");
        assert!(y.contains("udp: true"), "{y}");

        let doc = format!("proxies:\n{y}");
        let mut map: std::collections::HashMap<String, Vec<vp_config::ProxyCfg>> =
            serde_yaml::from_str(&doc).unwrap();
        let cfg = map.remove("proxies").unwrap().pop().unwrap();
        match cfg.kind {
            vp_config::ProxyKind::Anytls(a) => {
                let ro = a.reality_opts.unwrap();
                assert_eq!(ro.public_key, "aabbccdd11223344");
                assert_eq!(ro.short_id.as_deref(), Some("1234"));
            }
            _ => panic!("Expected Anytls kind"),
        }
    }

    #[test]
    fn mieru_encoded_credentials() {
        let n = parse_uri("mieru://alice:p%40ss%3A%22word@m.com:8964#encoded").unwrap();
        let yaml = format!("proxies:\n{}", n.to_yaml());
        let value: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(
            value["proxies"][0]["password"].as_str(),
            Some("p@ss:\"word")
        );
    }

    #[test]
    fn subscription_base64() {
        use base64::Engine;
        let raw = "trojan://pw@h.com:443#n1\nvless://u@h2.com:443#n2\n";
        let enc = base64::engine::general_purpose::STANDARD.encode(raw);
        let nodes = parse_subscription(&enc);
        assert_eq!(nodes.len(), 2);
    }

    #[test]
    fn build_config_yaml() {
        let nodes = parse_subscription("trojan://pw@h.com:443#n1");
        let cfg = build_config(&nodes, 7890);
        assert!(cfg.contains("mixed-port: 7890"));
        assert!(cfg.contains("MATCH,PROXY"));
    }

    #[test]
    fn two_nodes_layout() {
        let sub = "trojan://pw@h.com:443?sni=h.com&type=ws&path=/t#t1
vless://u@h2.com:443?security=tls&sni=h2.com&type=ws&path=/v&host=h2.com#v1";
        let nodes = parse_subscription(sub);
        assert_eq!(nodes.len(), 2);
        let cfg = build_config(&nodes, 7890);
        // 每个节点首行必须 2 空格缩进
        for line in cfg.lines() {
            if line.contains("- name:") {
                assert!(line.starts_with("  - name:"), "坏行: {line:?}");
            }
        }
        // 无 __ 残留
        assert!(!cfg.contains("__ws"));
        // 验证可被 serde_yaml 解析
        let v: serde_yaml::Value = serde_yaml::from_str(&cfg).unwrap();
        assert!(v.get("proxies").is_some());
    }

    #[test]
    fn proxy_provider_payload_parsing() {
        // 1. Clash YAML 格式 + filter 过滤
        let yaml = r#"
proxies:
  - name: "HK-01"
    type: ss
    server: 1.1.1.1
    port: 8388
    cipher: aes-128-gcm
    password: pw1
  - name: "US-01"
    type: ss
    server: 2.2.2.2
    port: 8388
    cipher: aes-128-gcm
    password: pw2
"#;
        let all = parse_provider_proxies(yaml, None).unwrap();
        assert_eq!(all.len(), 2);

        let filtered = parse_provider_proxies(yaml, Some("^HK")).unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].name, "HK-01");

        // 2. Base64 订阅链接格式
        use base64::Engine;
        let raw = "trojan://pw@h.com:443#JP-01\ntrojan://pw@h2.com:443#SG-01\n";
        let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
        let from_b64 = parse_provider_proxies(&b64, Some("SG")).unwrap();
        assert_eq!(from_b64.len(), 1);
        assert_eq!(from_b64[0].name, "SG-01");

        // 3. payload: 块格式与单节点容错测试
        let payload_yaml = r#"
payload:
  - name: "HK-Payload"
    type: ss
    server: 1.1.1.1
    port: 8388
    cipher: aes-128-gcm
    password: pw1
  - name: "Invalid-Node"
    type: unknown_bad_proto
    server: 2.2.2.2
  - name: "US-Payload"
    type: ss
    server: 3.3.3.3
    port: 8388
    cipher: aes-128-gcm
    password: pw3
"#;
        let from_payload = parse_provider_proxies(payload_yaml, None).unwrap();
        assert_eq!(from_payload.len(), 2);
        assert_eq!(from_payload[0].name, "HK-Payload");
        assert_eq!(from_payload[1].name, "US-Payload");
    }

    #[test]
    fn test_subscription_direct_to_ir_outbounds() {
        let sub = "trojan://pw@h.com:443?sni=h.com&type=ws&path=/t#t1\nvless://b831381d-6324-4d53-ad4f-8cda48b30811@h2.com:443?security=tls&sni=h2.com&type=ws&path=/v&host=h2.com#v1";
        let outbounds = parse_subscription_to_outbounds(sub);
        assert_eq!(outbounds.len(), 2);
        assert_eq!(outbounds[0].name, "t1");
        assert_eq!(outbounds[1].name, "v1");
        match &outbounds[0].kind {
            vp_ir::OutboundKind::Trojan { server, port, .. } => {
                assert_eq!(server, "h.com");
                assert_eq!(*port, 443);
            }
            other => panic!("expected trojan, got {other:?}"),
        }
        match &outbounds[1].kind {
            vp_ir::OutboundKind::Vless {
                server, port, uuid, ..
            } => {
                assert_eq!(server, "h2.com");
                assert_eq!(*port, 443);
                assert_eq!(uuid, "b831381d-6324-4d53-ad4f-8cda48b30811");
            }
            other => panic!("expected vless, got {other:?}"),
        }
    }
}
