//! 入站公共分发：协议握手完成后，路由 → 出站连接 → 双向转发。

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, warn};

use vp_common::now_millis;
use vp_core::conn_table::ConnMeta;
use vp_core::inbound::InboundCtx;
use vp_core::outbound::Outbound;
use vp_core::session::Session;
use vp_core::sniff::PeekedStream;
use vp_core::stream::ProxyStream;
use vp_core::tunnel::{RelayHook, relay};

/// 出站连接失败时向客户端回写的错误（尽力而为）
pub enum ClientReply<'a> {
    /// socks5 错误码
    Socks5(u8),
    /// HTTP 状态行
    Http(&'a str),
    None,
}

/// 完成入站协议应答后调用：路由 + 建立出站 + 转发
pub async fn dispatch_stream(
    ctx: &InboundCtx,
    mut sess: Session,
    mut client: Box<dyn ProxyStream>,
    reply: ClientReply<'_>,
) {
    // 连接资源预算（审计报告任务2）：超限快速拒绝，额度由 RAII 贯穿连接生命周期
    let _conn_permit = match ctx.stats.conn_budget.try_acquire(&sess.inbound) {
        Some(p) => p,
        None => {
            warn!("[TCP] {} 入站 {} 连接数超限，拒绝", sess.dst, sess.inbound);
            match reply {
                ClientReply::Socks5(_) => {
                    let _ = client
                        .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                }
                ClientReply::Http(_) => {
                    let _ = client
                        .write_all(b"HTTP/1.1 503 Too Many Connections\r\n\r\n")
                        .await;
                }
                ClientReply::None => {}
            }
            return;
        }
    };

    // UDP over TCP（UoT）：魔法地址目标交由 UoT 中继处理（每个数据报目标按路由选出站）
    if crate::uot::is_magic(&sess.dst) {
        let _ = crate::uot::serve_client(crate::uot::UdpEgress::Route(ctx), sess, client).await;
        return;
    }

    // 进程归属（仅在路由规则显式包含进程规则时才触发查询，避免无谓的系统级全盘与 TCP 表扫描消耗）：
    if sess.process.is_none() && ctx.router.needs_process() {
        if let Some(src) = sess.src {
            let p = tokio::task::spawn_blocking(move || vp_rule::process::find_process_name(src))
                .await
                .ok()
                .flatten();
            if let Some(p) = p {
                sess.process = Some(Arc::from(p));
            }
        }
    }

    // 1. Fake-IP 自动反查还原：若目标 IP 落在全局 Fake-IP 池（透明网关 redir/tproxy 或 socks5/http），
    // 立即还原为真实域名，确保非 80/443 端口（SSH、游戏、自定义端口）也能拿到真实域名分流与拨号
    if let vp_common::Host::Ip(ip) = sess.dst.host {
        if let Some(domain) = vp_dns::reverse_fake_ip(ip) {
            debug!("dispatch: Fake-IP 反查还原 {} -> {}", ip, domain);
            sess.dst.host = vp_common::Host::Domain(domain);
        }
    }

    // 2. 协议嗅探优化：若目标仍为纯 IP 且客户端先发言，对常见 Web 端口窥探 TLS SNI / HTTP Host
    if matches!(sess.dst.host, vp_common::Host::Ip(_))
        && matches!(reply, ClientReply::None)
        && crate::sniff::is_sniffable_port(sess.dst.port)
    {
        // 每次连接都自己嗅探（共享 IP 上不能复用别的连接的域名），
        // 嗅不到时才用短缓存兜底。
        let vp_common::Host::Ip(dst_ip) = sess.dst.host else {
            unreachable!("外层 if 已保证 Ip 分支");
        };
        let (domain, from_cache, peeked) =
            vp_core::sniff::sniff_tcp_stream_cached(client, dst_ip, sess.dst.port).await;
        client = peeked;
        if let Some(domain) = domain {
            if from_cache {
                debug!("sniff: 缓存兜底 {} -> {}", sess.dst, domain);
            } else {
                debug!("sniff: 嗅探到真实域名 {} -> {}", sess.dst, domain);
            }
            sess.dst.host = vp_common::Host::Domain(domain);
        }
    }

    let res = ctx.router.pick(&sess).await;
    let outbound = res.outbound.clone();
    tracing::debug!(
        "dispatch_stream: picked outbound={} via={}",
        outbound.name(),
        res.via
    );

    let meta = ConnMeta {
        id: sess.id,
        inbound: sess.inbound.clone(),
        network: "tcp",
        host: sess.dst.host.to_string(),
        dst_port: sess.dst.port,
        src: sess.src.map(|s| s.to_string()),
        process: sess.process.clone(),
        user: None,
        rule: res
            .rule
            .as_ref()
            .map(|r| format!("{} => {}", r.rule, r.target)),
        chain: Some(if outbound.name() != res.via.as_ref() {
            Arc::from(format!("{} > {}", outbound.name(), res.via))
        } else {
            res.via.clone()
        }),
        start: now_millis(),
    };

    let rule_tag = res
        .rule
        .as_ref()
        .map(|r| r.rule.as_str())
        .unwrap_or("Match()");
    let chain_tag = if outbound.name() != res.via.as_ref() {
        format!("{}[{}]", res.via, outbound.name())
    } else {
        outbound.name().to_string()
    };
    let src_str = sess
        .src
        .map(|s| s.to_string())
        .unwrap_or_else(|| "-".into());
    tracing::info!(
        "[TCP] {} --> {} match {} using {}",
        src_str,
        sess.dst,
        rule_tag,
        chain_tag
    );

    // 直连快速超时探测：直连限时 2.5s，若遭遇 RST / 拒绝 / 超时，自适应重试代理策略组
    let connect_res = if outbound.name() == crate::consts::OUTBOUND_DIRECT {
        match tokio::time::timeout(
            std::time::Duration::from_millis(crate::consts::DIRECT_CONNECT_TIMEOUT_MS),
            outbound.connect_stream(&sess, &sess.dst),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => Err(vp_common::Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "DIRECT 直连超时 ({}ms)",
                    crate::consts::DIRECT_CONNECT_TIMEOUT_MS
                ),
            ))),
        }
    } else {
        outbound.connect_stream(&sess, &sess.dst).await
    };

    let (remote, effective_meta) = match connect_res {
        Ok(remote) => (remote, meta),
        Err(e) if outbound.name() == crate::consts::OUTBOUND_DIRECT => {
            if let Some(host_str) = sess.dst.host.as_domain() {
                vp_core::adaptive::record_block(host_str);
            }
            if let Some(fallback) = ctx.router.fallback_proxy_outbound() {
                tracing::warn!(
                    "[TCP] {} 直连受阻 ({e})，自适应透明重试代理 {} ...",
                    sess.dst,
                    fallback.name()
                );
                match fallback.connect_stream(&sess, &sess.dst).await {
                    Ok(rem) => {
                        tracing::info!(
                            "[TCP] {} 自适应重试代理 {} 成功！已加入临时代理表",
                            sess.dst,
                            fallback.name()
                        );
                        let mut new_meta = meta;
                        new_meta.chain = Some(Arc::from(format!("Adaptive > {}", fallback.name())));
                        (rem, new_meta)
                    }
                    Err(proxy_err) => {
                        warn!(
                            "[TCP] {} 自适应重试代理 {} 亦失败: {}",
                            sess.dst,
                            fallback.name(),
                            proxy_err
                        );
                        send_client_failure(&mut client, reply).await;
                        return;
                    }
                }
            } else {
                warn!("[TCP] {} 出站 DIRECT 失败且无可用代理: {}", sess.dst, e);
                send_client_failure(&mut client, reply).await;
                return;
            }
        }
        Err(e) => {
            if outbound.name() == "REJECT" {
                tracing::info!("[TCP] {} 出站 REJECT 阻断", sess.dst);
            } else {
                warn!("[TCP] {} 出站 {} 失败: {}", sess.dst, outbound.name(), e);
            }
            send_client_failure(&mut client, reply).await;
            return;
        }
    };

    // 成功应答
    match reply {
        ClientReply::Socks5(rep) => {
            let _ = client
                .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
        }
        ClientReply::Http(status) => {
            let _ = client
                .write_all(format!("HTTP/1.1 {status}\r\n\r\n").as_bytes())
                .await;
        }
        ClientReply::None => {}
    }
    let hook = RelayHook {
        table: Some(ctx.conns.clone()),
        meta: Some(effective_meta),
        stats: Some(ctx.stats.clone()),
        ..Default::default()
    };
    if outbound.name() != crate::consts::OUTBOUND_DIRECT && outbound.name() != "REJECT" {
        relay_with_first_flight_retry(outbound, &sess, client, remote, hook).await;
    } else {
        let _ = relay(client, remote, hook).await;
    }
}

/// 首段载荷是否属于可安全重放的幂等握手/只读请求（避免重放 POST/PUT/写操作）
fn is_idempotent_first_flight(buf: &[u8]) -> bool {
    // TLS Handshake 记录（0x16 0x03 ...，如 ClientHello）
    if buf.len() >= 3 && buf[0] == 0x16 && buf[1] == 0x03 {
        return true;
    }
    buf.starts_with(b"GET ") || buf.starts_with(b"HEAD ") || buf.starts_with(b"OPTIONS ")
}

/// 代理出站首包零字节断开保护：
/// 先短暂优先读取客户端首包以维持 VLESS + WS Early-Data 单包合并；当客户端发出可幂等重放的
/// 首段载荷（TLS ClientHello / GET|HEAD|OPTIONS）后，若远端尚未回传任何字节即出现 0 字节 EOF
/// 或重置，透明重连 1 次并重发已缓存的首段载荷后再进入常规双向转发。
async fn relay_with_first_flight_retry(
    outbound: Arc<dyn Outbound>,
    sess: &Session,
    mut client: Box<dyn ProxyStream>,
    mut remote: Box<dyn ProxyStream>,
    hook: RelayHook,
) {
    const FIRST_FLIGHT_WAIT: std::time::Duration = std::time::Duration::from_millis(120);
    const FIRST_FLIGHT_RETRY_CAP: usize = 64 * 1024;

    let mut cli_buf = vec![0u8; 16 * 1024];
    let mut srv_buf = vec![0u8; 16 * 1024];

    // 优先等待客户端首包（120ms 窗口），避免提前 poll remote.read() 迫使 VLESS/WS 拆散 Early-Data；
    // 超时（如服务端先发言协议 SSH/SMTP）直接退入常规双向转发。
    let mut first_tx: Vec<u8> = tokio::select! {
        biased;
        r_cli = client.read(&mut cli_buf) => {
            match r_cli {
                Ok(0) | Err(_) => {
                    let _ = relay(client, remote, hook).await;
                    return;
                }
                Ok(n) => cli_buf[..n].to_vec(),
            }
        }
        _ = tokio::time::sleep(FIRST_FLIGHT_WAIT) => {
            let _ = relay(client, remote, hook).await;
            return;
        }
    };

    if remote.write_all(&first_tx).await.is_err() || remote.flush().await.is_err() {
        if is_idempotent_first_flight(&first_tx) {
            debug!("[TCP] {} 首包写出即失败，透明重连 1 次", sess.dst);
            if let Ok(mut new_rem) = outbound.connect_stream(sess, &sess.dst).await {
                if new_rem.write_all(&first_tx).await.is_ok() && new_rem.flush().await.is_ok() {
                    let _ = relay(client, new_rem, hook).await;
                    return;
                }
            }
            warn!("[TCP] {} 首包透明重连仍失败", sess.dst);
        }
        let _ = client.shutdown().await;
        return;
    }

    if !is_idempotent_first_flight(&first_tx) {
        let _ = relay(client, remote, hook).await;
        return;
    }

    let mut client_eof = false;
    loop {
        tokio::select! {
            r_srv = remote.read(&mut srv_buf) => {
                match r_srv {
                    Ok(0) | Err(_) => {
                        debug!("[TCP] {} 代理首包零字节断开，透明重连重试 1 次", sess.dst);
                        if let Ok(mut new_rem) = outbound.connect_stream(sess, &sess.dst).await {
                            if new_rem.write_all(&first_tx).await.is_ok()
                                && new_rem.flush().await.is_ok()
                            {
                                // 若此前已见到 client_eof，交由 relay 中的 adaptive_copy 统一 shutdown 一次
                                let _ = relay(client, new_rem, hook).await;
                                return;
                            }
                        }
                        warn!("[TCP] {} 首包零字节断开重试失败", sess.dst);
                        let _ = client.shutdown().await;
                        return;
                    }
                    Ok(n) => {
                        let rem: Box<dyn ProxyStream> =
                            Box::new(PeekedStream::new(remote, srv_buf[..n].to_vec()));
                        let _ = relay(client, rem, hook).await;
                        return;
                    }
                }
            }
            r_cli = client.read(&mut cli_buf), if !client_eof => {
                match r_cli {
                    Ok(0) => {
                        // 不在此处提前 shutdown，避免进入 relay 后二次 shutdown 触发 H2 流错误
                        client_eof = true;
                    }
                    Ok(m) => {
                        if first_tx.len() + m <= FIRST_FLIGHT_RETRY_CAP {
                            first_tx.extend_from_slice(&cli_buf[..m]);
                            if remote.write_all(&cli_buf[..m]).await.is_err()
                                || remote.flush().await.is_err()
                            {
                                debug!("[TCP] {} 首包后续分片写出失败，透明重连重试 1 次", sess.dst);
                                if let Ok(mut new_rem) =
                                    outbound.connect_stream(sess, &sess.dst).await
                                {
                                    if new_rem.write_all(&first_tx).await.is_ok()
                                        && new_rem.flush().await.is_ok()
                                    {
                                        let _ = relay(client, new_rem, hook).await;
                                        return;
                                    }
                                }
                                warn!("[TCP] {} 首包分片重连重试失败", sess.dst);
                                let _ = client.shutdown().await;
                                return;
                            }
                        } else {
                            if remote.write_all(&cli_buf[..m]).await.is_err()
                                || remote.flush().await.is_err()
                            {
                                let _ = client.shutdown().await;
                                return;
                            }
                            let _ = relay(client, remote, hook).await;
                            return;
                        }
                    }
                    Err(_) => {
                        let _ = client.shutdown().await;
                        return;
                    }
                }
            }
        }
    }
}

async fn send_client_failure(client: &mut Box<dyn ProxyStream>, reply: ClientReply<'_>) {
    match reply {
        ClientReply::Socks5(_) => {
            let _ = client
                .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
        }
        ClientReply::Http(_) => {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
        ClientReply::None => {}
    }
    let _ = client.shutdown().await;
}
