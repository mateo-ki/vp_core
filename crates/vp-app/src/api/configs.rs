use serde_json::json;

use super::{ApiState, query_param, reply, reply_with_headers};

/// 热重载：重建出站/规则/DNS 并原子替换（失败保留旧配置）；
/// 返回需要重启内核才能生效的端口/监听类变更字段列表（空表示全部已热生效）。
pub(crate) async fn reload_into(
    st: &ApiState,
    path: Option<std::path::PathBuf>,
    text: &str,
    fmt: vp_config::Format,
    dir: std::path::PathBuf,
) -> std::result::Result<Vec<String>, String> {
    let target = crate::ReloadTarget {
        config_meta: &st.config_meta,
        tun_runtime: &st.tun_runtime,
        router: &st.router,
        stats: &st.stats,
        conns: &st.conns,
        dns_handle: &st.dns_handle,
        user_manager: &st.user_manager,
        restart_required_fields: &st.restart_required_fields,
        background_tasks: &st.background_tasks,
    };
    let restart_fields = crate::commit_reload(&target, path, text, fmt, dir)
        .await
        .map_err(|e| e.to_string())?;
    tracing::info!("API 热重载完成");
    Ok(restart_fields)
}

pub(crate) async fn handle_configs_get(
    stream: &mut tokio::net::TcpStream,
    st: &ApiState,
    router: &vp_router::Router,
) {
    let mut tun_st = st.tun_status.read().unwrap().clone();
    // 数据面真实健康状态（数据面异常退出后这里会立刻反映出来，而不是一直报 running）
    if let Some(rt) = st.tun_runtime.read().unwrap().as_ref() {
        if let Ok(health) = rt.health.lock() {
            tun_st.running = health.running && !rt.data_plane.is_finished();
            tun_st.error = health.error.clone();
            tun_st.failures = health.failures;
        }
    }
    let dns_st = st.dns_status.read().unwrap().clone();
    let restart_fields = st.restart_required_fields.read().unwrap().clone();
    // 轻量健康检查字段：宿主按需读取即可判断"内核活着但数据面已经不动了"，
    // 不需要持续探测，也不会因为单个测试网址不通就判定 VPN 失效。
    let last_forward_ms = st
        .stats
        .last_forward_ms
        .load(std::sync::atomic::Ordering::Relaxed);
    let idle_seconds = st.stats.idle_seconds();
    let active_connections = st.stats.snapshot().connections;
    let exit_outbound = router.effective_outbound_name();
    let tun_dns = tun_st.running && tun_st.dns_hijack;
    reply(
        stream,
        200,
        "OK",
        &json!({
            "mode": format!("{:?}", router.mode()).to_lowercase(),
            "tun": tun_st,
            "dns": dns_st,
            "tun_dns": tun_dns,
            "restart_required": !restart_fields.is_empty(),
            "restart_required_fields": restart_fields,
            "last_forward_ms": last_forward_ms,
            "idle_seconds": idle_seconds,
            "active_connections": active_connections,
            "exit_outbound": exit_outbound,
        }),
    )
    .await;
}

pub(crate) async fn handle_configs_patch(
    stream: &mut tokio::net::TcpStream,
    st: &ApiState,
    body_bytes: &[u8],
) {
    // 免停热切分流模式：PATCH /configs {"mode": "rule"|"global"|"direct"}
    let mut patched = false;
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body_bytes) {
        if let Some(mode_str) = val.get("mode").and_then(|v| v.as_str()) {
            let target_mode = match mode_str.to_ascii_lowercase().as_str() {
                "rule" => Some(vp_config::Mode::Rule),
                "global" => Some(vp_config::Mode::Global),
                "direct" => Some(vp_config::Mode::Direct),
                _ => None,
            };
            if let Some(new_mode) = target_mode {
                let cur_router = st.router.current();
                let new_router = cur_router.clone_with_mode(new_mode);
                st.router.swap(new_router);

                // 同步持久化至内存与磁盘 YAML 配置
                let cur_meta = st.config_meta.read().unwrap().clone();
                if let Some(mut meta) = cur_meta {
                    if let Some(ref path) = meta.path {
                        if let Ok(content) = tokio::fs::read_to_string(path).await {
                            if let Ok(re) = regex::Regex::new(r"(?m)^(\s*mode\s*:\s*).*$") {
                                let new_content = re
                                    .replace(&content, format!("${{1}}{mode_str}"))
                                    .to_string();
                                let _ = tokio::fs::write(path, &new_content).await;
                                meta.text = new_content;
                                *st.config_meta.write().unwrap() = Some(meta);
                            }
                        }
                    }
                }
                patched = true;
            }
        }
    }

    if patched {
        reply(stream, 204, "No Content", &json!({})).await;
    } else {
        reply(
            stream,
            400,
            "Bad Request",
            &json!({"message": "无效的配置 PATCH 请求体或不支持的模式"}),
        )
        .await;
    }
}

pub(crate) async fn handle_configs_put(
    stream: &mut tokio::net::TcpStream,
    st: &ApiState,
    query: &str,
    body_bytes: &[u8],
) {
    // 热重载：PUT /configs?path=... 或 JSON body {"path": "...", "payload": "..."} 或重新读取当前配置
    let mut target_path = query_param(query, "path");
    let mut inline_payload: Option<String> = None;
    if !body_bytes.is_empty() {
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body_bytes) {
            if target_path.is_none() {
                if let Some(p) = val.get("path").and_then(|v| v.as_str()) {
                    target_path = Some(p.to_string());
                }
            }
            if let Some(p) = val.get("payload").and_then(|v| v.as_str()) {
                if !p.trim().is_empty() {
                    inline_payload = Some(p.to_string());
                }
            }
        }
    }

    let is_ephemeral_staging = |p: &std::path::Path| -> bool {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(".switch-") || n.starts_with(".reload-"))
    };

    let cur_meta = st.config_meta.read().unwrap().clone();
    let reload_res: std::result::Result<Vec<String>, String> = if let Some(text) = inline_payload {
        let base_from_req = target_path.as_deref().map(std::path::PathBuf::from);
        let fmt = base_from_req
            .as_deref()
            .map(|p| vp_config::Format::from_path(&p.to_string_lossy()))
            .or_else(|| cur_meta.as_ref().map(|m| m.fmt))
            .unwrap_or(vp_config::Format::Yaml);
        let dir = base_from_req
            .as_deref()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .filter(|d| !d.as_os_str().is_empty())
            .or_else(|| cur_meta.as_ref().map(|m| m.base_dir.clone()))
            .unwrap_or_default();
        // 宿主机通过临时文件（.switch-*.yaml / .reload-*.yaml）热切配置后随即 rename 覆盖主配置，
        // 若把 config_meta.path 替换成临时文件路径，紧随其后的文件变更监控会因读不到临时文件而报 os error 2。
        let persisted_path = match base_from_req {
            Some(p) if !is_ephemeral_staging(&p) => Some(p),
            _ => cur_meta.as_ref().and_then(|m| m.path.clone()),
        };
        reload_into(st, persisted_path, &text, fmt, dir).await
    } else if let Some(p) = target_path {
        let base = std::path::PathBuf::from(&p);
        match tokio::fs::read_to_string(&base).await {
            Ok(t) => {
                let fmt = vp_config::Format::from_path(&p);
                let dir = base.parent().map(|d| d.to_path_buf()).unwrap_or_default();
                let persisted_path = if is_ephemeral_staging(&base) {
                    cur_meta.as_ref().and_then(|m| m.path.clone())
                } else {
                    Some(base)
                };
                reload_into(st, persisted_path, &t, fmt, dir).await
            }
            Err(e) => {
                tracing::warn!("读取路径 {p:?} 失败: {e}");
                Err(format!("读取失败: {e}"))
            }
        }
    } else {
        match cur_meta {
            Some(meta) => {
                let (new_text, new_fmt, new_dir) = if let Some(ref path) = meta.path {
                    match tokio::fs::read_to_string(path).await {
                        Ok(t) => {
                            let fmt = vp_config::Format::from_path(&path.to_string_lossy());
                            let dir = path
                                .parent()
                                .unwrap_or(std::path::Path::new("."))
                                .to_path_buf();
                            (t, fmt, dir)
                        }
                        Err(e) => {
                            tracing::warn!("重读配置失败: {e}");
                            (meta.text, meta.fmt, meta.base_dir)
                        }
                    }
                } else {
                    (meta.text, meta.fmt, meta.base_dir)
                };
                reload_into(st, meta.path, &new_text, new_fmt, new_dir).await
            }
            None => Err("无可重载配置".into()),
        }
    };
    match reload_res {
        Ok(restart_fields) if restart_fields.is_empty() => {
            reply(stream, 204, "No Content", &json!({})).await;
        }
        Ok(restart_fields) => {
            let joined = restart_fields.join(",");
            reply_with_headers(
                stream,
                204,
                "No Content",
                &json!({}),
                &[
                    ("X-VP-Restart-Required", "true"),
                    ("X-VP-Restart-Fields", &joined),
                ],
            )
            .await;
        }
        Err(_) => {
            reply(
                stream,
                500,
                "Internal Server Error",
                &json!({"message": "重载失败（保留旧配置）"}),
            )
            .await;
        }
    }
}

pub(crate) async fn handle_rules_get(
    stream: &mut tokio::net::TcpStream,
    router: &vp_router::Router,
) {
    let mut out = Vec::new();
    for r in router.rules().rules() {
        let parts: Vec<&str> = r.raw.split(',').collect();
        out.push(json!({
            "type": parts.first().copied().unwrap_or(""),
            "payload": parts.get(1).copied().unwrap_or(""),
            "proxy": r.target,
        }));
    }
    reply(stream, 200, "OK", &json!({ "rules": out })).await;
}

pub(crate) async fn handle_dns_flush(stream: &mut tokio::net::TcpStream, st: &ApiState) {
    vp_tun::clear_dns_fail_cache();
    st.dns_handle.resolver().flush_cache();
    // DNS 结论变了，靠嗅探缓存兜底的旧域名也不能再用
    vp_core::sniff::sniff_cache_clear();
    reply(stream, 200, "OK", &json!({"message": "dns cache flushed"})).await;
}

pub(crate) async fn handle_fakeip_flush(stream: &mut tokio::net::TcpStream, st: &ApiState) {
    vp_dns::flush_global_fake_ip_pool();
    vp_tun::clear_dns_fail_cache();
    st.dns_handle.resolver().flush_cache();
    vp_core::sniff::sniff_cache_clear();
    reply(stream, 204, "No Content", &json!({})).await;
}

pub(crate) async fn handle_ui(stream: &mut tokio::net::TcpStream) {
    reply(
        stream,
        200,
        "OK",
        &json!({
            "message": "VP_Core External Controller API",
            "dashboards": [
                "https://metacubex.github.io/metacubexd/",
                "https://yacd.haishan.me/",
                "https://board.zash.run.place/"
            ]
        }),
    )
    .await;
}
