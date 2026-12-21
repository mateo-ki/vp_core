//! 可热更新的全局日志级别。
//!
//! FFI 侧只会在启动时调一次 `vp_init_logger`，之后用户在设置里改日志级别
//! 就只是保存了配置，内核过滤器还是旧的 —— 要么一直 debug 刷日志耗电，
//! 要么改成 trace 之后什么都看不到。
//!
//! 这里把 reload handle 收到内核内部，配置热重载时按 `log-level` 同步更新。

use std::sync::Mutex;

use tracing_subscriber::{
    EnvFilter, Registry, layer::SubscriberExt, reload, util::SubscriberInitExt,
};

static LOGGER_FILTER: Mutex<Option<reload::Handle<EnvFilter, Registry>>> = Mutex::new(None);

fn normalize_level(level: &str) -> &str {
    let level = level.trim();
    if level.is_empty() { "info" } else { level }
}

/// 构造支持运行时热更新的日志过滤器层（保留 `RUST_LOG` 环境变量覆盖）。
pub fn make_reload_layer(
    level: &str,
) -> (
    reload::Layer<EnvFilter, Registry>,
    reload::Handle<EnvFilter, Registry>,
) {
    let fallback = normalize_level(level);
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(fallback));
    reload::Layer::new(filter)
}

/// 登记全局热更新句柄（供 CLI / `vp-bin` 在自带格式化层初始化后接入）。
pub fn register_handle(handle: reload::Handle<EnvFilter, Registry>) {
    *LOGGER_FILTER.lock().unwrap() = Some(handle);
}

/// 初始化全局日志输出；后续调用只更新过滤器。
///
/// 与 `vp_init_logger`、`vp-bin` 共用同一个 handle：宿主先调初始化，
/// 配置热重载时也走的这里，不会出现两套过滤器互相打架。
pub fn set_log_level(level: &str) -> bool {
    let level = normalize_level(level);
    let mut current = LOGGER_FILTER.lock().unwrap();
    if let Some(handle) = current.as_ref() {
        return handle.reload(EnvFilter::new(level)).is_ok();
    }

    let (layer, handle) = make_reload_layer(level);
    if tracing_subscriber::registry()
        .with(layer)
        .with(tracing_subscriber::fmt::layer())
        .try_init()
        .is_ok()
    {
        *current = Some(handle);
        return true;
    }
    false
}

/// 当前是否已经有可更新的过滤器（宿主已初始化日志）。
pub fn has_logger() -> bool {
    LOGGER_FILTER.lock().unwrap().is_some()
}
