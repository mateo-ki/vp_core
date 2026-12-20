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

/// 初始化全局日志输出；后续调用只更新过滤器。
///
/// 与 `vp_init_logger` 共用同一个 handle：宿主先调了 FFI 初始化，
/// 配置热重载时也走的这里，不会出现两套过滤器互相打架。
pub fn set_log_level(level: &str) -> bool {
    let level = level.trim();
    let level = if level.is_empty() { "info" } else { level };
    let filter = EnvFilter::new(level);
    let mut current = LOGGER_FILTER.lock().unwrap();
    if let Some(handle) = current.as_ref() {
        return handle.reload(filter).is_ok();
    }

    let (layer, handle) = reload::Layer::new(filter);
    if tracing_subscriber::registry()
        .with(layer)
        .with(tracing_subscriber::fmt::layer())
        .try_init()
        .is_ok()
    {
        *current = Some(handle);
    }
    true
}

/// 当前是否已经有可更新的过滤器（宿主已初始化日志）。
pub fn has_logger() -> bool {
    LOGGER_FILTER.lock().unwrap().is_some()
}
