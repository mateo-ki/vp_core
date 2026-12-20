//! VP_Core C-ABI FFI bridge.
//!
//! 提供供 Android (JNI)、iOS (Swift / Objective-C) 以及嵌入式系统调用的 C 语言标准 ABI 动态/静态库接口。

#![allow(clippy::missing_safety_doc, clippy::doc_overindented_list_items)]

use std::ffi::{CStr, CString, c_char, c_int};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tracing_subscriber::{EnvFilter, Registry, layer::SubscriberExt, reload, util::SubscriberInitExt};
use vp_app::App;
use vp_config::Format;

pub mod android_jni;

// 状态码常量定义
pub const VP_OK: c_int = 0;
pub const VP_ERR_ALREADY_RUNNING: c_int = -1;
pub const VP_ERR_INVALID_PARAM: c_int = -2;
pub const VP_ERR_CONFIG: c_int = -3;
pub const VP_ERR_RUNTIME: c_int = -4;
pub const VP_ERR_NOT_RUNNING: c_int = -5;

struct CoreInstance {
    app: Arc<App>,
    runtime: tokio::runtime::Runtime,
}

static GLOBAL_CORE: Mutex<Option<CoreInstance>> = Mutex::new(None);
static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);
static LOGGER_FILTER: Mutex<Option<reload::Handle<EnvFilter, Registry>>> = Mutex::new(None);

fn set_last_error(err: impl Into<String>) {
    let mut guard = LAST_ERROR.lock().unwrap();
    *guard = Some(err.into());
}

fn clear_last_error() {
    let mut guard = LAST_ERROR.lock().unwrap();
    *guard = None;
}

pub use vp_transport::SocketProtectFn;

/// 注册宿主机（如 Android VpnService.protect）同步套接字保护回调。
///
/// 传 `None` 可清除已注册的回调。线程安全，可在 `vp_start` 前调用。
/// 每次内核创建非 loopback 的出站 TCP/UDP/QUIC/DNS 套接字并在 connect/bind/send 前
/// 都会同步调用 `cb(fd, user_data)`；若返回非 0，内核立即关闭套接字并中止该次连接。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vp_set_socket_protect(
    cb: Option<SocketProtectFn>,
    user_data: *mut std::ffi::c_void,
) -> c_int {
    unsafe { vp_transport::set_socket_protect(cb, user_data) };
    VP_OK
}

/// 通知内核底层物理网络发生变化（Wi-Fi ↔ 蜂窝、断网重连、休眠唤醒等）。
///
/// 当宿主 `VpnService` 的 `tun_fd` 仍然有效（仅底层网络切换）时，调用本接口会：
/// 1. 立即关闭所有基于旧网络建立的活跃连接与会话；
/// 2. 清空 DNS 与 ECH 解析缓存，后续新连接自动走新网络重新建连与解析。
///
/// 若宿主重建了 TUN 设备并获得新的 `tun_fd`，请改用 `vp_stop()` + `vp_start()`。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vp_notify_network_change() -> c_int {
    clear_last_error();
    let guard = match GLOBAL_CORE.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };

    let Some(inst) = guard.as_ref() else {
        set_last_error("当前没有运行中的内核实例");
        return VP_ERR_NOT_RUNNING;
    };

    let closed = inst.app.conns.close_all();
    inst.app.dns_handle.resolver().flush_cache();
    // 换了底层网络，旧网络下的嗅探结论与 DNS 短期失败缓存同样失效（#14）
    vp_core::sniff::sniff_cache_clear();
    vp_app::clear_dns_failure_cache();
    tracing::info!("宿主通知网络变化：已清理 {closed} 条旧连接并刷新 DNS 缓存");
    VP_OK
}

/// 初始化全局日志输出，后续调用更新日志过滤器。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vp_init_logger(log_level: *const c_char) -> c_int {
    let level_str = if log_level.is_null() {
        "info".to_string()
    } else {
        match unsafe { CStr::from_ptr(log_level) }.to_str() {
            Ok(s) => s.to_string(),
            Err(_) => return VP_ERR_INVALID_PARAM,
        }
    };

    let filter = EnvFilter::new(level_str);
    let mut current = LOGGER_FILTER.lock().unwrap();
    if let Some(handle) = current.as_ref() {
        return if handle.reload(filter).is_ok() { VP_OK } else { VP_ERR_RUNTIME };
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

    VP_OK
}

/// 校验配置文本语法与语义完整性
///
/// 若合法，返回 NULL 指针；若非法，返回由堆分配的错误信息 C 字符串（使用完毕后必须调用 vp_free_string 释放）。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vp_validate_config(config_str: *const c_char) -> *mut c_char {
    clear_last_error();
    if config_str.is_null() {
        let err = CString::new("配置指针为 NULL").unwrap();
        return err.into_raw();
    }

    let cfg_slice = match unsafe { CStr::from_ptr(config_str) }.to_str() {
        Ok(s) => s,
        Err(e) => {
            let err = CString::new(format!("配置非有效 UTF-8: {e}")).unwrap();
            return err.into_raw();
        }
    };

    let fmt = if cfg_slice.trim_start().starts_with('{') {
        Format::Json
    } else {
        Format::Yaml
    };

    match vp_config::parse_and_validate(cfg_slice, fmt) {
        Ok(_) => std::ptr::null_mut(),
        Err(errs) => {
            let msg = format!("配置校验未通过:\n  - {}", errs.join("\n  - "));
            CString::new(msg).unwrap().into_raw()
        }
    }
}

/// 启动 VP_Core 运行时
///
/// - config_str: UTF-8 编码的 YAML / JSON 格式配置文本
/// - tun_fd: 外部注入的 TUN 文件描述符（如 Android VpnService.Builder 建立的文件句柄）。
///           传入 < 0（例如 -1）表示不注入外部 fd（桌面或普通入站模式）。
///
/// 返回值：0 (VP_OK) 成功，负数表示错误码。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vp_start(config_str: *const c_char, tun_fd: c_int) -> c_int {
    clear_last_error();
    if config_str.is_null() {
        set_last_error("配置指针为 NULL");
        return VP_ERR_INVALID_PARAM;
    }

    let cfg_slice = match unsafe { CStr::from_ptr(config_str) }.to_str() {
        Ok(s) => s,
        Err(e) => {
            set_last_error(format!("配置不是合法的 UTF-8 字符串: {e}"));
            return VP_ERR_INVALID_PARAM;
        }
    };

    let mut guard = match GLOBAL_CORE.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };

    if guard.is_some() {
        set_last_error("内核实例已在运行中，请先调用 vp_stop 停止旧实例");
        return VP_ERR_ALREADY_RUNNING;
    }

    let fmt = if cfg_slice.trim_start().starts_with('{') {
        Format::Json
    } else {
        Format::Yaml
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("vpcore-worker")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            set_last_error(format!("创建 Tokio 运行时失败: {e}"));
            return VP_ERR_RUNTIME;
        }
    };

    let current_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let injected_fd = if tun_fd >= 0 { Some(tun_fd) } else { None };

    let (cancel, cancelled) = tokio::sync::oneshot::channel();
    *CANCEL_START.lock().unwrap() = Some(cancel);
    let result = runtime.block_on(async {
        tokio::select! {
            biased;
            _ = cancelled => None,
            result = App::start_with_tun_fd(cfg_slice, fmt, &current_dir, true, injected_fd) => Some(result),
        }
    });
    CANCEL_START.lock().unwrap().take();
    let Some(result) = result else {
        // Blocking HTTP jobs may still be draining. Their cancelled futures
        // cannot commit a cache file or start listeners.
        runtime.shutdown_timeout(Duration::from_millis(600));
        set_last_error("VPN startup cancelled");
        return VP_ERR_RUNTIME;
    };
    let app = match result {
        Ok(a) => a,
        Err(e) => {
            set_last_error(format!("内核装配与启动失败: {e}"));
            return VP_ERR_CONFIG;
        }
    };

    *guard = Some(CoreInstance { app, runtime });
    VP_OK
}

// Independent of GLOBAL_CORE: the startup thread holds that lock during assembly.
static CANCEL_START: Mutex<Option<tokio::sync::oneshot::Sender<()>>> = Mutex::new(None);

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vpcore_VPCore_cancelStartup(
    _env: *mut std::ffi::c_void, _class: *mut std::ffi::c_void,
) {
    if let Some(cancel) = CANCEL_START.lock().unwrap().take() {
        let _ = cancel.send(());
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vpcore_VPCore_tunTerminated(
    _env: *mut std::ffi::c_void, _class: *mut std::ffi::c_void,
) -> u8 {
    let guard = GLOBAL_CORE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(core) = guard.as_ref() else { return 1 };
    let tun = core.app.tun_runtime.read().unwrap_or_else(|e| e.into_inner());
    u8::from(tun.as_ref().is_none_or(|rt| rt.data_plane.is_finished()))
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_vpcore_VPCore_attachTun(
    _env: *mut std::ffi::c_void, _class: *mut std::ffi::c_void, fd: i32,
) -> i32 {
    // Kotlin probes linkage before starting the router or acquiring a VPN.
    if fd < 0 { return VP_ERR_INVALID_PARAM; }
    clear_last_error();
    let guard = GLOBAL_CORE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(instance) = guard.as_ref() else {
        set_last_error("VPN core not prepared");
        return VP_ERR_NOT_RUNNING;
    };
    match instance.runtime.block_on(instance.app.attach_android_tun(fd)) {
        Ok(()) => VP_OK,
        Err(error) => {
            set_last_error(format!("TUN attach failed: {error}"));
            VP_ERR_RUNTIME
        }
    }
}

/// 停止当前正在运行的 VP_Core 运行时并释放全部资源
///
/// 返回值：0 (VP_OK) 成功，负数表示错误码。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vp_stop() -> c_int {
    clear_last_error();
    let mut guard = match GLOBAL_CORE.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };

    let instance = match guard.take() {
        Some(inst) => inst,
        None => {
            set_last_error("当前没有运行中的内核实例");
            return VP_ERR_NOT_RUNNING;
        }
    };

    // 终止活动连接记录并关闭运行时
    instance
        .runtime
        .shutdown_timeout(Duration::from_millis(600));
    VP_OK
}

/// 平滑热重载内核路由规则与节点配置
///
/// - config_str: UTF-8 编码的 YAML / JSON 格式新配置文本
///
/// 返回值：0 (VP_OK) 成功，负数表示错误码。重载期间现有连接不中断。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vp_reload(config_str: *const c_char) -> c_int {
    clear_last_error();
    if config_str.is_null() {
        set_last_error("重载配置指针为 NULL");
        return VP_ERR_INVALID_PARAM;
    }

    let cfg_slice = match unsafe { CStr::from_ptr(config_str) }.to_str() {
        Ok(s) => s,
        Err(e) => {
            set_last_error(format!("重载配置不是合法的 UTF-8 字符串: {e}"));
            return VP_ERR_INVALID_PARAM;
        }
    };

    let guard = match GLOBAL_CORE.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };

    let instance = match guard.as_ref() {
        Some(inst) => inst,
        None => {
            set_last_error("当前没有运行中的内核实例，无法重载");
            return VP_ERR_NOT_RUNNING;
        }
    };

    match instance
        .runtime
        .block_on(instance.app.reload_with_text(cfg_slice))
    {
        Ok(_) => VP_OK,
        Err(e) => {
            set_last_error(format!("平滑热重载失败: {e}"));
            VP_ERR_CONFIG
        }
    }
}

/// 查询内核当前是否正在运行
///
/// 返回值：1 表示正在运行，0 表示未运行。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vp_is_running() -> c_int {
    let guard = match GLOBAL_CORE.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if guard.is_some() { 1 } else { 0 }
}

/// 获取全局累计流量统计（上传字节数与下载字节数）
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vp_get_stats(upload: *mut u64, download: *mut u64) {
    let guard = match GLOBAL_CORE.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };

    if let Some(inst) = guard.as_ref() {
        unsafe {
            if !upload.is_null() {
                *upload = inst.app.stats.upload.load(Ordering::Relaxed);
            }
            if !download.is_null() {
                *download = inst.app.stats.download.load(Ordering::Relaxed);
            }
        }
    } else {
        unsafe {
            if !upload.is_null() {
                *upload = 0;
            }
            if !download.is_null() {
                *download = 0;
            }
        }
    }
}

/// 获取最近一次发生的错误描述信息
///
/// 返回值：堆分配的 C 字符串指针（由调用方使用 vp_free_string 释放），若无错误返回 NULL。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vp_last_error() -> *mut c_char {
    let guard = LAST_ERROR.lock().unwrap();
    match guard.as_ref() {
        Some(err) => match CString::new(err.as_bytes()) {
            Ok(c) => c.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        None => std::ptr::null_mut(),
    }
}

/// 释放由 VP_Core FFI 分配的 C 字符串指针
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vp_free_string(s: *mut c_char) {
    if !s.is_null() {
        unsafe {
            let _ = CString::from_raw(s);
        }
    }
}

/// 获取当前内核版本号字符串（例如 "0.1.0"）
///
/// 返回值：堆分配的 C 字符串指针（由调用方使用 vp_free_string 释放）。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vp_version() -> *mut c_char {
    let ver = env!("CARGO_PKG_VERSION");
    CString::new(ver).unwrap().into_raw()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn test_version_and_string_free() {
        unsafe {
            let ver_ptr = vp_version();
            assert!(!ver_ptr.is_null());
            let ver = CStr::from_ptr(ver_ptr).to_str().unwrap();
            assert_eq!(ver, env!("CARGO_PKG_VERSION"));
            vp_free_string(ver_ptr);
        }
    }

    #[test]
    fn test_validate_config_ffi() {
        unsafe {
            let bad_cfg = CString::new("invalid: [").unwrap();
            let err_ptr = vp_validate_config(bad_cfg.as_ptr());
            assert!(!err_ptr.is_null());
            let err_str = CStr::from_ptr(err_ptr).to_str().unwrap();
            assert!(err_str.contains("配置校验未通过") || err_str.contains("failed"));
            vp_free_string(err_ptr);

            let good_cfg = CString::new(
                r#"
mixed-port: 17890
mode: direct
"#,
            )
            .unwrap();
            let ok_ptr = vp_validate_config(good_cfg.as_ptr());
            assert!(ok_ptr.is_null());
        }
    }

    #[test]
    fn test_lifecycle_start_stop_stats_reload() {
        unsafe {
            assert_eq!(vp_is_running(), 0);

            let cfg = CString::new(
                r#"
mixed-port: 27891
mode: direct
"#,
            )
            .unwrap();

            let ret = vp_start(cfg.as_ptr(), -1);
            assert_eq!(ret, VP_OK);
            assert_eq!(vp_is_running(), 1);

            // 重复启动返回 VP_ERR_ALREADY_RUNNING
            let ret_dup = vp_start(cfg.as_ptr(), -1);
            assert_eq!(ret_dup, VP_ERR_ALREADY_RUNNING);

            // 获取统计
            let mut up = 999;
            let mut down = 999;
            vp_get_stats(&mut up, &mut down);
            assert_eq!(up, 0);
            assert_eq!(down, 0);

            // 热重载
            let reload_cfg = CString::new(
                r#"
mixed-port: 27891
mode: rule
rules:
  - MATCH,DIRECT
"#,
            )
            .unwrap();
            let reload_ret = vp_reload(reload_cfg.as_ptr());
            assert_eq!(reload_ret, VP_OK);

            // 网络切换通知
            assert_eq!(vp_notify_network_change(), VP_OK);

            // 正常停止
            let stop_ret = vp_stop();
            assert_eq!(stop_ret, VP_OK);
            assert_eq!(vp_is_running(), 0);

            // 停止后再通知网络变化应返回 VP_ERR_NOT_RUNNING
            assert_eq!(vp_notify_network_change(), VP_ERR_NOT_RUNNING);

            // 再次停止返回 VP_ERR_NOT_RUNNING
            assert_eq!(vp_stop(), VP_ERR_NOT_RUNNING);

            // 注册/清除 socket protect C-ABI 回调
            unsafe extern "C" fn deny_all(
                _fd: std::os::raw::c_int,
                _ud: *mut std::ffi::c_void,
            ) -> std::os::raw::c_int {
                -1
            }
            assert_eq!(
                vp_set_socket_protect(Some(deny_all), std::ptr::null_mut()),
                VP_OK
            );
            assert!(vp_transport::has_socket_protect());
            assert_eq!(vp_set_socket_protect(None, std::ptr::null_mut()), VP_OK);
            assert!(!vp_transport::has_socket_protect());
        }
    }
}
