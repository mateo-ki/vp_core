//! Android JNI entrypoints for `com.vpcore.VPCore`

use jni::sys::{
    JNI_EDETACHED, JNI_FALSE, JNI_OK, JNI_TRUE, JNI_VERSION_1_6, JNIEnv, JavaVM, jboolean, jclass,
    jint, jlong, jlongArray, jobject, jstring,
};
use std::ptr;
use std::sync::{Arc, Mutex};

struct JniSocketProtector {
    vm: usize,        // *mut JavaVM
    obj: usize,       // jobject (GlobalRef)
    method_id: usize, // jmethodID: protect(I)Z
}

// JVM 全局引用与 methodID 可跨线程在 AttachCurrentThread 后安全使用
unsafe impl Send for JniSocketProtector {}
unsafe impl Sync for JniSocketProtector {}

impl JniSocketProtector {
    unsafe fn get_or_attach_env(vm: *mut JavaVM) -> Option<*mut JNIEnv> {
        if vm.is_null() {
            return None;
        }
        let mut env: *mut JNIEnv = ptr::null_mut();
        let env_pp = &mut env as *mut *mut JNIEnv as *mut *mut std::ffi::c_void;
        let get_env = unsafe { (**vm).v1_2.GetEnv };
        let attach_daemon = unsafe { (**vm).v1_4.AttachCurrentThreadAsDaemon };
        let status = unsafe { get_env(vm, env_pp, JNI_VERSION_1_6) };
        if status == JNI_EDETACHED {
            if unsafe { attach_daemon(vm, env_pp, ptr::null_mut()) } != JNI_OK {
                return None;
            }
        } else if status != JNI_OK {
            return None;
        }
        if env.is_null() { None } else { Some(env) }
    }

    fn protect_fd(&self, fd: i32) -> bool {
        let vm = self.vm as *mut JavaVM;
        let obj = self.obj as jobject;
        let mid = self.method_id as jni::sys::jmethodID;
        if vm.is_null() || obj.is_null() || mid.is_null() {
            return false;
        }
        unsafe {
            let Some(env) = Self::get_or_attach_env(vm) else {
                return false;
            };
            let call_bool = (**env).v1_1.CallBooleanMethod;
            let exc_check = (**env).v1_2.ExceptionCheck;
            let exc_clear = (**env).v1_1.ExceptionClear;
            let ok = call_bool(env, obj, mid, fd as jint);
            if exc_check(env) == JNI_TRUE {
                exc_clear(env);
                return false;
            }
            ok == JNI_TRUE
        }
    }
}

impl Drop for JniSocketProtector {
    fn drop(&mut self) {
        let vm = self.vm as *mut JavaVM;
        let obj = self.obj as jobject;
        if vm.is_null() || obj.is_null() {
            return;
        }
        unsafe {
            if let Some(env) = Self::get_or_attach_env(vm) {
                let del_ref = (**env).v1_1.DeleteGlobalRef;
                del_ref(env, obj);
            }
        }
    }
}

static ACTIVE_JNI_PROTECTOR: Mutex<Option<Arc<JniSocketProtector>>> = Mutex::new(None);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_vpcore_VPCore_setSocketProtector(
    env: *mut JNIEnv,
    _class: jclass,
    protector: jobject,
) -> jint {
    if protector.is_null() {
        vp_transport::set_socket_protect_handler(None);
        *ACTIVE_JNI_PROTECTOR.lock().unwrap() = None;
        return crate::VP_OK;
    }

    unsafe {
        let mut vm: *mut JavaVM = ptr::null_mut();
        let get_vm = (**env).v1_1.GetJavaVM;
        if get_vm(env, &mut vm) != JNI_OK || vm.is_null() {
            return crate::VP_ERR_RUNTIME;
        }
        let get_cls = (**env).v1_1.GetObjectClass;
        let cls = get_cls(env, protector);
        if cls.is_null() {
            return crate::VP_ERR_INVALID_PARAM;
        }
        let get_mid = (**env).v1_1.GetMethodID;
        let mid = get_mid(env, cls, c"protect".as_ptr(), c"(I)Z".as_ptr());
        let del_local = (**env).v1_1.DeleteLocalRef;
        del_local(env, cls);
        if mid.is_null() {
            let exc_check = (**env).v1_2.ExceptionCheck;
            let exc_clear = (**env).v1_1.ExceptionClear;
            if exc_check(env) == JNI_TRUE {
                exc_clear(env);
            }
            return crate::VP_ERR_INVALID_PARAM;
        }
        let new_global = (**env).v1_1.NewGlobalRef;
        let global_obj = new_global(env, protector);
        if global_obj.is_null() {
            return crate::VP_ERR_RUNTIME;
        }
        let holder = Arc::new(JniSocketProtector {
            vm: vm as usize,
            obj: global_obj as usize,
            method_id: mid as usize,
        });
        let holder_cb = holder.clone();
        vp_transport::set_socket_protect_handler(Some(Arc::new(move |fd| {
            holder_cb.protect_fd(fd)
        })));
        *ACTIVE_JNI_PROTECTOR.lock().unwrap() = Some(holder);
        crate::VP_OK
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_vpcore_VPCore_notifyNetworkChange(
    _env: *mut JNIEnv,
    _class: jclass,
) -> jint {
    unsafe { crate::vp_notify_network_change() }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_vpcore_VPCore_initLogger(
    env: *mut JNIEnv,
    _class: jclass,
    log_level: jstring,
) -> jint {
    if log_level.is_null() {
        return unsafe { crate::vp_init_logger(ptr::null()) };
    }
    let get_fn = unsafe { (**env).v1_1.GetStringUTFChars };
    let release_fn = unsafe { (**env).v1_1.ReleaseStringUTFChars };
    let chars = unsafe { get_fn(env, log_level, ptr::null_mut()) };
    if chars.is_null() {
        return -2;
    }
    let res = unsafe { crate::vp_init_logger(chars) };
    unsafe { release_fn(env, log_level, chars) };
    res
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_vpcore_VPCore_validateConfig(
    env: *mut JNIEnv,
    _class: jclass,
    config_str: jstring,
) -> jstring {
    if config_str.is_null() {
        return ptr::null_mut();
    }
    let get_fn = unsafe { (**env).v1_1.GetStringUTFChars };
    let release_fn = unsafe { (**env).v1_1.ReleaseStringUTFChars };
    let new_string_fn = unsafe { (**env).v1_1.NewStringUTF };

    let chars = unsafe { get_fn(env, config_str, ptr::null_mut()) };
    if chars.is_null() {
        return ptr::null_mut();
    }
    let err_ptr = unsafe { crate::vp_validate_config(chars) };
    unsafe { release_fn(env, config_str, chars) };

    if err_ptr.is_null() {
        return ptr::null_mut();
    }
    let res = unsafe { new_string_fn(env, err_ptr) };
    unsafe { crate::vp_free_string(err_ptr) };
    res
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_vpcore_VPCore_start(
    env: *mut JNIEnv,
    _class: jclass,
    config_str: jstring,
    tun_fd: jint,
) -> jint {
    if config_str.is_null() {
        return -2;
    }
    let get_fn = unsafe { (**env).v1_1.GetStringUTFChars };
    let release_fn = unsafe { (**env).v1_1.ReleaseStringUTFChars };

    let chars = unsafe { get_fn(env, config_str, ptr::null_mut()) };
    if chars.is_null() {
        return -2;
    }
    let res = unsafe { crate::vp_start(chars, tun_fd) };
    unsafe { release_fn(env, config_str, chars) };
    res
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_vpcore_VPCore_stop(_env: *mut JNIEnv, _class: jclass) -> jint {
    unsafe { crate::vp_stop() }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_vpcore_VPCore_reload(
    env: *mut JNIEnv,
    _class: jclass,
    config_str: jstring,
) -> jint {
    if config_str.is_null() {
        return -2;
    }
    let get_fn = unsafe { (**env).v1_1.GetStringUTFChars };
    let release_fn = unsafe { (**env).v1_1.ReleaseStringUTFChars };

    let chars = unsafe { get_fn(env, config_str, ptr::null_mut()) };
    if chars.is_null() {
        return -2;
    }
    let res = unsafe { crate::vp_reload(chars) };
    unsafe { release_fn(env, config_str, chars) };
    res
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_vpcore_VPCore_isRunning(
    _env: *mut JNIEnv,
    _class: jclass,
) -> jboolean {
    if unsafe { crate::vp_is_running() } == 1 {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_vpcore_VPCore_getStats(
    env: *mut JNIEnv,
    _class: jclass,
) -> jlongArray {
    let mut upload = 0u64;
    let mut download = 0u64;
    unsafe { crate::vp_get_stats(&mut upload, &mut download) };

    let new_arr_fn = unsafe { (**env).v1_1.NewLongArray };
    let set_region_fn = unsafe { (**env).v1_1.SetLongArrayRegion };

    let arr = unsafe { new_arr_fn(env, 2) };
    if arr.is_null() {
        return ptr::null_mut();
    }
    let buf = [upload as jlong, download as jlong];
    unsafe { set_region_fn(env, arr, 0, 2, buf.as_ptr()) };
    arr
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_vpcore_VPCore_lastError(
    env: *mut JNIEnv,
    _class: jclass,
) -> jstring {
    let err_ptr = unsafe { crate::vp_last_error() };
    if err_ptr.is_null() {
        return ptr::null_mut();
    }
    let new_string_fn = unsafe { (**env).v1_1.NewStringUTF };
    let res = unsafe { new_string_fn(env, err_ptr) };
    unsafe { crate::vp_free_string(err_ptr) };
    res
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_vpcore_VPCore_version(
    env: *mut JNIEnv,
    _class: jclass,
) -> jstring {
    let ver_ptr = unsafe { crate::vp_version() };
    if ver_ptr.is_null() {
        return ptr::null_mut();
    }
    let new_string_fn = unsafe { (**env).v1_1.NewStringUTF };
    let res = unsafe { new_string_fn(env, ver_ptr) };
    unsafe { crate::vp_free_string(ver_ptr) };
    res
}

