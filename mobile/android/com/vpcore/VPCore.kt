package com.vpcore

import android.net.VpnService
import android.os.ParcelFileDescriptor

/**
 * VP_Core Android Kotlin Native Wrapper.
 *
 * 适用于 Android 平台（支持 Android 5.0+ / API 21+）。
 * 深度集成 Android VpnService：支持出站 socket protect 回调、网络切换清理与 ParcelFileDescriptor 接入。
 */
object VPCore {

    fun interface SocketProtector {
        /**
         * 同步保护内核创建的出站 socket fd（必须返回 VpnService.protect(fd) 的结果）。
         * 返回 false 时内核将立即关闭该套接字并中止本次拨号。
         */
        fun protect(fd: Int): Boolean
    }

    // 状态码常量定义
    const val OK: Int = 0
    const val ERR_ALREADY_RUNNING: Int = -1
    const val ERR_INVALID_PARAM: Int = -2
    const val ERR_CONFIG: Int = -3
    const val ERR_RUNTIME: Int = -4
    const val ERR_NOT_RUNNING: Int = -5

    data class TrafficStats(
        val uploadBytes: Long,
        val downloadBytes: Long
    ) {
        val totalBytes: Long get() = uploadBytes + downloadBytes
    }

    init {
        try {
            System.loadLibrary("vpcore")
        } catch (e: UnsatisfiedLinkError) {
            System.err.println("[VPCore] 加载 libvpcore.so 失败，请检查 jniLibs 路径配置: ${e.message}")
            throw e
        }
    }

    // ==========================================
    // 底层 JNI 声明 (对齐 crates/vp-ffi/android_jni.rs)
    // ==========================================
    @JvmStatic
    private external fun initLogger(logLevel: String?): Int

    @JvmStatic
    private external fun validateConfig(configStr: String): String?

    @JvmStatic
    private external fun start(configStr: String, tunFd: Int): Int

    @JvmStatic
    private external fun stop(): Int

    @JvmStatic
    private external fun reload(configStr: String): Int

    @JvmStatic
    private external fun isRunning(): Boolean

    @JvmStatic
    private external fun getStats(): LongArray

    @JvmStatic
    private external fun lastError(): String?

    @JvmStatic
    private external fun version(): String

    @JvmStatic
    private external fun setSocketProtector(protector: SocketProtector?): Int

    @JvmStatic
    private external fun notifyNetworkChange(): Int

    // ==========================================
    // 高级面向对象与 Kotlin 友好封装
    // ==========================================

    /**
     * 初始化内核全局日志输出级别
     * @param logLevel "trace", "debug", "info", "warn", 或 "error"（默认 "info"）
     */
    fun setupLogger(logLevel: String = "info"): Boolean {
        return initLogger(logLevel) == OK
    }

    /**
     * 获取内核核心版本号（例如 "1.6.0"）
     */
    val coreVersion: String
        get() = version()

    /**
     * 查询内核是否正在运行中
     */
    val active: Boolean
        get() = isRunning()

    /**
     * 获取最后一次发生的错误描述信息（若无错误则为 null）
     */
    val coreLastError: String?
        get() = lastError()

    /**
     * 校验配置文本（YAML / JSON）合法性
     * @return 成功返回 Result.success，失败返回附带错误信息的 Result.failure
     */
    fun checkConfig(configStr: String): Result<Unit> {
        val err = validateConfig(configStr)
        return if (err == null) {
            Result.success(Unit)
        } else {
            Result.failure(IllegalArgumentException(err))
        }
    }

    /**
     * 绑定 Android VpnService 以自动保护内核出站 TCP/UDP/QUIC/DNS 套接字（防全流量回环）。
     * 建议在调用 startCore() 之前绑定，并在 VpnService.onDestroy() 中传 null 解绑。
     */
    fun bindVpnService(service: VpnService?): Boolean {
        return if (service == null) {
            setSocketProtector(null) == OK
        } else {
            setSocketProtector(SocketProtector { fd -> service.protect(fd) }) == OK
        }
    }

    /**
     * 注册自定义出站 socket protect 回调（传 null 清除）。
     */
    fun registerSocketProtector(protector: SocketProtector?): Boolean {
        return setSocketProtector(protector) == OK
    }

    /**
     * 通知内核底层物理网络发生变化（Wi-Fi ↔ 蜂窝、断网恢复、休眠唤醒）。
     * 当当前 TUN fd 仍然有效时调用：立即关闭旧连接并清空 DNS/ECH 缓存；
     * 若宿主通过 VpnService.Builder.establish() 重建了 TUN 接口，请先 stopCore() 再 startCore()。
     */
    @Synchronized
    fun notifyNetworkChanged(): Result<Unit> {
        val code = notifyNetworkChange()
        return if (code == OK) {
            Result.success(Unit)
        } else {
            val msg = coreLastError ?: "网络切换通知失败，错误码: $code"
            Result.failure(IllegalStateException(msg))
        }
    }

    /**
     * 启动内核运行时并托管流量。
     *
     * FD 所有权契约：内核内部会 `dup()` 一份 TUN fd 自行管理生命周期；
     * 宿主始终保留 `vpnInterface`（ParcelFileDescriptor）的所有权，
     * 应在 `stopCore()` 后或 `startCore()` 失败时由宿主负责 `vpnInterface.close()`。
     *
     * @param configStr YAML 或 JSON 格式的完整配置
     * @param vpnInterface 由 VpnService.Builder().establish() 生成的 ParcelFileDescriptor
     */
    @Synchronized
    fun startCore(configStr: String, vpnInterface: ParcelFileDescriptor? = null): Result<Unit> {
        val fd = vpnInterface?.fd ?: -1
        val code = start(configStr, fd)
        return if (code == OK) {
            Result.success(Unit)
        } else {
            val msg = coreLastError ?: "启动失败，错误码: $code"
            Result.failure(IllegalStateException(msg))
        }
    }

    /**
     * 停止内核并释放所有连接与内存资源
     */
    @Synchronized
    fun stopCore(): Result<Unit> {
        val code = stop()
        return if (code == OK) {
            Result.success(Unit)
        } else {
            val msg = coreLastError ?: "停止失败，错误码: $code"
            Result.failure(IllegalStateException(msg))
        }
    }

    /**
     * 平滑热重载内核路由规则与节点配置（不中断已有网络流）
     */
    @Synchronized
    fun reloadConfig(configStr: String): Result<Unit> {
        val code = reload(configStr)
        return if (code == OK) {
            Result.success(Unit)
        } else {
            val msg = coreLastError ?: "热重载失败，错误码: $code"
            Result.failure(IllegalStateException(msg))
        }
    }

    /**
     * 获取当前内核累计统计流量
     */
    fun queryTraffic(): TrafficStats {
        val arr = getStats()
        return if (arr.size >= 2) {
            TrafficStats(uploadBytes = arr[0], downloadBytes = arr[1])
        } else {
            TrafficStats(0L, 0L)
        }
    }
}
