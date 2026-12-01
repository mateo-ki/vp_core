# VP_Core Android SDK 集成指南

VP_Core Android 专属包包含了预编译好的全架构动态库（`libvpcore.so`）及开箱即用的 Kotlin 原生封装类（`VPCore.kt`）。

---

## 📦 目录结构

```text
vpcore-android-v1.6.0.zip
├── jniLibs/
│   ├── arm64-v8a/libvpcore.so      # 现代 Android 64 位主力真机
│   ├── armeabi-v7a/libvpcore.so    # 32 位老旧设备兼容
│   └── x86_64/libvpcore.so         # Android Studio 官方 x86_64 模拟器
├── include/
│   └── vpcore.h                    # C-ABI 头文件
├── kotlin/
│   └── com/vpcore/VPCore.kt        # 开箱即用的 Kotlin 高层封装
└── README.md
```

---

## 🚀 极速集成步骤

### 1. 拷贝动态库与 Kotlin 源码
1. 将 `jniLibs/` 目录中的内容复制到你 Android 项目的 `app/src/main/jniLibs/` 下；
2. 将 `kotlin/com/vpcore/VPCore.kt` 复制到你 Android 项目的 `app/src/main/java/com/vpcore/` 下。

### 2. 声明 VPN 权限 (`AndroidManifest.xml`)
在你的应用清单文件中声明网络与 VPN 服务权限：
```xml
<uses-permission android:name="android.permission.INTERNET" />
<uses-permission android:name="android.permission.FOREGROUND_SERVICE" />

<application ...>
    <service
        android:name=".MyVpnService"
        android:permission="android.permission.BIND_VPN_SERVICE"
        android:exported="false">
        <intent-filter>
            <action android:name="android.net.VpnService" />
        </intent-filter>
    </service>
</application>
```

### 3. 在 `VpnService` 中一键拉起内核（含出站 `protect` 与网络切换契约）
```kotlin
import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.vpcore.VPCore

class MyVpnService : VpnService() {
    private var vpnInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // 1. 初始化日志并绑定 VpnService.protect 回调（防止出站 TCP/UDP/QUIC/DNS 套接字回环进自身 TUN）
        VPCore.setupLogger("info")
        VPCore.bindVpnService(this)

        // 2. 配置 YAML / JSON 规则文本
        val configYaml = """
            mixed-port: 7890
            mode: rule
            tun:
              enable: true
              stack: gvisor
            rules:
              - MATCH,DIRECT
        """.trimIndent()

        // 3. 构建 Android 虚拟网卡
        val iface = Builder()
            .setSession("VP_Core")
            .addAddress("172.19.0.1", 30)
            .addDnsServer("172.19.0.2")
            .addRoute("0.0.0.0", 0)
            .setMtu(1500)
            .establish() ?: return START_NOT_STICKY
        vpnInterface = iface

        // 4. 将网卡 fd 注入内核启动（内核内部 dup() 持有副本，宿主始终保留 vpnInterface 所有权）
        VPCore.startCore(configYaml, iface).onSuccess {
            println("VP_Core 内核启动成功，版本: ${VPCore.coreVersion}")
        }.onFailure { err ->
            System.err.println("内核启动失败: ${err.message}")
            iface.close()
            vpnInterface = null
        }

        return START_STICKY
    }

    // Wi-Fi <-> 蜂窝切换、断网重连、休眠唤醒时由 ConnectivityManager.NetworkCallback 触发：
    fun onUnderlyingNetworkChanged() {
        // 若 TUN 接口未重建（tun_fd 仍有效）：清理旧连接与 DNS 缓存
        VPCore.notifyNetworkChanged()
        // 若宿主重新调用 Builder.establish() 生成了新的 ParcelFileDescriptor，请先 stopCore()+close 旧 iface，再 startCore()
    }

    override fun onDestroy() {
        super.onDestroy()
        VPCore.stopCore()
        VPCore.bindVpnService(null)
        vpnInterface?.close()
        vpnInterface = null
    }
}
```

### 4. FD 所有权与网络切换契约
1. **TUN `fd` 所有权**：
   - `vp_start(config_str, tun_fd)` 在 Unix/Android 平台内部通过 `dup(tun_fd)` 复制文件描述符交由内核托管，`vp_stop()` 或启动失败时仅关闭内核持有的副本；
   - **宿主始终保留原始 `tun_fd` / `ParcelFileDescriptor` 的所有权**：若 `startCore()` 失败，或在 `stopCore()` 停止内核之后，由宿主调用 `ParcelFileDescriptor.close()` 关闭；
   - `vp_reload()` / `reloadConfig()` 不会替换或关闭已绑定的外部 `tun_fd`。
2. **出站 `protect(fd)` 保障**：
   - 宿主通过 `VPCore.bindVpnService(this)` 或 C-ABI `vp_set_socket_protect` 注册同步回调；
   - 内核在创建任何非回环出站 TCP / UDP / QUIC / DNS 上游套接字后、`connect` / `bind` / `send` 前同步触发保护回调；若保护返回 `false`（非 `0`），内核立即关闭套接字并返回错误，绝不发送未保护报文。
3. **网络切换 / 休眠唤醒**：
   - **TUN 接口保持不变**（Android 默认 `VpnService` 切网不重建 `tun_fd`）：宿主收到 `NetworkCallback.onAvailable` / `onLost` 时调用 `VPCore.notifyNetworkChanged()`（或 `vp_notify_network_change()`），内核立即终止旧网络上的活跃连接并清空 DNS/ECH 缓存；
   - **TUN 接口需要重建**（例如 MTU / 虚拟 IP / 路由表变更，重新 `establish()`）：宿主应依次执行 `stopCore()` -> 关闭旧 `ParcelFileDescriptor` -> `startCore(newConfig, newInterface)`。

### 5. 运行时操作
```kotlin
// 平滑重载配置（不掉线）
VPCore.reloadConfig(newYaml).onSuccess { /* 重载成功 */ }

// 查询流量统计
val stats = VPCore.queryTraffic()
println("上传: ${stats.uploadBytes} B, 下载: ${stats.downloadBytes} B")
```
