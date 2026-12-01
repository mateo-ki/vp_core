/**
 * @file vpcore.h
 * @brief VP_Core C-ABI Interface Header
 *
 * Designed for Android JNI, iOS Swift / Objective-C bridging, and embedded systems.
 */

#ifndef VPCORE_H
#define VPCORE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status and Error Codes */
#define VP_OK                     0
#define VP_ERR_ALREADY_RUNNING   -1
#define VP_ERR_INVALID_PARAM     -2
#define VP_ERR_CONFIG            -3
#define VP_ERR_RUNTIME           -4
#define VP_ERR_NOT_RUNNING       -5

/**
 * @brief Initialize global logging level.
 *
 * @param log_level C string: "trace", "debug", "info", "warn", or "error". Passing NULL defaults to "info".
 * @return 0 on success, or a negative error code.
 */
int vp_init_logger(const char *log_level);

/**
 * @brief Validate configuration text syntax and semantics.
 *
 * @param config_str UTF-8 encoded YAML or JSON configuration text.
 * @return NULL if valid. If invalid, returns a pointer to an error message string
 *         which MUST be freed with vp_free_string().
 */
char *vp_validate_config(const char *config_str);

/**
 * @brief Synchronous host socket protection callback (e.g. Android VpnService.protect).
 *
 * Invoked synchronously by VP_Core after creating a non-loopback outbound TCP, UDP,
 * QUIC, or DNS upstream socket and BEFORE calling connect() / bind() / send().
 *
 * @param fd Native socket file descriptor (Unix raw fd / Windows raw socket).
 * @param user_data Opaque user pointer passed to vp_set_socket_protect().
 * @return 0 if protection succeeded; non-zero on failure (VP_Core will immediately
 *         close the socket and abort that dial/send).
 */
typedef int (*vp_socket_protect_fn)(int fd, void *user_data);

/**
 * @brief Register or clear the synchronous outbound socket protect callback.
 *
 * Thread-safe. Should be registered before vp_start() when running full-tunnel VPN
 * on Android without excluding the host app via addDisallowedApplication().
 * Pass NULL for cb to clear the active callback.
 *
 * @param cb Callback function pointer, or NULL to clear.
 * @param user_data Opaque pointer forwarded to cb. Must remain valid while registered.
 * @return 0 (VP_OK).
 */
int vp_set_socket_protect(vp_socket_protect_fn cb, void *user_data);

/**
 * @brief Notify VP_Core of an underlying physical network change (Wi-Fi <-> cellular,
 *        reconnect, or wake from sleep) when the existing tun_fd remains valid.
 *
 * Immediately closes all stale active connections and flushes DNS/ECH caches so
 * subsequent traffic dials and resolves over the new network.
 * If the host VpnService rebuilt the VPN interface and obtained a new tun_fd (e.g.
 * address/MTU/route changes), call vp_stop() followed by vp_start() instead.
 *
 * @return 0 (VP_OK) on success, or VP_ERR_NOT_RUNNING (-5) if not running.
 */
int vp_notify_network_change(void);

/**
 * @brief Start the VP_Core runtime.
 *
 * @param config_str UTF-8 encoded YAML or JSON configuration text.
 * @param tun_fd External TUN file descriptor (e.g. Android VpnService.Builder fd,
 *               or iOS PacketTunnelProvider fd). Pass -1 if not injecting an external TUN device.
 *               FD Ownership Contract (Unix/Android/iOS):
 *               VP_Core internally calls dup(tun_fd) and manages its own duplicated fd,
 *               closing it on vp_stop() or on startup failure. The caller ALWAYS retains
 *               ownership of the passed tun_fd (e.g. Android ParcelFileDescriptor) and is
 *               responsible for closing it after vp_stop() or if vp_start() fails.
 * @return 0 (VP_OK) on success, or a negative error code:
 *         VP_ERR_ALREADY_RUNNING (-1) if already running,
 *         VP_ERR_INVALID_PARAM (-2) if parameters are null or invalid UTF-8,
 *         VP_ERR_CONFIG (-3) if configuration failed validation or assembly,
 *         VP_ERR_RUNTIME (-4) if Tokio runtime creation failed.
 */
int vp_start(const char *config_str, int tun_fd);

/**
 * @brief Stop the running VP_Core runtime and release all resources (including its dup'd TUN fd).
 *
 * @return 0 (VP_OK) on success, or VP_ERR_NOT_RUNNING (-5) if not currently running.
 */
int vp_stop(void);

/**
 * @brief Smoothly hot-reload configuration without dropping connections or replacing tun_fd.
 *
 * Hot-reload updates: proxy nodes/providers, proxy groups, routing rules/rule-providers,
 * DNS servers/hosts/fake-ip-filter, and TUN enable/disable toggle (when not using external tun_fd).
 * Fields requiring full restart (vp_stop + vp_start): external-controller, bind-address,
 * listener ports (mixed-port/port/socks-port/listeners), dns.listen, and external tun_fd changes.
 *
 * @param config_str UTF-8 encoded YAML or JSON new configuration text.
 * @return 0 (VP_OK) on success, or a negative error code.
 */
int vp_reload(const char *config_str);

/**
 * @brief Check if VP_Core is currently running.
 *
 * @return 1 if running, 0 if not running.
 */
int vp_is_running(void);

/**
 * @brief Query cumulative traffic statistics.
 *
 * @param upload Pointer to store cumulative bytes uploaded (can be NULL).
 * @param download Pointer to store cumulative bytes downloaded (can be NULL).
 */
void vp_get_stats(uint64_t *upload, uint64_t *download);

/**
 * @brief Retrieve the most recent error message.
 *
 * @return Pointer to a newly allocated error string, or NULL if no error occurred.
 *         The returned string MUST be freed using vp_free_string().
 */
char *vp_last_error(void);

/**
 * @brief Free a string allocated by VP_Core FFI (such as from vp_version or vp_last_error).
 *
 * @param s Pointer to string to free. Passing NULL is a safe no-op.
 */
void vp_free_string(char *s);

/**
 * @brief Get the VP_Core version string (e.g. "0.1.0").
 *
 * @return Pointer to newly allocated version string. MUST be freed with vp_free_string().
 */
char *vp_version(void);

#ifdef __cplusplus
}
#endif

#endif /* VPCORE_H */
