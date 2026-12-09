#ifndef TUNNEL_FORGE_ENGINE_H
#define TUNNEL_FORGE_ENGINE_H

/* Public C API for the Android tunnel: ports, exit codes, config/result structs, logging, JavaVM. */

#include <jni.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#include "util_endian.h"

/** IKEv1 ISAKMP (cleartext) default port. */
#define IKE_PORT 500
/** IPsec NAT-T / IKE over UDP (RFC 3948). */
#define NAT_T_PORT 4500
/** Classic L2TP data channel port (inner UDP in ESP transport mode). */
#define L2TP_PORT 1701
/** PPTP control channel port (RFC 2637 TCP). */
#define PPTP_CTRL_PORT 1723

/** Tunnel protocol selector passed from Kotlin/JNI. */
#define TUNNEL_PROTOCOL_L2TP 0
#define TUNNEL_PROTOCOL_PPTP 1
#define TUNNEL_PROTOCOL_L2TPV3 2

/** PPP authentication policy passed from Kotlin/JNI. */
#define TUNNEL_PPP_AUTH_AUTO 0
#define TUNNEL_PPP_AUTH_MSCHAPV2 1
#define TUNNEL_PPP_AUTH_CHAP_MD5 2
#define TUNNEL_PPP_AUTH_PAP 3

/** PPTP MPPE policy passed from Kotlin/JNI. */
#define TUNNEL_MPPE_AUTO 0
#define TUNNEL_MPPE_ON 1
#define TUNNEL_MPPE_OFF 2

/** Generic PPP negotiation policy passed from Kotlin/JNI (LCP extensions, compression, multilink). */
#define TUNNEL_PPP_POLICY_AUTO 0
#define TUNNEL_PPP_POLICY_ON 1
#define TUNNEL_PPP_POLICY_OFF 2

/** IPsec Phase 1 authentication method passed from Kotlin/JNI. */
#define TUNNEL_IPSEC_AUTH_NONE 0
#define TUNNEL_IPSEC_AUTH_PSK 1
#define TUNNEL_IPSEC_AUTH_CERT 2

/** RFC 3948 four-byte prefix value before ISAKMP on UDP 4500 (zero = non-ESP / IKE). */
#define ESP_UDP_NON_ESP_MARKER 0u

/** Return values from tunnel_negotiate() / tunnel_run_loop() / tunnel_run_proxy_loop() to Kotlin / JNI. */
#define TUNNEL_EXIT_OK 0
#define TUNNEL_EXIT_IKE_FAILED 1
#define TUNNEL_EXIT_L2TP_FAILED 2
#define TUNNEL_EXIT_PPP_FAILED 3
#define TUNNEL_EXIT_POLL_ERROR 4
#define TUNNEL_EXIT_PPTP_FAILED 5
#define TUNNEL_EXIT_ROOT_UNAVAILABLE 6
#define TUNNEL_EXIT_ROOT_DENIED 7
#define TUNNEL_EXIT_GRE_SOCKET_FAILED 8
#define TUNNEL_EXIT_MPPE_FAILED 9
#define TUNNEL_EXIT_BAD_ARGS 10
#define TUNNEL_EXIT_PROXY_NOT_IMPLEMENTED 11
#define TUNNEL_EXIT_STOPPED 12
#define TUNNEL_EXIT_NETWORK_LOST 13
#define TUNNEL_EXIT_PEER_UNREACHABLE 14
#define TUNNEL_EXIT_PEER_CLOSED 15
#define TUNNEL_EXIT_MPPE_REQUIRED_BY_PEER 16
#define TUNNEL_EXIT_PPP_AUTH_MISMATCH 17
#define TUNNEL_EXIT_COMPRESSION_FAILED 18
#define TUNNEL_EXIT_MULTILINK_FAILED 19
#define TUNNEL_EXIT_IPV6_NATT_REQUIRED 20
#define TUNNEL_EXIT_PPTP_IPV6_UNSUPPORTED 21
#define TUNNEL_EXIT_IPV6_MTU_TOO_SMALL 22
#define TUNNEL_EXIT_CERT_VERIFY_FAILED 23
#define TUNNEL_EXIT_CERT_INVALID 24

/** Structured failure namespaces for tunnel_set_failure(). */
#define TUNNEL_FAILURE_MSCHAP 1
#define TUNNEL_FAILURE_L2TP_STOPCCN 2
#define TUNNEL_FAILURE_L2TP_CDN 3
#define TUNNEL_FAILURE_CHAP 4
#define TUNNEL_FAILURE_PAP 5
#define TUNNEL_FAILURE_PPTP_CTRL 6
#define TUNNEL_FAILURE_PPTP_CALL 7
#define TUNNEL_FAILURE_PPTP_CDN 8

/** Immutable input configuration passed to tunnel_negotiate(). */
typedef struct {
  const char *server;
  const char *user;
  const char *password;
  const char *psk;
  int tun_mtu;
  int protocol;
  int ppp_auth;
  int mppe_mode;
  int lcp_extensions_mode;
  int sw_compression_mode;
  int multilink_mode;
  int disable_ipv6;
  int socket_protection_enabled;
  const char *pptp_helper_path;
  const char *l2tp_helper_path;
  const char *bind_iface;
  const char *bind_iface_v6;
  int l2tp_use_root;
  int l2tp_v3_ip_encap;
  int ipsec_auth_mode;
  const char *client_cert_pem;
  const char *client_key_pem;
  const char *ca_cert_pem;
  int has_custom_ca;
  int verify_server_cert;
} tunnel_config_t;

/** Negotiated link parameters and structured failure details returned by tunnel_negotiate(). */
typedef struct {
  int exit_code;
  int have_ipv4;
  int have_ipv6;
  uint8_t client_ipv4[4];
  uint8_t dns_primary_ipv4[4];
  uint8_t dns_secondary_ipv4[4];
  uint8_t client_ipv6[16];
  int client_ipv6_prefix_len;
  uint8_t dns_primary_ipv6[16];
  uint8_t dns_secondary_ipv6[16];
  int peer_ip_af;
  uint8_t peer_ip[16];
  int negotiated_mtu;
  int failure_kind;
  int failure_code;
  int failure_general_error;
} tunnel_negotiated_t;

/** Require VPN protection in VPN mode and attempt physical network binding in proxy mode. */
int util_protect_fd(int fd);
void engine_set_socket_protection_enabled(int enabled);
int engine_probe_root_access(int timeout_ms);

/** Phase 1: L2TP (IKE+L2TP+PPP) or PPTP (TCP 1723+GRE+PPP/MPPE) negotiation (no TUN fd needed). */
int tunnel_negotiate(const tunnel_config_t *cfg, tunnel_negotiated_t *out);

/* Worker-local failure: kind 1=MS-CHAP, 2=StopCCN, 3=CDN, 4=CHAP, 5=PAP, 6=PPTP-ctrl, 7=PPTP-call, 8=PPTP-cdn.
 * No peer-provided text or credentials cross this diagnostic boundary. */
void tunnel_set_failure(int kind, int code, int general_error);
void tunnel_get_failure(int out[3]);

/** Phase 2: poll loop over TUN + carrier. Call after VPN establish(). Requires prior tunnel_negotiate() success. */
int tunnel_run_loop(int tun_fd);

/** Proxy-only packet bridge. Requires prior tunnel_negotiate(). */
int tunnel_run_proxy_loop(void);
int tunnel_proxy_is_bridge_active(void);
int tunnel_proxy_enqueue_outbound_packet(const uint8_t *packet, size_t len);
ssize_t tunnel_proxy_dequeue_inbound_packet(uint8_t *packet, size_t len);
ssize_t tunnel_proxy_dequeue_inbound_packet_wait(uint8_t *packet, size_t len, int timeout_ms);
/** Configure DNS intercept forward addresses (used with tunnel VPN DNS queue). */
int tunnel_vpn_dns_set_intercept_ipv4(const char *ipv4);
int tunnel_vpn_dns_set_intercept_ipv6(const char *ipv6);
/** Wait for intercepted DNS query from tunnel thread (Kotlin services it). */
ssize_t tunnel_vpn_dns_dequeue_query_wait(uint8_t *packet, size_t len, int timeout_ms);
/** Inject DNS response bytes toward TUN via tunnel loop. */
int tunnel_vpn_dns_write_response_packet(const uint8_t *packet, size_t len);
/** Cooperative stop flag (set from JNI); poll in native loops. */
void tunnel_loop_stop(void);
int tunnel_should_stop(void);
/** Release sockets, root helpers, XFRM state, and keys if tunnel_negotiate() succeeded but the loop never ran. */
void tunnel_close_pending_session(void);

/* Do not pass secrets as format args. */
void tunnel_log(const char *fmt, ...);

/** Log to logcat and mirror to the Flutter Logs tab (when the VPN channel is attached). */
void tunnel_engine_log(int prio, const char *tag, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
void engine_notify_tunnel_ready(const char *detail);

void engine_set_java_vm(JavaVM *vm);
JavaVM *engine_get_java_vm(void);
/** Cache JNI class/method IDs; call from JNI_OnLoad or first attach. */
int engine_jni_init(JNIEnv *env);
void engine_jni_cleanup(JNIEnv *env);

#endif
