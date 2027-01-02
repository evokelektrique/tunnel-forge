/*
 * Orchestrates IKE+ESP, L2TP/PPTP, and PPP (tunnel_negotiate), then runs the data-plane poll loop
 * (tunnel_run_loop / tunnel_run_proxy_loop) over a two-adapter tunnel_carrier_t seam (L2TP and PPTP).
 */
#include "engine.h"
#include "packet_endpoint.h"
#include "vpn_dns_intercept.h"

#include <android/log.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "esp_udp.h"
#include "ikev1.h"
#include "l2tp.h"
#include "nat_t_keepalive.h"
#include "ppp.h"
#include "pptp.h"
#include "tunnel_liveness.h"

#define LOG_TAG "tunnel_engine"

static atomic_int g_stop;

typedef struct {
  int protocol;
  ike_session_t ike;
  esp_keys_t esp;
  l2tp_session_t l2tp;
  pptp_session_t pptp;
  ppp_session_t ppp;
  ppp_transport_t ppp_transport;
  int ready;
  uint64_t rx_esp_ok;
  uint64_t rx_esp_fail;
} tunnel_session_t;

static tunnel_session_t g_session;
static pthread_mutex_t g_session_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_session_in_loop = 0;

static pthread_mutex_t g_proxy_fd_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_proxy_ready_cond;
static pthread_once_t g_proxy_ready_once = PTHREAD_ONCE_INIT;
static int g_proxy_ready_cond_monotonic = 0;
static int g_proxy_packet_fd = -1;
static int g_proxy_ready_state = 0; /* 0=pending, 1=ready, -1=failed/stopped */

static void init_proxy_ready_cond(void) {
  pthread_condattr_t attr;
  int attr_ready = (pthread_condattr_init(&attr) == 0);
  if (attr_ready && pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0) {
    g_proxy_ready_cond_monotonic = 1;
  }
  (void)pthread_cond_init(&g_proxy_ready_cond, g_proxy_ready_cond_monotonic ? &attr : NULL);
  if (attr_ready) {
    pthread_condattr_destroy(&attr);
  }
}

void tunnel_proxy_attach_packet_fd(int packet_fd) {
  (void)pthread_once(&g_proxy_ready_once, init_proxy_ready_cond);
  pthread_mutex_lock(&g_proxy_fd_mu);
  if (g_proxy_packet_fd >= 0) {
    close(g_proxy_packet_fd);
  }
  g_proxy_packet_fd = packet_fd;
  g_proxy_ready_state = 0;
  pthread_mutex_unlock(&g_proxy_fd_mu);
}

void tunnel_proxy_discard_packet_fd(void) {
  (void)pthread_once(&g_proxy_ready_once, init_proxy_ready_cond);
  pthread_mutex_lock(&g_proxy_fd_mu);
  if (g_proxy_packet_fd >= 0) {
    close(g_proxy_packet_fd);
    g_proxy_packet_fd = -1;
  }
  g_proxy_ready_state = -1;
  pthread_cond_broadcast(&g_proxy_ready_cond);
  pthread_mutex_unlock(&g_proxy_fd_mu);
}

int tunnel_proxy_wait_loop_ready(int timeout_ms) {
  (void)pthread_once(&g_proxy_ready_once, init_proxy_ready_cond);
  pthread_mutex_lock(&g_proxy_fd_mu);
  if (g_proxy_ready_state == 0 && timeout_ms > 0) {
    struct timespec ts;
    clockid_t clk = g_proxy_ready_cond_monotonic ? CLOCK_MONOTONIC : CLOCK_REALTIME;
    if (clock_gettime(clk, &ts) == 0) {
      ts.tv_sec += timeout_ms / 1000;
      ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
      if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
      }
      while (g_proxy_ready_state == 0) {
        int rc = pthread_cond_timedwait(&g_proxy_ready_cond, &g_proxy_fd_mu, &ts);
        if (rc != 0)
          break;
      }
    }
  }
  int st = g_proxy_ready_state;
  pthread_mutex_unlock(&g_proxy_fd_mu);
  return st == 1 ? 1 : (st < 0 ? -1 : 0);
}

static proxy_packet_queue_ctx_t g_vpn_dns_queue;
static atomic_int g_vpn_dns_bridge_active;
static atomic_int g_vpn_dns_users;
static vpn_dns_config_t g_vpn_dns_cfg;
static pthread_mutex_t g_vpn_dns_cfg_mu = PTHREAD_MUTEX_INITIALIZER;

static void tunnel_teardown_proxy_queue(atomic_int *active_flag, atomic_int *users_count,
                                        proxy_packet_queue_ctx_t *ctx) {
  atomic_store(active_flag, 0);
  packet_endpoint_close_proxy_queue(ctx);
  while (atomic_load(users_count) > 0) {
    struct timespec ts = {.tv_sec = 0, .tv_nsec = 1000000L};
    (void)nanosleep(&ts, NULL);
  }
  packet_endpoint_destroy_proxy_queue(ctx);
}

void tunnel_loop_stop(void) { atomic_store(&g_stop, 1); }

int tunnel_should_stop(void) { return atomic_load(&g_stop) ? 1 : 0; }

static int64_t monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    return (int64_t)time(NULL) * 1000LL;
  return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

static int set_nonblock(int fd) {
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0)
    return -1;
  return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int tunnel_sanitize_mtu(int tun_mtu) {
  if (tun_mtu <= 0)
    return 0;
  if (tun_mtu < 576)
    return 576;
  if (tun_mtu > 1500)
    return 1500;
  return tun_mtu;
}

static void tunnel_format_mtu_label(int tun_mtu, char *buf, size_t cap) {
  if (tun_mtu <= 0) {
    snprintf(buf, cap, "auto");
  } else {
    snprintf(buf, cap, "%d", tun_mtu);
  }
}

static int tunnel_session_mtu(const tunnel_session_t *s) {
  if (s == NULL || s->ppp.link_mtu < 576u || s->ppp.link_mtu > 1500u)
    return 1450;
  return (int)s->ppp.link_mtu;
}

static _Thread_local int worker_failure[3];

void tunnel_set_failure(int kind, int code, int general_error) {
  worker_failure[0] = kind;
  worker_failure[1] = code;
  worker_failure[2] = general_error;
}

void tunnel_get_failure(int out[3]) { memcpy(out, worker_failure, sizeof(worker_failure)); }

static const char *tunnel_protocol_name(int protocol) {
  switch (protocol) {
  case TUNNEL_PROTOCOL_PPTP:
    return "pptp";
  case TUNNEL_PROTOCOL_L2TPV3:
    return "l2tpv3";
  case TUNNEL_PROTOCOL_L2TP:
  default:
    return "l2tp";
  }
}

static const char *tunnel_ppp_auth_name(int ppp_auth) {
  switch (ppp_auth) {
  case TUNNEL_PPP_AUTH_MSCHAPV2:
    return "mschapv2";
  case TUNNEL_PPP_AUTH_CHAP_MD5:
    return "chap-md5";
  case TUNNEL_PPP_AUTH_PAP:
    return "pap";
  case TUNNEL_PPP_AUTH_AUTO:
  default:
    return "auto";
  }
}

static const char *tunnel_mppe_mode_name(int mppe_mode) {
  switch (mppe_mode) {
  case TUNNEL_MPPE_ON:
    return "on";
  case TUNNEL_MPPE_OFF:
    return "off";
  case TUNNEL_MPPE_AUTO:
  default:
    return "auto";
  }
}

static const char *tunnel_ppp_policy_name(int mode) {
  switch (mode) {
  case TUNNEL_PPP_POLICY_ON:
    return "on";
  case TUNNEL_PPP_POLICY_OFF:
    return "off";
  case TUNNEL_PPP_POLICY_AUTO:
  default:
    return "auto";
  }
}

static int tunnel_map_ppp_error(int ppp_rc) {
  if (ppp_rc == PPP_NEGOTIATE_MPPE_FAILED)
    return TUNNEL_EXIT_MPPE_FAILED;
  if (ppp_rc == PPP_NEGOTIATE_MPPE_REQUIRED_BY_PEER)
    return TUNNEL_EXIT_MPPE_REQUIRED_BY_PEER;
  if (ppp_rc == PPP_NEGOTIATE_AUTH_MISMATCH)
    return TUNNEL_EXIT_PPP_AUTH_MISMATCH;
  if (ppp_rc == PPP_NEGOTIATE_COMPRESSION_FAILED)
    return TUNNEL_EXIT_COMPRESSION_FAILED;
  if (ppp_rc == PPP_NEGOTIATE_MULTILINK_FAILED)
    return TUNNEL_EXIT_MULTILINK_FAILED;
  if (ppp_rc == PPP_NEGOTIATE_IPV6_MTU_TOO_SMALL)
    return TUNNEL_EXIT_IPV6_MTU_TOO_SMALL;
  return TUNNEL_EXIT_PPP_FAILED;
}

static int tunnel_is_fatal_pptp_errno(int err) {
  return err == EPIPE || err == EBADF || tunnel_is_fatal_socket_errno(err);
}

static int pptp_ppp_send_cb(void *ctx, const uint8_t *ppp, size_t len) {
  pptp_session_t *s = (pptp_session_t *)ctx;
  return pptp_send_ppp(s, ppp, len);
}

static int pptp_ppp_recv_cb(void *ctx, uint8_t *out, size_t cap, int timeout_ms) {
  pptp_session_t *s = (pptp_session_t *)ctx;
  if (s == NULL)
    return -1;
  const int64_t deadline = monotonic_ms() + (int64_t)timeout_ms;
  uint8_t gre[4096];
  for (;;) {
    if (tunnel_should_stop())
      return -1;
    if (pptp_root_has_buffered_frame(&s->root)) {
      int n = pptp_root_read_gre(&s->root, gre, sizeof(gre));
      if (n < 0)
        return -2;
      if (n > 0) {
        const uint8_t *ppp_ptr = NULL;
        size_t ppp_len = 0u;
        int ex = pptp_gre_extract_ppp(&s->gre, gre, (size_t)n, &ppp_ptr, &ppp_len);
        if (ex == 1 && ppp_len <= cap) {
          memcpy(out, ppp_ptr, ppp_len);
          return (int)ppp_len;
        }
        continue;
      }
    }
    int64_t rem = deadline - monotonic_ms();
    if (rem <= 0)
      return -1;
    int slice = rem > 200 ? 200 : (int)rem;
    struct pollfd fds[2];
    fds[0].fd = s->root.from_helper_fd;
    fds[0].events = POLLIN;
    fds[1].fd = s->ctrl_fd;
    fds[1].events = POLLIN;
    int pr = poll(fds, 2u, slice);
    if (pr < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    if (pr == 0)
      continue;
    if ((fds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
      int crc = pptp_dispatch_control(s);
      if (crc == PPTP_DISPATCH_REMOTE_CLOSED || crc == PPTP_DISPATCH_ERROR)
        return -2;
    }
    if ((fds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0 && (fds[0].revents & POLLIN) == 0)
      return -2;
    if ((fds[0].revents & POLLIN) != 0) {
      int n = pptp_root_read_gre(&s->root, gre, sizeof(gre));
      if (n < 0)
        return -2;
      if (n > 0) {
        const uint8_t *ppp_ptr = NULL;
        size_t ppp_len = 0u;
        int ex = pptp_gre_extract_ppp(&s->gre, gre, (size_t)n, &ppp_ptr, &ppp_len);
        if (ex == 1 && ppp_len <= cap) {
          memcpy(out, ppp_ptr, ppp_len);
          return (int)ppp_len;
        }
      }
    }
  }
}

static void tunnel_close_session(tunnel_session_t *s, const char *reason, int send_teardown) {
  if (s == NULL)
    return;
  ppp_session_clear_secrets(&s->ppp);
  if (s->protocol == TUNNEL_PROTOCOL_PPTP) {
    pptp_close(&s->pptp, send_teardown);
    esp_keys_cleanup(&s->esp);
    s->ready = 0;
    return;
  }
  if (s->ike.esp_fd < 0 && s->ike.root == NULL) {
    esp_keys_cleanup(&s->esp);
    s->ready = 0;
    return;
  }
  if (send_teardown && (s->l2tp.tunnel_id != 0 || (s->l2tp.version == 3 && s->l2tp.v3_remote_ccid != 0u))) {
    if (l2tp_send_teardown(s->ike.esp_fd, &s->esp, (struct sockaddr *)&s->ike.peer, s->ike.peer_len, &s->l2tp) != 0) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp teardown failed during close reason=%s",
                        reason != NULL ? reason : "unknown");
    }
  }
  if (send_teardown && (s->esp.enc_key_len > 0 || s->ike.skeyid_e_len > 0)) {
    ikev1_send_delete(&s->ike, &s->esp);
  }
  esp_keys_cleanup(&s->esp);
  if (s->ike.esp_fd >= 0) {
    close(s->ike.esp_fd);
    s->ike.esp_fd = -1;
  }
  if (s->ike.root != NULL) {
    l2tp_root_stop(s->ike.root);
    free(s->ike.root);
    s->ike.root = NULL;
  }
  s->ready = 0;
}

void tunnel_close_pending_session(void) {
  pthread_mutex_lock(&g_session_mu);
  if (g_session.ready && !g_session_in_loop) {
    tunnel_close_session(&g_session, "aborted before loop", 1);
  }
  pthread_mutex_unlock(&g_session_mu);
}

static void tunnel_fill_negotiated(const tunnel_session_t *s, int exit_code, tunnel_negotiated_t *out) {
  if (out == NULL)
    return;
  memset(out, 0, sizeof(*out));
  out->exit_code = exit_code;
  int failure[3] = {0, 0, 0};
  tunnel_get_failure(failure);
  out->failure_kind = failure[0];
  out->failure_code = failure[1];
  out->failure_general_error = failure[2];
  if (exit_code != TUNNEL_EXIT_OK || s == NULL)
    return;

  out->have_ipv4 = s->ppp.have_ipv4 ? 1 : 0;
  out->have_ipv6 = s->ppp.have_ipv6 ? 1 : 0;
  memcpy(out->client_ipv4, s->ppp.local_ip, 4u);
  memcpy(out->dns_primary_ipv4, s->ppp.primary_dns, 4u);
  memcpy(out->dns_secondary_ipv4, s->ppp.secondary_dns, 4u);
  memcpy(out->client_ipv6, s->ppp.local_ipv6, 16u);
  out->client_ipv6_prefix_len = (int)s->ppp.local_ipv6_prefix_len;
  if (s->ppp.ipv6_dns_count >= 1)
    memcpy(out->dns_primary_ipv6, s->ppp.dns1_ipv6, 16u);
  if (s->ppp.ipv6_dns_count >= 2)
    memcpy(out->dns_secondary_ipv6, s->ppp.dns2_ipv6, 16u);
  out->negotiated_mtu = tunnel_session_mtu(s);

  if (s->protocol == TUNNEL_PROTOCOL_PPTP) {
    out->peer_ip_af = 4;
    memcpy(out->peer_ip, s->pptp.peer_ipv4, 4u);
  } else if (s->ike.peer.ss_family == AF_INET) {
    const struct sockaddr_in *sin = (const struct sockaddr_in *)&s->ike.peer;
    out->peer_ip_af = 4;
    memcpy(out->peer_ip, &sin->sin_addr, 4u);
  } else if (s->ike.peer.ss_family == AF_INET6) {
    const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&s->ike.peer;
    out->peer_ip_af = 6;
    memcpy(out->peer_ip, &sin6->sin6_addr, 16u);
  }
}

static int tunnel_negotiate_pptp(tunnel_session_t *s, const tunnel_config_t *cfg, int tun_mtu,
                                 int lcp_extensions_mode) {
  pptp_session_init(&s->pptp);
  s->protocol = TUNNEL_PROTOCOL_PPTP;

  int pptp_rc = pptp_connect(cfg->server, &s->pptp);
  if (pptp_rc != 0) {
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "tunnel negotiate canceled during PPTP control");
      return TUNNEL_EXIT_STOPPED;
    }
    if (pptp_rc == PPTP_CONNECT_ERR_IPV6_UNSUPPORTED) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "PPTP control rejected IPv6-only outer server");
      return TUNNEL_EXIT_PPTP_IPV6_UNSUPPORTED;
    }
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "PPTP control handshake failed");
    return TUNNEL_EXIT_PPTP_FAILED;
  }

  /* The helper runs as UID 0, so third-party VPNs can capture its GRE traffic in proxy mode. */
  const char *helper_path = cfg->pptp_helper_path != NULL ? cfg->pptp_helper_path : "";
  const char *bind_iface = cfg->bind_iface != NULL ? cfg->bind_iface : "";
  int root_rc = pptp_start_gre_helper(&s->pptp, helper_path, 1, bind_iface);
  if (root_rc != TUNNEL_EXIT_OK) {
    pptp_close(&s->pptp, 1);
    return root_rc;
  }

  memset(&s->ppp_transport, 0, sizeof(s->ppp_transport));
  s->ppp_transport.ctx = &s->pptp;
  s->ppp_transport.send_frame = pptp_ppp_send_cb;
  s->ppp_transport.recv_frame = pptp_ppp_recv_cb;
  s->ppp_transport.enable_mppe = 1;
  s->ppp_transport.auth_policy = cfg->ppp_auth;
  s->ppp_transport.mppe_mode = cfg->mppe_mode;
  s->ppp_transport.lcp_ext_mode = lcp_extensions_mode;
  s->ppp_transport.sw_compression_mode = cfg->sw_compression_mode;
  s->ppp_transport.multilink_mode = cfg->multilink_mode;
  s->ppp_transport.disable_ipv6 = cfg->disable_ipv6 ? 1 : 0;
  s->ppp_transport.manual_mtu = (tun_mtu > 0) ? 1 : 0;

  memset(&s->ppp, 0, sizeof(s->ppp));
  int ppp_rc = ppp_negotiate_over_transport(&s->ppp_transport, cfg->user, cfg->password, tun_mtu, &s->ppp);
  if (ppp_rc != 0) {
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "tunnel negotiate canceled during PPTP PPP");
      pthread_mutex_lock(&g_session_mu);
      tunnel_close_session(s, "canceled during PPTP PPP", 1);
      pthread_mutex_unlock(&g_session_mu);
      return TUNNEL_EXIT_STOPPED;
    }
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "PPTP PPP negotiation failed rc=%d", ppp_rc);
    pthread_mutex_lock(&g_session_mu);
    tunnel_close_session(s, "PPTP PPP negotiation failed", 1);
    pthread_mutex_unlock(&g_session_mu);
    return tunnel_map_ppp_error(ppp_rc);
  }

  (void)pptp_flush_gre_ack(&s->pptp);
  pthread_mutex_lock(&g_session_mu);
  s->ready = 1;
  pthread_mutex_unlock(&g_session_mu);
  tunnel_log("tunnel negotiate ok (PPTP+GRE+PPP mppe=%d comp=%d ml=%d negotiated_mtu=%d)", s->ppp.mppe.enabled ? 1 : 0,
             s->ppp.ccp_algo, (s->ppp.mp.tx_enabled || s->ppp.mp.rx_enabled) ? 1 : 0, tunnel_session_mtu(s));
  return TUNNEL_EXIT_OK;
}

int tunnel_negotiate(const tunnel_config_t *cfg, tunnel_negotiated_t *out) {
  if (cfg == NULL || cfg->server == NULL || cfg->user == NULL || cfg->password == NULL || cfg->psk == NULL) {
    tunnel_fill_negotiated(NULL, TUNNEL_EXIT_BAD_ARGS, out);
    return TUNNEL_EXIT_BAD_ARGS;
  }
  /* Release the active tunnel before replacing the shared session state. */
  pthread_mutex_lock(&g_session_mu);
  if (g_session_in_loop) {
    pthread_mutex_unlock(&g_session_mu);
    tunnel_fill_negotiated(NULL, TUNNEL_EXIT_BAD_ARGS, out);
    return TUNNEL_EXIT_BAD_ARGS;
  }
  if (g_session.ready) {
    tunnel_close_session(&g_session, "new negotiation", 1);
  }
  g_session.ready = 0;
  pthread_mutex_unlock(&g_session_mu);
  tunnel_set_failure(0, 0, 0);
  atomic_store(&g_stop, 0);
  engine_set_socket_protection_enabled(cfg->socket_protection_enabled ? 1 : 0);

  const int tun_mtu = tunnel_sanitize_mtu(cfg->tun_mtu);
  const int protocol = cfg->protocol;
  const int ppp_auth = cfg->ppp_auth;
  const int mppe_mode = cfg->mppe_mode;
  int lcp_extensions_mode = cfg->lcp_extensions_mode;
  const int sw_compression_mode = cfg->sw_compression_mode;
  const int multilink_mode = cfg->multilink_mode;
  const int disable_ipv6 = cfg->disable_ipv6 ? 1 : 0;

  /* Validate enum bounds and PPTP MPPE/auth compatibility before allocating state. */
  if (ppp_auth < TUNNEL_PPP_AUTH_AUTO || ppp_auth > TUNNEL_PPP_AUTH_PAP || mppe_mode < TUNNEL_MPPE_AUTO ||
      mppe_mode > TUNNEL_MPPE_OFF || lcp_extensions_mode < TUNNEL_PPP_POLICY_AUTO ||
      lcp_extensions_mode > TUNNEL_PPP_POLICY_OFF || sw_compression_mode < TUNNEL_PPP_POLICY_AUTO ||
      sw_compression_mode > TUNNEL_PPP_POLICY_OFF || multilink_mode < TUNNEL_PPP_POLICY_AUTO ||
      multilink_mode > TUNNEL_PPP_POLICY_OFF) {
    tunnel_fill_negotiated(NULL, TUNNEL_EXIT_BAD_ARGS, out);
    return TUNNEL_EXIT_BAD_ARGS;
  }
  if (lcp_extensions_mode == TUNNEL_PPP_POLICY_ON)
    lcp_extensions_mode = TUNNEL_PPP_POLICY_AUTO;
  if (protocol == TUNNEL_PROTOCOL_PPTP && mppe_mode == TUNNEL_MPPE_ON &&
      (ppp_auth == TUNNEL_PPP_AUTH_PAP || ppp_auth == TUNNEL_PPP_AUTH_CHAP_MD5)) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "invalid PPTP policy: MPPE On incompatible with ppp_auth=%s",
                      tunnel_ppp_auth_name(ppp_auth));
    tunnel_fill_negotiated(NULL, TUNNEL_EXIT_BAD_ARGS, out);
    return TUNNEL_EXIT_BAD_ARGS;
  }

  char mtu_label[16];
  tunnel_format_mtu_label(tun_mtu, mtu_label, sizeof(mtu_label));
  tunnel_log("tunnel negotiate protocol=%s server=%s tun_mtu=%s ppp_auth=%s mppe=%s lcp_ext=%s sw_comp=%s ml=%s",
             tunnel_protocol_name(protocol), cfg->server, mtu_label, tunnel_ppp_auth_name(ppp_auth),
             tunnel_mppe_mode_name(mppe_mode), tunnel_ppp_policy_name(lcp_extensions_mode),
             tunnel_ppp_policy_name(sw_compression_mode), tunnel_ppp_policy_name(multilink_mode));

  /* PPTP negotiates GRE+PPP directly and bypasses the IKEv1+L2TP setup path below. */
  if (protocol == TUNNEL_PROTOCOL_PPTP) {
    int rc = tunnel_negotiate_pptp(&g_session, cfg, tun_mtu, lcp_extensions_mode);
    pthread_mutex_lock(&g_session_mu);
    tunnel_fill_negotiated(&g_session, rc, out);
    pthread_mutex_unlock(&g_session_mu);
    return rc;
  }
  if (protocol != TUNNEL_PROTOCOL_L2TP && protocol != TUNNEL_PROTOCOL_L2TPV3) {
    tunnel_fill_negotiated(NULL, TUNNEL_EXIT_BAD_ARGS, out);
    return TUNNEL_EXIT_BAD_ARGS;
  }

  g_session.protocol = protocol;
  memset(&g_session.ike, 0, sizeof(g_session.ike));
  g_session.ike.esp_fd = -1;
  memset(&g_session.esp, 0, sizeof(g_session.esp));

  l2tp_root_config_t l2tp_cfg;
  memset(&l2tp_cfg, 0, sizeof(l2tp_cfg));
  l2tp_cfg.use_root = cfg->l2tp_use_root ? 1 : 0;
  l2tp_cfg.v3_ip_encap = (protocol == TUNNEL_PROTOCOL_L2TPV3 && l2tp_cfg.use_root && cfg->l2tp_v3_ip_encap) ? 1 : 0;
  if (cfg->l2tp_helper_path != NULL)
    snprintf(l2tp_cfg.helper_path, sizeof(l2tp_cfg.helper_path), "%s", cfg->l2tp_helper_path);
  if (cfg->bind_iface != NULL)
    snprintf(l2tp_cfg.bind_iface, sizeof(l2tp_cfg.bind_iface), "%s", cfg->bind_iface);
  if (cfg->bind_iface_v6 != NULL)
    snprintf(l2tp_cfg.bind_iface_v6, sizeof(l2tp_cfg.bind_iface_v6), "%s", cfg->bind_iface_v6);

  ike_auth_config_t auth_cfg;
  memset(&auth_cfg, 0, sizeof(auth_cfg));
  auth_cfg.auth_mode = cfg->ipsec_auth_mode;
  auth_cfg.psk = cfg->psk;
  auth_cfg.has_custom_ca = cfg->has_custom_ca ? 1 : 0;
  auth_cfg.verify_server_cert = cfg->verify_server_cert ? 1 : 0;
  /* Treat empty PEM strings as absent so cert loaders fail cleanly on missing credentials. */
  if (auth_cfg.auth_mode == TUNNEL_IPSEC_AUTH_CERT) {
    auth_cfg.client_cert_pem =
        (cfg->client_cert_pem != NULL && cfg->client_cert_pem[0] != '\0') ? cfg->client_cert_pem : NULL;
    auth_cfg.client_key_pem =
        (cfg->client_key_pem != NULL && cfg->client_key_pem[0] != '\0') ? cfg->client_key_pem : NULL;
    auth_cfg.ca_cert_pem = (cfg->ca_cert_pem != NULL && cfg->ca_cert_pem[0] != '\0') ? cfg->ca_cert_pem : NULL;
  }

  int ike_rc = ikev1_connect_auth(cfg->server, &auth_cfg, &g_session.ike, &g_session.esp, &l2tp_cfg, disable_ipv6);
  if (ike_rc != 0) {
    int rc = TUNNEL_EXIT_IKE_FAILED;
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "tunnel negotiate canceled during IKE");
      rc = TUNNEL_EXIT_STOPPED;
    } else if (ike_rc == IKE_CONNECT_ERR_IPV6_NATT_REQUIRED) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ikev1_connect failed: IPv6 peer requires IPsec NAT-T");
      rc = TUNNEL_EXIT_IPV6_NATT_REQUIRED;
    } else if (ike_rc == IKE_CONNECT_ERR_CERT_VERIFY_FAILED) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ikev1_connect failed: server certificate verification failed");
      rc = TUNNEL_EXIT_CERT_VERIFY_FAILED;
    } else if (ike_rc == IKE_CONNECT_ERR_CERT_INVALID) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ikev1_connect failed: invalid client certificate, key, or CA");
      rc = TUNNEL_EXIT_CERT_INVALID;
    } else {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                        "ikev1_connect failed (IPsec/IKE). Filter logcat: adb logcat -s tunnel_engine:V");
    }
    tunnel_fill_negotiated(NULL, rc, out);
    return rc;
  }

  memset(&g_session.l2tp, 0, sizeof(g_session.l2tp));
  g_session.l2tp.version = (protocol == TUNNEL_PROTOCOL_L2TPV3) ? 3 : 2;
  g_session.l2tp.v3_ip_encap = l2tp_cfg.v3_ip_encap ? 1 : 0;
  if (l2tp_handshake(g_session.ike.esp_fd, &g_session.esp, (struct sockaddr *)&g_session.ike.peer,
                     g_session.ike.peer_len, &g_session.l2tp) != 0) {
    int rc = TUNNEL_EXIT_L2TP_FAILED;
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "tunnel negotiate canceled during %s",
                        protocol == TUNNEL_PROTOCOL_L2TPV3 ? "L2TPv3" : "L2TP");
      pthread_mutex_lock(&g_session_mu);
      tunnel_close_session(&g_session, "canceled during L2TP", 0);
      pthread_mutex_unlock(&g_session_mu);
      rc = TUNNEL_EXIT_STOPPED;
    } else {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "%s handshake failed",
                        protocol == TUNNEL_PROTOCOL_L2TPV3 ? "L2TPv3" : "L2TP");
      pthread_mutex_lock(&g_session_mu);
      tunnel_close_session(&g_session, "L2TP handshake failed", 0);
      pthread_mutex_unlock(&g_session_mu);
    }
    tunnel_fill_negotiated(NULL, rc, out);
    return rc;
  }

  memset(&g_session.ppp, 0, sizeof(g_session.ppp));
  int effective_tun_mtu = tun_mtu;
  int outer_is_v6 = (g_session.ike.peer.ss_family == AF_INET6) ? 1 : 0;
  /* Honor kernel XFRM path-MTU ceiling while preserving IPv6's 1280B floor when enabled. */
  if (g_session.ike.xfrm_max_tun_mtu > 0) {
    int xfrm_cap = g_session.ike.xfrm_max_tun_mtu;
    if (protocol == TUNNEL_PROTOCOL_L2TPV3) {
      /* Account for up to 12 extra bytes (8B cookie + 4B L2SS) in RFC 3931 UDP data header. */
      xfrm_cap = (xfrm_cap > 588) ? (xfrm_cap - 12) : 576;
    }
    int auto_cap = outer_is_v6 ? 1360 : 1380;
    if (effective_tun_mtu <= 0) {
      effective_tun_mtu = (xfrm_cap < auto_cap) ? xfrm_cap : auto_cap;
      if (!disable_ipv6 && effective_tun_mtu < 1280 && xfrm_cap >= 1280)
        effective_tun_mtu = 1280;
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "%s Kernel XFRM auto MTU=%d (max=%d outer_v6=%d)",
                        protocol == TUNNEL_PROTOCOL_L2TPV3 ? "L2TPv3" : "L2TP", effective_tun_mtu, xfrm_cap,
                        outer_is_v6);
    } else if (effective_tun_mtu > xfrm_cap) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                        "%s Kernel XFRM clamped tun_mtu=%d -> %d (avoid inner fragmentation)",
                        protocol == TUNNEL_PROTOCOL_L2TPV3 ? "L2TPv3" : "L2TP", effective_tun_mtu, xfrm_cap);
      effective_tun_mtu = xfrm_cap;
    }
  } else if (effective_tun_mtu <= 0) {
    /* Reserve NAT-T + ESP + UDP + L2TP + PPP/MP overhead so outer packets stay under a 1500B link MTU. */
    effective_tun_mtu = (outer_is_v6 || protocol == TUNNEL_PROTOCOL_L2TPV3) ? 1360 : 1380;
    tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "%s userspace auto MTU=%d (outer_v6=%d)",
                      protocol == TUNNEL_PROTOCOL_L2TPV3 ? "L2TPv3" : "L2TP", effective_tun_mtu, outer_is_v6);
  }

  l2tp_init_ppp_transport(&g_session.l2tp, &g_session.ppp_transport, ppp_auth, lcp_extensions_mode, sw_compression_mode,
                          multilink_mode, disable_ipv6);
  g_session.ppp_transport.manual_mtu = (tun_mtu > 0) ? 1 : 0;
  int ppp_rc = ppp_negotiate_over_transport(&g_session.ppp_transport, cfg->user, cfg->password, effective_tun_mtu,
                                            &g_session.ppp);
  if (ppp_rc != 0) {
    int rc;
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "tunnel negotiate canceled during PPP");
      pthread_mutex_lock(&g_session_mu);
      tunnel_close_session(&g_session, "canceled during PPP", 1);
      pthread_mutex_unlock(&g_session_mu);
      rc = TUNNEL_EXIT_STOPPED;
    } else {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "PPP negotiation failed rc=%d", ppp_rc);
      pthread_mutex_lock(&g_session_mu);
      tunnel_close_session(&g_session, "PPP negotiation failed", 1);
      pthread_mutex_unlock(&g_session_mu);
      rc = tunnel_map_ppp_error(ppp_rc);
    }
    tunnel_fill_negotiated(NULL, rc, out);
    return rc;
  }

  pthread_mutex_lock(&g_session_mu);
  g_session.ready = 1;
  tunnel_log("tunnel negotiate ok (IKE+%s+PPP negotiated_mtu=%d)",
             protocol == TUNNEL_PROTOCOL_L2TPV3 ? "L2TPv3" : "L2TP", tunnel_session_mtu(&g_session));
  tunnel_fill_negotiated(&g_session, TUNNEL_EXIT_OK, out);
  pthread_mutex_unlock(&g_session_mu);
  return TUNNEL_EXIT_OK;
}

/* ---------------- Two-adapter Tunnel Carrier Seam (L2TP & PPTP) ---------------- */

#define TUNNEL_CARRIER_OK 0
#define TUNNEL_CARRIER_INBOUND_ACTIVITY 1
#define TUNNEL_CARRIER_STOP_LOOP 2

typedef struct {
  void *ctx;
  void (*prepare)(void *ctx, packet_endpoint_t *endpoint);
  int (*poll_fds)(void *ctx, struct pollfd out[2], int *has_buffered_out);
  int (*handle_events)(void *ctx, const struct pollfd *fds, int nfds, int has_buffered, packet_endpoint_t *endpoint,
                       uint8_t *rx_buf, size_t rx_cap, int *exit_code_out, const char **close_reason_out,
                       int *send_teardown_out);
  int (*has_pending_rx)(void *ctx);
  int (*flush_pending_rx)(void *ctx, int64_t now_ms, packet_endpoint_t *endpoint, int *exit_code_out,
                          const char **close_reason_out, int *send_teardown_out);
  int (*send_ip_packet)(void *ctx, const uint8_t *ip_packet, size_t len, int *fatal_out, int *err_out);
  int (*on_idle_tick)(void *ctx, time_t now, time_t last_outbound_to_peer, int *outbound_sent_out);
  int (*send_liveness_probe)(void *ctx, uint8_t probe_id);
  void (*rx_stats)(void *ctx, uint64_t *ok_out, uint64_t *fail_out);
  void (*close)(void *ctx, const char *reason, int send_teardown);
} tunnel_carrier_t;

static ssize_t tunnel_l2tp_read_next_dgram(int esp_fd, l2tp_root_t *root, int is_stream, int burst, uint8_t *buf,
                                           size_t cap, int *out_err) {
  if (out_err != NULL)
    *out_err = 0;
  if (is_stream) {
    int rn = l2tp_root_stream_read_nonblock(root, buf, cap);
    if (rn < 0 && out_err != NULL)
      *out_err = errno;
    return (ssize_t)rn;
  }
  for (;;) {
    ssize_t n = recv(esp_fd, buf, cap, burst > 0 ? MSG_DONTWAIT : 0);
    if (n == 0)
      return -2;
    if (n < 0) {
      int recv_err = errno;
      if (recv_err == EINTR)
        continue;
      if (recv_err == EAGAIN || recv_err == EWOULDBLOCK)
        return 0;
      if (out_err != NULL)
        *out_err = recv_err;
      return -1;
    }
    return n;
  }
}

static void l2tp_carrier_prepare(void *ctx, packet_endpoint_t *endpoint) {
  tunnel_session_t *s = (tunnel_session_t *)ctx;
  s->rx_esp_ok = 0u;
  s->rx_esp_fail = 0u;
  const int is_stream = l2tp_root_is_stream_active(s->ike.root);
  if (!is_stream && s->ike.esp_fd >= 0 && set_nonblock(s->ike.esp_fd) != 0) {
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "esp nonblock failed: errno=%d", errno);
  }
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "tunnel poll loop: endpoint=%s fd=%d esp_fd=%d stream=%d udp_encap=%d",
                    endpoint != NULL && endpoint->name != NULL ? endpoint->name : "unknown",
                    packet_endpoint_poll_fd(endpoint), is_stream ? l2tp_root_stream_fd(s->ike.root) : s->ike.esp_fd,
                    is_stream, s->esp.udp_encap ? 1 : 0);
}

static int l2tp_carrier_poll_fds(void *ctx, struct pollfd out[2], int *has_buffered_out) {
  tunnel_session_t *s = (tunnel_session_t *)ctx;
  const int is_stream = l2tp_root_is_stream_active(s->ike.root);
  out[0].fd = is_stream ? l2tp_root_stream_fd(s->ike.root) : s->ike.esp_fd;
  out[0].events = POLLIN;
  out[0].revents = 0;
  *has_buffered_out = (is_stream && l2tp_root_has_buffered_frame(s->ike.root)) ? 1 : 0;
  return 1;
}

/* Handle L2TP/ESP poll errors and drain up to 64 inbound ESP packets per wakeup. */
static int l2tp_carrier_handle_events(void *ctx, const struct pollfd *fds, int nfds, int has_buffered,
                                      packet_endpoint_t *endpoint, uint8_t *rx_buf, size_t rx_cap, int *exit_code_out,
                                      const char **close_reason_out, int *send_teardown_out) {
  (void)nfds;
  tunnel_session_t *s = (tunnel_session_t *)ctx;
  const int is_stream = l2tp_root_is_stream_active(s->ike.root);

  if ((fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
    /* Treat root-helper pipe hangup without pending data and fatal socket errors as network loss. */
    if (is_stream) {
      if ((fds[0].revents & POLLIN) == 0) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "l2tp root helper pipe closed revents=0x%x", fds[0].revents);
        *exit_code_out = TUNNEL_EXIT_NETWORK_LOST;
        *close_reason_out = "l2tp helper closed";
        *send_teardown_out = 0;
        return TUNNEL_CARRIER_STOP_LOOP;
      }
    } else {
      int so_err = 0;
      socklen_t so_len = sizeof(so_err);
      if (getsockopt(s->ike.esp_fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0)
        so_err = errno;
      if (tunnel_is_fatal_esp_poll_event((fds[0].revents & (POLLHUP | POLLNVAL)) != 0, so_err)) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "esp socket error revents=0x%x so_error=%d", fds[0].revents,
                          so_err);
        *exit_code_out = TUNNEL_EXIT_NETWORK_LOST;
        *close_reason_out = "esp socket error";
        *send_teardown_out = 0;
        return TUNNEL_CARRIER_STOP_LOOP;
      }
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "esp socket transient error revents=0x%x so_error=%d; continuing",
                        fds[0].revents, so_err);
    }
  }

  if ((fds[0].revents & POLLIN) == 0 && !has_buffered)
    return TUNNEL_CARRIER_OK;

  int saw_inbound = 0;
  /* Cap ingress burst at 64 packets so outbound TUN writes stay responsive under heavy RX. */
  for (int burst = 0; burst < 64; burst++) {
    int recv_err = 0;
    ssize_t n = tunnel_l2tp_read_next_dgram(s->ike.esp_fd, s->ike.root, is_stream, burst, rx_buf, rx_cap, &recv_err);
    if (n == -2) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "esp socket closed (EOF)");
      *exit_code_out = TUNNEL_EXIT_NETWORK_LOST;
      *close_reason_out = "esp socket eof";
      *send_teardown_out = 0;
      return TUNNEL_CARRIER_STOP_LOOP;
    }
    if (n < 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "esp recv failed errno=%d", recv_err);
      if (is_stream || tunnel_is_fatal_socket_errno(recv_err)) {
        *exit_code_out = TUNNEL_EXIT_NETWORK_LOST;
        *close_reason_out = "esp recv network lost";
        *send_teardown_out = 0;
        return TUNNEL_CARRIER_STOP_LOOP;
      }
      break;
    }
    if (n == 0)
      break;
    /* Drop RFC 3948 1-byte NAT-T keepalives before ESP decryption to avoid false rx_esp_fail counts. */
    if (s->esp.udp_encap && esp_is_nat_keepalive_probe(rx_buf, (size_t)n))
      continue;

    uint8_t plain[65536];
    size_t plain_len = sizeof(plain);
    if (esp_try_decrypt(&s->esp, rx_buf, (size_t)n, plain, &plain_len) == 0 && plain_len > 0) {
      s->rx_esp_ok++;
      saw_inbound = 1;
      int dispatch_rc = l2tp_dispatch_incoming(s->ike.esp_fd, &s->esp, (struct sockaddr *)&s->ike.peer, s->ike.peer_len,
                                               &s->l2tp, plain, plain_len, endpoint, &s->ppp_transport, &s->ppp);
      if (tunnel_should_stop())
        return TUNNEL_CARRIER_STOP_LOOP;
      if (dispatch_rc == L2TP_DISPATCH_REMOTE_CLOSED || dispatch_rc == PPP_DISPATCH_PEER_CLOSED) {
        tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "peer requested %s tunnel teardown",
                          dispatch_rc == PPP_DISPATCH_PEER_CLOSED ? "PPP LCP" : "L2TP");
        *exit_code_out = TUNNEL_EXIT_PEER_CLOSED;
        *close_reason_out = "peer teardown";
        *send_teardown_out = 1;
        return TUNNEL_CARRIER_STOP_LOOP;
      }
      if (dispatch_rc < 0 && errno != EBADF && tunnel_is_fatal_socket_errno(errno)) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "l2tp reply send failed errno=%d", errno);
        *exit_code_out = TUNNEL_EXIT_NETWORK_LOST;
        *close_reason_out = "l2tp reply network lost";
        *send_teardown_out = 0;
        return TUNNEL_CARRIER_STOP_LOOP;
      }
    } else {
      /* Rate-limit decrypt failure logs to avoid logcat flooding on spoofed or stale-SPI traffic. */
      s->rx_esp_fail++;
      static time_t s_last_esp_plain_warn;
      time_t now = time(NULL);
      if (now - s_last_esp_plain_warn >= 3) {
        s_last_esp_plain_warn = now;
        char detail[160];
        esp_decrypt_last_fail_snprint(detail, sizeof(detail));
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "esp recv n=%zd no plaintext: %s", n, detail);
      }
    }
  }
  return saw_inbound ? TUNNEL_CARRIER_INBOUND_ACTIVITY : TUNNEL_CARRIER_OK;
}

static int l2tp_carrier_send_ip(void *ctx, const uint8_t *ip_packet, size_t len, int *fatal_out, int *err_out) {
  tunnel_session_t *s = (tunnel_session_t *)ctx;
  errno = 0;
  int rc = ppp_encapsulate_and_send_over_transport(&s->ppp_transport, &s->ppp, ip_packet, len);
  if (rc < 0) {
    int err = errno;
    if (err_out != NULL)
      *err_out = err;
    if (fatal_out != NULL)
      *fatal_out = tunnel_is_fatal_socket_errno(err) ? 1 : 0;
  }
  return rc;
}

static int l2tp_carrier_idle_tick(void *ctx, time_t now, time_t last_outbound_to_peer, int *outbound_sent_out) {
  tunnel_session_t *s = (tunnel_session_t *)ctx;
  const int natt_enabled = ((s->esp.udp_encap && s->esp.enc_key_len) || (s->ike.root != NULL && s->ike.nat_t));
  if (!natt_enabled || !nat_t_keepalive_is_due(now, last_outbound_to_peer, NAT_T_KEEPALIVE_INTERVAL_SECS))
    return 0;
  uint8_t keepalive[1];
  const size_t keepalive_len = nat_t_keepalive_write_probe(keepalive, sizeof(keepalive));
  if (keepalive_len == 0u)
    return 0;
  ssize_t sent = -1;
  int send_err = 0;
  if (!s->esp.enc_key_len && s->ike.root != NULL) {
    sent = (l2tp_root_ike_send_async(s->ike.root, keepalive, keepalive_len, 0) == 0) ? (ssize_t)keepalive_len : -1;
    send_err = errno;
  } else if (s->esp.io_send != NULL) {
    sent = (ssize_t)s->esp.io_send(s->esp.io_ctx, keepalive, keepalive_len);
    send_err = errno;
  } else {
    sent = send(s->ike.esp_fd, keepalive, keepalive_len, 0);
    send_err = errno;
  }
  if (sent == (ssize_t)keepalive_len) {
    *outbound_sent_out = 1;
    return 0;
  }
  tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "nat-t keepalive send failed sent=%zd want=%zu errno=%d", sent,
                    keepalive_len, send_err);
  return tunnel_is_fatal_socket_errno(send_err) ? -1 : 0;
}

static int l2tp_carrier_liveness_probe(void *ctx, uint8_t probe_id) {
  tunnel_session_t *s = (tunnel_session_t *)ctx;
  if (l2tp_send_hello(s->ike.esp_fd, &s->esp, (struct sockaddr *)&s->ike.peer, s->ike.peer_len, &s->l2tp) < 0 &&
      tunnel_is_fatal_socket_errno(errno)) {
    return -1;
  }
  if (ppp_send_lcp_echo_request_over_transport(&s->ppp_transport, &s->ppp, probe_id) < 0 &&
      tunnel_is_fatal_socket_errno(errno)) {
    return -1;
  }
  return 0;
}

static void l2tp_carrier_rx_stats(void *ctx, uint64_t *ok_out, uint64_t *fail_out) {
  const tunnel_session_t *s = (const tunnel_session_t *)ctx;
  if (ok_out != NULL)
    *ok_out = s->rx_esp_ok;
  if (fail_out != NULL)
    *fail_out = s->rx_esp_fail;
}

static int session_carrier_has_pending_rx(void *ctx) {
  const tunnel_session_t *s = (const tunnel_session_t *)ctx;
  return (s != NULL && (ppp_mp_has_pending_rx(&s->ppp.mp) || ppp_has_pending_comp_rx(&s->ppp))) ? 1 : 0;
}

static int session_carrier_flush_pending_rx(void *ctx, int64_t now_ms, packet_endpoint_t *endpoint, int *exit_code_out,
                                            const char **close_reason_out, int *send_teardown_out) {
  tunnel_session_t *s = (tunnel_session_t *)ctx;
  if (s == NULL)
    return TUNNEL_CARRIER_OK;
  errno = 0;
  int frc = ppp_flush_pending_mp_over_transport(&s->ppp_transport, &s->ppp, now_ms, endpoint);
  if (tunnel_should_stop())
    return TUNNEL_CARRIER_STOP_LOOP;
  if (frc < 0) {
    int err = errno;
    int is_fatal = (s->protocol == TUNNEL_PROTOCOL_PPTP) ? tunnel_is_fatal_pptp_errno(err)
                                                         : (err != EBADF && tunnel_is_fatal_socket_errno(err));
    if (is_fatal) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "mp pending flush failed errno=%d", err);
      *exit_code_out = TUNNEL_EXIT_NETWORK_LOST;
      *close_reason_out = "mp flush network lost";
      *send_teardown_out = 0;
      return TUNNEL_CARRIER_STOP_LOOP;
    }
    return TUNNEL_CARRIER_OK;
  }
  return (frc > 0) ? TUNNEL_CARRIER_INBOUND_ACTIVITY : TUNNEL_CARRIER_OK;
}

static void session_carrier_close(void *ctx, const char *reason, int send_teardown) {
  pthread_mutex_lock(&g_session_mu);
  tunnel_close_session((tunnel_session_t *)ctx, reason, send_teardown);
  pthread_mutex_unlock(&g_session_mu);
}

static void pptp_carrier_prepare(void *ctx, packet_endpoint_t *endpoint) {
  tunnel_session_t *s = (tunnel_session_t *)ctx;
  tunnel_engine_log(
      ANDROID_LOG_DEBUG, LOG_TAG, "tunnel poll loop (pptp): endpoint=%s fd=%d gre_fd=%d ctrl_fd=%d mppe=%d",
      endpoint != NULL && endpoint->name != NULL ? endpoint->name : "unknown", packet_endpoint_poll_fd(endpoint),
      s->pptp.root.from_helper_fd, s->pptp.ctrl_fd, s->ppp.mppe.enabled ? 1 : 0);
}

static int pptp_carrier_poll_fds(void *ctx, struct pollfd out[2], int *has_buffered_out) {
  tunnel_session_t *s = (tunnel_session_t *)ctx;
  out[0].fd = s->pptp.root.from_helper_fd;
  out[0].events = POLLIN;
  out[0].revents = 0;
  out[1].fd = s->pptp.ctrl_fd;
  out[1].events = POLLIN;
  out[1].revents = 0;
  *has_buffered_out = pptp_root_has_buffered_frame(&s->pptp.root) ? 1 : 0;
  return 2;
}

static int pptp_carrier_handle_events(void *ctx, const struct pollfd *fds, int nfds, int has_buffered,
                                      packet_endpoint_t *endpoint, uint8_t *rx_buf, size_t rx_cap, int *exit_code_out,
                                      const char **close_reason_out, int *send_teardown_out) {
  tunnel_session_t *s = (tunnel_session_t *)ctx;
  int saw_inbound = 0;

  if ((fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (fds[0].revents & POLLIN) == 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "pptp gre helper pipe closed revents=0x%x", fds[0].revents);
    *exit_code_out = TUNNEL_EXIT_NETWORK_LOST;
    *close_reason_out = "pptp gre helper closed";
    *send_teardown_out = 0;
    return TUNNEL_CARRIER_STOP_LOOP;
  }

  if (nfds >= 2 && (fds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0) {
    int crc = pptp_dispatch_control(&s->pptp);
    if (crc == PPTP_DISPATCH_INBOUND_ACTIVITY) {
      saw_inbound = 1;
    } else if (crc == PPTP_DISPATCH_REMOTE_CLOSED) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "peer requested PPTP teardown");
      *exit_code_out = TUNNEL_EXIT_PEER_CLOSED;
      *close_reason_out = "pptp peer teardown";
      *send_teardown_out = 0;
      return TUNNEL_CARRIER_STOP_LOOP;
    } else if (crc == PPTP_DISPATCH_ERROR) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "pptp control socket error errno=%d", errno);
      *exit_code_out = TUNNEL_EXIT_NETWORK_LOST;
      *close_reason_out = "pptp control error";
      *send_teardown_out = 0;
      return TUNNEL_CARRIER_STOP_LOOP;
    }
  }

  if ((fds[0].revents & POLLIN) == 0 && !has_buffered)
    return saw_inbound ? TUNNEL_CARRIER_INBOUND_ACTIVITY : TUNNEL_CARRIER_OK;

  for (int burst = 0; burst < 64; burst++) {
    int gn = pptp_root_read_gre(&s->pptp.root, rx_buf, rx_cap);
    if (gn < 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "pptp gre helper read failed errno=%d", errno);
      *exit_code_out = TUNNEL_EXIT_NETWORK_LOST;
      *close_reason_out = "pptp gre read failed";
      *send_teardown_out = 0;
      return TUNNEL_CARRIER_STOP_LOOP;
    }
    if (gn == 0)
      break;
    const uint8_t *ppp_ptr = NULL;
    size_t ppp_len = 0u;
    int ex = pptp_gre_extract_ppp(&s->pptp.gre, rx_buf, (size_t)gn, &ppp_ptr, &ppp_len);
    if (ex == 1) {
      saw_inbound = 1;
      int drc = ppp_dispatch_ppp_frame_over_transport(&s->ppp_transport, &s->ppp, ppp_ptr, ppp_len, endpoint);
      if (tunnel_should_stop())
        return TUNNEL_CARRIER_STOP_LOOP;
      if (drc == PPP_DISPATCH_PEER_CLOSED) {
        tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "peer requested PPP LCP teardown");
        *exit_code_out = TUNNEL_EXIT_PEER_CLOSED;
        *close_reason_out = "peer teardown";
        *send_teardown_out = 0;
        return TUNNEL_CARRIER_STOP_LOOP;
      }
      if (drc < 0 && errno != EBADF && tunnel_is_fatal_pptp_errno(errno)) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "pptp ppp reply send failed errno=%d", errno);
        *exit_code_out = TUNNEL_EXIT_NETWORK_LOST;
        *close_reason_out = "pptp ppp reply failed";
        *send_teardown_out = 0;
        return TUNNEL_CARRIER_STOP_LOOP;
      }
    }
  }
  if (pptp_flush_gre_ack(&s->pptp) < 0 && tunnel_is_fatal_pptp_errno(errno)) {
    if (tunnel_should_stop())
      return TUNNEL_CARRIER_STOP_LOOP;
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "pptp gre ack flush failed errno=%d", errno);
    *exit_code_out = TUNNEL_EXIT_NETWORK_LOST;
    *close_reason_out = "pptp gre ack failed";
    *send_teardown_out = 0;
    return TUNNEL_CARRIER_STOP_LOOP;
  }
  return saw_inbound ? TUNNEL_CARRIER_INBOUND_ACTIVITY : TUNNEL_CARRIER_OK;
}

static int pptp_carrier_send_ip(void *ctx, const uint8_t *ip_packet, size_t len, int *fatal_out, int *err_out) {
  tunnel_session_t *s = (tunnel_session_t *)ctx;
  errno = 0;
  int rc = ppp_encapsulate_and_send_over_transport(&s->ppp_transport, &s->ppp, ip_packet, len);
  if (rc < 0) {
    int err = errno;
    if (err_out != NULL)
      *err_out = err;
    if (fatal_out != NULL)
      *fatal_out = tunnel_is_fatal_pptp_errno(err) ? 1 : 0;
  }
  return rc;
}

static int pptp_carrier_idle_tick(void *ctx, time_t now, time_t last_outbound_to_peer, int *outbound_sent_out) {
  (void)ctx;
  (void)now;
  (void)last_outbound_to_peer;
  (void)outbound_sent_out;
  return 0;
}

static int pptp_carrier_liveness_probe(void *ctx, uint8_t probe_id) {
  tunnel_session_t *s = (tunnel_session_t *)ctx;
  if (pptp_send_echo_request(&s->pptp) < 0 && tunnel_is_fatal_pptp_errno(errno))
    return -1;
  if (ppp_send_lcp_echo_request_over_transport(&s->ppp_transport, &s->ppp, probe_id) < 0 &&
      tunnel_is_fatal_pptp_errno(errno)) {
    return -1;
  }
  return 0;
}

static void tunnel_init_carrier_for_session(tunnel_session_t *s, tunnel_carrier_t *carrier) {
  memset(carrier, 0, sizeof(*carrier));
  carrier->ctx = s;
  carrier->has_pending_rx = session_carrier_has_pending_rx;
  carrier->flush_pending_rx = session_carrier_flush_pending_rx;
  carrier->close = session_carrier_close;
  if (s->protocol == TUNNEL_PROTOCOL_PPTP) {
    carrier->prepare = pptp_carrier_prepare;
    carrier->poll_fds = pptp_carrier_poll_fds;
    carrier->handle_events = pptp_carrier_handle_events;
    carrier->send_ip_packet = pptp_carrier_send_ip;
    carrier->on_idle_tick = pptp_carrier_idle_tick;
    carrier->send_liveness_probe = pptp_carrier_liveness_probe;
  } else {
    carrier->prepare = l2tp_carrier_prepare;
    carrier->poll_fds = l2tp_carrier_poll_fds;
    carrier->handle_events = l2tp_carrier_handle_events;
    carrier->send_ip_packet = l2tp_carrier_send_ip;
    carrier->on_idle_tick = l2tp_carrier_idle_tick;
    carrier->send_liveness_probe = l2tp_carrier_liveness_probe;
    carrier->rx_stats = l2tp_carrier_rx_stats;
  }
}

/* Carrier-agnostic dataplane poll loop shared by L2TP, PPTP, TUN, proxy-queue, and host C tests. */
static int tunnel_run_loop_with_carrier(tunnel_carrier_t *carrier, int tun_fd, packet_endpoint_t *endpoint) {
  if (atomic_load(&g_stop)) {
    if (carrier != NULL && carrier->close != NULL)
      carrier->close(carrier->ctx, "stopped before loop", 1);
    return TUNNEL_EXIT_OK;
  }

  pthread_mutex_lock(&g_vpn_dns_cfg_mu);
  vpn_dns_config_t loop_dns_cfg = g_vpn_dns_cfg;
  pthread_mutex_unlock(&g_vpn_dns_cfg_mu);

  /* Snapshot DNS intercept flags per loop run so mid-session setting edits cannot race. */
  int vpn_dns_enabled_for_loop = 0;
  packet_endpoint_t vpn_dns_endpoint;
  if (tun_fd >= 0 && (loop_dns_cfg.intercept_v4_enabled || loop_dns_cfg.intercept_v6_enabled)) {
    if (packet_endpoint_init_proxy_queue(&vpn_dns_endpoint, &g_vpn_dns_queue) == 0) {
      atomic_store(&g_vpn_dns_bridge_active, 1);
      vpn_dns_enabled_for_loop = 1;
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "vpn dns intercept active");
    } else {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "vpn dns intercept disabled: queue init errno=%d", errno);
    }
  }

  const int endpoint_fd = packet_endpoint_poll_fd(endpoint);
  const int vpn_dns_fd = vpn_dns_enabled_for_loop ? packet_endpoint_poll_fd(&vpn_dns_endpoint) : -1;
  if (endpoint_fd >= 0 && set_nonblock(endpoint_fd) != 0) {
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "endpoint nonblock failed: errno=%d", errno);
  }
  if (carrier->prepare != NULL)
    carrier->prepare(carrier->ctx, endpoint);
  if (tun_fd >= 0) {
    engine_notify_tunnel_ready("TUN interface ready; tunnel loop active");
  }

  uint8_t tun_buf[65536];
  uint8_t carrier_rx_buf[65536];
  uint8_t vpn_dns_response_buf[65536];
  uint8_t vpn_dns_pending_response[65536];
  size_t vpn_dns_pending_response_len = 0u;
  time_t last_outbound_to_peer = time(NULL);
  uint64_t tx_ip_pkts = 0u;
  uint64_t tx_ip_err = 0u;
  tunnel_liveness_t liveness;
  tunnel_liveness_init(&liveness, monotonic_ms());

  int exit_code = TUNNEL_EXIT_OK;
  int send_teardown = 1;
  const char *close_reason = "tunnel stopped";

  while (!atomic_load(&g_stop)) {
    /* Flush buffered DNS responses before arming POLLOUT so TUN writes never stall reads. */
    if (vpn_dns_enabled_for_loop && vpn_dns_pending_response_len > 0u) {
      vpn_dns_try_write_pending_response(endpoint, vpn_dns_pending_response, &vpn_dns_pending_response_len);
    }

    struct pollfd fds[4];
    fds[0].fd = endpoint_fd;
    fds[0].events = POLLIN | (vpn_dns_pending_response_len > 0u ? POLLOUT : 0);
    fds[0].revents = 0;

    int carrier_has_buffered = 0;
    int carrier_nfds = carrier->poll_fds(carrier->ctx, &fds[1], &carrier_has_buffered);
    if (carrier_nfds < 0)
      carrier_nfds = 0;
    if (carrier_nfds > 2)
      carrier_nfds = 2;

    nfds_t nfds = (nfds_t)(1 + carrier_nfds);
    int dns_idx = -1;
    if (vpn_dns_enabled_for_loop) {
      dns_idx = (int)nfds;
      fds[nfds].fd = vpn_dns_fd;
      fds[nfds].events = POLLIN;
      fds[nfds].revents = 0;
      nfds++;
    }

    int poll_timeout = carrier_has_buffered
                           ? 0
                           : ((carrier->has_pending_rx != NULL && carrier->has_pending_rx(carrier->ctx)) ? 20 : 500);
    int pr = poll(fds, nfds, poll_timeout);
    if (pr < 0) {
      if (errno == EINTR)
        continue;
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "poll failed errno=%d, closing session", errno);
      exit_code = TUNNEL_EXIT_POLL_ERROR;
      close_reason = "poll error";
      send_teardown = 0;
      break;
    }

    /* Idle poll timeouts drive protocol keepalives without waking the loop on traffic. */
    if (pr == 0 && carrier->on_idle_tick != NULL) {
      int outbound_sent = 0;
      if (carrier->on_idle_tick(carrier->ctx, time(NULL), last_outbound_to_peer, &outbound_sent) < 0) {
        exit_code = TUNNEL_EXIT_NETWORK_LOST;
        close_reason = "keepalive network lost";
        send_teardown = 0;
        break;
      }
      if (outbound_sent)
        last_outbound_to_peer = time(NULL);
    }

    if (pr > 0 && vpn_dns_enabled_for_loop && dns_idx >= 0 && (fds[dns_idx].revents & POLLIN)) {
      vpn_dns_drain_responses(endpoint, &vpn_dns_endpoint, vpn_dns_pending_response, &vpn_dns_pending_response_len,
                              vpn_dns_response_buf, sizeof(vpn_dns_response_buf));
    }

    if (pr > 0 && vpn_dns_enabled_for_loop && (fds[0].revents & POLLOUT) && vpn_dns_pending_response_len > 0u) {
      vpn_dns_try_write_pending_response(endpoint, vpn_dns_pending_response, &vpn_dns_pending_response_len);
    }

    if (pr > 0 && (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "endpoint poll closed revents=0x%x, stopping loop",
                        (unsigned)fds[0].revents);
      close_reason = "endpoint closed";
      send_teardown = 1;
      break;
    }

    if (pr > 0 && vpn_dns_enabled_for_loop && dns_idx >= 0 &&
        (fds[dns_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "vpn dns queue closed revents=0x%x, disabling dns intercept",
                        (unsigned)fds[dns_idx].revents);
      vpn_dns_enabled_for_loop = 0;
      tunnel_teardown_proxy_queue(&g_vpn_dns_bridge_active, &g_vpn_dns_users, &g_vpn_dns_queue);
    }

    if (pr > 0 && (fds[0].revents & POLLIN)) {
      int egress_failed = 0;
      /* Drain at most 64 TUN packets per wakeup to bound latency before inbound RX. */
      for (int burst = 0; burst < 64; burst++) {
        if (burst > 0 && endpoint_fd >= 0) {
          struct pollfd tpfd = {.fd = endpoint_fd, .events = POLLIN};
          if (poll(&tpfd, 1, 0) <= 0 || !(tpfd.revents & POLLIN))
            break;
        }
        ssize_t n = packet_endpoint_read(endpoint, tun_buf, sizeof(tun_buf));
        if (n <= 0)
          break;
        if (vpn_dns_enabled_for_loop && vpn_dns_intercept_packet(&loop_dns_cfg, atomic_load(&g_vpn_dns_bridge_active),
                                                                 &g_vpn_dns_queue, tun_buf, (size_t)n)) {
          continue;
        }
        int fatal = 0;
        int send_err = 0;
        int encap_rc = carrier->send_ip_packet(carrier->ctx, tun_buf, (size_t)n, &fatal, &send_err);
        if (atomic_load(&g_stop)) {
          egress_failed = 1;
          break;
        }
        if (encap_rc < 0) {
          tx_ip_err++;
          tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "egress failed errno=%d", send_err);
          if (fatal) {
            exit_code = TUNNEL_EXIT_NETWORK_LOST;
            close_reason = "egress network lost";
            send_teardown = 0;
            egress_failed = 1;
            break;
          }
        } else {
          tx_ip_pkts++;
          last_outbound_to_peer = time(NULL);
        }
      }
      if (egress_failed)
        break;
    }

    if (pr > 0 || carrier_has_buffered) {
      int crc =
          carrier->handle_events(carrier->ctx, &fds[1], carrier_nfds, carrier_has_buffered, endpoint, carrier_rx_buf,
                                 sizeof(carrier_rx_buf), &exit_code, &close_reason, &send_teardown);
      if (crc == TUNNEL_CARRIER_INBOUND_ACTIVITY) {
        tunnel_liveness_on_inbound(&liveness, monotonic_ms());
      } else if (crc == TUNNEL_CARRIER_STOP_LOOP) {
        break;
      }
    }

    /* Drain reordered multilink/MPPE frames even when the socket had no new POLLIN event. */
    if (carrier->has_pending_rx != NULL && carrier->flush_pending_rx != NULL && carrier->has_pending_rx(carrier->ctx)) {
      int frc =
          carrier->flush_pending_rx(carrier->ctx, monotonic_ms(), endpoint, &exit_code, &close_reason, &send_teardown);
      if (frc == TUNNEL_CARRIER_INBOUND_ACTIVITY) {
        tunnel_liveness_on_inbound(&liveness, monotonic_ms());
      } else if (frc == TUNNEL_CARRIER_STOP_LOOP) {
        break;
      }
    }

    /* Liveness clock resets only on authenticated inbound frames to catch blackholed peers. */
    tunnel_liveness_action_t action = tunnel_liveness_check(&liveness, monotonic_ms());
    if (action == TUNNEL_LIVENESS_SEND_PROBE) {
      uint64_t rx_ok = 0u;
      uint64_t rx_fail = 0u;
      if (carrier->rx_stats != NULL)
        carrier->rx_stats(carrier->ctx, &rx_ok, &rx_fail);
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                        "peer inbound silent >= 15s; sending liveness probe #%d (tx_ip=%llu tx_err=%llu rx_ok=%llu "
                        "rx_fail=%llu)",
                        liveness.probes_sent, (unsigned long long)tx_ip_pkts, (unsigned long long)tx_ip_err,
                        (unsigned long long)rx_ok, (unsigned long long)rx_fail);
      if (carrier->send_liveness_probe != NULL &&
          carrier->send_liveness_probe(carrier->ctx, liveness.next_probe_id) < 0) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "liveness probe send failed errno=%d", errno);
        exit_code = TUNNEL_EXIT_NETWORK_LOST;
        close_reason = "probe send network lost";
        send_teardown = 0;
        break;
      }
      last_outbound_to_peer = time(NULL);
    } else if (action == TUNNEL_LIVENESS_DEAD) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "dead peer detected: no authenticated reply for 30s");
      exit_code = TUNNEL_EXIT_PEER_UNREACHABLE;
      close_reason = "dead peer timeout";
      send_teardown = 0;
      break;
    }
  }

  /* Close the carrier before tearing down the DNS queue so final packets can drain. */
  if (carrier->close != NULL)
    carrier->close(carrier->ctx, close_reason, send_teardown);
  if (vpn_dns_enabled_for_loop) {
    tunnel_teardown_proxy_queue(&g_vpn_dns_bridge_active, &g_vpn_dns_users, &g_vpn_dns_queue);
  }
  tunnel_log("tunnel stopped");
  return exit_code;
}

static int tunnel_run_loop_with_endpoint(int tun_fd, packet_endpoint_t *endpoint) {
  pthread_mutex_lock(&g_session_mu);
  if (!g_session.ready || g_session_in_loop) {
    pthread_mutex_unlock(&g_session_mu);
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "tunnel_run_loop: not negotiated or already running");
    return TUNNEL_EXIT_BAD_ARGS;
  }
  g_session_in_loop = 1;
  pthread_mutex_unlock(&g_session_mu);
  tunnel_carrier_t carrier;
  tunnel_init_carrier_for_session(&g_session, &carrier);
  int rc = tunnel_run_loop_with_carrier(&carrier, tun_fd, endpoint);
  pthread_mutex_lock(&g_session_mu);
  g_session_in_loop = 0;
  pthread_mutex_unlock(&g_session_mu);
  return rc;
}

int tunnel_run_loop(int tun_fd) {
  tun_packet_endpoint_ctx_t tun_ctx;
  packet_endpoint_t endpoint;
  packet_endpoint_init_tun(&endpoint, &tun_ctx, tun_fd);
  return tunnel_run_loop_with_endpoint(tun_fd, &endpoint);
}

int tunnel_run_proxy_loop(void) {
  (void)pthread_once(&g_proxy_ready_once, init_proxy_ready_cond);
  pthread_mutex_lock(&g_proxy_fd_mu);
  int packet_fd = g_proxy_packet_fd;
  g_proxy_packet_fd = -1;
  pthread_mutex_unlock(&g_proxy_fd_mu);
  if (packet_fd < 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "tunnel_run_proxy_loop: missing proxy packet fd");
    pthread_mutex_lock(&g_proxy_fd_mu);
    g_proxy_ready_state = -1;
    pthread_cond_broadcast(&g_proxy_ready_cond);
    pthread_mutex_unlock(&g_proxy_fd_mu);
    tunnel_close_pending_session();
    return TUNNEL_EXIT_BAD_ARGS;
  }

  pthread_mutex_lock(&g_session_mu);
  if (!g_session.ready || g_session_in_loop) {
    pthread_mutex_unlock(&g_session_mu);
    close(packet_fd);
    pthread_mutex_lock(&g_proxy_fd_mu);
    g_proxy_ready_state = -1;
    pthread_cond_broadcast(&g_proxy_ready_cond);
    pthread_mutex_unlock(&g_proxy_fd_mu);
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "tunnel_run_proxy_loop: not negotiated or already running");
    return TUNNEL_EXIT_BAD_ARGS;
  }
  if (atomic_load(&g_stop)) {
    tunnel_close_session(&g_session, "stopped before proxy loop", 1);
    pthread_mutex_unlock(&g_session_mu);
    close(packet_fd);
    pthread_mutex_lock(&g_proxy_fd_mu);
    g_proxy_ready_state = -1;
    pthread_cond_broadcast(&g_proxy_ready_cond);
    pthread_mutex_unlock(&g_proxy_fd_mu);
    return TUNNEL_EXIT_OK;
  }
  g_session_in_loop = 1;
  pthread_mutex_unlock(&g_session_mu);

  tun_packet_endpoint_ctx_t seq_ctx;
  packet_endpoint_t endpoint;
  packet_endpoint_init_tun(&endpoint, &seq_ctx, packet_fd);
  endpoint.name = "proxy-seqpacket";
  if (set_nonblock(packet_fd) != 0) {
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "proxy seqpacket nonblock failed: errno=%d", errno);
  }

  pthread_mutex_lock(&g_proxy_fd_mu);
  g_proxy_ready_state = 1;
  pthread_cond_broadcast(&g_proxy_ready_cond);
  pthread_mutex_unlock(&g_proxy_fd_mu);
  tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "proxy-only mode active on native seqpacket endpoint fd=%d", packet_fd);

  tunnel_carrier_t carrier;
  tunnel_init_carrier_for_session(&g_session, &carrier);
  int rc = tunnel_run_loop_with_carrier(&carrier, -1, &endpoint);

  pthread_mutex_lock(&g_session_mu);
  g_session_in_loop = 0;
  pthread_mutex_unlock(&g_session_mu);

  close(packet_fd);
  pthread_mutex_lock(&g_proxy_fd_mu);
  g_proxy_ready_state = -1;
  pthread_cond_broadcast(&g_proxy_ready_cond);
  pthread_mutex_unlock(&g_proxy_fd_mu);

  if (rc == TUNNEL_EXIT_OK && !atomic_load(&g_stop)) {
    rc = TUNNEL_EXIT_NETWORK_LOST;
  }
  return rc;
}

int tunnel_vpn_dns_set_intercept_ipv4(const char *ipv4) {
  pthread_mutex_lock(&g_vpn_dns_cfg_mu);
  int rc = 0;
  if (ipv4 == NULL || ipv4[0] == '\0') {
    g_vpn_dns_cfg.intercept_v4_enabled = 0;
  } else if (vpn_dns_config_set_ipv4(&g_vpn_dns_cfg, ipv4) != 0) {
    rc = -1;
  }
  pthread_mutex_unlock(&g_vpn_dns_cfg_mu);
  return rc;
}

int tunnel_vpn_dns_set_intercept_ipv6(const char *ipv6) {
  pthread_mutex_lock(&g_vpn_dns_cfg_mu);
  int rc = 0;
  if (ipv6 == NULL || ipv6[0] == '\0') {
    g_vpn_dns_cfg.intercept_v6_enabled = 0;
  } else if (vpn_dns_config_set_ipv6(&g_vpn_dns_cfg, ipv6) != 0) {
    rc = -1;
  }
  pthread_mutex_unlock(&g_vpn_dns_cfg_mu);
  return rc;
}

ssize_t tunnel_vpn_dns_dequeue_query_wait(uint8_t *packet, size_t len, int timeout_ms) {
  atomic_fetch_add(&g_vpn_dns_users, 1);
  if (!atomic_load(&g_vpn_dns_bridge_active)) {
    atomic_fetch_sub(&g_vpn_dns_users, 1);
    errno = ENOSYS;
    return -1;
  }
  ssize_t rc = packet_endpoint_proxy_dequeue_inbound_wait(&g_vpn_dns_queue, packet, len, timeout_ms);
  atomic_fetch_sub(&g_vpn_dns_users, 1);
  return rc;
}

int tunnel_vpn_dns_write_response_packet(const uint8_t *packet, size_t len) {
  atomic_fetch_add(&g_vpn_dns_users, 1);
  if (!atomic_load(&g_vpn_dns_bridge_active)) {
    atomic_fetch_sub(&g_vpn_dns_users, 1);
    errno = ENOSYS;
    return -1;
  }
  if (packet == NULL || len == 0) {
    atomic_fetch_sub(&g_vpn_dns_users, 1);
    errno = EINVAL;
    return -1;
  }
  int rc = packet_endpoint_proxy_enqueue_outbound(&g_vpn_dns_queue, packet, len);
  atomic_fetch_sub(&g_vpn_dns_users, 1);
  return rc;
}
