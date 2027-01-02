#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#ifdef _WIN32
typedef unsigned long nfds_t;
#ifndef F_GETFL
#define F_GETFL 3
#endif
#ifndef F_SETFL
#define F_SETFL 4
#endif
#ifndef O_NONBLOCK
#define O_NONBLOCK 0x4000
#endif
static int tf_test_fcntl(int fd, int cmd, ...) {
  (void)fd;
  (void)cmd;
  return 0;
}
#define fcntl tf_test_fcntl
#endif

#ifdef poll
#undef poll
#endif

static int g_mock_poll_calls = 0;
static int g_mock_poll_script_len = 0;
static int g_mock_poll_rc[8];
static short g_mock_poll_revents0[8];
static void (*g_mock_poll_hook)(void) = NULL;

static int tf_test_mock_poll(struct pollfd *fds, unsigned long nfds, int timeout) {
  (void)timeout;
  if (g_mock_poll_hook != NULL)
    g_mock_poll_hook();
  int idx = g_mock_poll_calls++;
  if (idx >= g_mock_poll_script_len) {
    if (nfds > 0 && fds != NULL)
      fds[0].revents = POLLHUP;
    return 1;
  }
  if (nfds > 0 && fds != NULL) {
    for (unsigned long i = 0; i < nfds; i++)
      fds[i].revents = 0;
    fds[0].revents = g_mock_poll_revents0[idx];
  }
  return g_mock_poll_rc[idx];
}

#define poll tf_test_mock_poll

#include "../../android/app/src/main/cpp/tunnel_loop.c"

#undef poll
#ifdef _WIN32
#undef fcntl
#endif

/* Minimal link stubs for protocol functions referenced outside tunnel_run_loop_with_carrier. */
static int g_pptp_close_calls = 0;

void tunnel_log(const char *fmt, ...) { (void)fmt; }
void tunnel_engine_log(int prio, const char *tag, const char *fmt, ...) {
  (void)prio;
  (void)tag;
  (void)fmt;
}
void engine_set_socket_protection_enabled(int enabled) { (void)enabled; }
void engine_notify_tunnel_ready(const char *detail) { (void)detail; }
int util_protect_fd(int fd) {
  (void)fd;
  return 0;
}

int esp_is_nat_keepalive_probe(const uint8_t *buf, size_t len) {
  (void)buf;
  (void)len;
  return 0;
}
void esp_decrypt_last_fail_snprint(char *buf, size_t len) {
  if (len)
    buf[0] = 0;
}
int l2tp_root_stream_read_nonblock(l2tp_root_t *r, uint8_t *buf, size_t cap) {
  (void)r;
  (void)buf;
  (void)cap;
  return -1;
}
int l2tp_root_ike_send_async(l2tp_root_t *r, const uint8_t *data, size_t len, int nat_t) {
  (void)r;
  (void)data;
  (void)len;
  (void)nat_t;
  return 0;
}

void esp_keys_cleanup(esp_keys_t *k) { (void)k; }
int esp_try_decrypt(esp_keys_t *k, const uint8_t *in, size_t n, uint8_t *out, size_t *len) {
  (void)k;
  (void)in;
  (void)n;
  (void)out;
  (void)len;
  return -1;
}

int ikev1_connect_auth(const char *server, const ike_auth_config_t *auth_cfg, ike_session_t *ike, esp_keys_t *esp,
                       const l2tp_root_config_t *root_cfg, int disable_ipv6) {
  (void)server;
  (void)auth_cfg;
  (void)ike;
  (void)esp;
  (void)root_cfg;
  (void)disable_ipv6;
  return -1;
}
void ikev1_send_delete(ike_session_t *ike, const esp_keys_t *esp) {
  (void)ike;
  (void)esp;
}

int l2tp_root_is_stream_active(const l2tp_root_t *r) {
  (void)r;
  return 0;
}
int l2tp_root_stream_fd(const l2tp_root_t *r) {
  (void)r;
  return -1;
}
int l2tp_root_has_buffered_frame(const l2tp_root_t *r) {
  (void)r;
  return 0;
}
ssize_t l2tp_root_read_datagram(l2tp_root_t *r, uint8_t *out, size_t cap) {
  (void)r;
  (void)out;
  (void)cap;
  return -1;
}
void l2tp_root_stop(l2tp_root_t *r) { (void)r; }
void l2tp_attach_transport(l2tp_session_t *s, int esp_fd, esp_keys_t *esp, const struct sockaddr *peer,
                           socklen_t peer_len) {
  (void)s;
  (void)esp_fd;
  (void)esp;
  (void)peer;
  (void)peer_len;
}
void l2tp_init_ppp_transport(l2tp_session_t *s, ppp_transport_t *transport, int auth_policy, int lcp_ext_mode,
                             int sw_compression_mode, int multilink_mode, int disable_ipv6) {
  (void)s;
  (void)transport;
  (void)auth_policy;
  (void)lcp_ext_mode;
  (void)sw_compression_mode;
  (void)multilink_mode;
  (void)disable_ipv6;
}
int l2tp_handshake(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s) {
  (void)esp_fd;
  (void)esp;
  (void)peer;
  (void)peer_len;
  (void)s;
  return -1;
}
int l2tp_is_control_packet(const l2tp_session_t *s, const uint8_t *data, size_t len) {
  (void)s;
  (void)data;
  (void)len;
  return 0;
}
int l2tp_data_extract_ppp(const uint8_t *plain, size_t plain_len, const l2tp_session_t *s, const uint8_t **ppp_out,
                          size_t *ppp_len_out, int diag) {
  (void)plain;
  (void)plain_len;
  (void)s;
  (void)ppp_out;
  (void)ppp_len_out;
  (void)diag;
  return -1;
}
int l2tp_dispatch_incoming(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len,
                           l2tp_session_t *s, const uint8_t *data, size_t len, packet_endpoint_t *endpoint,
                           ppp_transport_t *ppp_transport, ppp_session_t *ppp) {
  (void)esp_fd;
  (void)esp;
  (void)peer;
  (void)peer_len;
  (void)s;
  (void)data;
  (void)len;
  (void)endpoint;
  (void)ppp_transport;
  (void)ppp;
  return 0;
}
int l2tp_send_ppp(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s,
                  const uint8_t *ppp, size_t ppp_len) {
  (void)esp_fd;
  (void)esp;
  (void)peer;
  (void)peer_len;
  (void)s;
  (void)ppp;
  (void)ppp_len;
  return 0;
}
int l2tp_send_teardown(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s) {
  (void)esp_fd;
  (void)esp;
  (void)peer;
  (void)peer_len;
  (void)s;
  return 0;
}
int l2tp_send_hello(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s) {
  (void)esp_fd;
  (void)esp;
  (void)peer;
  (void)peer_len;
  (void)s;
  return 0;
}

void pptp_session_init(pptp_session_t *s) { (void)s; }
int pptp_connect(const char *server, pptp_session_t *s) {
  (void)server;
  (void)s;
  return -1;
}
int pptp_start_gre_helper(pptp_session_t *s, const char *helper_path, int protect_vpn, const char *bind_iface) {
  (void)s;
  (void)helper_path;
  (void)protect_vpn;
  (void)bind_iface;
  return -1;
}
int pptp_send_ppp(pptp_session_t *s, const uint8_t *ppp, size_t ppp_len) {
  (void)s;
  (void)ppp;
  (void)ppp_len;
  return 0;
}
int pptp_flush_gre_ack(pptp_session_t *s) {
  (void)s;
  return 0;
}
int pptp_dispatch_control(pptp_session_t *s) {
  (void)s;
  return 0;
}
int pptp_send_echo_request(pptp_session_t *s) {
  (void)s;
  return 0;
}
void pptp_close(pptp_session_t *s, int send_teardown) {
  (void)s;
  (void)send_teardown;
  g_pptp_close_calls++;
}
int pptp_root_has_buffered_frame(const pptp_root_t *r) {
  (void)r;
  return 0;
}
int pptp_root_read_gre(pptp_root_t *r, uint8_t *out, size_t cap) {
  (void)r;
  (void)out;
  (void)cap;
  return -1;
}
int pptp_gre_extract_ppp(pptp_gre_state_t *g, const uint8_t *gre, size_t gre_len, const uint8_t **ppp_out,
                         size_t *ppp_len_out) {
  (void)g;
  (void)gre;
  (void)gre_len;
  (void)ppp_out;
  (void)ppp_len_out;
  return 0;
}

int ppp_negotiate_over_transport(ppp_transport_t *transport, const char *user, const char *password, int tun_mtu,
                                 ppp_session_t *ppp) {
  (void)transport;
  (void)user;
  (void)password;
  (void)tun_mtu;
  (void)ppp;
  return -1;
}
int ppp_encapsulate_and_send_over_transport(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *ip_packet,
                                            size_t len) {
  (void)transport;
  (void)ppp;
  (void)ip_packet;
  (void)len;
  return 0;
}
int ppp_dispatch_ppp_frame_over_transport(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *frame,
                                          size_t len, packet_endpoint_t *endpoint) {
  (void)transport;
  (void)ppp;
  (void)frame;
  (void)len;
  (void)endpoint;
  return 0;
}
int ppp_flush_pending_mp_over_transport(ppp_transport_t *transport, ppp_session_t *ppp, int64_t now_ms,
                                        packet_endpoint_t *endpoint) {
  (void)transport;
  (void)ppp;
  (void)now_ms;
  (void)endpoint;
  return 0;
}
int ppp_has_pending_comp_rx(const ppp_session_t *ppp) {
  (void)ppp;
  return 0;
}
int ppp_send_lcp_echo_request_over_transport(ppp_transport_t *transport, ppp_session_t *ppp, uint8_t id) {
  (void)transport;
  (void)ppp;
  (void)id;
  return 0;
}
void ppp_session_clear_secrets(ppp_session_t *ppp) { (void)ppp; }

/* Mock carrier & endpoint for tunnel_run_loop_with_carrier tests. */
typedef struct {
  int close_calls;
  int has_pending;
  int flush_calls;
  int64_t last_flush_now_ms;
} mock_carrier_ctx_t;

static int mock_poll_fds(void *ctx, struct pollfd out[2], int *has_buffered_out) {
  (void)ctx;
  out[0].fd = 10;
  out[0].events = POLLIN;
  out[0].revents = 0;
  *has_buffered_out = 0;
  return 1;
}

static int mock_handle_events(void *ctx, const struct pollfd *fds, int nfds, int has_buffered,
                              packet_endpoint_t *endpoint, uint8_t *rx_buf, size_t rx_cap, int *exit_code_out,
                              const char **close_reason_out, int *send_teardown_out) {
  (void)ctx;
  (void)fds;
  (void)nfds;
  (void)has_buffered;
  (void)endpoint;
  (void)rx_buf;
  (void)rx_cap;
  (void)exit_code_out;
  (void)close_reason_out;
  (void)send_teardown_out;
  return TUNNEL_CARRIER_OK;
}

static int mock_send_ip(void *ctx, const uint8_t *ip_packet, size_t len, int *fatal_out, int *err_out) {
  (void)ctx;
  (void)ip_packet;
  (void)len;
  (void)fatal_out;
  (void)err_out;
  return 0;
}

static int mock_has_pending(void *ctx) {
  mock_carrier_ctx_t *mc = (mock_carrier_ctx_t *)ctx;
  return mc->has_pending;
}

static int mock_flush_pending(void *ctx, int64_t now_ms, packet_endpoint_t *endpoint, int *exit_code_out,
                              const char **close_reason_out, int *send_teardown_out) {
  (void)endpoint;
  (void)exit_code_out;
  (void)close_reason_out;
  (void)send_teardown_out;
  mock_carrier_ctx_t *mc = (mock_carrier_ctx_t *)ctx;
  mc->flush_calls++;
  mc->last_flush_now_ms = now_ms;
  mc->has_pending = 0;
  return TUNNEL_CARRIER_OK;
}

static void mock_close(void *ctx, const char *reason, int send_teardown) {
  (void)reason;
  (void)send_teardown;
  mock_carrier_ctx_t *mc = (mock_carrier_ctx_t *)ctx;
  mc->close_calls++;
}

static ssize_t mock_ep_read(void *ctx, uint8_t *buf, size_t len) {
  (void)ctx;
  (void)buf;
  (void)len;
  return 0;
}

static int mock_ep_write(void *ctx, const uint8_t *buf, size_t len) {
  (void)ctx;
  (void)buf;
  (void)len;
  return 0;
}

static int mock_ep_poll_fd(void *ctx) {
  (void)ctx;
  return 9;
}

/* Waiter helper verifying tunnel_proxy_wait_loop_ready transitions to 1 while loop polls. */
static atomic_int g_ready_waiter_done;
static atomic_int g_observed_ready_in_poll;

static void *proxy_ready_waiter_thread(void *arg) {
  int *out = (int *)arg;
  *out = tunnel_proxy_wait_loop_ready(2000);
  atomic_store(&g_ready_waiter_done, 1);
  return NULL;
}

static void record_proxy_ready_in_poll(void) {
  atomic_store(&g_observed_ready_in_poll, tunnel_proxy_wait_loop_ready(0));
  for (int i = 0; i < 200 && !atomic_load(&g_ready_waiter_done); i++) {
    struct timespec ts = {.tv_sec = 0, .tv_nsec = 1000000L};
    (void)nanosleep(&ts, NULL);
  }
}

int main(void) {
  packet_endpoint_t ep = {.ctx = NULL, .read_packet = mock_ep_read, .write_packet = mock_ep_write, .poll_fd = mock_ep_poll_fd, .name = "mock"};

  /* 1. Pre-entry g_stop (#4): loop must not clear g_stop and must exit immediately via carrier->close. */
  {
    mock_carrier_ctx_t mc = {0};
    tunnel_carrier_t carrier = {
        .ctx = &mc,
        .poll_fds = mock_poll_fds,
        .handle_events = mock_handle_events,
        .send_ip_packet = mock_send_ip,
        .close = mock_close,
    };
    g_mock_poll_calls = 0;
    tunnel_loop_stop();
    int rc = tunnel_run_loop_with_carrier(&carrier, -1, &ep);
    assert(rc == TUNNEL_EXIT_OK);
    assert(mc.close_calls == 1);
    assert(g_mock_poll_calls == 0);
    assert(tunnel_should_stop() == 1);
  }

  /* 2. fds[0] POLLHUP / POLLNVAL (#5): loop breaks on the first poll without spinning. */
  {
    short events[2] = {POLLHUP, POLLNVAL};
    for (int i = 0; i < 2; i++) {
      mock_carrier_ctx_t mc = {0};
      tunnel_carrier_t carrier = {
          .ctx = &mc,
          .poll_fds = mock_poll_fds,
          .handle_events = mock_handle_events,
          .send_ip_packet = mock_send_ip,
          .close = mock_close,
      };
      atomic_store(&g_stop, 0);
      g_mock_poll_calls = 0;
      g_mock_poll_script_len = 1;
      g_mock_poll_rc[0] = 1;
      g_mock_poll_revents0[0] = events[i];
      int rc = tunnel_run_loop_with_carrier(&carrier, -1, &ep);
      assert(rc == TUNNEL_EXIT_OK);
      assert(g_mock_poll_calls == 1);
      assert(mc.close_calls == 1);
    }
  }

  /* 3. Monotonic flush_pending_rx (#1) and g_vpn_dns_cfg mutex setters (#38). */
  {
    assert(tunnel_vpn_dns_set_intercept_ipv4("198.18.0.1") == 0);
    assert(tunnel_vpn_dns_set_intercept_ipv6("2001:db8::53") == 0);
    mock_carrier_ctx_t mc = {.has_pending = 1};
    tunnel_carrier_t carrier = {
        .ctx = &mc,
        .poll_fds = mock_poll_fds,
        .handle_events = mock_handle_events,
        .send_ip_packet = mock_send_ip,
        .has_pending_rx = mock_has_pending,
        .flush_pending_rx = mock_flush_pending,
        .close = mock_close,
    };
    atomic_store(&g_stop, 0);
    g_mock_poll_calls = 0;
    g_mock_poll_script_len = 2;
    g_mock_poll_rc[0] = 0;
    g_mock_poll_revents0[0] = 0;
    g_mock_poll_rc[1] = 1;
    g_mock_poll_revents0[1] = POLLHUP;
    int rc = tunnel_run_loop_with_carrier(&carrier, -1, &ep);
    assert(rc == TUNNEL_EXIT_OK);
    assert(mc.flush_calls == 1);
    assert(mc.last_flush_now_ms > 0);
    assert(tunnel_vpn_dns_set_intercept_ipv4(NULL) == 0);
    assert(tunnel_vpn_dns_set_intercept_ipv6(NULL) == 0);
  }

  /* 4. tunnel_close_pending_session (#40) closes ready negotiated session and resets ready=0. */
  {
    memset(&g_session, 0, sizeof(g_session));
    g_session.ready = 1;
    g_session.protocol = TUNNEL_PROTOCOL_PPTP;
    g_pptp_close_calls = 0;
    tunnel_close_pending_session();
    assert(g_pptp_close_calls == 1);
    assert(g_session.ready == 0);
    tunnel_close_pending_session();
    assert(g_pptp_close_calls == 1);
  }

  /* 5. Proxy attach/discard/wait_loop_ready and unexpected peer disconnect exit code. */
  {
    int fds_a[2] = {-1, -1};
    int fds_b[2] = {-1, -1};
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds_a) == 0);
    tunnel_proxy_attach_packet_fd(fds_a[0]);
    assert(tunnel_proxy_wait_loop_ready(0) == 0);
    tunnel_proxy_discard_packet_fd();
    assert(tunnel_proxy_wait_loop_ready(0) == -1);
    close(fds_a[1]);

    /* Unexpected peer hangup (!g_stop) observes readiness == 1 and returns TUNNEL_EXIT_NETWORK_LOST. */
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds_b) == 0);
    memset(&g_session, 0, sizeof(g_session));
    g_session.ready = 1;
    g_session.protocol = TUNNEL_PROTOCOL_PPTP;
    atomic_store(&g_stop, 0);
    atomic_store(&g_ready_waiter_done, 0);
    atomic_store(&g_observed_ready_in_poll, -99);
    g_mock_poll_calls = 0;
    g_mock_poll_script_len = 1;
    g_mock_poll_rc[0] = 1;
    g_mock_poll_revents0[0] = POLLHUP;
    g_mock_poll_hook = record_proxy_ready_in_poll;
    tunnel_proxy_attach_packet_fd(fds_b[0]);
    int waiter_rc = -99;
    pthread_t waiter;
    assert(pthread_create(&waiter, NULL, proxy_ready_waiter_thread, &waiter_rc) == 0);
    int rc = tunnel_run_proxy_loop();
    assert(pthread_join(waiter, NULL) == 0);
    g_mock_poll_hook = NULL;
    assert(atomic_load(&g_observed_ready_in_poll) == 1);
    assert(waiter_rc == 1);
    assert(rc == TUNNEL_EXIT_NETWORK_LOST);
    assert(tunnel_proxy_wait_loop_ready(0) == -1);
    close(fds_b[1]);

    /* Explicit stop (g_stop == 1) returns TUNNEL_EXIT_OK. */
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds_b) == 0);
    memset(&g_session, 0, sizeof(g_session));
    g_session.ready = 1;
    g_session.protocol = TUNNEL_PROTOCOL_PPTP;
    atomic_store(&g_stop, 1);
    tunnel_proxy_attach_packet_fd(fds_b[0]);
    rc = tunnel_run_proxy_loop();
    assert(rc == TUNNEL_EXIT_OK);
    close(fds_b[1]);
  }

  return 0;
}
