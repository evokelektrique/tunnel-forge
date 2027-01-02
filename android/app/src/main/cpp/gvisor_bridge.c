#include "gvisor_bridge.h"

#include "engine.h"

#include <android/log.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define LOG_TAG "gvisor_bridge"
#define PROXY_SEQPACKET_BUF_BYTES (512 * 1024)
#define GVISOR_LOAD_RETRY_BASE_MS 1000LL
#define GVISOR_LOAD_RETRY_MAX_MS 30000LL

typedef int64_t (*tf_gvisor_start_fn)(const uint8_t *client_ipv4, int has_ipv4, const uint8_t *client_ipv6,
                                      int prefix_len, int has_ipv6, int mtu, int packet_fd);
typedef void (*tf_gvisor_stop_fn)(void);
typedef int64_t (*tf_gvisor_tcp_open_cancelable_fn)(int64_t expected_gen, int64_t open_id, int af,
                                                    const uint8_t *remote_ip, int port, int timeout_ms);
typedef int (*tf_gvisor_tcp_cancel_open_fn)(int64_t expected_gen, int64_t open_id);
typedef int (*tf_gvisor_tcp_read_fn)(int64_t handle, uint8_t *buf, int len, int timeout_ms);
typedef int (*tf_gvisor_tcp_write_fn)(int64_t handle, const uint8_t *buf, int len, int timeout_ms);
typedef int (*tf_gvisor_tcp_close_write_fn)(int64_t handle);
typedef void (*tf_gvisor_tcp_close_fn)(int64_t handle);
typedef int64_t (*tf_gvisor_udp_open_fn)(int64_t expected_gen, int ip_family);
typedef int (*tf_gvisor_udp_send_to_fn)(int64_t handle, const char *dst_ip, int dst_port, const uint8_t *data,
                                        int data_len, int timeout_ms);
typedef int (*tf_gvisor_udp_recv_from_fn)(int64_t handle, uint8_t *out_buf, int max_len, char *out_src_ip,
                                          int src_ip_cap, int *out_src_port, int timeout_ms);
typedef int (*tf_gvisor_udp_close_fn)(int64_t handle);
typedef int (*tf_gvisor_stats_fn)(int64_t *out, int count);
typedef int (*tf_gvisor_open_diagnostics_fn)(int64_t open_id, char *out, int count);

typedef struct {
  void *handle;
  tf_gvisor_start_fn start;
  tf_gvisor_stop_fn stop;
  tf_gvisor_tcp_open_cancelable_fn tcp_open_cancelable;
  tf_gvisor_tcp_cancel_open_fn tcp_cancel_open;
  tf_gvisor_tcp_read_fn tcp_read;
  tf_gvisor_tcp_write_fn tcp_write;
  tf_gvisor_tcp_close_write_fn tcp_close_write;
  tf_gvisor_tcp_close_fn tcp_close;
  tf_gvisor_udp_open_fn udp_open;
  tf_gvisor_udp_send_to_fn udp_send_to;
  tf_gvisor_udp_recv_from_fn udp_recv_from;
  tf_gvisor_udp_close_fn udp_close;
  tf_gvisor_stats_fn stats;
  tf_gvisor_open_diagnostics_fn open_diagnostics;
} gvisor_api_t;

static gvisor_api_t g_gvisor;
static pthread_mutex_t g_gvisor_load_mu = PTHREAD_MUTEX_INITIALIZER;
static atomic_int g_gvisor_ready = 0;
static int g_gvisor_load_failed_logged = 0;
static int64_t g_gvisor_next_retry_ms = 0;
static int64_t g_gvisor_retry_backoff_ms = 0;

static int64_t monotonic_ms_bridge(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    return 0;
  return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

static void record_load_failure_locked(int64_t now_ms) {
  if (g_gvisor_retry_backoff_ms <= 0) {
    g_gvisor_retry_backoff_ms = GVISOR_LOAD_RETRY_BASE_MS;
  } else if (g_gvisor_retry_backoff_ms < GVISOR_LOAD_RETRY_MAX_MS) {
    g_gvisor_retry_backoff_ms *= 2;
    if (g_gvisor_retry_backoff_ms > GVISOR_LOAD_RETRY_MAX_MS)
      g_gvisor_retry_backoff_ms = GVISOR_LOAD_RETRY_MAX_MS;
  }
  g_gvisor_next_retry_ms = now_ms + g_gvisor_retry_backoff_ms;
}

static int load_symbol(void *handle, void **target, const char *name) {
  *target = dlsym(handle, name);
  if (*target == NULL) {
    if (!g_gvisor_load_failed_logged) {
      g_gvisor_load_failed_logged = 1;
      __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, "missing symbol %s: %s", name, dlerror());
    }
    errno = ENOSYS;
    return -1;
  }
  return 0;
}

static int ensure_loaded(void) {
  if (atomic_load_explicit(&g_gvisor_ready, memory_order_acquire) != 0)
    return 0;
  pthread_mutex_lock(&g_gvisor_load_mu);
  if (atomic_load_explicit(&g_gvisor_ready, memory_order_relaxed) != 0) {
    pthread_mutex_unlock(&g_gvisor_load_mu);
    return 0;
  }
  int64_t now_ms = monotonic_ms_bridge();
  if (g_gvisor_next_retry_ms > 0 && now_ms < g_gvisor_next_retry_ms) {
    pthread_mutex_unlock(&g_gvisor_load_mu);
    errno = ENOSYS;
    return -1;
  }
  gvisor_api_t local;
  memset(&local, 0, sizeof(local));
  local.handle = dlopen("libtunnel_gvisor.so", RTLD_NOW | RTLD_LOCAL);
  if (local.handle == NULL) {
    if (!g_gvisor_load_failed_logged) {
      g_gvisor_load_failed_logged = 1;
      __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, "dlopen libtunnel_gvisor.so failed: %s", dlerror());
    }
    record_load_failure_locked(now_ms);
    pthread_mutex_unlock(&g_gvisor_load_mu);
    errno = ENOSYS;
    return -1;
  }
  if (load_symbol(local.handle, (void **)&local.start, "tf_gvisor_start") != 0 ||
      load_symbol(local.handle, (void **)&local.stop, "tf_gvisor_stop") != 0 ||
      load_symbol(local.handle, (void **)&local.tcp_open_cancelable, "tf_gvisor_tcp_open_cancelable") != 0 ||
      load_symbol(local.handle, (void **)&local.tcp_cancel_open, "tf_gvisor_tcp_cancel_open") != 0 ||
      load_symbol(local.handle, (void **)&local.tcp_read, "tf_gvisor_tcp_read") != 0 ||
      load_symbol(local.handle, (void **)&local.tcp_write, "tf_gvisor_tcp_write") != 0 ||
      load_symbol(local.handle, (void **)&local.tcp_close_write, "tf_gvisor_tcp_close_write") != 0 ||
      load_symbol(local.handle, (void **)&local.tcp_close, "tf_gvisor_tcp_close") != 0 ||
      load_symbol(local.handle, (void **)&local.udp_open, "tf_gvisor_udp_open") != 0 ||
      load_symbol(local.handle, (void **)&local.udp_send_to, "tf_gvisor_udp_send_to") != 0 ||
      load_symbol(local.handle, (void **)&local.udp_recv_from, "tf_gvisor_udp_recv_from") != 0 ||
      load_symbol(local.handle, (void **)&local.udp_close, "tf_gvisor_udp_close") != 0 ||
      load_symbol(local.handle, (void **)&local.stats, "tf_gvisor_stats") != 0 ||
      load_symbol(local.handle, (void **)&local.open_diagnostics, "tf_gvisor_open_diagnostics") != 0) {
    dlclose(local.handle);
    record_load_failure_locked(now_ms);
    pthread_mutex_unlock(&g_gvisor_load_mu);
    errno = ENOSYS;
    return -1;
  }
  g_gvisor = local;
  g_gvisor_next_retry_ms = 0;
  g_gvisor_retry_backoff_ms = 0;
  atomic_store_explicit(&g_gvisor_ready, 1, memory_order_release);
  pthread_mutex_unlock(&g_gvisor_load_mu);
  return 0;
}

static void tune_seqpacket_buffers(int fd) {
  int buf_sz = PROXY_SEQPACKET_BUF_BYTES;
  (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, (socklen_t)sizeof(buf_sz));
  (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, (socklen_t)sizeof(buf_sz));
}

int64_t gvisor_bridge_start(const uint8_t client_ipv4[4], int has_ipv4, const uint8_t client_ipv6[16], int prefix_len,
                            int has_ipv6, int mtu) {
  if (ensure_loaded() != 0)
    return -1;
  int sv[2] = {-1, -1};
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) {
    __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, "socketpair(SOCK_SEQPACKET) failed errno=%d", errno);
    return -1;
  }
  tune_seqpacket_buffers(sv[0]);
  tune_seqpacket_buffers(sv[1]);
  int flags = fcntl(sv[0], F_GETFL, 0);
  if (flags < 0 || fcntl(sv[0], F_SETFL, flags | O_NONBLOCK) != 0) {
    close(sv[0]);
    close(sv[1]);
    return -1;
  }
  /* Go takes exclusive ownership of sv[1] unconditionally once tf_gvisor_start is called. */
  int64_t gen = g_gvisor.start(client_ipv4, has_ipv4, client_ipv6, prefix_len, has_ipv6, mtu, sv[1]);
  if (gen <= 0) {
    close(sv[0]);
    return gen;
  }
  tunnel_proxy_attach_packet_fd(sv[0]);
  return gen;
}

void gvisor_bridge_stop(void) {
  if (atomic_load_explicit(&g_gvisor_ready, memory_order_acquire) != 0) {
    g_gvisor.stop();
  }
  tunnel_proxy_discard_packet_fd();
}

int64_t gvisor_bridge_tcp_open_cancelable(int64_t expected_gen, int64_t open_id, int af, const uint8_t remote_ip[16],
                                          uint16_t port, int timeout_ms) {
  if (ensure_loaded() != 0 || expected_gen <= 0 || open_id <= 0 || remote_ip == NULL || (af != 4 && af != 6) ||
      port == 0) {
    return -1;
  }
  return g_gvisor.tcp_open_cancelable(expected_gen, open_id, af, remote_ip, (int)port, timeout_ms);
}

int gvisor_bridge_tcp_cancel_open(int64_t expected_gen, int64_t open_id) {
  if (ensure_loaded() != 0 || expected_gen <= 0 || open_id <= 0)
    return -1;
  return g_gvisor.tcp_cancel_open(expected_gen, open_id);
}

ssize_t gvisor_bridge_tcp_read(int64_t handle, uint8_t *buf, size_t len, int timeout_ms) {
  if (ensure_loaded() != 0 || handle <= 0 || buf == NULL || len == 0 || len > INT32_MAX)
    return -1;
  return (ssize_t)g_gvisor.tcp_read(handle, buf, (int)len, timeout_ms);
}

ssize_t gvisor_bridge_tcp_write(int64_t handle, const uint8_t *buf, size_t len, int timeout_ms) {
  if (ensure_loaded() != 0 || handle <= 0 || buf == NULL || len > INT32_MAX)
    return -1;
  return (ssize_t)g_gvisor.tcp_write(handle, buf, (int)len, timeout_ms);
}

int gvisor_bridge_tcp_close_write(int64_t handle) {
  if (ensure_loaded() != 0 || handle <= 0)
    return -1;
  return g_gvisor.tcp_close_write(handle);
}

void gvisor_bridge_tcp_close(int64_t handle) {
  if (handle > 0 && atomic_load_explicit(&g_gvisor_ready, memory_order_acquire) != 0)
    g_gvisor.tcp_close(handle);
}

int64_t gvisor_bridge_udp_open(int64_t expected_gen, int ip_family) {
  if (ensure_loaded() != 0 || expected_gen <= 0 || (ip_family != 4 && ip_family != 6))
    return -1;
  return g_gvisor.udp_open(expected_gen, ip_family);
}

int gvisor_bridge_udp_send_to(int64_t handle, const char *dst_ip, uint16_t dst_port, const uint8_t *data, size_t len,
                              int timeout_ms) {
  if (ensure_loaded() != 0 || handle <= 0 || dst_ip == NULL || dst_port == 0 || len > INT32_MAX ||
      (len > 0 && data == NULL)) {
    return -1;
  }
  return g_gvisor.udp_send_to(handle, dst_ip, (int)dst_port, data, (int)len, timeout_ms);
}

int gvisor_bridge_udp_recv_from(int64_t handle, uint8_t *out_buf, size_t max_len, char *out_src_ip, size_t src_ip_cap,
                                int *out_src_port, int timeout_ms) {
  if (ensure_loaded() != 0 || handle <= 0 || out_buf == NULL || max_len == 0 || max_len > INT32_MAX ||
      src_ip_cap > INT32_MAX) {
    return -1;
  }
  return g_gvisor.udp_recv_from(handle, out_buf, (int)max_len, out_src_ip, (int)src_ip_cap, out_src_port, timeout_ms);
}

int gvisor_bridge_udp_close(int64_t handle) {
  if (handle <= 0 || atomic_load_explicit(&g_gvisor_ready, memory_order_acquire) == 0)
    return -2;
  return g_gvisor.udp_close(handle);
}

int gvisor_bridge_stats(int64_t *out, int count) {
  if (ensure_loaded() != 0 || out == NULL || count < 16)
    return -1;
  return g_gvisor.stats(out, count);
}

int gvisor_bridge_open_diagnostics(int64_t open_id, char *out, size_t count) {
  if (ensure_loaded() != 0 || out == NULL || count == 0 || count > INT32_MAX || open_id <= 0)
    return -1;
  return g_gvisor.open_diagnostics(open_id, out, (int)count);
}
