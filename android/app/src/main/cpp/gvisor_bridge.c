#include "gvisor_bridge.h"

#include <android/log.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>

#define LOG_TAG "gvisor_bridge"

typedef int (*tf_gvisor_start_fn)(const uint8_t *client_ipv4, int has_ipv4, const uint8_t *client_ipv6, int prefix_len,
                                  int has_ipv6, int mtu);
typedef void (*tf_gvisor_stop_fn)(void);
typedef int (*tf_gvisor_inject_inbound_fn)(const uint8_t *packet, int len);
typedef int (*tf_gvisor_read_outbound_fn)(uint8_t *packet, int len, int timeout_ms);
typedef int (*tf_gvisor_tcp_open_cancelable_fn)(int open_id, int af, const uint8_t *remote_ip, int port,
                                                int timeout_ms);
typedef int (*tf_gvisor_tcp_cancel_open_fn)(int open_id);
typedef int (*tf_gvisor_tcp_read_fn)(int session_id, uint8_t *buf, int len, int timeout_ms);
typedef int (*tf_gvisor_tcp_write_fn)(int session_id, const uint8_t *buf, int len, int timeout_ms);
typedef void (*tf_gvisor_tcp_close_fn)(int session_id);
typedef int (*tf_gvisor_stats_fn)(int *out, int count);
typedef int (*tf_gvisor_open_diagnostics_fn)(int open_id, char *out, int count);

typedef struct {
  void *handle;
  tf_gvisor_start_fn start;
  tf_gvisor_stop_fn stop;
  tf_gvisor_inject_inbound_fn inject_inbound;
  tf_gvisor_read_outbound_fn read_outbound;
  tf_gvisor_tcp_open_cancelable_fn tcp_open_cancelable;
  tf_gvisor_tcp_cancel_open_fn tcp_cancel_open;
  tf_gvisor_tcp_read_fn tcp_read;
  tf_gvisor_tcp_write_fn tcp_write;
  tf_gvisor_tcp_close_fn tcp_close;
  tf_gvisor_stats_fn stats;
  tf_gvisor_open_diagnostics_fn open_diagnostics;
} gvisor_api_t;

static gvisor_api_t g_gvisor;
static pthread_mutex_t g_gvisor_load_mu = PTHREAD_MUTEX_INITIALIZER;
static atomic_int g_gvisor_ready = 0;

static int load_symbol(void *handle, void **target, const char *name) {
  *target = dlsym(handle, name);
  if (*target == NULL) {
    __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, "missing symbol %s: %s", name, dlerror());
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
  gvisor_api_t local;
  memset(&local, 0, sizeof(local));
  local.handle = dlopen("libtunnel_gvisor.so", RTLD_NOW | RTLD_LOCAL);
  if (local.handle == NULL) {
    __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, "dlopen libtunnel_gvisor.so failed: %s", dlerror());
    pthread_mutex_unlock(&g_gvisor_load_mu);
    errno = ENOSYS;
    return -1;
  }
  if (load_symbol(local.handle, (void **)&local.start, "tf_gvisor_start") != 0 ||
      load_symbol(local.handle, (void **)&local.stop, "tf_gvisor_stop") != 0 ||
      load_symbol(local.handle, (void **)&local.inject_inbound, "tf_gvisor_inject_inbound") != 0 ||
      load_symbol(local.handle, (void **)&local.read_outbound, "tf_gvisor_read_outbound") != 0 ||
      load_symbol(local.handle, (void **)&local.tcp_open_cancelable, "tf_gvisor_tcp_open_cancelable") != 0 ||
      load_symbol(local.handle, (void **)&local.tcp_cancel_open, "tf_gvisor_tcp_cancel_open") != 0 ||
      load_symbol(local.handle, (void **)&local.tcp_read, "tf_gvisor_tcp_read") != 0 ||
      load_symbol(local.handle, (void **)&local.tcp_write, "tf_gvisor_tcp_write") != 0 ||
      load_symbol(local.handle, (void **)&local.tcp_close, "tf_gvisor_tcp_close") != 0 ||
      load_symbol(local.handle, (void **)&local.stats, "tf_gvisor_stats") != 0 ||
      load_symbol(local.handle, (void **)&local.open_diagnostics, "tf_gvisor_open_diagnostics") != 0) {
    dlclose(local.handle);
    pthread_mutex_unlock(&g_gvisor_load_mu);
    errno = ENOSYS;
    return -1;
  }
  g_gvisor = local;
  atomic_store_explicit(&g_gvisor_ready, 1, memory_order_release);
  pthread_mutex_unlock(&g_gvisor_load_mu);
  return 0;
}

int gvisor_bridge_start(const uint8_t client_ipv4[4], int has_ipv4, const uint8_t client_ipv6[16], int prefix_len,
                        int has_ipv6, int mtu) {
  if (ensure_loaded() != 0)
    return -1;
  return g_gvisor.start(client_ipv4, has_ipv4, client_ipv6, prefix_len, has_ipv6, mtu);
}

void gvisor_bridge_stop(void) {
  if (ensure_loaded() == 0)
    g_gvisor.stop();
}

int gvisor_bridge_inject_inbound(const uint8_t *packet, size_t len) {
  if (ensure_loaded() != 0 || packet == NULL || len > INT32_MAX)
    return -1;
  return g_gvisor.inject_inbound(packet, (int)len);
}

ssize_t gvisor_bridge_read_outbound(uint8_t *packet, size_t len, int timeout_ms) {
  if (ensure_loaded() != 0 || packet == NULL || len > INT32_MAX)
    return -1;
  return (ssize_t)g_gvisor.read_outbound(packet, (int)len, timeout_ms);
}

int gvisor_bridge_tcp_open_cancelable(int open_id, int af, const uint8_t remote_ip[16], uint16_t port, int timeout_ms) {
  if (ensure_loaded() != 0 || remote_ip == NULL || open_id <= 0 || (af != 4 && af != 6))
    return -1;
  return g_gvisor.tcp_open_cancelable(open_id, af, remote_ip, (int)port, timeout_ms);
}

int gvisor_bridge_tcp_cancel_open(int open_id) {
  if (ensure_loaded() != 0 || open_id <= 0)
    return -1;
  return g_gvisor.tcp_cancel_open(open_id);
}

ssize_t gvisor_bridge_tcp_read(int session_id, uint8_t *buf, size_t len, int timeout_ms) {
  if (ensure_loaded() != 0 || buf == NULL || len > INT32_MAX)
    return -1;
  return (ssize_t)g_gvisor.tcp_read(session_id, buf, (int)len, timeout_ms);
}

ssize_t gvisor_bridge_tcp_write(int session_id, const uint8_t *buf, size_t len, int timeout_ms) {
  if (ensure_loaded() != 0 || buf == NULL || len > INT32_MAX)
    return -1;
  return (ssize_t)g_gvisor.tcp_write(session_id, buf, (int)len, timeout_ms);
}

void gvisor_bridge_tcp_close(int session_id) {
  if (ensure_loaded() == 0)
    g_gvisor.tcp_close(session_id);
}

int gvisor_bridge_stats(int *out, int count) {
  if (ensure_loaded() != 0 || out == NULL)
    return -1;
  return g_gvisor.stats(out, count);
}

int gvisor_bridge_open_diagnostics(int open_id, char *out, size_t count) {
  if (ensure_loaded() != 0 || out == NULL || count == 0 || count > INT32_MAX || open_id <= 0)
    return -1;
  return g_gvisor.open_diagnostics(open_id, out, (int)count);
}
