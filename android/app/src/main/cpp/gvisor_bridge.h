#ifndef TUNNEL_FORGE_GVISOR_BRIDGE_H
#define TUNNEL_FORGE_GVISOR_BRIDGE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/*
 * C boundary for the Go gVisor netstack over a native AF_UNIX SOCK_SEQPACKET pair.
 *
 * gvisor_bridge_start returns a positive stack generation ID (>= 1) on success or a negative
 * error code on failure. TCP/UDP session handles encode the owning generation in the upper 32 bits.
 */
int64_t gvisor_bridge_start(const uint8_t client_ipv4[4], int has_ipv4, const uint8_t client_ipv6[16], int prefix_len,
                            int has_ipv6, int mtu);
void gvisor_bridge_stop(void);

int64_t gvisor_bridge_tcp_open_cancelable(int64_t expected_gen, int64_t open_id, int af, const uint8_t remote_ip[16],
                                          uint16_t port, int timeout_ms);
int gvisor_bridge_tcp_cancel_open(int64_t expected_gen, int64_t open_id);
ssize_t gvisor_bridge_tcp_read(int64_t handle, uint8_t *buf, size_t len, int timeout_ms);
ssize_t gvisor_bridge_tcp_write(int64_t handle, const uint8_t *buf, size_t len, int timeout_ms);
int gvisor_bridge_tcp_close_write(int64_t handle);
void gvisor_bridge_tcp_close(int64_t handle);

int64_t gvisor_bridge_udp_open(int64_t expected_gen, int ip_family);
int gvisor_bridge_udp_send_to(int64_t handle, const char *dst_ip, uint16_t dst_port, const uint8_t *data, size_t len,
                              int timeout_ms);
int gvisor_bridge_udp_recv_from(int64_t handle, uint8_t *out_buf, size_t max_len, char *out_src_ip, size_t src_ip_cap,
                                int *out_src_port, int timeout_ms);
int gvisor_bridge_udp_close(int64_t handle);

int gvisor_bridge_stats(int64_t *out, int count);
int gvisor_bridge_open_diagnostics(int64_t open_id, char *out, size_t count);

#endif
