#ifndef TUNNEL_FORGE_VPN_DNS_INTERCEPT_H
#define TUNNEL_FORGE_VPN_DNS_INTERCEPT_H

#include "packet_endpoint.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define VPN_DNS_TCP_RST_LEN 40u

typedef enum {
  VPN_DNS_PACKET_NONE = 0,
  VPN_DNS_PACKET_UDP,
  VPN_DNS_PACKET_TCP,
} vpn_dns_packet_kind_t;

typedef struct {
  uint8_t intercept_ipv4[4];
  int intercept_v4_enabled;
  uint8_t intercept_ipv6[16];
  int intercept_v6_enabled;
} vpn_dns_config_t;

/** Parse an IPv4 dotted-quad literal into @p out; returns 0 on success, -1 on error. */
int vpn_dns_parse_ipv4_literal(const char *ipv4, uint8_t out[4]);

/** Configure IPv4/IPv6 intercept target addresses in @p cfg (NULL/empty disables). */
int vpn_dns_config_set_ipv4(vpn_dns_config_t *cfg, const char *ipv4);
int vpn_dns_config_set_ipv6(vpn_dns_config_t *cfg, const char *ipv6);

/** Classify whether an outbound IP packet targets a configured DNS intercept endpoint on port 53. */
vpn_dns_packet_kind_t vpn_dns_classify_packet(const vpn_dns_config_t *cfg, const uint8_t *packet, size_t len);

/** Synthesize an IPv4 TCP RST+ACK packet for an intercepted TCP SYN to DNS port 53. */
int vpn_dns_build_tcp_rst(const vpn_dns_config_t *cfg, const uint8_t *packet, size_t len,
                          uint8_t out[VPN_DNS_TCP_RST_LEN]);

/**
 * Intercept a DNS query packet if it matches @p cfg, queuing UDP queries for Kotlin resolution
 * or queuing a TCPv4/TCPv6 RST back toward TUN.
 * @return 1 if intercepted (caller should not forward into tunnel), 0 otherwise.
 */
int vpn_dns_intercept_packet(const vpn_dns_config_t *cfg, int bridge_active, proxy_packet_queue_ctx_t *dns_queue,
                             const uint8_t *packet, size_t len);

/** Attempt non-blocking write of a pending DNS response packet to @p endpoint. */
void vpn_dns_try_write_pending_response(packet_endpoint_t *endpoint, uint8_t *pending, size_t *pending_len);

/** Drain ready DNS response packets from @p dns_endpoint toward @p endpoint. */
void vpn_dns_drain_responses(packet_endpoint_t *endpoint, packet_endpoint_t *dns_endpoint, uint8_t *pending,
                             size_t *pending_len, uint8_t *scratch, size_t scratch_len);

#endif
