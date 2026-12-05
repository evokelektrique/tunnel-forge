#ifndef TUNNEL_FORGE_IPV6_DATAPLANE_H
#define TUNNEL_FORGE_IPV6_DATAPLANE_H

#include "ipv4_dataplane.h"

#include <stddef.h>
#include <stdint.h>

#define TF_IPPROTO_HOPOPT 0u
#define TF_IPPROTO_ROUTING 43u
#define TF_IPPROTO_FRAGMENT 44u
#define TF_IPPROTO_ICMPV6 58u
#define TF_IPPROTO_DSTOPTS 60u

/* Parsed IPv6 header fields needed by PPP, DNS intercept, and proxy dataplane helpers. */
typedef struct {
  size_t total_len;
  size_t l4_offset;
  size_t l4_len;
  uint8_t protocol;
  int is_fragmented;
  int non_first_fragment;
} tf_ipv6_info_t;

/* Validates the IPv6 fixed header, walks bounded extension headers, and sets total_len and L4 offsets. */
int tf_ipv6_parse(const uint8_t *packet, size_t available_len, tf_ipv6_info_t *out);

/* Computes RFC 8200 section 8.1 L4 checksum over the IPv6 pseudo-header (maps UDP 0x0000 to 0xFFFF). */
uint16_t tf_ipv6_l4_checksum(const uint8_t src[16], const uint8_t dst[16], uint8_t next_hdr, const uint8_t *l4,
                             size_t l4_len);

/*
 * Clamps TCP SYN MSS option to [max_mss] on unfragmented IPv6 TCP packets and updates the TCP checksum.
 * Returns 1 when clamped, 0 when unchanged or not applicable, -1 on invalid input.
 */
int tf_ipv6_clamp_tcp_syn_mss(uint8_t *pkt, size_t len, uint16_t max_mss, uint16_t *old_mss_out, uint16_t *new_mss_out);

/*
 * Synthesizes a 60-byte IPv6 TCP RST packet replying to an inbound IPv6 TCP segment [req_pkt].
 * Returns 0 on success, -1 if [req_pkt] is not a valid unfragmented IPv6 TCP packet or [out_cap] < 60.
 */
int tf_ipv6_build_tcp_rst(const uint8_t *req_pkt, size_t req_len, uint8_t *out_pkt, size_t out_cap, size_t *out_len);

#endif
