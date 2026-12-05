#ifndef TUNNEL_FORGE_PPP_IPV6_AUTOCONFIG_H
#define TUNNEL_FORGE_PPP_IPV6_AUTOCONFIG_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
  int has_addr;
  uint8_t addr[16];
  uint8_t prefix_len;
  int has_dns1;
  uint8_t dns1[16];
  int has_dns2;
  uint8_t dns2[16];
  uint32_t ra_mtu;
  int managed_flag;
  int other_config_flag;
} tf_ipv6_ra_info_t;

typedef struct {
  uint8_t msg_type;
  uint16_t status_code;
  int has_server_id;
  uint8_t server_id[64];
  size_t server_id_len;
  int has_ia_addr;
  uint8_t ia_addr[16];
  uint8_t dns1[16];
  int has_dns1;
  uint8_t dns2[16];
  int has_dns2;
} tf_dhcpv6_reply_t;

typedef struct {
  int has_addr;
  uint8_t addr[16];
  uint8_t prefix_len;
  int dns_count;
  uint8_t dns1[16];
  uint8_t dns2[16];
  uint32_t mtu;
} tf_ipv6_autoconfig_result_t;

typedef struct {
  void *ctx;
  /** Encapsulate and send a raw IPv6 packet (0x0057) over PPP. Returns 0 on success, -1 on error. */
  int (*send_ipv6)(void *ctx, const uint8_t *ip6_pkt, size_t len);
  /**
   * Receive next PPP frame (starting with 2-byte or 1-byte PPP protocol after stripping FF 03).
   * Returns frame length > 0, 0 on timeout, -1 on fatal error / stop.
   */
  int (*recv_ppp_body)(void *ctx, uint8_t *out, size_t cap, int timeout_ms);
} tf_ipv6_autoconfig_io_t;

/** Returns 1 if [addr] is a valid globally-routable unicast IPv6 address (excludes ::, ::1, fe80::/10, ff00::/8). */
int tf_ipv6_is_global_unicast(const uint8_t addr[16]);

/** Returns 1 if [addr] is valid as a tunnel DNS server (excludes ::, ::1, fe80::/10, ff00::/8). */
int tf_ipv6_is_valid_dns_addr(const uint8_t addr[16]);

/** Format link-local address fe80::<iid[8]> into [out]. */
void tf_ipv6_make_link_local(const uint8_t iid[8], uint8_t out[16]);

/** Build an ICMPv6 Router Solicitation IPv6 packet (48 bytes). Returns length > 0 or -1. */
int ppp_ipv6_build_rs(const uint8_t local_iid[8], uint8_t *out, size_t cap);

/** Parse and validate an inbound IPv6 packet as an ICMPv6 Router Advertisement. Returns 0 on valid RA, -1 otherwise. */
int ppp_ipv6_parse_ra(const uint8_t *ip_pkt, size_t ip_len, const uint8_t local_iid[8], tf_ipv6_ra_info_t *out);

/** Build a DHCPv6 Information-Request IPv6 UDP packet (msg 11). Returns length > 0 or -1. */
int ppp_ipv6_build_dhcpv6_info_req(const uint8_t local_iid[8], const uint8_t xid[3], const uint8_t *duid,
                                   size_t duid_len, uint8_t *out, size_t cap);

/** Build a DHCPv6 Solicit IPv6 UDP packet (msg 1 with IA_NA, ORO DNS, Rapid Commit). Returns length > 0 or -1. */
int ppp_ipv6_build_dhcpv6_solicit(const uint8_t local_iid[8], const uint8_t xid[3], const uint8_t *duid,
                                  size_t duid_len, uint32_t iaid, uint8_t *out, size_t cap);

/** Build a DHCPv6 Request IPv6 UDP packet (msg 3 replying to Advertise). Returns length > 0 or -1. */
int ppp_ipv6_build_dhcpv6_request(const uint8_t local_iid[8], const uint8_t xid[3], const uint8_t *duid,
                                  size_t duid_len, const uint8_t *server_id, size_t server_id_len, uint32_t iaid,
                                  const uint8_t ia_addr[16], uint8_t *out, size_t cap);

/** Parse an inbound IPv6 UDP packet as a DHCPv6 Advertise (2) or Reply (7). Returns 0 on match, -1 otherwise. */
int ppp_ipv6_parse_dhcpv6_reply(const uint8_t *ip_pkt, size_t ip_len, const uint8_t expected_xid[3],
                                const uint8_t *expected_duid, size_t duid_len, tf_dhcpv6_reply_t *out);

/**
 * Run Phase-1 ICMPv6 RS/RA + optional stateless/stateful DHCPv6 over PPP 0x0057.
 * [budget_ms]: total wall-clock timeout budget (e.g. 1500 ms dual-stack, 3500 ms IPv6-only).
 * Returns 0 if a global IPv6 address was acquired (out->has_addr == 1), -1 otherwise.
 */
int ppp_ipv6_autoconfig_run(const tf_ipv6_autoconfig_io_t *io, const uint8_t local_iid[8], int budget_ms,
                            tf_ipv6_autoconfig_result_t *out);

#endif
