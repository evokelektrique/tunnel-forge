#include "ppp_ipv6_autoconfig.h"

#include "ipv6_dataplane.h"
#include "ppp_wire.h"
#include "util_endian.h"

#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <time.h>
#include <unistd.h>
#endif

#define DHCPV6_CLIENT_PORT 546u
#define DHCPV6_SERVER_PORT 547u

#define DHCPV6_MSG_SOLICIT 1u
#define DHCPV6_MSG_ADVERTISE 2u
#define DHCPV6_MSG_REQUEST 3u
#define DHCPV6_MSG_REPLY 7u
#define DHCPV6_MSG_INFO_REQUEST 11u

#define DHCPV6_OPT_CLIENTID 1u
#define DHCPV6_OPT_SERVERID 2u
#define DHCPV6_OPT_IA_NA 3u
#define DHCPV6_OPT_IAADDR 5u
#define DHCPV6_OPT_ORO 6u
#define DHCPV6_OPT_STATUS_CODE 13u
#define DHCPV6_OPT_RAPID_COMMIT 14u
#define DHCPV6_OPT_DNS_SERVERS 23u

static long long autoconfig_now_ms(void) {
#ifdef _WIN32
  return (long long)GetTickCount64();
#else
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ((long long)ts.tv_sec * 1000ll) + ((long long)ts.tv_nsec / 1000000ll);
#endif
}

static void autoconfig_random_bytes(uint8_t *out, size_t len, uint32_t salt) {
#ifndef _WIN32
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd >= 0) {
    ssize_t r = read(fd, out, len);
    close(fd);
    if (r == (ssize_t)len)
      return;
  }
#endif
  uint32_t x = (uint32_t)autoconfig_now_ms() ^ salt ^ 0x9e3779b1u;
  if (x == 0u)
    x = 0x13579bdfu;
  for (size_t i = 0u; i < len; i++) {
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    out[i] = (uint8_t)(x & 0xffu);
  }
}

static int is_zero_ipv6(const uint8_t addr[16]) {
  for (size_t i = 0u; i < 16u; i++) {
    if (addr[i] != 0u)
      return 0;
  }
  return 1;
}

static int is_loopback_ipv6(const uint8_t addr[16]) {
  for (size_t i = 0u; i < 15u; i++) {
    if (addr[i] != 0u)
      return 0;
  }
  return addr[15] == 1u;
}

int tf_ipv6_is_global_unicast(const uint8_t addr[16]) {
  if (addr == NULL || is_zero_ipv6(addr) || is_loopback_ipv6(addr))
    return 0;
  if (addr[0] == 0xffu) /* Multicast ff00::/8 */
    return 0;
  if (addr[0] == 0xfeu && (addr[1] & 0xc0u) == 0x80u) /* Link-local fe80::/10 */
    return 0;
  if (addr[0] == 0xfeu && (addr[1] & 0xc0u) == 0xc0u) /* Deprecated site-local fec0::/10 */
    return 0;
  /* Reject IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96). */
  int top96_zero = 1;
  for (size_t i = 0u; i < 10u; i++) {
    if (addr[i] != 0u) {
      top96_zero = 0;
      break;
    }
  }
  if (top96_zero && ((addr[10] == 0u && addr[11] == 0u) || (addr[10] == 0xffu && addr[11] == 0xffu)))
    return 0;
  return 1;
}

int tf_ipv6_is_valid_dns_addr(const uint8_t addr[16]) {
  if (addr == NULL || is_zero_ipv6(addr) || is_loopback_ipv6(addr))
    return 0;
  if (addr[0] == 0xffu)
    return 0;
  if (addr[0] == 0xfeu && (addr[1] & 0xc0u) == 0x80u)
    return 0;
  return 1;
}

void tf_ipv6_make_link_local(const uint8_t iid[8], uint8_t out[16]) {
  memset(out, 0, 16u);
  out[0] = 0xfeu;
  out[1] = 0x80u;
  if (iid != NULL)
    memcpy(out + 8u, iid, 8u);
}

static void add_unique_dns(const uint8_t candidate[16], int *has_dns1, uint8_t dns1[16], int *has_dns2,
                           uint8_t dns2[16]) {
  if (!tf_ipv6_is_valid_dns_addr(candidate))
    return;
  if (*has_dns1 && memcmp(dns1, candidate, 16u) == 0)
    return;
  if (*has_dns2 && memcmp(dns2, candidate, 16u) == 0)
    return;
  if (!*has_dns1) {
    memcpy(dns1, candidate, 16u);
    *has_dns1 = 1;
  } else if (!*has_dns2) {
    memcpy(dns2, candidate, 16u);
    *has_dns2 = 1;
  }
}

int ppp_ipv6_build_rs(const uint8_t local_iid[8], uint8_t *out, size_t cap) {
  if (local_iid == NULL || out == NULL || cap < 48u)
    return -1;
  memset(out, 0, 48u);
  out[0] = 0x60u;
  util_write_be16(out + 4u, 8u);
  out[6] = TF_IPPROTO_ICMPV6;
  out[7] = 255u;
  tf_ipv6_make_link_local(local_iid, out + 8u);
  out[24] = 0xffu;
  out[25] = 0x02u;
  out[39] = 0x02u; /* ff02::2 all-routers multicast */

  uint8_t *icmp = out + 40u;
  icmp[0] = 133u; /* Router Solicitation */
  icmp[1] = 0u;
  uint16_t csum = tf_ipv6_l4_checksum(out + 8u, out + 24u, TF_IPPROTO_ICMPV6, icmp, 8u);
  util_write_be16(icmp + 2u, csum);
  return 48;
}

int ppp_ipv6_parse_ra(const uint8_t *ip_pkt, size_t ip_len, const uint8_t local_iid[8], tf_ipv6_ra_info_t *out) {
  if (ip_pkt == NULL || local_iid == NULL || out == NULL)
    return -1;
  memset(out, 0, sizeof(*out));
  tf_ipv6_info_t info;
  if (tf_ipv6_parse(ip_pkt, ip_len, &info) != 0)
    return -1;
  if (info.is_fragmented || info.non_first_fragment || info.protocol != TF_IPPROTO_ICMPV6 || info.l4_len < 16u)
    return -1;
  /* RFC 4861 section 6.1.2: Hop Limit MUST be 255. */
  if (ip_pkt[7] != 255u)
    return -1;

  const uint8_t *icmp = ip_pkt + info.l4_offset;
  if (icmp[0] != 134u || icmp[1] != 0u)
    return -1;
  if (tf_ipv6_l4_checksum(ip_pkt + 8u, ip_pkt + 24u, TF_IPPROTO_ICMPV6, icmp, info.l4_len) != 0u)
    return -1;

  out->managed_flag = (icmp[5] & 0x80u) != 0u ? 1 : 0;
  out->other_config_flag = (icmp[5] & 0x40u) != 0u ? 1 : 0;

  size_t off = 16u;
  while (off + 2u <= info.l4_len) {
    uint8_t opt_type = icmp[off];
    uint8_t opt_units = icmp[off + 1u];
    if (opt_units == 0u)
      return -1;
    size_t opt_len = (size_t)opt_units * 8u;
    if (opt_len > info.l4_len - off)
      return -1;

    const uint8_t *opt = icmp + off;
    if (opt_type == 3u && opt_len == 32u) {
      uint8_t prefix_len = opt[2];
      uint8_t flags = opt[3];
      uint32_t valid_lifetime = util_read_be32(opt + 4u);
      if ((flags & 0x40u) != 0u && prefix_len == 64u && valid_lifetime > 0u && !out->has_addr) {
        uint8_t candidate[16];
        memcpy(candidate, opt + 16u, 8u);
        memcpy(candidate + 8u, local_iid, 8u);
        if (tf_ipv6_is_global_unicast(candidate)) {
          memcpy(out->addr, candidate, 16u);
          out->prefix_len = 64u;
          out->has_addr = 1;
        }
      }
    } else if (opt_type == 5u && opt_len == 8u) {
      uint32_t mtu = util_read_be32(opt + 4u);
      if (mtu >= 1280u)
        out->ra_mtu = mtu;
    } else if (opt_type == 25u && opt_len >= 24u) {
      uint32_t lifetime = util_read_be32(opt + 4u);
      if (lifetime > 0u) {
        for (size_t aoff = 8u; aoff + 16u <= opt_len; aoff += 16u) {
          add_unique_dns(opt + aoff, &out->has_dns1, out->dns1, &out->has_dns2, out->dns2);
        }
      }
    }
    off += opt_len;
  }
  return 0;
}

static int dhcpv6_wrap_udp_ip6(const uint8_t local_iid[8], const uint8_t *dhcp_payload, size_t dhcp_len, uint8_t *out,
                               size_t cap) {
  size_t udp_len = 8u + dhcp_len;
  size_t total_len = 40u + udp_len;
  if (out == NULL || cap < total_len || udp_len > 65535u)
    return -1;
  memset(out, 0, 40u);
  out[0] = 0x60u;
  util_write_be16(out + 4u, (uint16_t)udp_len);
  out[6] = TF_IPPROTO_UDP;
  out[7] = 1u;
  tf_ipv6_make_link_local(local_iid, out + 8u);
  out[24] = 0xffu;
  out[25] = 0x02u;
  out[37] = 0x01u;
  out[39] = 0x02u; /* ff02::1:2 All_DHCP_Relay_Agents_and_Servers */

  uint8_t *udp = out + 40u;
  util_write_be16(udp + 0u, DHCPV6_CLIENT_PORT);
  util_write_be16(udp + 2u, DHCPV6_SERVER_PORT);
  util_write_be16(udp + 4u, (uint16_t)udp_len);
  util_write_be16(udp + 6u, 0u);
  memcpy(udp + 8u, dhcp_payload, dhcp_len);
  uint16_t csum = tf_ipv6_l4_checksum(out + 8u, out + 24u, TF_IPPROTO_UDP, udp, udp_len);
  util_write_be16(udp + 6u, csum);
  return (int)total_len;
}

static int dhcpv6_append_opt(uint8_t *buf, size_t cap, size_t *off, uint16_t code, const void *data, uint16_t len) {
  if (*off + 4u + (size_t)len > cap)
    return -1;
  util_write_be16(buf + *off + 0u, code);
  util_write_be16(buf + *off + 2u, len);
  if (len > 0u && data != NULL)
    memcpy(buf + *off + 4u, data, len);
  *off += 4u + (size_t)len;
  return 0;
}

int ppp_ipv6_build_dhcpv6_info_req(const uint8_t local_iid[8], const uint8_t xid[3], const uint8_t *duid,
                                   size_t duid_len, uint8_t *out, size_t cap) {
  if (local_iid == NULL || xid == NULL || duid == NULL || duid_len == 0u || duid_len > 64u)
    return -1;
  uint8_t msg[256];
  size_t off = 0u;
  msg[off++] = DHCPV6_MSG_INFO_REQUEST;
  memcpy(msg + off, xid, 3u);
  off += 3u;
  uint8_t oro[2];
  util_write_be16(oro, DHCPV6_OPT_DNS_SERVERS);
  if (dhcpv6_append_opt(msg, sizeof(msg), &off, DHCPV6_OPT_CLIENTID, duid, (uint16_t)duid_len) != 0 ||
      dhcpv6_append_opt(msg, sizeof(msg), &off, DHCPV6_OPT_ORO, oro, sizeof(oro)) != 0) {
    return -1;
  }
  return dhcpv6_wrap_udp_ip6(local_iid, msg, off, out, cap);
}

int ppp_ipv6_build_dhcpv6_solicit(const uint8_t local_iid[8], const uint8_t xid[3], const uint8_t *duid,
                                  size_t duid_len, uint32_t iaid, uint8_t *out, size_t cap) {
  if (local_iid == NULL || xid == NULL || duid == NULL || duid_len == 0u || duid_len > 64u)
    return -1;
  uint8_t msg[256];
  size_t off = 0u;
  msg[off++] = DHCPV6_MSG_SOLICIT;
  memcpy(msg + off, xid, 3u);
  off += 3u;
  uint8_t ia_na[12];
  memset(ia_na, 0, sizeof(ia_na));
  util_write_be32(ia_na, iaid);
  uint8_t oro[2];
  util_write_be16(oro, DHCPV6_OPT_DNS_SERVERS);
  if (dhcpv6_append_opt(msg, sizeof(msg), &off, DHCPV6_OPT_CLIENTID, duid, (uint16_t)duid_len) != 0 ||
      dhcpv6_append_opt(msg, sizeof(msg), &off, DHCPV6_OPT_IA_NA, ia_na, sizeof(ia_na)) != 0 ||
      dhcpv6_append_opt(msg, sizeof(msg), &off, DHCPV6_OPT_ORO, oro, sizeof(oro)) != 0 ||
      dhcpv6_append_opt(msg, sizeof(msg), &off, DHCPV6_OPT_RAPID_COMMIT, NULL, 0u) != 0) {
    return -1;
  }
  return dhcpv6_wrap_udp_ip6(local_iid, msg, off, out, cap);
}

int ppp_ipv6_build_dhcpv6_request(const uint8_t local_iid[8], const uint8_t xid[3], const uint8_t *duid,
                                  size_t duid_len, const uint8_t *server_id, size_t server_id_len, uint32_t iaid,
                                  const uint8_t ia_addr[16], uint8_t *out, size_t cap) {
  if (local_iid == NULL || xid == NULL || duid == NULL || duid_len == 0u || duid_len > 64u || server_id == NULL ||
      server_id_len == 0u || server_id_len > 64u || ia_addr == NULL) {
    return -1;
  }
  uint8_t msg[320];
  size_t off = 0u;
  msg[off++] = DHCPV6_MSG_REQUEST;
  memcpy(msg + off, xid, 3u);
  off += 3u;

  uint8_t ia_na[12 + 4 + 24];
  memset(ia_na, 0, sizeof(ia_na));
  util_write_be32(ia_na, iaid);
  util_write_be16(ia_na + 12u, DHCPV6_OPT_IAADDR);
  util_write_be16(ia_na + 14u, 24u);
  memcpy(ia_na + 16u, ia_addr, 16u);

  uint8_t oro[2];
  util_write_be16(oro, DHCPV6_OPT_DNS_SERVERS);
  if (dhcpv6_append_opt(msg, sizeof(msg), &off, DHCPV6_OPT_CLIENTID, duid, (uint16_t)duid_len) != 0 ||
      dhcpv6_append_opt(msg, sizeof(msg), &off, DHCPV6_OPT_SERVERID, server_id, (uint16_t)server_id_len) != 0 ||
      dhcpv6_append_opt(msg, sizeof(msg), &off, DHCPV6_OPT_IA_NA, ia_na, sizeof(ia_na)) != 0 ||
      dhcpv6_append_opt(msg, sizeof(msg), &off, DHCPV6_OPT_ORO, oro, sizeof(oro)) != 0) {
    return -1;
  }
  return dhcpv6_wrap_udp_ip6(local_iid, msg, off, out, cap);
}

int ppp_ipv6_parse_dhcpv6_reply(const uint8_t *ip_pkt, size_t ip_len, const uint8_t expected_xid[3],
                                const uint8_t *expected_duid, size_t duid_len, tf_dhcpv6_reply_t *out) {
  if (ip_pkt == NULL || expected_xid == NULL || out == NULL)
    return -1;
  memset(out, 0, sizeof(*out));
  tf_ipv6_info_t info;
  if (tf_ipv6_parse(ip_pkt, ip_len, &info) != 0)
    return -1;
  if (info.is_fragmented || info.non_first_fragment || info.protocol != TF_IPPROTO_UDP || info.l4_len < 12u)
    return -1;

  const uint8_t *udp = ip_pkt + info.l4_offset;
  uint16_t src_port = util_read_be16(udp + 0u);
  uint16_t dst_port = util_read_be16(udp + 2u);
  uint16_t udp_len = util_read_be16(udp + 4u);
  if (src_port != DHCPV6_SERVER_PORT || dst_port != DHCPV6_CLIENT_PORT || udp_len < 12u ||
      (size_t)udp_len > info.l4_len) {
    return -1;
  }
  if (util_read_be16(udp + 6u) == 0u ||
      tf_ipv6_l4_checksum(ip_pkt + 8u, ip_pkt + 24u, TF_IPPROTO_UDP, udp, udp_len) != 0xffffu) {
    return -1;
  }

  const uint8_t *dhcp = udp + 8u;
  size_t dhcp_len = (size_t)udp_len - 8u;
  uint8_t msg_type = dhcp[0];
  if (msg_type != DHCPV6_MSG_ADVERTISE && msg_type != DHCPV6_MSG_REPLY)
    return -1;
  if (memcmp(dhcp + 1u, expected_xid, 3u) != 0)
    return -1;
  out->msg_type = msg_type;

  size_t off = 4u;
  while (off + 4u <= dhcp_len) {
    uint16_t opt_code = util_read_be16(dhcp + off);
    uint16_t opt_len = util_read_be16(dhcp + off + 2u);
    off += 4u;
    if ((size_t)opt_len > dhcp_len - off)
      return -1;
    const uint8_t *val = dhcp + off;
    if (opt_code == DHCPV6_OPT_CLIENTID && expected_duid != NULL && duid_len > 0u) {
      if ((size_t)opt_len != duid_len || memcmp(val, expected_duid, duid_len) != 0)
        return -1;
    } else if (opt_code == DHCPV6_OPT_SERVERID) {
      if (opt_len > 0u && opt_len <= sizeof(out->server_id)) {
        memcpy(out->server_id, val, opt_len);
        out->server_id_len = opt_len;
        out->has_server_id = 1;
      }
    } else if (opt_code == DHCPV6_OPT_STATUS_CODE && opt_len >= 2u) {
      out->status_code = util_read_be16(val);
    } else if (opt_code == DHCPV6_OPT_IA_NA && opt_len >= 12u) {
      size_t sub_off = 12u;
      while (sub_off + 4u <= (size_t)opt_len) {
        uint16_t sub_code = util_read_be16(val + sub_off);
        uint16_t sub_len = util_read_be16(val + sub_off + 2u);
        sub_off += 4u;
        if ((size_t)sub_len > (size_t)opt_len - sub_off)
          return -1;
        const uint8_t *sval = val + sub_off;
        if (sub_code == DHCPV6_OPT_STATUS_CODE && sub_len >= 2u) {
          uint16_t ia_status = util_read_be16(sval);
          if (ia_status != 0u)
            out->status_code = ia_status;
        } else if (sub_code == DHCPV6_OPT_IAADDR && sub_len >= 24u && !out->has_ia_addr) {
          uint32_t valid_lt = util_read_be32(sval + 20u);
          if (valid_lt > 0u && tf_ipv6_is_global_unicast(sval)) {
            memcpy(out->ia_addr, sval, 16u);
            out->has_ia_addr = 1;
          }
        }
        sub_off += sub_len;
      }
    } else if (opt_code == DHCPV6_OPT_DNS_SERVERS && (opt_len % 16u) == 0u) {
      for (size_t aoff = 0u; aoff + 16u <= (size_t)opt_len; aoff += 16u) {
        add_unique_dns(val + aoff, &out->has_dns1, out->dns1, &out->has_dns2, out->dns2);
      }
    }
    off += opt_len;
  }
  return 0;
}

static int ppp_body_ipv6_slice(const uint8_t *body, size_t body_len, const uint8_t **ip_out, size_t *ip_len_out) {
  if (body == NULL || body_len < 2u)
    return 0;
  if (body[0] == PPP_WIRE_PROTO_IPV6) {
    *ip_out = body + 1u;
    *ip_len_out = body_len - 1u;
    return 1;
  }
  if (util_read_be16(body) == PPP_WIRE_PROTO_IPV6) {
    *ip_out = body + 2u;
    *ip_len_out = body_len - 2u;
    return 1;
  }
  return 0;
}

static void apply_ra_info(const tf_ipv6_ra_info_t *ra, tf_ipv6_autoconfig_result_t *out) {
  if (ra->has_addr) {
    memcpy(out->addr, ra->addr, 16u);
    out->prefix_len = ra->prefix_len;
    out->has_addr = 1;
  }
  if (ra->ra_mtu >= 1280u && (out->mtu == 0u || ra->ra_mtu < out->mtu))
    out->mtu = ra->ra_mtu;
  int has_d1 = out->dns_count >= 1;
  int has_d2 = out->dns_count >= 2;
  if (ra->has_dns1)
    add_unique_dns(ra->dns1, &has_d1, out->dns1, &has_d2, out->dns2);
  if (ra->has_dns2)
    add_unique_dns(ra->dns2, &has_d1, out->dns1, &has_d2, out->dns2);
  out->dns_count = (has_d1 ? 1 : 0) + (has_d2 ? 1 : 0);
}

static int run_dhcpv6_exchange(const tf_ipv6_autoconfig_io_t *io, const uint8_t local_iid[8], int stateful,
                               long long deadline_ms, tf_ipv6_autoconfig_result_t *res) {
  uint8_t duid[18];
  duid[0] = 0x00u;
  duid[1] = 0x04u; /* DUID-UUID (RFC 8415 section 11.5) */
  autoconfig_random_bytes(duid + 2u, 16u, 0x444836u);

  uint8_t xid[3];
  autoconfig_random_bytes(xid, sizeof(xid), 0x786964u);
  const uint32_t iaid = 1u;

  uint8_t tx[360];
  int tx_len = stateful ? ppp_ipv6_build_dhcpv6_solicit(local_iid, xid, duid, sizeof(duid), iaid, tx, sizeof(tx))
                        : ppp_ipv6_build_dhcpv6_info_req(local_iid, xid, duid, sizeof(duid), tx, sizeof(tx));
  if (tx_len <= 0 || io->send_ipv6(io->ctx, tx, (size_t)tx_len) != 0)
    return -1;
  long long last_send_ms = autoconfig_now_ms();
  int sends = 1;
  int sent_request = 0;

  uint8_t rx[2048];
  for (;;) {
    long long now_ms = autoconfig_now_ms();
    if (now_ms >= deadline_ms)
      break;
    long long rem_ms = deadline_ms - now_ms;
    if (rem_ms > 500ll)
      rem_ms = 500ll;
    int n = io->recv_ppp_body(io->ctx, rx, sizeof(rx), (int)rem_ms);
    if (n < 0)
      return -1;
    if (n == 0) {
      now_ms = autoconfig_now_ms();
      if (sends < 2 && now_ms - last_send_ms >= 600ll && now_ms < deadline_ms) {
        if (io->send_ipv6(io->ctx, tx, (size_t)tx_len) != 0)
          return -1;
        last_send_ms = now_ms;
        sends++;
      }
      continue;
    }
    const uint8_t *ip6 = NULL;
    size_t ip6_len = 0u;
    if (!ppp_body_ipv6_slice(rx, (size_t)n, &ip6, &ip6_len))
      continue;
    tf_ipv6_ra_info_t ra;
    if (!res->has_addr && ppp_ipv6_parse_ra(ip6, ip6_len, local_iid, &ra) == 0 && ra.has_addr) {
      apply_ra_info(&ra, res);
      if (!ra.other_config_flag || res->dns_count > 0)
        return 0;
    }
    tf_dhcpv6_reply_t rep;
    if (ppp_ipv6_parse_dhcpv6_reply(ip6, ip6_len, xid, duid, sizeof(duid), &rep) != 0)
      continue;
    if (rep.status_code != 0u)
      return -1;
    if (stateful && rep.msg_type == DHCPV6_MSG_ADVERTISE && !sent_request) {
      if (!rep.has_server_id || !rep.has_ia_addr)
        continue;
      autoconfig_random_bytes(xid, sizeof(xid), 0x726571u);
      tx_len = ppp_ipv6_build_dhcpv6_request(local_iid, xid, duid, sizeof(duid), rep.server_id, rep.server_id_len, iaid,
                                             rep.ia_addr, tx, sizeof(tx));
      if (tx_len <= 0 || io->send_ipv6(io->ctx, tx, (size_t)tx_len) != 0)
        return -1;
      sent_request = 1;
      last_send_ms = autoconfig_now_ms();
      sends = 1;
      continue;
    }
    if (rep.msg_type == DHCPV6_MSG_REPLY) {
      if (stateful && rep.has_ia_addr && !res->has_addr) {
        memcpy(res->addr, rep.ia_addr, 16u);
        res->prefix_len = 128u;
        res->has_addr = 1;
      }
      int has_d1 = res->dns_count >= 1;
      int has_d2 = res->dns_count >= 2;
      if (rep.has_dns1)
        add_unique_dns(rep.dns1, &has_d1, res->dns1, &has_d2, res->dns2);
      if (rep.has_dns2)
        add_unique_dns(rep.dns2, &has_d1, res->dns1, &has_d2, res->dns2);
      res->dns_count = (has_d1 ? 1 : 0) + (has_d2 ? 1 : 0);
      return 0;
    }
  }
  return -1;
}

int ppp_ipv6_autoconfig_run(const tf_ipv6_autoconfig_io_t *io, const uint8_t local_iid[8], int budget_ms,
                            tf_ipv6_autoconfig_result_t *out) {
  if (io == NULL || io->send_ipv6 == NULL || io->recv_ppp_body == NULL || local_iid == NULL || out == NULL ||
      budget_ms <= 0) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  const long long start_ms = autoconfig_now_ms();
  const long long total_deadline = start_ms + (long long)budget_ms;
  const int max_rs = (budget_ms >= 2500) ? 3 : 2;
  const long long rs_deadline = start_ms + (long long)(budget_ms * 2 / 3);

  uint8_t rs_pkt[48];
  if (ppp_ipv6_build_rs(local_iid, rs_pkt, sizeof(rs_pkt)) != (int)sizeof(rs_pkt))
    return -1;
  if (io->send_ipv6(io->ctx, rs_pkt, sizeof(rs_pkt)) != 0)
    return -1;
  long long last_rs_ms = autoconfig_now_ms();
  int rs_sent = 1;

  int saw_ra = 0;
  int managed_flag = 0;
  int other_flag = 0;
  uint8_t rx[2048];

  while (autoconfig_now_ms() < rs_deadline) {
    long long now_ms = autoconfig_now_ms();
    if (rs_sent < max_rs && now_ms - last_rs_ms >= 500ll) {
      if (io->send_ipv6(io->ctx, rs_pkt, sizeof(rs_pkt)) != 0)
        return -1;
      last_rs_ms = now_ms;
      rs_sent++;
    }
    long long rem_ms = rs_deadline - now_ms;
    if (rs_sent < max_rs) {
      long long next_rs_in = (last_rs_ms + 500ll) - now_ms;
      if (next_rs_in < 1ll)
        next_rs_in = 1ll;
      if (next_rs_in < rem_ms)
        rem_ms = next_rs_in;
    }
    if (rem_ms > 500ll)
      rem_ms = 500ll;
    int n = io->recv_ppp_body(io->ctx, rx, sizeof(rx), (int)rem_ms);
    if (n < 0)
      return -1;
    if (n == 0)
      continue;

    const uint8_t *ip6 = NULL;
    size_t ip6_len = 0u;
    if (!ppp_body_ipv6_slice(rx, (size_t)n, &ip6, &ip6_len))
      continue;
    tf_ipv6_ra_info_t ra;
    if (ppp_ipv6_parse_ra(ip6, ip6_len, local_iid, &ra) != 0)
      continue;
    saw_ra = 1;
    managed_flag = ra.managed_flag;
    other_flag = ra.other_config_flag;
    apply_ra_info(&ra, out);
    break;
  }

  long long now_ms = autoconfig_now_ms();
  if (now_ms < total_deadline) {
    if (!out->has_addr && (managed_flag || saw_ra || budget_ms >= 1000)) {
      (void)run_dhcpv6_exchange(io, local_iid, 1, total_deadline, out);
    } else if (out->has_addr && other_flag && out->dns_count == 0) {
      (void)run_dhcpv6_exchange(io, local_iid, 0, total_deadline, out);
    }
  }

  return out->has_addr ? 0 : -1;
}
