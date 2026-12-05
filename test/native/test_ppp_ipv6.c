#include "ipv6_dataplane.h"
#include "ppp_ipv6_autoconfig.h"
#include "util_endian.h"

#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#define test_sleep_ms(ms) Sleep((DWORD)(ms))
#else
#include <unistd.h>
#define test_sleep_ms(ms) usleep((useconds_t)(ms) * 1000u)
#endif

static void build_ra_packet(uint8_t *pkt, size_t *out_len, const uint8_t peer_iid[8], uint8_t flags,
                            int include_pio, int include_rdnss, uint32_t mtu) {
  static const uint8_t kAllNodes[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  static const uint8_t kPrefix[8] = {0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0, 0};
  static const uint8_t kDns1[16] = {0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11};
  static const uint8_t kDns2[16] = {0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88};

  uint8_t src[16];
  tf_ipv6_make_link_local(peer_iid, src);
  memset(pkt, 0, 256u);
  pkt[0] = 0x60u;
  pkt[6] = TF_IPPROTO_ICMPV6;
  pkt[7] = 255u;
  memcpy(pkt + 8u, src, 16u);
  memcpy(pkt + 24u, kAllNodes, 16u);

  size_t off = 40u;
  pkt[off] = 134u; /* Router Advertisement */
  pkt[off + 1u] = 0u;
  pkt[off + 4u] = 64u;
  pkt[off + 5u] = flags;
  util_write_be16(pkt + off + 6u, 1800u);
  off += 16u;

  if (include_pio) {
    pkt[off] = 3u;
    pkt[off + 1u] = 4u; /* 32 bytes */
    pkt[off + 2u] = 64u;
    pkt[off + 3u] = 0xc0u; /* L | A */
    util_write_be32(pkt + off + 4u, 86400u);
    util_write_be32(pkt + off + 8u, 14400u);
    memcpy(pkt + off + 16u, kPrefix, 8u);
    off += 32u;
  }
  if (include_rdnss) {
    pkt[off] = 25u;
    pkt[off + 1u] = 5u; /* 8 + 2*16 = 40 bytes = 5*8 */
    util_write_be32(pkt + off + 4u, 3600u);
    memcpy(pkt + off + 8u, kDns1, 16u);
    memcpy(pkt + off + 24u, kDns2, 16u);
    off += 40u;
  }
  if (mtu > 0u) {
    pkt[off] = 5u;
    pkt[off + 1u] = 1u; /* 8 bytes */
    util_write_be32(pkt + off + 4u, mtu);
    off += 8u;
  }

  util_write_be16(pkt + 4u, (uint16_t)(off - 40u));
  uint16_t csum = tf_ipv6_l4_checksum(pkt + 8u, pkt + 24u, TF_IPPROTO_ICMPV6, pkt + 40u, off - 40u);
  util_write_be16(pkt + 42u, csum);
  *out_len = off;
}

static int test_addr_classification(void) {
  static const uint8_t kGlobal[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  static const uint8_t kLinkLocal[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  static const uint8_t kLoopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  static const uint8_t kMulticast[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  if (tf_ipv6_is_global_unicast(kGlobal) != 1)
    return 1;
  if (tf_ipv6_is_global_unicast(kLinkLocal) != 0)
    return 2;
  if (tf_ipv6_is_global_unicast(kLoopback) != 0)
    return 3;
  if (tf_ipv6_is_global_unicast(kMulticast) != 0)
    return 4;
  if (tf_ipv6_is_valid_dns_addr(kGlobal) != 1 || tf_ipv6_is_valid_dns_addr(kLinkLocal) != 0)
    return 5;
  return 0;
}

static int test_rs_and_ra_parsing(void) {
  static const uint8_t kLocalIid[8] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
  static const uint8_t kPeerIid[8] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01};
  uint8_t rs[64];
  int rs_len = ppp_ipv6_build_rs(kLocalIid, rs, sizeof(rs));
  if (rs_len != 48)
    return 1;
  if ((rs[0] >> 4) != 6u || rs[6] != TF_IPPROTO_ICMPV6 || rs[7] != 255u || rs[40] != 133u)
    return 2;
  if (tf_ipv6_l4_checksum(rs + 8u, rs + 24u, TF_IPPROTO_ICMPV6, rs + 40u, 8u) != 0u)
    return 3;

  uint8_t ra[256];
  size_t ra_len = 0;
  build_ra_packet(ra, &ra_len, kPeerIid, 0x40u /* O=1 */, 1, 1, 1380u);
  tf_ipv6_ra_info_t info;
  if (ppp_ipv6_parse_ra(ra, ra_len, kLocalIid, &info) != 0)
    return 4;
  if (!info.has_addr || info.prefix_len != 64u || memcmp(info.addr + 8u, kLocalIid, 8u) != 0)
    return 5;
  if (!info.has_dns1 || !info.has_dns2 || info.ra_mtu != 1380u || !info.other_config_flag || info.managed_flag)
    return 6;

  /* Invalid hop limit != 255 must be rejected per RFC 4861 */
  ra[7] = 64u;
  if (ppp_ipv6_parse_ra(ra, ra_len, kLocalIid, &info) == 0)
    return 7;
  return 0;
}

typedef struct {
  int rs_count;
  int step;
  uint8_t local_iid[8];
  uint8_t peer_iid[8];
} mock_autoconfig_ctx_t;

static int mock_send_ipv6(void *ctx, const uint8_t *ip6_pkt, size_t len) {
  (void)ip6_pkt;
  (void)len;
  mock_autoconfig_ctx_t *m = (mock_autoconfig_ctx_t *)ctx;
  m->rs_count++;
  return 0;
}

static int mock_recv_slaac(void *ctx, uint8_t *out, size_t cap, int timeout_ms) {
  (void)timeout_ms;
  mock_autoconfig_ctx_t *m = (mock_autoconfig_ctx_t *)ctx;
  if (m->step > 0)
    return 0;
  m->step++;
  uint8_t ra[256];
  size_t ra_len = 0;
  build_ra_packet(ra, &ra_len, m->peer_iid, 0x00u, 1, 1, 1400u);
  if (ra_len + 2u > cap)
    return -1;
  out[0] = 0x00u;
  out[1] = 0x57u;
  memcpy(out + 2u, ra, ra_len);
  return (int)(ra_len + 2u);
}

static int test_autoconfig_slaac_run(void) {
  mock_autoconfig_ctx_t ctx = {
      .rs_count = 0,
      .step = 0,
      .local_iid = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77},
      .peer_iid = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01},
  };
  tf_ipv6_autoconfig_io_t io = {
      .ctx = &ctx,
      .send_ipv6 = mock_send_ipv6,
      .recv_ppp_body = mock_recv_slaac,
  };
  tf_ipv6_autoconfig_result_t res;
  if (ppp_ipv6_autoconfig_run(&io, ctx.local_iid, 1000, &res) != 0)
    return 1;
  if (!res.has_addr || res.prefix_len != 64u || res.dns_count != 2 || res.mtu != 1400u)
    return 2;
  if (ctx.rs_count < 1)
    return 3;
  return 0;
}

static int test_dhcpv6_build_and_parse(void) {
  static const uint8_t kLocalIid[8] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
  static const uint8_t kXid[3] = {0x12, 0x34, 0x56};
  static const uint8_t kDuid[10] = {0, 3, 0, 1, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
  static const uint8_t kServerId[4] = {0, 3, 0xaa, 0xbb};
  static const uint8_t kIaAddr[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x42};
  static const uint8_t kDns[16] = {0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11};

  uint8_t req[256];
  int info_len = ppp_ipv6_build_dhcpv6_info_req(kLocalIid, kXid, kDuid, sizeof(kDuid), req, sizeof(req));
  int sol_len = ppp_ipv6_build_dhcpv6_solicit(kLocalIid, kXid, kDuid, sizeof(kDuid), 1u, req, sizeof(req));
  if (info_len <= 48 || sol_len <= 48)
    return 1;

  /* Synthesize a DHCPv6 Reply (7) with ClientID, ServerID, IA_NA(IAADDR), and Option 23 DNS */
  uint8_t pkt[256];
  memset(pkt, 0, sizeof(pkt));
  pkt[0] = 0x60u;
  pkt[6] = TF_IPPROTO_UDP;
  pkt[7] = 64u;
  tf_ipv6_make_link_local(kLocalIid, pkt + 24u);
  pkt[8] = 0xfe;
  pkt[9] = 0x80;
  pkt[23] = 1u;

  size_t off = 48u;
  pkt[off++] = 7u; /* Reply */
  pkt[off++] = kXid[0];
  pkt[off++] = kXid[1];
  pkt[off++] = kXid[2];
  /* Option 1: Client ID */
  util_write_be16(pkt + off, 1u);
  util_write_be16(pkt + off + 2u, sizeof(kDuid));
  memcpy(pkt + off + 4u, kDuid, sizeof(kDuid));
  off += 4u + sizeof(kDuid);
  /* Option 2: Server ID */
  util_write_be16(pkt + off, 2u);
  util_write_be16(pkt + off + 2u, sizeof(kServerId));
  memcpy(pkt + off + 4u, kServerId, sizeof(kServerId));
  off += 4u + sizeof(kServerId);
  /* Option 3: IA_NA containing Option 5: IAADDR */
  util_write_be16(pkt + off, 3u);
  util_write_be16(pkt + off + 2u, 12u + 28u);
  util_write_be32(pkt + off + 4u, 1u);
  off += 16u;
  util_write_be16(pkt + off, 5u);
  util_write_be16(pkt + off + 2u, 24u);
  memcpy(pkt + off + 4u, kIaAddr, 16u);
  util_write_be32(pkt + off + 20u, 3600u);
  util_write_be32(pkt + off + 24u, 7200u);
  off += 28u;
  /* Option 23: DNS Recursive Name Server */
  util_write_be16(pkt + off, 23u);
  util_write_be16(pkt + off + 2u, 16u);
  memcpy(pkt + off + 4u, kDns, 16u);
  off += 20u;

  util_write_be16(pkt + 4u, (uint16_t)(off - 40u));
  util_write_be16(pkt + 40u, 547u);
  util_write_be16(pkt + 42u, 546u);
  util_write_be16(pkt + 44u, (uint16_t)(off - 40u));
  uint16_t csum = tf_ipv6_l4_checksum(pkt + 8u, pkt + 24u, TF_IPPROTO_UDP, pkt + 40u, off - 40u);
  util_write_be16(pkt + 46u, csum);

  tf_dhcpv6_reply_t reply;
  if (ppp_ipv6_parse_dhcpv6_reply(pkt, off, kXid, kDuid, sizeof(kDuid), &reply) != 0)
    return 2;
  if (reply.msg_type != 7u || !reply.has_ia_addr || memcmp(reply.ia_addr, kIaAddr, 16u) != 0)
    return 3;
  if (!reply.has_dns1 || memcmp(reply.dns1, kDns, 16u) != 0)
    return 4;
  return 0;
}

typedef struct {
  int send_count;
  int step;
  uint8_t local_iid[8];
  uint8_t peer_iid[8];
  uint8_t ra_flags;
  int ra_include_pio;
  int ra_include_rdnss;
  int send_rapid_commit;
  uint8_t last_xid[3];
  uint8_t last_duid[64];
  size_t last_duid_len;
  uint8_t last_dhcp_msg_type;
} mock_dhcp_ctx_t;

static int mock_dhcp_send_ipv6(void *ctx, const uint8_t *ip6_pkt, size_t len) {
  mock_dhcp_ctx_t *m = (mock_dhcp_ctx_t *)ctx;
  m->send_count++;
  /* Capture DHCPv6 client XID and DUID when UDP port 546->547 packet is sent. */
  if (len >= 52u && ip6_pkt[6] == TF_IPPROTO_UDP && util_read_be16(ip6_pkt + 42u) == 547u) {
    m->last_dhcp_msg_type = ip6_pkt[48];
    memcpy(m->last_xid, ip6_pkt + 49u, 3u);
    size_t off = 52u;
    while (off + 4u <= len) {
      uint16_t opt = util_read_be16(ip6_pkt + off);
      uint16_t olen = util_read_be16(ip6_pkt + off + 2u);
      if (off + 4u + olen > len)
        break;
      if (opt == 1u && olen <= sizeof(m->last_duid)) {
        memcpy(m->last_duid, ip6_pkt + off + 4u, olen);
        m->last_duid_len = olen;
      }
      off += 4u + olen;
    }
  }
  return 0;
}

static size_t build_dhcpv6_server_pkt(uint8_t *pkt, const mock_dhcp_ctx_t *m, uint8_t msg_type, int with_addr,
                                      int with_dns) {
  static const uint8_t kServerId[4] = {0, 3, 0xaa, 0xbb};
  static const uint8_t kIaAddr[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0x99};
  static const uint8_t kDns[16] = {0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11};
  memset(pkt, 0, 256u);
  pkt[0] = 0x60u;
  pkt[6] = TF_IPPROTO_UDP;
  pkt[7] = 64u;
  tf_ipv6_make_link_local(m->peer_iid, pkt + 8u);
  tf_ipv6_make_link_local(m->local_iid, pkt + 24u);
  size_t off = 48u;
  pkt[off++] = msg_type;
  memcpy(pkt + off, m->last_xid, 3u);
  off += 3u;
  util_write_be16(pkt + off, 1u);
  util_write_be16(pkt + off + 2u, (uint16_t)m->last_duid_len);
  memcpy(pkt + off + 4u, m->last_duid, m->last_duid_len);
  off += 4u + m->last_duid_len;
  util_write_be16(pkt + off, 2u);
  util_write_be16(pkt + off + 2u, sizeof(kServerId));
  memcpy(pkt + off + 4u, kServerId, sizeof(kServerId));
  off += 4u + sizeof(kServerId);
  if (with_addr) {
    util_write_be16(pkt + off, 3u);
    util_write_be16(pkt + off + 2u, 12u + 28u);
    util_write_be32(pkt + off + 4u, 1u);
    off += 16u;
    util_write_be16(pkt + off, 5u);
    util_write_be16(pkt + off + 2u, 24u);
    memcpy(pkt + off + 4u, kIaAddr, 16u);
    util_write_be32(pkt + off + 20u, 3600u);
    util_write_be32(pkt + off + 24u, 7200u);
    off += 28u;
  }
  if (with_dns) {
    util_write_be16(pkt + off, 23u);
    util_write_be16(pkt + off + 2u, 16u);
    memcpy(pkt + off + 4u, kDns, 16u);
    off += 20u;
  }
  util_write_be16(pkt + 4u, (uint16_t)(off - 40u));
  util_write_be16(pkt + 40u, 547u);
  util_write_be16(pkt + 42u, 546u);
  util_write_be16(pkt + 44u, (uint16_t)(off - 40u));
  uint16_t csum = tf_ipv6_l4_checksum(pkt + 8u, pkt + 24u, TF_IPPROTO_UDP, pkt + 40u, off - 40u);
  util_write_be16(pkt + 46u, csum);
  return off;
}

static int mock_dhcp_recv(void *ctx, uint8_t *out, size_t cap, int timeout_ms) {
  (void)timeout_ms;
  mock_dhcp_ctx_t *m = (mock_dhcp_ctx_t *)ctx;
  uint8_t pkt[256];
  size_t plen = 0u;
  if (m->step == 0) {
    m->step++;
    build_ra_packet(pkt, &plen, m->peer_iid, m->ra_flags, m->ra_include_pio, m->ra_include_rdnss, 1400u);
  } else if (m->step == 1 && m->last_dhcp_msg_type == 11u) {
    m->step++;
    plen = build_dhcpv6_server_pkt(pkt, m, 7u, 0, 1);
  } else if (m->step == 1 && m->last_dhcp_msg_type == 1u) {
    m->step++;
    if (m->send_rapid_commit) {
      plen = build_dhcpv6_server_pkt(pkt, m, 7u, 1, 1);
    } else {
      plen = build_dhcpv6_server_pkt(pkt, m, 2u, 1, 1);
    }
  } else if (m->step == 2 && m->last_dhcp_msg_type == 3u) {
    m->step++;
    plen = build_dhcpv6_server_pkt(pkt, m, 7u, 1, 1);
  } else {
    return 0;
  }
  if (plen + 2u > cap)
    return -1;
  out[0] = 0x00u;
  out[1] = 0x57u;
  memcpy(out + 2u, pkt, plen);
  return (int)(plen + 2u);
}

static int test_autoconfig_dhcpv6_flows(void) {
  /* 1. Stateless DHCPv6 (O=1, PIO present, RDNSS absent -> Information-Request fetches DNS). */
  mock_dhcp_ctx_t ctx1 = {
      .local_iid = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77},
      .peer_iid = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01},
      .ra_flags = 0x40u,
      .ra_include_pio = 1,
      .ra_include_rdnss = 0,
  };
  tf_ipv6_autoconfig_io_t io1 = {.ctx = &ctx1, .send_ipv6 = mock_dhcp_send_ipv6, .recv_ppp_body = mock_dhcp_recv};
  tf_ipv6_autoconfig_result_t res1;
  if (ppp_ipv6_autoconfig_run(&io1, ctx1.local_iid, 1500, &res1) != 0)
    return 1;
  if (!res1.has_addr || res1.prefix_len != 64u || res1.dns_count != 1)
    return 2;

  /* 2. Stateful DHCPv6 (M=1, Rapid Commit Reply -> /128 address + DNS). */
  mock_dhcp_ctx_t ctx2 = {
      .local_iid = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77},
      .peer_iid = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01},
      .ra_flags = 0x80u,
      .ra_include_pio = 0,
      .ra_include_rdnss = 0,
      .send_rapid_commit = 1,
  };
  tf_ipv6_autoconfig_io_t io2 = {.ctx = &ctx2, .send_ipv6 = mock_dhcp_send_ipv6, .recv_ppp_body = mock_dhcp_recv};
  tf_ipv6_autoconfig_result_t res2;
  if (ppp_ipv6_autoconfig_run(&io2, ctx2.local_iid, 1500, &res2) != 0)
    return 3;
  if (!res2.has_addr || res2.prefix_len != 128u || res2.addr[15] != 0x99u || res2.dns_count != 1)
    return 4;

  /* 3. No-PIO fallback (M=0, no PIO in RA -> Solicit -> Advertise -> Request -> Reply). */
  mock_dhcp_ctx_t ctx3 = {
      .local_iid = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77},
      .peer_iid = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01},
      .ra_flags = 0x00u,
      .ra_include_pio = 0,
      .ra_include_rdnss = 0,
      .send_rapid_commit = 0,
  };
  tf_ipv6_autoconfig_io_t io3 = {.ctx = &ctx3, .send_ipv6 = mock_dhcp_send_ipv6, .recv_ppp_body = mock_dhcp_recv};
  tf_ipv6_autoconfig_result_t res3;
  if (ppp_ipv6_autoconfig_run(&io3, ctx3.local_iid, 3500, &res3) != 0)
    return 5;
  if (!res3.has_addr || res3.prefix_len != 128u || res3.addr[15] != 0x99u || res3.dns_count != 1)
    return 6;
  return 0;
}

static int mock_recv_noise_then_ra(void *ctx, uint8_t *out, size_t cap, int timeout_ms) {
  (void)timeout_ms;
  mock_autoconfig_ctx_t *m = (mock_autoconfig_ctx_t *)ctx;
  if (m->rs_count < 2) {
    test_sleep_ms(200);
    if (cap >= 4u) {
      out[0] = 0x80u;
      out[1] = 0x21u;
      out[2] = 0x01u;
      out[3] = 0x01u;
      return 4;
    }
    return 0;
  }
  uint8_t ra[256];
  size_t ra_len = 0;
  build_ra_packet(ra, &ra_len, m->peer_iid, 0x00u, 1, 1, 1360u);
  if (ra_len + 2u > cap)
    return -1;
  out[0] = 0x00u;
  out[1] = 0x57u;
  memcpy(out + 2u, ra, ra_len);
  return (int)(ra_len + 2u);
}

static int test_autoconfig_noise_does_not_starve_rs(void) {
  mock_autoconfig_ctx_t ctx = {
      .rs_count = 0,
      .step = 0,
      .local_iid = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77},
      .peer_iid = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01},
  };
  tf_ipv6_autoconfig_io_t io = {
      .ctx = &ctx,
      .send_ipv6 = mock_send_ipv6,
      .recv_ppp_body = mock_recv_noise_then_ra,
  };
  tf_ipv6_autoconfig_result_t res;
  if (ppp_ipv6_autoconfig_run(&io, ctx.local_iid, 1500, &res) != 0)
    return 1;
  if (!res.has_addr || res.prefix_len != 64u || res.dns_count != 2 || res.mtu != 1360u || ctx.rs_count < 2)
    return 2;
  return 0;
}

int main(void) {
  if (test_addr_classification() != 0)
    return 1;
  if (test_rs_and_ra_parsing() != 0)
    return 2;
  if (test_autoconfig_slaac_run() != 0)
    return 3;
  if (test_dhcpv6_build_and_parse() != 0)
    return 4;
  if (test_autoconfig_dhcpv6_flows() != 0)
    return 5;
  if (test_autoconfig_noise_does_not_starve_rs() != 0)
    return 6;
  printf("test_ppp_ipv6: ok\n");
  return 0;
}
