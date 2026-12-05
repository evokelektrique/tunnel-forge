#include "ipv6_dataplane.h"
#include "util_endian.h"

#include <stdio.h>
#include <string.h>

static void set_ipv6_addrs(uint8_t *pkt, const uint8_t src[16], const uint8_t dst[16]) {
  memcpy(pkt + 8u, src, 16u);
  memcpy(pkt + 24u, dst, 16u);
}

static void build_ipv6_tcp_syn(uint8_t *pkt, size_t len, uint16_t mss) {
  static const uint8_t kSrc[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2};
  static const uint8_t kDst[16] = {0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11};
  memset(pkt, 0, len);
  pkt[0] = 0x60u;
  util_write_be16(pkt + 4u, 24u);
  pkt[6] = TF_IPPROTO_TCP;
  pkt[7] = 64u;
  set_ipv6_addrs(pkt, kSrc, kDst);

  /* 24-byte TCP SYN with 4-byte MSS option */
  util_write_be16(pkt + 40u, 51234u);
  util_write_be16(pkt + 42u, 443u);
  util_write_be32(pkt + 44u, 0x11223344u);
  pkt[52] = 0x60u; /* data offset = 6 (24 bytes) */
  pkt[53] = 0x02u; /* SYN */
  util_write_be16(pkt + 54u, 65535u);
  pkt[60] = 2u;
  pkt[61] = 4u;
  util_write_be16(pkt + 62u, mss);
  uint16_t csum = tf_ipv6_l4_checksum(pkt + 8u, pkt + 24u, TF_IPPROTO_TCP, pkt + 40u, 24u);
  util_write_be16(pkt + 56u, csum);
}

static int test_parse_valid_and_trailing_padding(void) {
  uint8_t pkt[68];
  build_ipv6_tcp_syn(pkt, 64u, 1440u);
  memset(pkt + 64u, 0xaa, 4u);
  tf_ipv6_info_t info;
  if (tf_ipv6_parse(pkt, sizeof(pkt), &info) != 0)
    return 1;
  if (info.total_len != 64u || info.l4_offset != 40u || info.l4_len != 24u)
    return 2;
  if (info.protocol != TF_IPPROTO_TCP || info.is_fragmented != 0 || info.non_first_fragment != 0)
    return 3;
  return 0;
}

static int test_parse_extension_headers_and_fragment(void) {
  static const uint8_t kSrc[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  static const uint8_t kDst[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  uint8_t pkt[40 + 8 + 8 + 8];
  memset(pkt, 0, sizeof(pkt));
  pkt[0] = 0x60u;
  util_write_be16(pkt + 4u, 24u);
  pkt[6] = TF_IPPROTO_HOPOPT;
  pkt[7] = 64u;
  set_ipv6_addrs(pkt, kSrc, kDst);

  /* Hop-by-Hop (8 bytes) -> Fragment (8 bytes) -> UDP (8 bytes) */
  pkt[40] = TF_IPPROTO_FRAGMENT;
  pkt[41] = 0u; /* (0 + 1) * 8 = 8 bytes */
  pkt[48] = TF_IPPROTO_UDP;
  util_write_be16(pkt + 50u, 0x0008u); /* offset=1 (non-first), M=0 */

  tf_ipv6_info_t info;
  if (tf_ipv6_parse(pkt, sizeof(pkt), &info) != 0)
    return 1;
  if (info.protocol != TF_IPPROTO_UDP || info.l4_offset != 56u || info.l4_len != 8u)
    return 2;
  if (info.is_fragmented != 1 || info.non_first_fragment != 1)
    return 3;

  /* Truncated payload_len must fail */
  if (tf_ipv6_parse(pkt, sizeof(pkt) - 1u, &info) == 0)
    return 4;
  return 0;
}

static int test_udp_zero_checksum_maps_to_ffff(void) {
  static const uint8_t kZero[16] = {0};
  /* next_hdr(17) + l4_len(8) = 25 (0x0019); 0xFFE6 + 0x0019 = 0xFFFF -> folds to 0x0000 -> 0xFFFF for UDP */
  uint8_t udp[8] = {0xff, 0xe6, 0, 0, 0, 0, 0, 0};
  uint16_t csum = tf_ipv6_l4_checksum(kZero, kZero, TF_IPPROTO_UDP, udp, sizeof(udp));
  if (csum != 0xFFFFu)
    return 1;
  return 0;
}

static int test_clamp_tcp_syn_mss(void) {
  uint8_t pkt[64];
  build_ipv6_tcp_syn(pkt, sizeof(pkt), 1440u);
  uint16_t old_mss = 0;
  uint16_t new_mss = 0;
  int rc = tf_ipv6_clamp_tcp_syn_mss(pkt, sizeof(pkt), 1220u, &old_mss, &new_mss);
  if (rc != 1 || old_mss != 1440u || new_mss != 1220u)
    return 1;
  if (util_read_be16(pkt + 62u) != 1220u)
    return 2;
  /* Recomputed TCP checksum must fold to 0 */
  if (tf_ipv6_l4_checksum(pkt + 8u, pkt + 24u, TF_IPPROTO_TCP, pkt + 40u, 24u) != 0u)
    return 3;
  /* Second clamp with higher max_mss must be a no-op */
  if (tf_ipv6_clamp_tcp_syn_mss(pkt, sizeof(pkt), 1300u, &old_mss, &new_mss) != 0)
    return 4;
  return 0;
}

static int test_build_tcp_rst(void) {
  uint8_t req[64];
  build_ipv6_tcp_syn(req, sizeof(req), 1400u);
  uint8_t rst[60];
  size_t rst_len = 0;
  if (tf_ipv6_build_tcp_rst(req, sizeof(req), rst, sizeof(rst), &rst_len) != 0)
    return 1;
  if (rst_len != 60u)
    return 2;
  if ((rst[0] >> 4) != 6u || rst[6] != TF_IPPROTO_TCP)
    return 3;
  if (memcmp(rst + 8u, req + 24u, 16u) != 0 || memcmp(rst + 24u, req + 8u, 16u) != 0)
    return 4;
  if (util_read_be16(rst + 40u) != 443u || util_read_be16(rst + 42u) != 51234u)
    return 5;
  if ((rst[53] & 0x14u) != 0x14u) /* RST + ACK */
    return 6;
  if (tf_ipv6_l4_checksum(rst + 8u, rst + 24u, TF_IPPROTO_TCP, rst + 40u, 20u) != 0u)
    return 7;
  return 0;
}

int main(void) {
  if (test_parse_valid_and_trailing_padding() != 0)
    return 1;
  if (test_parse_extension_headers_and_fragment() != 0)
    return 2;
  if (test_udp_zero_checksum_maps_to_ffff() != 0)
    return 3;
  if (test_clamp_tcp_syn_mss() != 0)
    return 4;
  if (test_build_tcp_rst() != 0)
    return 5;
  printf("test_ipv6_dataplane: ok\n");
  return 0;
}
