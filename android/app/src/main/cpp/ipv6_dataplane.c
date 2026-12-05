#include "ipv6_dataplane.h"

#include "util_endian.h"

#include <string.h>

#define TF_IPV6_FIXED_HDR_LEN 40u
#define TF_IPV6_MAX_EXT_HDRS 8u

int tf_ipv6_parse(const uint8_t *packet, size_t available_len, tf_ipv6_info_t *out) {
  if (packet == NULL || out == NULL || available_len < TF_IPV6_FIXED_HDR_LEN)
    return -1;
  if ((packet[0] >> 4) != 6u)
    return -1;

  uint16_t payload_len = util_read_be16(packet + 4u);
  size_t total_len = TF_IPV6_FIXED_HDR_LEN + (size_t)payload_len;
  if (total_len > available_len)
    return -1;

  uint8_t next_hdr = packet[6];
  size_t off = TF_IPV6_FIXED_HDR_LEN;
  int is_fragmented = 0;
  int non_first_fragment = 0;

  for (size_t depth = 0u; depth < TF_IPV6_MAX_EXT_HDRS; depth++) {
    if (next_hdr == TF_IPPROTO_HOPOPT || next_hdr == TF_IPPROTO_ROUTING || next_hdr == TF_IPPROTO_DSTOPTS) {
      if (off + 2u > total_len)
        return -1;
      size_t ext_len = ((size_t)packet[off + 1u] + 1u) * 8u;
      if (ext_len > total_len - off)
        return -1;
      next_hdr = packet[off];
      off += ext_len;
      continue;
    }
    if (next_hdr == TF_IPPROTO_FRAGMENT) {
      if (off + 8u > total_len)
        return -1;
      uint16_t frag_field = util_read_be16(packet + off + 2u);
      uint16_t frag_off = frag_field & 0xfff8u;
      int more_frags = (frag_field & 0x0001u) != 0u;
      if (frag_off != 0u || more_frags)
        is_fragmented = 1;
      next_hdr = packet[off];
      off += 8u;
      if (frag_off != 0u) {
        non_first_fragment = 1;
        break;
      }
      continue;
    }
    break;
  }

  out->total_len = total_len;
  out->l4_offset = off;
  out->l4_len = total_len - off;
  out->protocol = next_hdr;
  out->is_fragmented = is_fragmented;
  out->non_first_fragment = non_first_fragment;
  return 0;
}

uint16_t tf_ipv6_l4_checksum(const uint8_t src[16], const uint8_t dst[16], uint8_t next_hdr, const uint8_t *l4,
                             size_t l4_len) {
  if (src == NULL || dst == NULL || (l4_len > 0u && l4 == NULL))
    return 0u;
  uint8_t pseudo_tail[8];
  util_write_be32(pseudo_tail + 0u, (uint32_t)l4_len);
  pseudo_tail[4] = 0u;
  pseudo_tail[5] = 0u;
  pseudo_tail[6] = 0u;
  pseudo_tail[7] = next_hdr;

  uint32_t sum = 0u;
  sum = tf_csum_acc_bytes(sum, src, 16u);
  sum = tf_csum_acc_bytes(sum, dst, 16u);
  sum = tf_csum_acc_bytes(sum, pseudo_tail, sizeof(pseudo_tail));
  if (l4_len > 0u)
    sum = tf_csum_acc_bytes(sum, l4, l4_len);
  uint16_t folded = tf_inet_checksum_fold(sum);
  if (next_hdr == TF_IPPROTO_UDP && folded == 0u)
    return 0xffffu;
  return folded;
}

int tf_ipv6_clamp_tcp_syn_mss(uint8_t *pkt, size_t len, uint16_t max_mss, uint16_t *old_mss_out,
                              uint16_t *new_mss_out) {
  if (pkt == NULL || max_mss == 0u)
    return -1;
  tf_ipv6_info_t info;
  if (tf_ipv6_parse(pkt, len, &info) != 0)
    return -1;
  if (info.is_fragmented || info.non_first_fragment || info.protocol != TF_IPPROTO_TCP || info.l4_len < 20u)
    return 0;

  uint8_t *tcp = pkt + info.l4_offset;
  if ((tcp[13] & 0x02u) == 0u)
    return 0;

  size_t tcp_hlen = (size_t)(tcp[12] >> 4) * 4u;
  if (tcp_hlen <= 20u || tcp_hlen > info.l4_len)
    return 0;

  int clamped = 0;
  size_t opt_off = 20u;
  while (opt_off < tcp_hlen) {
    uint8_t kind = tcp[opt_off];
    if (kind == 0u)
      break;
    if (kind == 1u) {
      opt_off += 1u;
      continue;
    }
    if (opt_off + 1u >= tcp_hlen)
      break;
    uint8_t opt_len = tcp[opt_off + 1u];
    if (opt_len < 2u || opt_off + (size_t)opt_len > tcp_hlen)
      break;
    if (kind == 2u && opt_len == 4u) {
      uint16_t mss = util_read_be16(tcp + opt_off + 2u);
      if (mss > max_mss) {
        if (old_mss_out != NULL)
          *old_mss_out = mss;
        if (new_mss_out != NULL)
          *new_mss_out = max_mss;
        util_write_be16(tcp + opt_off + 2u, max_mss);
        util_write_be16(tcp + 16u, 0u);
        uint16_t csum = tf_ipv6_l4_checksum(pkt + 8u, pkt + 24u, TF_IPPROTO_TCP, tcp, info.l4_len);
        util_write_be16(tcp + 16u, csum);
        clamped = 1;
      }
      break;
    }
    opt_off += (size_t)opt_len;
  }
  return clamped;
}

int tf_ipv6_build_tcp_rst(const uint8_t *req_pkt, size_t req_len, uint8_t *out_pkt, size_t out_cap, size_t *out_len) {
  if (req_pkt == NULL || out_pkt == NULL || out_len == NULL || out_cap < 60u)
    return -1;
  tf_ipv6_info_t info;
  if (tf_ipv6_parse(req_pkt, req_len, &info) != 0)
    return -1;
  if (info.is_fragmented || info.non_first_fragment || info.protocol != TF_IPPROTO_TCP || info.l4_len < 20u)
    return -1;

  const uint8_t *req_tcp = req_pkt + info.l4_offset;
  size_t req_tcp_hlen = (size_t)(req_tcp[12] >> 4) * 4u;
  if (req_tcp_hlen < 20u || req_tcp_hlen > info.l4_len)
    return -1;

  uint8_t req_flags = req_tcp[13];
  if ((req_flags & 0x04u) != 0u)
    return -1;

  memset(out_pkt, 0, 60u);
  out_pkt[0] = 0x60u;
  util_write_be16(out_pkt + 4u, 20u);
  out_pkt[6] = TF_IPPROTO_TCP;
  out_pkt[7] = 64u;
  memcpy(out_pkt + 8u, req_pkt + 24u, 16u);
  memcpy(out_pkt + 24u, req_pkt + 8u, 16u);

  uint8_t *rst_tcp = out_pkt + 40u;
  memcpy(rst_tcp + 0u, req_tcp + 2u, 2u);
  memcpy(rst_tcp + 2u, req_tcp + 0u, 2u);

  uint32_t req_seq = util_read_be32(req_tcp + 4u);
  uint32_t req_ack = util_read_be32(req_tcp + 8u);
  size_t tcp_payload_len = info.l4_len - req_tcp_hlen;
  if ((req_flags & 0x10u) != 0u) {
    util_write_be32(rst_tcp + 4u, req_ack);
    util_write_be32(rst_tcp + 8u, 0u);
    rst_tcp[13] = 0x04u; /* RST */
  } else {
    uint32_t ack_val = req_seq + (uint32_t)tcp_payload_len + ((req_flags & 0x03u) != 0u ? 1u : 0u);
    util_write_be32(rst_tcp + 4u, 0u);
    util_write_be32(rst_tcp + 8u, ack_val);
    rst_tcp[13] = 0x14u; /* RST | ACK */
  }
  rst_tcp[12] = 0x50u; /* data offset = 5 (20 bytes) */
  uint16_t csum = tf_ipv6_l4_checksum(out_pkt + 8u, out_pkt + 24u, TF_IPPROTO_TCP, rst_tcp, 20u);
  util_write_be16(rst_tcp + 16u, csum);

  *out_len = 60u;
  return 0;
}
