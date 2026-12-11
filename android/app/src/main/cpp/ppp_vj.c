/*
 * RFC 1144 / RFC 1332 Van Jacobson TCP/IP header compression for PPP (0x002d / 0x002f).
 */
#include "ppp_vj.h"

#include "ipv4_dataplane.h"
#include "ppp_wire.h"
#include "util_endian.h"

#include <stdlib.h>
#include <string.h>

#define VJ_FLAG_NEW_U 0x01u
#define VJ_FLAG_NEW_W 0x02u
#define VJ_FLAG_NEW_A 0x04u
#define VJ_FLAG_NEW_S 0x08u
#define VJ_FLAG_PUSH 0x10u
#define VJ_FLAG_NEW_I 0x20u
#define VJ_FLAG_NEW_C 0x40u

#define VJ_SPECIAL_I (VJ_FLAG_NEW_S | VJ_FLAG_NEW_W | VJ_FLAG_NEW_U)
#define VJ_SPECIAL_D (VJ_FLAG_NEW_S | VJ_FLAG_NEW_A | VJ_FLAG_NEW_W | VJ_FLAG_NEW_U)

#define TCP_FLAG_FIN 0x01u
#define TCP_FLAG_SYN 0x02u
#define TCP_FLAG_RST 0x04u
#define TCP_FLAG_PSH 0x08u
#define TCP_FLAG_ACK 0x10u
#define TCP_FLAG_URG 0x20u

static int vj_encode_delta(uint32_t n, uint8_t *out, size_t cap, size_t *off) {
  if (n == 0u || n > 65535u)
    return -1;
  if (n < 256u) {
    if (*off + 1u > cap)
      return -1;
    out[(*off)++] = (uint8_t)n;
    return 0;
  }
  if (*off + 3u > cap)
    return -1;
  out[(*off)++] = 0u;
  util_write_be16(out + *off, (uint16_t)n);
  *off += 2u;
  return 0;
}

static int vj_decode_delta_u16(const uint8_t *in, size_t in_len, size_t *off, uint16_t *out) {
  if (*off >= in_len)
    return -1;
  uint8_t b = in[(*off)++];
  if (b != 0u) {
    *out = (uint16_t)b;
    return 0;
  }
  if (*off + 2u > in_len)
    return -1;
  *out = util_read_be16(in + *off);
  *off += 2u;
  return 0;
}

static int vj_decode_delta_s16(const uint8_t *in, size_t in_len, size_t *off, int32_t *out) {
  uint16_t u = 0u;
  if (vj_decode_delta_u16(in, in_len, off, &u) != 0)
    return -1;
  *out = (int32_t)(int16_t)u;
  return 0;
}

static void vj_recompute_ipv4_checksum(uint8_t *ip_hdr, size_t ihl) {
  util_write_be16(ip_hdr + 10u, 0u);
  uint32_t sum = tf_csum_acc_bytes(0u, ip_hdr, ihl);
  util_write_be16(ip_hdr + 10u, tf_inet_checksum_fold(sum));
}

int ppp_vj_init(ppp_vj_state_t *s, int tx_enabled, uint8_t tx_max_slot_id, int tx_comp_slot_id, int rx_enabled,
                uint8_t rx_max_slot_id, int rx_comp_slot_id) {
  if (s == NULL)
    return -1;
  ppp_vj_free(s);
  if (tx_enabled) {
    s->tx_slots = (ppp_vj_slot_t *)calloc((size_t)tx_max_slot_id + 1u, sizeof(ppp_vj_slot_t));
    if (s->tx_slots == NULL)
      return -1;
    s->tx_enabled = 1;
    s->tx_max_slot_id = tx_max_slot_id;
    s->tx_comp_slot_id = tx_comp_slot_id ? 1 : 0;
    s->tx_last_slot = 255u;
    s->tx_next_slot = 0u;
  }
  if (rx_enabled) {
    s->rx_slots = (ppp_vj_slot_t *)calloc((size_t)rx_max_slot_id + 1u, sizeof(ppp_vj_slot_t));
    if (s->rx_slots == NULL) {
      ppp_vj_free(s);
      return -1;
    }
    s->rx_enabled = 1;
    s->rx_max_slot_id = rx_max_slot_id;
    s->rx_comp_slot_id = rx_comp_slot_id ? 1 : 0;
    s->rx_last_slot = 0u;
    s->rx_toss = 1;
  }
  return 0;
}

void ppp_vj_free(ppp_vj_state_t *s) {
  if (s == NULL)
    return;
  free(s->tx_slots);
  free(s->rx_slots);
  memset(s, 0, sizeof(*s));
}

void ppp_vj_note_rx_error(ppp_vj_state_t *s) {
  if (s != NULL && s->rx_enabled)
    s->rx_toss = 1;
}

int ppp_vj_compress(ppp_vj_state_t *s, const uint8_t *ip_pkt, size_t ip_len, uint8_t *out, size_t cap,
                    uint16_t *proto_out, size_t *out_len) {
  if (ip_pkt == NULL || out == NULL || proto_out == NULL || out_len == NULL || ip_len == 0u || ip_len > cap)
    return -1;

  if (s == NULL || !s->tx_enabled || s->tx_slots == NULL || ip_len < 40u || (ip_pkt[0] >> 4) != 4u) {
    memcpy(out, ip_pkt, ip_len);
    *proto_out = (ip_pkt[0] >> 4) == 6u ? PPP_WIRE_PROTO_IPV6 : PPP_WIRE_PROTO_IP;
    *out_len = ip_len;
    return 0;
  }

  tf_ipv4_info_t info;
  if (tf_ipv4_parse(ip_pkt, ip_len, &info) != 0 || info.protocol != TF_IPPROTO_TCP) {
    memcpy(out, ip_pkt, ip_len);
    *proto_out = PPP_WIRE_PROTO_IP;
    *out_len = ip_len;
    return 0;
  }

  /* VJ slots require an intact TCP header, so pass fragmented traffic through unchanged. */
  uint16_t frag = util_read_be16(ip_pkt + 6u);
  if ((frag & 0x3FFFu) != 0u || info.total_len < info.ihl + 20u) {
    memcpy(out, ip_pkt, ip_len);
    *proto_out = PPP_WIRE_PROTO_IP;
    *out_len = ip_len;
    return 0;
  }

  const uint8_t *tcp = ip_pkt + info.ihl;
  size_t tcp_hlen = (size_t)(tcp[12] >> 4) * 4u;
  size_t hdr_len = info.ihl + tcp_hlen;
  if (tcp_hlen < 20u || hdr_len > info.total_len || hdr_len > PPP_VJ_HDR_COPY_CAP) {
    memcpy(out, ip_pkt, ip_len);
    *proto_out = PPP_WIRE_PROTO_IP;
    *out_len = ip_len;
    return 0;
  }

  uint8_t tcp_flags = tcp[13];
  if ((tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_FIN | TCP_FLAG_RST | TCP_FLAG_ACK)) != TCP_FLAG_ACK) {
    memcpy(out, ip_pkt, ip_len);
    *proto_out = PPP_WIRE_PROTO_IP;
    *out_len = ip_len;
    return 0;
  }

  uint32_t src_ip = util_read_be32(ip_pkt + 12u);
  uint32_t dst_ip = util_read_be32(ip_pkt + 16u);
  uint16_t src_port = util_read_be16(tcp + 0u);
  uint16_t dst_port = util_read_be16(tcp + 2u);

  int found = -1;
  for (uint16_t i = 0u; i <= (uint16_t)s->tx_max_slot_id; i++) {
    const ppp_vj_slot_t *slot = &s->tx_slots[i];
    if (slot->active && slot->src_ip == src_ip && slot->dst_ip == dst_ip && slot->src_port == src_port &&
        slot->dst_port == dst_port) {
      found = (int)i;
      break;
    }
  }

  /* Seed a new flow with a full header carrying the slot ID in the IP protocol field. */
  if (found < 0) {
    uint8_t slot_id = s->tx_next_slot;
    s->tx_next_slot = (uint8_t)((slot_id >= s->tx_max_slot_id) ? 0u : (slot_id + 1u));
    ppp_vj_slot_t *slot = &s->tx_slots[slot_id];
    memcpy(slot->hdr, ip_pkt, hdr_len);
    slot->hdr_len = (uint16_t)hdr_len;
    slot->ip_id = util_read_be16(ip_pkt + 4u);
    slot->src_ip = src_ip;
    slot->dst_ip = dst_ip;
    slot->src_port = src_port;
    slot->dst_port = dst_port;
    slot->active = 1;
    s->tx_last_slot = slot_id;

    memcpy(out, ip_pkt, ip_len);
    out[9] = slot_id;
    *proto_out = PPP_WIRE_PROTO_VJ_UNCOMP;
    *out_len = ip_len;
    return 0;
  }

  ppp_vj_slot_t *slot = &s->tx_slots[found];
  const uint8_t *old_ip = slot->hdr;
  const uint8_t *old_tcp = slot->hdr + info.ihl;

  /* Check immutable IP/TCP fields + IP/TCP options per RFC 1144 §3.2. */
  if (hdr_len != (size_t)slot->hdr_len || ip_pkt[0] != old_ip[0] || ip_pkt[1] != old_ip[1] ||
      util_read_be16(ip_pkt + 6u) != util_read_be16(old_ip + 6u) || ip_pkt[8] != old_ip[8] ||
      (info.ihl > 20u && memcmp(ip_pkt + 20u, old_ip + 20u, info.ihl - 20u) != 0) ||
      (tcp_hlen > 20u && memcmp(tcp + 20u, old_tcp + 20u, tcp_hlen - 20u) != 0) || tcp[12] != old_tcp[12]) {
    goto send_uncomp;
  }

  uint8_t changes = 0u;
  uint8_t delta_buf[32];
  size_t doff = 0u;

  /* RFC 1144 sends the urgent pointer as an absolute value. */
  if ((tcp_flags & TCP_FLAG_URG) != 0u) {
    uint16_t urg = util_read_be16(tcp + 18u);
    if (urg == 0u)
      goto send_uncomp;
    if (vj_encode_delta(urg, delta_buf, sizeof(delta_buf), &doff) != 0)
      goto send_uncomp;
    changes |= VJ_FLAG_NEW_U;
  } else if (util_read_be16(tcp + 18u) != util_read_be16(old_tcp + 18u)) {
    goto send_uncomp;
  }

  uint16_t new_win = util_read_be16(tcp + 14u);
  uint16_t old_win = util_read_be16(old_tcp + 14u);
  int32_t d_win = (int32_t)new_win - (int32_t)old_win;
  if (d_win != 0) {
    if (d_win < -32768 || d_win > 32767)
      goto send_uncomp;
    if (vj_encode_delta((uint16_t)d_win, delta_buf, sizeof(delta_buf), &doff) != 0)
      goto send_uncomp;
    changes |= VJ_FLAG_NEW_W;
  }

  uint32_t new_ack = util_read_be32(tcp + 8u);
  uint32_t old_ack = util_read_be32(old_tcp + 8u);
  uint32_t d_ack = new_ack - old_ack;
  if (d_ack != 0u) {
    if (d_ack > 65535u)
      goto send_uncomp;
    if (vj_encode_delta(d_ack, delta_buf, sizeof(delta_buf), &doff) != 0)
      goto send_uncomp;
    changes |= VJ_FLAG_NEW_A;
  }

  uint32_t new_seq = util_read_be32(tcp + 4u);
  uint32_t old_seq = util_read_be32(old_tcp + 4u);
  uint32_t d_seq = new_seq - old_seq;
  if (d_seq != 0u) {
    if (d_seq > 65535u)
      goto send_uncomp;
    if (vj_encode_delta(d_seq, delta_buf, sizeof(delta_buf), &doff) != 0)
      goto send_uncomp;
    changes |= VJ_FLAG_NEW_S;
  }

  uint32_t payload_len = (uint32_t)(info.total_len - hdr_len);
  uint32_t old_payload_len = (uint32_t)(util_read_be16(old_ip + 2u) - slot->hdr_len);

  /* Reserved masks encode common sequence and ACK advances without explicit deltas. */
  switch (changes) {
  case 0u:
    if (payload_len != old_payload_len && old_payload_len == 0u) {
      /* Connection idle -> data transition, RFC 1144 §3.2 */
    } else {
      goto send_uncomp;
    }
    break;
  case VJ_SPECIAL_I:
  case VJ_SPECIAL_D:
    goto send_uncomp;
  case VJ_FLAG_NEW_S | VJ_FLAG_NEW_A:
    if (d_seq == d_ack && d_seq == old_payload_len) {
      doff = 0u;
      changes = VJ_SPECIAL_I;
    }
    break;
  case VJ_FLAG_NEW_S:
    if (d_seq == old_payload_len) {
      doff = 0u;
      changes = VJ_SPECIAL_D;
    }
    break;
  default:
    break;
  }

  /* A one-step IP ID advance is implicit in the compressed header. */
  uint16_t new_id = util_read_be16(ip_pkt + 4u);
  uint16_t d_id = (uint16_t)(new_id - slot->ip_id);
  if (d_id != 1u) {
    if (d_id == 0u)
      goto send_uncomp;
    if (vj_encode_delta(d_id, delta_buf, sizeof(delta_buf), &doff) != 0)
      goto send_uncomp;
    changes |= VJ_FLAG_NEW_I;
  }

  if ((tcp_flags & TCP_FLAG_PSH) != 0u)
    changes |= VJ_FLAG_PUSH;

  uint8_t compressed[64];
  size_t coff = 0u;
  int send_slot = !s->tx_comp_slot_id || (s->tx_last_slot != (uint8_t)found);
  if (send_slot) {
    changes |= VJ_FLAG_NEW_C;
    compressed[coff++] = changes;
    compressed[coff++] = (uint8_t)found;
  } else {
    compressed[coff++] = changes;
  }
  compressed[coff++] = tcp[16];
  compressed[coff++] = tcp[17];
  if (doff > 0u) {
    memcpy(compressed + coff, delta_buf, doff);
    coff += doff;
  }

  if (coff + (ip_len - hdr_len) > cap)
    return -1;

  memcpy(slot->hdr, ip_pkt, hdr_len);
  slot->ip_id = new_id;
  s->tx_last_slot = (uint8_t)found;

  memcpy(out, compressed, coff);
  if (ip_len > hdr_len)
    memcpy(out + coff, ip_pkt + hdr_len, ip_len - hdr_len);
  *proto_out = PPP_WIRE_PROTO_VJ_COMP;
  *out_len = coff + (ip_len - hdr_len);
  return 0;

send_uncomp:
  memcpy(slot->hdr, ip_pkt, hdr_len);
  slot->hdr_len = (uint16_t)hdr_len;
  slot->ip_id = util_read_be16(ip_pkt + 4u);
  s->tx_last_slot = (uint8_t)found;
  memcpy(out, ip_pkt, ip_len);
  out[9] = (uint8_t)found;
  *proto_out = PPP_WIRE_PROTO_VJ_UNCOMP;
  *out_len = ip_len;
  return 0;
}

int ppp_vj_decompress(ppp_vj_state_t *s, uint16_t proto, const uint8_t *in, size_t in_len, uint8_t *out, size_t cap,
                      size_t *out_len) {
  if (s == NULL || !s->rx_enabled || s->rx_slots == NULL || in == NULL || out == NULL || out_len == NULL)
    return -1;

  /* A valid full header restores the receive slot after lost or invalid deltas. */
  if (proto == PPP_WIRE_PROTO_VJ_UNCOMP) {
    if (in_len < 40u || in_len > cap) {
      s->rx_toss = 1;
      return -1;
    }
    uint8_t slot_id = in[9];
    if (slot_id > s->rx_max_slot_id) {
      s->rx_toss = 1;
      return -1;
    }
    memcpy(out, in, in_len);
    out[9] = TF_IPPROTO_TCP;

    tf_ipv4_info_t info;
    if (tf_ipv4_parse(out, in_len, &info) != 0 || info.total_len < info.ihl + 20u) {
      s->rx_toss = 1;
      return -1;
    }
    size_t tcp_hlen = (size_t)(out[info.ihl + 12u] >> 4) * 4u;
    size_t hdr_len = info.ihl + tcp_hlen;
    if (tcp_hlen < 20u || hdr_len > info.total_len || hdr_len > PPP_VJ_HDR_COPY_CAP) {
      s->rx_toss = 1;
      return -1;
    }

    ppp_vj_slot_t *slot = &s->rx_slots[slot_id];
    memcpy(slot->hdr, out, hdr_len);
    slot->hdr_len = (uint16_t)hdr_len;
    slot->ip_id = util_read_be16(out + 4u);
    slot->active = 1;
    s->rx_last_slot = slot_id;
    s->rx_toss = 0;
    *out_len = in_len;
    return 0;
  }

  if (proto != PPP_WIRE_PROTO_VJ_COMP)
    return -1;

  /* Every compressed frame carries a change mask and a two-byte TCP checksum. */
  if (s->rx_toss || in_len < 3u)
    return -1;

  size_t off = 0u;
  uint8_t changes = in[off++];
  uint8_t slot_id = s->rx_last_slot;
  if ((changes & VJ_FLAG_NEW_C) != 0u) {
    slot_id = in[off++];
    if (slot_id > s->rx_max_slot_id) {
      s->rx_toss = 1;
      return -1;
    }
  } else if (!s->rx_comp_slot_id) {
    s->rx_toss = 1;
    return -1;
  }

  ppp_vj_slot_t *slot = &s->rx_slots[slot_id];
  if (!slot->active || slot->hdr_len < 40u || slot->hdr_len > PPP_VJ_HDR_COPY_CAP) {
    s->rx_toss = 1;
    return -1;
  }
  /* With an explicit slot ID, the checksum requires one extra byte. */
  if (off + 2u > in_len) {
    s->rx_toss = 1;
    return -1;
  }

  size_t ihl = (size_t)(slot->hdr[0] & 0x0Fu) * 4u;
  if (ihl < 20u || ihl + 20u > (size_t)slot->hdr_len) {
    s->rx_toss = 1;
    return -1;
  }

  /* Decode into a local copy so truncated/malformed compressed frames never corrupt live slot headers. */
  ppp_vj_slot_t work_slot = *slot;
  uint8_t *ip_hdr = work_slot.hdr;
  uint8_t *tcp_hdr = work_slot.hdr + ihl;

  /* TCP checksum (2 bytes). */
  tcp_hdr[16] = in[off++];
  tcp_hdr[17] = in[off++];

  if ((changes & VJ_FLAG_PUSH) != 0u) {
    tcp_hdr[13] |= TCP_FLAG_PSH;
  } else {
    tcp_hdr[13] &= (uint8_t)~TCP_FLAG_PSH;
  }

  /* The reserved masks use the previous segment's data length as the implicit delta. */
  uint16_t old_data_len = (uint16_t)(util_read_be16(ip_hdr + 2u) - work_slot.hdr_len);
  uint8_t special = (uint8_t)(changes & (VJ_FLAG_NEW_S | VJ_FLAG_NEW_A | VJ_FLAG_NEW_W | VJ_FLAG_NEW_U));
  if (special == VJ_SPECIAL_I) {
    uint32_t seq = util_read_be32(tcp_hdr + 4u) + (uint32_t)old_data_len;
    uint32_t ack = util_read_be32(tcp_hdr + 8u) + (uint32_t)old_data_len;
    util_write_be32(tcp_hdr + 4u, seq);
    util_write_be32(tcp_hdr + 8u, ack);
  } else if (special == VJ_SPECIAL_D) {
    uint32_t seq = util_read_be32(tcp_hdr + 4u) + (uint32_t)old_data_len;
    util_write_be32(tcp_hdr + 4u, seq);
  } else {
    if ((changes & VJ_FLAG_NEW_U) != 0u) {
      uint16_t urg = 0u;
      if (vj_decode_delta_u16(in, in_len, &off, &urg) != 0) {
        s->rx_toss = 1;
        return -1;
      }
      util_write_be16(tcp_hdr + 18u, urg);
      tcp_hdr[13] |= TCP_FLAG_URG;
    } else {
      tcp_hdr[13] &= (uint8_t)~TCP_FLAG_URG;
    }
    if ((changes & VJ_FLAG_NEW_W) != 0u) {
      int32_t dw = 0;
      if (vj_decode_delta_s16(in, in_len, &off, &dw) != 0) {
        s->rx_toss = 1;
        return -1;
      }
      uint16_t w = (uint16_t)((int32_t)util_read_be16(tcp_hdr + 14u) + dw);
      util_write_be16(tcp_hdr + 14u, w);
    }
    if ((changes & VJ_FLAG_NEW_A) != 0u) {
      uint16_t da = 0u;
      if (vj_decode_delta_u16(in, in_len, &off, &da) != 0) {
        s->rx_toss = 1;
        return -1;
      }
      uint32_t ack = util_read_be32(tcp_hdr + 8u) + (uint32_t)da;
      util_write_be32(tcp_hdr + 8u, ack);
    }
    if ((changes & VJ_FLAG_NEW_S) != 0u) {
      uint16_t ds = 0u;
      if (vj_decode_delta_u16(in, in_len, &off, &ds) != 0) {
        s->rx_toss = 1;
        return -1;
      }
      uint32_t seq = util_read_be32(tcp_hdr + 4u) + (uint32_t)ds;
      util_write_be32(tcp_hdr + 4u, seq);
    }
  }

  if ((changes & VJ_FLAG_NEW_I) != 0u) {
    uint16_t di = 0u;
    if (vj_decode_delta_u16(in, in_len, &off, &di) != 0) {
      s->rx_toss = 1;
      return -1;
    }
    work_slot.ip_id = (uint16_t)(work_slot.ip_id + di);
  } else {
    work_slot.ip_id = (uint16_t)(work_slot.ip_id + 1u);
  }
  util_write_be16(ip_hdr + 4u, work_slot.ip_id);

  size_t payload_len = in_len - off;
  size_t total_len = (size_t)work_slot.hdr_len + payload_len;
  if (total_len > 65535u || total_len > cap) {
    s->rx_toss = 1;
    return -1;
  }
  /* Recompute the IP checksum because the cached header now holds this packet's length and ID. */
  util_write_be16(ip_hdr + 2u, (uint16_t)total_len);
  vj_recompute_ipv4_checksum(ip_hdr, ihl);

  *slot = work_slot;
  s->rx_last_slot = slot_id;
  memcpy(out, slot->hdr, slot->hdr_len);
  if (payload_len > 0u)
    memcpy(out + slot->hdr_len, in + off, payload_len);
  *out_len = total_len;
  return 0;
}
