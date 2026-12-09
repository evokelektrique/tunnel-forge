#include "ipv4_dataplane.h"
#include "ppp_vj.h"
#include "ppp_wire.h"
#include "util_endian.h"

#include <assert.h>
#include <stdint.h>
#include <string.h>

static size_t build_tcp_ipv4(uint8_t *out, uint16_t ip_id, uint32_t seq, uint32_t ack, uint8_t flags,
                             uint16_t window, uint16_t payload_len) {
  size_t total = 40u + payload_len;
  memset(out, 0, total);
  out[0] = 0x45u;
  util_write_be16(out + 2u, (uint16_t)total);
  util_write_be16(out + 4u, ip_id);
  out[8] = 64u;
  out[9] = TF_IPPROTO_TCP;
  out[12] = 10u;
  out[15] = 2u;
  out[16] = 93u;
  out[17] = 184u;
  out[18] = 216u;
  out[19] = 34u;
  util_write_be16(out + 10u, tf_inet_checksum_fold(tf_csum_acc_bytes(0u, out, 20u)));

  uint8_t *tcp = out + 20u;
  util_write_be16(tcp + 0u, 45678u);
  util_write_be16(tcp + 2u, 443u);
  util_write_be32(tcp + 4u, seq);
  util_write_be32(tcp + 8u, ack);
  tcp[12] = 0x50u;
  tcp[13] = flags;
  util_write_be16(tcp + 14u, window);
  for (size_t i = 0u; i < payload_len; i++)
    out[40u + i] = (uint8_t)('a' + (i % 26u));

  uint32_t sum = tf_csum_acc_bytes(0u, out + 12u, 4u);
  sum = tf_csum_acc_bytes(sum, out + 16u, 4u);
  sum += (uint32_t)TF_IPPROTO_TCP;
  sum += (uint32_t)(20u + payload_len);
  sum = tf_csum_acc_bytes(sum, tcp, 20u + payload_len);
  util_write_be16(tcp + 16u, tf_inet_checksum_fold(sum));
  return total;
}

int main(void) {
  ppp_vj_state_t tx, rx;
  memset(&tx, 0, sizeof(tx));
  memset(&rx, 0, sizeof(rx));
  assert(ppp_vj_init(&tx, 1, 15u, 1, 0, 15u, 1) == 0);
  assert(ppp_vj_init(&rx, 0, 15u, 1, 1, 15u, 1) == 0);

  uint8_t pkt[256], comp[256], decomp[256];
  uint16_t proto = 0u;
  size_t comp_len = 0u, decomp_len = 0u;

  /* 1. SYN packet stays unmodified PPP_WIRE_PROTO_IP (0x0021). */
  size_t syn_len = build_tcp_ipv4(pkt, 100u, 1000u, 0u, 0x02u, 65535u, 0u);
  assert(ppp_vj_compress(&tx, pkt, syn_len, comp, sizeof(comp), &proto, &comp_len) == 0);
  assert(proto == PPP_WIRE_PROTO_IP && comp_len == syn_len);

  /* 2. First pure ACK establishes slot in PPP_WIRE_PROTO_VJ_UNCOMP (0x002f). */
  size_t p1_len = build_tcp_ipv4(pkt, 101u, 1001u, 5000u, 0x10u, 65535u, 20u);
  assert(ppp_vj_compress(&tx, pkt, p1_len, comp, sizeof(comp), &proto, &comp_len) == 0);
  assert(proto == PPP_WIRE_PROTO_VJ_UNCOMP);
  assert(ppp_vj_decompress(&rx, proto, comp, comp_len, decomp, sizeof(decomp), &decomp_len) == 0);
  assert(decomp_len == p1_len && memcmp(decomp, pkt, p1_len) == 0);

  /* 3. Subsequent TCP ACK delta packet compresses far below 40 bytes as PPP_WIRE_PROTO_VJ_COMP (0x002d). */
  size_t p2_len = build_tcp_ipv4(pkt, 102u, 1021u, 5000u, 0x18u, 65000u, 32u);
  assert(ppp_vj_compress(&tx, pkt, p2_len, comp, sizeof(comp), &proto, &comp_len) == 0);
  assert(proto == PPP_WIRE_PROTO_VJ_COMP);
  assert(comp_len < p2_len - 25u);
  assert(ppp_vj_decompress(&rx, proto, comp, comp_len, decomp, sizeof(decomp), &decomp_len) == 0);
  assert(decomp_len == p2_len && memcmp(decomp, pkt, p2_len) == 0);

  /* 4. Note RX error arms TOSS: 0x002d is dropped until next 0x002f clears TOSS cleanly. */
  ppp_vj_note_rx_error(&rx);
  size_t p3_len = build_tcp_ipv4(pkt, 103u, 1053u, 5000u, 0x10u, 65000u, 10u);
  assert(ppp_vj_compress(&tx, pkt, p3_len, comp, sizeof(comp), &proto, &comp_len) == 0);
  assert(proto == PPP_WIRE_PROTO_VJ_COMP);
  assert(ppp_vj_decompress(&rx, proto, comp, comp_len, decomp, sizeof(decomp), &decomp_len) != 0);

  /* Pass an invalid slot id (> rx_max_slot_id=15) while TOSS is armed, then a real valid 0x002f frame to recover. */
  uint8_t bad_uncomp[64];
  memcpy(bad_uncomp, pkt, p1_len);
  bad_uncomp[9] = 99u;
  assert(ppp_vj_decompress(&rx, PPP_WIRE_PROTO_VJ_UNCOMP, bad_uncomp, p1_len, decomp, sizeof(decomp), &decomp_len) != 0);
  /* Still tossed: next 0x002d remains dropped until a valid 0x002f clears TOSS. */
  assert(ppp_vj_decompress(&rx, proto, comp, comp_len, decomp, sizeof(decomp), &decomp_len) != 0);
  /* Construct a real valid 0x002f frame via fresh tx slot and verify recovery. */
  ppp_vj_state_t tx2;
  memset(&tx2, 0, sizeof(tx2));
  assert(ppp_vj_init(&tx2, 1, 15u, 1, 0, 15u, 1) == 0);
  assert(ppp_vj_compress(&tx2, pkt, p3_len, comp, sizeof(comp), &proto, &comp_len) == 0);
  assert(proto == PPP_WIRE_PROTO_VJ_UNCOMP);
  assert(ppp_vj_decompress(&rx, proto, comp, comp_len, decomp, sizeof(decomp), &decomp_len) == 0);
  assert(decomp_len == p3_len && memcmp(decomp, pkt, p3_len) == 0);

  /* Recover slot 1 without touching slot 0, then verify truncated VJ_COMP frame does not mutate slot 0. */
  comp[0] = 0x60u; /* NEW_C | NEW_I */
  comp[1] = 0u;
  comp[2] = 0xAAu;
  comp[3] = 0xBBu;
  assert(ppp_vj_decompress(&rx, PPP_WIRE_PROTO_VJ_COMP, comp, 4u, decomp, sizeof(decomp), &decomp_len) != 0);
  /* Clear toss using flow 2 on slot 1 via the same tx compressor, then verify slot 0 still decodes cleanly. */
  uint8_t pkt2[64];
  size_t p2_b_len = build_tcp_ipv4(pkt2, 200u, 2000u, 1u, 0x10u, 32768u, 8u);
  pkt2[15] = 99u;
  assert(ppp_vj_compress(&tx, pkt2, p2_b_len, comp, sizeof(comp), &proto, &comp_len) == 0);
  assert(proto == PPP_WIRE_PROTO_VJ_UNCOMP);
  assert(ppp_vj_decompress(&rx, proto, comp, comp_len, decomp, sizeof(decomp), &decomp_len) == 0);

  uint8_t pkt_next[64];
  size_t pnext_len = build_tcp_ipv4(pkt_next, 104u, 1063u, 5000u, 0x10u, 65000u, 12u);
  assert(ppp_vj_compress(&tx, pkt_next, pnext_len, comp, sizeof(comp), &proto, &comp_len) == 0);
  assert(proto == PPP_WIRE_PROTO_VJ_COMP);
  assert(ppp_vj_decompress(&rx, proto, comp, comp_len, decomp, sizeof(decomp), &decomp_len) == 0);
  assert(decomp_len == pnext_len && memcmp(decomp, pkt_next, pnext_len) == 0);

  ppp_vj_free(&tx);
  ppp_vj_free(&tx2);
  ppp_vj_free(&rx);
  return 0;
}
