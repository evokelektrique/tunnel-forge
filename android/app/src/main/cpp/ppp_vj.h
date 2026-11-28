#ifndef TUNNEL_FORGE_PPP_VJ_H
#define TUNNEL_FORGE_PPP_VJ_H

/*
 * RFC 1144 / RFC 1332 Van Jacobson TCP/IP header compression for PPP (0x002d / 0x002f).
 */

#include <stddef.h>
#include <stdint.h>

#define PPP_VJ_DEFAULT_MAX_SLOT 15u
#define PPP_VJ_MAX_SLOTS 256u
#define PPP_VJ_HDR_COPY_CAP 128u

typedef struct {
  uint8_t hdr[PPP_VJ_HDR_COPY_CAP];
  uint16_t hdr_len;
  uint16_t ip_id;
  uint32_t src_ip;
  uint32_t dst_ip;
  uint16_t src_port;
  uint16_t dst_port;
  int active;
} ppp_vj_slot_t;

typedef struct {
  int tx_enabled;
  int rx_enabled;
  uint8_t tx_max_slot_id;
  uint8_t rx_max_slot_id;
  int tx_comp_slot_id;
  int rx_comp_slot_id;
  uint8_t tx_last_slot;
  uint8_t rx_last_slot;
  uint8_t tx_next_slot;
  int rx_toss;
  ppp_vj_slot_t *tx_slots;
  ppp_vj_slot_t *rx_slots;
} ppp_vj_state_t;

/** Initialize VJ compressor/decompressor slots (max_slot_id in 0..255). */
int ppp_vj_init(ppp_vj_state_t *s, int tx_enabled, uint8_t tx_max_slot_id, int tx_comp_slot_id, int rx_enabled,
                uint8_t rx_max_slot_id, int rx_comp_slot_id);

/** Free dynamically allocated slot tables and zero @p s. */
void ppp_vj_free(ppp_vj_state_t *s);

/** Mark RX decompressor to drop compressed 0x002d frames until next uncompressed 0x002f frame (RFC 1144). */
void ppp_vj_note_rx_error(ppp_vj_state_t *s);

/**
 * Attempt to compress an IPv4 packet. Sets @p *proto_out to PPP_WIRE_PROTO_VJ_COMP (0x002d),
 * PPP_WIRE_PROTO_VJ_UNCOMP (0x002f), or PPP_WIRE_PROTO_IP (0x0021) and writes payload to @p out.
 * Returns 0 on success, -1 on invalid args/capacity.
 */
int ppp_vj_compress(ppp_vj_state_t *s, const uint8_t *ip_pkt, size_t ip_len, uint8_t *out, size_t cap,
                    uint16_t *proto_out, size_t *out_len);

/**
 * Decompress a PPP_WIRE_PROTO_VJ_COMP (0x002d) or PPP_WIRE_PROTO_VJ_UNCOMP (0x002f) payload into a
 * complete IPv4 packet in @p out. Returns 0 on success, -1 on drop/error (with TOSS armed).
 */
int ppp_vj_decompress(ppp_vj_state_t *s, uint16_t proto, const uint8_t *in, size_t in_len, uint8_t *out, size_t cap,
                      size_t *out_len);

#endif
