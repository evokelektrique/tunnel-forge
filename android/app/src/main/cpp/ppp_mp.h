#ifndef TUNNELFORGE_PPP_MP_H
#define TUNNELFORGE_PPP_MP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** PPP Protocol ID for RFC 1990 Multilink Protocol (MP). */
#define PPP_PROTO_MP 0x003du

/** RFC 1990 LCP options for Multilink negotiation. */
#define PPP_LCP_OPT_MRRU 17u
#define PPP_LCP_OPT_SHORT_SEQ 18u
#define PPP_LCP_OPT_ENDPOINT_DISC 19u

/** RFC 1990 Endpoint Discriminator classes. */
#define PPP_MP_EP_CLASS_NULL 0u
#define PPP_MP_EP_CLASS_LOCAL 1u
#define PPP_MP_EP_CLASS_IPV4 2u
#define PPP_MP_EP_CLASS_MAC 3u
#define PPP_MP_EP_CLASS_MAGIC 4u
#define PPP_MP_EP_CLASS_PSNDN 5u

/** RFC 1990 Multilink header bit flags and sequence bounds. */
#define PPP_MP_FLAG_BEGIN 0x80u
#define PPP_MP_FLAG_END 0x40u
#define PPP_MP_SHORT_HDR_LEN 2u
#define PPP_MP_LONG_HDR_LEN 4u
#define PPP_MP_SHORT_SEQ_MASK 0x0fffu
#define PPP_MP_LONG_SEQ_MASK 0x00ffffffu

#define PPP_MP_DEFAULT_MRRU 1500u
#define PPP_MP_MIN_MRRU 576u
#define PPP_MP_MAX_MRRU 4096u
#define PPP_MP_MAX_RX_SLOTS 16u
#define PPP_MP_REORDER_GAP_FLUSH 4u
#define PPP_MP_GAP_TIMEOUT_MS 50LL
#define PPP_MP_MAX_FRAG_PAYLOAD 2048u

typedef struct {
  int occupied;
  uint32_t seq;
  uint8_t flags;
  uint16_t len;
  uint8_t data[PPP_MP_MAX_FRAG_PAYLOAD];
} ppp_mp_rx_slot_t;

typedef struct {
  int tx_enabled;
  int rx_enabled;
  int tx_short_seq;
  int rx_short_seq;
  uint16_t tx_mrru;
  uint16_t rx_mrru;
  uint32_t tx_seq;
  uint32_t rx_next_seq;
  int rx_seq_initialized;
  int rx_waiting_initial_begin;
  int64_t rx_gap_since_ms;
  ppp_mp_rx_slot_t *rx_slots;
} ppp_mp_state_t;

/**
 * Callback invoked once per outbound RFC 1990 MP fragment payload (without PPP protocol field `0x003D`).
 * Return 0 on success, negative on send error.
 */
typedef int (*ppp_mp_emit_fn)(void *ctx, const uint8_t *mp_payload, size_t mp_payload_len);

/**
 * Initialize or reset Multilink MP state.
 * Allocates bounded reassembly slots on the heap when rx_enabled is non-zero.
 * Returns 0 on success, -1 on invalid arguments or OOM.
 */
int ppp_mp_init(ppp_mp_state_t *s, int tx_enabled, int rx_enabled, int tx_short_seq, int rx_short_seq, uint16_t tx_mrru,
                uint16_t rx_mrru);

/** Zero and free heap memory held by s. Safe when s is NULL or zero-initialized. */
void ppp_mp_free(ppp_mp_state_t *s);

/** Reset sequence tracking (for example after LCP renegotiation). */
void ppp_mp_reset_rx(ppp_mp_state_t *s);

/**
 * Fragment and encapsulate a bundle PPP packet (`inner_pkt`, starting with inner PPP protocol bytes,
 * e.g. `0x00 0x21` or `0x21`) into one or more RFC 1990 `0x003D` payloads emitted via `emit`.
 * `max_link_payload` is the max PPP Information field size on the underlying link (e.g. peer_mru).
 * Returns number of fragments sent (>= 1), or -1 on error.
 */
int ppp_mp_fragment_send(ppp_mp_state_t *s, const uint8_t *inner_pkt, size_t inner_len, size_t max_link_payload,
                         ppp_mp_emit_fn emit, void *ctx);

/**
 * Feed an inbound RFC 1990 `0x003D` payload (`mp_payload`, after the `0x003D` PPP protocol field).
 * On complete packet reassembly, copies inner PPP packet (starting with inner PPP protocol) into `out`,
 * sets `*out_len`, and returns 1.
 * When buffered awaiting additional fragments or duplicate/stale fragment dropped cleanly, returns 0.
 * Returns -1 on malformed input or buffer overflow.
 */
int ppp_mp_reassemble(ppp_mp_state_t *s, const uint8_t *mp_payload, size_t mp_len, uint8_t *out, size_t cap,
                      size_t *out_len);

/**
 * Drain the next already-buffered complete PPP packet starting at `rx_next_seq` without feeding new wire bytes.
 * Returns 1 when a complete packet is emitted into `out` (`*out_len` set), 0 when none is ready, -1 on error.
 */
int ppp_mp_drain(ppp_mp_state_t *s, uint8_t *out, size_t cap, size_t *out_len);

/**
 * Return 1 when inbound MP reassembly has buffered out-of-order or incomplete fragments waiting on a missing seq,
 * 0 otherwise.
 */
int ppp_mp_has_pending_rx(const ppp_mp_state_t *s);

/**
 * Track elapsed wait time for an active RX gap and force-skip stale missing fragments once `timeout_ms` elapses.
 * Returns 1 if a buffered complete packet becomes ready and is emitted into `out`, 0 if none, -1 on error.
 */
int ppp_mp_flush_expired(ppp_mp_state_t *s, int64_t now_ms, int64_t timeout_ms, uint8_t *out, size_t cap,
                         size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif
