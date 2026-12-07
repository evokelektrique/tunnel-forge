#ifndef TUNNEL_FORGE_PPP_COMP_H
#define TUNNEL_FORGE_PPP_COMP_H

/*
 * Pure C99 PPP Compression Control Protocol (RFC 1962) codecs:
 * - MPPC (RFC 2118, CCP Option 18 bit 0x00000001, standalone or paired with MPPE)
 * - Deflate (RFC 1979, CCP Option 26)
 * - BSD-Compress (RFC 1977, CCP Option 21)
 */

#include <stddef.h>
#include <stdint.h>

#define PPP_COMP_OPT_MPPE_MPPC 18u
#define PPP_COMP_OPT_BSD 21u
#define PPP_COMP_OPT_DEFLATE 26u

#define PPP_COMP_OK 0
#define PPP_COMP_ERR (-1)
#define PPP_COMP_NEED_RESET (-2)
#define PPP_COMP_QUEUED (-3)
#define PPP_COMP_STALE (-4)

#define PPP_COMP_OOO_WINDOW 8u
#define PPP_COMP_OOO_FRAME_CAP 4200u
#define PPP_COMP_OOO_TIMEOUT_MS 40ll

#define PPP_COMP_HDR_FLAG_FLUSHED 0x80u
#define PPP_COMP_HDR_FLAG_RESTARTED 0x40u
#define PPP_COMP_HDR_FLAG_COMPRESSED 0x20u
#define PPP_COMP_HDR_FLAG_ENCRYPTED 0x10u

typedef enum {
  PPP_COMP_ALGO_NONE = 0,
  PPP_COMP_ALGO_MPPC = 1,
  PPP_COMP_ALGO_DEFLATE = 2,
  PPP_COMP_ALGO_BSD = 3,
} ppp_comp_algo_t;

typedef struct ppp_comp_mppc_ctx ppp_comp_mppc_ctx_t;
typedef struct ppp_comp_deflate_ctx ppp_comp_deflate_ctx_t;
typedef struct ppp_comp_bsd_ctx ppp_comp_bsd_ctx_t;
typedef struct ppp_comp_ooo ppp_comp_ooo_t;

typedef struct {
  int enabled;
  ppp_comp_algo_t algo;
  int stateful;
  uint8_t param; /* Deflate window bits (9..15) or BSD code bits (9..15). */
  uint16_t tx_seq;
  uint16_t rx_seq;
  int tx_reset_pending;
  uint8_t ccp_reset_id;
  ppp_comp_mppc_ctx_t *mppc;
  ppp_comp_deflate_ctx_t *deflate;
  ppp_comp_bsd_ctx_t *bsd;
  ppp_comp_ooo_t *ooo;
} ppp_comp_state_t;

/** Initialize compression state for @p algo. @p param is window/code bits (9..15) for Deflate/BSD. */
int ppp_comp_init(ppp_comp_state_t *s, ppp_comp_algo_t algo, int stateful, uint8_t param);

/** Free all heap buffers owned by @p s and zero the struct. */
void ppp_comp_free(ppp_comp_state_t *s);

/** Reset TX state (called when peer sends CCP Reset-Request). */
void ppp_comp_note_tx_reset(ppp_comp_state_t *s);

/** Reset RX state (called when peer acknowledges our CCP Reset-Request with Reset-Ack). */
void ppp_comp_note_rx_reset(ppp_comp_state_t *s);

/**
 * Compress inner PPP payload (starting at 2-byte inner protocol, e.g. 0x00 0x21 + IPv4).
 *
 * For standalone CCP (Deflate/BSD/MPPC-only), sets @p *send_compressed_out = 1 and writes the 0x00FD
 * payload (header + compressed data) into @p out when compression reduces size or MPPC emits an
 * uncompressed-with-header frame; sets @p *send_compressed_out = 0 for Deflate/BSD anti-expansion
 * fallback (history updated; caller sends raw inner PPP frame).
 *
 * Returns byte length written to @p out (>= 0), or -1 on error.
 */
int ppp_comp_compress(ppp_comp_state_t *s, const uint8_t *plain, size_t plain_len, uint8_t *out, size_t cap,
                      int *send_compressed_out);

/**
 * Compress MPPC body only (without 2-byte 0x00FD header) for combined MPPC+MPPE encryption.
 * Populates @p flags_out (FLUSHED|RESTARTED|COMPRESSED) and @p ccount_out, returning body length
 * written to @p out (plaintext when COMPRESSED is clear) or -1 on error.
 */
int ppp_comp_mppc_compress_body(ppp_comp_state_t *s, const uint8_t *plain, size_t plain_len, uint8_t *out, size_t cap,
                                uint8_t *flags_out, uint16_t *ccount_out);

/**
 * Decompress 0x00FD payload (for standalone CCP without MPPE) into inner PPP frame starting at protocol.
 * Returns PPP_COMP_OK, PPP_COMP_NEED_RESET, or PPP_COMP_ERR.
 */
int ppp_comp_decompress(ppp_comp_state_t *s, const uint8_t *in, size_t in_len, uint8_t *out, size_t cap,
                        size_t *out_len);

/**
 * Decompress MPPC body after MPPE decryption using @p flags (FLUSHED|RESTARTED|COMPRESSED) and @p ccount.
 * Returns PPP_COMP_OK, PPP_COMP_NEED_RESET, or PPP_COMP_ERR.
 */
int ppp_comp_mppc_decompress_body(ppp_comp_state_t *s, uint8_t flags, uint16_t ccount, const uint8_t *in, size_t in_len,
                                  uint8_t *out, size_t cap, size_t *out_len);

/**
 * Feed an uncompressed inbound PPP packet (e.g. 0x0021 or 0x002D) into RX history for RFC 1979/1977
 * anti-expansion synchronization without advancing rx_seq.
 */
int ppp_comp_note_rx_uncompressed(ppp_comp_state_t *s, const uint8_t *plain, size_t plain_len);

/**
 * Decompress 0x00FD payload with small out-of-order buffering for stateful Deflate/BSD over UDP.
 * Returns PPP_COMP_OK, PPP_COMP_QUEUED, PPP_COMP_STALE, PPP_COMP_NEED_RESET, or PPP_COMP_ERR.
 */
int ppp_comp_decompress_with_reorder(ppp_comp_state_t *s, const uint8_t *in, size_t in_len, int64_t now_ms, uint8_t *out,
                                     size_t cap, size_t *out_len);

/**
 * Pop and decompress the next queued out-of-order frame matching rx_seq.
 * Returns 1 if a frame was decoded into @p out, 0 if none ready, or PPP_COMP_NEED_RESET / PPP_COMP_ERR.
 */
int ppp_comp_pop_ready_ooo(ppp_comp_state_t *s, uint8_t *out, size_t cap, size_t *out_len);

/** Non-zero while any out-of-order compressed frame is waiting in the reorder queue. */
int ppp_comp_has_pending_ooo(const ppp_comp_state_t *s);

/** Clear queued frames when entering CCP reset or tearing down state. */
void ppp_comp_clear_ooo(ppp_comp_state_t *s);

/**
 * Check if buffered out-of-order frames have exceeded @p timeout_ms without closing the gap.
 * Clears the queue and returns 1 when expired so caller can issue one CCP Reset-Request.
 */
int ppp_comp_check_ooo_expired(ppp_comp_state_t *s, int64_t now_ms, int64_t timeout_ms);

#endif
