/*
 * Pure C99 PPP CCP codecs: MPPC (RFC 2118), Deflate (RFC 1979 / RFC 1951), and BSD-Compress (RFC 1977).
 */
#include "ppp_comp.h"

#include "util_endian.h"

#include <stdlib.h>
#include <string.h>

#define MPPC_HIST_SIZE 8192u
#define MPPC_HASH_SIZE 4096u
#define MPPC_CCOUNT_MASK 0x0FFFu
#define MPPC_REORDER_BEHIND_FLOOR 3840u

#define DEFLATE_WIN_MAX 32768u
#define DEFLATE_HASH_SIZE 4096u
#define DEFLATE_MAX_CODES 320u
#define DEFLATE_MAX_BITS 15u

#define BSD_CLEAR_CODE 256u
#define BSD_FIRST_CODE 257u
#define BSD_HASH_SIZE 69001u

struct ppp_comp_mppc_ctx {
  uint8_t tx_hist[MPPC_HIST_SIZE];
  uint8_t rx_hist[MPPC_HIST_SIZE];
  int16_t tx_hash[MPPC_HASH_SIZE];
  uint16_t tx_pos;
  uint16_t rx_pos;
  int rx_packets_seen;
};

struct ppp_comp_deflate_ctx {
  uint8_t tx_hist[DEFLATE_WIN_MAX];
  uint8_t rx_hist[DEFLATE_WIN_MAX];
  uint32_t tx_head[DEFLATE_HASH_SIZE];
  uint32_t tx_prev[DEFLATE_WIN_MAX];
  uint32_t tx_total;
  uint32_t rx_total;
  uint32_t win_size;
};

struct ppp_comp_bsd_ctx {
  uint32_t maxmaxcode;
  uint32_t maxcode;
  uint32_t free_ent;
  uint8_t n_bits;
  uint32_t rx_maxcode;
  uint32_t rx_free_ent;
  uint8_t rx_n_bits;
  int rx_have_old;
  uint32_t rx_oldcode;
  uint8_t rx_finchar;
  /* TX open-addressing hash table: key = (prefix << 8) | suffix, code = entry code. */
  uint32_t tx_keys[BSD_HASH_SIZE];
  uint16_t tx_codes[BSD_HASH_SIZE];
  /* RX open-addressing hash table for O(N) uncompressed dictionary updates. */
  uint32_t rx_keys[BSD_HASH_SIZE];
  uint16_t rx_codes[BSD_HASH_SIZE];
  uint16_t rx_prefix[32768];
  uint8_t rx_suffix[32768];
  uint8_t rx_stack[32768];
  /* Snapshot buffer used only to defer mid-packet TX dictionary clears until compressed commit. */
  uint32_t snap_keys[BSD_HASH_SIZE];
  uint16_t snap_codes[BSD_HASH_SIZE];
  uint32_t snap_maxcode;
  uint32_t snap_free_ent;
  uint8_t snap_n_bits;
};

typedef struct {
  int occupied;
  uint16_t seq;
  size_t len;
  int64_t arrived_ms;
  uint8_t data[PPP_COMP_OOO_FRAME_CAP];
} ppp_comp_ooo_slot_t;

struct ppp_comp_ooo {
  ppp_comp_ooo_slot_t slots[PPP_COMP_OOO_WINDOW];
  int count;
  int has_wait_since;
  int64_t wait_since_ms;
};

/* --- MSB-first bit I/O (used by MPPC RFC 2118 & BSD-Compress RFC 1977) --- */

typedef struct {
  uint8_t *buf;
  size_t cap;
  size_t byte_pos;
  uint32_t bit_buf;
  uint8_t bit_cnt;
} msb_writer_t;

static void msb_writer_init(msb_writer_t *w, uint8_t *buf, size_t cap) {
  w->buf = buf;
  w->cap = cap;
  w->byte_pos = 0u;
  w->bit_buf = 0u;
  w->bit_cnt = 0u;
}

static int msb_writer_put(msb_writer_t *w, uint32_t val, uint8_t nbits) {
  w->bit_buf = (w->bit_buf << nbits) | (val & ((1u << nbits) - 1u));
  w->bit_cnt = (uint8_t)(w->bit_cnt + nbits);
  while (w->bit_cnt >= 8u) {
    if (w->byte_pos >= w->cap)
      return -1;
    w->bit_cnt = (uint8_t)(w->bit_cnt - 8u);
    w->buf[w->byte_pos++] = (uint8_t)((w->bit_buf >> w->bit_cnt) & 0xFFu);
  }
  return 0;
}

static int msb_writer_flush(msb_writer_t *w) {
  if (w->bit_cnt > 0u) {
    if (w->byte_pos >= w->cap)
      return -1;
    w->buf[w->byte_pos++] = (uint8_t)((w->bit_buf << (8u - w->bit_cnt)) & 0xFFu);
    w->bit_cnt = 0u;
    w->bit_buf = 0u;
  }
  return 0;
}

typedef struct {
  const uint8_t *buf;
  size_t len;
  size_t byte_pos;
  uint32_t bit_buf;
  uint8_t bit_cnt;
} msb_reader_t;

static void msb_reader_init(msb_reader_t *r, const uint8_t *buf, size_t len) {
  r->buf = buf;
  r->len = len;
  r->byte_pos = 0u;
  r->bit_buf = 0u;
  r->bit_cnt = 0u;
}

static size_t msb_reader_rem_bits(const msb_reader_t *r) { return (r->len - r->byte_pos) * 8u + (size_t)r->bit_cnt; }

static int msb_reader_get(msb_reader_t *r, uint8_t nbits, uint32_t *out) {
  while (r->bit_cnt < nbits) {
    if (r->byte_pos >= r->len)
      return -1;
    r->bit_buf = (r->bit_buf << 8u) | r->buf[r->byte_pos++];
    r->bit_cnt = (uint8_t)(r->bit_cnt + 8u);
  }
  r->bit_cnt = (uint8_t)(r->bit_cnt - nbits);
  *out = (r->bit_buf >> r->bit_cnt) & ((1u << nbits) - 1u);
  return 0;
}

/* --- MPPC (RFC 2118) --- */

static void mppc_reset_tx(ppp_comp_mppc_ctx_t *m) {
  m->tx_pos = 0u;
  memset(m->tx_hash, 0xFF, sizeof(m->tx_hash));
}

static void mppc_reset_rx(ppp_comp_mppc_ctx_t *m) { m->rx_pos = 0u; }

static uint32_t mppc_hash3(const uint8_t *p) {
  return (((uint32_t)p[0] << 4u) ^ ((uint32_t)p[1] << 2u) ^ (uint32_t)p[2]) & (MPPC_HASH_SIZE - 1u);
}

static int mppc_write_literal(msb_writer_t *w, uint8_t c) {
  if (c < 0x80u)
    return msb_writer_put(w, c, 8u);
  return msb_writer_put(w, 0x100u | (c & 0x7Fu), 9u);
}

static int mppc_write_copy(msb_writer_t *w, uint16_t offset, uint16_t len) {
  if (offset < 64u) {
    if (msb_writer_put(w, 0xFu, 4u) != 0 || msb_writer_put(w, offset, 6u) != 0)
      return -1;
  } else if (offset < 320u) {
    if (msb_writer_put(w, 0xEu, 4u) != 0 || msb_writer_put(w, (uint32_t)(offset - 64u), 8u) != 0)
      return -1;
  } else {
    if (msb_writer_put(w, 0x6u, 3u) != 0 || msb_writer_put(w, (uint32_t)(offset - 320u), 13u) != 0)
      return -1;
  }
  if (len == 3u)
    return msb_writer_put(w, 0u, 1u);
  uint8_t k = 0u;
  uint16_t tmp = len;
  while (tmp > 3u) {
    tmp >>= 1u;
    k++;
  }
  if (k == 0u || k > 11u)
    return -1;
  uint32_t ones = (1u << (k + 1u)) - 2u;
  if (msb_writer_put(w, ones, (uint8_t)(k + 1u)) != 0)
    return -1;
  uint32_t mask = (1u << (k + 1u)) - 1u;
  return msb_writer_put(w, len & mask, (uint8_t)(k + 1u));
}

int ppp_comp_mppc_compress_body(ppp_comp_state_t *s, const uint8_t *plain, size_t plain_len, uint8_t *out, size_t cap,
                                uint8_t *flags_out, uint16_t *ccount_out) {
  if (s == NULL || !s->enabled || s->algo != PPP_COMP_ALGO_MPPC || s->mppc == NULL || plain == NULL || out == NULL ||
      flags_out == NULL || ccount_out == NULL || plain_len == 0u || plain_len > MPPC_HIST_SIZE || plain_len > cap) {
    return -1;
  }

  ppp_comp_mppc_ctx_t *m = s->mppc;
  uint8_t flags = 0u;
  if (!s->stateful || s->tx_reset_pending) {
    flags |= PPP_COMP_HDR_FLAG_FLUSHED;
    mppc_reset_tx(m);
    s->tx_reset_pending = 0;
  } else if ((size_t)m->tx_pos + plain_len > MPPC_HIST_SIZE) {
    flags |= PPP_COMP_HDR_FLAG_RESTARTED;
    mppc_reset_tx(m);
  }

  uint16_t base = m->tx_pos;
  memcpy(m->tx_hist + base, plain, plain_len);

  msb_writer_t w;
  msb_writer_init(&w, out, plain_len);

  size_t i = 0u;
  int expanded = 0;
  while (i < plain_len) {
    uint16_t cur = (uint16_t)(base + i);
    uint16_t best_len = 0u;
    uint16_t best_off = 0u;

    if (i + 3u <= plain_len) {
      uint32_t h = mppc_hash3(m->tx_hist + cur);
      int16_t cand = m->tx_hash[h];
      m->tx_hash[h] = (int16_t)cur;
      if (cand >= 0 && (uint16_t)cand < cur) {
        uint16_t off = (uint16_t)(cur - (uint16_t)cand);
        if (off >= 1u && off <= 8191u && memcmp(m->tx_hist + cand, m->tx_hist + cur, 3u) == 0) {
          uint16_t max_len = (uint16_t)(plain_len - i);
          if (max_len > 8191u)
            max_len = 8191u;
          uint16_t l = 3u;
          while (l < max_len && m->tx_hist[(uint16_t)cand + l] == m->tx_hist[cur + l])
            l++;
          best_len = l;
          best_off = off;
        }
      }
    }

    if (best_len >= 3u) {
      if (mppc_write_copy(&w, best_off, best_len) != 0) {
        expanded = 1;
        break;
      }
      for (uint16_t k = 1u; k < best_len && i + k + 3u <= plain_len; k++) {
        uint16_t p = (uint16_t)(cur + k);
        m->tx_hash[mppc_hash3(m->tx_hist + p)] = (int16_t)p;
      }
      i += best_len;
    } else {
      if (mppc_write_literal(&w, m->tx_hist[cur]) != 0) {
        expanded = 1;
        break;
      }
      i++;
    }
  }

  if (!expanded && msb_writer_flush(&w) != 0)
    expanded = 1;
  if (!expanded && w.byte_pos >= plain_len)
    expanded = 1;

  uint16_t ccount = s->tx_seq & MPPC_CCOUNT_MASK;
  s->tx_seq = (uint16_t)((ccount + 1u) & MPPC_CCOUNT_MASK);
  *ccount_out = ccount;

  if (expanded) {
    mppc_reset_tx(m);
    memcpy(out, plain, plain_len);
    *flags_out = PPP_COMP_HDR_FLAG_FLUSHED;
    return (int)plain_len;
  }

  m->tx_pos = (uint16_t)(base + plain_len);
  *flags_out = (uint8_t)(flags | PPP_COMP_HDR_FLAG_COMPRESSED);
  return (int)w.byte_pos;
}

int ppp_comp_mppc_decompress_body(ppp_comp_state_t *s, uint8_t flags, uint16_t ccount, const uint8_t *in, size_t in_len,
                                  uint8_t *out, size_t cap, size_t *out_len) {
  if (s == NULL || !s->enabled || s->algo != PPP_COMP_ALGO_MPPC || s->mppc == NULL || in == NULL || out == NULL ||
      out_len == NULL || in_len == 0u) {
    return PPP_COMP_ERR;
  }

  ppp_comp_mppc_ctx_t *m = s->mppc;
  int flushed = (flags & PPP_COMP_HDR_FLAG_FLUSHED) != 0u;
  int restarted = (flags & PPP_COMP_HDR_FLAG_RESTARTED) != 0u;
  int compressed = (flags & PPP_COMP_HDR_FLAG_COMPRESSED) != 0u;
  uint16_t pkt_ccount = ccount & MPPC_CCOUNT_MASK;

  /* Stateless packets start fresh. Stateful gaps require a flush to recover without a reset request. */
  if (!s->stateful) {
    if (!flushed)
      return PPP_COMP_ERR;
    uint16_t delta = (uint16_t)((pkt_ccount - s->rx_seq) & MPPC_CCOUNT_MASK);
    if (m->rx_packets_seen && delta >= MPPC_REORDER_BEHIND_FLOOR)
      return PPP_COMP_ERR;
    mppc_reset_rx(m);
  } else {
    if (pkt_ccount != (s->rx_seq & MPPC_CCOUNT_MASK)) {
      if (!flushed)
        return PPP_COMP_NEED_RESET;
      uint16_t delta = (uint16_t)((pkt_ccount - s->rx_seq) & MPPC_CCOUNT_MASK);
      if (m->rx_packets_seen && delta >= MPPC_REORDER_BEHIND_FLOOR)
        return PPP_COMP_NEED_RESET;
    }
    if (flushed) {
      mppc_reset_rx(m);
    } else if (restarted) {
      mppc_reset_rx(m);
    }
  }

  /* Raw bytes still fill the receive history for subsequent back-references. */
  if (!compressed) {
    if (in_len > cap)
      return PPP_COMP_ERR;
    memcpy(out, in, in_len);
    for (size_t k = 0u; k < in_len; k++) {
      m->rx_hist[m->rx_pos & (MPPC_HIST_SIZE - 1u)] = in[k];
      m->rx_pos = (uint16_t)((m->rx_pos + 1u) & (MPPC_HIST_SIZE - 1u));
    }
    s->rx_seq = (uint16_t)((pkt_ccount + 1u) & MPPC_CCOUNT_MASK);
    m->rx_packets_seen = 1;
    *out_len = in_len;
    return PPP_COMP_OK;
  }

  msb_reader_t r;
  msb_reader_init(&r, in, in_len);
  size_t out_pos = 0u;

  while (msb_reader_rem_bits(&r) > 0u) {
    size_t rem = msb_reader_rem_bits(&r);
    /* A token needs at least eight bits. Only zero padding may follow the last token. */
    if (rem < 8u) {
      uint32_t pad = 0u;
      if (msb_reader_get(&r, (uint8_t)rem, &pad) != 0 || pad != 0u)
        return PPP_COMP_ERR;
      break;
    }
    uint32_t b0 = 0u;
    if (msb_reader_get(&r, 1u, &b0) != 0)
      return PPP_COMP_ERR;
    if (b0 == 0u) {
      uint32_t lit = 0u;
      if (msb_reader_get(&r, 7u, &lit) != 0 || out_pos >= cap)
        return PPP_COMP_ERR;
      uint8_t byte = (uint8_t)lit;
      m->rx_hist[m->rx_pos & (MPPC_HIST_SIZE - 1u)] = byte;
      m->rx_pos = (uint16_t)((m->rx_pos + 1u) & (MPPC_HIST_SIZE - 1u));
      out[out_pos++] = byte;
      continue;
    }

    uint32_t b1 = 0u;
    if (msb_reader_get(&r, 1u, &b1) != 0)
      return PPP_COMP_ERR;
    if (b1 == 0u) {
      uint32_t lit = 0u;
      if (msb_reader_get(&r, 7u, &lit) != 0 || out_pos >= cap)
        return PPP_COMP_ERR;
      uint8_t byte = (uint8_t)(0x80u | lit);
      m->rx_hist[m->rx_pos & (MPPC_HIST_SIZE - 1u)] = byte;
      m->rx_pos = (uint16_t)((m->rx_pos + 1u) & (MPPC_HIST_SIZE - 1u));
      out[out_pos++] = byte;
      continue;
    }

    /* After the two literal prefixes, the remaining prefix bits select a distance range. */
    uint32_t offset = 0u;
    uint32_t b2 = 0u;
    if (msb_reader_get(&r, 1u, &b2) != 0)
      return PPP_COMP_ERR;
    if (b2 == 0u) {
      uint32_t raw_off = 0u;
      if (msb_reader_get(&r, 13u, &raw_off) != 0)
        return PPP_COMP_ERR;
      offset = raw_off + 320u;
      if (offset >= MPPC_HIST_SIZE)
        return PPP_COMP_ERR;
    } else {
      uint32_t b3 = 0u;
      if (msb_reader_get(&r, 1u, &b3) != 0)
        return PPP_COMP_ERR;
      if (b3 == 0u) {
        uint32_t raw_off = 0u;
        if (msb_reader_get(&r, 8u, &raw_off) != 0)
          return PPP_COMP_ERR;
        offset = raw_off + 64u;
      } else {
        if (msb_reader_get(&r, 6u, &offset) != 0 || offset == 0u)
          return PPP_COMP_ERR;
      }
    }

    uint8_t ones = 0u;
    uint32_t bit = 1u;
    while (ones <= 11u) {
      if (msb_reader_get(&r, 1u, &bit) != 0)
        return PPP_COMP_ERR;
      if (bit == 0u)
        break;
      ones++;
    }
    if (ones > 11u)
      return PPP_COMP_ERR;

    uint32_t match_len = 3u;
    if (ones > 0u) {
      uint32_t extra = 0u;
      if (msb_reader_get(&r, (uint8_t)(ones + 1u), &extra) != 0)
        return PPP_COMP_ERR;
      match_len = (1u << (ones + 1u)) | extra;
    }
    if (out_pos + match_len > cap)
      return PPP_COMP_ERR;

    /* Copy bytewise so overlapping matches can reuse bytes emitted by the same match. */
    for (uint32_t k = 0u; k < match_len; k++) {
      uint8_t byte = m->rx_hist[(m->rx_pos - offset) & (MPPC_HIST_SIZE - 1u)];
      m->rx_hist[m->rx_pos & (MPPC_HIST_SIZE - 1u)] = byte;
      m->rx_pos = (uint16_t)((m->rx_pos + 1u) & (MPPC_HIST_SIZE - 1u));
      out[out_pos++] = byte;
    }
  }

  s->rx_seq = (uint16_t)((pkt_ccount + 1u) & MPPC_CCOUNT_MASK);
  m->rx_packets_seen = 1;
  *out_len = out_pos;
  return PPP_COMP_OK;
}

/* --- Deflate (RFC 1979 / RFC 1951) --- */

typedef struct {
  uint8_t *buf;
  size_t cap;
  size_t byte_pos;
  uint32_t bit_buf;
  uint8_t bit_cnt;
} lsb_writer_t;

static void lsb_writer_init(lsb_writer_t *w, uint8_t *buf, size_t cap) {
  w->buf = buf;
  w->cap = cap;
  w->byte_pos = 0u;
  w->bit_buf = 0u;
  w->bit_cnt = 0u;
}

static int lsb_writer_put(lsb_writer_t *w, uint32_t val, uint8_t nbits) {
  w->bit_buf |= (val & ((1u << nbits) - 1u)) << w->bit_cnt;
  w->bit_cnt = (uint8_t)(w->bit_cnt + nbits);
  while (w->bit_cnt >= 8u) {
    if (w->byte_pos >= w->cap)
      return -1;
    w->buf[w->byte_pos++] = (uint8_t)(w->bit_buf & 0xFFu);
    w->bit_buf >>= 8u;
    w->bit_cnt = (uint8_t)(w->bit_cnt - 8u);
  }
  return 0;
}

static int lsb_writer_put_rev(lsb_writer_t *w, uint32_t code_msb, uint8_t nbits) {
  uint32_t rev = 0u;
  for (uint8_t i = 0u; i < nbits; i++) {
    rev = (rev << 1u) | (code_msb & 1u);
    code_msb >>= 1u;
  }
  return lsb_writer_put(w, rev, nbits);
}

static int lsb_writer_flush(lsb_writer_t *w) {
  if (w->bit_cnt > 0u) {
    if (w->byte_pos >= w->cap)
      return -1;
    w->buf[w->byte_pos++] = (uint8_t)(w->bit_buf & 0xFFu);
    w->bit_buf = 0u;
    w->bit_cnt = 0u;
  }
  return 0;
}

typedef struct {
  const uint8_t *buf;
  size_t len;
  size_t byte_pos;
  uint32_t bit_buf;
  uint8_t bit_cnt;
  int append_sync_marker;
} lsb_reader_t;

static void lsb_reader_init(lsb_reader_t *r, const uint8_t *buf, size_t len, int append_sync_marker) {
  r->buf = buf;
  r->len = len;
  r->byte_pos = 0u;
  r->bit_buf = 0u;
  r->bit_cnt = 0u;
  r->append_sync_marker = append_sync_marker;
}

static int lsb_reader_next_byte(lsb_reader_t *r, uint8_t *out) {
  size_t total_len = r->len + (r->append_sync_marker ? 4u : 0u);
  if (r->byte_pos >= total_len)
    return -1;
  if (r->byte_pos < r->len) {
    *out = r->buf[r->byte_pos++];
    return 0;
  }
  static const uint8_t k_sync[4] = {0x00u, 0x00u, 0xFFu, 0xFFu};
  *out = k_sync[r->byte_pos - r->len];
  r->byte_pos++;
  return 0;
}

static int lsb_reader_get(lsb_reader_t *r, uint8_t nbits, uint32_t *out) {
  while (r->bit_cnt < nbits) {
    uint8_t b = 0u;
    if (lsb_reader_next_byte(r, &b) != 0)
      return -1;
    r->bit_buf |= ((uint32_t)b) << r->bit_cnt;
    r->bit_cnt = (uint8_t)(r->bit_cnt + 8u);
  }
  *out = r->bit_buf & ((1u << nbits) - 1u);
  r->bit_buf >>= nbits;
  r->bit_cnt = (uint8_t)(r->bit_cnt - nbits);
  return 0;
}

static void lsb_reader_align(lsb_reader_t *r) {
  uint8_t drop = (uint8_t)(r->bit_cnt & 7u);
  r->bit_buf >>= drop;
  r->bit_cnt = (uint8_t)(r->bit_cnt - drop);
}

static int lsb_reader_read_aligned_bytes(lsb_reader_t *r, uint8_t *dst, size_t n) {
  lsb_reader_align(r);
  size_t i = 0u;
  while (i < n && r->bit_cnt >= 8u) {
    dst[i++] = (uint8_t)(r->bit_buf & 0xFFu);
    r->bit_buf >>= 8u;
    r->bit_cnt = (uint8_t)(r->bit_cnt - 8u);
  }
  while (i < n) {
    if (lsb_reader_next_byte(r, &dst[i]) != 0)
      return -1;
    i++;
  }
  return 0;
}

static int lsb_reader_at_end(const lsb_reader_t *r) {
  size_t total_len = r->len + (r->append_sync_marker ? 4u : 0u);
  return r->byte_pos == total_len && r->bit_cnt == 0u;
}

typedef struct {
  uint16_t count[DEFLATE_MAX_BITS + 1u];
  uint16_t offs[DEFLATE_MAX_BITS + 1u];
  uint16_t symbols[DEFLATE_MAX_CODES];
} inflate_huff_t;

static int inflate_huff_build(inflate_huff_t *h, const uint8_t *lengths, size_t num_syms) {
  if (num_syms > DEFLATE_MAX_CODES)
    return -1;
  memset(h->count, 0, sizeof(h->count));
  for (size_t i = 0u; i < num_syms; i++) {
    if (lengths[i] > DEFLATE_MAX_BITS)
      return -1;
    h->count[lengths[i]]++;
  }
  if (h->count[0] == num_syms)
    return 0;
  int left = 1;
  for (size_t b = 1u; b <= DEFLATE_MAX_BITS; b++) {
    left <<= 1;
    left -= (int)h->count[b];
    if (left < 0)
      return -1;
  }
  h->offs[1] = 0u;
  for (size_t b = 1u; b < DEFLATE_MAX_BITS; b++)
    h->offs[b + 1u] = (uint16_t)(h->offs[b] + h->count[b]);
  for (size_t sym = 0u; sym < num_syms; sym++) {
    if (lengths[sym] != 0u)
      h->symbols[h->offs[lengths[sym]]++] = (uint16_t)sym;
  }
  return 0;
}

static int inflate_huff_decode(lsb_reader_t *r, const inflate_huff_t *h, uint16_t *sym_out) {
  int code = 0;
  int first = 0;
  int index = 0;
  for (size_t len = 1u; len <= DEFLATE_MAX_BITS; len++) {
    uint32_t bit = 0u;
    if (lsb_reader_get(r, 1u, &bit) != 0)
      return -1;
    code |= (int)bit;
    int count = (int)h->count[len];
    if (code - count < first) {
      *sym_out = h->symbols[(size_t)(index + (code - first))];
      return 0;
    }
    index += count;
    first += count;
    first <<= 1;
    code <<= 1;
  }
  return -1;
}

static void inflate_build_fixed(inflate_huff_t *litlen, inflate_huff_t *dist) {
  uint8_t ll_lens[288];
  for (size_t i = 0u; i <= 143u; i++)
    ll_lens[i] = 8u;
  for (size_t i = 144u; i <= 255u; i++)
    ll_lens[i] = 9u;
  for (size_t i = 256u; i <= 279u; i++)
    ll_lens[i] = 7u;
  for (size_t i = 280u; i <= 287u; i++)
    ll_lens[i] = 8u;
  (void)inflate_huff_build(litlen, ll_lens, 288u);

  uint8_t d_lens[32];
  for (size_t i = 0u; i < 32u; i++)
    d_lens[i] = 5u;
  (void)inflate_huff_build(dist, d_lens, 32u);
}

static int inflate_read_dynamic(lsb_reader_t *r, inflate_huff_t *litlen, inflate_huff_t *dist) {
  static const uint8_t k_cl_order[19] = {16u, 17u, 18u, 0u, 8u,  7u, 9u,  6u, 10u, 5u,
                                         11u, 4u,  12u, 3u, 13u, 2u, 14u, 1u, 15u};
  uint32_t hlit_r = 0u;
  uint32_t hdist_r = 0u;
  uint32_t hclen_r = 0u;
  if (lsb_reader_get(r, 5u, &hlit_r) != 0 || lsb_reader_get(r, 5u, &hdist_r) != 0 ||
      lsb_reader_get(r, 4u, &hclen_r) != 0) {
    return -1;
  }
  size_t hlit = (size_t)hlit_r + 257u;
  size_t hdist = (size_t)hdist_r + 1u;
  size_t hclen = (size_t)hclen_r + 4u;
  if (hlit > 286u || hdist > 30u || hclen > 19u)
    return -1;

  uint8_t cl_lens[19];
  memset(cl_lens, 0, sizeof(cl_lens));
  for (size_t i = 0u; i < hclen; i++) {
    uint32_t v = 0u;
    if (lsb_reader_get(r, 3u, &v) != 0)
      return -1;
    cl_lens[k_cl_order[i]] = (uint8_t)v;
  }
  inflate_huff_t cl_huff;
  if (inflate_huff_build(&cl_huff, cl_lens, 19u) != 0)
    return -1;

  uint8_t all_lens[320];
  size_t total = hlit + hdist;
  size_t idx = 0u;
  while (idx < total) {
    uint16_t sym = 0u;
    if (inflate_huff_decode(r, &cl_huff, &sym) != 0)
      return -1;
    if (sym < 16u) {
      all_lens[idx++] = (uint8_t)sym;
    } else {
      uint8_t rep_val = 0u;
      size_t rep_cnt = 0u;
      uint32_t extra = 0u;
      if (sym == 16u) {
        if (idx == 0u || lsb_reader_get(r, 2u, &extra) != 0)
          return -1;
        rep_val = all_lens[idx - 1u];
        rep_cnt = 3u + (size_t)extra;
      } else if (sym == 17u) {
        if (lsb_reader_get(r, 3u, &extra) != 0)
          return -1;
        rep_cnt = 3u + (size_t)extra;
      } else {
        if (lsb_reader_get(r, 7u, &extra) != 0)
          return -1;
        rep_cnt = 11u + (size_t)extra;
      }
      if (idx + rep_cnt > total)
        return -1;
      for (size_t k = 0u; k < rep_cnt; k++)
        all_lens[idx++] = rep_val;
    }
  }
  if (all_lens[256] == 0u)
    return -1;
  if (inflate_huff_build(litlen, all_lens, hlit) != 0)
    return -1;
  return inflate_huff_build(dist, all_lens + hlit, hdist);
}

static int deflate_write_fixed_lit(lsb_writer_t *w, uint16_t sym) {
  if (sym <= 143u)
    return lsb_writer_put_rev(w, 0x30u + sym, 8u);
  if (sym <= 255u)
    return lsb_writer_put_rev(w, 0x190u + (sym - 144u), 9u);
  if (sym <= 279u)
    return lsb_writer_put_rev(w, sym - 256u, 7u);
  return lsb_writer_put_rev(w, 0xC0u + (sym - 280u), 8u);
}

static uint32_t deflate_hash3(const uint8_t *p) {
  return (((uint32_t)p[0] << 4u) ^ ((uint32_t)p[1] << 2u) ^ (uint32_t)p[2]) & (DEFLATE_HASH_SIZE - 1u);
}

static void deflate_encode_length(uint16_t len, uint16_t *sym_out, uint8_t *ebits_out, uint32_t *eval_out) {
  static const uint16_t k_base[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                      31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
  static const uint8_t k_ext[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                    2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
  for (size_t i = 0u; i < 29u; i++) {
    uint16_t next_base = (i == 28u) ? 259u : k_base[i + 1u];
    if (len < next_base) {
      *sym_out = (uint16_t)(257u + i);
      *ebits_out = k_ext[i];
      *eval_out = (uint32_t)(len - k_base[i]);
      return;
    }
  }
  *sym_out = 285u;
  *ebits_out = 0u;
  *eval_out = 0u;
}

static void deflate_encode_dist(uint16_t dist, uint16_t *sym_out, uint8_t *ebits_out, uint32_t *eval_out) {
  static const uint16_t k_base[30] = {1,    2,    3,    4,    5,    7,    9,    13,    17,    25,
                                      33,   49,   65,   97,   129,  193,  257,  385,   513,   769,
                                      1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
  static const uint8_t k_ext[30] = {0, 0, 0, 0, 1, 1, 2, 2,  3,  3,  4,  4,  5,  5,  6,
                                    6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
  for (size_t i = 0u; i < 30u; i++) {
    uint32_t next_base = (i == 29u) ? 32769u : (uint32_t)k_base[i + 1u];
    if ((uint32_t)dist < next_base) {
      *sym_out = (uint16_t)i;
      *ebits_out = k_ext[i];
      *eval_out = (uint32_t)(dist - k_base[i]);
      return;
    }
  }
  *sym_out = 29u;
  *ebits_out = 13u;
  *eval_out = (uint32_t)(dist - 24577u);
}

static void deflate_reset_ctx(ppp_comp_deflate_ctx_t *d) {
  d->tx_total = 0u;
  d->rx_total = 0u;
  memset(d->tx_head, 0, sizeof(d->tx_head));
  memset(d->tx_prev, 0, sizeof(d->tx_prev));
}

static void deflate_push_byte(ppp_comp_deflate_ctx_t *d, uint8_t b) {
  if (d->tx_total > 0x70000000u) {
    /* Rebase cleanly without losing window contents by resetting hash anchors. */
    d->tx_total = 0u;
    memset(d->tx_head, 0, sizeof(d->tx_head));
    memset(d->tx_prev, 0, sizeof(d->tx_prev));
  }
  uint32_t pos = d->tx_total;
  d->tx_hist[pos & (DEFLATE_WIN_MAX - 1u)] = b;
  d->tx_total++;
  if (pos >= 2u) {
    uint8_t tri[3] = {
        d->tx_hist[(pos - 2u) & (DEFLATE_WIN_MAX - 1u)],
        d->tx_hist[(pos - 1u) & (DEFLATE_WIN_MAX - 1u)],
        b,
    };
    uint32_t h = deflate_hash3(tri);
    d->tx_prev[(pos - 2u) & (DEFLATE_WIN_MAX - 1u)] = d->tx_head[h];
    d->tx_head[h] = (pos - 2u) + 1u; /* 1-based position so 0 = empty */
  }
}

static int deflate_compress_pkt(ppp_comp_state_t *s, const uint8_t *plain, size_t plain_len, uint8_t *out, size_t cap,
                                int *send_compressed_out) {
  /* RFC 1979 uses the shortest protocol field even when link-level PFC is off. */
  if (plain_len >= 2u && plain[0] == 0u && (plain[1] & 1u) != 0u) {
    plain++;
    plain_len--;
  }
  ppp_comp_deflate_ctx_t *d = s->deflate;
  if (d == NULL || cap < 2u + plain_len)
    return -1;
  if (s->tx_reset_pending) {
    d->tx_total = 0u;
    memset(d->tx_head, 0, sizeof(d->tx_head));
    memset(d->tx_prev, 0, sizeof(d->tx_prev));
    s->tx_seq = 0u;
    s->tx_reset_pending = 0;
  }

  lsb_writer_t w;
  lsb_writer_init(&w, out + 2u, plain_len);

  /* Emit BFINAL=0, BTYPE=01 (Fixed Huffman). */
  int expanded = (lsb_writer_put(&w, 0x2u, 3u) != 0); /* bit0=0 (BFINAL), bits1..2=01 (LSB=1,0 -> 2) */

  /* Insert input bytes into history upfront? No: insert incrementally so matches only refer strictly backward. */
  size_t i = 0u;
  while (!expanded && i < plain_len) {
    uint16_t best_len = 0u;
    uint16_t best_dist = 0u;

    if (i + 3u <= plain_len && d->tx_total >= 1u) {
      uint32_t cur_pos = d->tx_total;
      uint32_t h = deflate_hash3(plain + i);
      uint32_t ref = d->tx_head[h];
      int chain_steps = 0;
      while (ref != 0u && chain_steps < 16) {
        uint32_t mpos = ref - 1u;
        if (mpos >= cur_pos || cur_pos - mpos > d->win_size)
          break;
        uint16_t dist = (uint16_t)(cur_pos - mpos);
        uint16_t max_l = (uint16_t)(plain_len - i);
        if (max_l > 258u)
          max_l = 258u;
        /* RFC 1951 allows self-overlapping copies from window, handled bytewise. */
        uint16_t l = 0u;
        while (l < max_l) {
          uint8_t hbyte = (mpos + l < cur_pos) ? d->tx_hist[(mpos + l) & (DEFLATE_WIN_MAX - 1u)]
                                               : plain[i + (size_t)((mpos + l) - cur_pos)];
          if (hbyte != plain[i + l])
            break;
          l++;
        }
        if (l >= 3u && l > best_len) {
          best_len = l;
          best_dist = dist;
          if (best_len >= 64u)
            break;
        }
        ref = d->tx_prev[mpos & (DEFLATE_WIN_MAX - 1u)];
        chain_steps++;
      }
    }

    if (best_len >= 3u) {
      uint16_t lsym = 0u, dsym = 0u;
      uint8_t lebits = 0u, debits = 0u;
      uint32_t leval = 0u, deval = 0u;
      deflate_encode_length(best_len, &lsym, &lebits, &leval);
      deflate_encode_dist(best_dist, &dsym, &debits, &deval);
      if (deflate_write_fixed_lit(&w, lsym) != 0 || (lebits > 0u && lsb_writer_put(&w, leval, lebits) != 0) ||
          lsb_writer_put_rev(&w, dsym, 5u) != 0 || (debits > 0u && lsb_writer_put(&w, deval, debits) != 0)) {
        expanded = 1;
        break;
      }
      for (uint16_t k = 0u; k < best_len; k++)
        deflate_push_byte(d, plain[i + k]);
      i += best_len;
    } else {
      if (deflate_write_fixed_lit(&w, plain[i]) != 0) {
        expanded = 1;
        break;
      }
      deflate_push_byte(d, plain[i]);
      i++;
    }
  }

  /* Finish Fixed Huffman block (256), then emit BFINAL=0 BTYPE=00 sync marker header and byte-align. */
  if (!expanded &&
      (deflate_write_fixed_lit(&w, 256u) != 0 || lsb_writer_put(&w, 0u, 3u) != 0 || lsb_writer_flush(&w) != 0))
    expanded = 1;
  if (!expanded && 2u + w.byte_pos >= plain_len)
    expanded = 1;

  uint16_t seq = s->tx_seq++;
  if (expanded) {
    /* Finish pushing remaining input bytes so TX window stays in sync with peer's incomp(). */
    while (i < plain_len) {
      deflate_push_byte(d, plain[i]);
      i++;
    }
    *send_compressed_out = 0;
    return 0;
  }

  util_write_be16(out, seq);
  *send_compressed_out = 1;
  return (int)(2u + w.byte_pos);
}

static int deflate_decompress_pkt(ppp_comp_state_t *s, const uint8_t *in, size_t in_len, uint8_t *out, size_t cap,
                                  size_t *out_len) {
  static const uint16_t k_len_base[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                          31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
  static const uint8_t k_len_ext[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                        2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
  static const uint16_t k_dist_base[30] = {1,    2,    3,    4,    5,    7,    9,    13,    17,    25,
                                           33,   49,   65,   97,   129,  193,  257,  385,   513,   769,
                                           1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
  static const uint8_t k_dist_ext[30] = {0, 0, 0, 0, 1, 1, 2, 2,  3,  3,  4,  4,  5,  5,  6,
                                         6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

  ppp_comp_deflate_ctx_t *d = s->deflate;
  if (d == NULL || in_len < 3u)
    return PPP_COMP_ERR;

  /* The sequence number protects the shared Deflate history across PPP packets. */
  uint16_t seq = util_read_be16(in);
  if (seq != s->rx_seq)
    return PPP_COMP_NEED_RESET;

  /* PPP omits the trailing sync-flush length bytes. The reader supplies them. */
  lsb_reader_t r;
  lsb_reader_init(&r, in + 2u, in_len - 2u, 1);
  size_t out_pos = 0u;
  uint32_t save_rx_total = d->rx_total;

  while (!lsb_reader_at_end(&r)) {
    uint32_t bfinal = 0u;
    uint32_t btype = 0u;
    if (lsb_reader_get(&r, 1u, &bfinal) != 0 || lsb_reader_get(&r, 2u, &btype) != 0)
      goto fail;
    (void)bfinal;
    if (btype == 3u)
      goto fail;

    /* Stored blocks also feed the window so later compressed blocks can reference them. */
    if (btype == 0u) {
      uint8_t hdr4[4];
      if (lsb_reader_read_aligned_bytes(&r, hdr4, 4u) != 0)
        goto fail;
      uint16_t blen = (uint16_t)hdr4[0] | ((uint16_t)hdr4[1] << 8u);
      uint16_t bnlen = (uint16_t)hdr4[2] | ((uint16_t)hdr4[3] << 8u);
      if ((uint16_t)(blen ^ 0xFFFFu) != bnlen)
        goto fail;
      if (blen == 0u && lsb_reader_at_end(&r))
        break;
      if (out_pos + blen > cap)
        goto fail;
      if (lsb_reader_read_aligned_bytes(&r, out + out_pos, blen) != 0)
        goto fail;
      out_pos += blen;
      continue;
    }

    inflate_huff_t ll_huff;
    inflate_huff_t dist_huff;
    if (btype == 1u) {
      inflate_build_fixed(&ll_huff, &dist_huff);
    } else {
      if (inflate_read_dynamic(&r, &ll_huff, &dist_huff) != 0)
        goto fail;
    }

    for (;;) {
      uint16_t sym = 0u;
      if (inflate_huff_decode(&r, &ll_huff, &sym) != 0)
        goto fail;
      if (sym < 256u) {
        if (out_pos >= cap)
          goto fail;
        out[out_pos++] = (uint8_t)sym;
      } else if (sym == 256u) {
        break;
      } else {
        if (sym > 285u)
          goto fail;
        size_t li = (size_t)(sym - 257u);
        uint32_t lextra = 0u;
        if (k_len_ext[li] > 0u && lsb_reader_get(&r, k_len_ext[li], &lextra) != 0)
          goto fail;
        uint32_t mlen = (uint32_t)k_len_base[li] + lextra;

        uint16_t dsym = 0u;
        if (inflate_huff_decode(&r, &dist_huff, &dsym) != 0 || dsym >= 30u)
          goto fail;
        uint32_t dextra = 0u;
        if (k_dist_ext[dsym] > 0u && lsb_reader_get(&r, k_dist_ext[dsym], &dextra) != 0)
          goto fail;
        uint32_t dist = (uint32_t)k_dist_base[dsym] + dextra;
        if (dist == 0u || dist > d->win_size || (uint64_t)dist > (uint64_t)save_rx_total + (uint64_t)out_pos ||
            mlen > cap - out_pos) {
          goto fail;
        }
        /* Copy bytewise so self-overlapping matches read newly decoded bytes in out[]. */
        for (uint32_t k = 0u; k < mlen; k++) {
          uint8_t byte =
              (dist <= out_pos) ? out[out_pos - dist] : d->rx_hist[(save_rx_total - (dist - out_pos)) & (DEFLATE_WIN_MAX - 1u)];
          out[out_pos++] = byte;
        }
      }
    }
  }

  /* Commit decoded bytes to rx_hist only after the full Deflate frame succeeds. */
  for (size_t k = 0u; k < out_pos; k++) {
    d->rx_hist[d->rx_total & (DEFLATE_WIN_MAX - 1u)] = out[k];
    d->rx_total++;
  }
  s->rx_seq = (uint16_t)(seq + 1u);
  *out_len = out_pos;
  return PPP_COMP_OK;

fail:
  return PPP_COMP_NEED_RESET;
}

/* --- BSD-Compress (RFC 1977) --- */

static void bsd_reset_tx(ppp_comp_bsd_ctx_t *b) {
  b->n_bits = 9u;
  b->maxcode = 511u;
  b->free_ent = BSD_FIRST_CODE;
  memset(b->tx_keys, 0xFF, sizeof(b->tx_keys));
}

static void bsd_reset_rx(ppp_comp_bsd_ctx_t *b) {
  b->rx_n_bits = 9u;
  b->rx_maxcode = 511u;
  b->rx_free_ent = BSD_FIRST_CODE;
  b->rx_have_old = 0;
  memset(b->rx_keys, 0xFF, sizeof(b->rx_keys));
}

static int bsd_hash_lookup_or_insert(uint32_t *keys, uint16_t *codes, uint32_t *free_ent, uint32_t maxmaxcode,
                                     uint32_t prefix, uint8_t c, int insert, uint32_t *found_code) {
  uint32_t key = ((prefix & 0xFFFFu) << 8u) | c;
  uint32_t idx = (uint32_t)((((uint32_t)c << 16u) ^ prefix) % BSD_HASH_SIZE);
  uint32_t step = (idx == 0u) ? 1u : (BSD_HASH_SIZE - idx);
  for (;;) {
    uint32_t k = keys[idx];
    if (k == key) {
      *found_code = codes[idx];
      return 1;
    }
    if (k == 0xFFFFFFFFu) {
      if (insert && *free_ent < maxmaxcode) {
        keys[idx] = key;
        codes[idx] = (uint16_t)(*free_ent);
        (*free_ent)++;
      }
      return 0;
    }
    idx = (idx + step) % BSD_HASH_SIZE;
  }
}

static void bsd_save_tx_snapshot(ppp_comp_bsd_ctx_t *b) {
  b->snap_n_bits = b->n_bits;
  b->snap_maxcode = b->maxcode;
  b->snap_free_ent = b->free_ent;
  memcpy(b->snap_keys, b->tx_keys, sizeof(b->snap_keys));
  memcpy(b->snap_codes, b->tx_codes, sizeof(b->snap_codes));
}

static void bsd_restore_tx_snapshot(ppp_comp_bsd_ctx_t *b) {
  b->n_bits = b->snap_n_bits;
  b->maxcode = b->snap_maxcode;
  b->free_ent = b->snap_free_ent;
  memcpy(b->tx_keys, b->snap_keys, sizeof(b->tx_keys));
  memcpy(b->tx_codes, b->snap_codes, sizeof(b->snap_codes));
}

static void bsd_incomp_tx(ppp_comp_state_t *s, const uint8_t *plain, size_t plain_len) {
  ppp_comp_bsd_ctx_t *b = s->bsd;
  uint32_t ent = plain[0];
  for (size_t i = 1u; i < plain_len; i++) {
    uint8_t c = plain[i];
    uint32_t found = 0u;
    if (bsd_hash_lookup_or_insert(b->tx_keys, b->tx_codes, &b->free_ent, b->maxmaxcode, ent, c, 1, &found)) {
      ent = found;
    } else {
      if (b->free_ent - 1u > b->maxcode && b->n_bits < s->param) {
        b->n_bits++;
        b->maxcode = (1u << b->n_bits) - 1u;
      }
      ent = c;
    }
  }
  if (b->free_ent > b->maxcode && b->n_bits < s->param) {
    b->n_bits++;
    b->maxcode = (1u << b->n_bits) - 1u;
  }
}

static int bsd_compress_pkt(ppp_comp_state_t *s, const uint8_t *plain, size_t plain_len, uint8_t *out, size_t cap,
                            int *send_compressed_out) {
  /* RFC 1977 strips the leading zero byte on compressible protocols (< 0x100). */
  if (plain_len >= 2u && plain[0] == 0u && (plain[1] & 1u) != 0u) {
    plain++;
    plain_len--;
  }
  ppp_comp_bsd_ctx_t *b = s->bsd;
  if (b == NULL || plain_len == 0u || cap < 2u + plain_len)
    return -1;

  msb_writer_t w;
  msb_writer_init(&w, out + 2u, plain_len);

  int expanded = 0;
  int mid_reset = 0;
  if (s->tx_reset_pending) {
    bsd_reset_tx(b);
    s->tx_seq = 0u;
    s->tx_reset_pending = 0;
    if (msb_writer_put(&w, BSD_CLEAR_CODE, b->n_bits) != 0)
      expanded = 1;
  }

  uint32_t ent = plain[0];
  size_t i = 1u;
  while (!expanded && i < plain_len) {
    uint8_t c = plain[i++];
    uint32_t found = 0u;
    int can_insert = (b->free_ent < b->maxmaxcode);
    if (bsd_hash_lookup_or_insert(b->tx_keys, b->tx_codes, &b->free_ent, b->maxmaxcode, ent, c, can_insert, &found)) {
      ent = found;
    } else {
      if (msb_writer_put(&w, ent, b->n_bits) != 0) {
        expanded = 1;
        break;
      }
      /* TX already inserted the next code before writing ent, so advance bit width one code later to stay aligned with
       * RX. */
      if (b->free_ent - 1u > b->maxcode && b->n_bits < s->param) {
        b->n_bits++;
        b->maxcode = (1u << b->n_bits) - 1u;
      }
      ent = c;
      if (b->free_ent >= b->maxmaxcode) {
        if (msb_writer_put(&w, BSD_CLEAR_CODE, b->n_bits) != 0) {
          expanded = 1;
          break;
        }
        /* Save pre-clear state once so if this packet expands later we do not wipe TX out of sync with RX. */
        if (!mid_reset) {
          bsd_save_tx_snapshot(b);
          mid_reset = 1;
        }
        bsd_reset_tx(b);
      }
    }
  }

  if (!expanded && msb_writer_put(&w, ent, b->n_bits) != 0)
    expanded = 1;
  if (!expanded && b->free_ent > b->maxcode && b->n_bits < s->param) {
    b->n_bits++;
    b->maxcode = (1u << b->n_bits) - 1u;
  }
  if (!expanded && msb_writer_flush(&w) != 0)
    expanded = 1;
  if (!expanded && 2u + w.byte_pos >= plain_len)
    expanded = 1;

  uint16_t seq = s->tx_seq;
  s->tx_seq = (uint16_t)(s->tx_seq + 1u);
  if (expanded) {
    if (mid_reset) {
      bsd_restore_tx_snapshot(b);
      bsd_incomp_tx(s, plain, plain_len);
    } else {
      /* Finish dictionary updates for trailing bytes identically to peer note_rx_uncompressed. */
      while (i < plain_len) {
        uint8_t c = plain[i++];
        uint32_t found = 0u;
        if (bsd_hash_lookup_or_insert(b->tx_keys, b->tx_codes, &b->free_ent, b->maxmaxcode, ent, c, 1, &found)) {
          ent = found;
        } else {
          if (b->free_ent - 1u > b->maxcode && b->n_bits < s->param) {
            b->n_bits++;
            b->maxcode = (1u << b->n_bits) - 1u;
          }
          ent = c;
        }
      }
      if (b->free_ent > b->maxcode && b->n_bits < s->param) {
        b->n_bits++;
        b->maxcode = (1u << b->n_bits) - 1u;
      }
    }
    *send_compressed_out = 0;
    return 0;
  }

  util_write_be16(out, seq);
  *send_compressed_out = 1;
  return (int)(2u + w.byte_pos);
}

static int bsd_decompress_pkt(ppp_comp_state_t *s, const uint8_t *in, size_t in_len, uint8_t *out, size_t cap,
                              size_t *out_len) {
  ppp_comp_bsd_ctx_t *b = s->bsd;
  if (b == NULL || in_len < 3u)
    return PPP_COMP_ERR;
  uint16_t seq = util_read_be16(in);
  if (seq != s->rx_seq)
    return PPP_COMP_NEED_RESET;

  msb_reader_t r;
  msb_reader_init(&r, in + 2u, in_len - 2u);
  size_t out_pos = 0u;
  b->rx_have_old = 0;

  while (msb_reader_rem_bits(&r) >= b->rx_n_bits) {
    uint32_t code = 0u;
    if (msb_reader_get(&r, b->rx_n_bits, &code) != 0)
      return PPP_COMP_NEED_RESET;

    if (code == BSD_CLEAR_CODE) {
      bsd_reset_rx(b);
      continue;
    }

    uint32_t incode = code;
    size_t sp = 0u;
    if (code >= b->rx_free_ent) {
      if (!b->rx_have_old || code != b->rx_free_ent)
        return PPP_COMP_NEED_RESET;
      b->rx_stack[sp++] = b->rx_finchar;
      code = b->rx_oldcode;
    }

    while (code >= 256u) {
      if (code >= b->rx_free_ent || sp >= sizeof(b->rx_stack))
        return PPP_COMP_NEED_RESET;
      b->rx_stack[sp++] = b->rx_suffix[code];
      code = b->rx_prefix[code];
    }
    b->rx_finchar = (uint8_t)code;
    if (sp >= sizeof(b->rx_stack) || out_pos + sp + 1u > cap)
      return PPP_COMP_NEED_RESET;

    out[out_pos++] = b->rx_finchar;
    while (sp > 0u)
      out[out_pos++] = b->rx_stack[--sp];

    if (b->rx_have_old && b->rx_free_ent < b->maxmaxcode) {
      uint32_t inserted_code = b->rx_free_ent;
      uint32_t dummy = 0u;
      b->rx_prefix[inserted_code] = (uint16_t)b->rx_oldcode;
      b->rx_suffix[inserted_code] = b->rx_finchar;
      (void)bsd_hash_lookup_or_insert(b->rx_keys, b->rx_codes, &b->rx_free_ent, b->maxmaxcode, b->rx_oldcode,
                                      b->rx_finchar, 1, &dummy);
      if (b->rx_free_ent > b->rx_maxcode && b->rx_n_bits < s->param) {
        b->rx_n_bits++;
        b->rx_maxcode = (1u << b->rx_n_bits) - 1u;
      }
    }
    b->rx_have_old = 1;
    b->rx_oldcode = incode;
  }

  /* Verify remaining pad bits are zero. */
  size_t rem = msb_reader_rem_bits(&r);
  if (rem > 0u) {
    uint32_t pad = 0u;
    if (msb_reader_get(&r, (uint8_t)rem, &pad) != 0 || pad != 0u)
      return PPP_COMP_NEED_RESET;
  }

  s->rx_seq = (uint16_t)(seq + 1u);
  *out_len = out_pos;
  return PPP_COMP_OK;
}

/* --- Public API --- */

int ppp_comp_init(ppp_comp_state_t *s, ppp_comp_algo_t algo, int stateful, uint8_t param) {
  if (s == NULL)
    return -1;
  ppp_comp_free(s);
  if (algo == PPP_COMP_ALGO_NONE)
    return 0;

  s->algo = algo;
  s->stateful = stateful ? 1 : 0;
  s->ccp_reset_id = 1u;

  if (algo == PPP_COMP_ALGO_MPPC) {
    s->mppc = (ppp_comp_mppc_ctx_t *)calloc(1u, sizeof(ppp_comp_mppc_ctx_t));
    if (s->mppc == NULL)
      return -1;
    mppc_reset_tx(s->mppc);
    mppc_reset_rx(s->mppc);
    s->tx_reset_pending = 1;
    s->enabled = 1;
    return 0;
  }

  if (algo == PPP_COMP_ALGO_DEFLATE) {
    uint8_t wbits = (param >= 9u && param <= 15u) ? param : 15u;
    s->param = wbits;
    s->deflate = (ppp_comp_deflate_ctx_t *)calloc(1u, sizeof(ppp_comp_deflate_ctx_t));
    if (s->deflate == NULL)
      return -1;
    s->deflate->win_size = 1u << wbits;
    deflate_reset_ctx(s->deflate);
    s->enabled = 1;
    return 0;
  }

  if (algo == PPP_COMP_ALGO_BSD) {
    uint8_t bits = (param >= 9u && param <= 15u) ? param : 15u;
    s->param = bits;
    s->bsd = (ppp_comp_bsd_ctx_t *)calloc(1u, sizeof(ppp_comp_bsd_ctx_t));
    if (s->bsd == NULL)
      return -1;
    s->bsd->maxmaxcode = 1u << bits;
    bsd_reset_tx(s->bsd);
    bsd_reset_rx(s->bsd);
    s->enabled = 1;
    return 0;
  }

  return -1;
}

void ppp_comp_free(ppp_comp_state_t *s) {
  if (s == NULL)
    return;
  free(s->mppc);
  free(s->deflate);
  free(s->bsd);
  free(s->ooo);
  memset(s, 0, sizeof(*s));
}

void ppp_comp_note_tx_reset(ppp_comp_state_t *s) {
  if (s == NULL || !s->enabled)
    return;
  s->tx_reset_pending = 1;
}

void ppp_comp_note_rx_reset(ppp_comp_state_t *s) {
  if (s == NULL || !s->enabled)
    return;
  ppp_comp_clear_ooo(s);
  if (s->algo == PPP_COMP_ALGO_MPPC && s->mppc != NULL) {
    mppc_reset_rx(s->mppc);
  } else if (s->algo == PPP_COMP_ALGO_DEFLATE && s->deflate != NULL) {
    s->deflate->rx_total = 0u;
    s->rx_seq = 0u;
  } else if (s->algo == PPP_COMP_ALGO_BSD && s->bsd != NULL) {
    bsd_reset_rx(s->bsd);
    s->rx_seq = 0u;
  }
}

int ppp_comp_compress(ppp_comp_state_t *s, const uint8_t *plain, size_t plain_len, uint8_t *out, size_t cap,
                      int *send_compressed_out) {
  if (s == NULL || !s->enabled || plain == NULL || out == NULL || send_compressed_out == NULL || plain_len == 0u)
    return -1;
  *send_compressed_out = 0;

  if (s->algo == PPP_COMP_ALGO_MPPC) {
    if (cap < 2u + plain_len)
      return -1;
    uint8_t flags = 0u;
    uint16_t ccount = 0u;
    int blen = ppp_comp_mppc_compress_body(s, plain, plain_len, out + 2u, cap - 2u, &flags, &ccount);
    if (blen < 0)
      return -1;
    util_write_be16(out, (uint16_t)(((uint16_t)flags << 8u) | (ccount & MPPC_CCOUNT_MASK)));
    *send_compressed_out = 1;
    return 2 + blen;
  }

  if (s->algo == PPP_COMP_ALGO_DEFLATE)
    return deflate_compress_pkt(s, plain, plain_len, out, cap, send_compressed_out);

  if (s->algo == PPP_COMP_ALGO_BSD)
    return bsd_compress_pkt(s, plain, plain_len, out, cap, send_compressed_out);

  return -1;
}

int ppp_comp_decompress(ppp_comp_state_t *s, const uint8_t *in, size_t in_len, uint8_t *out, size_t cap,
                        size_t *out_len) {
  if (s == NULL || !s->enabled || in == NULL || out == NULL || out_len == NULL || in_len < 3u)
    return PPP_COMP_ERR;

  if (s->algo == PPP_COMP_ALGO_MPPC) {
    uint16_t hdr = util_read_be16(in);
    uint8_t flags = (uint8_t)(hdr >> 8u);
    uint16_t ccount = (uint16_t)(hdr & MPPC_CCOUNT_MASK);
    return ppp_comp_mppc_decompress_body(s, flags, ccount, in + 2u, in_len - 2u, out, cap, out_len);
  }

  if (s->algo == PPP_COMP_ALGO_DEFLATE)
    return deflate_decompress_pkt(s, in, in_len, out, cap, out_len);

  if (s->algo == PPP_COMP_ALGO_BSD)
    return bsd_decompress_pkt(s, in, in_len, out, cap, out_len);

  return PPP_COMP_ERR;
}

int ppp_comp_note_rx_uncompressed(ppp_comp_state_t *s, const uint8_t *plain, size_t plain_len) {
  if (s == NULL || !s->enabled || plain == NULL || plain_len == 0u)
    return 0;

  if (s->algo == PPP_COMP_ALGO_DEFLATE && s->deflate != NULL) {
    ppp_comp_deflate_ctx_t *d = s->deflate;
    if (plain_len >= 2u && plain[0] == 0u && (plain[1] & 1u) != 0u) {
      plain++;
      plain_len--;
    }
    for (size_t i = 0u; i < plain_len; i++) {
      d->rx_hist[d->rx_total & (DEFLATE_WIN_MAX - 1u)] = plain[i];
      d->rx_total++;
    }
    s->rx_seq++;
    return 0;
  }

  if (s->algo == PPP_COMP_ALGO_BSD && s->bsd != NULL) {
    ppp_comp_bsd_ctx_t *b = s->bsd;
    if (plain_len >= 2u && plain[0] == 0u && (plain[1] & 1u) != 0u) {
      plain++;
      plain_len--;
    }
    if (plain_len == 0u)
      return 0;
    uint32_t oldcode = plain[0];
    b->rx_have_old = 1;
    b->rx_finchar = plain[0];
    for (size_t i = 1u; i < plain_len; i++) {
      uint8_t c = plain[i];
      uint32_t match = 0u;
      uint32_t before_free = b->rx_free_ent;
      if (bsd_hash_lookup_or_insert(b->rx_keys, b->rx_codes, &b->rx_free_ent, b->maxmaxcode, oldcode, c, 1, &match)) {
        oldcode = match;
      } else {
        if (b->rx_free_ent > before_free) {
          b->rx_prefix[before_free] = (uint16_t)oldcode;
          b->rx_suffix[before_free] = c;
          if (b->rx_free_ent > b->rx_maxcode && b->rx_n_bits < s->param) {
            b->rx_n_bits++;
            b->rx_maxcode = (1u << b->rx_n_bits) - 1u;
          }
        }
        oldcode = c;
      }
      b->rx_oldcode = oldcode;
      b->rx_finchar = c;
    }
    s->rx_seq = (uint16_t)(s->rx_seq + 1u);
    return 0;
  }

  return 0;
}

static void ooo_recompute_wait_since(ppp_comp_ooo_t *o) {
  o->has_wait_since = 0;
  o->wait_since_ms = 0;
  if (o->count <= 0)
    return;
  for (size_t i = 0u; i < PPP_COMP_OOO_WINDOW; i++) {
    if (!o->slots[i].occupied)
      continue;
    if (!o->has_wait_since || o->slots[i].arrived_ms < o->wait_since_ms) {
      o->wait_since_ms = o->slots[i].arrived_ms;
      o->has_wait_since = 1;
    }
  }
}

void ppp_comp_clear_ooo(ppp_comp_state_t *s) {
  if (s == NULL || s->ooo == NULL)
    return;
  memset(s->ooo, 0, sizeof(*s->ooo));
}

int ppp_comp_has_pending_ooo(const ppp_comp_state_t *s) {
  return (s != NULL && s->ooo != NULL && s->ooo->count > 0) ? 1 : 0;
}

int ppp_comp_check_ooo_expired(ppp_comp_state_t *s, int64_t now_ms, int64_t timeout_ms) {
  if (s == NULL || !s->enabled || s->ooo == NULL || s->ooo->count <= 0 || !s->ooo->has_wait_since)
    return 0;
  if (now_ms - s->ooo->wait_since_ms < timeout_ms)
    return 0;
  ppp_comp_clear_ooo(s);
  return 1;
}

int ppp_comp_decompress_with_reorder(ppp_comp_state_t *s, const uint8_t *in, size_t in_len, int64_t now_ms, uint8_t *out,
                                     size_t cap, size_t *out_len) {
  if (s == NULL || !s->enabled || in == NULL || out == NULL || out_len == NULL || in_len < 3u)
    return PPP_COMP_ERR;
  if (!s->stateful || (s->algo != PPP_COMP_ALGO_DEFLATE && s->algo != PPP_COMP_ALGO_BSD))
    return ppp_comp_decompress(s, in, in_len, out, cap, out_len);

  uint16_t seq = util_read_be16(in);
  int16_t diff = (int16_t)(seq - s->rx_seq);
  if (diff < 0)
    return PPP_COMP_STALE;
  if (diff == 0) {
    int rc = ppp_comp_decompress(s, in, in_len, out, cap, out_len);
    if (rc == PPP_COMP_NEED_RESET)
      ppp_comp_clear_ooo(s);
    return rc;
  }
  if ((uint16_t)diff > PPP_COMP_OOO_WINDOW) {
    ppp_comp_clear_ooo(s);
    return PPP_COMP_NEED_RESET;
  }
  if (in_len > PPP_COMP_OOO_FRAME_CAP) {
    ppp_comp_clear_ooo(s);
    return PPP_COMP_ERR;
  }
  if (s->ooo == NULL) {
    s->ooo = (ppp_comp_ooo_t *)calloc(1u, sizeof(ppp_comp_ooo_t));
    if (s->ooo == NULL)
      return PPP_COMP_ERR;
  }
  ppp_comp_ooo_slot_t *slot = &s->ooo->slots[seq % PPP_COMP_OOO_WINDOW];
  if (!slot->occupied) {
    slot->occupied = 1;
    slot->seq = seq;
    slot->len = in_len;
    slot->arrived_ms = now_ms;
    memcpy(slot->data, in, in_len);
    s->ooo->count++;
    if (!s->ooo->has_wait_since || now_ms < s->ooo->wait_since_ms) {
      s->ooo->wait_since_ms = now_ms;
      s->ooo->has_wait_since = 1;
    }
  } else if (slot->seq != seq) {
    ppp_comp_clear_ooo(s);
    return PPP_COMP_NEED_RESET;
  }
  return PPP_COMP_QUEUED;
}

int ppp_comp_pop_ready_ooo(ppp_comp_state_t *s, uint8_t *out, size_t cap, size_t *out_len) {
  if (s == NULL || !s->enabled || s->ooo == NULL || s->ooo->count <= 0 || out == NULL || out_len == NULL)
    return 0;
  ppp_comp_ooo_slot_t *slot = &s->ooo->slots[s->rx_seq % PPP_COMP_OOO_WINDOW];
  if (!slot->occupied || slot->seq != s->rx_seq)
    return 0;
  slot->occupied = 0;
  s->ooo->count--;
  ooo_recompute_wait_since(s->ooo);
  int rc = ppp_comp_decompress(s, slot->data, slot->len, out, cap, out_len);
  if (rc == PPP_COMP_OK)
    return 1;
  ppp_comp_clear_ooo(s);
  return (rc == PPP_COMP_ERR) ? PPP_COMP_ERR : PPP_COMP_NEED_RESET;
}
