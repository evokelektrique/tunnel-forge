#include "ppp_mp.h"

#include "util_endian.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

static size_t mp_proto_field_len(const uint8_t *inner_pkt, size_t inner_len) {
  if (inner_pkt == NULL || inner_len == 0u)
    return 0u;
  return (inner_pkt[0] & 0x01u) != 0u ? 1u : 2u;
}

static uint32_t mp_seq_mask(int short_seq) { return short_seq ? PPP_MP_SHORT_SEQ_MASK : PPP_MP_LONG_SEQ_MASK; }

static uint32_t mp_seq_diff(uint32_t a, uint32_t b, uint32_t mask) { return (a - b) & mask; }

static int mp_seq_lt(uint32_t a, uint32_t b, uint32_t mask) {
  uint32_t half = (mask + 1u) >> 1;
  uint32_t diff = mp_seq_diff(a, b, mask);
  return diff != 0u && diff >= half;
}

static void mp_drop_slots_before(ppp_mp_state_t *s, uint32_t seq, uint32_t mask) {
  if (s->rx_slots == NULL)
    return;
  for (size_t i = 0u; i < PPP_MP_MAX_RX_SLOTS; i++) {
    if (s->rx_slots[i].occupied && mp_seq_lt(s->rx_slots[i].seq, seq, mask))
      s->rx_slots[i].occupied = 0;
  }
}

static ppp_mp_rx_slot_t *mp_find_slot(ppp_mp_state_t *s, uint32_t seq) {
  if (s->rx_slots == NULL)
    return NULL;
  for (size_t i = 0u; i < PPP_MP_MAX_RX_SLOTS; i++) {
    if (s->rx_slots[i].occupied && s->rx_slots[i].seq == seq)
      return &s->rx_slots[i];
  }
  return NULL;
}

static ppp_mp_rx_slot_t *mp_alloc_slot(ppp_mp_state_t *s, uint32_t mask) {
  if (s->rx_slots == NULL)
    return NULL;
  for (size_t i = 0u; i < PPP_MP_MAX_RX_SLOTS; i++) {
    if (!s->rx_slots[i].occupied)
      return &s->rx_slots[i];
  }

  /* Evict oldest occupied slot when the bounded reorder window fills. */
  size_t oldest_idx = 0u;
  for (size_t i = 1u; i < PPP_MP_MAX_RX_SLOTS; i++) {
    if (mp_seq_lt(s->rx_slots[i].seq, s->rx_slots[oldest_idx].seq, mask))
      oldest_idx = i;
  }
  s->rx_slots[oldest_idx].occupied = 0;
  return &s->rx_slots[oldest_idx];
}

int ppp_mp_init(ppp_mp_state_t *s, int tx_enabled, int rx_enabled, int tx_short_seq, int rx_short_seq, uint16_t tx_mrru,
                uint16_t rx_mrru) {
  if (s == NULL)
    return -1;
  ppp_mp_free(s);

  s->tx_enabled = tx_enabled ? 1 : 0;
  s->rx_enabled = rx_enabled ? 1 : 0;
  s->tx_short_seq = tx_short_seq ? 1 : 0;
  s->rx_short_seq = rx_short_seq ? 1 : 0;
  s->tx_mrru = tx_mrru ? tx_mrru : PPP_MP_DEFAULT_MRRU;
  s->rx_mrru = rx_mrru ? rx_mrru : PPP_MP_DEFAULT_MRRU;

  if (s->rx_enabled) {
    s->rx_slots = (ppp_mp_rx_slot_t *)calloc(PPP_MP_MAX_RX_SLOTS, sizeof(ppp_mp_rx_slot_t));
    if (s->rx_slots == NULL) {
      ppp_mp_free(s);
      return -1;
    }
  }
  return 0;
}

void ppp_mp_free(ppp_mp_state_t *s) {
  if (s == NULL)
    return;
  if (s->rx_slots != NULL) {
    memset(s->rx_slots, 0, PPP_MP_MAX_RX_SLOTS * sizeof(ppp_mp_rx_slot_t));
    free(s->rx_slots);
  }
  memset(s, 0, sizeof(*s));
}

void ppp_mp_reset_rx(ppp_mp_state_t *s) {
  if (s == NULL)
    return;
  s->rx_seq_initialized = 0;
  s->rx_waiting_initial_begin = 0;
  s->rx_next_seq = 0u;
  s->rx_gap_since_ms = 0;
  if (s->rx_slots != NULL)
    memset(s->rx_slots, 0, PPP_MP_MAX_RX_SLOTS * sizeof(ppp_mp_rx_slot_t));
}

int ppp_mp_fragment_send(ppp_mp_state_t *s, const uint8_t *inner_pkt, size_t inner_len, size_t max_link_payload,
                         ppp_mp_emit_fn emit, void *ctx) {
  if (s == NULL || !s->tx_enabled || inner_pkt == NULL || inner_len == 0u || emit == NULL) {
    errno = EINVAL;
    return -1;
  }
  /* RFC 1990 MRRU bounds the reconstructed PPP Information field, excluding the 1- or 2-byte Protocol field. */
  size_t proto_len = mp_proto_field_len(inner_pkt, inner_len);
  if (s->tx_mrru > 0u && inner_len > (size_t)s->tx_mrru + proto_len) {
    errno = EMSGSIZE;
    return -1;
  }

  size_t hdr_len = s->tx_short_seq ? PPP_MP_SHORT_HDR_LEN : PPP_MP_LONG_HDR_LEN;
  if (max_link_payload <= hdr_len) {
    errno = EINVAL;
    return -1;
  }

  size_t max_frag_data = max_link_payload - hdr_len;
  if (max_frag_data > PPP_MP_MAX_FRAG_PAYLOAD)
    max_frag_data = PPP_MP_MAX_FRAG_PAYLOAD;

  uint32_t mask = mp_seq_mask(s->tx_short_seq);
  uint8_t frag_buf[PPP_MP_LONG_HDR_LEN + PPP_MP_MAX_FRAG_PAYLOAD];
  size_t offset = 0u;
  int sent_count = 0;

  while (offset < inner_len) {
    size_t chunk = inner_len - offset;
    if (chunk > max_frag_data)
      chunk = max_frag_data;

    uint8_t flags = 0u;
    if (offset == 0u)
      flags |= PPP_MP_FLAG_BEGIN;
    if (offset + chunk == inner_len)
      flags |= PPP_MP_FLAG_END;

    uint32_t seq = s->tx_seq & mask;
    if (s->tx_short_seq) {
      frag_buf[0] = (uint8_t)(flags | ((seq >> 8) & 0x0fu));
      frag_buf[1] = (uint8_t)(seq & 0xffu);
    } else {
      frag_buf[0] = flags;
      frag_buf[1] = (uint8_t)((seq >> 16) & 0xffu);
      frag_buf[2] = (uint8_t)((seq >> 8) & 0xffu);
      frag_buf[3] = (uint8_t)(seq & 0xffu);
    }

    memcpy(frag_buf + hdr_len, inner_pkt + offset, chunk);
    if (emit(ctx, frag_buf, hdr_len + chunk) != 0)
      return -1;

    s->tx_seq = (seq + 1u) & mask;
    offset += chunk;
    sent_count++;
  }

  return sent_count;
}

static int mp_try_emit_complete(ppp_mp_state_t *s, uint32_t mask, uint8_t *out, size_t cap, size_t *out_len) {
  if (!s->rx_seq_initialized || s->rx_slots == NULL)
    return 0;

  /* Advance past stale leading fragments until rx_next_seq is missing or starts with B. */
  for (size_t step = 0u; step < PPP_MP_MAX_RX_SLOTS; step++) {
    ppp_mp_rx_slot_t *head = mp_find_slot(s, s->rx_next_seq);
    if (head == NULL)
      return 0;
    if (head->flags & PPP_MP_FLAG_BEGIN)
      break;
    head->occupied = 0;
    s->rx_next_seq = (s->rx_next_seq + 1u) & mask;
  }

  uint32_t seq = s->rx_next_seq;
  size_t total = 0u;
  size_t count = 0u;
  size_t proto_len = 0u;
  int found_end = 0;

  while (count < PPP_MP_MAX_RX_SLOTS) {
    ppp_mp_rx_slot_t *slot = mp_find_slot(s, seq);
    if (slot == NULL)
      return 0;
    if (count > 0u && (slot->flags & PPP_MP_FLAG_BEGIN)) {
      /* Missing E on previous fragment; drop broken prefix and retry from this new B. */
      mp_drop_slots_before(s, seq, mask);
      s->rx_next_seq = seq;
      return mp_try_emit_complete(s, mask, out, cap, out_len);
    }
    if (count == 0u)
      proto_len = mp_proto_field_len(slot->data, slot->len);
    if (total + slot->len > cap || (s->rx_mrru > 0u && total + slot->len > (size_t)s->rx_mrru + proto_len)) {
      mp_drop_slots_before(s, (seq + 1u) & mask, mask);
      s->rx_next_seq = (seq + 1u) & mask;
      return -1;
    }
    memcpy(out + total, slot->data, slot->len);
    total += slot->len;
    count++;
    uint8_t flags = slot->flags;
    seq = (seq + 1u) & mask;
    if (flags & PPP_MP_FLAG_END) {
      found_end = 1;
      break;
    }
  }

  if (!found_end)
    return 0;

  mp_drop_slots_before(s, seq, mask);
  s->rx_next_seq = seq;
  *out_len = total;
  return 1;
}

static uint32_t mp_first_missing_seq(ppp_mp_state_t *s, uint32_t mask) {
  uint32_t seq = s->rx_next_seq;
  for (size_t i = 0u; i < PPP_MP_MAX_RX_SLOTS; i++) {
    if (mp_find_slot(s, seq) == NULL)
      return seq;
    seq = (seq + 1u) & mask;
  }
  return seq;
}

static int mp_skip_gap_and_emit(ppp_mp_state_t *s, uint32_t mask, uint8_t *out, size_t cap, size_t *out_len) {
  if (s == NULL || s->rx_slots == NULL)
    return 0;

  int has_next_slot = (mp_find_slot(s, s->rx_next_seq) != NULL) ? 1 : 0;
  int has_b = 0;
  uint32_t b_seq = 0u;
  int has_any = 0;
  uint32_t max_seq = s->rx_next_seq;

  for (size_t i = 0u; i < PPP_MP_MAX_RX_SLOTS; i++) {
    if (!s->rx_slots[i].occupied)
      continue;
    uint32_t sseq = s->rx_slots[i].seq;
    if (!has_any || mp_seq_lt(max_seq, sseq, mask)) {
      max_seq = sseq;
      has_any = 1;
    }
    if ((s->rx_slots[i].flags & PPP_MP_FLAG_BEGIN) && !(has_next_slot && sseq == s->rx_next_seq) &&
        (s->rx_waiting_initial_begin || !mp_seq_lt(sseq, s->rx_next_seq, mask))) {
      if (!has_b || mp_seq_lt(sseq, b_seq, mask)) {
        b_seq = sseq;
        has_b = 1;
      }
    }
  }

  s->rx_gap_since_ms = 0;
  if (has_b) {
    mp_drop_slots_before(s, b_seq, mask);
    s->rx_next_seq = b_seq;
    s->rx_waiting_initial_begin = 0;
    return mp_try_emit_complete(s, mask, out, cap, out_len);
  }
  if (has_any) {
    uint32_t next = (max_seq + 1u) & mask;
    mp_drop_slots_before(s, next, mask);
    s->rx_next_seq = next;
    s->rx_waiting_initial_begin = 0;
  }
  return 0;
}

int ppp_mp_reassemble(ppp_mp_state_t *s, const uint8_t *mp_payload, size_t mp_len, uint8_t *out, size_t cap,
                      size_t *out_len) {
  if (s == NULL || !s->rx_enabled || mp_payload == NULL || out == NULL || out_len == NULL)
    return -1;

  size_t hdr_len = s->rx_short_seq ? PPP_MP_SHORT_HDR_LEN : PPP_MP_LONG_HDR_LEN;
  if (mp_len <= hdr_len)
    return -1;

  uint8_t flags = (uint8_t)(mp_payload[0] & (PPP_MP_FLAG_BEGIN | PPP_MP_FLAG_END));
  uint32_t seq;
  if (s->rx_short_seq) {
    seq = ((uint32_t)(mp_payload[0] & 0x0fu) << 8) | (uint32_t)mp_payload[1];
  } else {
    seq = ((uint32_t)mp_payload[1] << 16) | ((uint32_t)mp_payload[2] << 8) | (uint32_t)mp_payload[3];
  }

  const uint8_t *frag_data = mp_payload + hdr_len;
  size_t frag_len = mp_len - hdr_len;
  if (frag_len > PPP_MP_MAX_FRAG_PAYLOAD)
    return -1;

  uint32_t mask = mp_seq_mask(s->rx_short_seq);

  /* Fast path: complete unfragmented packet arriving strictly in order. */
  if (!s->rx_seq_initialized) {
    s->rx_seq_initialized = 1;
    if (flags & PPP_MP_FLAG_BEGIN) {
      s->rx_waiting_initial_begin = 0;
      s->rx_next_seq = seq;
    } else {
      s->rx_waiting_initial_begin = 1;
      s->rx_next_seq = (seq - (PPP_MP_MAX_RX_SLOTS / 2u)) & mask;
    }
  } else if (s->rx_waiting_initial_begin && (flags & PPP_MP_FLAG_BEGIN) && !mp_seq_lt(seq, s->rx_next_seq, mask)) {
    s->rx_waiting_initial_begin = 0;
    s->rx_next_seq = seq;
    mp_drop_slots_before(s, seq, mask);
  }

  if (seq == s->rx_next_seq && (flags & PPP_MP_FLAG_BEGIN) && (flags & PPP_MP_FLAG_END) &&
      mp_find_slot(s, seq) == NULL) {
    size_t proto_len = mp_proto_field_len(frag_data, frag_len);
    if (frag_len > cap || (s->rx_mrru > 0u && frag_len > (size_t)s->rx_mrru + proto_len))
      return -1;
    memcpy(out, frag_data, frag_len);
    *out_len = frag_len;
    s->rx_next_seq = (seq + 1u) & mask;
    return 1;
  }

  /* Ignore already-passed sequences beyond a small reorder lag. */
  if (mp_seq_lt(seq, s->rx_next_seq, mask))
    return 0;

  /* Large forward jump indicates lost fragments; resync window around recent sequence. */
  uint32_t ahead = mp_seq_diff(seq, s->rx_next_seq, mask);
  if (ahead >= PPP_MP_MAX_RX_SLOTS * 2u) {
    uint32_t keep_from = (seq - PPP_MP_MAX_RX_SLOTS + 1u) & mask;
    mp_drop_slots_before(s, keep_from, mask);
    s->rx_next_seq = keep_from;
  }

  ppp_mp_rx_slot_t *slot = mp_find_slot(s, seq);
  if (slot == NULL) {
    uint32_t old_next = s->rx_next_seq;
    slot = mp_alloc_slot(s, mask);
    if (slot == NULL)
      return -1;
    /* Advance rx_next_seq past evicted gaps if needed so assembly never stalls forever. */
    if (ahead >= PPP_MP_MAX_RX_SLOTS) {
      uint32_t min_seq = seq;
      for (size_t i = 0u; i < PPP_MP_MAX_RX_SLOTS; i++) {
        if (s->rx_slots[i].occupied && mp_seq_lt(s->rx_slots[i].seq, min_seq, mask))
          min_seq = s->rx_slots[i].seq;
      }
      if (!mp_seq_lt(min_seq, old_next, mask))
        s->rx_next_seq = min_seq;
    }
  }

  slot->occupied = 1;
  slot->seq = seq;
  slot->flags = flags;
  slot->len = (uint16_t)frag_len;
  memcpy(slot->data, frag_data, frag_len);

  int res = mp_try_emit_complete(s, mask, out, cap, out_len);
  if (res != 0) {
    if (!ppp_mp_has_pending_rx(s))
      s->rx_gap_since_ms = 0;
    return res;
  }

  /* Flush after a small reorder window once ahead fragments accumulate past the first missing seq. */
  if (!s->rx_waiting_initial_begin) {
    uint32_t missing_seq = mp_first_missing_seq(s, mask);
    if (!mp_seq_lt(seq, missing_seq, mask) && mp_seq_diff(seq, missing_seq, mask) >= PPP_MP_REORDER_GAP_FLUSH) {
      res = mp_skip_gap_and_emit(s, mask, out, cap, out_len);
      if (res != 0 && !ppp_mp_has_pending_rx(s))
        s->rx_gap_since_ms = 0;
      return res;
    }
  }

  return 0;
}

int ppp_mp_drain(ppp_mp_state_t *s, uint8_t *out, size_t cap, size_t *out_len) {
  if (s == NULL || !s->rx_enabled || out == NULL || out_len == NULL)
    return -1;
  uint32_t mask = mp_seq_mask(s->rx_short_seq);
  int res = mp_try_emit_complete(s, mask, out, cap, out_len);
  if (!ppp_mp_has_pending_rx(s))
    s->rx_gap_since_ms = 0;
  return res;
}

int ppp_mp_has_pending_rx(const ppp_mp_state_t *s) {
  if (s == NULL || !s->rx_enabled || !s->rx_seq_initialized || s->rx_slots == NULL)
    return 0;
  for (size_t i = 0u; i < PPP_MP_MAX_RX_SLOTS; i++) {
    if (s->rx_slots[i].occupied)
      return 1;
  }
  return 0;
}

int ppp_mp_flush_expired(ppp_mp_state_t *s, int64_t now_ms, int64_t timeout_ms, uint8_t *out, size_t cap,
                         size_t *out_len) {
  if (s == NULL || !s->rx_enabled || out == NULL || out_len == NULL)
    return -1;
  if (!ppp_mp_has_pending_rx(s)) {
    s->rx_gap_since_ms = 0;
    return 0;
  }
  if (s->rx_gap_since_ms <= 0) {
    s->rx_gap_since_ms = now_ms;
    return 0;
  }
  if (now_ms - s->rx_gap_since_ms < timeout_ms)
    return 0;
  uint32_t mask = mp_seq_mask(s->rx_short_seq);
  int res = mp_skip_gap_and_emit(s, mask, out, cap, out_len);
  if (!ppp_mp_has_pending_rx(s))
    s->rx_gap_since_ms = 0;
  return res;
}
