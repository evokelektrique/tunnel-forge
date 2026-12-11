#include "ppp_mp.h"

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>

typedef struct {
  uint8_t frags[16][PPP_MP_LONG_HDR_LEN + PPP_MP_MAX_FRAG_PAYLOAD];
  size_t lens[16];
  size_t count;
} mp_mock_tx_t;

static int mp_mock_emit(void *ctx, const uint8_t *mp_payload, size_t mp_payload_len) {
  mp_mock_tx_t *m = (mp_mock_tx_t *)ctx;
  if (m->count >= 16u || mp_payload_len > sizeof(m->frags[0]))
    return -1;
  memcpy(m->frags[m->count], mp_payload, mp_payload_len);
  m->lens[m->count] = mp_payload_len;
  m->count++;
  return 0;
}

int main(void) {
  /* 1. Short sequence (12-bit, 2-byte header): multi-fragment TX and in-order RX reassembly. */
  {
    ppp_mp_state_t tx, rx;
    memset(&tx, 0, sizeof(tx));
    memset(&rx, 0, sizeof(rx));
    assert(ppp_mp_init(&tx, 1, 0, 1, 0, 1500u, 1500u) == 0);
    assert(ppp_mp_init(&rx, 0, 1, 0, 1, 1500u, 1500u) == 0);

    uint8_t inner[100];
    inner[0] = 0x00u;
    inner[1] = 0x21u;
    for (size_t i = 2u; i < sizeof(inner); i++)
      inner[i] = (uint8_t)(i & 0xffu);

    mp_mock_tx_t cap = {0};
    /* max_link_payload=34 with 2B short MP hdr => 32B per fragment => 4 fragments (32+32+32+4). */
    assert(ppp_mp_fragment_send(&tx, inner, sizeof(inner), 34u, mp_mock_emit, &cap) == 4);
    assert(cap.count == 4u);
    assert((cap.frags[0][0] & (PPP_MP_FLAG_BEGIN | PPP_MP_FLAG_END)) == PPP_MP_FLAG_BEGIN);
    assert((cap.frags[1][0] & (PPP_MP_FLAG_BEGIN | PPP_MP_FLAG_END)) == 0u);
    assert((cap.frags[3][0] & (PPP_MP_FLAG_BEGIN | PPP_MP_FLAG_END)) == PPP_MP_FLAG_END);

    uint8_t out[256];
    size_t out_len = 0u;
    assert(ppp_mp_reassemble(&rx, cap.frags[0], cap.lens[0], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_reassemble(&rx, cap.frags[1], cap.lens[1], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_reassemble(&rx, cap.frags[2], cap.lens[2], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_reassemble(&rx, cap.frags[3], cap.lens[3], out, sizeof(out), &out_len) == 1);
    assert(out_len == sizeof(inner) && memcmp(out, inner, sizeof(inner)) == 0);

    ppp_mp_free(&tx);
    ppp_mp_free(&rx);
  }

  /* 2. Long sequence (24-bit, 4-byte header): out-of-order reassembly & single-fragment B|E fast path. */
  {
    ppp_mp_state_t tx, rx;
    memset(&tx, 0, sizeof(tx));
    memset(&rx, 0, sizeof(rx));
    assert(ppp_mp_init(&tx, 1, 0, 0, 0, 1500u, 1500u) == 0);
    assert(ppp_mp_init(&rx, 0, 1, 0, 0, 1500u, 1500u) == 0);

    uint8_t pkt[90];
    for (size_t i = 0u; i < sizeof(pkt); i++)
      pkt[i] = (uint8_t)(0xa0u + i);

    mp_mock_tx_t cap = {0};
    assert(ppp_mp_fragment_send(&tx, pkt, sizeof(pkt), 34u, mp_mock_emit, &cap) == 3);

    uint8_t out[256];
    size_t out_len = 0u;
    /* Deliver fragment 1 before fragment 0. */
    assert(ppp_mp_reassemble(&rx, cap.frags[1], cap.lens[1], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_reassemble(&rx, cap.frags[2], cap.lens[2], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_reassemble(&rx, cap.frags[0], cap.lens[0], out, sizeof(out), &out_len) == 1);
    assert(out_len == sizeof(pkt) && memcmp(out, pkt, sizeof(pkt)) == 0);

    /* Next packet unfragmented fast path (B|E). */
    cap.count = 0u;
    assert(ppp_mp_fragment_send(&tx, pkt, 40u, 200u, mp_mock_emit, &cap) == 1);
    assert((cap.frags[0][0] & (PPP_MP_FLAG_BEGIN | PPP_MP_FLAG_END)) == (PPP_MP_FLAG_BEGIN | PPP_MP_FLAG_END));
    assert(ppp_mp_reassemble(&rx, cap.frags[0], cap.lens[0], out, sizeof(out), &out_len) == 1);
    assert(out_len == 40u && memcmp(out, pkt, 40u) == 0);

    ppp_mp_free(&tx);
    ppp_mp_free(&rx);
  }

  /* 3. MRRU overflow rejection and sequence wraparound across 12-bit boundary (4094..1). */
  {
    ppp_mp_state_t tx, rx;
    memset(&tx, 0, sizeof(tx));
    memset(&rx, 0, sizeof(rx));
    assert(ppp_mp_init(&tx, 1, 0, 1, 0, 600u, 600u) == 0);
    assert(ppp_mp_init(&rx, 0, 1, 0, 1, 600u, 600u) == 0);

    tx.tx_seq = 4094u;
    rx.rx_seq_initialized = 1;
    rx.rx_next_seq = 4094u;

    uint8_t small[64];
    memset(small, 0x77, sizeof(small));
    mp_mock_tx_t cap = {0};
    assert(ppp_mp_fragment_send(&tx, small, sizeof(small), 22u, mp_mock_emit, &cap) == 4);
    assert(tx.tx_seq == 2u);

    uint8_t out[650];
    size_t out_len = 0u;
    assert(ppp_mp_reassemble(&rx, cap.frags[0], cap.lens[0], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_reassemble(&rx, cap.frags[1], cap.lens[1], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_reassemble(&rx, cap.frags[2], cap.lens[2], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_reassemble(&rx, cap.frags[3], cap.lens[3], out, sizeof(out), &out_len) == 1);
    assert(out_len == sizeof(small) && memcmp(out, small, sizeof(small)) == 0);

    /* RFC 1990 MRRU bounds the PPP Information field, excluding the 1- or 2-byte Protocol field. */
    uint8_t exact_2b[602];
    exact_2b[0] = 0x00u;
    exact_2b[1] = 0x21u;
    memset(exact_2b + 2u, 0x22, 600u);
    cap.count = 0u;
    assert(ppp_mp_fragment_send(&tx, exact_2b, sizeof(exact_2b), 604u, mp_mock_emit, &cap) == 1);
    assert(cap.count == 1u);
    assert(ppp_mp_reassemble(&rx, cap.frags[0], cap.lens[0], out, sizeof(out), &out_len) == 1);
    assert(out_len == sizeof(exact_2b) && memcmp(out, exact_2b, sizeof(exact_2b)) == 0);

    /* Multi-fragment full-MRRU bundle with 2-byte protocol must also reassemble cleanly. */
    cap.count = 0u;
    assert(ppp_mp_fragment_send(&tx, exact_2b, sizeof(exact_2b), 202u, mp_mock_emit, &cap) == 4);
    assert(ppp_mp_reassemble(&rx, cap.frags[0], cap.lens[0], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_reassemble(&rx, cap.frags[1], cap.lens[1], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_reassemble(&rx, cap.frags[2], cap.lens[2], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_reassemble(&rx, cap.frags[3], cap.lens[3], out, sizeof(out), &out_len) == 1);
    assert(out_len == sizeof(exact_2b) && memcmp(out, exact_2b, sizeof(exact_2b)) == 0);

    /* 1-byte compressed protocol (odd first byte) allows mrru + 1 bytes total. */
    uint8_t exact_1b[601];
    exact_1b[0] = 0x21u;
    memset(exact_1b + 1u, 0x33, 600u);
    cap.count = 0u;
    assert(ppp_mp_fragment_send(&tx, exact_1b, sizeof(exact_1b), 604u, mp_mock_emit, &cap) == 1);
    assert(ppp_mp_reassemble(&rx, cap.frags[0], cap.lens[0], out, sizeof(out), &out_len) == 1);
    assert(out_len == sizeof(exact_1b) && memcmp(out, exact_1b, sizeof(exact_1b)) == 0);

    /* Reject payloads exceeding tx_mrru + proto_len with EMSGSIZE. */
    uint8_t big_2b[603];
    big_2b[0] = 0x00u;
    big_2b[1] = 0x21u;
    memset(big_2b + 2u, 0x11, 601u);
    cap.count = 0u;
    errno = 0;
    assert(ppp_mp_fragment_send(&tx, big_2b, sizeof(big_2b), 200u, mp_mock_emit, &cap) == -1);
    assert(errno == EMSGSIZE);

    uint8_t big_1b[602];
    big_1b[0] = 0x21u;
    memset(big_1b + 1u, 0x11, 601u);
    cap.count = 0u;
    errno = 0;
    assert(ppp_mp_fragment_send(&tx, big_1b, sizeof(big_1b), 200u, mp_mock_emit, &cap) == -1);
    assert(errno == EMSGSIZE);

    ppp_mp_free(&tx);
    ppp_mp_free(&rx);
  }

  /* 4. 1-packet loss followed by 4 packets flushes at ahead==4 without evicting seq+1, and drains in order. */
  {
    ppp_mp_state_t tx, rx;
    memset(&tx, 0, sizeof(tx));
    memset(&rx, 0, sizeof(rx));
    assert(ppp_mp_init(&tx, 1, 0, 0, 0, 1400u, 1400u) == 0);
    assert(ppp_mp_init(&rx, 0, 1, 0, 0, 1400u, 1400u) == 0);

    uint8_t pkts[5][24];
    mp_mock_tx_t caps[5];
    for (uint8_t k = 0u; k < 5u; k++) {
      pkts[k][0] = 0x00u;
      pkts[k][1] = 0x21u;
      memset(pkts[k] + 2u, (int)(0x30u + k), sizeof(pkts[k]) - 2u);
      caps[k].count = 0u;
      assert(ppp_mp_fragment_send(&tx, pkts[k], sizeof(pkts[k]), 200u, mp_mock_emit, &caps[k]) == 1);
    }

    uint8_t out[128];
    size_t out_len = 0u;
    rx.rx_seq_initialized = 1;
    rx.rx_next_seq = 0u;
    assert(ppp_mp_reassemble(&rx, caps[1].frags[0], caps[1].lens[0], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_reassemble(&rx, caps[2].frags[0], caps[2].lens[0], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_reassemble(&rx, caps[3].frags[0], caps[3].lens[0], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_has_pending_rx(&rx) == 1);
    /* Packet 4 (diff=4 from missing 0) triggers gap flush -> emits packet 1 immediately, leaving 2..4 queued. */
    assert(ppp_mp_reassemble(&rx, caps[4].frags[0], caps[4].lens[0], out, sizeof(out), &out_len) == 1);
    assert(out_len == sizeof(pkts[1]) && memcmp(out, pkts[1], sizeof(pkts[1])) == 0);

    for (uint8_t k = 2u; k <= 4u; k++) {
      assert(ppp_mp_drain(&rx, out, sizeof(out), &out_len) == 1);
      assert(out_len == sizeof(pkts[k]) && memcmp(out, pkts[k], sizeof(pkts[k])) == 0);
    }
    assert(ppp_mp_drain(&rx, out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_has_pending_rx(&rx) == 0);

    /* 5. Low-rate 1-packet loss (only seq 6 arrives when seq 5 missing) flushes via PPP_MP_GAP_TIMEOUT_MS. */
    uint8_t p6[24];
    p6[0] = 0x00u;
    p6[1] = 0x21u;
    memset(p6 + 2u, 0x66, sizeof(p6) - 2u);
    mp_mock_tx_t c6 = {0};
    assert(ppp_mp_fragment_send(&tx, p6, sizeof(p6), 200u, mp_mock_emit, &c6) == 1); /* seq 5 (drop) */
    c6.count = 0u;
    assert(ppp_mp_fragment_send(&tx, p6, sizeof(p6), 200u, mp_mock_emit, &c6) == 1); /* seq 6 */
    assert(ppp_mp_reassemble(&rx, c6.frags[0], c6.lens[0], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_has_pending_rx(&rx) == 1);
    assert(ppp_mp_flush_expired(&rx, 1000LL, PPP_MP_GAP_TIMEOUT_MS, out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_flush_expired(&rx, 1049LL, PPP_MP_GAP_TIMEOUT_MS, out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_flush_expired(&rx, 1050LL, PPP_MP_GAP_TIMEOUT_MS, out, sizeof(out), &out_len) == 1);
    assert(out_len == sizeof(p6) && memcmp(out, p6, sizeof(p6)) == 0);
    assert(ppp_mp_has_pending_rx(&rx) == 0);

    /* 6. Out-of-order swap (seq 8 before seq 7) emits seq 7 then drains seq 8 cleanly. */
    uint8_t p7[24], p8[24];
    p7[0] = 0x00u;
    p7[1] = 0x21u;
    memset(p7 + 2u, 0x77, sizeof(p7) - 2u);
    memcpy(p8, p7, sizeof(p8));
    memset(p8 + 2u, 0x88, sizeof(p8) - 2u);
    mp_mock_tx_t c78 = {0};
    assert(ppp_mp_fragment_send(&tx, p7, sizeof(p7), 200u, mp_mock_emit, &c78) == 1); /* seq 7 */
    assert(ppp_mp_fragment_send(&tx, p8, sizeof(p8), 200u, mp_mock_emit, &c78) == 1); /* seq 8 */
    assert(ppp_mp_reassemble(&rx, c78.frags[1], c78.lens[1], out, sizeof(out), &out_len) == 0);
    assert(ppp_mp_reassemble(&rx, c78.frags[0], c78.lens[0], out, sizeof(out), &out_len) == 1);
    assert(out_len == sizeof(p7) && memcmp(out, p7, sizeof(p7)) == 0);
    assert(ppp_mp_drain(&rx, out, sizeof(out), &out_len) == 1);
    assert(out_len == sizeof(p8) && memcmp(out, p8, sizeof(p8)) == 0);
    assert(ppp_mp_has_pending_rx(&rx) == 0);

    ppp_mp_free(&tx);
    ppp_mp_free(&rx);
  }

  return 0;
}
