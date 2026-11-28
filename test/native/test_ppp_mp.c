#include "ppp_mp.h"

#include <assert.h>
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

    /* Reject payload exceeding tx_mrru cleanly. */
    uint8_t big[601];
    memset(big, 0x11, sizeof(big));
    cap.count = 0u;
    assert(ppp_mp_fragment_send(&tx, big, sizeof(big), 200u, mp_mock_emit, &cap) == -1);

    ppp_mp_free(&tx);
    ppp_mp_free(&rx);
  }

  return 0;
}
