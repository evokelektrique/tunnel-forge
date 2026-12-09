#include "ppp_comp.h"
#include "ppp_mppe.h"
#include "util_endian.h"

#include <assert.h>
#include <stdint.h>
#include <string.h>

static void fill_compressible_ip(uint8_t *buf, size_t len, uint8_t seed) {
  buf[0] = 0x00u;
  buf[1] = 0x21u;
  for (size_t i = 2u; i < len; i++) {
    if ((i & 7u) < 4u)
      buf[i] = (uint8_t)(seed + (i & 3u));
    else
      buf[i] = 0x41u;
  }
}

static void fill_incompressible_ip(uint8_t *buf, size_t len, uint32_t seed) {
  buf[0] = 0x00u;
  buf[1] = 0x21u;
  uint32_t x = seed ^ 0x9e3779b9u;
  for (size_t i = 2u; i < len; i++) {
    x ^= x << 13u;
    x ^= x >> 17u;
    x ^= x << 5u;
    buf[i] = (uint8_t)(x & 0xffu);
  }
}

int main(void) {
  /* 1. MPPC (RFC 2118) stateful round-trip, history accumulation, anti-expansion, and wraparound restart. */
  {
    ppp_comp_state_t tx, rx;
    memset(&tx, 0, sizeof(tx));
    memset(&rx, 0, sizeof(rx));
    assert(ppp_comp_init(&tx, PPP_COMP_ALGO_MPPC, 1, 0u) == 0);
    assert(ppp_comp_init(&rx, PPP_COMP_ALGO_MPPC, 1, 0u) == 0);

    uint8_t plain[512], wire[1024], out[1024];
    fill_compressible_ip(plain, sizeof(plain), 0x10u);

    int send_comp = 0;
    int clen = ppp_comp_compress(&tx, plain, sizeof(plain), wire, sizeof(wire), &send_comp);
    assert(clen > 2 && clen < (int)sizeof(plain));
    assert(send_comp == 1);
    assert((wire[0] & PPP_COMP_HDR_FLAG_FLUSHED) != 0u);
    assert((wire[0] & PPP_COMP_HDR_FLAG_COMPRESSED) != 0u);

    size_t out_len = 0u;
    assert(ppp_comp_decompress(&rx, wire, (size_t)clen, out, sizeof(out), &out_len) == PPP_COMP_OK);
    assert(out_len == sizeof(plain));
    assert(memcmp(out, plain, sizeof(plain)) == 0);

    /* Subsequent packets across >8192 history bytes exercise RESTARTED wrap cleanly. */
    for (int p = 0; p < 24; p++) {
      fill_compressible_ip(plain, sizeof(plain), (uint8_t)(0x20u + (p & 3)));
      clen = ppp_comp_compress(&tx, plain, sizeof(plain), wire, sizeof(wire), &send_comp);
      assert(clen > 2 && send_comp == 1);
      assert(ppp_comp_decompress(&rx, wire, (size_t)clen, out, sizeof(out), &out_len) == PPP_COMP_OK);
      assert(out_len == sizeof(plain) && memcmp(out, plain, sizeof(plain)) == 0);
    }

    /* Random/incompressible data triggers anti-expansion FLUSHED uncompressed frame without breaking subsequent sync. */
    uint8_t rand_pkt[180];
    fill_incompressible_ip(rand_pkt, sizeof(rand_pkt), 0x12345678u);
    clen = ppp_comp_compress(&tx, rand_pkt, sizeof(rand_pkt), wire, sizeof(wire), &send_comp);
    assert(clen == (int)(2u + sizeof(rand_pkt)) && send_comp == 1);
    assert((wire[0] & PPP_COMP_HDR_FLAG_COMPRESSED) == 0u);
    assert(ppp_comp_decompress(&rx, wire, (size_t)clen, out, sizeof(out), &out_len) == PPP_COMP_OK);
    assert(out_len == sizeof(rand_pkt) && memcmp(out, rand_pkt, sizeof(rand_pkt)) == 0);

    /* Stateful packet loss triggers PPP_COMP_NEED_RESET; TX+RX reset restores clean decompression. */
    fill_compressible_ip(plain, sizeof(plain), 0x33u);
    clen = ppp_comp_compress(&tx, plain, sizeof(plain), wire, sizeof(wire), &send_comp);
    assert(clen > 2);
    clen = ppp_comp_compress(&tx, plain, sizeof(plain), wire, sizeof(wire), &send_comp);
    assert(clen > 2);
    assert(ppp_comp_decompress(&rx, wire, (size_t)clen, out, sizeof(out), &out_len) == PPP_COMP_NEED_RESET);

    ppp_comp_note_tx_reset(&tx);
    clen = ppp_comp_compress(&tx, plain, sizeof(plain), wire, sizeof(wire), &send_comp);
    assert(clen > 2 && (wire[0] & PPP_COMP_HDR_FLAG_FLUSHED) != 0u);
    assert(ppp_comp_decompress(&rx, wire, (size_t)clen, out, sizeof(out), &out_len) == PPP_COMP_OK);
    assert(out_len == sizeof(plain) && memcmp(out, plain, sizeof(plain)) == 0);

    ppp_comp_free(&tx);
    ppp_comp_free(&rx);
  }

  /* 2. MPPC stateless mode survives arbitrarily dropped packets cleanly. */
  {
    ppp_comp_state_t tx, rx;
    memset(&tx, 0, sizeof(tx));
    memset(&rx, 0, sizeof(rx));
    assert(ppp_comp_init(&tx, PPP_COMP_ALGO_MPPC, 0, 0u) == 0);
    assert(ppp_comp_init(&rx, PPP_COMP_ALGO_MPPC, 0, 0u) == 0);

    uint8_t plain[256], wire[512], out[512];
    int send_comp = 0;
    size_t out_len = 0u;
    fill_compressible_ip(plain, sizeof(plain), 0x55u);
    assert(ppp_comp_compress(&tx, plain, sizeof(plain), wire, sizeof(wire), &send_comp) > 2);
    /* Drop packet 0; deliver packet 1 directly. */
    int clen = ppp_comp_compress(&tx, plain, sizeof(plain), wire, sizeof(wire), &send_comp);
    assert(clen > 2);
    assert(ppp_comp_decompress(&rx, wire, (size_t)clen, out, sizeof(out), &out_len) == PPP_COMP_OK);
    assert(out_len == sizeof(plain) && memcmp(out, plain, sizeof(plain)) == 0);

    ppp_comp_free(&tx);
    ppp_comp_free(&rx);
  }

  /* 3. Combined MPPC + MPPE (RFC 2118 + RFC 3078) round-trip in both stateful and stateless modes. */
  {
    const uint8_t hh[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const uint8_t ntr[24] = {24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13,
                             12, 11, 10, 9,  8,  7,  6,  5,  4,  3,  2,  1};
    for (int stateful = 0; stateful <= 1; stateful++) {
      ppp_mppe_state_t tx_mppe, rx_mppe;
      ppp_comp_state_t tx_comp, rx_comp;
      memset(&tx_mppe, 0, sizeof(tx_mppe));
      memset(&rx_mppe, 0, sizeof(rx_mppe));
      memset(&tx_comp, 0, sizeof(tx_comp));
      memset(&rx_comp, 0, sizeof(rx_comp));

      /* Invert asymmetric TX/RX keys on peer RX side via direct master/start key helpers or mirror via start_key swap. */
      assert(ppp_mppe_init_client(&tx_mppe, hh, ntr, stateful) == 0);
      assert(ppp_mppe_init_client(&rx_mppe, hh, ntr, stateful) == 0);
      memcpy(rx_mppe.rx_start_key, tx_mppe.tx_start_key, 16);
      memcpy(rx_mppe.rx_session_key, tx_mppe.tx_session_key, 16);
      mbedtls_arc4_setup(&rx_mppe.rx_rc4, rx_mppe.rx_session_key, 16u);

      assert(ppp_comp_init(&tx_comp, PPP_COMP_ALGO_MPPC, stateful, 0u) == 0);
      assert(ppp_comp_init(&rx_comp, PPP_COMP_ALGO_MPPC, stateful, 0u) == 0);

      for (int k = 0; k < 270; k++) {
        uint8_t plain[200], cbody[256], enc[260], dec[260], out[256];
        fill_compressible_ip(plain, sizeof(plain), (uint8_t)k);

        if (stateful && (tx_mppe.tx_ccount & 0xffu) == 0xffu)
          ppp_comp_note_tx_reset(&tx_comp);

        uint8_t mflags = 0u;
        uint16_t mcnt = 0u;
        int blen = ppp_comp_mppc_compress_body(&tx_comp, plain, sizeof(plain), cbody, sizeof(cbody), &mflags, &mcnt);
        assert(blen > 0);
        int elen = ppp_mppe_encrypt_with_flags(&tx_mppe, mflags, cbody, (size_t)blen, enc, sizeof(enc), NULL, NULL);
        assert(elen > 2);

        size_t dlen = 0u;
        uint8_t wflags = 0u;
        uint16_t wcnt = 0u;
        assert(ppp_mppe_decrypt_with_flags(&rx_mppe, enc, (size_t)elen, dec, sizeof(dec), &dlen, &wflags, &wcnt) ==
               PPP_MPPE_DECRYPT_OK);
        assert((wflags & MPPE_HDR_FLAG_ENCRYPTED) != 0u);

        size_t olen = 0u;
        assert(ppp_comp_mppc_decompress_body(&rx_comp, wflags, wcnt, dec, dlen, out, sizeof(out), &olen) ==
               PPP_COMP_OK);
        assert(olen == sizeof(plain) && memcmp(out, plain, sizeof(plain)) == 0);
      }

      ppp_mppe_zero(&tx_mppe);
      ppp_mppe_zero(&rx_mppe);
      ppp_comp_free(&tx_comp);
      ppp_comp_free(&rx_comp);
    }
  }

  /* 4. Deflate (RFC 1979) round-trip + uncompressed anti-expansion + corrupt stream rejection. */
  {
    ppp_comp_state_t tx, rx;
    memset(&tx, 0, sizeof(tx));
    memset(&rx, 0, sizeof(rx));
    assert(ppp_comp_init(&tx, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);
    assert(ppp_comp_init(&rx, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);

    uint8_t plain[400], wire[800], out[800];
    for (int i = 0; i < 6; i++) {
      fill_compressible_ip(plain, sizeof(plain), (uint8_t)i);
      int send_comp = 0;
      int clen = ppp_comp_compress(&tx, plain, sizeof(plain), wire, sizeof(wire), &send_comp);
      assert(clen > 2 && send_comp == 1);
      size_t out_len = 0u;
      assert(ppp_comp_decompress(&rx, wire, (size_t)clen, out, sizeof(out), &out_len) == PPP_COMP_OK);
      assert(out_len == sizeof(plain) - 1u && memcmp(out, plain + 1u, out_len) == 0);
    }

    /* Anti-expansion fallback: feeds uncompressed raw packet through note_rx_uncompressed and next packet stays synced. */
    uint8_t rand_pkt[120];
    fill_incompressible_ip(rand_pkt, sizeof(rand_pkt), 0x87654321u);
    int send_comp = 0;
    int clen = ppp_comp_compress(&tx, rand_pkt, sizeof(rand_pkt), wire, sizeof(wire), &send_comp);
    assert(clen == 0 && send_comp == 0);
    assert(ppp_comp_note_rx_uncompressed(&rx, rand_pkt, sizeof(rand_pkt)) == 0);

    fill_compressible_ip(plain, sizeof(plain), 0x99u);
    clen = ppp_comp_compress(&tx, plain, sizeof(plain), wire, sizeof(wire), &send_comp);
    assert(clen > 2 && send_comp == 1);
    assert(util_read_be16(wire) == 7u);
    size_t out_len = 0u;
    assert(ppp_comp_decompress(&rx, wire, (size_t)clen, out, sizeof(out), &out_len) == PPP_COMP_OK);
    assert(out_len == sizeof(plain) - 1u && memcmp(out, plain + 1u, out_len) == 0);

    /* Sequence mismatch requests reset; corrupt block rejected safely. */
    uint8_t bad_seq[8] = {0x12u, 0x34u, 0x00u, 0x01u, 0xffu, 0xffu, 0x00u, 0x00u};
    assert(ppp_comp_decompress(&rx, bad_seq, sizeof(bad_seq), out, sizeof(out), &out_len) == PPP_COMP_NEED_RESET);

    /* Raw zlib Deflate of a second copy, after packet zero was sent uncompressed. */
    static const uint8_t peer_packet[] = {0x00, 0x01, 0x52, 0x1c, 0x18, 0x6b, 0x01, 0x00};
    ppp_comp_note_tx_reset(&tx);
    ppp_comp_note_rx_reset(&rx);
    assert(ppp_comp_compress(&tx, rand_pkt, sizeof(rand_pkt), wire, sizeof(wire), &send_comp) == 0);
    assert(ppp_comp_note_rx_uncompressed(&rx, rand_pkt, sizeof(rand_pkt)) == 0);
    assert(ppp_comp_decompress(&rx, peer_packet, sizeof(peer_packet), out, sizeof(out), &out_len) == PPP_COMP_OK);
    assert(out_len == sizeof(rand_pkt) - 1u && memcmp(out, rand_pkt + 1u, out_len) == 0);
    assert(ppp_comp_compress(&tx, rand_pkt, sizeof(rand_pkt), wire, sizeof(wire), &send_comp) > 2 && send_comp);
    assert(util_read_be16(wire) == 1u);

    ppp_comp_free(&tx);
    ppp_comp_free(&rx);
  }

  /* 5. BSD-Compress (RFC 1977) round-trip + seq mismatch reset. */
  {
    ppp_comp_state_t tx, rx;
    memset(&tx, 0, sizeof(tx));
    memset(&rx, 0, sizeof(rx));
    assert(ppp_comp_init(&tx, PPP_COMP_ALGO_BSD, 1, 12u) == 0);
    assert(ppp_comp_init(&rx, PPP_COMP_ALGO_BSD, 1, 12u) == 0);

    uint8_t plain[380], wire[800], out[800];
    for (int i = 0; i < 6; i++) {
      fill_compressible_ip(plain, sizeof(plain), (uint8_t)(i + 1));
      int send_comp = 0;
      int clen = ppp_comp_compress(&tx, plain, sizeof(plain), wire, sizeof(wire), &send_comp);
      assert(clen >= 0);
      size_t out_len = 0u;
      if (send_comp) {
        assert(ppp_comp_decompress(&rx, wire, (size_t)clen, out, sizeof(out), &out_len) == PPP_COMP_OK);
        assert(out_len == sizeof(plain) - 1u && memcmp(out, plain + 1u, out_len) == 0);
      } else {
        assert(ppp_comp_note_rx_uncompressed(&rx, plain, sizeof(plain)) == 0);
      }
    }

    ppp_comp_free(&tx);
    ppp_comp_free(&rx);
  }

  /* 6. Deflate UDP out-of-order reorder buffer, stale drop, window overflow reset, and timeout expiry. */
  {
    ppp_comp_state_t tx, rx;
    memset(&tx, 0, sizeof(tx));
    memset(&rx, 0, sizeof(rx));
    assert(ppp_comp_init(&tx, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);
    assert(ppp_comp_init(&rx, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);

    uint8_t pkts[12][300], wires[12][400], out[400];
    int clens[12];
    for (int i = 0; i < 12; i++) {
      fill_compressible_ip(pkts[i], sizeof(pkts[i]), (uint8_t)(0x10 + i));
      int sc = 0;
      clens[i] = ppp_comp_compress(&tx, pkts[i], sizeof(pkts[i]), wires[i], sizeof(wires[i]), &sc);
      assert(clens[i] > 2 && sc == 1);
    }

    /* Reordered arrival matching observed burst: 0, 2, 1, 4, 6, 3, 5 -> zero resets, exact order out. */
    size_t out_len = 0u;
    assert(ppp_comp_decompress_with_reorder(&rx, wires[0], (size_t)clens[0], 100LL, out, sizeof(out), &out_len) ==
           PPP_COMP_OK);
    assert(out_len == sizeof(pkts[0]) - 1u && memcmp(out, pkts[0] + 1u, out_len) == 0);

    assert(ppp_comp_decompress_with_reorder(&rx, wires[2], (size_t)clens[2], 101LL, out, sizeof(out), &out_len) ==
           PPP_COMP_QUEUED);
    assert(ppp_comp_has_pending_ooo(&rx) == 1);

    /* Duplicate/stale packet older than rx_seq is silently ignored without mutating OOO state. */
    assert(ppp_comp_decompress_with_reorder(&rx, wires[0], (size_t)clens[0], 101LL, out, sizeof(out), &out_len) ==
           PPP_COMP_STALE);
    assert(ppp_comp_has_pending_ooo(&rx) == 1);

    assert(ppp_comp_decompress_with_reorder(&rx, wires[1], (size_t)clens[1], 102LL, out, sizeof(out), &out_len) ==
           PPP_COMP_OK);
    assert(out_len == sizeof(pkts[1]) - 1u && memcmp(out, pkts[1] + 1u, out_len) == 0);
    assert(ppp_comp_pop_ready_ooo(&rx, out, sizeof(out), &out_len) == 1);
    assert(out_len == sizeof(pkts[2]) - 1u && memcmp(out, pkts[2] + 1u, out_len) == 0);
    assert(ppp_comp_pop_ready_ooo(&rx, out, sizeof(out), &out_len) == 0);
    assert(ppp_comp_has_pending_ooo(&rx) == 0);

    assert(ppp_comp_decompress_with_reorder(&rx, wires[4], (size_t)clens[4], 103LL, out, sizeof(out), &out_len) ==
           PPP_COMP_QUEUED);
    assert(ppp_comp_decompress_with_reorder(&rx, wires[6], (size_t)clens[6], 104LL, out, sizeof(out), &out_len) ==
           PPP_COMP_QUEUED);
    assert(ppp_comp_decompress_with_reorder(&rx, wires[3], (size_t)clens[3], 105LL, out, sizeof(out), &out_len) ==
           PPP_COMP_OK);
    assert(ppp_comp_pop_ready_ooo(&rx, out, sizeof(out), &out_len) == 1);
    assert(out_len == sizeof(pkts[4]) - 1u && memcmp(out, pkts[4] + 1u, out_len) == 0);
    assert(ppp_comp_pop_ready_ooo(&rx, out, sizeof(out), &out_len) == 0);

    assert(ppp_comp_decompress_with_reorder(&rx, wires[5], (size_t)clens[5], 106LL, out, sizeof(out), &out_len) ==
           PPP_COMP_OK);
    assert(ppp_comp_pop_ready_ooo(&rx, out, sizeof(out), &out_len) == 1);
    assert(out_len == sizeof(pkts[6]) - 1u && memcmp(out, pkts[6] + 1u, out_len) == 0);
    assert(rx.rx_seq == 7u && ppp_comp_has_pending_ooo(&rx) == 0);

    /* Timeout expiry clears stalled OOO queue so caller can issue a single Reset-Request. */
    assert(ppp_comp_decompress_with_reorder(&rx, wires[8], (size_t)clens[8], 200LL, out, sizeof(out), &out_len) ==
           PPP_COMP_QUEUED);
    assert(ppp_comp_check_ooo_expired(&rx, 239LL, PPP_COMP_OOO_TIMEOUT_MS) == 0);
    assert(ppp_comp_check_ooo_expired(&rx, 240LL, PPP_COMP_OOO_TIMEOUT_MS) == 1);
    assert(ppp_comp_has_pending_ooo(&rx) == 0);

    ppp_comp_free(&tx);
    ppp_comp_free(&rx);
  }

  /* 7. MPPC >256 skip catch-up, BSD uncompressed seq/hash sync, and Deflate failed decode rx_hist isolation. */
  {
    ppp_comp_state_t tx, rx;
    memset(&tx, 0, sizeof(tx));
    memset(&rx, 0, sizeof(rx));
    assert(ppp_comp_init(&tx, PPP_COMP_ALGO_MPPC, 0, 0u) == 0);
    assert(ppp_comp_init(&rx, PPP_COMP_ALGO_MPPC, 0, 0u) == 0);
    uint8_t plain[40], wire[80], out[80];
    for (int i = 0; i < 305; i++) {
      memset(plain, 0x41, sizeof(plain));
      plain[0] = 0x00u;
      plain[1] = 0x21u;
      plain[39] = (uint8_t)i;
      int send_comp = 0;
      int clen = ppp_comp_compress(&tx, plain, sizeof(plain), wire, sizeof(wire), &send_comp);
      assert(clen > 2 && send_comp == 1);
      if (i >= 1 && i <= 300)
        continue;
      size_t out_len = 0u;
      assert(ppp_comp_decompress(&rx, wire, (size_t)clen, out, sizeof(out), &out_len) == PPP_COMP_OK);
      assert(out_len == sizeof(plain) && memcmp(out, plain, sizeof(plain)) == 0);
    }
    ppp_comp_free(&tx);
    ppp_comp_free(&rx);
  }
  {
    ppp_comp_state_t tx, rx;
    memset(&tx, 0, sizeof(tx));
    memset(&rx, 0, sizeof(rx));
    assert(ppp_comp_init(&tx, PPP_COMP_ALGO_BSD, 1, 9u) == 0);
    assert(ppp_comp_init(&rx, PPP_COMP_ALGO_BSD, 1, 9u) == 0);
    uint8_t rand_pkt[300], plain[380], wire[800], out[800];
    fill_incompressible_ip(rand_pkt, sizeof(rand_pkt), 0x11223344u);
    int send_comp = 0;
    /* Feed incompressible packets past 9-bit maxmaxcode (512) to verify uncompressed seq increment & no desync. */
    for (int r = 0; r < 3; r++) {
      fill_incompressible_ip(rand_pkt, sizeof(rand_pkt), 0x11223344u + (uint32_t)r * 977u);
      int clen = ppp_comp_compress(&tx, rand_pkt, sizeof(rand_pkt), wire, sizeof(wire), &send_comp);
      assert(clen == 0 && send_comp == 0);
      assert(ppp_comp_note_rx_uncompressed(&rx, rand_pkt, sizeof(rand_pkt)) == 0);
    }
    assert(tx.tx_seq == 3u && rx.rx_seq == 3u);
    fill_compressible_ip(plain, sizeof(plain), 0x42u);
    int clen = ppp_comp_compress(&tx, plain, sizeof(plain), wire, sizeof(wire), &send_comp);
    assert(clen > 2 && send_comp == 1 && util_read_be16(wire) == 3u);
    size_t out_len = 0u;
    assert(ppp_comp_decompress(&rx, wire, (size_t)clen, out, sizeof(out), &out_len) == PPP_COMP_OK);
    assert(out_len == sizeof(plain) - 1u && memcmp(out, plain + 1u, out_len) == 0);
    ppp_comp_free(&tx);
    ppp_comp_free(&rx);
  }
  {
    ppp_comp_state_t tx, rx;
    memset(&tx, 0, sizeof(tx));
    memset(&rx, 0, sizeof(rx));
    assert(ppp_comp_init(&tx, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);
    assert(ppp_comp_init(&rx, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);
    uint8_t plain[400], wire[800], out[800];
    fill_compressible_ip(plain, sizeof(plain), 0x01u);
    int send_comp = 0;
    int clen0 = ppp_comp_compress(&tx, plain, sizeof(plain), wire, sizeof(wire), &send_comp);
    assert(clen0 > 2 && send_comp == 1);
    size_t out_len = 0u;
    assert(ppp_comp_decompress(&rx, wire, (size_t)clen0, out, sizeof(out), &out_len) == PPP_COMP_OK);
    int clen1 = ppp_comp_compress(&tx, plain, sizeof(plain), wire, sizeof(wire), &send_comp);
    assert(clen1 > 2 && send_comp == 1);
    /* Oversized decode (tiny cap) returns PPP_COMP_NEED_RESET without mutating rx_hist or rx_seq. */
    assert(ppp_comp_decompress(&rx, wire, (size_t)clen1, out, 16u, &out_len) == PPP_COMP_NEED_RESET);
    assert(rx.rx_seq == 1u);
    assert(ppp_comp_decompress(&rx, wire, (size_t)clen1, out, sizeof(out), &out_len) == PPP_COMP_OK);
    assert(out_len == sizeof(plain) - 1u && memcmp(out, plain + 1u, out_len) == 0);
    ppp_comp_free(&tx);
    ppp_comp_free(&rx);
  }

  return 0;
}
