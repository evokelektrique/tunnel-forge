/*
 * L2TPv2 over IPsec or cleartext UDP (RFC 2661): control-plane handshake (SCCRQ…ICCN), then
 * data-channel demux (PPP inside L2TP). Shares the ESP fd with IKE during setup; recv_plain
 * filters NAT-T keepalives and stray ISAKMP on UDP/4500.
 */
#include "l2tp.h"

#include "engine.h"
#include "esp_udp.h"
#include "l2tp_avps.h"
#include "nat_t_keepalive.h"
#include "ppp.h"

#include <android/log.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

static long long l2tp_now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ((long long)ts.tv_sec * 1000ll) + ((long long)ts.tv_nsec / 1000000ll);
}

#define LOG_TAG "tunnel_engine"

/** INFO logs for raw recv hex during L2TP handshake (reset in [l2tp_handshake](l2tp.c)). */
static int s_recv_plain_info_budget;

/** Debug breadcrumbs during handshake only ([l2tp_handshake](l2tp.c)); filter `adb logcat -s tunnel_engine:D`. */
static unsigned s_l2tp_hs_trace_rem;

static void l2tp_hs_trace_evt(const char *evt, const uint8_t *raw, ssize_t n) {
  if (s_l2tp_hs_trace_rem == 0)
    return;
  s_l2tp_hs_trace_rem--;
  unsigned a = n > 0 ? raw[0] : 0, b = n > 1 ? raw[1] : 0, c = n > 2 ? raw[2] : 0, d = n > 3 ? raw[3] : 0;
  unsigned e = n > 4 ? raw[4] : 0, f = n > 5 ? raw[5] : 0, g = n > 6 ? raw[6] : 0, h = n > 7 ? raw[7] : 0;
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp hs trace: %s n=%zd %02x%02x%02x%02x%02x%02x%02x%02x", evt, n, a,
                    b, c, d, e, f, g, h);
}

/** Same UDP/4500 socket carries IKE (ISAKMP) and ESP; do not send ISAKMP to ESP. */
static int isakmp_datagram_like(const uint8_t *p, size_t len) {
  if (len < 28)
    return 0;
  /* Octet 17: major/minor (0x10 = IKEv1 v1.0); length at 24-27 must span whole datagram. */
  if (p[17] != 0x10)
    return 0;
  uint32_t isakmp_len = util_read_be32(p + 24);
  return isakmp_len >= 28 && isakmp_len == (uint32_t)len;
}

static void log_skipped_isakmp(const char *kind, const uint8_t *hdr) {
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                    "l2tp recv_plain: skip IKE (%s) exch=%u flags=0x%02x first_np=%u msgid=%u isakmp_len=%u", kind,
                    (unsigned)hdr[18], (unsigned)hdr[19], (unsigned)hdr[16], (unsigned)util_read_be32(hdr + 20),
                    (unsigned)util_read_be32(hdr + 24));
}

typedef struct recv_plain_stats {
  unsigned rx_datagrams;
  unsigned skip_keepalive;
  unsigned skip_ike;
  unsigned decrypt_try_primary;
  unsigned decrypt_try_alt;
  unsigned decrypt_ok_primary;
  unsigned decrypt_ok_alt;
  unsigned decrypt_fail_primary;
  unsigned decrypt_fail_alt;
} recv_plain_stats_t;

static void recv_plain_log_stats(const char *ctx, const recv_plain_stats_t *st, int elapsed_ms, int timeout_ms) {
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                    "l2tp recv_plain stats [%s]: rx=%u keepalive=%u ike=%u dec_try_p=%u dec_try_alt=%u dec_ok_p=%u "
                    "dec_ok_alt=%u dec_fail_p=%u dec_fail_alt=%u elapsed=%d timeout=%d",
                    ctx, st->rx_datagrams, st->skip_keepalive, st->skip_ike, st->decrypt_try_primary,
                    st->decrypt_try_alt, st->decrypt_ok_primary, st->decrypt_ok_alt, st->decrypt_fail_primary,
                    st->decrypt_fail_alt, elapsed_ms, timeout_ms);
}

/**
 * Receive one plain L2TP payload from the shared UDP/4500 socket.
 *
 * Data flow summary:
 * - Poll the socket in short slices until timeout/cancel/data.
 * - Ignore NAT-T keepalives and ISAKMP/IKE datagrams that must not enter ESP decrypt.
 * - Accept either cleartext payloads (when ESP decrypt is disabled) or ESP-decrypted payloads.
 * - Try primary keys first, then optional alternate keys, and report which keyset succeeded.
 *
 * Ownership/parameter assumptions:
 * - @p out points to caller-owned storage of size @p out_cap.
 * - @p esp is required; @p esp_alt and @p used_alt are optional.
 * - @p used_alt is reset to 0 on entry and set to 1 only when alternate keys decrypt successfully.
 *
 * Loop/timeout and cancellation:
 * - Uses an overall timeout budget (@p timeout_ms) plus a hard safety cap of 256 iterations.
 * - Poll wait is sliced to <=200 ms so tunnel_should_stop() is observed promptly.
 * - Returns early with -1 when tunnel_should_stop() is set.
 *
 * Diagnostics intent:
 * - Tracks skip/decrypt counters and logs them on exit paths to aid field debugging.
 *
 * @return Plain payload length on success; -1 on timeout, cancellation, poll/recv errors, decrypt failure, or
 *         output buffer overflow.
 */
static int recv_plain(int esp_fd, esp_keys_t *esp, esp_keys_t *esp_alt, int *used_alt, uint8_t *out, size_t out_cap,
                      int timeout_ms) {
  if (esp == NULL)
    return -1;
  const long long start_ms = l2tp_now_ms();
  recv_plain_stats_t stats = {0};
  if (used_alt != NULL)
    *used_alt = 0;

  /* Bounded retry loop to prevent endless keepalive/noise processing. */
  for (int iter = 0; iter < 256; iter++) {
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "l2tp recv_plain: canceled before poll");
      return -1;
    }
    int elapsed_ms = (int)(l2tp_now_ms() - start_ms);
    if (elapsed_ms >= timeout_ms) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                        "l2tp recv_plain: deadline elapsed=%d timeout_ms=%d (no valid ESP payload)", elapsed_ms,
                        timeout_ms);
      recv_plain_log_stats("deadline", &stats, elapsed_ms, timeout_ms);
      return -1;
    }
    int remaining_ms = timeout_ms - elapsed_ms;
    if (remaining_ms <= 0)
      return -1;

    uint8_t raw[4096];
    ssize_t n;
    if (esp->io_recv != NULL) {
      int nr = esp->io_recv(esp->io_ctx, raw, sizeof(raw), remaining_ms);
      if (nr == 0) {
        if (tunnel_should_stop()) {
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "l2tp recv_plain: canceled while waiting for control packet");
          return -1;
        }
        int elapsed_after = (int)(l2tp_now_ms() - start_ms);
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                          "l2tp recv_plain: poll timeout (elapsed_after=%d ms last_slice=%d ms budget=%d ms)",
                          elapsed_after, remaining_ms, timeout_ms);
        recv_plain_log_stats("poll-timeout", &stats, elapsed_after, timeout_ms);
        esp_log_drop_counters("l2tp recv_plain timeout", 0);
        return -1;
      }
      if (nr < 0) {
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp recv_plain: root stream recv failed errno=%d", errno);
        return -1;
      }
      n = (ssize_t)nr;
    } else {
      /* Poll in short slices so cancellation checks stay responsive. */
      struct pollfd pfd = {.fd = esp_fd, .events = POLLIN};
      int waited = 0;
      int pr = 0;
      while (waited < remaining_ms) {
        if (tunnel_should_stop()) {
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "l2tp recv_plain: canceled while waiting for control packet");
          return -1;
        }
        int slice_ms = remaining_ms - waited;
        if (slice_ms > 200)
          slice_ms = 200;
        pr = poll(&pfd, 1, slice_ms);
        waited += slice_ms;
        if (pr != 0)
          break;
      }
      if (pr < 0) {
        if (errno == EINTR)
          continue;
        if (tunnel_should_stop()) {
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "l2tp recv_plain: canceled after poll interruption");
          return -1;
        }
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp recv_plain: poll errno=%d", errno);
        return -1;
      }
      if (pr == 0) {
        int elapsed_after = (int)(l2tp_now_ms() - start_ms);
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                          "l2tp recv_plain: poll timeout (elapsed_after=%d ms last_slice=%d ms budget=%d ms)",
                          elapsed_after, remaining_ms, timeout_ms);
        recv_plain_log_stats("poll-timeout", &stats, elapsed_after, timeout_ms);
        esp_log_drop_counters("l2tp recv_plain timeout", 0);
        return -1;
      }

      n = recv(esp_fd, raw, sizeof(raw), 0);
      if (n < 0) {
        if (errno == EINTR)
          continue;
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp recv_plain: recv errno=%d", errno);
        return -1;
      }
      if (n == 0) {
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp recv_plain: recv EOF");
        return -1;
      }
    }

    l2tp_hs_trace_evt("recv udp4500", raw, n);
    stats.rx_datagrams++;

    if (esp->udp_encap && nat_t_keepalive_is_probe(raw, (size_t)n)) {
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp recv_plain: skip NAT-T keepalive (1 byte 0xff)");
      l2tp_hs_trace_evt("skip natt-keepalive", raw, n);
      stats.skip_keepalive++;
      continue;
    }

    if (n >= 8 && s_recv_plain_info_budget > 0) {
      s_recv_plain_info_budget--;
      uint32_t w0 = util_read_be32(raw);
      uint32_t w1 = n >= 12 ? util_read_be32(raw + 4) : 0u;
      uint32_t w2 = n >= 16 ? util_read_be32(raw + 8) : 0u;
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                        "l2tp recv_plain: n=%zd be32[0..8]= %08x %08x %08x (NAT-T/IKE/ESP prefix)", n, (unsigned)w0,
                        (unsigned)w1, (unsigned)w2);
    } else {
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp recv_plain: got %zd bytes raw[0..3]=%02x%02x%02x%02x", n,
                        raw[0], n > 1 ? raw[1] : 0, n > 2 ? raw[2] : 0, n > 3 ? raw[3] : 0);
    }

    if (esp->udp_encap && (size_t)n >= 4 && util_read_be32(raw) == ESP_UDP_NON_ESP_MARKER &&
        isakmp_datagram_like(raw + 4, (size_t)n - 4)) {
      log_skipped_isakmp("RFC 3948 non-ESP + ISAKMP", raw + 4);
      l2tp_hs_trace_evt("skip ike nonesp+isakmp", raw, n);
      stats.skip_ike++;
      continue;
    }
    if (esp->udp_encap && isakmp_datagram_like(raw, (size_t)n)) {
      log_skipped_isakmp("ISAKMP on UDP 4500", raw);
      l2tp_hs_trace_evt("skip ike bare", raw, n);
      stats.skip_ike++;
      continue;
    }

    if (esp->enc_key_len == 0) {
      /* Cleartext mode: accept the datagram as-is when encryption is not configured. */
      if ((size_t)n > out_cap)
        return -1;
      memcpy(out, raw, (size_t)n);
      recv_plain_log_stats("cleartext", &stats, elapsed_ms, timeout_ms);
      return (int)n;
    }
    size_t plen = out_cap;
    stats.decrypt_try_primary++;
    if (esp_try_decrypt(esp, raw, (size_t)n, out, &plen) == 0) {
      stats.decrypt_ok_primary++;
      if (used_alt != NULL)
        *used_alt = 0;
      recv_plain_log_stats("decrypt-primary", &stats, elapsed_ms, timeout_ms);
      return (int)plen;
    }
    stats.decrypt_fail_primary++;

    if (esp_alt != NULL) {
      plen = out_cap;
      stats.decrypt_try_alt++;
      /* Secondary keyset supports rekey transitions and alternate SA selection. */
      if (esp_try_decrypt(esp_alt, raw, (size_t)n, out, &plen) == 0) {
        stats.decrypt_ok_alt++;
        if (used_alt != NULL)
          *used_alt = 1;
        recv_plain_log_stats("decrypt-alt", &stats, elapsed_ms, timeout_ms);
        return (int)plen;
      }
      stats.decrypt_fail_alt++;
    }
    if ((size_t)n >= 36) {
      char detail[160];
      esp_decrypt_last_fail_snprint(detail, sizeof(detail));
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp recv_plain: esp_try_decrypt failed raw_len=%zd %s", n, detail);
      l2tp_hs_trace_evt("decrypt-fail (see esp warn)", raw, n);
    } else {
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                        "l2tp recv_plain: esp_try_decrypt skip raw_len=%zd (IKE retransmit or garbage)", n);
      l2tp_hs_trace_evt("decrypt-skip short", raw, n);
    }
  }

  tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp recv_plain: exceeded max iterations (keepalive loop)");
  recv_plain_log_stats("max-iter", &stats, timeout_ms, timeout_ms);
  return -1;
}

static void avp_write(uint8_t *buf, size_t *off, uint16_t attr_type, const void *val, uint16_t vlen) {
  uint16_t tot = (uint16_t)(6 + vlen);
  uint16_t hdr = (uint16_t)((attr_type == 6u ? 0u : 0x8000u) | tot);
  util_write_be16(buf + *off + 0, hdr);
  util_write_be16(buf + *off + 2, 0);
  util_write_be16(buf + *off + 4, attr_type);
  memcpy(buf + *off + 6, val, vlen);
  *off += 6u + vlen;
}

static void avp_u16(uint8_t *buf, size_t *off, uint16_t attr_type, uint16_t v) {
  uint8_t tmp[2];
  util_write_be16(tmp, v);
  avp_write(buf, off, attr_type, tmp, 2);
}

static void ingest_peer_ns(l2tp_session_t *s, uint16_t peer_ns) { s->recv_nr_expected = (uint16_t)(peer_ns + 1u); }

static int esp_prepare_profile_variant(const esp_keys_t *src, esp_keys_t *dst, int swap_direction,
                                       int swap_split_order) {
  *dst = *src;
  esp_keys_reset_cache(dst);
  if ((src->enc_key_len != 16 && src->enc_key_len != 24) || src->auth_key_len != 20)
    return -1;
  if (src->spi_i == 0 || src->spi_r == 0)
    return -1;
  if (swap_split_order) {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                      "l2tp: split-swap fallback disabled (known invalid enc/auth mapping)");
    return -1;
  }

  size_t enc_len = src->enc_key_len;
  uint8_t out_mat[44];
  uint8_t in_mat[44];
  memcpy(out_mat, src->enc_key, enc_len);
  memcpy(out_mat + enc_len, src->auth_key, src->auth_key_len);
  memcpy(in_mat, src->enc_key + enc_len, enc_len);
  memcpy(in_mat + enc_len, src->auth_key + src->auth_key_len, src->auth_key_len);

  const uint8_t *chosen_out = swap_direction ? in_mat : out_mat;
  const uint8_t *chosen_in = swap_direction ? out_mat : in_mat;

  dst->spi_i = swap_direction ? src->spi_r : src->spi_i;
  dst->spi_r = swap_direction ? src->spi_i : src->spi_r;

  memcpy(dst->enc_key, chosen_out, enc_len);
  memcpy(dst->auth_key, chosen_out + enc_len, src->auth_key_len);
  memcpy(dst->enc_key + enc_len, chosen_in, enc_len);
  memcpy(dst->auth_key + src->auth_key_len, chosen_in + enc_len, src->auth_key_len);
  dst->seq_i = 1;
  dst->replay_bitmap = 0;
  dst->replay_top = 0;
  dst->outbound_profile = swap_direction ? 1 : 0;
  return 0;
}

static int build_ctrl_packet(const l2tp_session_t *s, uint8_t *out, size_t cap, const uint8_t *avps, size_t avp_len,
                             size_t *out_len) {
  if (s != NULL && s->version == 3) {
    if (s->v3_ip_encap) {
      if (out == NULL || out_len == NULL || cap < 4u)
        return -1;
      util_write_be32(out, 0u);
      size_t inner_len = 0u;
      if (l2tpv3_ctrl_build(out + 4u, cap - 4u, s->v3_remote_ccid, s->send_ns, s->recv_nr_expected, avps, avp_len,
                            &inner_len) != 0)
        return -1;
      *out_len = 4u + inner_len;
      return 0;
    }
    return l2tpv3_ctrl_build(out, cap, s->v3_remote_ccid, s->send_ns, s->recv_nr_expected, avps, avp_len, out_len);
  }
  return l2tp_ctrl_build(out, cap, s->tunnel_id, s->session_id, s->send_ns, s->recv_nr_expected, avps, avp_len,
                         out_len);
}

static int send_ctrl(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s,
                     const uint8_t *avps, size_t avp_len) {
  uint8_t pkt[2048];
  size_t tot = 0;
  if (build_ctrl_packet(s, pkt, sizeof(pkt), avps, avp_len, &tot) != 0) {
    return -1;
  }
  if (s->version == 3) {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tpv3 send_ctrl: ccid=%u ns=%u nr=%u avp_len=%zu pkt_len=%zu",
                      (unsigned)s->v3_remote_ccid, s->send_ns, s->recv_nr_expected, avp_len, tot);
  } else {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp send_ctrl: tid=%u sid=%u ns=%u nr=%u avp_len=%zu pkt_len=%zu",
                      s->tunnel_id, s->session_id, s->send_ns, s->recv_nr_expected, avp_len, tot);
  }
  char hexbuf[256];
  size_t hlen = tot < 32 ? tot : 32;
  for (size_t hi = 0; hi < hlen; hi++)
    snprintf(hexbuf + hi * 3, 4, "%02x ", pkt[hi]);
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp send_ctrl hex: %s", hexbuf);
  if (esp_encrypt_send(esp_fd, esp, peer, peer_len, pkt, tot) < 0) {
    int saved_errno = errno;
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "l2tp send_ctrl: esp_encrypt_send failed");
    errno = saved_errno;
    return -1;
  }
  s->send_ns = (uint16_t)(s->send_ns + 1u);
  return 0;
}

/** Zero-Length Body: 12-byte control header (plus 4-byte zero Session ID for L2TPv3 over IP; RFC 2661/3931). */
static int send_zlb(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s) {
  uint8_t pkt[4u + L2TP_CTRL_HDR];
  size_t pkt_len = 0;
  if (build_ctrl_packet(s, pkt, sizeof(pkt), NULL, 0, &pkt_len) != 0) {
    return -1;
  }
  if (esp_encrypt_send(esp_fd, esp, peer, peer_len, pkt, pkt_len) < 0)
    return -1;
  return 0;
}

int l2tp_send_teardown(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len,
                       l2tp_session_t *s) {
  if (esp == NULL || peer == NULL || s == NULL)
    return -1;
  if (s->version == 3) {
    if (s->v3_remote_ccid == 0 && s->v3_local_ccid == 0)
      return -1;
    int rc = 0;
    if (s->v3_local_sid != 0 && s->v3_remote_sid != 0) {
      uint8_t avps[64];
      size_t ao = 0;
      if (l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_CDN) != 0 ||
          l2tp_avp_append_result(avps, sizeof(avps), &ao, 3, 0) != 0 ||
          l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_LOCAL_SESSION_ID, s->v3_local_sid) != 0 ||
          l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_REMOTE_SESSION_ID, s->v3_remote_sid) != 0 ||
          send_ctrl(esp_fd, esp, peer, peer_len, s, avps, ao) != 0) {
        rc = -1;
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tpv3 teardown: CDN send failed");
      } else {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tpv3 teardown: CDN sent ccid=%u sid=%u",
                          (unsigned)s->v3_remote_ccid, (unsigned)s->v3_remote_sid);
      }
    }
    if (s->v3_local_ccid != 0) {
      uint8_t avps[64];
      size_t ao = 0;
      if (l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_STOPCCN) != 0 ||
          l2tp_avp_append_result(avps, sizeof(avps), &ao, 6, 0) != 0 ||
          l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_ASSIGNED_CCID, s->v3_local_ccid) != 0 ||
          send_ctrl(esp_fd, esp, peer, peer_len, s, avps, ao) != 0) {
        rc = -1;
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tpv3 teardown: STOPCCN send failed");
      } else {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tpv3 teardown: STOPCCN sent ccid=%u",
                          (unsigned)s->v3_remote_ccid);
      }
    }
    return rc;
  }

  if (s->tunnel_id == 0)
    return -1;

  int rc = 0;
  if (s->session_id != 0 && s->peer_session_id != 0) {
    uint8_t avps[64];
    size_t ao = 0;
    l2tp_session_t call = *s;
    call.session_id = s->session_id;
    if (l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_CDN) != 0 ||
        l2tp_avp_append_result(avps, sizeof(avps), &ao, 3, 0) != 0 ||
        l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_ASSIGNED_SESSION, s->peer_session_id) != 0 ||
        send_ctrl(esp_fd, esp, peer, peer_len, &call, avps, ao) != 0) {
      rc = -1;
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp teardown: CDN send failed");
    } else {
      s->send_ns = call.send_ns;
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp teardown: CDN sent tid=%u sid=%u", (unsigned)s->tunnel_id,
                        (unsigned)s->session_id);
    }
  }

  {
    uint8_t avps[64];
    size_t ao = 0;
    l2tp_session_t ctrl = *s;
    ctrl.session_id = 0;
    if (l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_STOPCCN) != 0 ||
        l2tp_avp_append_result(avps, sizeof(avps), &ao, 6, 0) != 0 ||
        l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_ASSIGNED_TUNNEL, s->peer_tunnel_id) != 0 ||
        send_ctrl(esp_fd, esp, peer, peer_len, &ctrl, avps, ao) != 0) {
      rc = -1;
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp teardown: STOPCCN send failed");
    } else {
      s->send_ns = ctrl.send_ns;
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp teardown: STOPCCN sent tid=%u", (unsigned)s->tunnel_id);
    }
  }

  return rc;
}

int l2tp_send_hello(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s) {
  if (esp == NULL || peer == NULL || s == NULL || (s->version == 3 ? s->v3_remote_ccid == 0u : s->tunnel_id == 0u)) {
    errno = EINVAL;
    return -1;
  }
  uint8_t avps[16];
  size_t ao = 0;
  l2tp_session_t ctrl = *s;
  ctrl.session_id = 0;
  if (l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_HELLO) != 0)
    return -1;
  if (send_ctrl(esp_fd, esp, peer, peer_len, &ctrl, avps, ao) != 0)
    return -1;
  s->send_ns = ctrl.send_ns;
  if (s->version == 3) {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tpv3: sent HELLO keepalive ccid=%u ns=%u",
                      (unsigned)s->v3_remote_ccid, (unsigned)(s->send_ns - 1u));
  } else {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp: sent HELLO keepalive tid=%u ns=%u", (unsigned)s->tunnel_id,
                      (unsigned)(s->send_ns - 1u));
  }
  return 0;
}

static int new_tunnel_id(uint16_t *id) {
  do {
    ssize_t n;
    do {
      n = getrandom(id, sizeof(*id), 0);
    } while (n < 0 && errno == EINTR);
    if (n != sizeof(*id))
      return -1;
  } while (*id == 0);
  return 0;
}

static int new_random_nonzero_u32(uint32_t *id) {
  do {
    ssize_t n;
    do {
      n = getrandom(id, sizeof(*id), 0);
    } while (n < 0 && errno == EINTR);
    if (n != sizeof(*id))
      return -1;
  } while (*id == 0u);
  return 0;
}

static int new_random_bytes(uint8_t *buf, size_t len) {
  size_t got = 0u;
  while (got < len) {
    ssize_t n = getrandom(buf + got, len - got, 0);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    got += (size_t)n;
  }
  return 0;
}

static uint16_t pick_local_id(uint16_t remote, uint16_t salt) {
  uint16_t x = (uint16_t)((remote ^ salt ^ 0x5a5du) | 1u);
  if (x == remote)
    x = (uint16_t)(x + 2u);
  if (x == 0)
    x = 1;
  return x;
}

/**
 * Receive the next matching L2TP control packet, updating sequence state and decoding Result Code errors.
 */
static int recv_ctrl_update_nr(int esp_fd, esp_keys_t *esp, esp_keys_t *esp_alt, uint8_t *in, size_t cap,
                               int timeout_ms, l2tp_session_t *s, uint16_t *out_mt, uint16_t *out_nr,
                               int *out_result_err, int *used_alt) {
  if (out_result_err != NULL)
    *out_result_err = 0;
  const long long start_ms = l2tp_now_ms();
  for (;;) {
    /* Recompute remaining deadline each pass so stray datagrams cannot stretch total timeout. */
    int elapsed_ms = (int)(l2tp_now_ms() - start_ms);
    int rem_ms = timeout_ms - elapsed_ms;
    if (rem_ms <= 0) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp recv_ctrl: timeout waiting for matching control packet");
      return -1;
    }
    int ilen = recv_plain(esp_fd, esp, esp_alt, used_alt, in, cap, rem_ms);
    if (ilen < 0) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp recv_ctrl: recv_plain failed/timeout ilen=%d", ilen);
      return -1;
    }
    /* RFC 3931 IP protocol 115 prepends a 4-byte zero Session ID to control frames; strip before header parse. */
    if (s != NULL && s->version == 3 && s->v3_ip_encap) {
      if (ilen < 4 || util_read_be32(in) != 0u)
        continue;
      ilen -= 4;
      memmove(in, in + 4, (size_t)ilen);
    }
    if (ilen < 2)
      continue;
    uint16_t flags = util_read_be16(in);
    /* RFC 2661 / RFC 3931 control messages must set both T (0x8000) and L (0x4000). Skip non-control frames. */
    if ((flags & 0xc000u) != 0xc000u) {
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp recv_ctrl: ignoring non-control packet flags=0x%04x ilen=%d",
                        (unsigned)flags, ilen);
      continue;
    }
    if (s != NULL && s->version == 3 && (flags & 0x000fu) != 3u) {
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tpv3 recv_ctrl: ignoring non-v3 packet flags=0x%04x ilen=%d",
                        (unsigned)flags, ilen);
      continue;
    }
    if (ilen < (int)L2TP_CTRL_HDR) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp recv_ctrl: short control packet ilen=%d", ilen);
      continue;
    }
    uint16_t total = util_read_be16(in + 2);
    if (total != (uint16_t)ilen) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp recv_ctrl: length mismatch total=%u ilen=%d flags=0x%04x",
                        (unsigned)total, ilen, (unsigned)flags);
      continue;
    }
    /* Filter mismatched tunnel/session IDs before mutating sequence numbers or reading AVPs. */
    uint16_t pkt_tid = util_read_be16(in + 4);
    uint16_t pkt_sid = util_read_be16(in + 6);
    if (s != NULL && s->version == 3) {
      uint32_t pkt_ccid = util_read_be32(in + 4);
      if (s->v3_local_ccid != 0u && pkt_ccid != 0u && pkt_ccid != s->v3_local_ccid) {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                          "l2tpv3 recv_ctrl: ignoring control packet for wrong ccid=%u want=%u", (unsigned)pkt_ccid,
                          (unsigned)s->v3_local_ccid);
        continue;
      }
    } else {
      if (s != NULL && s->peer_tunnel_id != 0u && pkt_tid != 0u && pkt_tid != s->peer_tunnel_id) {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                          "l2tp recv_ctrl: ignoring control packet for wrong tid=%u want=%u", (unsigned)pkt_tid,
                          (unsigned)s->peer_tunnel_id);
        continue;
      }
      if (s != NULL && s->peer_session_id != 0u && pkt_sid != 0u && pkt_sid != s->peer_session_id) {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                          "l2tp recv_ctrl: ignoring control packet for wrong sid=%u want=%u", (unsigned)pkt_sid,
                          (unsigned)s->peer_session_id);
        continue;
      }
    }
    uint16_t peer_ns, peer_nr;
    if (l2tp_ctrl_get_ns_nr(in, (size_t)ilen, &peer_ns, &peer_nr) != 0)
      continue;
    uint16_t parsed_mt = 0;
    int has_mt = (l2tp_ctrl_msg_type(in, (size_t)ilen, &parsed_mt) == 0);
    /* Advance recv_nr_expected only for in-order non-ZLB/non-ACK control packets. */
    if (ilen > (int)L2TP_CTRL_HDR && (!has_mt || parsed_mt != L2TP_MSG_ACK) &&
        (s == NULL || peer_ns == s->recv_nr_expected)) {
      ingest_peer_ns(s, peer_ns);
    }
    /* Propagate peer StopCCN/CDN Result Code details so the UI shows the server failure reason. */
    if (l2tp_ctrl_result_ok(in, (size_t)ilen) != 0) {
      if (out_result_err != NULL)
        *out_result_err = 1;
      uint16_t mt_dbg = has_mt ? parsed_mt : 0;
      uint16_t result_code = 0;
      uint16_t error_code = 0;
      char error_msg[128];
      error_msg[0] = '\0';
      int details = l2tp_ctrl_result_details(in, (size_t)ilen, &result_code, &error_code, error_msg, sizeof(error_msg));
      if (details == 0 && (mt_dbg == 4 || mt_dbg == 14))
        tunnel_set_failure(mt_dbg == 4 ? 2 : 3, result_code, error_code);
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                        "l2tp ctrl result-not-ok: mt=%u ilen=%d flags=0x%04x peer_ns=%u peer_nr=%u result=%u "
                        "error=%u details=%d msg=%s",
                        (unsigned)mt_dbg, ilen, (unsigned)flags, (unsigned)peer_ns, (unsigned)peer_nr,
                        (unsigned)result_code, (unsigned)error_code, details, error_msg[0] != '\0' ? error_msg : "-");
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "l2tp: Result Code AVP error");
      return -1;
    }
    if (out_nr != NULL)
      *out_nr = peer_nr;
    if (out_mt) {
      if (!has_mt) {
        // ZLB/ACK control packets may have no Message Type AVP.
        *out_mt = 0;
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                          "l2tp ctrl recv: no Message Type AVP (treat as ZLB/ack) ilen=%d flags=0x%04x peer_ns=%u "
                          "peer_nr=%u local_nr_now=%u",
                          ilen, (unsigned)flags, (unsigned)peer_ns, (unsigned)peer_nr,
                          s != NULL ? (unsigned)s->recv_nr_expected : 0u);
      } else {
        *out_mt = parsed_mt;
        tunnel_engine_log(
            ANDROID_LOG_DEBUG, LOG_TAG,
            "l2tp ctrl recv: mt=%u ilen=%d flags=0x%04x peer_tid=%u peer_sid=%u peer_ns=%u peer_nr=%u local_nr_now=%u",
            (unsigned)*out_mt, ilen, (unsigned)flags, (unsigned)pkt_tid, (unsigned)pkt_sid, (unsigned)peer_ns,
            (unsigned)peer_nr, s != NULL ? (unsigned)s->recv_nr_expected : 0u);
      }
    }
    return ilen;
  }
}

static int recv_until_mt(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, uint8_t *in,
                         size_t cap, l2tp_session_t *s, uint16_t want_mt) {
  for (int i = 0; i < 12; i++) {
    uint16_t mt = 0;
    int ilen = recv_ctrl_update_nr(esp_fd, esp, NULL, in, cap, 8000, s, &mt, NULL, NULL, NULL);
    if (ilen < 0)
      return -1;
    if (mt == want_mt)
      return ilen;
    if (mt == 0 || mt == L2TP_MSG_ACK) {
      // ZLB or explicit ACK (RFC 3931 sec 3.2.1).
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                        "l2tp ctrl recv: zlb/ack while waiting want=%u iter=%d send_ns=%u recv_nr=%u",
                        (unsigned)want_mt, i, (unsigned)s->send_ns, (unsigned)s->recv_nr_expected);
      continue;
    }
    if (mt == L2TP_MSG_HELLO) {
      if (send_zlb(esp_fd, esp, peer, peer_len, s) != 0)
        return -1;
      continue;
    }
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp ctrl unexpected mt=%u want=%u iter=%d send_ns=%u recv_nr=%u",
                      (unsigned)mt, (unsigned)want_mt, i, (unsigned)s->send_ns, (unsigned)s->recv_nr_expected);
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp: unexpected msg type %u (want %u)", (unsigned)mt,
                      (unsigned)want_mt);
  }
  return -1;
}

/* RFC 2661 sec 6.3: SCCCN carries Message Type (and optional Challenge Response), never Assigned Tunnel ID. */
static int build_scccn_avps(uint8_t *avps, size_t cap, size_t *out_len) {
  size_t ao = 0;
  if (l2tp_avp_append_u16(avps, cap, &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_SCCCN) != 0)
    return -1;
  *out_len = ao;
  return 0;
}

/* Wait up to timeout_ms for peer Nr to acknowledge target_nr when peer Receive Window Size is 1.
 * Returns 0 when acknowledged, -1 on fatal Result Code / send error, or 1 on timeout fallback. */
static int wait_ctrl_ack(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len,
                         l2tp_session_t *s, uint16_t target_nr, int timeout_ms) {
  uint8_t in[4096];
  for (int i = 0; i < 4; i++) {
    uint16_t mt = 0;
    uint16_t peer_nr = 0;
    int result_err = 0;
    int ilen = recv_ctrl_update_nr(esp_fd, esp, NULL, in, sizeof(in), timeout_ms, s, &mt, &peer_nr, &result_err, NULL);
    if (ilen < 0)
      return result_err ? -1 : 1;
    if (mt == L2TP_MSG_HELLO && send_zlb(esp_fd, esp, peer, peer_len, s) != 0)
      return -1;
    if ((uint16_t)(peer_nr - target_nr) < 0x8000u)
      return 0;
  }
  return 1;
}

static int l2tp_dispatch_control(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len,
                                 l2tp_session_t *s, const uint8_t *data, size_t len);

/**
 * Run L2TPv2 control-plane handshake (SCCRQ through ICCN) over the ESP/cleartext UDP path.
 *
 * Phases:
 * - Send SCCRQ with mandatory AVPs; wait for SCCRP and learn peer tunnel id.
 * - If SCCRP times out, retry with alternate ESP key-direction profile (interop with some gateways).
 * - Send SCCCN, then ICRQ/ICRP/ICCN to establish session ids.
 *
 * Side effects: initializes @p s tunnel/session ids; may mutate @p esp when fallback profile succeeds.
 *
 * @return 0 when ICCN is sent and session is ready; -1 on timeout, parse, or send failure.
 */
static int send_icrq_and_recv_icrp(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len,
                                   uint8_t *in, size_t cap, l2tp_session_t *s, const uint8_t *avps, size_t ao) {
  const uint16_t icrq_ns = s->send_ns;
  for (int attempt = 0; attempt < 2; attempt++) {
    s->send_ns = icrq_ns;
    if (send_ctrl(esp_fd, esp, peer, peer_len, s, avps, ao) != 0)
      return -1;
    int result_err = 0;
    for (int i = 0; i < 12; i++) {
      uint16_t mt = 0;
      int ilen = recv_ctrl_update_nr(esp_fd, esp, NULL, in, cap, 4000, s, &mt, NULL, &result_err, NULL);
      if (ilen < 0)
        break;
      if (mt == L2TP_MSG_ICRP)
        return ilen;
      if (mt == 0 || mt == L2TP_MSG_ACK)
        continue;
      if (mt == L2TP_MSG_HELLO) {
        if (send_zlb(esp_fd, esp, peer, peer_len, s) != 0)
          return -1;
        continue;
      }
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp ctrl unexpected mt=%u want=%u iter=%d send_ns=%u recv_nr=%u",
                        (unsigned)mt, (unsigned)L2TP_MSG_ICRP, i, (unsigned)s->send_ns, (unsigned)s->recv_nr_expected);
    }
    if (result_err || tunnel_should_stop())
      return -1;
  }
  return -1;
}

static int recv_sccrp_with_esp_fallback(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len,
                                        l2tp_session_t *s, const uint8_t *avps, size_t ao, uint8_t *in, size_t in_cap,
                                        uint16_t *out_mt) {
  uint16_t mt = 0;
  /* First SCCRP can be slow on loaded xl2tpd / lossy Wi-Fi; retry primary SCCRQ (Ns=0) across 15s budget. */
  int ilen = -1;
  int result_err = 0;
  for (int attempt = 0; attempt < 3 && ilen < 0 && !tunnel_should_stop(); attempt++) {
    if (attempt > 0) {
      s->send_ns = 0u;
      if (send_ctrl(esp_fd, esp, peer, peer_len, s, avps, ao) != 0)
        break;
    }
    result_err = 0;
    ilen = recv_ctrl_update_nr(esp_fd, esp, NULL, in, in_cap, 5000, s, &mt, NULL, &result_err, NULL);
    if (result_err)
      return -1;
  }
  if (ilen < 0) {
    struct profile_try {
      int swap_direction;
      int swap_split_order;
      const char *name;
    };
    static const struct profile_try tries[] = {
        {1, 0, "alt-direction"},
    };
    /* SCCRP missing: some peers only decrypt when SPI/key direction matches; try prepared variant. */
    tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                      "l2tp: SCCRP wait failed after primary profile; trying ESP profile fallbacks");
    for (size_t ti = 0; ti < sizeof(tries) / sizeof(tries[0]) && ilen < 0; ti++) {
      esp_keys_t esp_alt;
      if (esp_prepare_profile_variant(esp, &esp_alt, tries[ti].swap_direction, tries[ti].swap_split_order) != 0) {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp: fallback profile unavailable (%s)", tries[ti].name);
        continue;
      }
      for (int attempt = 0; attempt < 2 && ilen < 0 && !tunnel_should_stop(); attempt++) {
        /* RFC 2661 / RFC 3931: SCCRQ always carries Ns=0 (even after primary attempts bumped send_ns). */
        s->send_ns = 0u;
        if (send_ctrl(esp_fd, &esp_alt, peer, peer_len, s, avps, ao) != 0) {
          tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp: alternate SCCRQ send failed (%s)", tries[ti].name);
          break;
        }
        int used_alt = 0;
        result_err = 0;
        ilen = recv_ctrl_update_nr(esp_fd, esp, &esp_alt, in, in_cap, 7500, s, &mt, NULL, &result_err, &used_alt);
        if (ilen >= 0) {
          if (used_alt) {
            esp_keys_cleanup(esp);
            *esp = esp_alt;
            esp_keys_reset_cache(&esp_alt);
            tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                              "l2tp: SCCRP received with fallback profile=%s spi_out=%08x spi_in=%08x", tries[ti].name,
                              (unsigned)esp->spi_i, (unsigned)esp->spi_r);
          } else {
            tunnel_engine_log(
                ANDROID_LOG_DEBUG, LOG_TAG,
                "l2tp: SCCRP received while fallback active, using primary profile spi_out=%08x spi_in=%08x",
                (unsigned)esp->spi_i, (unsigned)esp->spi_r);
          }
        } else {
          tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp: SCCRP not received with fallback profile=%s",
                            tries[ti].name);
          if (result_err)
            break;
        }
      }
      esp_keys_cleanup(&esp_alt);
    }
  }
  if (ilen < 0)
    return -1;
  if (mt == 0 || mt == L2TP_MSG_ACK) {
    ilen = recv_until_mt(esp_fd, esp, peer, peer_len, in, in_cap, s, L2TP_MSG_SCCRP);
    if (ilen < 0)
      return -1;
    mt = L2TP_MSG_SCCRP;
  }
  if (mt != L2TP_MSG_SCCRP) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "l2tp: expected SCCRP got %u", (unsigned)mt);
    return -1;
  }
  *out_mt = mt;
  return ilen;
}

static int l2tp_handshake_inner(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len,
                                l2tp_session_t *s) {
  memset(s, 0, sizeof(*s));
  s->version = 2;
  s_recv_plain_info_budget = 64;
  esp_reset_drop_counters();

  uint16_t local_tid;
  if (new_tunnel_id(&local_tid) != 0)
    return -1;
  s->peer_tunnel_id = local_tid;

  uint8_t avps[512];
  size_t ao = 0;

  // RFC 2661 sec 5.2.1 SCCRQ: AVP order and mandatory set (xl2tpd rejects SCCRQ without Firmware Revision).
  avp_u16(avps, &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_SCCRQ);
  avp_u16(avps, &ao, 2, 0x0100); /* Protocol Version 1.0 */
  {
    uint8_t fc[4] = {0, 0, 0, 3};
    avp_write(avps, &ao, 3, fc, 4);
  } /* sync + async framing */
  {
    uint8_t bc[4] = {0, 0, 0, 3};
    avp_write(avps, &ao, 4, bc, 4);
  } /* digital + analog bearer */
  avp_u16(avps, &ao, 6, 1); /* Firmware Revision (required) */
  {
    const char host[] = "tunnel_forge";
    avp_write(avps, &ao, 7, host, (uint16_t)strlen(host));
  }
  avp_u16(avps, &ao, L2TP_AVP_ASSIGNED_TUNNEL, local_tid);
  avp_u16(avps, &ao, 10, 1024); /* Receive Window Size (optional; aids interop) */
  if (send_ctrl(esp_fd, esp, peer, peer_len, s, avps, ao) != 0)
    return -1;

  uint8_t in[4096];
  uint16_t mt = 0;
  int ilen = recv_sccrp_with_esp_fallback(esp_fd, esp, peer, peer_len, s, avps, ao, in, sizeof(in), &mt);
  if (ilen < 0)
    return -1;
  uint16_t remote_tid = 0;
  if (l2tp_avp_first_u16(in, (size_t)ilen, L2TP_AVP_ASSIGNED_TUNNEL, &remote_tid) != 0 || remote_tid == 0)
    return -1;
  uint16_t peer_rws = 0;
  (void)l2tp_avp_first_u16(in, (size_t)ilen, L2TP_AVP_RECV_WINDOW, &peer_rws);

  s->tunnel_id = remote_tid;
  s->peer_tunnel_id = local_tid;

  if (build_scccn_avps(avps, sizeof(avps), &ao) != 0)
    return -1;
  if (send_ctrl(esp_fd, esp, peer, peer_len, s, avps, ao) != 0)
    return -1;
  if (peer_rws == 1u && wait_ctrl_ack(esp_fd, esp, peer, peer_len, s, s->send_ns, 1500) < 0)
    return -1;

  // RFC 2661: ICRQ must carry caller-assigned Session ID (AVP 14).
  uint16_t local_sid = pick_local_id(local_tid, 0x2222u);
  if (local_sid == 0)
    local_sid = 1;
  s->peer_session_id = local_sid;

  ao = 0;
  avp_u16(avps, &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_ICRQ);
  avp_u16(avps, &ao, L2TP_AVP_ASSIGNED_SESSION, local_sid);
  if (l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_CALL_SERIAL, 1u) != 0)
    return -1;
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                    "l2tp icrq avps: msg_type=%u assigned_session=%u call_serial=%u call_serial_width=%u",
                    (unsigned)L2TP_MSG_ICRQ, (unsigned)local_sid, 1u, 32u);
  ilen = send_icrq_and_recv_icrp(esp_fd, esp, peer, peer_len, in, sizeof(in), s, avps, ao);
  if (ilen < 0)
    return -1;
  uint16_t remote_sid = 0;
  if (l2tp_avp_first_u16(in, (size_t)ilen, L2TP_AVP_ASSIGNED_SESSION, &remote_sid) != 0 || remote_sid == 0)
    return -1;

  s->session_id = remote_sid;
  s->peer_session_id = local_sid;

  ao = 0;
  avp_u16(avps, &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_ICCN);
  /* RFC 2661 sec 6.8: ICCN MUST carry (Tx) Connect Speed (AVP 24) and Framing Type (AVP 19).
   * Strict LNS implementations (mpd5 on pfSense/FreeBSD) drop the tunnel with
   * "rec'd ICCN control message lacking required AVP #24" when they are missing. */
  if (l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_TX_CONNECT_SPEED, 100000000u) != 0)
    return -1;
  if (l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_FRAMING_TYPE, 1u) != 0)
    return -1;
  tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "l2tp ICCN: avp_len=%zu (tx_speed+framing included)", ao);
  if (send_ctrl(esp_fd, esp, peer, peer_len, s, avps, ao) != 0)
    return -1;

  tunnel_log("l2tp ok remote_tid=%u remote_sid=%u local_tid=%u local_sid=%u", (unsigned)s->tunnel_id,
             (unsigned)s->session_id, (unsigned)s->peer_tunnel_id, (unsigned)s->peer_session_id);
  return 0;
}

static uint32_t derive_v3_router_id(int esp_fd, uint32_t fallback_id) {
  if (esp_fd >= 0) {
    struct sockaddr_storage ss;
    socklen_t sslen = (socklen_t)sizeof(ss);
    if (getsockname(esp_fd, (struct sockaddr *)&ss, &sslen) == 0 && ss.ss_family == AF_INET &&
        sslen >= (socklen_t)sizeof(struct sockaddr_in)) {
      const struct sockaddr_in *sin = (const struct sockaddr_in *)&ss;
      uint32_t ip_be = 0u;
      memcpy(&ip_be, &sin->sin_addr, 4u);
      uint32_t host_ip = util_read_be32((const uint8_t *)&ip_be);
      if (host_ip != 0u)
        return host_ip;
    }
  }
  return fallback_id != 0u ? fallback_id : 1u;
}

/** Run RFC 3931 (L2TPv3 over UDP or IP protocol 115) control-plane handshake (SCCRQ through ICCN) with PPP PW 0x0007.
 */
static int l2tpv3_handshake_inner(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len,
                                  l2tp_session_t *s) {
  /* Preserve caller-configured IP protocol 115 encapsulation flag across session struct zeroing. */
  int v3_ip_encap = (s != NULL && s->v3_ip_encap) ? 1 : 0;
  memset(s, 0, sizeof(*s));
  s->version = 3;
  s->v3_ip_encap = v3_ip_encap;
  s_recv_plain_info_budget = 64;
  esp_reset_drop_counters();

  /* RFC 3931 requires non-zero 32-bit Control Connection ID, Session ID, and random RX cookie. */
  uint32_t local_ccid = 0u;
  uint32_t local_sid = 0u;
  if (new_random_nonzero_u32(&local_ccid) != 0 || new_random_nonzero_u32(&local_sid) != 0)
    return -1;
  if (new_random_bytes(s->v3_rx_cookie, 8u) != 0)
    return -1;
  s->v3_rx_cookie_len = 8u;
  s->v3_rx_l2ss = L2TP_L2SS_DEFAULT;
  s->v3_local_ccid = local_ccid;
  s->v3_local_sid = local_sid;

  const uint32_t router_id = derive_v3_router_id(esp_fd, local_ccid);
  const char host[] = "tunnel_forge";
  uint8_t pw_caps[2];
  util_write_be16(pw_caps, L2TP_PW_TYPE_PPP);

  /* Send SCCRQ with CCID=0 (remote unassigned yet) advertising PPP pseudowire capability. */
  uint8_t avps[512];
  size_t ao = 0u;
  if (l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_SCCRQ) != 0 ||
      l2tp_avp_append_bytes(avps, sizeof(avps), &ao, L2TP_AVP_HOST_NAME, host, strlen(host), 1) != 0 ||
      l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_ROUTER_ID, router_id) != 0 ||
      l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_ASSIGNED_CCID, local_ccid) != 0 ||
      l2tp_avp_append_bytes(avps, sizeof(avps), &ao, L2TP_AVP_PW_CAP_LIST, pw_caps, sizeof(pw_caps), 1) != 0 ||
      l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_RECV_WINDOW, 1024u) != 0) {
    return -1;
  }
  if (send_ctrl(esp_fd, esp, peer, peer_len, s, avps, ao) != 0)
    return -1;

  uint8_t in[4096];
  uint16_t mt = 0;
  int ilen = recv_sccrp_with_esp_fallback(esp_fd, esp, peer, peer_len, s, avps, ao, in, sizeof(in), &mt);
  if (ilen < 0)
    return -1;

  /* Validate peer SCCRP Assigned CCID and PPP pseudowire support before advancing control connection. */
  uint32_t remote_ccid = 0u;
  if (l2tp_avp_first_u32(in, (size_t)ilen, L2TP_AVP_ASSIGNED_CCID, &remote_ccid) != 0 || remote_ccid == 0u) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "l2tpv3: SCCRP missing Assigned Control Connection ID");
    return -1;
  }
  if (l2tp_avp_pw_cap_contains(in, (size_t)ilen, L2TP_PW_TYPE_PPP) == -1) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "l2tpv3: peer PW capabilities do not include PPP (0x0007)");
    return -1;
  }
  uint16_t peer_rws = 0u;
  (void)l2tp_avp_first_u16(in, (size_t)ilen, L2TP_AVP_RECV_WINDOW, &peer_rws);
  s->v3_remote_ccid = remote_ccid;

  if (build_scccn_avps(avps, sizeof(avps), &ao) != 0)
    return -1;
  if (send_ctrl(esp_fd, esp, peer, peer_len, s, avps, ao) != 0)
    return -1;
  /* When peer Receive Window Size is 1, wait for SCCCN ACK before ICRQ so peer does not drop ICRQ. */
  if (peer_rws == 1u && wait_ctrl_ack(esp_fd, esp, peer, peer_len, s, s->send_ns, 1500) < 0)
    return -1;

  ao = 0u;
  if (l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_ICRQ) != 0 ||
      l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_LOCAL_SESSION_ID, local_sid) != 0 ||
      l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_REMOTE_SESSION_ID, 0u) != 0 ||
      l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_CALL_SERIAL, 1u) != 0 ||
      l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_PW_TYPE, L2TP_PW_TYPE_PPP) != 0 ||
      l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_L2_SPEC_SUBLAYER, L2TP_L2SS_DEFAULT) != 0 ||
      l2tp_avp_append_bytes(avps, sizeof(avps), &ao, L2TP_AVP_ASSIGNED_COOKIE, s->v3_rx_cookie, s->v3_rx_cookie_len,
                            0) != 0) {
    return -1;
  }
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tpv3 icrq: local_sid=%u pw=0x%04x rx_l2ss=%u rx_cookie_len=%u",
                    (unsigned)local_sid, (unsigned)L2TP_PW_TYPE_PPP, (unsigned)s->v3_rx_l2ss,
                    (unsigned)s->v3_rx_cookie_len);
  ilen = send_icrq_and_recv_icrp(esp_fd, esp, peer, peer_len, in, sizeof(in), s, avps, ao);
  if (ilen < 0)
    return -1;

  /* Verify peer ICRP session IDs, PW type, TX cookie length (0/4/8), and L2-Specific Sublayer. */
  uint32_t remote_sid = 0u;
  if (l2tp_avp_first_u32(in, (size_t)ilen, L2TP_AVP_LOCAL_SESSION_ID, &remote_sid) != 0 || remote_sid == 0u) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "l2tpv3: ICRP missing Local Session ID");
    return -1;
  }
  uint32_t echoed_local_sid = 0u;
  if (l2tp_avp_first_u32(in, (size_t)ilen, L2TP_AVP_REMOTE_SESSION_ID, &echoed_local_sid) == 0 &&
      echoed_local_sid != 0u && echoed_local_sid != local_sid) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "l2tpv3: ICRP Remote Session ID mismatch got=%u want=%u",
                      (unsigned)echoed_local_sid, (unsigned)local_sid);
    return -1;
  }
  uint16_t peer_pw_type = L2TP_PW_TYPE_PPP;
  if (l2tp_avp_first_u16(in, (size_t)ilen, L2TP_AVP_PW_TYPE, &peer_pw_type) == 0 && peer_pw_type != L2TP_PW_TYPE_PPP) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "l2tpv3: ICRP unsupported PW type=0x%04x", (unsigned)peer_pw_type);
    return -1;
  }

  size_t cookie_len = 0u;
  int cookie_rc = l2tp_avp_first_bytes(in, (size_t)ilen, L2TP_AVP_ASSIGNED_COOKIE, s->v3_tx_cookie,
                                       sizeof(s->v3_tx_cookie), &cookie_len);
  if (cookie_rc < 0 || (cookie_rc == 0 && cookie_len != 0u && cookie_len != 4u && cookie_len != 8u)) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "l2tpv3: ICRP invalid Assigned Cookie len=%zu rc=%d", cookie_len,
                      cookie_rc);
    return -1;
  }
  s->v3_tx_cookie_len = (cookie_rc == 0) ? (uint8_t)cookie_len : 0u;

  uint16_t tx_l2ss = L2TP_L2SS_NONE;
  if (l2tp_avp_first_u16(in, (size_t)ilen, L2TP_AVP_L2_SPEC_SUBLAYER, &tx_l2ss) == 0) {
    if (tx_l2ss != L2TP_L2SS_NONE && tx_l2ss != L2TP_L2SS_DEFAULT) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "l2tpv3: ICRP unsupported L2-Specific Sublayer=%u",
                        (unsigned)tx_l2ss);
      return -1;
    }
    s->v3_tx_l2ss = (uint8_t)tx_l2ss;
  } else {
    s->v3_tx_l2ss = L2TP_L2SS_NONE;
  }
  s->v3_remote_sid = remote_sid;

  /* Transmit ICCN to transition session to established before PPP negotiation begins. */
  ao = 0u;
  if (l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_ICCN) != 0 ||
      l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_LOCAL_SESSION_ID, local_sid) != 0 ||
      l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_REMOTE_SESSION_ID, remote_sid) != 0 ||
      l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_TX_CONNECT_SPEED, 100000000u) != 0 ||
      l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_FRAMING_TYPE, 1u) != 0) {
    return -1;
  }
  tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "l2tpv3 ICCN: avp_len=%zu tx_cookie_len=%u tx_l2ss=%u", ao,
                    (unsigned)s->v3_tx_cookie_len, (unsigned)s->v3_tx_l2ss);
  if (send_ctrl(esp_fd, esp, peer, peer_len, s, avps, ao) != 0)
    return -1;

  tunnel_log("l2tpv3 ok remote_ccid=%u remote_sid=%u local_ccid=%u local_sid=%u", (unsigned)s->v3_remote_ccid,
             (unsigned)s->v3_remote_sid, (unsigned)s->v3_local_ccid, (unsigned)s->v3_local_sid);
  return 0;
}

/** Public entry: enables handshake trace budget then delegates to v2 or v3 handshake. */
int l2tp_handshake(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s) {
  int requested_version = (s != NULL) ? s->version : 2;
  s_l2tp_hs_trace_rem = 128;
  int r = (requested_version == 3) ? l2tpv3_handshake_inner(esp_fd, esp, peer, peer_len, s)
                                   : l2tp_handshake_inner(esp_fd, esp, peer, peer_len, s);
  s_l2tp_hs_trace_rem = 0;
  l2tp_attach_transport(s, esp_fd, esp, peer, peer_len);
  return r;
}

// RFC 2661 sec 3.6 (data message): T/L/S/O and optional fields before PPP payload.
#define L2TP_DATA_FLAG_T 0x8000u
#define L2TP_DATA_FLAG_L 0x4000u
#define L2TP_DATA_FLAG_S 0x0800u
#define L2TP_DATA_FLAG_O 0x0200u

/** Rate-limited WARN for L2TP data PPP extract failures (dataplane diagnosis). */
static void l2tp_warn_data_extract(const char *why, uint16_t flags, size_t plain_len, const l2tp_session_t *s,
                                   uint32_t tid, uint32_t sid, int have_tid_sid) {
  static time_t last;
  time_t now = time(NULL);
  if (now - last < 3)
    return;
  last = now;
  if (have_tid_sid && s != NULL && s->version == 3) {
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tpv3_data extract: %s len=%zu flags=0x%04x want_sid=%u got_sid=%u",
                      why, plain_len, (unsigned)flags, (unsigned)s->v3_local_sid, (unsigned)sid);
  } else if (have_tid_sid && s != NULL) {
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                      "l2tp_data extract: %s len=%zu flags=0x%04x want_tid=%u want_sid=%u got_tid=%u got_sid=%u", why,
                      plain_len, (unsigned)flags, (unsigned)s->peer_tunnel_id, (unsigned)s->peer_session_id,
                      (unsigned)tid, (unsigned)sid);
  } else {
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp_data extract: %s len=%zu flags=0x%04x", why, plain_len,
                      (unsigned)flags);
  }
}

/**
 * Parse RFC 2661 (L2TPv2) or RFC 3931 (L2TPv3 over UDP) Data Message header and return embedded PPP payload.
 *
 * @param diag When non-zero, rate-limited WARN on validation failures.
 * @return 0 with outputs set on success; -1 on malformed header, version/id/cookie mismatch.
 */
int l2tp_data_extract_ppp(const uint8_t *plain, size_t plain_len, const l2tp_session_t *s, const uint8_t **ppp_out,
                          size_t *ppp_len_out, int diag) {
  if (plain_len < 2u || ppp_out == NULL || ppp_len_out == NULL) {
    if (diag)
      l2tp_warn_data_extract("bad_args_or_short", 0, plain_len, s, 0, 0, 0);
    return -1;
  }
  if (s != NULL && s->version == 3) {
    if (s->v3_rx_cookie_len > sizeof(s->v3_rx_cookie))
      return -1;
    /* RFC 3931 IP115 omits the 4-byte UDP flags/reserved header, placing Session ID at offset 0. */
    size_t l2ss_len = (s->v3_rx_l2ss == L2TP_L2SS_DEFAULT) ? 4u : 0u;
    size_t sid_off = s->v3_ip_encap ? 0u : 4u;
    size_t base_hdr = s->v3_ip_encap ? 4u : 8u;
    size_t hdr_len = base_hdr + (size_t)s->v3_rx_cookie_len + l2ss_len;
    if (plain_len < hdr_len) {
      if (diag)
        l2tp_warn_data_extract("v3_short_hdr", 0u, plain_len, s, 0, 0, 0);
      return -1;
    }
    /* UDP-encapsulated L2TPv3 data frames carry T=0 and version=3 in the leading 16-bit flags field. */
    if (!s->v3_ip_encap) {
      uint16_t flags = util_read_be16(plain + 0);
      if ((flags & L2TP_DATA_FLAG_T) != 0u) {
        if (diag)
          l2tp_warn_data_extract("type_T_not_data", flags, plain_len, s, 0, 0, 0);
        return -1;
      }
      if ((flags & 0x000Fu) != 3u) {
        if (diag)
          l2tp_warn_data_extract("v3_version_mismatch", flags, plain_len, s, 0, 0, 0);
        return -1;
      }
    }
    /* Session ID 0 is reserved for control messages and never valid for data payloads. */
    uint32_t sid = util_read_be32(plain + sid_off);
    if (sid == 0u) {
      if (diag)
        l2tp_warn_data_extract("type_T_not_data", 0u, plain_len, s, 0, 0, 0);
      return -1;
    }
    if (sid != s->v3_local_sid) {
      if (diag)
        l2tp_warn_data_extract("v3_sid_mismatch", 0u, plain_len, s, 0u, sid, 1);
      return -1;
    }
    /* Constant-time cookie comparison prevents blind spoofing on unencrypted or misrouted frames. */
    if (s->v3_rx_cookie_len > 0u) {
      uint8_t diff = 0u;
      for (size_t i = 0u; i < (size_t)s->v3_rx_cookie_len; i++) {
        diff |= (uint8_t)(plain[base_hdr + i] ^ s->v3_rx_cookie[i]);
      }
      if (diff != 0u) {
        if (diag)
          l2tp_warn_data_extract("v3_cookie_mismatch", 0u, plain_len, s, 0u, sid, 1);
        return -1;
      }
    }
    *ppp_out = plain + hdr_len;
    *ppp_len_out = plain_len - hdr_len;
    return 0;
  }
  uint16_t flags = util_read_be16(plain + 0);
  if ((flags & L2TP_DATA_FLAG_T) != 0u) {
    if (diag)
      l2tp_warn_data_extract("type_T_not_data", flags, plain_len, s, 0, 0, 0);
    return -1;
  }

  /* Data message: optional L (length), required tunnel/session, optional S (Ns/Nr), optional O (offset). */
  size_t off = 2u;
  int has_len = ((flags & L2TP_DATA_FLAG_L) != 0u);
  uint16_t declared_len = 0u;
  if (has_len) {
    if (plain_len < off + 2u) {
      if (diag)
        l2tp_warn_data_extract("trunc_after_L", flags, plain_len, s, 0, 0, 0);
      return -1;
    }
    declared_len = util_read_be16(plain + off);
    off += 2u;
  }
  if (plain_len < off + 4u) {
    if (diag)
      l2tp_warn_data_extract("trunc_tid_sid", flags, plain_len, s, 0, 0, 0);
    return -1;
  }
  uint16_t tid = util_read_be16(plain + off);
  uint16_t sid = util_read_be16(plain + off + 2u);
  off += 4u;
  if ((flags & L2TP_DATA_FLAG_S) != 0u) {
    if (plain_len < off + 4u) {
      if (diag)
        l2tp_warn_data_extract("trunc_after_S", flags, plain_len, s, tid, sid, 1);
      return -1;
    }
    off += 4u;
  }
  if ((flags & L2TP_DATA_FLAG_O) != 0u) {
    if (plain_len < off + 2u) {
      if (diag)
        l2tp_warn_data_extract("trunc_O_hdr", flags, plain_len, s, tid, sid, 1);
      return -1;
    }
    uint16_t osize = util_read_be16(plain + off);
    off += 2u;
    if (plain_len < off + (size_t)osize) {
      if (diag)
        l2tp_warn_data_extract("trunc_O_payload", flags, plain_len, s, tid, sid, 1);
      return -1;
    }
    off += (size_t)osize;
  }
  /* Drop stale or misrouted L2TPv2 data frames whose tunnel or session IDs do not match active peer IDs. */
  if (s != NULL && (tid != s->peer_tunnel_id || sid != s->peer_session_id)) {
    if (diag)
      l2tp_warn_data_extract("tid_sid_mismatch", flags, plain_len, s, tid, sid, 1);
    return -1;
  }
  size_t effective_len = plain_len;
  if (has_len) {
    if ((size_t)declared_len < off || (size_t)declared_len > plain_len) {
      if (diag)
        l2tp_warn_data_extract("bad_l2tp_len", flags, plain_len, s, tid, sid, 1);
      return -1;
    }
    effective_len = (size_t)declared_len;
  }
  if (effective_len < off) {
    if (diag)
      l2tp_warn_data_extract("len_before_payload", flags, plain_len, s, tid, sid, 1);
    return -1;
  }
  *ppp_out = plain + off;
  *ppp_len_out = effective_len - off;
  return 0;
}

int l2tp_send_ppp(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s,
                  const uint8_t *ppp, size_t ppp_len) {
  if (s == NULL || esp == NULL || ppp == NULL)
    return -1;
  uint8_t pkt[4096];
  if (s->version == 3) {
    if (s->v3_tx_cookie_len > sizeof(s->v3_tx_cookie))
      return -1;
    size_t l2ss_len = (s->v3_tx_l2ss == L2TP_L2SS_DEFAULT) ? 4u : 0u;
    size_t base_hdr = s->v3_ip_encap ? 4u : 8u;
    size_t hdr_len = base_hdr + (size_t)s->v3_tx_cookie_len + l2ss_len;
    size_t tot = hdr_len + ppp_len;
    if (tot > sizeof(pkt))
      return -1;
    size_t off = 0u;
    if (!s->v3_ip_encap) {
      util_write_be16(pkt + 0u, 0x0003u);
      util_write_be16(pkt + 2u, 0x0000u);
      off = 4u;
    }
    util_write_be32(pkt + off, s->v3_remote_sid);
    off += 4u;
    if (s->v3_tx_cookie_len > 0u) {
      memcpy(pkt + off, s->v3_tx_cookie, s->v3_tx_cookie_len);
      off += (size_t)s->v3_tx_cookie_len;
    }
    if (l2ss_len > 0u) {
      util_write_be32(pkt + off, 0u);
      off += 4u;
    }
    memcpy(pkt + off, ppp, ppp_len);
    return esp_encrypt_send(esp_fd, esp, peer, peer_len, pkt, tot);
  }

  // RFC 2661 sec 3.6: L=1 length field (8-byte header). Observed: compact (L=0) + aligned LCP could still
  // be followed by peer control-only traffic; long header matches common xl2tpd transmit shape.
  size_t tot = 8u + ppp_len;
  if (tot > sizeof(pkt))
    return -1;
  util_write_be16(pkt + 0, 0x4002);
  util_write_be16(pkt + 2, (uint16_t)tot);
  util_write_be16(pkt + 4, s->tunnel_id);
  util_write_be16(pkt + 6, s->session_id);
  memcpy(pkt + 8, ppp, ppp_len);
  return esp_encrypt_send(esp_fd, esp, peer, peer_len, pkt, tot);
}

static void l2tp_log_ctrl_result_details(uint16_t mt, const uint8_t *data, size_t len) {
  uint16_t result_code = 0;
  uint16_t error_code = 0;
  char error_msg[128];
  error_msg[0] = '\0';
  int details = l2tp_ctrl_result_details(data, len, &result_code, &error_code, error_msg, sizeof(error_msg));
  if (details != 0)
    return;
  if (mt == 4 || mt == 14)
    tunnel_set_failure(mt == 4 ? 2 : 3, result_code, error_code);
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp ctrl result: mt=%u result=%u error=%u msg=%s", (unsigned)mt,
                    (unsigned)result_code, (unsigned)error_code, error_msg[0] != '\0' ? error_msg : "-");
}

static int l2tp_dispatch_control(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len,
                                 l2tp_session_t *s, const uint8_t *data, size_t len) {
  if (s != NULL) {
    if (len < L2TP_CTRL_HDR)
      return L2TP_DISPATCH_ERROR;
    uint16_t flags = util_read_be16(data + 0);
    if (s->version == 3) {
      if ((flags & 0x000Fu) != 3u)
        return L2TP_DISPATCH_OK;
      uint32_t ccid = util_read_be32(data + 4);
      if (ccid != 0u && ccid != s->v3_local_ccid)
        return L2TP_DISPATCH_OK;
    } else {
      uint16_t tid = util_read_be16(data + 4);
      uint16_t sid = util_read_be16(data + 6);
      if (tid != 0 && tid != s->peer_tunnel_id)
        return L2TP_DISPATCH_OK;
      if (sid != 0 && sid != s->peer_session_id)
        return L2TP_DISPATCH_OK;
    }
  }

  uint16_t mt = 0;
  if (l2tp_ctrl_msg_type(data, len, &mt) != 0) {
    return L2TP_DISPATCH_OK;
  }
  if (mt == L2TP_MSG_ACK) {
    return L2TP_DISPATCH_OK;
  }

  uint16_t peer_ns = 0;
  uint16_t peer_nr = 0;
  if (l2tp_ctrl_get_ns_nr(data, len, &peer_ns, &peer_nr) == 0 && s != NULL) {
    if (peer_ns == s->recv_nr_expected) {
      ingest_peer_ns(s, peer_ns);
    } else {
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp ctrl dataplane: duplicate/ooo mt=%u peer_ns=%u expected=%u",
                        (unsigned)mt, (unsigned)peer_ns, (unsigned)s->recv_nr_expected);
    }
  }

  if (esp != NULL && peer != NULL && s != NULL) {
    if (send_zlb(esp_fd, esp, peer, peer_len, s) != 0) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "l2tp ctrl dataplane: ZLB ack failed mt=%u peer_ns=%u peer_nr=%u",
                        (unsigned)mt, (unsigned)peer_ns, (unsigned)peer_nr);
      return L2TP_DISPATCH_ERROR;
    }
  }

  if (mt == L2TP_MSG_HELLO) {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp ctrl dataplane: HELLO acked peer_ns=%u peer_nr=%u",
                      (unsigned)peer_ns, (unsigned)peer_nr);
    return L2TP_DISPATCH_OK;
  }

  if (mt == L2TP_MSG_SLI) {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tpv3 ctrl dataplane: SLI acked peer_ns=%u peer_nr=%u",
                      (unsigned)peer_ns, (unsigned)peer_nr);
    return L2TP_DISPATCH_OK;
  }

  if (mt == L2TP_MSG_STOPCCN || mt == L2TP_MSG_CDN) {
    if (mt == L2TP_MSG_CDN && s != NULL && s->version == 3) {
      uint32_t rsid = 0u;
      if (l2tp_avp_first_u32(data, len, L2TP_AVP_REMOTE_SESSION_ID, &rsid) == 0 && rsid != 0u &&
          rsid != s->v3_local_sid) {
        return L2TP_DISPATCH_OK;
      }
    }
    {
      uint16_t rc = 0, ec = 0;
      char em[128];
      em[0] = '\0';
      if (l2tp_ctrl_result_details(data, len, &rc, &ec, em, sizeof(em)) == 0) {
        if (rc != 0)
          tunnel_set_failure(mt == L2TP_MSG_STOPCCN ? 2 : 3, (int)rc, (int)ec);
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "l2tp: peer sent %s result=%u error=%u msg=%s",
                          mt == L2TP_MSG_STOPCCN ? "StopCCN" : "CDN", (unsigned)rc, (unsigned)ec,
                          em[0] != '\0' ? em : "-");
      }
    }
    l2tp_log_ctrl_result_details(mt, data, len);
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp ctrl dataplane: remote teardown mt=%u peer_ns=%u peer_nr=%u",
                      (unsigned)mt, (unsigned)peer_ns, (unsigned)peer_nr);
    return L2TP_DISPATCH_REMOTE_CLOSED;
  }

  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "l2tp ctrl dataplane: acked mt=%u peer_ns=%u peer_nr=%u", (unsigned)mt,
                    (unsigned)peer_ns, (unsigned)peer_nr);
  return L2TP_DISPATCH_OK;
}

int l2tp_is_control_packet(const l2tp_session_t *s, const uint8_t *data, size_t len) {
  if (data == NULL)
    return 0;
  if (s != NULL && s->version == 3 && s->v3_ip_encap)
    return (len >= 4u && util_read_be32(data) == 0u) ? 1 : 0;
  return (len >= 2u && (util_read_be16(data) & 0x8000u) != 0u) ? 1 : 0;
}

int l2tp_dispatch_incoming(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len,
                           l2tp_session_t *s, const uint8_t *data, size_t len, packet_endpoint_t *endpoint,
                           ppp_transport_t *ppp_transport, ppp_session_t *ppp) {
  int ip115 = (s != NULL && s->version == 3 && s->v3_ip_encap) ? 1 : 0;
  if (len < (ip115 ? 4u : 2u))
    return -1;
  if (l2tp_is_control_packet(s, data, len)) {
    size_t off = ip115 ? 4u : 0u;
    return l2tp_dispatch_control(esp_fd, esp, peer, peer_len, s, data + off, len - off);
  }
  const uint8_t *ppp_ptr = NULL;
  size_t ppp_len = 0;
  if (l2tp_data_extract_ppp(data, len, s, &ppp_ptr, &ppp_len, 1) != 0)
    return 0;
  return ppp_dispatch_ppp_frame_over_transport(ppp_transport, ppp, ppp_ptr, ppp_len, endpoint);
}

static int l2tp_recv_ppp(l2tp_session_t *l2tp, uint8_t *out, size_t cap, int ms) {
  if (l2tp == NULL || l2tp->esp == NULL)
    return -1;
  esp_keys_t *esp = l2tp->esp;
  const int esp_fd = l2tp->esp_fd;
  const long long start_ms = l2tp_now_ms();
  for (;;) {
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp recv canceled before poll");
      return -1;
    }
    /* Clamp each recv slice to the caller's deadline across spurious/control frames. */
    int elapsed_ms = (int)(l2tp_now_ms() - start_ms);
    if (elapsed_ms >= ms) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp recv deadline elapsed=%d budget_ms=%d", elapsed_ms, ms);
      return -1;
    }
    int slice_ms = ms - elapsed_ms;
    if (slice_ms <= 0)
      return -1;
    uint8_t raw[4096];
    ssize_t n;
    if (esp->io_recv != NULL) {
      int nr = esp->io_recv(esp->io_ctx, raw, sizeof(raw), slice_ms);
      if (nr == 0) {
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp recv root stream timeout slice_ms=%d", slice_ms);
        return -1;
      }
      if (nr < 0) {
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp recv root stream failure errno=%d", errno);
        return -1;
      }
      n = (ssize_t)nr;
    } else {
      /* Poll in <=200ms slices so tunnel_should_stop() cancels without blocking on recv. */
      struct pollfd pfd = {.fd = esp_fd, .events = POLLIN};
      int waited = 0;
      int pr = 0;
      while (waited < slice_ms) {
        if (tunnel_should_stop()) {
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp recv canceled while waiting for frame");
          return -1;
        }
        int poll_slice_ms = slice_ms - waited;
        if (poll_slice_ms > 200)
          poll_slice_ms = 200;
        pr = poll(&pfd, 1, poll_slice_ms);
        waited += poll_slice_ms;
        if (pr != 0)
          break;
      }
      if (pr <= 0) {
        if (pr < 0 && errno == EINTR && tunnel_should_stop()) {
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp recv canceled after poll interruption");
          return -1;
        }
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp recv timeout/poll failure slice_ms=%d pr=%d", slice_ms, pr);
        return -1;
      }

      n = recv(esp_fd, raw, sizeof(raw), 0);
      if (n <= 0) {
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp recv socket failure n=%zd errno=%d", n, errno);
        return -1;
      }
    }

    if (esp->udp_encap && (nat_t_keepalive_is_probe(raw, (size_t)n) || (n >= 4 && util_read_be32(raw) == 0u)))
      continue;

    uint8_t plain[4096];
    size_t plen = sizeof(plain);
    if (esp->enc_key_len == 0) {
      if ((size_t)n > plen)
        continue;
      memcpy(plain, raw, (size_t)n);
      plen = (size_t)n;
    } else {
      /* Decrypt failures are non-fatal: peer may send IKE/NAT-T noise on same socket. */
      if (esp_try_decrypt(esp, raw, (size_t)n, plain, &plen) != 0) {
        char detail[160];
        esp_decrypt_last_fail_snprint(detail, sizeof(detail));
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp recv decrypt failed raw_len=%zd %s", n, detail);
        continue;
      }
    }

    if (plen < 6u) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp recv short decap plen=%zu", plen);
      continue;
    }
    const uint8_t *ppp_ptr = NULL;
    size_t ppp_len = 0;
    /* Process L2TP control frames inline so peer teardown aborts PPP setup immediately. */
    if (l2tp_is_control_packet(l2tp, plain, plen)) {
      int dr = l2tp_dispatch_incoming(esp_fd, esp, l2tp->peer, l2tp->peer_len, l2tp, plain, plen, NULL, NULL, NULL);
      if (dr == L2TP_DISPATCH_REMOTE_CLOSED) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp recv: L2TP peer closed tunnel/session during PPP setup");
        return -2;
      }
      continue;
    }
    if (l2tp_data_extract_ppp(plain, plen, l2tp, &ppp_ptr, &ppp_len, 1) != 0) {
      continue;
    }
    if (ppp_len > cap)
      return -1;
    memcpy(out, ppp_ptr, ppp_len);
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp recv payload ok len=%zu", ppp_len);
    return (int)ppp_len;
  }
}

static int l2tp_ppp_transport_send(void *ctx, const uint8_t *ppp, size_t len) {
  l2tp_session_t *s = (l2tp_session_t *)ctx;
  if (s == NULL || s->esp == NULL) {
    errno = EINVAL;
    return -1;
  }
  return l2tp_send_ppp(s->esp_fd, s->esp, s->peer, s->peer_len, s, ppp, len);
}

static int l2tp_ppp_transport_recv(void *ctx, uint8_t *out, size_t cap, int timeout_ms) {
  return l2tp_recv_ppp((l2tp_session_t *)ctx, out, cap, timeout_ms);
}

void l2tp_attach_transport(l2tp_session_t *s, int esp_fd, esp_keys_t *esp, const struct sockaddr *peer,
                           socklen_t peer_len) {
  if (s == NULL)
    return;
  s->esp_fd = esp_fd;
  s->esp = esp;
  s->peer = peer;
  s->peer_len = peer_len;
}

void l2tp_init_ppp_transport(l2tp_session_t *s, ppp_transport_t *transport, int auth_policy, int lcp_ext_mode,
                             int sw_compression_mode, int multilink_mode, int disable_ipv6) {
  if (transport == NULL)
    return;
  memset(transport, 0, sizeof(*transport));
  transport->ctx = s;
  transport->send_frame = l2tp_ppp_transport_send;
  transport->recv_frame = l2tp_ppp_transport_recv;
  transport->enable_mppe = 0;
  transport->auth_policy = auth_policy;
  transport->mppe_mode = TUNNEL_MPPE_OFF;
  transport->lcp_ext_mode = lcp_ext_mode;
  transport->sw_compression_mode = sw_compression_mode;
  transport->multilink_mode = multilink_mode;
  transport->disable_ipv6 = disable_ipv6 ? 1 : 0;
}
