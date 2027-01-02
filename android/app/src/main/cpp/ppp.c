/*
 * PPP protocol engine over a generic persistent ppp_transport_t seam: LCP, authentication
 * (PAP, MS-CHAPv2, CHAP-MD5), CCP/MPPE/compression, IPCP/IPV6CP, Multilink, and IPv4/IPv6 dataplane.
 */
#include "ppp.h"

#include "engine.h"
#include "ipv4_dataplane.h"
#include "ipv6_dataplane.h"
#include "ppp_comp.h"
#include "ppp_ipv6_autoconfig.h"
#include "ppp_mp.h"
#include "ppp_mppe.h"
#include "ppp_mschap.h"
#include "ppp_vj.h"
#include "ppp_wire.h"

#include <android/log.h>
#include <errno.h>
#include <fcntl.h>
#include <mbedtls/md5.h>
#include <mbedtls/platform_util.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define LOG_TAG "tunnel_engine"
#define PROTO_IP PPP_WIRE_PROTO_IP
#define PROTO_IPV6 PPP_WIRE_PROTO_IPV6
#define PROTO_VJ_COMP PPP_WIRE_PROTO_VJ_COMP
#define PROTO_VJ_UNCOMP PPP_WIRE_PROTO_VJ_UNCOMP
#define PROTO_MP PPP_WIRE_PROTO_MP
#define PROTO_LCP PPP_WIRE_PROTO_LCP
#define PROTO_PAP PPP_WIRE_PROTO_PAP
#define PROTO_CHAP PPP_WIRE_PROTO_CHAP
#define PROTO_IPCP PPP_WIRE_PROTO_IPCP
#define PROTO_IPV6CP PPP_WIRE_PROTO_IPV6CP
#define PROTO_CCP PPP_PROTO_CCP
#define PROTO_MPPE_DATA PPP_PROTO_MPPE_DATA
#define LCP_CODE_CODE_REJECT PPP_LCP_CODE_CODE_REJECT
#define LCP_CODE_PROTOCOL_REJECT 8u
#define LCP_CODE_ECHO_REQUEST PPP_LCP_CODE_ECHO_REQUEST
#define LCP_CODE_ECHO_REPLY PPP_LCP_CODE_ECHO_REPLY
#define LCP_CODE_IDENTIFICATION PPP_LCP_CODE_IDENTIFICATION
#define LCP_CODE_TIME_REMAINING PPP_LCP_CODE_TIME_REMAINING
#define CCP_CODE_RESET_REQUEST 14u
#define CCP_CODE_RESET_ACK 15u

static const char *ppp_auth_name(ppp_auth_kind_t auth) {
  switch (auth) {
  case PPP_AUTH_PAP:
    return "pap";
  case PPP_AUTH_MSCHAPV2:
    return "mschapv2";
  case PPP_AUTH_CHAP_MD5:
    return "chap-md5";
  default:
    return "unknown";
  }
}

static int ppp_read_protocol(const uint8_t *frame, size_t frame_len, uint16_t *proto_out, size_t *proto_len_out) {
  if (frame == NULL || proto_out == NULL || proto_len_out == NULL || frame_len == 0u)
    return -1;
  if ((frame[0] & 0x01u) != 0u) {
    *proto_out = frame[0];
    *proto_len_out = 1u;
    return 0;
  }
  if (frame_len < 2u)
    return -1;
  *proto_out = util_read_be16(frame);
  *proto_len_out = 2u;
  return 0;
}

static void ppp_log_rx_summary(const uint8_t *p, size_t len, const char *stage) {
  uint16_t proto = 0u;
  size_t proto_len = 0u;
  if (ppp_read_protocol(p, len, &proto, &proto_len) != 0 || len < proto_len + 2u)
    return;
  uint8_t code = p[proto_len + 0u];
  uint8_t id = p[proto_len + 1u];
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp rx stage=%s proto=0x%04x code=%u id=%u len=%zu", stage,
                    (unsigned)proto, (unsigned)code, (unsigned)id, len);
}

static int lcp_build_reject_for_policy(const uint8_t *frame, size_t prefix, const uint8_t *body, size_t body_len,
                                       int lcp_ext_mode, int multilink_mode, uint8_t *out, size_t cap);
static int lcp_build_nak_for_disallowed_auth(const uint8_t *frame, size_t prefix, const uint8_t *body, size_t body_len,
                                             int required_auth, uint8_t *out, size_t cap);
static int ppp_lcp_apply_peer_nak_or_reject(ppp_transport_t *transport, uint8_t code, const uint8_t *p, size_t len,
                                            ppp_lcp_cr_opts_t *cr_opts, uint8_t *id, int required_auth,
                                            uint8_t *pkt_out, size_t pkt_cap, int *plen_out, int *got_ack_opt,
                                            int *mrru_rejected_out);

static int ppp_effective_required_auth(const ppp_transport_t *transport) {
  if (transport == NULL)
    return -1;
  switch (transport->auth_policy) {
  case TUNNEL_PPP_AUTH_MSCHAPV2:
    return (int)PPP_AUTH_MSCHAPV2;
  case TUNNEL_PPP_AUTH_CHAP_MD5:
    return (int)PPP_AUTH_CHAP_MD5;
  case TUNNEL_PPP_AUTH_PAP:
    return (int)PPP_AUTH_PAP;
  case TUNNEL_PPP_AUTH_AUTO:
  default:
    if (transport->enable_mppe && transport->mppe_mode == TUNNEL_MPPE_ON)
      return (int)PPP_AUTH_MSCHAPV2;
    return -1;
  }
}

static int ppp_auth_mismatch_rc(const ppp_transport_t *transport) {
  if (transport != NULL && transport->auth_policy == TUNNEL_PPP_AUTH_AUTO && transport->enable_mppe &&
      transport->mppe_mode == TUNNEL_MPPE_ON) {
    return PPP_NEGOTIATE_MPPE_FAILED;
  }
  return PPP_NEGOTIATE_AUTH_MISMATCH;
}

static long long ppp_now_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
    return ((long long)ts.tv_sec * 1000ll) + ((long long)ts.tv_nsec / 1000000ll);
  struct timeval now;
  gettimeofday(&now, NULL);
  return ((long long)now.tv_sec * 1000ll) + ((long long)now.tv_usec / 1000ll);
}

static void ppp_strip(const uint8_t *frame, size_t frame_len, const uint8_t **body, size_t *body_len) {
  *body = frame;
  *body_len = frame_len;
  if (*body_len >= 2 && (*body)[0] == 0xff && (*body)[1] == 0x03) {
    *body += 2;
    *body_len -= 2;
  }
}

static int ppp_send_multilink_frame(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *packet, size_t len);

static int ppp_transport_send(ppp_transport_t *transport, const uint8_t *ppp, size_t len) {
  if (transport == NULL || transport->send_frame == NULL) {
    errno = EINVAL;
    return -1;
  }
  ppp_session_t *sess = transport->session;
  if (sess != NULL && sess->mp_bundle_active && sess->mp.tx_enabled) {
    const uint8_t *body;
    size_t body_len;
    uint16_t proto;
    size_t proto_len;
    ppp_strip(ppp, len, &body, &body_len);
    if (ppp_read_protocol(body, body_len, &proto, &proto_len) == 0 &&
        (proto == PROTO_IPCP || proto == PROTO_CCP || proto == PROTO_IPV6CP || proto == PROTO_IPV6)) {
      return ppp_send_multilink_frame(transport, sess, body, body_len);
    }
  }
  return transport->send_frame(transport->ctx, ppp, len);
}

/**
 * Receive a PPP frame from the underlying transport.
 *
 * This function loops until it obtains a frame that should be surfaced to the
 * PPP state machine/caller (or until the transport reports timeout/error).
 * Once LCP is opened, received frames are additionally inspected so control
 * protocols can be handled/filtered according to current session state.
 *
 * Returns:
 *  - >0: number of bytes written into `out`
 *  -  0: timeout/no data (as reported by recv_frame)
 *  - <0: transport error
 */
static void ppp_note_rx_uncompressed_proto(ppp_session_t *ppp, uint16_t proto, const uint8_t *payload,
                                           size_t payload_len);

static int ppp_transport_recv(ppp_transport_t *transport, uint8_t *out, size_t cap, int timeout_ms) {
  if (transport == NULL || transport->recv_frame == NULL)
    return -1;
  for (;;) {
    ppp_session_t *sess = transport->session;
    if (sess != NULL && sess->lcp_opened && sess->mp_bundle_active && sess->mp.rx_enabled) {
      uint8_t packet[4096];
      size_t packet_len = 0u;
      size_t packet_cap = cap < sizeof(packet) ? cap : sizeof(packet);
      uint16_t dproto = 0u;
      size_t dproto_len = 0u;
      while (ppp_mp_drain(&sess->mp, packet, packet_cap, &packet_len) == 1) {
        if (ppp_read_protocol(packet, packet_len, &dproto, &dproto_len) == 0) {
          if (dproto == PROTO_IPCP || dproto == PROTO_CCP || dproto == PROTO_IPV6CP || dproto == PROTO_IPV6 ||
              dproto == PROTO_MPPE_DATA) {
            memcpy(out, packet, packet_len);
            return (int)packet_len;
          }
          if ((dproto == PROTO_IP || dproto == PROTO_VJ_COMP || dproto == PROTO_VJ_UNCOMP) && !sess->mppe.enabled &&
              packet_len >= dproto_len) {
            ppp_note_rx_uncompressed_proto(sess, dproto, packet + dproto_len, packet_len - dproto_len);
          }
        }
      }
    }
    /* Read one raw frame from the lower transport. */
    int n = transport->recv_frame(transport->ctx, out, cap, timeout_ms);
    /* Propagate timeout/error from transport unchanged. */
    if (n <= 0)
      return n;
    sess = transport->session;
    /* Deeper PPP/LCP-aware inspection is only meaningful after LCP opens. */
    if (sess != NULL && sess->lcp_opened) {
      const uint8_t *lb = out;
      size_t ll = (size_t)n;
      size_t pre = 0u;
      if (ll >= 2u && lb[0] == 0xff && lb[1] == 0x03)
        pre = 2u;
      uint16_t lproto = 0u;
      size_t lproto_len = 0u;
      if (ppp_read_protocol(lb + pre, ll - pre, &lproto, &lproto_len) != 0)
        return n;
      if (lproto == PROTO_MP && sess->mp_bundle_active && sess->mp.rx_enabled) {
        uint8_t packet[4096];
        size_t packet_len = 0u;
        size_t offset = pre + lproto_len;
        size_t packet_cap = cap < sizeof(packet) ? cap : sizeof(packet);
        if (ppp_mp_reassemble(&sess->mp, lb + offset, ll - offset, packet, packet_cap, &packet_len) == 1 &&
            ppp_read_protocol(packet, packet_len, &lproto, &lproto_len) == 0) {
          if (lproto == PROTO_IPCP || lproto == PROTO_CCP || lproto == PROTO_IPV6CP || lproto == PROTO_IPV6 ||
              lproto == PROTO_MPPE_DATA) {
            memcpy(out, packet, packet_len);
            return (int)packet_len;
          }
          if ((lproto == PROTO_IP || lproto == PROTO_VJ_COMP || lproto == PROTO_VJ_UNCOMP) && !sess->mppe.enabled &&
              packet_len >= lproto_len) {
            ppp_note_rx_uncompressed_proto(sess, lproto, packet + lproto_len, packet_len - lproto_len);
          }
        }
        continue;
      }
      if (lproto == PROTO_LCP && ll >= pre + lproto_len + 4u) {
        size_t lcp_off = pre + lproto_len;
        uint8_t code = lb[lcp_off + 0u];
        uint8_t rid = lb[lcp_off + 1u];
        if (code == 1u && lproto_len == 2u) {
          uint8_t rsp[256];
          int rl = lcp_build_reject_for_policy(lb, pre, lb + pre, ll - pre, transport->lcp_ext_mode,
                                               transport->multilink_mode, rsp, sizeof(rsp));
          if (rl == 0) {
            rl = lcp_build_nak_for_disallowed_auth(lb, pre, lb + pre, ll - pre, ppp_effective_required_auth(transport),
                                                   rsp, sizeof(rsp));
          }
          if (rl == 0 && ll <= sizeof(rsp)) {
            memcpy(rsp, lb, ll);
            rsp[lcp_off + 0u] = 2u; /* Configure-Ack */
            rl = (int)ll;
          }
          if (rl > 0) {
            (void)ppp_transport_send(transport, rsp, (size_t)rl);
            tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp: answered late LCP Configure-Request id=%u (%s)",
                              (unsigned)rid,
                              rsp[lcp_off + 0u] == 2u ? "ack" : (rsp[lcp_off + 0u] == 3u ? "nak auth" : "reject"));
          }
          continue;
        }
        if (code == 2u && sess->lcp_cr_id != 0u) {
          tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp: absorbed late LCP Configure-Ack id=%u", (unsigned)rid);
          continue;
        }
        if ((code == 3u || code == 4u) && sess->lcp_cr_id != 0u && rid == sess->lcp_cr_id && lproto_len == 2u) {
          uint8_t cr_pkt[128];
          int cr_plen = 0;
          int mrru_rejected = 0;
          if (ppp_lcp_apply_peer_nak_or_reject(transport, code, lb + pre, ll - pre, &sess->lcp_cr_opts,
                                               &sess->lcp_cr_id, ppp_effective_required_auth(transport), cr_pkt,
                                               sizeof(cr_pkt), &cr_plen, NULL, &mrru_rejected) < 0) {
            return -1;
          }
          if (mrru_rejected && transport->multilink_mode == TUNNEL_PPP_POLICY_ON)
            return PPP_NEGOTIATE_MULTILINK_FAILED;
          tunnel_engine_log(
              ANDROID_LOG_INFO, LOG_TAG, "ppp: handled late LCP %s id=%u post-LCP, sent Configure-Request id=%u",
              code == 4u ? "Configure-Reject" : "Configure-Nak", (unsigned)rid, (unsigned)sess->lcp_cr_id);
          continue;
        }
        if (code == LCP_CODE_ECHO_REQUEST) {
          uint8_t erep[256];
          uint32_t magic = sess->lcp_cr_opts.include_magic ? sess->lcp_cr_opts.magic : 0u;
          int er_len = ppp_build_lcp_echo_reply_frame_with_magic(erep, sizeof(erep), lb + lcp_off, ll - lcp_off, magic,
                                                                 sess->lcp_acfc, sess->lcp_pfc);
          if (er_len > 0)
            (void)ppp_transport_send(transport, erep, (size_t)er_len);
          continue;
        }
        if (code == LCP_CODE_IDENTIFICATION || code == LCP_CODE_TIME_REMAINING) {
          if (transport->lcp_ext_mode == TUNNEL_PPP_POLICY_OFF) {
            static uint8_t s_late_crej_id;
            uint8_t crej[256];
            uint8_t cid = ++s_late_crej_id;
            int cl = ppp_lcp_build_code_reject_frame(crej, sizeof(crej), cid, lb + lcp_off, ll - lcp_off,
                                                     sess->lcp_acfc, sess->lcp_pfc);
            if (cl > 0)
              (void)ppp_transport_send(transport, crej, (size_t)cl);
          } else {
            tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp lcp: accepted RFC 1570 code=%u id=%u", (unsigned)code,
                              (unsigned)rid);
          }
          continue;
        }
        if (code == LCP_CODE_CODE_REJECT) {
          tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp lcp: received Code-Reject id=%u", (unsigned)rid);
          continue;
        }
      }
    }
    return n;
  }
}

static int urandom_bytes(uint8_t *b, size_t n) {
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd < 0)
    return -1;
  ssize_t r = read(fd, b, n);
  close(fd);
  return r == (ssize_t)n ? 0 : -1;
}

static void ppp_noncrypto_random_bytes(uint8_t *b, size_t n, uint32_t seed_salt) {
  if (b == NULL || n == 0u)
    return;
  if (urandom_bytes(b, n) == 0)
    return;
  static uint32_t s_prng_nonce;
  uint32_t x = (uint32_t)ppp_now_ms() ^ seed_salt ^ (++s_prng_nonce * 0x9e3779b1u);
  if (x == 0u)
    x = 0x12345678u;
  for (size_t i = 0u; i < n; i++) {
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    b[i] = (uint8_t)(x & 0xffu);
  }
}

static uint32_t ppp_pick_nonzero_magic(uint32_t avoid, uint32_t salt) {
  uint8_t raw[4];
  for (int tries = 0; tries < 8; tries++) {
    ppp_noncrypto_random_bytes(raw, sizeof(raw), salt ^ (uint32_t)tries);
    uint32_t m = util_read_be32(raw);
    if (m != 0u && m != avoid)
      return m;
  }
  return avoid == 0x54464d31u ? 0x54464d32u : 0x54464d31u;
}

/** Authentication-Protocol option (type 3, [opt] = type byte) this client implements: PAP, CHAP-MD5, MS-CHAPv2. */
static int lcp_auth_option_supported(const uint8_t *opt, uint8_t ol) {
  if (ol < 4u)
    return 0;
  uint16_t proto = util_read_be16(opt + 2u);
  if (proto == PROTO_PAP)
    return 1;
  return proto == PROTO_CHAP && ol >= 5u && (opt[4] == 0x05u || opt[4] == 0x81u);
}

static int lcp_auth_option_allowed(const uint8_t *opt, uint8_t ol, int required_auth) {
  if (!lcp_auth_option_supported(opt, ol))
    return 0;
  if (required_auth < 0)
    return 1;
  uint16_t proto = util_read_be16(opt + 2u);
  ppp_auth_kind_t kind = proto == PROTO_PAP ? PPP_AUTH_PAP : (opt[4] == 0x81u ? PPP_AUTH_MSCHAPV2 : PPP_AUTH_CHAP_MD5);
  return (int)kind == required_auth;
}

/* Read Authentication-Protocol from peer LCP Configure-Request ([lcp] = first byte is code). */
static int lcp_parse_peer_auth_for_policy(const uint8_t *lcp, size_t lcp_len, int required_auth, ppp_auth_kind_t *out,
                                          int *saw_auth_opt_out) {
  if (saw_auth_opt_out != NULL)
    *saw_auth_opt_out = 0;
  if (lcp_len < 6u || out == NULL)
    return -1;
  const uint8_t *opts = lcp + 4u;
  size_t rem = lcp_len - 4u;
  size_t i = 0;
  while (i + 2u <= rem) {
    uint8_t t = opts[i];
    uint8_t ol = opts[i + 1u];
    if (ol < 2u || i + (size_t)ol > rem)
      break;
    if (t == 3u && saw_auth_opt_out != NULL)
      *saw_auth_opt_out = 1;
    /* Unsupported or policy-disallowed protocols are Configure-Nak'd, never adopted. */
    if (t == 3u && lcp_auth_option_allowed(opts + i, ol, required_auth)) {
      uint16_t proto = util_read_be16(opts + i + 2u);
      if (proto == PROTO_PAP)
        *out = PPP_AUTH_PAP;
      else
        *out = opts[i + 4u] == 0x81u ? PPP_AUTH_MSCHAPV2 : PPP_AUTH_CHAP_MD5;
      return 0;
    }
    i += (size_t)ol;
  }
  return -1;
}

static int lcp_nak_wants_pap(const uint8_t *opt, size_t opt_len) {
  size_t i = 0;
  while (i + 2 <= opt_len) {
    uint8_t t = opt[i];
    uint8_t l = opt[i + 1];
    if (l < 2 || i + l > opt_len)
      break;
    if (t == 3 && l >= 4 && opt[i + 2] == 0xc0 && opt[i + 3] == 0x23)
      return 1;
    i += l;
  }
  return 0;
}

/* Applies RFC1661 Configure-Reject payload to our outgoing Configure-Request option set. */
/** Peer LCP Configure-Request: option type 8 = Address-and-Control-Field-Compression (RFC 1661). */
static void lcp_peer_cr_note_acfc(const uint8_t *lcp, size_t lcp_len, int *lcp_acfc_out) {
  if (lcp_len < 6u || lcp_acfc_out == NULL)
    return;
  const uint8_t *opts = lcp + 4u;
  size_t rem = lcp_len - 4u;
  size_t i = 0;
  while (i + 2u <= rem) {
    uint8_t t = opts[i];
    uint8_t ol = opts[i + 1u];
    if (ol < 2u || i + (size_t)ol > rem)
      break;
    if (t == 8u) {
      *lcp_acfc_out = 1;
      return;
    }
    i += (size_t)ol;
  }
}

/** Peer LCP Configure-Request: option type 7 = Protocol-Field-Compression (RFC 1661). */
static void lcp_peer_cr_note_pfc(const uint8_t *lcp, size_t lcp_len, int *lcp_pfc_out) {
  if (lcp_len < 6u || lcp_pfc_out == NULL)
    return;
  const uint8_t *opts = lcp + 4u;
  size_t rem = lcp_len - 4u;
  size_t i = 0;
  while (i + 2u <= rem) {
    uint8_t t = opts[i];
    uint8_t ol = opts[i + 1u];
    if (ol < 2u || i + (size_t)ol > rem)
      break;
    if (t == 7u) {
      *lcp_pfc_out = 1;
      return;
    }
    i += (size_t)ol;
  }
}

/**
 * Build an LCP Configure-Reject for peer Configure-Request options disallowed by policy or tunnel type:
 * - FCS-Alternatives (9), Numbered-Mode (11), Callback (13) are always rejected over IP tunnels.
 * - Magic-Number (5), PFC (7), ACFC (8), Self-Describing-Padding (10) are rejected when LCP extensions are Off.
 * - Multilink MRRU (17), SSNHF (18), Endpoint Discriminator (19) are rejected when Multilink is Off.
 * @return reject frame length (>0) when something must be rejected, 0 when the request can be acked, -1 on error.
 */
static int lcp_build_reject_for_policy(const uint8_t *frame, size_t prefix, const uint8_t *body, size_t body_len,
                                       int lcp_ext_mode, int multilink_mode, uint8_t *out, size_t cap) {
  if (body_len < 6u)
    return -1;
  uint16_t lcp_len = util_read_be16(body + 4);
  if (lcp_len < 4u || 2u + (size_t)lcp_len > body_len || prefix + 6u > cap)
    return -1;
  int lcp_ext_off = (lcp_ext_mode == TUNNEL_PPP_POLICY_OFF);
  int ml_off = (multilink_mode == TUNNEL_PPP_POLICY_OFF);
  memcpy(out, frame, prefix + 2u); /* address/control (if any) + protocol */
  size_t o = prefix + 2u;
  out[o++] = 4u; /* Configure-Reject */
  out[o++] = body[3];
  size_t len_pos = o;
  o += 2u;
  const uint8_t *opts = body + 6u;
  size_t rem = (size_t)lcp_len - 4u;
  size_t i = 0u;
  int rejected = 0;
  while (i + 2u <= rem) {
    uint8_t t = opts[i];
    uint8_t ol = opts[i + 1u];
    if (ol < 2u || i + (size_t)ol > rem)
      return -1;
    int reject_opt = 0;
    if (t == PPP_LCP_OPT_FCS_ALT || t == PPP_LCP_OPT_NUMBERED_MODE || t == PPP_LCP_OPT_CALLBACK) {
      reject_opt = 1;
    } else if (t == PPP_LCP_OPT_MAGIC) {
      reject_opt = lcp_ext_off || (ol != 6u);
    } else if (t == PPP_LCP_OPT_PFC || t == PPP_LCP_OPT_ACFC || t == PPP_LCP_OPT_SDP) {
      reject_opt = lcp_ext_off;
    } else if (t == PPP_LCP_OPT_MRRU) {
      reject_opt = ml_off || (ol != 4u) || (util_read_be16(opts + i + 2u) < 64u);
    } else if (t == PPP_LCP_OPT_SHORT_SEQ) {
      reject_opt = ml_off;
    } else if (t == PPP_LCP_OPT_ENDPOINT_DISC) {
      reject_opt = ml_off || (ol < 3u);
    }
    if (reject_opt) {
      if (o + ol > cap)
        return -1;
      memcpy(out + o, opts + i, ol);
      o += ol;
      rejected = 1;
    }
    i += (size_t)ol;
  }
  if (!rejected)
    return 0;
  util_write_be16(out + len_pos, (uint16_t)(o - prefix - 2u));
  return (int)o;
}

static int lcp_build_magic_loopback_nak(const uint8_t *frame, size_t prefix, const uint8_t *body, uint32_t new_magic,
                                        uint8_t *out, size_t cap) {
  if (frame == NULL || body == NULL || prefix + 12u > cap)
    return -1;
  memcpy(out, frame, prefix + 2u);
  size_t o = prefix + 2u;
  out[o++] = 3u; /* Configure-Nak */
  out[o++] = body[3];
  util_write_be16(out + o, 10u);
  o += 2u;
  out[o++] = PPP_LCP_OPT_MAGIC;
  out[o++] = 6u;
  util_write_be32(out + o, new_magic);
  o += 4u;
  return (int)o;
}

/**
 * Build an LCP Configure-Nak suggesting MS-CHAPv2 when the peer Configure-Request asks us to authenticate with a
 * protocol this client does not implement. pppd without require-* options (plain `auth`) proposes
 * EAP first and falls back on a Nak; acking EAP leaves the server's EAP Identity requests unanswered.
 * Same framing contract as lcp_build_reject_for_policy(); call it only when nothing needs rejecting (RFC 1661).
 * @return nak frame length (>0) when the auth option must be refused, 0 when the request can be acked, -1 on error.
 */
static int lcp_build_nak_for_disallowed_auth(const uint8_t *frame, size_t prefix, const uint8_t *body, size_t body_len,
                                             int required_auth, uint8_t *out, size_t cap) {
  if (body_len < 6u)
    return -1;
  uint16_t lcp_len = util_read_be16(body + 4);
  if (lcp_len < 4u || 2u + (size_t)lcp_len > body_len || prefix + 11u > cap)
    return -1;
  const uint8_t *opts = body + 6u;
  size_t rem = (size_t)lcp_len - 4u;
  size_t i = 0;
  int disallowed = 0;
  while (i + 2u <= rem) {
    uint8_t t = opts[i];
    uint8_t ol = opts[i + 1u];
    if (ol < 2u || i + (size_t)ol > rem)
      return -1;
    if (t == 3u && !lcp_auth_option_allowed(opts + i, ol, required_auth))
      disallowed = 1;
    i += (size_t)ol;
  }
  if (!disallowed)
    return 0;
  memcpy(out, frame, prefix + 2u); /* address/control (if any) + protocol */
  size_t o = prefix + 2u;
  out[o++] = 3; /* Configure-Nak */
  out[o++] = body[3];
  if (required_auth == (int)PPP_AUTH_PAP) {
    util_write_be16(out + o, 8u);
    o += 2u;
    out[o++] = 3; /* Authentication-Protocol: PAP (0xc023) */
    out[o++] = 4;
    out[o++] = 0xc0;
    out[o++] = 0x23;
    return (int)o;
  }
  util_write_be16(out + o, 9u);
  o += 2u;
  out[o++] = 3; /* Authentication-Protocol: CHAP (0xc223) */
  out[o++] = 5;
  out[o++] = 0xc2;
  out[o++] = 0x23;
  out[o++] = (required_auth == (int)PPP_AUTH_CHAP_MD5) ? 0x05u : 0x81u;
  return (int)o;
}

/* Set once LCP is negotiated: late peer Configure-Requests (retransmits that crossed our Ack) are acked
 * inside recv_ppp() so the server does not time out LCP while we wait for CHAP/IPCP. */

#define PPP_DEFAULT_LINK_MTU 1450u
#define PPP_UNNEGOTIATED_FALLBACK_MTU 1280u

static uint16_t ppp_clamp_mtu(uint16_t mtu) {
  if (mtu < 576u)
    return 576u;
  if (mtu > 1500u)
    return 1500u;
  return mtu;
}

static uint16_t ppp_sanitize_link_mtu(int tun_mtu) {
  if (tun_mtu <= 0)
    return PPP_DEFAULT_LINK_MTU;
  if (tun_mtu < 576)
    return 576u;
  if (tun_mtu > 1500)
    return 1500u;
  return (uint16_t)tun_mtu;
}

static uint16_t ppp_tcp_mss_for_link_mtu(uint16_t link_mtu) {
  return link_mtu > 40u ? (uint16_t)(link_mtu - 40u) : 536u;
}

static uint16_t ppp_tcp_mss_v6_for_link_mtu(uint16_t link_mtu) {
  return link_mtu > 60u ? (uint16_t)(link_mtu - 60u) : 1220u;
}

/** Update LCP option state from a peer Configure-Nak (3) or Configure-Reject (4) and send our next CR. */
static uint16_t ppp_default_rx_mrru(uint16_t our_mru, int short_seq, int disable_ipv6) {
  uint16_t mp_overhead = (uint16_t)((short_seq ? PPP_MP_SHORT_HDR_LEN : PPP_MP_LONG_HDR_LEN) + 2u);
  uint16_t rx_mrru = (our_mru > mp_overhead) ? (uint16_t)(our_mru - mp_overhead) : PPP_MP_MIN_MRRU;
  if (!disable_ipv6 && our_mru >= 1280u && rx_mrru < 1280u)
    rx_mrru = 1280u;
  if (rx_mrru < PPP_MP_MIN_MRRU)
    rx_mrru = PPP_MP_MIN_MRRU;
  if (rx_mrru > PPP_MP_DEFAULT_MRRU)
    rx_mrru = PPP_MP_DEFAULT_MRRU;
  return rx_mrru;
}

static int ppp_lcp_apply_peer_nak_or_reject(ppp_transport_t *transport, uint8_t code, const uint8_t *p, size_t len,
                                            ppp_lcp_cr_opts_t *cr_opts, uint8_t *id, int required_auth,
                                            uint8_t *pkt_out, size_t pkt_cap, int *plen_out, int *got_ack_opt,
                                            int *mrru_rejected_out) {
  if (mrru_rejected_out != NULL)
    *mrru_rejected_out = 0;
  uint8_t rid = p[3];
  uint16_t lcp_len = util_read_be16(p + 4);
  if (code == 4u) {
    char hx[128];
    size_t lim = len < 40u ? len : 40u;
    for (size_t zi = 0; zi < lim; zi++)
      snprintf(hx + zi * 3, 4, "%02x ", p[zi]);
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp lcp: Configure-Reject id=%u len=%zu hex_prefix=%s",
                      (unsigned)rid, len, hx);
    if (lcp_len >= 4u && 2u + (size_t)lcp_len <= len) {
      int had_mrru = cr_opts->include_mrru;
      int had_short_seq = cr_opts->include_short_seq;
      int removed_accm = 0;
      int removed_auth = 0;
      ppp_lcp_apply_conf_reject_ex(p + 2u, (size_t)lcp_len, cr_opts, &removed_accm, &removed_auth);
      if (had_mrru && !cr_opts->include_mrru && mrru_rejected_out != NULL)
        *mrru_rejected_out = 1;
      if (had_short_seq && !cr_opts->include_short_seq && cr_opts->include_mrru) {
        uint16_t cap_mrru = ppp_default_rx_mrru(cr_opts->include_mru ? cr_opts->mru : 1500u, 0,
                                                transport != NULL && transport->disable_ipv6);
        if (cr_opts->mrru > cap_mrru)
          cr_opts->mrru = cap_mrru;
      }
      if (removed_accm || removed_auth) {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                          "ppp lcp: Configure-Reject removed opts accm=%d auth=%d (next CR accm=%d auth=%d mru=%d)",
                          removed_accm, removed_auth, cr_opts->include_accm, cr_opts->include_auth,
                          cr_opts->include_mru);
      }
    }
  } else if (code == 3u) {
    int has_mru_nak = 0;
    int has_auth_nak = 0;
    int has_ext_nak = 0;
    if (lcp_len >= 4u && 2u + (size_t)lcp_len <= len) {
      uint16_t nak_mru = 0u;
      if (ppp_lcp_parse_mru(p + 2u, (size_t)lcp_len, &nak_mru) == 0) {
        cr_opts->mru = ppp_clamp_mtu(nak_mru);
        has_mru_nak = 1;
        tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp lcp: Configure-Nak suggested mru=%u (adopted=%u)",
                          (unsigned)nak_mru, (unsigned)cr_opts->mru);
      }
      uint32_t nak_magic = 0u;
      if (cr_opts->include_magic &&
          ppp_lcp_parse_u32_option(p + 2u, (size_t)lcp_len, PPP_LCP_OPT_MAGIC, &nak_magic) == 0) {
        cr_opts->magic = ppp_pick_nonzero_magic(nak_magic, 0x3c3c55aau);
        has_ext_nak = 1;
      }
      uint16_t nak_mrru = 0u;
      if (cr_opts->include_mrru &&
          ppp_lcp_parse_u16_option(p + 2u, (size_t)lcp_len, PPP_LCP_OPT_MRRU, &nak_mrru) == 0) {
        if (nak_mrru < PPP_MP_MIN_MRRU)
          nak_mrru = PPP_MP_MIN_MRRU;
        if (nak_mrru > PPP_MP_MAX_MRRU)
          nak_mrru = PPP_MP_MAX_MRRU;
        cr_opts->mrru = nak_mrru;
        has_ext_nak = 1;
      }
      has_auth_nak = ppp_lcp_has_option(p + 2u, (size_t)lcp_len, 3u);
      if (has_auth_nak)
        cr_opts->include_auth = 0; /* auth is decided by the server's CR, never by ours */
    }
    if (required_auth < 0 && has_auth_nak) {
      if (lcp_len >= 4u && 2u + (size_t)lcp_len <= len && lcp_nak_wants_pap(p + 6, (size_t)lcp_len - 4u)) {
        cr_opts->auth = PPP_AUTH_PAP;
      } else {
        cr_opts->auth = PPP_AUTH_CHAP_MD5;
      }
    } else if (required_auth < 0 && !has_mru_nak && !has_ext_nak) {
      if (lcp_len >= 4u && 2u + (size_t)lcp_len <= len && lcp_nak_wants_pap(p + 6, (size_t)lcp_len - 4u)) {
        cr_opts->auth = PPP_AUTH_PAP;
      } else {
        cr_opts->auth = PPP_AUTH_CHAP_MD5;
      }
    }
  }
  if (got_ack_opt != NULL)
    *got_ack_opt = 0;
  if (mrru_rejected_out != NULL && *mrru_rejected_out && transport != NULL &&
      transport->multilink_mode == TUNNEL_PPP_POLICY_ON) {
    return 0;
  }
  (*id)++;
  int plen = ppp_lcp_build_cr_ex(pkt_out, pkt_cap, *id, cr_opts);
  if (plen < 0)
    return -1;
  *plen_out = plen;
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp lcp: resend after %s id=%u auth=%s mru=%u bytes=%d",
                    code == 4u ? "Configure-Reject" : "NAK", (unsigned)*id, ppp_auth_name(cr_opts->auth),
                    (unsigned)cr_opts->mru, plen);
  return ppp_transport_send(transport, pkt_out, (size_t)plen) < 0 ? -1 : 0;
}

/**
 * Negotiate LCP open state for the PPP link on the current transport session.
 *
 * Drives LCP Configure-Request/Ack/Nak/Reject exchange according to authentication policy,
 * LCP extensions policy (`Auto` / `Off`), and Multilink policy (`Auto` / `On` / `Off`).
 */
static int ppp_lcp_negotiate_transport(ppp_transport_t *transport, ppp_auth_kind_t *auth_out, ppp_session_t *ppp) {
  uint8_t id = 1u;
  int required_auth = ppp_effective_required_auth(transport);
  int lcp_ext_mode = transport != NULL ? transport->lcp_ext_mode : TUNNEL_PPP_POLICY_AUTO;
  int lcp_ext_enabled = (lcp_ext_mode != TUNNEL_PPP_POLICY_OFF);
  int ml_mode = transport != NULL ? transport->multilink_mode : TUNNEL_PPP_POLICY_AUTO;

  uint8_t pkt[128];
  uint16_t mtu_cap =
      (ppp != NULL && ppp->link_mtu >= 576u && ppp->link_mtu <= 1500u) ? ppp->link_mtu : PPP_DEFAULT_LINK_MTU;
  const int auto_mtu = (ppp == NULL || !ppp->link_mtu_manual);
  uint16_t peer_mru = auto_mtu ? PPP_UNNEGOTIATED_FALLBACK_MTU : 1500u;
  int lcp_peer_framing_seen = 0;

  ppp_lcp_cr_opts_t cr_opts;
  memset(&cr_opts, 0, sizeof(cr_opts));
  cr_opts.auth = required_auth >= 0 ? (ppp_auth_kind_t)required_auth : PPP_AUTH_MSCHAPV2;
  cr_opts.mru = mtu_cap;
  cr_opts.include_address_control = 1;
  cr_opts.include_mru = 1;
  cr_opts.include_accm = 1;
  cr_opts.include_auth = 0;
  /* Offer framing extensions independently of Multilink policy. */
  if (lcp_ext_enabled) {
    cr_opts.magic = ppp_pick_nonzero_magic(0u, (uint32_t)(uintptr_t)ppp);
    cr_opts.include_magic = 1;
    cr_opts.include_pfc = 1;
    cr_opts.include_acfc = 1;
  }
  if (ml_mode == TUNNEL_PPP_POLICY_ON) {
    cr_opts.include_mrru = 1;
    cr_opts.include_short_seq = 1;
    cr_opts.mrru =
        ppp_default_rx_mrru(cr_opts.mru, cr_opts.include_short_seq, transport != NULL && transport->disable_ipv6);
    cr_opts.ep_class = PPP_MP_EP_CLASS_LOCAL;
    cr_opts.ep_len = 8u;
    ppp_noncrypto_random_bytes(cr_opts.ep_addr, cr_opts.ep_len, cr_opts.magic ^ 0x4d503139u);
    cr_opts.include_endpoint_disc = 1;
  }

  /* Phase 1: send initial Configure-Request. */
  int plen = ppp_lcp_build_cr_ex(pkt, sizeof(pkt), id, &cr_opts);
  if (plen < 0)
    return -1;
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp lcp: send Configure-Request id=%u auth=%s mru=%u ext=%d ml=%d",
                    (unsigned)id, ppp_auth_name(cr_opts.auth), (unsigned)cr_opts.mru, lcp_ext_enabled, ml_mode);
  if (ppp_transport_send(transport, pkt, (size_t)plen) < 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp lcp: send Configure-Request failed id=%u", (unsigned)id);
    return -1;
  }
  long long last_cr_send_ms = ppp_now_ms();

  uint8_t in[4096];
  int got_ack = 0;
  int peer_cr_hex_done = 0;
  int peer_cr_acked = 0;
  int saw_peer_cr = 0;
  int peer_saw_auth = 0;
  int auth_nak_count = 0;
  int mrru_rejected = 0;
  int peer_mp_offered = 0;
  uint16_t peer_mrru_val = 0u;
  int peer_short_seq_val = 0;
  int peer_acfc_val = 0;
  int peer_pfc_val = 0;
  int peer_sdp_val = 0;
  uint32_t peer_magic_val = 0u;
  transport->session = ppp;
  if (ppp != NULL)
    ppp->lcp_opened = 0;

  /* Phase 2: bounded receive/process loop until BOTH Configure-Requests reach Opened state. */
  for (int round = 0; round < 24 && !(got_ack && peer_cr_acked); round++) {
    int n = ppp_transport_recv(transport, in, sizeof(in), 3000);
    if (tunnel_should_stop())
      return -1;
    if (n == -2) {
      if (required_auth >= 0 && auth_nak_count > 0) {
        tunnel_set_failure(0, 0, 0);
        return ppp_auth_mismatch_rc(transport);
      }
      if (ml_mode == TUNNEL_PPP_POLICY_ON && (mrru_rejected || !got_ack)) {
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_MULTILINK_FAILED;
      }
      return -1;
    }
    if (n < 6) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp lcp: recv below minimum n=%d round=%d", n, round);
      if (tunnel_should_stop())
        return -1;
      /* RFC 1661 Restart timer: our CR may have been sent before the server's pppd was attached to the session. */
      if (!got_ack) {
        if (ppp_transport_send(transport, pkt, (size_t)plen) < 0)
          return -1;
        last_cr_send_ms = ppp_now_ms();
        tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp lcp: timeout, retransmit Configure-Request id=%u",
                          (unsigned)id);
      }
      continue;
    }
    const uint8_t *p = in;
    size_t len = (size_t)n;
    ppp_strip(in, (size_t)n, &p, &len);
    if (len < 6 || util_read_be16(p) != PROTO_LCP)
      continue;
    ppp_log_rx_summary(p, len, "lcp");
    uint8_t code = p[2];
    uint8_t rid = p[3];
    if (code == 5u) {
      if (required_auth >= 0 && auth_nak_count > 0) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                          "ppp lcp: peer sent Terminate-Request after auth Configure-Nak (required=%s)",
                          ppp_auth_name((ppp_auth_kind_t)required_auth));
        tunnel_set_failure(0, 0, 0);
        return ppp_auth_mismatch_rc(transport);
      }
      if (ml_mode == TUNNEL_PPP_POLICY_ON && (mrru_rejected || !got_ack)) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                          "ppp lcp: peer sent Terminate-Request while Multilink is required");
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_MULTILINK_FAILED;
      }
      return -1;
    }
    if (code == LCP_CODE_IDENTIFICATION || code == LCP_CODE_TIME_REMAINING) {
      if (!lcp_ext_enabled) {
        uint8_t crej[256];
        int cl = ppp_lcp_build_code_reject_frame(crej, sizeof(crej), rid, p + 2u, len - 2u, 0, 0);
        if (cl > 0 && ppp_transport_send(transport, crej, (size_t)cl) < 0)
          return -1;
      } else {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp lcp: accepted RFC 1570 code=%u id=%u", (unsigned)code,
                          (unsigned)rid);
      }
      continue;
    }
    if (code == LCP_CODE_CODE_REJECT) {
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp lcp: received Code-Reject id=%u", (unsigned)rid);
      continue;
    }
    /* Keep answering peer liveness probes while either Configure-Request is pending. */
    if (code == LCP_CODE_ECHO_REQUEST) {
      uint8_t erep[256];
      int el = ppp_build_lcp_echo_reply_frame_with_magic(erep, sizeof(erep), p + 2u, len - 2u,
                                                         lcp_ext_enabled ? cr_opts.magic : 0u, 0, 0);
      if (el > 0 && ppp_transport_send(transport, erep, (size_t)el) < 0)
        return -1;
      continue;
    }
    if (code == 1u) {
      peer_cr_acked = 0;
      if (!lcp_peer_framing_seen) {
        lcp_peer_framing_seen = 1;
        int peer_ac = (in[0] == 0xff && in[1] == 0x03) ? 1 : 0;
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp lcp peer raw addr_ctl=%d in0=%02x in1=%02x", peer_ac, in[0],
                          in[1]);
        if (peer_ac != cr_opts.include_address_control) {
          cr_opts.include_address_control = peer_ac;
          int new_plen = ppp_lcp_build_cr_ex(pkt, sizeof(pkt), id, &cr_opts);
          if (new_plen <= 0)
            return -1;
          plen = new_plen;
        }
      }
      if (!peer_cr_hex_done) {
        peer_cr_hex_done = 1;
        char hx[80];
        size_t lim = len < 22u ? len : 22u;
        for (size_t zi = 0; zi < lim; zi++)
          snprintf(hx + zi * 3, 4, "%02x ", p[zi]);
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp lcp peer-cr first-bytes len=%zu lim=%zu: %s", len, lim, hx);
      }
      uint8_t ackbuf[256];
      uint16_t lcp_len = util_read_be16(p + 4);
      if (lcp_len < 4u || 2u + (size_t)lcp_len > len)
        continue;

      /* The peer's request selects how we authenticate; our request is unchanged. */
      ppp_auth_kind_t peer_auth = cr_opts.auth;
      int saw_auth_opt = 0;
      if (lcp_parse_peer_auth_for_policy(p + 2u, (size_t)lcp_len, required_auth, &peer_auth, &saw_auth_opt) == 0) {
        cr_opts.auth = peer_auth;
        peer_saw_auth = 1;
      }
      /* Reject prohibited options before suggesting replacements for supported ones. */
      int upgraded_mrru = 0;
      {
        uint8_t rejbuf[256];
        size_t prefix = (size_t)(p - in);
        int rl = lcp_build_reject_for_policy(in, prefix, p, len, lcp_ext_mode, ml_mode, rejbuf, sizeof(rejbuf));
        if (rl < 0)
          continue;
        if (rl > 0) {
          if (ppp_transport_send(transport, rejbuf, (size_t)rl) < 0)
            return -1;
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp lcp: rejected disallowed options in peer CR id=%u",
                            (unsigned)rid);
          continue;
        }
        if (lcp_ext_enabled && cr_opts.include_magic) {
          uint32_t pmagic = 0u;
          if (ppp_lcp_parse_u32_option(p + 2u, (size_t)lcp_len, PPP_LCP_OPT_MAGIC, &pmagic) == 0 && pmagic != 0u &&
              pmagic == cr_opts.magic) {
            uint32_t fresh = ppp_pick_nonzero_magic(pmagic, 0x11223344u);
            int nl = lcp_build_magic_loopback_nak(in, prefix, p, fresh, rejbuf, sizeof(rejbuf));
            if (nl > 0 && ppp_transport_send(transport, rejbuf, (size_t)nl) < 0)
              return -1;
            tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp lcp: detected Magic-Number loopback, sent Nak id=%u",
                              (unsigned)rid);
            continue;
          }
        }
        /* RFC 1990 / pppd interoperability: when Auto mode receives a peer MRRU offer, send a matching
         * Configure-Request with MRRU before replying so both directions negotiate Multilink symmetrically. */
        uint16_t offered_mrru = 0u;
        if (ml_mode == TUNNEL_PPP_POLICY_AUTO && !cr_opts.include_mrru && !mrru_rejected &&
            ppp_lcp_parse_u16_option(p + 2u, (size_t)lcp_len, PPP_LCP_OPT_MRRU, &offered_mrru) == 0 &&
            offered_mrru >= 64u) {
          cr_opts.include_short_seq = ppp_lcp_has_option(p + 2u, (size_t)lcp_len, PPP_LCP_OPT_SHORT_SEQ);
          cr_opts.mrru = ppp_default_rx_mrru(cr_opts.include_mru ? cr_opts.mru : 1500u, cr_opts.include_short_seq,
                                             transport != NULL && transport->disable_ipv6);
          cr_opts.include_mrru = 1;
          cr_opts.ep_class = PPP_MP_EP_CLASS_LOCAL;
          cr_opts.ep_len = 8u;
          ppp_noncrypto_random_bytes(cr_opts.ep_addr, cr_opts.ep_len, cr_opts.magic ^ 0x4d503139u);
          cr_opts.include_endpoint_disc = 1;
          id++;
          int new_plen = ppp_lcp_build_cr_ex(pkt, sizeof(pkt), id, &cr_opts);
          if (new_plen < 0)
            return -1;
          plen = new_plen;
          got_ack = 0;
          if (ppp_transport_send(transport, pkt, (size_t)plen) < 0)
            return -1;
          last_cr_send_ms = ppp_now_ms();
          upgraded_mrru = 1;
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                            "ppp lcp: peer offered MRRU=%u in Auto mode, sent symmetric Configure-Request id=%u",
                            (unsigned)offered_mrru, (unsigned)id);
        }
        rl = lcp_build_nak_for_disallowed_auth(in, prefix, p, len, required_auth, rejbuf, sizeof(rejbuf));
        if (rl < 0)
          continue;
        if (rl > 0) {
          if (required_auth >= 0 && ++auth_nak_count > 5) {
            tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                              "ppp lcp: peer refused required auth=%s after %d Configure-Naks",
                              ppp_auth_name((ppp_auth_kind_t)required_auth), auth_nak_count - 1);
            tunnel_set_failure(0, 0, 0);
            return ppp_auth_mismatch_rc(transport);
          }
          if (ppp_transport_send(transport, rejbuf, (size_t)rl) < 0)
            return -1;
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp lcp: nak'd auth in peer CR id=%u, suggested %s",
                            (unsigned)rid,
                            ppp_auth_name(required_auth >= 0 ? (ppp_auth_kind_t)required_auth : PPP_AUTH_MSCHAPV2));
          continue;
        }
      }

      /* Record extensions and Multilink options being ACKed in this peer CR. */
      peer_acfc_val = 0;
      peer_pfc_val = 0;
      peer_sdp_val = 0;
      peer_magic_val = 0u;
      peer_mp_offered = 0;
      peer_mrru_val = 0u;
      peer_short_seq_val = 0;
      if (lcp_ext_enabled) {
        lcp_peer_cr_note_acfc(p + 2u, (size_t)lcp_len, &peer_acfc_val);
        lcp_peer_cr_note_pfc(p + 2u, (size_t)lcp_len, &peer_pfc_val);
        peer_sdp_val = ppp_lcp_has_option(p + 2u, (size_t)lcp_len, PPP_LCP_OPT_SDP);
        (void)ppp_lcp_parse_u32_option(p + 2u, (size_t)lcp_len, PPP_LCP_OPT_MAGIC, &peer_magic_val);
      }
      if (ml_mode != TUNNEL_PPP_POLICY_OFF &&
          ppp_lcp_parse_u16_option(p + 2u, (size_t)lcp_len, PPP_LCP_OPT_MRRU, &peer_mrru_val) == 0) {
        peer_mp_offered = 1;
        peer_short_seq_val = ppp_lcp_has_option(p + 2u, (size_t)lcp_len, PPP_LCP_OPT_SHORT_SEQ);
      }

      size_t ack_ppp_len = 2u + (size_t)lcp_len;
      size_t prefix = (size_t)(p - in);
      size_t total_ack = prefix + ack_ppp_len;
      if (total_ack > (size_t)n || total_ack > sizeof(ackbuf))
        continue;
      memcpy(ackbuf, in, total_ack);
      if (util_read_be16(ackbuf + prefix) != PROTO_LCP)
        continue;
      ackbuf[prefix + 2u] = 2u;
      if (ppp_transport_send(transport, ackbuf, total_ack) < 0)
        return -1;
      uint16_t parsed_peer_mru = 0u;
      if (ppp_lcp_parse_mru(p + 2u, (size_t)lcp_len, &parsed_peer_mru) == 0) {
        peer_mru = ppp_clamp_mtu(parsed_peer_mru);
      } else {
        peer_mru = auto_mtu ? PPP_UNNEGOTIATED_FALLBACK_MTU : 1500u;
      }
      peer_cr_acked = 1;
      if (!got_ack && !upgraded_mrru && (saw_peer_cr || ppp_now_ms() - last_cr_send_ms >= 1000ll)) {
        if (ppp_transport_send(transport, pkt, (size_t)plen) < 0)
          return -1;
        last_cr_send_ms = ppp_now_ms();
        tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp lcp: acked peer CR id=%u, sent our Configure-Request id=%u",
                          (unsigned)rid, (unsigned)id);
      } else {
        tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp lcp: acked peer CR id=%u (awaiting reply for our CR id=%u)",
                          (unsigned)rid, (unsigned)id);
      }
      saw_peer_cr = 1;
      continue;
    }
    if (code == 2u && rid == id) {
      got_ack = 1;
      continue;
    }
    if ((code == 3u || code == 4u) && rid == id) {
      int mrru_rejected_now = 0;
      if (ppp_lcp_apply_peer_nak_or_reject(transport, code, p, len, &cr_opts, &id, required_auth, pkt, sizeof(pkt),
                                           &plen, &got_ack, &mrru_rejected_now) < 0) {
        return -1;
      }
      if (mrru_rejected_now)
        mrru_rejected = 1;
      if (mrru_rejected && ml_mode == TUNNEL_PPP_POLICY_ON) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                          "ppp lcp: peer Configure-Reject for Multilink MRRU while Multilink is On");
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_MULTILINK_FAILED;
      }
      last_cr_send_ms = ppp_now_ms();
    }
  }
  if (!(got_ack && peer_cr_acked)) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp: LCP timeout");
    if (required_auth >= 0 && auth_nak_count > 0) {
      tunnel_set_failure(0, 0, 0);
      return ppp_auth_mismatch_rc(transport);
    }
    if (ml_mode == TUNNEL_PPP_POLICY_ON && (mrru_rejected || !got_ack)) {
      tunnel_set_failure(0, 0, 0);
      return PPP_NEGOTIATE_MULTILINK_FAILED;
    }
    return -1;
  }
  if (required_auth >= 0 && !peer_saw_auth)
    cr_opts.auth = (ppp_auth_kind_t)required_auth;
  /* A single TUN MTU has to fit both negotiated receive limits and the configured cap. */
  uint16_t our_mru = cr_opts.include_mru ? cr_opts.mru : (auto_mtu ? PPP_UNNEGOTIATED_FALLBACK_MTU : 1500u);
  uint16_t effective_mtu = our_mru < peer_mru ? our_mru : peer_mru;
  if (effective_mtu > mtu_cap)
    effective_mtu = mtu_cap;
  effective_mtu = ppp_clamp_mtu(effective_mtu);

  int mp_tx = (ml_mode != TUNNEL_PPP_POLICY_OFF && peer_mp_offered) ? 1 : 0;
  int mp_rx = (ml_mode != TUNNEL_PPP_POLICY_OFF && cr_opts.include_mrru) ? 1 : 0;
  if (ml_mode == TUNNEL_PPP_POLICY_ON && !mp_tx && !mp_rx) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp lcp: Multilink required but MRRU was not negotiated");
    tunnel_set_failure(0, 0, 0);
    return PPP_NEGOTIATE_MULTILINK_FAILED;
  }

  if (ppp != NULL) {
    if (mp_tx || mp_rx) {
      uint16_t tx_mrru = peer_mrru_val ? peer_mrru_val : PPP_MP_DEFAULT_MRRU;
      uint16_t rx_mrru = cr_opts.include_mrru ? cr_opts.mrru : PPP_MP_DEFAULT_MRRU;
      if (ppp_mp_init(&ppp->mp, mp_tx, mp_rx, peer_short_seq_val, cr_opts.include_short_seq, tx_mrru, rx_mrru) != 0)
        return -1;
      if (mp_tx && mp_rx) {
        uint16_t b_mtu = tx_mrru < rx_mrru ? tx_mrru : rx_mrru;
        if (b_mtu > mtu_cap)
          b_mtu = mtu_cap;
        effective_mtu = ppp_clamp_mtu(b_mtu);
      } else if (mp_rx && !ppp->link_mtu_manual && rx_mrru < effective_mtu) {
        effective_mtu = ppp_clamp_mtu(rx_mrru);
      }
      /* On a single-link bundle where tx_mrru <= peer_mru, reserve MP header + 2B inner protocol in auto mode so
       * full-MTU packets fit in one fragment instead of splitting into 2 fragments per packet. */
      if (auto_mtu && mp_tx && tx_mrru <= peer_mru) {
        uint16_t mp_overhead = (uint16_t)((peer_short_seq_val ? PPP_MP_SHORT_HDR_LEN : PPP_MP_LONG_HDR_LEN) + 2u);
        if (peer_mru > mp_overhead) {
          uint16_t single_frag_mtu = ppp_clamp_mtu((uint16_t)(peer_mru - mp_overhead));
          if ((transport == NULL || !transport->disable_ipv6) && effective_mtu >= 1280u && single_frag_mtu < 1280u)
            single_frag_mtu = 1280u;
          if (single_frag_mtu < effective_mtu)
            effective_mtu = single_frag_mtu;
        }
      }
    }
    ppp->link_mtu = effective_mtu;
    ppp->peer_mru = peer_mru;
    ppp->tcp_mss = ppp_tcp_mss_for_link_mtu(effective_mtu);
    ppp->tcp_mss_v6 = ppp_tcp_mss_v6_for_link_mtu(effective_mtu);
    ppp->lcp_ext_mode = lcp_ext_mode;
    ppp->lcp_acfc = lcp_ext_enabled ? peer_acfc_val : 0;
    ppp->lcp_pfc = lcp_ext_enabled ? peer_pfc_val : 0;
    ppp->lcp_sdp_negotiated = lcp_ext_enabled ? peer_sdp_val : 0;
    ppp->peer_magic = lcp_ext_enabled ? peer_magic_val : 0u;
    ppp->local_magic = (lcp_ext_enabled && cr_opts.include_magic) ? cr_opts.magic : 0u;
    ppp->lcp_magic_negotiated = (ppp->local_magic != 0u);
  }
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                    "ppp lcp: acked final auth=%s acfc=%d pfc=%d magic=%d mp_tx=%d mp_rx=%d our_mru=%u peer_mru=%u "
                    "link_mtu=%u tcp_mss=%u",
                    ppp_auth_name(cr_opts.auth), ppp != NULL ? ppp->lcp_acfc : -1, ppp != NULL ? ppp->lcp_pfc : -1,
                    ppp != NULL ? ppp->lcp_magic_negotiated : 0, mp_tx, mp_rx, (unsigned)our_mru, (unsigned)peer_mru,
                    (unsigned)effective_mtu, (unsigned)ppp_tcp_mss_for_link_mtu(effective_mtu));
  *auth_out = cr_opts.auth;
  if (ppp != NULL) {
    ppp->lcp_cr_id = id;
    ppp->lcp_cr_opts = cr_opts;
    ppp->lcp_opened = 1;
  }
  return 0;
}

static int chap_md5_response(const uint8_t chap_id, const char *password, const uint8_t *chal, size_t chal_len,
                             uint8_t hash16[16]) {
  unsigned char dig[16];
  mbedtls_md5_context ctx;
  mbedtls_md5_init(&ctx);
  if (mbedtls_md5_starts_ret(&ctx) != 0) {
    mbedtls_md5_free(&ctx);
    return -1;
  }
  if (mbedtls_md5_update_ret(&ctx, &chap_id, 1) != 0) {
    mbedtls_md5_free(&ctx);
    return -1;
  }
  if (mbedtls_md5_update_ret(&ctx, (const unsigned char *)password, strlen(password)) != 0) {
    mbedtls_md5_free(&ctx);
    return -1;
  }
  if (mbedtls_md5_update_ret(&ctx, chal, chal_len) != 0) {
    mbedtls_md5_free(&ctx);
    return -1;
  }
  if (mbedtls_md5_finish_ret(&ctx, dig) != 0) {
    mbedtls_md5_free(&ctx);
    return -1;
  }
  mbedtls_md5_free(&ctx);
  memcpy(hash16, dig, 16);
  return 0;
}

static int chap_result_code(const uint8_t *p, size_t len) {
  if (len < 6 || util_read_be16(p) != PROTO_CHAP)
    return 0;
  size_t n = util_read_be16(p + 4);
  if (n < 4 || n + 2 > len)
    return 0;
  return p[2] == 3 || p[2] == 4 ? p[2] : 0;
}

static int chap_challenge_valid(const uint8_t *p, size_t len, int mschap) {
  if (len < 7)
    return 0;
  size_t n = util_read_be16(p + 4);
  size_t value = p[6];
  return n >= 5 + value && n + 2 <= len && value > 0 && (!mschap || value == 16);
}

static int chap_repeated_challenge(const uint8_t *p, size_t len, uint8_t id) {
  return len >= 7 && util_read_be16(p) == PROTO_CHAP && p[2] == 1 && p[3] == id && chap_challenge_valid(p, len, 0);
}

static int ppp_handle_lcp_terminate_in_auth(ppp_transport_t *transport, const uint8_t *p, size_t len) {
  if (len >= 6u && util_read_be16(p) == PROTO_LCP && p[2] == 5u) {
    uint8_t ack[8] = {0xff, 0x03, 0xc0, 0x21, 6u, p[3], 0x00, 0x04};
    (void)ppp_transport_send(transport, ack, sizeof(ack));
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp auth: peer sent LCP Terminate-Request id=%u", (unsigned)p[3]);
    return 1;
  }
  return 0;
}

static void mschapv2_wipe(uint8_t val49[49], uint8_t hash_hash[16], uint8_t peer_chal[16], uint8_t auth_chal[16]) {
  mbedtls_platform_zeroize(val49, 49);
  mbedtls_platform_zeroize(hash_hash, 16);
  mbedtls_platform_zeroize(peer_chal, 16);
  mbedtls_platform_zeroize(auth_chal, 16);
}

/**
 * Complete MS-CHAPv2 authentication after LCP (CHAP challenge/response/success or failure).
 *
 * Waits for CHAP Challenge (code 1), builds Response (code 2) with MS-CHAPv2 response blob, then polls for
 * Success (3) or Failure (4) carrying our CHAP identifier. Success must carry a valid RFC 2759 S= authenticator
 * response (mutual authentication). Failure parses optional peer text for diagnostics.
 *
 * @return 0 on Success; -1 on I/O error, timeout, or Failure.
 */
static int ppp_auth_mschapv2_transport(ppp_transport_t *transport, const char *user, const char *password,
                                       ppp_session_t *ppp) {
  uint8_t in[4096];
  const long long deadline = ppp_now_ms() + 80000;
  unsigned challenges = 0;
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp auth: start mschapv2");
  for (int i = 0; i < 16; i++) {
    if (ppp_now_ms() >= deadline)
      return -1;
    int n = ppp_transport_recv(transport, in, sizeof(in), 5000);
    if (n == -2 || tunnel_should_stop())
      return -1;
    if (n < 10)
      continue;
    const uint8_t *p = in;
    size_t len = (size_t)n;
    ppp_strip(in, (size_t)n, &p, &len);
    /* Abort immediately if peer tears down LCP during auth instead of waiting for timeout. */
    if (ppp_handle_lcp_terminate_in_auth(transport, p, len))
      return -1;
    if (len < 8 || util_read_be16(p) != PROTO_CHAP || p[2] != 1)
      continue;
  handle_challenge:
    if (++challenges > 16 || ppp_now_ms() >= deadline)
      return -1;
    ppp_log_rx_summary(p, len, "auth-mschapv2-challenge");
    uint8_t chap_id = p[3];
    /* plen is the CHAP Length field (code+id+length+value-size+value+name); it excludes the 2-byte PPP protocol.
     * The old check (7 + vs) silently dropped challenges without a Name field, which mpd5 (pfSense) sends. */
    if (!chap_challenge_valid(p, len, 1))
      continue;
    /* Later recv calls overwrite `in`, so keep the challenge for RFC 2759 authenticator response checks. */
    uint8_t auth_chal_copy[16];
    memcpy(auth_chal_copy, p + 7, sizeof(auth_chal_copy));
    uint8_t peer_chal[16];
    uint8_t val49[49];
    uint8_t hash_hash[16];
    if (urandom_bytes(peer_chal, sizeof(peer_chal)) != 0) {
      mschapv2_wipe(val49, hash_hash, peer_chal, auth_chal_copy);
      return -1;
    }
    if (ppp_mschapv2_response_value(user, password, auth_chal_copy, peer_chal, val49) != 0) {
      mschapv2_wipe(val49, hash_hash, peer_chal, auth_chal_copy);
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                        "ppp: MS-CHAPv2 rejected password (exceeds RFC 2759 256 UTF-16LE char limit or invalid)");
      return -1;
    }
    /* PasswordHashHash is needed for S= mutual authentication and, when enabled, MPPE keys. */
    if (ppp_mschapv2_nt_password_hash_hash(password, hash_hash) != 0) {
      mschapv2_wipe(val49, hash_hash, peer_chal, auth_chal_copy);
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp: MS-CHAPv2 password hash derivation failed");
      return -1;
    }

    uint8_t out[512];
    size_t o = 0;
    out[o++] = 0xff;
    out[o++] = 0x03;
    util_write_be16(out + o, PROTO_CHAP);
    o += 2;
    size_t chap_start = o;
    out[o++] = 2;
    out[o++] = chap_id;
    size_t lenpos = o;
    o += 2;
    out[o++] = 49;
    memcpy(out + o, val49, 49);
    o += 49;
    size_t ulen = user != NULL ? strlen(user) : 0u;
    if (user == NULL || o + ulen > sizeof(out)) {
      mschapv2_wipe(val49, hash_hash, peer_chal, auth_chal_copy);
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp: MS-CHAPv2 username exceeds response packet limit (%zu bytes)",
                        ulen);
      return -1;
    }
    memcpy(out + o, user, ulen);
    o += ulen;
    util_write_be16(out + lenpos, (uint16_t)(o - chap_start));
    if (ppp_transport_send(transport, out, o) < 0) {
      mschapv2_wipe(val49, hash_hash, peer_chal, auth_chal_copy);
      return -1;
    }

    /* Wait for CHAP Success (3) or Failure (4) after MS-CHAPv2 Response. */
    for (int j = 0; j < 16; j++) {
      if (ppp_now_ms() >= deadline) {
        mschapv2_wipe(val49, hash_hash, peer_chal, auth_chal_copy);
        return -1;
      }
      n = ppp_transport_recv(transport, in, sizeof(in), 3000);
      if (n == -2 || tunnel_should_stop()) {
        mschapv2_wipe(val49, hash_hash, peer_chal, auth_chal_copy);
        return -1;
      }
      /* Retransmit the current Response on recv timeout because the peer may have dropped it. */
      if (n < 0) {
        if (ppp_transport_send(transport, out, o) < 0) {
          mschapv2_wipe(val49, hash_hash, peer_chal, auth_chal_copy);
          return -1;
        }
        continue;
      }
      if (n < 6)
        continue;
      ppp_strip(in, (size_t)n, &p, &len);
      ppp_log_rx_summary(p, len, "auth-result");
      if (ppp_handle_lcp_terminate_in_auth(transport, p, len)) {
        mschapv2_wipe(val49, hash_hash, peer_chal, auth_chal_copy);
        return -1;
      }
      /* Peer issued a fresh Challenge ID; discard old secrets and restart from handle_challenge. */
      if (len >= 7 && util_read_be16(p) == PROTO_CHAP && p[2] == 1 && chap_challenge_valid(p, len, 0) &&
          p[3] != chap_id) {
        mschapv2_wipe(val49, hash_hash, peer_chal, auth_chal_copy);
        goto handle_challenge;
      }
      if (chap_repeated_challenge(p, len, chap_id)) {
        if (ppp_transport_send(transport, out, o) < 0) {
          mschapv2_wipe(val49, hash_hash, peer_chal, auth_chal_copy);
          return -1;
        }
        continue;
      }
      /* RFC 1994 section 4.3 / RFC 2759 section 5: results must echo our Response identifier. */
      if (chap_result_code(p, len) == 3 && p[3] == chap_id) {
        ppp_log_rx_summary(p, len, "auth-mschapv2-success");
        /* chap_result_code() guarantees 4 <= Length and Length + 2 <= len. */
        size_t msg_len = (size_t)util_read_be16(p + 4) - 4u;
        if (ppp_mschapv2_verify_authenticator_response(hash_hash, val49 + 24u, peer_chal, auth_chal_copy, user, p + 6,
                                                       msg_len) != 0) {
          tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                            "ppp: MS-CHAPv2 authenticator response missing or invalid; rejecting peer");
          tunnel_set_failure(4, 4, 0);
          mschapv2_wipe(val49, hash_hash, peer_chal, auth_chal_copy);
          return -1;
        }
        if (transport->enable_mppe && transport->mppe_mode != TUNNEL_MPPE_OFF && ppp != NULL) {
          memcpy(ppp->mschapv2_hash_hash, hash_hash, 16u);
          memcpy(ppp->mschapv2_nt_response, val49 + 24u, 24u);
          ppp->mppe_keys_ready = 1;
        }
        mschapv2_wipe(val49, hash_hash, peer_chal, auth_chal_copy);
        return 0;
      }
      if (chap_result_code(p, len) == 4 && p[3] == chap_id) {
        mschapv2_wipe(val49, hash_hash, peer_chal, auth_chal_copy);
        tunnel_set_failure(4, 4, 0);
        uint16_t chap_len = len >= 6 ? util_read_be16(p + 4) : 0u;
        ppp_mschapv2_failure_info_t failure;
        if (chap_len >= 4u && (size_t)chap_len + 2u <= len &&
            ppp_mschapv2_parse_failure(p + 6, (size_t)chap_len - 4u, &failure) == 0) {
          char err[16];
          char retry[16];
          char version[16];
          snprintf(err, sizeof(err), failure.has_error_code ? "%d" : "-", failure.error_code);
          if (failure.has_error_code)
            tunnel_set_failure(1, failure.error_code, 0);
          snprintf(retry, sizeof(retry), failure.has_retry ? "%d" : "-", failure.retry);
          snprintf(version, sizeof(version), failure.has_version ? "%d" : "-", failure.version);
          tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp: MS-CHAPv2 failure E=%s R=%s V=%s M=%s", err, retry,
                            version, failure.has_message ? failure.message : "-");
        } else {
          tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp: MS-CHAPv2 failure");
        }
        return -1;
      }
    }
    mschapv2_wipe(val49, hash_hash, peer_chal, auth_chal_copy);
    return -1;
  }
  return -1;
}

static int ppp_auth_chap_md5_transport(ppp_transport_t *transport, const char *user, const char *password) {
  uint8_t in[4096];
  const long long deadline = ppp_now_ms() + 80000;
  unsigned challenges = 0;
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp auth: start chap-md5");
  for (int i = 0; i < 16; i++) {
    if (ppp_now_ms() >= deadline)
      return -1;
    int n = ppp_transport_recv(transport, in, sizeof(in), 5000);
    if (n == -2 || tunnel_should_stop())
      return -1;
    if (n < 10)
      continue;
    const uint8_t *p = in;
    size_t len = (size_t)n;
    ppp_strip(in, (size_t)n, &p, &len);
    /* Abort auth early if peer sends LCP Terminate-Request instead of CHAP frames. */
    if (ppp_handle_lcp_terminate_in_auth(transport, p, len))
      return -1;
    if (len < 8 || util_read_be16(p) != PROTO_CHAP || p[2] != 1)
      continue;
  handle_challenge:
    if (++challenges > 16 || ppp_now_ms() >= deadline)
      return -1;
    ppp_log_rx_summary(p, len, "auth-chap-md5-challenge");
    uint8_t chap_id = p[3];
    uint8_t vs = p[6];
    /* CHAP-MD5 allows any non-zero value_size (mschap=0), unlike MS-CHAPv2's fixed 16 bytes. */
    if (!chap_challenge_valid(p, len, 0)) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "CHAP malformed challenge length=%u value_size=%u frame=%zu",
                        (unsigned)util_read_be16(p + 4), (unsigned)vs, len);
      continue;
    }
    const uint8_t *chal = p + 7;
    uint8_t md[16];
    if (chap_md5_response(chap_id, password, chal, vs, md) != 0)
      return -1;

    uint8_t out[512];
    size_t o = 0;
    out[o++] = 0xff;
    out[o++] = 0x03;
    util_write_be16(out + o, PROTO_CHAP);
    o += 2;
    size_t chap_start = o;
    out[o++] = 2;
    out[o++] = chap_id;
    size_t lenpos = o;
    o += 2;
    out[o++] = 16;
    memcpy(out + o, md, 16);
    o += 16;
    size_t ulen = user != NULL ? strlen(user) : 0u;
    if (user == NULL || o + ulen > sizeof(out)) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp: CHAP-MD5 username exceeds response packet limit (%zu bytes)",
                        ulen);
      return -1;
    }
    memcpy(out + o, user, ulen);
    o += ulen;
    util_write_be16(out + lenpos, (uint16_t)(o - chap_start));
    if (ppp_transport_send(transport, out, o) < 0)
      return -1;

    /* Poll for CHAP Success (3) or Failure (4) and retransmit Response on timeout. */
    for (int j = 0; j < 16; j++) {
      if (ppp_now_ms() >= deadline)
        return -1;
      n = ppp_transport_recv(transport, in, sizeof(in), 3000);
      if (n == -2 || tunnel_should_stop())
        return -1;
      if (n < 0) {
        if (ppp_transport_send(transport, out, o) < 0)
          return -1;
        continue;
      }
      if (n < 6)
        continue;
      ppp_strip(in, (size_t)n, &p, &len);
      ppp_log_rx_summary(p, len, "auth-result");
      if (ppp_handle_lcp_terminate_in_auth(transport, p, len))
        return -1;
      /* Restart challenge processing if peer sends a new Challenge with a different ID. */
      if (len >= 7 && util_read_be16(p) == PROTO_CHAP && p[2] == 1 && chap_challenge_valid(p, len, 0) &&
          p[3] != chap_id)
        goto handle_challenge;
      /* Resend the same Response when peer repeats the current Challenge ID after packet loss. */
      if (chap_repeated_challenge(p, len, chap_id)) {
        if (ppp_transport_send(transport, out, o) < 0)
          return -1;
        continue;
      }
      /* RFC 1994 section 4.3: ignore results that do not echo the current Response identifier. */
      if (chap_result_code(p, len) == 3 && p[3] == chap_id) {
        ppp_log_rx_summary(p, len, "auth-chap-md5-success");
        return 0;
      }
      if (chap_result_code(p, len) == 4 && p[3] == chap_id) {
        ppp_log_rx_summary(p, len, "auth-chap-md5-failure");
        tunnel_set_failure(4, 4, 0);
        return -1;
      }
    }
    return -1;
  }
  return -1;
}

static int ppp_auth_pap_transport(ppp_transport_t *transport, const char *user, const char *password) {
  if (user == NULL || password == NULL)
    return -1;
  uint8_t pap[528];
  size_t o = 0;
  pap[o++] = 0xff;
  pap[o++] = 0x03;
  util_write_be16(pap + o, PROTO_PAP);
  o += 2;
  size_t codepos = o;
  pap[o++] = 1;
  pap[o++] = 1;
  size_t lenpos = o;
  o += 2;
  size_t ulen = strlen(user);
  size_t pwlen = strlen(password);
  if (ulen > 255u || pwlen > 255u) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                      "ppp: PAP credentials exceed RFC 1334 255-byte limit (user=%zu password=%zu)", ulen, pwlen);
    mbedtls_platform_zeroize(pap, sizeof(pap));
    return -1;
  }
  pap[o++] = (uint8_t)ulen;
  memcpy(pap + o, user, ulen);
  o += ulen;
  pap[o++] = (uint8_t)pwlen;
  memcpy(pap + o, password, pwlen);
  o += pwlen;
  util_write_be16(pap + lenpos, (uint16_t)(o - codepos));
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp auth: start pap");
  int rc = -1;
  if (ppp_transport_send(transport, pap, o) < 0)
    goto out;

  uint8_t in[4096];
  for (int i = 0; i < 12; i++) {
    int n = ppp_transport_recv(transport, in, sizeof(in), 5000);
    if (n == -2 || tunnel_should_stop())
      goto out;
    if (n < 7)
      continue;
    const uint8_t *p = in;
    size_t len = (size_t)n;
    ppp_strip(in, (size_t)n, &p, &len);
    if (ppp_handle_lcp_terminate_in_auth(transport, p, len))
      goto out;
    /* Only a complete Authenticate-Nak for our request proves rejection. */
    if (len >= 7 && util_read_be16(p) == PROTO_PAP && p[2] == 3 && p[3] == 1) {
      uint16_t pap_len = util_read_be16(p + 4);
      if (pap_len >= 5 && (size_t)pap_len + 2 <= len && p[6] <= pap_len - 5) {
        tunnel_set_failure(5, 3, 0);
        goto out;
      }
    }
    if (len >= 4 && util_read_be16(p) == PROTO_PAP && p[2] == 2) {
      ppp_log_rx_summary(p, len, "auth-pap-ack");
      rc = 0;
      goto out;
    }
  }
out:
  mbedtls_platform_zeroize(pap, sizeof(pap));
  return rc;
}

static int ipcp_ipv4_is_zero(const uint8_t ip[4]) { return ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0; }

/** [ipcp] starts at IPCP Code byte; [ipcplen] is RFC 1661 Length field (Code+Id+Len+Options). */
static void ipcp_apply_conf_reject_opts(const uint8_t *ipcp, uint16_t ipcplen, int *include_ip_opt,
                                        int *include_primary_dns_opt, int *include_secondary_dns_opt,
                                        int *include_vj_opt) {
  if (ipcplen < 4u)
    return;
  const uint8_t *opts = ipcp + 4u;
  size_t rem = (size_t)ipcplen - 4u;
  size_t i = 0;
  while (i + 2u <= rem) {
    uint8_t t = opts[i];
    uint8_t ol = opts[i + 1u];
    if (ol < 2u || i + (size_t)ol > rem)
      break;
    if (t == IPCP_OPT_VJ_COMP && include_vj_opt != NULL)
      *include_vj_opt = 0;
    if (t == IPCP_OPT_IP_ADDRESS && include_ip_opt != NULL)
      *include_ip_opt = 0;
    if (t == IPCP_OPT_PRIMARY_DNS && include_primary_dns_opt != NULL)
      *include_primary_dns_opt = 0;
    if (t == IPCP_OPT_SECONDARY_DNS && include_secondary_dns_opt != NULL)
      *include_secondary_dns_opt = 0;
    i += (size_t)ol;
  }
}

typedef struct {
  int enabled;
  int allow_mppe;
  int mppe_required;
  int mppe_forbidden;
  int sw_allowed;
  int sw_required;
  uint8_t cr_id;
  int out_include_ac;
  int in_cr_mppe;
  uint32_t our_mppe_bits;
  int in_cr_deflate;
  uint8_t our_deflate_wbits;
  int in_cr_mppc;
  uint32_t our_mppc_bits;
  int peer_acked;
  int we_acked_peer;
  int peer_required_ccp;
  int peer_requested_mppe;
  int rejected;
  int activated;
  int unsupported_naks;
  int mppe_reject_count;
  int tx_mppe;
  int rx_mppe;
  int tx_algo;
  uint8_t tx_param;
  int tx_stateful;
  int rx_algo;
  uint8_t rx_param;
  int rx_stateful;
  uint8_t pkt[64];
  int plen;
  long long last_send_ms;
} ppp_ccp_neg_t;

static void ccp_init_neg(ppp_ccp_neg_t *c, const ppp_transport_t *transport, const ppp_session_t *ppp) {
  memset(c, 0, sizeof(*c));
  int sw_mode = transport != NULL ? transport->sw_compression_mode : TUNNEL_PPP_POLICY_AUTO;
  int mppe_mode = (transport != NULL && transport->enable_mppe) ? transport->mppe_mode : TUNNEL_MPPE_OFF;
  c->mppe_required = (transport != NULL && transport->enable_mppe && mppe_mode == TUNNEL_MPPE_ON) ? 1 : 0;
  c->mppe_forbidden = (transport != NULL && transport->enable_mppe && mppe_mode == TUNNEL_MPPE_OFF) ? 1 : 0;
  c->allow_mppe = (transport != NULL && transport->enable_mppe && mppe_mode != TUNNEL_MPPE_OFF && ppp != NULL &&
                   ppp->mppe_keys_ready)
                      ? 1
                      : 0;
  c->sw_allowed = (sw_mode != TUNNEL_PPP_POLICY_OFF) ? 1 : 0;
  c->sw_required = (sw_mode == TUNNEL_PPP_POLICY_ON) ? 1 : 0;
  c->enabled = (c->allow_mppe || c->sw_allowed) ? 1 : 0;
  c->cr_id = 1u;
  c->out_include_ac = 1;
  if (c->allow_mppe) {
    c->in_cr_mppe = 1;
    c->our_mppe_bits = MPPE_BIT_STATELESS | MPPE_BIT_128 | (c->sw_allowed ? MPPE_BIT_MPPC : 0u);
  } else if (c->sw_allowed) {
    c->in_cr_deflate = 1;
    c->our_deflate_wbits = 15u;
    c->in_cr_mppc = 1;
    /* RFC 2118 §2: standalone MPPC sets only bit 0 (0x00000001); stateless bit is MPPE-specific (RFC 3078). */
    c->our_mppc_bits = MPPE_BIT_MPPC;
  }
}

static int ccp_build_mppe_cr(uint8_t *out, size_t cap, uint8_t id, uint32_t mppe_bits, int include_address_control) {
  size_t o = 0u;
  if (include_address_control) {
    if (cap < 14u)
      return -1;
    out[o++] = 0xff;
    out[o++] = 0x03;
  } else {
    if (cap < 12u)
      return -1;
  }
  util_write_be16(out + o, PROTO_CCP);
  o += 2u;
  out[o++] = 1u; /* Configure-Request */
  out[o++] = id;
  util_write_be16(out + o, 10u); /* 4B CCP hdr + 6B MPPE/MPPC opt */
  o += 2u;
  out[o++] = MPPE_CCP_OPT_TYPE;
  out[o++] = MPPE_CCP_OPT_LEN;
  util_write_be32(out + o, mppe_bits);
  o += 4u;
  return (int)o;
}

static int ccp_build_cr_from_state(const ppp_ccp_neg_t *c, uint8_t *out, size_t cap) {
  size_t o = 0u;
  if (c->out_include_ac) {
    if (cap < 8u)
      return -1;
    out[o++] = 0xffu;
    out[o++] = 0x03u;
  } else {
    if (cap < 6u)
      return -1;
  }
  util_write_be16(out + o, PROTO_CCP);
  o += 2u;
  size_t code_off = o;
  out[o++] = 1u;
  out[o++] = c->cr_id;
  size_t len_mark = o;
  o += 2u;
  int has_opt = 0;
  if (c->allow_mppe && c->in_cr_mppe) {
    if (o + 6u > cap)
      return -1;
    out[o++] = MPPE_CCP_OPT_TYPE;
    out[o++] = MPPE_CCP_OPT_LEN;
    util_write_be32(out + o, c->our_mppe_bits);
    o += 4u;
    has_opt = 1;
  } else if (!c->allow_mppe) {
    if (c->in_cr_deflate) {
      if (o + 4u > cap)
        return -1;
      out[o++] = PPP_COMP_OPT_DEFLATE;
      out[o++] = 4u;
      out[o++] = (uint8_t)(((c->our_deflate_wbits - 8u) << 4u) | 8u);
      out[o++] = 0u;
      has_opt = 1;
    }
    if (c->in_cr_mppc) {
      if (o + 6u > cap)
        return -1;
      out[o++] = PPP_COMP_OPT_MPPE_MPPC;
      out[o++] = 6u;
      util_write_be32(out + o, c->our_mppc_bits);
      o += 4u;
      has_opt = 1;
    }
  }
  if (!has_opt)
    return 0;
  util_write_be16(out + len_mark, (uint16_t)(o - code_off));
  return (int)o;
}

static int ccp_build_mppe_nak(uint8_t *out, size_t cap, uint8_t id, uint32_t mppe_bits, int include_address_control) {
  int n = ccp_build_mppe_cr(out, cap, id, mppe_bits, include_address_control);
  if (n > 0)
    out[(include_address_control ? 2u : 0u) + 2u] = 3u; /* Configure-Nak */
  return n;
}

static int ccp_build_deflate_nak(uint8_t *out, size_t cap, uint8_t id, uint8_t wbits, int include_address_control) {
  size_t o = 0u;
  if (include_address_control) {
    if (cap < 12u)
      return -1;
    out[o++] = 0xffu;
    out[o++] = 0x03u;
  } else {
    if (cap < 10u)
      return -1;
  }
  util_write_be16(out + o, PROTO_CCP);
  o += 2u;
  out[o++] = 3u;
  out[o++] = id;
  util_write_be16(out + o, 8u);
  o += 2u;
  out[o++] = PPP_COMP_OPT_DEFLATE;
  out[o++] = 4u;
  out[o++] = (uint8_t)(((wbits - 8u) << 4u) | 8u);
  out[o++] = 0u;
  return (int)o;
}

static int ccp_parse_mppe_bits(const uint8_t *ccp_msg, uint16_t ccp_len, int *has_mppe_out, uint32_t *bits_out,
                               int *has_other_opts_out) {
  if (has_mppe_out != NULL)
    *has_mppe_out = 0;
  if (bits_out != NULL)
    *bits_out = 0u;
  if (has_other_opts_out != NULL)
    *has_other_opts_out = 0;
  if (ccp_msg == NULL || ccp_len < 4u)
    return -1;
  const uint8_t *opts = ccp_msg + 4u;
  size_t rem = (size_t)ccp_len - 4u;
  size_t i = 0u;
  while (i + 2u <= rem) {
    uint8_t t = opts[i];
    uint8_t ol = opts[i + 1u];
    if (ol < 2u || i + (size_t)ol > rem)
      return -1;
    if (t == MPPE_CCP_OPT_TYPE && ol == MPPE_CCP_OPT_LEN) {
      if (has_mppe_out != NULL)
        *has_mppe_out = 1;
      if (bits_out != NULL)
        *bits_out = util_read_be32(opts + i + 2u);
    } else {
      if (has_other_opts_out != NULL)
        *has_other_opts_out = 1;
    }
    i += (size_t)ol;
  }
  return 0;
}

static int ccp_build_reject_except(const uint8_t *frame, size_t prefix, const uint8_t *ccp_msg, uint16_t ccp_len,
                                   uint8_t keep_type, uint8_t *out, size_t cap) {
  if (ccp_len < 4u || prefix + 6u > cap)
    return -1;
  memcpy(out, frame, prefix + 2u);
  size_t o = prefix + 2u;
  out[o++] = 4u; /* Configure-Reject */
  out[o++] = ccp_msg[1];
  size_t len_pos = o;
  o += 2u;
  const uint8_t *opts = ccp_msg + 4u;
  size_t rem = (size_t)ccp_len - 4u;
  size_t i = 0u;
  int rejected = 0;
  int kept_once = 0;
  while (i + 2u <= rem) {
    uint8_t t = opts[i];
    uint8_t ol = opts[i + 1u];
    if (ol < 2u || i + (size_t)ol > rem)
      return -1;
    int keep = 0;
    if (keep_type != 0u && t == keep_type && !kept_once) {
      keep = 1;
      kept_once = 1;
    }
    if (!keep) {
      if (o + (size_t)ol > cap)
        return -1;
      memcpy(out + o, opts + i, (size_t)ol);
      o += (size_t)ol;
      rejected = 1;
    }
    i += (size_t)ol;
  }
  if (!rejected)
    return 0;
  util_write_be16(out + len_pos, (uint16_t)(o - prefix - 2u));
  return (int)o;
}

static int ccp_sw_active(const ppp_ccp_neg_t *c, const ppp_session_t *ppp) {
  (void)c;
  return ppp != NULL && (ppp->ccp_algo != PPP_COMP_ALGO_NONE || ppp->ccp_rx_algo != PPP_COMP_ALGO_NONE);
}

static int ccp_try_activate(ppp_ccp_neg_t *c, ppp_session_t *ppp) {
  if (ppp == NULL || !c->enabled || !c->peer_acked || !c->we_acked_peer || c->activated)
    return 0;
  int any_mppe = (c->allow_mppe && (c->tx_mppe || c->rx_mppe)) ? 1 : 0;
  if (any_mppe) {
    int mppe_stateful = (c->tx_stateful || c->rx_stateful) ? 1 : 0;
    if (ppp_mppe_init_client(&ppp->mppe, ppp->mschapv2_hash_hash, ppp->mschapv2_nt_response, mppe_stateful) != 0)
      return PPP_NEGOTIATE_MPPE_FAILED;
    if (c->tx_algo == PPP_COMP_ALGO_MPPC) {
      if (ppp_comp_init(&ppp->comp, PPP_COMP_ALGO_MPPC, mppe_stateful, 0u) != 0)
        return PPP_NEGOTIATE_COMPRESSION_FAILED;
      ppp->ccp_algo = PPP_COMP_ALGO_MPPC;
      ppp->mppe_tx_mppc = 1;
    }
    if (c->rx_algo == PPP_COMP_ALGO_MPPC) {
      if (ppp->mppe_tx_mppc) {
        ppp->ccp_rx_algo = PPP_COMP_ALGO_MPPC;
      } else {
        if (ppp_comp_init(&ppp->comp_rx, PPP_COMP_ALGO_MPPC, mppe_stateful, 0u) != 0)
          return PPP_NEGOTIATE_COMPRESSION_FAILED;
        ppp->comp_rx_separate = 1;
        ppp->ccp_rx_algo = PPP_COMP_ALGO_MPPC;
      }
      ppp->mppe_rx_mppc = 1;
    }
    tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp ccp: MPPE-128 active mode=%s tx_mppc=%d rx_mppc=%d",
                      mppe_stateful ? "stateful" : "stateless", ppp->mppe_tx_mppc, ppp->mppe_rx_mppc);
  } else {
    if (c->tx_algo != PPP_COMP_ALGO_NONE) {
      if (ppp_comp_init(&ppp->comp, (ppp_comp_algo_t)c->tx_algo, c->tx_stateful, c->tx_param) != 0)
        return PPP_NEGOTIATE_COMPRESSION_FAILED;
      ppp->ccp_algo = c->tx_algo;
    }
    if (c->rx_algo != PPP_COMP_ALGO_NONE) {
      if (c->tx_algo == c->rx_algo && c->tx_stateful == c->rx_stateful && c->tx_param == c->rx_param) {
        ppp->ccp_rx_algo = c->rx_algo;
      } else {
        if (ppp_comp_init(&ppp->comp_rx, (ppp_comp_algo_t)c->rx_algo, c->rx_stateful, c->rx_param) != 0)
          return PPP_NEGOTIATE_COMPRESSION_FAILED;
        ppp->comp_rx_separate = 1;
        ppp->ccp_rx_algo = c->rx_algo;
      }
    }
    tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                      "ppp ccp: SW compression active tx_algo=%d rx_algo=%d tx_stateful=%d rx_stateful=%d",
                      ppp->ccp_algo, ppp->ccp_rx_algo, c->tx_stateful, c->rx_stateful);
  }
  ppp->ccp_rx_reset_pending = 0;
  ppp->ccp_rx_reset_id = 1u;
  ppp->ccp_rx_reset_sent_ms = 0;
  if (ppp->mp.tx_enabled && (ppp->mppe.enabled || ppp->ccp_algo == PPP_COMP_ALGO_MPPC) && ppp->link_mtu > 580u) {
    uint16_t reduced = (uint16_t)(ppp->link_mtu - 4u);
    if (ppp->mp.tx_mrru > 4u && reduced > (uint16_t)(ppp->mp.tx_mrru - 4u))
      reduced = (uint16_t)(ppp->mp.tx_mrru - 4u);
    if (!ppp->disable_ipv6 && ppp->link_mtu >= 1280u && reduced < 1280u &&
        (ppp->mp.tx_mrru == 0u || ppp->mp.tx_mrru >= 1284u)) {
      reduced = 1280u;
    }
    ppp->link_mtu = reduced;
    ppp->tcp_mss = ppp_tcp_mss_for_link_mtu(ppp->link_mtu);
    ppp->tcp_mss_v6 = ppp_tcp_mss_v6_for_link_mtu(ppp->link_mtu);
  }
  c->activated = 1;
  return 0;
}

static int ccp_handle_peer_cr(ppp_transport_t *transport, ppp_ccp_neg_t *c, const uint8_t *in, size_t n, size_t prefix,
                              const uint8_t *ccp_msg, uint16_t ccp_len) {
  uint8_t ccp_rid = ccp_msg[1];
  int peer_ac = (in[0] == 0xff && in[1] == 0x03) ? 1 : 0;

  /* Acknowledge an empty request when compression is disabled so the peer can finish CCP. */
  if (!c->enabled) {
    int has_mppe = 0;
    uint32_t peer_bits = 0u;
    int has_other = 0;
    if (ccp_parse_mppe_bits(ccp_msg, ccp_len, &has_mppe, &peer_bits, &has_other) != 0)
      return 0;
    if (has_mppe || has_other) {
      if (has_mppe && c->mppe_forbidden)
        c->peer_requested_mppe = 1;
      uint8_t rejbuf[256];
      int rlen = ccp_build_reject_except(in, prefix, ccp_msg, ccp_len, 0u, rejbuf, sizeof(rejbuf));
      if (rlen > 0 && ppp_transport_send(transport, rejbuf, (size_t)rlen) < 0)
        return -1;
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp ccp: rejected peer CCP CR id=%u (%s)", (unsigned)ccp_rid,
                        c->mppe_forbidden ? "MPPE disabled" : "CCP disabled");
      if (has_mppe && c->mppe_forbidden && ++c->mppe_reject_count > 5) {
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_MPPE_REQUIRED_BY_PEER;
      }
    } else {
      uint8_t ackbuf[64];
      size_t total_ack = prefix + 2u + (size_t)ccp_len;
      if (total_ack <= sizeof(ackbuf) && total_ack <= n) {
        memcpy(ackbuf, in, total_ack);
        ackbuf[prefix + 2u] = 2u;
        if (ppp_transport_send(transport, ackbuf, total_ack) < 0)
          return -1;
      }
    }
    return 0;
  }

  /* Negotiate MPPC in the shared MPPE option when local policy allows encryption. */
  if (c->allow_mppe) {
    int has_mppe = 0;
    uint32_t peer_bits = 0u;
    int has_other = 0;
    if (ccp_parse_mppe_bits(ccp_msg, ccp_len, &has_mppe, &peer_bits, &has_other) != 0)
      return 0;
    if (has_other) {
      uint8_t rejbuf[256];
      int rlen = ccp_build_reject_except(in, prefix, ccp_msg, ccp_len, MPPE_CCP_OPT_TYPE, rejbuf, sizeof(rejbuf));
      if (rlen > 0 && ppp_transport_send(transport, rejbuf, (size_t)rlen) < 0)
        return -1;
      return 0;
    }
    if (!has_mppe) {
      if (c->mppe_required || c->sw_required) {
        if (++c->unsupported_naks > 3) {
          tunnel_set_failure(0, 0, 0);
          return c->mppe_required ? PPP_NEGOTIATE_MPPE_FAILED : PPP_NEGOTIATE_COMPRESSION_FAILED;
        }
        uint8_t nakbuf[32];
        uint32_t want = MPPE_BIT_STATELESS | MPPE_BIT_128 | (c->sw_allowed ? MPPE_BIT_MPPC : 0u);
        int nlen = ccp_build_mppe_nak(nakbuf, sizeof(nakbuf), ccp_rid, want, peer_ac);
        if (nlen > 0 && ppp_transport_send(transport, nakbuf, (size_t)nlen) < 0)
          return -1;
        return 0;
      }
      uint8_t ackbuf[64];
      size_t total_ack = prefix + 2u + (size_t)ccp_len;
      if (total_ack <= sizeof(ackbuf) && total_ack <= n) {
        memcpy(ackbuf, in, total_ack);
        ackbuf[prefix + 2u] = 2u;
        if (ppp_transport_send(transport, ackbuf, total_ack) < 0)
          return -1;
        c->we_acked_peer = 1;
      }
      return 0;
    }
    /* The peer's accepted options govern our transmit codec and its state across packets. */
    c->peer_required_ccp = 1;
    uint32_t want_mppc = c->sw_required ? MPPE_BIT_MPPC : (c->sw_allowed ? (peer_bits & MPPE_BIT_MPPC) : 0u);
    uint32_t expected = (peer_bits & MPPE_BIT_STATELESS) | MPPE_BIT_128 | want_mppc;
    if (peer_bits == expected && (peer_bits & MPPE_BIT_128) != 0u) {
      uint8_t ackbuf[64];
      size_t total_ack = prefix + 2u + (size_t)ccp_len;
      if (total_ack <= sizeof(ackbuf) && total_ack <= n) {
        memcpy(ackbuf, in, total_ack);
        ackbuf[prefix + 2u] = 2u;
        if (ppp_transport_send(transport, ackbuf, total_ack) < 0)
          return -1;
        c->we_acked_peer = 1;
        c->tx_mppe = 1;
        c->tx_stateful = (peer_bits & MPPE_BIT_STATELESS) == 0u ? 1 : 0;
        c->tx_algo = (peer_bits & MPPE_BIT_MPPC) != 0u ? PPP_COMP_ALGO_MPPC : PPP_COMP_ALGO_NONE;
      }
      return 0;
    }
    if ((peer_bits & MPPE_BIT_128) == 0u) {
      if (++c->unsupported_naks > 3) {
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_MPPE_FAILED;
      }
      expected = MPPE_BIT_STATELESS | MPPE_BIT_128 | (c->sw_allowed ? MPPE_BIT_MPPC : 0u);
    } else if (c->sw_required && (peer_bits & MPPE_BIT_MPPC) == 0u && ++c->unsupported_naks > 3) {
      tunnel_set_failure(0, 0, 0);
      return PPP_NEGOTIATE_COMPRESSION_FAILED;
    }
    uint8_t nakbuf[32];
    int nlen = ccp_build_mppe_nak(nakbuf, sizeof(nakbuf), ccp_rid, expected, peer_ac);
    if (nlen > 0 && ppp_transport_send(transport, nakbuf, (size_t)nlen) < 0)
      return -1;
    return 0;
  }

  /* Standalone software compression (MPPE not active). Preference: Deflate (26) > MPPC (18). */
  const uint8_t *opts = ccp_msg + 4u;
  size_t rem = (size_t)ccp_len - 4u;
  size_t i = 0u;
  uint8_t best_type = 0u;
  int has_unsupported = 0;
  int supported_count = 0;
  int saw_enc_bits = 0;
  while (i + 2u <= rem) {
    uint8_t t = opts[i];
    uint8_t ol = opts[i + 1u];
    if (ol < 2u || i + (size_t)ol > rem)
      return 0;
    int ok = 0;
    if (t == PPP_COMP_OPT_DEFLATE && ol == 4u) {
      ok = 1;
    } else if (t == PPP_COMP_OPT_MPPE_MPPC && ol == 6u) {
      uint32_t bits = util_read_be32(opts + i + 2u);
      if ((bits & (MPPE_BIT_40 | MPPE_BIT_56 | MPPE_BIT_128)) != 0u) {
        saw_enc_bits = 1;
        c->peer_requested_mppe = 1;
      } else {
        ok = 1;
      }
    }
    if (ok) {
      supported_count++;
      if (best_type == 0u || t == PPP_COMP_OPT_DEFLATE ||
          (t == PPP_COMP_OPT_MPPE_MPPC && best_type != PPP_COMP_OPT_DEFLATE)) {
        best_type = t;
      }
    } else {
      has_unsupported = 1;
    }
    i += (size_t)ol;
  }
  if (has_unsupported || supported_count > 1) {
    uint8_t rejbuf[256];
    int rlen = ccp_build_reject_except(in, prefix, ccp_msg, ccp_len, best_type, rejbuf, sizeof(rejbuf));
    if (rlen > 0 && ppp_transport_send(transport, rejbuf, (size_t)rlen) < 0)
      return -1;
    if (saw_enc_bits && c->mppe_forbidden && ++c->mppe_reject_count > 5) {
      tunnel_set_failure(0, 0, 0);
      return PPP_NEGOTIATE_MPPE_REQUIRED_BY_PEER;
    }
    return 0;
  }
  if (supported_count == 0) {
    if (c->sw_required) {
      if (++c->unsupported_naks > 3) {
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_COMPRESSION_FAILED;
      }
      uint8_t nakbuf[32];
      int nlen = ccp_build_deflate_nak(nakbuf, sizeof(nakbuf), ccp_rid, 15u, peer_ac);
      if (nlen > 0 && ppp_transport_send(transport, nakbuf, (size_t)nlen) < 0)
        return -1;
      return 0;
    }
    uint8_t ackbuf[64];
    size_t total_ack = prefix + 2u + (size_t)ccp_len;
    if (total_ack <= sizeof(ackbuf) && total_ack <= n) {
      memcpy(ackbuf, in, total_ack);
      ackbuf[prefix + 2u] = 2u;
      if (ppp_transport_send(transport, ackbuf, total_ack) < 0)
        return -1;
      c->we_acked_peer = 1;
    }
    return 0;
  }

  /* Exactly one supported option in peer CR: validate parameters, Nak if out-of-range, else Ack. */
  c->peer_required_ccp = 1;
  if (best_type == PPP_COMP_OPT_DEFLATE) {
    uint8_t wbits = (uint8_t)(((opts[2] >> 4u) & 0x0fu) + 8u);
    uint8_t method = (uint8_t)(opts[2] & 0x0fu);
    uint8_t chk = opts[3];
    if (method != 8u || chk != 0u || wbits < 9u || wbits > 15u) {
      uint8_t clamped = wbits < 9u ? 9u : (wbits > 15u ? 15u : wbits);
      uint8_t nakbuf[32];
      int nlen = ccp_build_deflate_nak(nakbuf, sizeof(nakbuf), ccp_rid, clamped, peer_ac);
      if (nlen > 0 && ppp_transport_send(transport, nakbuf, (size_t)nlen) < 0)
        return -1;
      return 0;
    }
    c->tx_algo = PPP_COMP_ALGO_DEFLATE;
    c->tx_param = wbits;
    c->tx_stateful = 1;
  } else {
    uint32_t bits = util_read_be32(opts + 2u);
    /* Standalone MPPC uses the shared option without any encryption strength bits. */
    uint32_t expected = (bits & MPPE_BIT_STATELESS) | MPPE_BIT_MPPC;
    if (bits != expected) {
      uint8_t nakbuf[32];
      int nlen = ccp_build_mppe_nak(nakbuf, sizeof(nakbuf), ccp_rid, expected, peer_ac);
      if (nlen > 0 && ppp_transport_send(transport, nakbuf, (size_t)nlen) < 0)
        return -1;
      return 0;
    }
    c->tx_algo = PPP_COMP_ALGO_MPPC;
    c->tx_param = 0u;
    c->tx_stateful = (bits & MPPE_BIT_STATELESS) == 0u ? 1 : 0;
  }
  uint8_t ackbuf[64];
  size_t total_ack = prefix + 2u + (size_t)ccp_len;
  if (total_ack <= sizeof(ackbuf) && total_ack <= n) {
    memcpy(ackbuf, in, total_ack);
    ackbuf[prefix + 2u] = 2u;
    if (ppp_transport_send(transport, ackbuf, total_ack) < 0)
      return -1;
    c->we_acked_peer = 1;
  }
  return 0;
}

static int ccp_handle_peer_ack(ppp_ccp_neg_t *c, const uint8_t *ccp_msg, uint16_t ccp_len) {
  c->peer_acked = 1;
  c->peer_required_ccp = 1;
  if (ccp_len < 4u)
    return 0;
  const uint8_t *opts = ccp_msg + 4u;
  size_t rem = (size_t)ccp_len - 4u;
  size_t i = 0u;
  while (i + 2u <= rem) {
    uint8_t t = opts[i];
    uint8_t ol = opts[i + 1u];
    if (ol < 2u || i + (size_t)ol > rem)
      break;
    if (t == MPPE_CCP_OPT_TYPE && ol == MPPE_CCP_OPT_LEN) {
      uint32_t bits = util_read_be32(opts + i + 2u);
      c->rx_mppe = c->allow_mppe ? 1 : 0;
      c->rx_stateful = (bits & MPPE_BIT_STATELESS) == 0u ? 1 : 0;
      if ((bits & MPPE_BIT_MPPC) != 0u) {
        c->rx_algo = PPP_COMP_ALGO_MPPC;
        c->rx_param = 0u;
      }
      if (c->allow_mppe)
        return 0;
    } else if (t == PPP_COMP_OPT_DEFLATE && ol == 4u) {
      uint8_t wbits = (uint8_t)(((opts[i + 2u] >> 4u) & 0x0fu) + 8u);
      if (wbits >= 9u && wbits <= 15u && (c->rx_algo == PPP_COMP_ALGO_NONE || c->tx_algo == PPP_COMP_ALGO_DEFLATE)) {
        c->rx_algo = PPP_COMP_ALGO_DEFLATE;
        c->rx_param = wbits;
        c->rx_stateful = 1;
      }
    }
    i += (size_t)ol;
  }
  return 0;
}

static int ccp_handle_peer_nak_or_reject(ppp_transport_t *transport, ppp_ccp_neg_t *c, uint8_t ccp_code,
                                         const uint8_t *ccp_msg, uint16_t ccp_len, int peer_ac) {
  /* Match peer framing when sending the revised request. */
  c->out_include_ac = peer_ac;
  if (ccp_code == 4u) {
    if (ccp_len >= 4u) {
      const uint8_t *opts = ccp_msg + 4u;
      size_t rem = (size_t)ccp_len - 4u;
      size_t i = 0u;
      while (i + 2u <= rem) {
        uint8_t t = opts[i];
        uint8_t ol = opts[i + 1u];
        if (ol < 2u || i + (size_t)ol > rem)
          break;
        if (t == MPPE_CCP_OPT_TYPE) {
          c->in_cr_mppe = 0;
          c->in_cr_mppc = 0;
        } else if (t == PPP_COMP_OPT_DEFLATE) {
          c->in_cr_deflate = 0;
        }
        i += (size_t)ol;
      }
    }
    /* Rejecting the shared MPPE option also removes MPPC from this negotiation path. */
    if (c->allow_mppe && !c->in_cr_mppe) {
      if (c->mppe_required) {
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_MPPE_FAILED;
      }
      if (c->sw_required) {
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_COMPRESSION_FAILED;
      }
      c->rejected = 1;
      c->peer_required_ccp = 0;
      return 0;
    }
    c->cr_id++;
    c->plen = ccp_build_cr_from_state(c, c->pkt, sizeof(c->pkt));
    if (c->plen <= 0) {
      if (c->sw_required) {
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_COMPRESSION_FAILED;
      }
      c->rejected = 1;
      c->peer_required_ccp = 0;
      return 0;
    }
    if (ppp_transport_send(transport, c->pkt, (size_t)c->plen) < 0)
      return -1;
    c->last_send_ms = ppp_now_ms();
    return 0;
  }

  /* Configure-Nak */
  if (c->allow_mppe) {
    int has_mppe = 0;
    uint32_t nak_bits = 0u;
    if (ccp_parse_mppe_bits(ccp_msg, ccp_len, &has_mppe, &nak_bits, NULL) != 0 || !has_mppe ||
        (nak_bits & MPPE_BIT_128) == 0u) {
      return PPP_NEGOTIATE_MPPE_FAILED;
    }
    if (c->sw_required && (nak_bits & MPPE_BIT_MPPC) == 0u) {
      tunnel_set_failure(0, 0, 0);
      return PPP_NEGOTIATE_COMPRESSION_FAILED;
    }
    /* Keep local strength and compression policy when adopting the peer's suggested mode. */
    c->our_mppe_bits =
        (nak_bits & MPPE_BIT_STATELESS) | MPPE_BIT_128 | (c->sw_allowed ? (nak_bits & MPPE_BIT_MPPC) : 0u);
    c->cr_id++;
    c->plen = ccp_build_cr_from_state(c, c->pkt, sizeof(c->pkt));
    if (c->plen <= 0 || ppp_transport_send(transport, c->pkt, (size_t)c->plen) < 0)
      return -1;
    c->last_send_ms = ppp_now_ms();
    return 0;
  }

  if (ccp_len >= 4u) {
    const uint8_t *opts = ccp_msg + 4u;
    size_t rem = (size_t)ccp_len - 4u;
    size_t i = 0u;
    int nak_deflate = 0;
    int nak_mppc = 0;
    uint8_t nak_deflate_wbits = c->our_deflate_wbits;
    uint32_t nak_mppc_bits = c->our_mppc_bits;
    while (i + 2u <= rem) {
      uint8_t t = opts[i];
      uint8_t ol = opts[i + 1u];
      if (ol < 2u || i + (size_t)ol > rem)
        break;
      if (t == PPP_COMP_OPT_DEFLATE && ol == 4u) {
        uint8_t wbits = (uint8_t)(((opts[i + 2u] >> 4u) & 0x0fu) + 8u);
        nak_deflate = 1;
        nak_deflate_wbits = wbits < 9u ? 9u : (wbits > 15u ? 15u : wbits);
      } else if (t == PPP_COMP_OPT_MPPE_MPPC && ol == 6u) {
        uint32_t bits = util_read_be32(opts + i + 2u);
        nak_mppc = 1;
        nak_mppc_bits = (bits & MPPE_BIT_STATELESS) | MPPE_BIT_MPPC;
      }
      i += (size_t)ol;
    }
    if (nak_deflate || nak_mppc) {
      c->in_cr_deflate = nak_deflate;
      c->in_cr_mppc = nak_mppc;
      c->our_deflate_wbits = nak_deflate_wbits;
      c->our_mppc_bits = nak_mppc_bits;
    }
  }
  c->cr_id++;
  c->plen = ccp_build_cr_from_state(c, c->pkt, sizeof(c->pkt));
  if (c->plen <= 0 || ppp_transport_send(transport, c->pkt, (size_t)c->plen) < 0)
    return -1;
  c->last_send_ms = ppp_now_ms();
  return 0;
}

/**
 * Validate and Acknowledge a peer IPCP Configure-Request (0x8021 code=1).
 * Shared by handshake and dataplane paths so retransmitted peer CRs still open peer IPCP.
 * @return 0 when Configure-Ack sent, 1 when malformed/ignored/rejected, -1 on transport send error.
 */
static int ppp_ipcp_reply_peer_cr(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *frame,
                                  size_t frame_len, const uint8_t *ipcp_proto_ptr, size_t ipcp_proto_len,
                                  int *framing_seen, int *include_ac, int allow_vj, int *peer_wants_vj_out,
                                  uint8_t *peer_vj_max_slot_out, int *peer_vj_comp_slot_out) {
  if (transport == NULL || frame == NULL || ipcp_proto_ptr == NULL || ipcp_proto_len < 6u || ipcp_proto_ptr < frame ||
      util_read_be16(ipcp_proto_ptr) != PROTO_IPCP || ipcp_proto_ptr[2] != 1u) {
    return 1;
  }
  uint16_t ipcplen = util_read_be16(ipcp_proto_ptr + 4u);
  if (ipcplen < 4u || 2u + (size_t)ipcplen > ipcp_proto_len)
    return 1;
  if (framing_seen != NULL && !*framing_seen) {
    *framing_seen = 1;
    if (include_ac != NULL) {
      *include_ac = (frame_len >= 2u && frame[0] == 0xff && frame[1] == 0x03) ? 1 : 0;
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ipcp peer framing addr_ctl=%d", *include_ac);
    }
  }

  /* Check for IPCP Option 2 (VJ compression): reject when disallowed or unsupported format. */
  const uint8_t *opts = ipcp_proto_ptr + 6u;
  size_t rem = (size_t)ipcplen - 4u;
  size_t prefix = (size_t)(ipcp_proto_ptr - frame);
  uint8_t rejbuf[256];
  size_t ro = prefix + 2u;
  int reject_vj = 0;
  if (prefix + 6u <= sizeof(rejbuf)) {
    memcpy(rejbuf, frame, prefix + 2u);
    rejbuf[ro++] = 4u; /* Configure-Reject */
    rejbuf[ro++] = ipcp_proto_ptr[3];
    size_t rlen_pos = ro;
    ro += 2u;
    size_t oi = 0u;
    while (oi + 2u <= rem) {
      uint8_t t = opts[oi];
      uint8_t ol = opts[oi + 1u];
      if (ol < 2u || oi + (size_t)ol > rem)
        return 1;
      if (t == IPCP_OPT_VJ_COMP) {
        int bad_vj = (ol != 4u && ol != 6u) || util_read_be16(opts + oi + 2u) != PROTO_VJ_COMP;
        if (!allow_vj || bad_vj) {
          if (ro + (size_t)ol > sizeof(rejbuf))
            return 1;
          memcpy(rejbuf + ro, opts + oi, (size_t)ol);
          ro += (size_t)ol;
          reject_vj = 1;
        }
      }
      oi += (size_t)ol;
    }
    if (reject_vj) {
      util_write_be16(rejbuf + rlen_pos, (uint16_t)(ro - prefix - 2u));
      if (ppp_transport_send(transport, rejbuf, ro) < 0)
        return -1;
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp ipcp: rejected VJ option in peer CR id=%u",
                        (unsigned)ipcp_proto_ptr[3]);
      return 1;
    }
  }

  if (allow_vj && peer_wants_vj_out != NULL) {
    uint8_t vmax = 15u;
    int vcomp = 0;
    if (ppp_ipcp_parse_vj(ipcp_proto_ptr + 2u, ipcplen, &vmax, &vcomp) == 0) {
      *peer_wants_vj_out = 1;
      if (peer_vj_max_slot_out != NULL)
        *peer_vj_max_slot_out = vmax;
      if (peer_vj_comp_slot_out != NULL)
        *peer_vj_comp_slot_out = vcomp;
    }
  }

  uint8_t peer_gw[4];
  if (ppp != NULL && ppp_ipcp_opts_first_ipv4_option(ipcp_proto_ptr + 2u, ipcplen, IPCP_OPT_IP_ADDRESS, peer_gw) == 0) {
    memcpy(ppp->peer_ip, peer_gw, 4);
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ipcp: peer Configure-Request IP=%u.%u.%u.%u",
                      (unsigned)peer_gw[0], (unsigned)peer_gw[1], (unsigned)peer_gw[2], (unsigned)peer_gw[3]);
  }
  uint8_t ackbuf[256];
  size_t total_ack = prefix + 2u + (size_t)ipcplen;
  if (total_ack > frame_len || total_ack > sizeof(ackbuf))
    return 1;
  memcpy(ackbuf, frame, total_ack);
  ackbuf[prefix + 2u] = 2u;
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ipcp: sending Configure-Ack for peer id=%u",
                    (unsigned)ipcp_proto_ptr[3]);
  if (ppp_transport_send(transport, ackbuf, total_ack) < 0)
    return -1;
  return 0;
}

static void ppp_init_random_iid(uint8_t iid[8]) {
  ppp_noncrypto_random_bytes(iid, 8u, 0x36363636u);
  /* RFC 5072 section 4.1: clear u (0x02) and g (0x01) bits; ensure non-zero. */
  iid[0] &= 0xfcu;
  int all_zero = 1;
  for (size_t i = 0u; i < 8u; i++) {
    if (iid[i] != 0u) {
      all_zero = 0;
      break;
    }
  }
  if (all_zero)
    iid[7] = 0x01u;
}

static int ppp_iid_is_zero(const uint8_t iid[8]) {
  for (size_t i = 0u; i < 8u; i++) {
    if (iid[i] != 0u)
      return 0;
  }
  return 1;
}

/**
 * Validate and reply to a peer IPV6CP Configure-Request (0x8057 code=1, RFC 5072).
 * @return 0 when Configure-Ack sent, 1 when malformed/ignored/Nak/Reject sent, -1 on transport send error.
 */
static int ppp_ipv6cp_reply_peer_cr(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *frame,
                                    size_t frame_len, const uint8_t *ipv6cp_proto_ptr, size_t ipv6cp_proto_len,
                                    int *framing_seen, int *include_ac, const uint8_t local_iid[8]) {
  if (transport == NULL || frame == NULL || ipv6cp_proto_ptr == NULL || ipv6cp_proto_len < 6u ||
      ipv6cp_proto_ptr < frame || util_read_be16(ipv6cp_proto_ptr) != PROTO_IPV6CP || ipv6cp_proto_ptr[2] != 1u) {
    return 1;
  }
  uint16_t v6len = util_read_be16(ipv6cp_proto_ptr + 4u);
  if (v6len < 4u || 2u + (size_t)v6len > ipv6cp_proto_len)
    return 1;
  if (framing_seen != NULL && !*framing_seen) {
    *framing_seen = 1;
    if (include_ac != NULL) {
      *include_ac = (frame_len >= 2u && frame[0] == 0xff && frame[1] == 0x03) ? 1 : 0;
    }
  }

  const uint8_t *opts = ipv6cp_proto_ptr + 6u;
  size_t rem = (size_t)v6len - 4u;
  size_t prefix = (size_t)(ipv6cp_proto_ptr - frame);

  /* Reject any option other than Interface-Identifier (Option 1, len 10), e.g., Option 2 compression. */
  uint8_t rejbuf[256];
  size_t ro = prefix + 2u;
  int has_rej = 0;
  if (prefix + 6u <= sizeof(rejbuf)) {
    memcpy(rejbuf, frame, prefix + 2u);
    rejbuf[ro++] = 4u; /* Configure-Reject */
    rejbuf[ro++] = ipv6cp_proto_ptr[3];
    size_t rlen_pos = ro;
    ro += 2u;
    size_t oi = 0u;
    while (oi + 2u <= rem) {
      uint8_t t = opts[oi];
      uint8_t ol = opts[oi + 1u];
      if (ol < 2u || oi + (size_t)ol > rem)
        return 1;
      if (t != IPV6CP_OPT_IFACE_ID || ol != 10u) {
        if (ro + (size_t)ol > sizeof(rejbuf))
          return 1;
        memcpy(rejbuf + ro, opts + oi, (size_t)ol);
        ro += (size_t)ol;
        has_rej = 1;
      }
      oi += (size_t)ol;
    }
    if (has_rej) {
      util_write_be16(rejbuf + rlen_pos, (uint16_t)(ro - prefix - 2u));
      if (ppp_transport_send(transport, rejbuf, ro) < 0)
        return -1;
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp ipv6cp: rejected unsupported options in peer CR id=%u",
                        (unsigned)ipv6cp_proto_ptr[3]);
      return 1;
    }
  }

  uint8_t peer_iid[8];
  if (ppp_ipv6cp_parse_iid(ipv6cp_proto_ptr + 2u, v6len, peer_iid) == 0) {
    if (ppp_iid_is_zero(peer_iid) || (local_iid != NULL && memcmp(peer_iid, local_iid, 8u) == 0)) {
      uint8_t nak_iid[8];
      for (int attempt = 0; attempt < 4; attempt++) {
        ppp_init_random_iid(nak_iid);
        if (local_iid == NULL || memcmp(nak_iid, local_iid, 8u) != 0)
          break;
      }
      uint8_t nakbuf[32];
      if (prefix + 16u > sizeof(nakbuf))
        return 1;
      memcpy(nakbuf, frame, prefix + 2u);
      nakbuf[prefix + 2u] = 3u; /* Configure-Nak */
      nakbuf[prefix + 3u] = ipv6cp_proto_ptr[3];
      util_write_be16(nakbuf + prefix + 4u, 14u);
      nakbuf[prefix + 6u] = IPV6CP_OPT_IFACE_ID;
      nakbuf[prefix + 7u] = 10u;
      memcpy(nakbuf + prefix + 8u, nak_iid, 8u);
      if (ppp_transport_send(transport, nakbuf, prefix + 16u) < 0)
        return -1;
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ipv6cp: sent Configure-Nak for zero/colliding peer IID");
      return 1;
    }
    if (ppp != NULL)
      memcpy(ppp->peer_iid, peer_iid, 8u);
  }

  uint8_t ackbuf[256];
  size_t total_ack = prefix + 2u + (size_t)v6len;
  if (total_ack > frame_len || total_ack > sizeof(ackbuf))
    return 1;
  memcpy(ackbuf, frame, total_ack);
  ackbuf[prefix + 2u] = 2u; /* Configure-Ack */
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ipv6cp: sending Configure-Ack for peer id=%u",
                    (unsigned)ipv6cp_proto_ptr[3]);
  if (ppp_transport_send(transport, ackbuf, total_ack) < 0)
    return -1;
  return 0;
}

typedef struct {
  ppp_transport_t *transport;
  ppp_session_t *ppp;
} ppp_v6_autoconfig_ctx_t;

static int ppp_v6_ac_send_ipv6(void *ctx, const uint8_t *ip6_pkt, size_t len) {
  ppp_v6_autoconfig_ctx_t *ac = (ppp_v6_autoconfig_ctx_t *)ctx;
  return ppp_encapsulate_and_send_over_transport(ac->transport, ac->ppp, ip6_pkt, len) < 0 ? -1 : 0;
}

static int ppp_send_lcp_protocol_reject_transport(ppp_transport_t *transport, ppp_session_t *ppp,
                                                  uint16_t rejected_proto, const uint8_t *rejected_info,
                                                  size_t rejected_info_len);
static int ppp_send_ccp_reset_transport(ppp_transport_t *transport, ppp_session_t *ppp, uint8_t code, uint8_t id);

static ppp_comp_state_t *ppp_session_rx_comp(ppp_session_t *ppp) {
  if (ppp == NULL)
    return NULL;
  return ppp->comp_rx_separate ? &ppp->comp_rx : &ppp->comp;
}

static void ppp_maybe_send_ccp_reset(ppp_transport_t *transport, ppp_session_t *ppp, int64_t now_ms) {
  if (ppp == NULL)
    return;
  ppp_comp_clear_ooo(ppp_session_rx_comp(ppp));
  if (!ppp->ccp_rx_reset_pending || (now_ms - ppp->ccp_rx_reset_sent_ms) >= 1000ll) {
    if (!ppp->ccp_rx_reset_pending) {
      ppp->ccp_rx_reset_pending = 1;
      if (ppp->ccp_rx_reset_id == 0u)
        ppp->ccp_rx_reset_id = 1u;
      ppp->ccp_rx_reset_id++;
      if (ppp->ccp_rx_reset_id == 0u)
        ppp->ccp_rx_reset_id = 1u;
    }
    ppp->ccp_rx_reset_sent_ms = now_ms;
    if (transport != NULL)
      (void)ppp_send_ccp_reset_transport(transport, ppp, CCP_CODE_RESET_REQUEST, ppp->ccp_rx_reset_id);
  }
}

static void ppp_handle_ccp_reset_frame(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *msg, size_t len) {
  if (ppp == NULL || msg == NULL || len < 4u)
    return;
  if (msg[0] == CCP_CODE_RESET_REQUEST) {
    int ack_reset = 0;
    if (ppp->mppe.enabled) {
      ppp_mppe_note_tx_reset(&ppp->mppe);
      ack_reset = 1;
    }
    if (ppp->comp.enabled) {
      ppp_comp_note_tx_reset(&ppp->comp);
      ack_reset = 1;
    }
    if (ack_reset && transport != NULL)
      (void)ppp_send_ccp_reset_transport(transport, ppp, CCP_CODE_RESET_ACK, msg[1]);
  } else if (msg[0] == CCP_CODE_RESET_ACK) {
    if (!ppp->ccp_rx_reset_pending || msg[1] != ppp->ccp_rx_reset_id)
      return;
    ppp->ccp_rx_reset_pending = 0;
    ppp_comp_note_rx_reset(ppp_session_rx_comp(ppp));
  }
}

static void ppp_note_rx_uncompressed_proto(ppp_session_t *ppp, uint16_t proto, const uint8_t *payload,
                                           size_t payload_len) {
  if (ppp == NULL || ppp->ccp_rx_reset_pending)
    return;
  ppp_comp_state_t *rx_comp = ppp_session_rx_comp(ppp);
  if (rx_comp != NULL && rx_comp->enabled && rx_comp->algo == PPP_COMP_ALGO_DEFLATE && payload_len <= 4100u) {
    uint8_t raw_inner[4104];
    util_write_be16(raw_inner, proto);
    if (payload_len > 0u && payload != NULL)
      memcpy(raw_inner + 2u, payload, payload_len);
    (void)ppp_comp_note_rx_uncompressed(rx_comp, raw_inner, 2u + payload_len);
  }
}

static int ppp_unwrap_mppe_or_comp(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *p, size_t len,
                                   uint8_t *out, size_t cap, size_t *out_len) {
  if (ppp == NULL || p == NULL || out == NULL || out_len == NULL)
    return -1;
  *out_len = 0u;
  ppp_comp_state_t *rx_comp = ppp_session_rx_comp(ppp);
  int64_t now_ms = (int64_t)ppp_now_ms();
  if (ppp->mppe.enabled) {
    uint8_t decrypted[4200];
    size_t dec_len = 0u;
    uint8_t wire_flags = 0u;
    uint16_t wire_ccount = 0u;
    int drc = ppp_mppe_decrypt_with_flags(&ppp->mppe, p, len, decrypted, sizeof(decrypted), &dec_len, &wire_flags,
                                          &wire_ccount);
    if (drc == PPP_MPPE_DECRYPT_NEED_RESET) {
      ppp_vj_note_rx_error(&ppp->vj);
      ppp_maybe_send_ccp_reset(transport, ppp, now_ms);
      return -1;
    }
    if (drc != PPP_MPPE_DECRYPT_OK || dec_len == 0u)
      return -1;
    if (ppp->mppe_rx_mppc && rx_comp != NULL && rx_comp->enabled) {
      size_t ulen = 0u;
      int crc = ppp_comp_mppc_decompress_body(rx_comp, wire_flags, wire_ccount, decrypted, dec_len, out, cap, &ulen);
      if (crc == PPP_COMP_NEED_RESET) {
        ppp_vj_note_rx_error(&ppp->vj);
        ppp_maybe_send_ccp_reset(transport, ppp, now_ms);
        return -1;
      }
      if (crc != PPP_COMP_OK || ulen < 2u)
        return -1;
      ppp->ccp_rx_reset_pending = 0;
      *out_len = ulen;
      return 0;
    }
    if (dec_len > cap)
      return -1;
    ppp->ccp_rx_reset_pending = 0;
    memcpy(out, decrypted, dec_len);
    *out_len = dec_len;
    return 0;
  }

  if (rx_comp != NULL && rx_comp->enabled) {
    if (ppp->ccp_rx_reset_pending && rx_comp->algo != PPP_COMP_ALGO_MPPC) {
      ppp_maybe_send_ccp_reset(transport, ppp, now_ms);
      return -1;
    }
    size_t ulen = 0u;
    int crc = ppp_comp_decompress_with_reorder(rx_comp, p, len, now_ms, out, cap, &ulen);
    if (crc == PPP_COMP_QUEUED || crc == PPP_COMP_STALE)
      return -1;
    if (crc == PPP_COMP_NEED_RESET) {
      ppp_vj_note_rx_error(&ppp->vj);
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp comp: need reset len=%zu rx_seq=%u wire=%02x%02x%02x%02x", len,
                        (unsigned)rx_comp->rx_seq, len > 0u ? (unsigned)p[0] : 0u, len > 1u ? (unsigned)p[1] : 0u,
                        len > 2u ? (unsigned)p[2] : 0u, len > 3u ? (unsigned)p[3] : 0u);
      ppp_maybe_send_ccp_reset(transport, ppp, now_ms);
      return -1;
    }
    if (crc != PPP_COMP_OK || ulen < 2u) {
      static time_t s_last_comp_err_log;
      time_t now = time(NULL);
      if (now - s_last_comp_err_log >= 3) {
        s_last_comp_err_log = now;
        uint16_t hdr = len >= 2u ? util_read_be16(p) : 0u;
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                          "ppp comp: decompress drop rc=%d algo=%d stateful=%d len=%zu ulen=%zu rx_seq=%u hdr=0x%04x",
                          crc, (int)rx_comp->algo, rx_comp->stateful, len, ulen, (unsigned)rx_comp->rx_seq,
                          (unsigned)hdr);
      }
      return -1;
    }
    ppp->ccp_rx_reset_pending = 0;
    *out_len = ulen;
    return 0;
  }
  return -1;
}

/** Autoconfig receive hook: return the next inbound IPv6 PPP frame, 0 on idle, or -1 on stop/error. */
static int ppp_v6_ac_recv_body(void *ctx, uint8_t *out, size_t cap, int timeout_ms) {
  ppp_v6_autoconfig_ctx_t *ac = (ppp_v6_autoconfig_ctx_t *)ctx;
  ppp_comp_state_t *rx_comp = ppp_session_rx_comp(ac->ppp);
  if (ac->ppp != NULL && !ac->ppp->mppe.enabled && rx_comp != NULL && rx_comp->enabled) {
    /* Serve frames the compressor already released out of order before reading the wire. */
    uint8_t dec_buf[4200];
    size_t dec_len = 0u;
    int prc;
    while ((prc = ppp_comp_pop_ready_ooo(rx_comp, dec_buf, sizeof(dec_buf), &dec_len)) == 1) {
      uint16_t inner_proto = 0u;
      size_t inner_plen = 0u;
      if (ppp_read_protocol(dec_buf, dec_len, &inner_proto, &inner_plen) == 0 && inner_proto == PROTO_IPV6 &&
          dec_len <= cap) {
        memcpy(out, dec_buf, dec_len);
        return (int)dec_len;
      }
    }
    if (prc == PPP_COMP_NEED_RESET) {
      ppp_vj_note_rx_error(&ac->ppp->vj);
      ppp_maybe_send_ccp_reset(ac->transport, ac->ppp, (int64_t)ppp_now_ms());
    }
  }
  uint8_t raw[4096];
  int n = ppp_transport_recv(ac->transport, raw, sizeof(raw), timeout_ms);
  if (tunnel_should_stop())
    return -1;
  if (n == -2)
    return -1;
  if (n < 0) {
    if (ac->ppp != NULL && ac->ppp->mp.rx_enabled) {
      /* Receive timed out: flush expired MP fragments so a lost fragment cannot stall reassembly. */
      uint8_t reassembled[4200];
      size_t reasm_len = 0u;
      int rrc = ppp_mp_flush_expired(&ac->ppp->mp, (int64_t)ppp_now_ms(), PPP_MP_GAP_TIMEOUT_MS, reassembled,
                                     sizeof(reassembled), &reasm_len);
      while (rrc == 1) {
        const uint8_t *rp = reassembled;
        size_t rlen = reasm_len;
        ppp_strip(reassembled, reasm_len, &rp, &rlen);
        uint16_t rproto = 0u;
        size_t rproto_len = 0u;
        if (ppp_read_protocol(rp, rlen, &rproto, &rproto_len) == 0 && rlen >= rproto_len) {
          if (rproto == PROTO_CCP) {
            ppp_handle_ccp_reset_frame(ac->transport, ac->ppp, rp + rproto_len, rlen - rproto_len);
          } else if (rproto == PROTO_MPPE_DATA &&
                     (ac->ppp->mppe.enabled || ac->ppp->ccp_rx_algo != PPP_COMP_ALGO_NONE)) {
            size_t ulen = 0u;
            uint8_t inner_dec[4200];
            if (ppp_unwrap_mppe_or_comp(ac->transport, ac->ppp, rp + rproto_len, rlen - rproto_len, inner_dec,
                                        sizeof(inner_dec), &ulen) == 0) {
              uint16_t inner_proto = 0u;
              size_t inner_plen = 0u;
              if (ppp_read_protocol(inner_dec, ulen, &inner_proto, &inner_plen) == 0 && inner_proto == PROTO_IPV6 &&
                  ulen <= cap) {
                memcpy(out, inner_dec, ulen);
                return (int)ulen;
              }
            }
          } else if (rproto == PROTO_IPV6 && !ac->ppp->mppe.enabled) {
            ppp_note_rx_uncompressed_proto(ac->ppp, PROTO_IPV6, rp + rproto_len, rlen - rproto_len);
            if (rlen <= cap) {
              memcpy(out, rp, rlen);
              return (int)rlen;
            }
          } else if ((rproto == PROTO_IP || rproto == PROTO_VJ_COMP || rproto == PROTO_VJ_UNCOMP) &&
                     !ac->ppp->mppe.enabled) {
            ppp_note_rx_uncompressed_proto(ac->ppp, rproto, rp + rproto_len, rlen - rproto_len);
          }
        }
        rrc = ppp_mp_drain(&ac->ppp->mp, reassembled, sizeof(reassembled), &reasm_len);
      }
    }
    (void)ppp_flush_pending_mp_over_transport(ac->transport, ac->ppp, (int64_t)ppp_now_ms(), NULL);
    return 0; /* Poll timeout or idle -> let autoconfig resend timers run. */
  }
  /* Strip the HDLC address/control bytes, then dispatch on the PPP protocol field. */
  const uint8_t *p = raw;
  size_t plen = (size_t)n;
  ppp_strip(raw, (size_t)n, &p, &plen);
  uint16_t proto = 0u;
  size_t proto_len = 0u;
  if (ppp_read_protocol(p, plen, &proto, &proto_len) != 0 || plen < proto_len)
    return 0;
  if (proto == PROTO_CCP) {
    ppp_handle_ccp_reset_frame(ac->transport, ac->ppp, p + proto_len, plen - proto_len);
    return 0;
  }
  /* Encrypted or compressed data: unwrap it, then accept only an inner IPv6 packet. */
  uint8_t dec_buf[4200];
  if (proto == PROTO_MPPE_DATA && ac->ppp != NULL &&
      (ac->ppp->mppe.enabled || ac->ppp->ccp_rx_algo != PPP_COMP_ALGO_NONE)) {
    size_t ulen = 0u;
    if (ppp_unwrap_mppe_or_comp(ac->transport, ac->ppp, p + proto_len, plen - proto_len, dec_buf, sizeof(dec_buf),
                                &ulen) != 0)
      return 0;
    uint16_t inner_proto = 0u;
    size_t inner_plen = 0u;
    if (ppp_read_protocol(dec_buf, ulen, &inner_proto, &inner_plen) != 0 || inner_proto != PROTO_IPV6)
      return 0;
    p = dec_buf;
    plen = ulen;
  } else if (proto == PROTO_IPV6 && ac->ppp != NULL) {
    if (ac->ppp->mppe.enabled)
      return 0; /* Drop cleartext IPv6 while MPPE is active. */
    ppp_note_rx_uncompressed_proto(ac->ppp, PROTO_IPV6, p + proto_len, plen - proto_len);
  } else if (proto == PROTO_IP || proto == PROTO_VJ_COMP || proto == PROTO_VJ_UNCOMP) {
    if (ac->ppp != NULL && !ac->ppp->mppe.enabled)
      ppp_note_rx_uncompressed_proto(ac->ppp, proto, p + proto_len, plen - proto_len);
    return 0;
  } else {
    return 0;
  }
  if (plen > cap)
    return 0;
  memcpy(out, p, plen);
  return (int)plen;
}

static size_t ppp_session_frame_prefix(uint8_t *buf, size_t cap, uint16_t proto, const ppp_session_t *ppp);

static void ppp_send_lcp_terminate_ack(ppp_transport_t *transport, ppp_session_t *ppp, uint8_t rid, int include_ac) {
  if (transport == NULL)
    return;
  uint8_t tack[12];
  size_t off = 0u;
  if (ppp != NULL) {
    off = ppp_session_frame_prefix(tack, sizeof(tack), PROTO_LCP, ppp);
  } else {
    if (include_ac) {
      tack[off++] = 0xffu;
      tack[off++] = 0x03u;
    }
    util_write_be16(tack + off, PROTO_LCP);
    off += 2u;
  }
  if (off == 0u || off + 4u > sizeof(tack))
    return;
  tack[off + 0u] = 6u; /* Terminate-Ack */
  tack[off + 1u] = rid;
  util_write_be16(tack + off + 2u, 4u);
  (void)ppp_transport_send(transport, tack, off + 4u);
}

static int ppp_ipcp_negotiate_transport(ppp_transport_t *transport, ppp_session_t *ppp) {
  if (transport != NULL)
    transport->session = ppp;
  const long long resend_after_ms = 1500ll;
  uint8_t id = 1u;
  /* Zero requests let the peer propose the local address and DNS servers in a Configure-Nak. */
  uint8_t req_ip[4] = {0, 0, 0, 0};
  uint8_t req_primary_dns[4] = {0, 0, 0, 0};
  uint8_t req_secondary_dns[4] = {0, 0, 0, 0};
  int ipcp_out_include_ac = 1;
  int ipcp_peer_framing_seen = 0;
  int include_ip_opt = 1;
  int include_primary_dns_opt = 1;
  int include_secondary_dns_opt = 1;
  int ipcp_rejected = 0;

  /* IPCP negotiates VJ header compression independently for each direction. */
  int allow_vj = (transport == NULL || transport->sw_compression_mode != TUNNEL_PPP_POLICY_OFF) ? 1 : 0;
  int include_vj_opt = allow_vj;
  uint8_t rx_vj_max_slot = (uint8_t)PPP_VJ_DEFAULT_MAX_SLOT;
  int rx_vj_comp_slot = 1;
  int vj_tx_ok = 0;
  uint8_t tx_vj_max_slot = (uint8_t)PPP_VJ_DEFAULT_MAX_SLOT;
  int tx_vj_comp_slot = 1;
  int vj_rx_ok = 0;

  /* IPV6CP (0x8057, RFC 5072) requires link_mtu >= 1280 and bundle MRRUs >= 1280. */
  int bundle_mtu_ok = (ppp == NULL) || ((!ppp->mp.tx_enabled || ppp->mp.tx_mrru >= 1280u) &&
                                        (!ppp->mp.rx_enabled || ppp->mp.rx_mrru >= 1280u));
  int ipv6_allowed =
      (transport == NULL || !transport->disable_ipv6) && (ppp != NULL && ppp->link_mtu >= 1280u) && bundle_mtu_ok;
  if (ppp != NULL && !ppp->disable_ipv6 && (ppp->link_mtu > 0u && (ppp->link_mtu < 1280u || !bundle_mtu_ok))) {
    tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                      "ppp ipv6: skipped because effective link_mtu=%u (bundle_ok=%d) < 1280", (unsigned)ppp->link_mtu,
                      bundle_mtu_ok);
  }
  uint8_t ipv6cp_id = 1u;
  int ipv6cp_out_include_ac = 1;
  int ipv6cp_peer_framing_seen = 0;
  int ipv6cp_got_ack = 0;
  int ipv6cp_peer_cr_acked = 0;
  int ipv6cp_rejected = 0;
  int ipv6cp_timed_out = 0;
  uint8_t ipv6cp_pkt[32];
  int ipv6cp_plen = 0;
  long long ipv6cp_last_send_ms = 0ll;
  if (ipv6_allowed) {
    ppp_init_random_iid(ppp->local_iid);
    ipv6cp_plen = ppp_ipv6cp_build_cr(ipv6cp_pkt, sizeof(ipv6cp_pkt), ipv6cp_id, ppp->local_iid, ipv6cp_out_include_ac);
    if (ipv6cp_plen < 0)
      return -1;
  }

  /* Run CCP alongside IPCP/IPV6CP so peers can complete handshakes in any order. */
  ppp_ccp_neg_t ccp;
  ccp_init_neg(&ccp, transport, ppp);
  long long ipcp_acked_ms = 0ll;
  long long ipcp_ready_ms = 0ll;
  long long ipv6cp_ready_ms = 0ll;
  int ipcp_timed_out = 0;

  if (ccp.enabled) {
    ccp.plen = ccp_build_cr_from_state(&ccp, ccp.pkt, sizeof(ccp.pkt));
    if (ccp.plen > 0 && ppp_transport_send(transport, ccp.pkt, (size_t)ccp.plen) < 0)
      return -1;
    ccp.last_send_ms = ppp_now_ms();
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ccp: send Configure-Request id=%u allow_mppe=%d sw=%d",
                      (unsigned)ccp.cr_id, ccp.allow_mppe, ccp.sw_allowed);
  }

  uint8_t pkt[96];
  int plen = ppp_ipcp_build_cr_ex(pkt, sizeof(pkt), id, req_ip, ipcp_out_include_ac, include_ip_opt, req_primary_dns,
                                  include_primary_dns_opt, req_secondary_dns, include_secondary_dns_opt, include_vj_opt,
                                  rx_vj_max_slot, rx_vj_comp_slot);
  if (plen < 0)
    return -1;
  tunnel_engine_log(
      ANDROID_LOG_DEBUG, LOG_TAG,
      "ppp ipcp: send Configure-Request id=%u ip=%u.%u.%u.%u vj=%d primary_dns=%u.%u.%u.%u secondary_dns=%u.%u.%u.%u",
      (unsigned)id, (unsigned)req_ip[0], (unsigned)req_ip[1], (unsigned)req_ip[2], (unsigned)req_ip[3], include_vj_opt,
      (unsigned)req_primary_dns[0], (unsigned)req_primary_dns[1], (unsigned)req_primary_dns[2],
      (unsigned)req_primary_dns[3], (unsigned)req_secondary_dns[0], (unsigned)req_secondary_dns[1],
      (unsigned)req_secondary_dns[2], (unsigned)req_secondary_dns[3]);
  if (ppp_transport_send(transport, pkt, (size_t)plen) < 0)
    return -1;
  long long last_cr_send_ms = ppp_now_ms();

  if (ipv6_allowed) {
    if (ppp_transport_send(transport, ipv6cp_pkt, (size_t)ipv6cp_plen) < 0)
      return -1;
    ipv6cp_last_send_ms = ppp_now_ms();
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ipv6cp: send Configure-Request id=%u", (unsigned)ipv6cp_id);
  }

  uint8_t in[4096];
  int got_ack = 0;
  int peer_cr_acked = 0;

  for (int round = 0; round < 48; round++) {
    int ccp_done = (!ccp.peer_required_ccp || ccp.activated) &&
                   (!ccp.mppe_required || (ppp != NULL && ppp->mppe.enabled)) &&
                   (!ccp.sw_required || ccp_sw_active(&ccp, ppp));
    int ipcp_done = (got_ack && peer_cr_acked) || ipcp_rejected || ipcp_timed_out;
    int ipv6cp_done = !ipv6_allowed || ipv6cp_rejected || ipv6cp_timed_out || (ipv6cp_got_ack && ipv6cp_peer_cr_acked);

    if (ipcp_done && ccp_done && ipv6cp_done)
      break;

    int wait_v6_grace = (got_ack && peer_cr_acked && !ipcp_rejected && ccp_done && ipv6_allowed && !ipv6cp_done);
    int wait_v4_grace = (ipv6_allowed && !ipv6cp_rejected && !ipv6cp_timed_out && ipv6cp_got_ack &&
                         ipv6cp_peer_cr_acked && ccp_done && !ipcp_done);
    int recv_timeout_ms = 5000;
    if (wait_v6_grace) {
      if (ipcp_ready_ms == 0ll)
        ipcp_ready_ms = ppp_now_ms();
      long long elapsed_v6 = ppp_now_ms() - ipcp_ready_ms;
      if (elapsed_v6 >= 600ll) {
        ipv6cp_timed_out = 1;
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ipv6cp: 600ms grace expired after IPCP; staying IPv4-only");
        break;
      }
      recv_timeout_ms = (int)(600ll - elapsed_v6);
    } else if (wait_v4_grace) {
      if (ipv6cp_ready_ms == 0ll)
        ipv6cp_ready_ms = ppp_now_ms();
      long long elapsed_v4 = ppp_now_ms() - ipv6cp_ready_ms;
      if (elapsed_v4 >= 2500ll) {
        ipcp_timed_out = 1;
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ipcp: 2500ms grace expired after IPV6CP; trying IPv6-only");
        break;
      }
      long long rem_v4 = 2500ll - elapsed_v4;
      recv_timeout_ms = rem_v4 > 1500ll ? 1500 : (int)rem_v4;
    } else if (got_ack && !ipcp_rejected && (!peer_cr_acked || ((ccp.mppe_required || ccp.sw_required) && !ccp_done))) {
      recv_timeout_ms = 1500;
    }

    int n = ppp_transport_recv(transport, in, sizeof(in), recv_timeout_ms);
    if (tunnel_should_stop())
      return -1;
    if (n == PPP_NEGOTIATE_MULTILINK_FAILED)
      return PPP_NEGOTIATE_MULTILINK_FAILED;
    if (n == -2) {
      if (ccp.mppe_forbidden && ccp.peer_requested_mppe) {
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_MPPE_REQUIRED_BY_PEER;
      }
      if (ccp.mppe_required && (ppp == NULL || !ppp->mppe.enabled)) {
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_MPPE_FAILED;
      }
      if (ccp.sw_required && !ccp_sw_active(&ccp, ppp)) {
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_COMPRESSION_FAILED;
      }
      return -1;
    }
    if (n < 6) {
      if (wait_v6_grace) {
        /* Poll timeout or mock EOF during optional IPV6CP grace falls back cleanly to IPv4-only. */
        ipv6cp_timed_out = 1;
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ipv6cp: no peer response after IPCP; IPv4-only");
        break;
      }
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp ipcp: recv short/timeout n=%d round=%d", n, round);
      if (got_ack && ccp.mppe_required && (ppp == NULL || !ppp->mppe.enabled) &&
          ppp_now_ms() - ipcp_acked_ms >= 6000ll) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp ccp: timed out waiting for required MPPE-128");
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_MPPE_FAILED;
      }
      if (got_ack && ccp.sw_required && !ccp_sw_active(&ccp, ppp) && ppp_now_ms() - ipcp_acked_ms >= 6000ll) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp ccp: timed out waiting for required software compression");
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_COMPRESSION_FAILED;
      }
      if (!got_ack && !ipcp_rejected && ppp_now_ms() - last_cr_send_ms >= resend_after_ms) {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ipcp: resend current Configure-Request id=%u reason=timeout",
                          (unsigned)id);
        if (ppp_transport_send(transport, pkt, (size_t)plen) < 0)
          return -1;
        last_cr_send_ms = ppp_now_ms();
      }
      if (ipv6_allowed && !ipv6cp_rejected && !ipv6cp_got_ack &&
          ppp_now_ms() - ipv6cp_last_send_ms >= resend_after_ms) {
        if (ppp_transport_send(transport, ipv6cp_pkt, (size_t)ipv6cp_plen) < 0)
          return -1;
        ipv6cp_last_send_ms = ppp_now_ms();
      }
      if (ccp.enabled && !ccp.rejected && !ccp.peer_acked && ppp_now_ms() - ccp.last_send_ms >= resend_after_ms) {
        if (ccp.plen > 0 && ppp_transport_send(transport, ccp.pkt, (size_t)ccp.plen) < 0)
          return -1;
        ccp.last_send_ms = ppp_now_ms();
      }
      continue;
    }
    const uint8_t *p = in;
    size_t len = (size_t)n;
    ppp_strip(in, (size_t)n, &p, &len);
    uint16_t proto = 0u;
    size_t proto_len = 0u;
    if (ppp_read_protocol(p, len, &proto, &proto_len) != 0) {
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ipcp: skip malformed frame len=%zu", len);
      continue;
    }
    if (proto == PROTO_LCP && proto_len == 2u && len >= 6u && p[2] == 5u) {
      int include_ac = (in[0] == 0xff && in[1] == 0x03) ? 1 : 0;
      ppp_send_lcp_terminate_ack(transport, ppp, p[3], include_ac);
      if (ccp.mppe_forbidden && ccp.peer_requested_mppe) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                          "ppp ccp: peer sent LCP Terminate-Request after MPPE was rejected");
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_MPPE_REQUIRED_BY_PEER;
      }
      if (ccp.mppe_required && (ppp == NULL || !ppp->mppe.enabled)) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                          "ppp ccp: peer sent LCP Terminate-Request while MPPE was required");
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_MPPE_FAILED;
      }
      if (ccp.sw_required && !ccp_sw_active(&ccp, ppp)) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                          "ppp ccp: peer sent LCP Terminate-Request while software compression was On");
        tunnel_set_failure(0, 0, 0);
        return PPP_NEGOTIATE_COMPRESSION_FAILED;
      }
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp ipcp: peer sent LCP Terminate-Request; aborting handshake");
      return -1;
    }
    if (proto == PROTO_LCP && proto_len == 2u && len >= 8u && p[2] == LCP_CODE_PROTOCOL_REJECT) {
      uint16_t rejected_proto = util_read_be16(p + 6u);
      if (rejected_proto == PROTO_CCP) {
        if (ccp.mppe_required) {
          tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                            "ppp ccp: peer sent LCP Protocol-Reject for CCP while MPPE is required");
          tunnel_set_failure(0, 0, 0);
          return PPP_NEGOTIATE_MPPE_FAILED;
        }
        if (ccp.sw_required) {
          tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                            "ppp ccp: peer sent LCP Protocol-Reject for CCP while software compression is On");
          tunnel_set_failure(0, 0, 0);
          return PPP_NEGOTIATE_COMPRESSION_FAILED;
        }
        ccp.rejected = 1;
        ccp.peer_required_ccp = 0;
        tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp ccp: peer sent LCP Protocol-Reject for CCP; uncompressed");
      } else if (rejected_proto == PROTO_IPV6CP) {
        ipv6cp_rejected = 1;
        tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp ipv6cp: peer sent LCP Protocol-Reject for IPV6CP; IPv4-only");
      } else if (rejected_proto == PROTO_IPCP) {
        ipcp_rejected = 1;
        tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp ipcp: peer sent LCP Protocol-Reject for IPCP");
      }
      continue;
    }
    if (proto == PROTO_MPPE_DATA && ccp.mppe_forbidden) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp ccp: peer sent encrypted MPPE frame while MPPE is Off");
      tunnel_set_failure(0, 0, 0);
      return PPP_NEGOTIATE_MPPE_REQUIRED_BY_PEER;
    }
    if (proto == PROTO_CCP && proto_len == 2u && len >= 6u) {
      uint8_t ccp_code = p[2];
      uint8_t ccp_rid = p[3];
      uint16_t ccp_len = util_read_be16(p + 4u);
      if (ccp_len < 4u || 2u + (size_t)ccp_len > len)
        continue;
      const uint8_t *ccp_msg = p + 2u;
      int peer_ac = (in[0] == 0xff && in[1] == 0x03) ? 1 : 0;
      size_t prefix = (size_t)(p - in);
      if (ccp_code == 1u) {
        int hrc = ccp_handle_peer_cr(transport, &ccp, in, (size_t)n, prefix, ccp_msg, ccp_len);
        if (hrc < 0)
          return hrc;
      } else if (ccp_code == 2u && ccp.enabled && ccp_rid == ccp.cr_id) {
        (void)ccp_handle_peer_ack(&ccp, ccp_msg, ccp_len);
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ccp: Configure-Ack id=%u rx_algo=%d", (unsigned)ccp.cr_id,
                          ccp.rx_algo);
      } else if ((ccp_code == 3u || ccp_code == 4u) && ccp.enabled && ccp_rid == ccp.cr_id) {
        int hrc = ccp_handle_peer_nak_or_reject(transport, &ccp, ccp_code, ccp_msg, ccp_len, peer_ac);
        if (hrc < 0)
          return hrc;
      } else if (ccp_code == 5u) {
        uint8_t tack[16];
        size_t total_tack = prefix + 6u;
        if (total_tack <= sizeof(tack)) {
          memcpy(tack, in, prefix + 2u);
          tack[prefix + 2u] = 6u; /* Terminate-Ack */
          tack[prefix + 3u] = ccp_rid;
          util_write_be16(tack + prefix + 4u, 4u);
          (void)ppp_transport_send(transport, tack, total_tack);
        }
        if (ccp.mppe_required) {
          tunnel_set_failure(0, 0, 0);
          return PPP_NEGOTIATE_MPPE_FAILED;
        }
        if (ccp.sw_required) {
          tunnel_set_failure(0, 0, 0);
          return PPP_NEGOTIATE_COMPRESSION_FAILED;
        }
        ccp.rejected = 1;
        ccp.peer_required_ccp = 0;
      }

      /* Install codecs only after both directions have agreed on their options. */
      if (ccp.enabled && ccp.peer_acked && ccp.we_acked_peer && !ccp.activated) {
        int arc = ccp_try_activate(&ccp, ppp);
        if (arc < 0)
          return arc;
        if (!got_ack && !ipcp_rejected && ppp_now_ms() - last_cr_send_ms >= 500ll) {
          if (ppp_transport_send(transport, pkt, (size_t)plen) < 0)
            return -1;
          last_cr_send_ms = ppp_now_ms();
        }
      }
      continue;
    }
    if (proto == PROTO_IPV6CP && proto_len == 2u && len >= 6u) {
      if (!ipv6_allowed || ipv6cp_rejected) {
        (void)ppp_send_lcp_protocol_reject_transport(transport, ppp, PROTO_IPV6CP, p + 2u, len - 2u);
        continue;
      }
      uint8_t v6code = p[2];
      uint8_t v6rid = p[3];
      uint16_t v6len = util_read_be16(p + 4u);
      if (v6len < 4u || 2u + (size_t)v6len > len)
        continue;
      const uint8_t *v6msg = p + 2u;
      if (v6code == 1u) {
        int reply_rc = ppp_ipv6cp_reply_peer_cr(transport, ppp, in, (size_t)n, p, len, &ipv6cp_peer_framing_seen,
                                                &ipv6cp_out_include_ac, ppp->local_iid);
        if (reply_rc < 0)
          return -1;
        if (reply_rc == 0)
          ipv6cp_peer_cr_acked = 1;
      } else if (v6code == 2u && v6rid == ipv6cp_id) {
        uint8_t ack_iid[8];
        if (ppp_ipv6cp_parse_iid(v6msg, v6len, ack_iid) == 0 && !ppp_iid_is_zero(ack_iid))
          memcpy(ppp->local_iid, ack_iid, 8u);
        ipv6cp_got_ack = 1;
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ipv6cp: Configure-Ack id=%u", (unsigned)v6rid);
      } else if (v6code == 3u && v6rid == ipv6cp_id) {
        uint8_t nak_iid[8];
        if (ppp_ipv6cp_parse_iid(v6msg, v6len, nak_iid) == 0 && !ppp_iid_is_zero(nak_iid)) {
          memcpy(ppp->local_iid, nak_iid, 8u);
        } else {
          ppp_init_random_iid(ppp->local_iid);
        }
        ipv6cp_id++;
        ipv6cp_plen =
            ppp_ipv6cp_build_cr(ipv6cp_pkt, sizeof(ipv6cp_pkt), ipv6cp_id, ppp->local_iid, ipv6cp_out_include_ac);
        if (ipv6cp_plen < 0 || ppp_transport_send(transport, ipv6cp_pkt, (size_t)ipv6cp_plen) < 0)
          return -1;
        ipv6cp_last_send_ms = ppp_now_ms();
      } else if (v6code == 4u && v6rid == ipv6cp_id) {
        ipv6cp_rejected = 1;
        tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp ipv6cp: Configure-Reject id=%u; disabling IPv6",
                          (unsigned)v6rid);
      } else if (v6code == 5u) {
        uint8_t tack[8];
        size_t to = 0u;
        if (ipv6cp_out_include_ac) {
          tack[to++] = 0xffu;
          tack[to++] = 0x03u;
        }
        util_write_be16(tack + to, PROTO_IPV6CP);
        to += 2u;
        tack[to++] = 6u; /* Terminate-Ack */
        tack[to++] = v6rid;
        util_write_be16(tack + to, 4u);
        to += 2u;
        (void)ppp_transport_send(transport, tack, to);
        ipv6cp_rejected = 1;
        tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp ipv6cp: peer Terminate-Request id=%u; disabling IPv6",
                          (unsigned)v6rid);
      }
      continue;
    }
    if (proto != PROTO_IPCP) {
      if (proto == PROTO_MPPE_DATA && ccp.activated && ppp != NULL) {
        uint8_t dec_buf[4200];
        size_t dec_len = 0u;
        (void)ppp_unwrap_mppe_or_comp(transport, ppp, p + proto_len, len - proto_len, dec_buf, sizeof(dec_buf),
                                      &dec_len);
      } else if ((proto == PROTO_IP || proto == PROTO_IPV6 || proto == PROTO_VJ_COMP || proto == PROTO_VJ_UNCOMP) &&
                 ccp.activated && ppp != NULL && !ppp->mppe.enabled) {
        ppp_note_rx_uncompressed_proto(ppp, proto, p + proto_len, len - proto_len);
      } else if (proto == PROTO_LCP && len >= proto_len + 1u) {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ipcp: skip LCP code=%u while awaiting Configure-Ack",
                          (unsigned)p[proto_len]);
      } else {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ipcp: skip proto=0x%04x len=%zu", (unsigned)proto, len);
      }
      continue;
    }
    ppp_log_rx_summary(p, len, "ipcp");
    if (proto_len != 2u || len < 6u)
      continue;
    uint8_t code = p[2];
    uint8_t rid = p[3];
    uint16_t ipcplen = util_read_be16(p + 4);
    if (ipcplen < 4u || 2u + (size_t)ipcplen > len)
      continue;
    const uint8_t *ipcp_msg = p + 2u;

    if (ipcp_rejected)
      continue;

    if (code == 1) {
      int reply_rc =
          ppp_ipcp_reply_peer_cr(transport, ppp, in, (size_t)n, p, len, &ipcp_peer_framing_seen, &ipcp_out_include_ac,
                                 allow_vj, &vj_tx_ok, &tx_vj_max_slot, &tx_vj_comp_slot);
      if (reply_rc < 0)
        return -1;
      if (reply_rc == 0)
        peer_cr_acked = 1;
      if (!got_ack && ppp_now_ms() - last_cr_send_ms >= resend_after_ms) {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                          "ppp ipcp: resend current Configure-Request id=%u reason=peer-configure-request",
                          (unsigned)id);
        if (ppp_transport_send(transport, pkt, (size_t)plen) < 0)
          return -1;
        last_cr_send_ms = ppp_now_ms();
      }
      continue;
    }

    /* Match the current request ID so stale acknowledgments cannot set local options. */
    if (code == 2 && rid == id) {
      if (ppp_ipcp_opts_first_ipv4_option(ipcp_msg, ipcplen, IPCP_OPT_IP_ADDRESS, ppp->local_ip) != 0) {
        memcpy(ppp->local_ip, req_ip, 4);
      }
      if (ipcp_ipv4_is_zero(ppp->local_ip)) {
        ppp->local_ip[0] = 10;
        ppp->local_ip[1] = 0;
        ppp->local_ip[2] = 0;
        ppp->local_ip[3] = 2;
      }
      ppp->have_ip = 1;
      ppp->have_ipv4 = 1;
      if (include_primary_dns_opt &&
          ppp_ipcp_opts_first_ipv4_option(ipcp_msg, ipcplen, IPCP_OPT_PRIMARY_DNS, ppp->primary_dns) != 0) {
        memcpy(ppp->primary_dns, req_primary_dns, 4);
      }
      if (!ipcp_ipv4_is_zero(ppp->primary_dns))
        ppp->have_primary_dns = 1;
      if (include_secondary_dns_opt &&
          ppp_ipcp_opts_first_ipv4_option(ipcp_msg, ipcplen, IPCP_OPT_SECONDARY_DNS, ppp->secondary_dns) != 0) {
        memcpy(ppp->secondary_dns, req_secondary_dns, 4);
      }
      if (!ipcp_ipv4_is_zero(ppp->secondary_dns))
        ppp->have_secondary_dns = 1;
      if (include_vj_opt && ppp_ipcp_parse_vj(ipcp_msg, ipcplen, &rx_vj_max_slot, &rx_vj_comp_slot) == 0) {
        vj_rx_ok = 1;
      } else {
        vj_rx_ok = 0;
      }
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                        "ppp ipcp: Configure-Ack id=%u local=%u.%u.%u.%u vj_rx=%d vj_tx=%d primary_dns=%u.%u.%u.%u "
                        "secondary_dns=%u.%u.%u.%u",
                        (unsigned)id, (unsigned)ppp->local_ip[0], (unsigned)ppp->local_ip[1],
                        (unsigned)ppp->local_ip[2], (unsigned)ppp->local_ip[3], vj_rx_ok, vj_tx_ok,
                        (unsigned)ppp->primary_dns[0], (unsigned)ppp->primary_dns[1], (unsigned)ppp->primary_dns[2],
                        (unsigned)ppp->primary_dns[3], (unsigned)ppp->secondary_dns[0], (unsigned)ppp->secondary_dns[1],
                        (unsigned)ppp->secondary_dns[2], (unsigned)ppp->secondary_dns[3]);
      got_ack = 1;
      ipcp_acked_ms = ppp_now_ms();
      continue;
    }
    if (code == 2)
      continue;

    if (code == 3 && rid == id) {
      (void)ppp_ipcp_opts_first_ipv4_option(ipcp_msg, ipcplen, IPCP_OPT_IP_ADDRESS, req_ip);
      (void)ppp_ipcp_opts_first_ipv4_option(ipcp_msg, ipcplen, IPCP_OPT_PRIMARY_DNS, req_primary_dns);
      (void)ppp_ipcp_opts_first_ipv4_option(ipcp_msg, ipcplen, IPCP_OPT_SECONDARY_DNS, req_secondary_dns);
      if (include_vj_opt) {
        uint8_t nak_max = 0u;
        int nak_comp = 0;
        if (ppp_ipcp_parse_vj(ipcp_msg, ipcplen, &nak_max, &nak_comp) == 0) {
          rx_vj_max_slot = nak_max;
          rx_vj_comp_slot = nak_comp;
        }
      }
      id++;
      plen = ppp_ipcp_build_cr_ex(pkt, sizeof(pkt), id, req_ip, ipcp_out_include_ac, include_ip_opt, req_primary_dns,
                                  include_primary_dns_opt, req_secondary_dns, include_secondary_dns_opt, include_vj_opt,
                                  rx_vj_max_slot, rx_vj_comp_slot);
      if (plen < 0 || ppp_transport_send(transport, pkt, (size_t)plen) < 0)
        return -1;
      last_cr_send_ms = ppp_now_ms();
      continue;
    }
    if (code == 3)
      continue;

    /* Drop rejected options from the next request so negotiation can converge. */
    if (code == 4 && rid == id) {
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp ipcp: Configure-Reject id=%u", (unsigned)rid);
      ipcp_apply_conf_reject_opts(ipcp_msg, ipcplen, &include_ip_opt, &include_primary_dns_opt,
                                  &include_secondary_dns_opt, &include_vj_opt);
      id++;
      plen = ppp_ipcp_build_cr_ex(pkt, sizeof(pkt), id, req_ip, ipcp_out_include_ac, include_ip_opt, req_primary_dns,
                                  include_primary_dns_opt, req_secondary_dns, include_secondary_dns_opt, include_vj_opt,
                                  rx_vj_max_slot, rx_vj_comp_slot);
      if (plen < 0 || ppp_transport_send(transport, pkt, (size_t)plen) < 0)
        return -1;
      last_cr_send_ms = ppp_now_ms();
      continue;
    }
  }

  /* Report unmet compression requirements before the generic NCP timeout. */
  if ((ccp.peer_required_ccp || ccp.mppe_required) && ccp.allow_mppe && (ppp == NULL || !ppp->mppe.enabled)) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp ccp: MPPE negotiation did not complete");
    tunnel_set_failure(0, 0, 0);
    return PPP_NEGOTIATE_MPPE_FAILED;
  }
  if (ccp.sw_required && !ccp_sw_active(&ccp, ppp)) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp ccp: software compression negotiation did not complete");
    tunnel_set_failure(0, 0, 0);
    return PPP_NEGOTIATE_COMPRESSION_FAILED;
  }

  int have_v4 = (!ipcp_rejected && got_ack && peer_cr_acked) ? 1 : 0;
  int v6_negotiated =
      (ipv6_allowed && !ipv6cp_rejected && !ipv6cp_timed_out && ipv6cp_got_ack && ipv6cp_peer_cr_acked) ? 1 : 0;

  if (!have_v4 && !v6_negotiated) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                      "ppp ncp: failed (got_ack=%d peer_cr_acked=%d ipcp_rej=%d v6_ack=%d v6_peer=%d)", got_ack,
                      peer_cr_acked, ipcp_rejected, ipv6cp_got_ack, ipv6cp_peer_cr_acked);
    if (ppp != NULL && !ppp->disable_ipv6 && ((ppp->link_mtu > 0u && ppp->link_mtu < 1280u) || !bundle_mtu_ok)) {
      return PPP_NEGOTIATE_IPV6_MTU_TOO_SMALL;
    }
    if (ccp.mppe_forbidden && ccp.peer_requested_mppe) {
      tunnel_set_failure(0, 0, 0);
      return PPP_NEGOTIATE_MPPE_REQUIRED_BY_PEER;
    }
    return -1;
  }

  if (ppp != NULL) {
    ppp->have_ipv4 = have_v4;
    if (have_v4 && (vj_tx_ok || vj_rx_ok)) {
      if (ppp_vj_init(&ppp->vj, vj_tx_ok, tx_vj_max_slot, tx_vj_comp_slot, vj_rx_ok, rx_vj_max_slot, rx_vj_comp_slot) !=
          0) {
        return -1;
      }
    }
  }

  if (v6_negotiated && ppp != NULL) {
    /* Enable 0x0057 encapsulation during Phase-1 RS/RA + DHCPv6 exchange. */
    ppp->have_ipv6 = 1;
    ppp_v6_autoconfig_ctx_t ac_ctx = {.transport = transport, .ppp = ppp};
    tf_ipv6_autoconfig_io_t ac_io = {
        .ctx = &ac_ctx, .send_ipv6 = ppp_v6_ac_send_ipv6, .recv_ppp_body = ppp_v6_ac_recv_body};
    tf_ipv6_autoconfig_result_t ac_res;
    int budget_ms = have_v4 ? 2500 : 3500;
    if (ppp_ipv6_autoconfig_run(&ac_io, ppp->local_iid, budget_ms, &ac_res) == 0 && ac_res.has_addr) {
      memcpy(ppp->local_ipv6, ac_res.addr, 16u);
      ppp->local_ipv6_prefix_len = ac_res.prefix_len;
      memcpy(ppp->dns1_ipv6, ac_res.dns1, 16u);
      memcpy(ppp->dns2_ipv6, ac_res.dns2, 16u);
      ppp->ipv6_dns_count = ac_res.dns_count;
      if (ac_res.mtu >= 1280u && ac_res.mtu < ppp->link_mtu) {
        ppp->link_mtu = (uint16_t)ac_res.mtu;
        ppp->tcp_mss = ppp_tcp_mss_for_link_mtu(ppp->link_mtu);
        ppp->tcp_mss_v6 = ppp_tcp_mss_v6_for_link_mtu(ppp->link_mtu);
      }
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp ipv6: autoconfig succeeded prefix_len=%u dns_count=%d mtu=%u",
                        (unsigned)ppp->local_ipv6_prefix_len, ppp->ipv6_dns_count, (unsigned)ppp->link_mtu);
    } else {
      ppp->have_ipv6 = 0;
      if (!have_v4) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp ipv6: autoconfig failed on IPv6-only link");
        return -1;
      }
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                        "ppp ipv6: autoconfig yielded no global address; falling back to IPv4-only");
    }
  }
  return 0;
}

/**
 * TCP SYN MSS clamping and IPv4/L4 checksum fixups live in ppp_wire.c so host unit tests execute
 * the exact same production framing logic.
 */

/* --- Exported PPP API (negotiate, TUN egress, inbound dispatch) --- */

static size_t ppp_session_frame_prefix(uint8_t *buf, size_t cap, uint16_t proto, const ppp_session_t *ppp) {
  return ppp_write_frame_prefix(buf, cap, proto, ppp != NULL && ppp->lcp_acfc, ppp != NULL && ppp->lcp_pfc);
}

void ppp_session_clear_secrets(ppp_session_t *ppp) {
  if (ppp == NULL)
    return;
  ppp_mppe_zero(&ppp->mppe);
  ppp_comp_free(&ppp->comp);
  ppp_comp_free(&ppp->comp_rx);
  ppp_vj_free(&ppp->vj);
  ppp_mp_free(&ppp->mp);
  mbedtls_platform_zeroize(ppp->mschapv2_hash_hash, sizeof(ppp->mschapv2_hash_hash));
  mbedtls_platform_zeroize(ppp->mschapv2_nt_response, sizeof(ppp->mschapv2_nt_response));
  ppp->mppe_keys_ready = 0;
  ppp->ccp_algo = 0;
  ppp->ccp_rx_algo = 0;
  ppp->mppe_tx_mppc = 0;
  ppp->mppe_rx_mppc = 0;
  ppp->comp_rx_separate = 0;
  ppp->ccp_rx_reset_pending = 0;
  ppp->ccp_rx_reset_id = 0u;
  ppp->ccp_rx_reset_sent_ms = 0;
}

int ppp_negotiate_over_transport(ppp_transport_t *transport, const char *user, const char *password, int tun_mtu,
                                 ppp_session_t *ppp) {
  if (transport == NULL || ppp == NULL)
    return -1;
  memset(ppp, 0, sizeof(*ppp));
  ppp->disable_ipv6 = transport->disable_ipv6;
  ppp->link_mtu_manual = transport->manual_mtu ? 1 : 0;
  ppp->link_mtu = ppp_sanitize_link_mtu(tun_mtu);
  ppp->peer_mru = ppp->link_mtu;
  ppp->tcp_mss = ppp_tcp_mss_for_link_mtu(ppp->link_mtu);
  ppp->tcp_mss_v6 = ppp_tcp_mss_v6_for_link_mtu(ppp->link_mtu);
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                    "ppp negotiate: start link_mtu=%u advertised_mru=%u tcp_mss=%u mppe=%d lcp_ext=%d sw_comp=%d "
                    "ml=%d disable_ipv6=%d",
                    (unsigned)ppp->link_mtu, (unsigned)ppp->link_mtu, (unsigned)ppp->tcp_mss,
                    transport->enable_mppe ? 1 : 0, transport->lcp_ext_mode, transport->sw_compression_mode,
                    transport->multilink_mode, transport->disable_ipv6);
  ppp_auth_kind_t auth = PPP_AUTH_PAP;
  int lcp_rc = ppp_lcp_negotiate_transport(transport, &auth, ppp);
  if (lcp_rc != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp negotiate: failed during LCP rc=%d", lcp_rc);
    ppp_session_clear_secrets(ppp);
    return lcp_rc;
  }

  if (auth == PPP_AUTH_MSCHAPV2) {
    if (ppp_auth_mschapv2_transport(transport, user, password, ppp) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp negotiate: auth failure method=mschapv2");
      ppp_session_clear_secrets(ppp);
      return -1;
    }
  } else if (auth == PPP_AUTH_CHAP_MD5) {
    if (ppp_auth_chap_md5_transport(transport, user, password) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp negotiate: auth failure method=chap-md5");
      ppp_session_clear_secrets(ppp);
      return -1;
    }
  } else {
    if (ppp_auth_pap_transport(transport, user, password) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp negotiate: auth failure method=pap");
      ppp_session_clear_secrets(ppp);
      return -1;
    }
  }

  if (transport->enable_mppe && transport->mppe_mode == TUNNEL_MPPE_ON && !ppp->mppe_keys_ready) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                      "ppp negotiate: MPPE is On but MS-CHAPv2 keys are unavailable (auth=%s)", ppp_auth_name(auth));
    tunnel_set_failure(0, 0, 0);
    ppp_session_clear_secrets(ppp);
    return PPP_NEGOTIATE_MPPE_FAILED;
  }

  transport->session = ppp;
  ppp->mp_bundle_active = 1;
  int ipcp_rc = ppp_ipcp_negotiate_transport(transport, ppp);
  ppp->mp_bundle_active = 0;
  if (ipcp_rc != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ppp negotiate: IPCP/CCP failed rc=%d", ipcp_rc);
    ppp_session_clear_secrets(ppp);
    return ipcp_rc;
  }

  /* Clear MS-CHAPv2 intermediate hashes once MPPE (if any) has derived its session keys. */
  mbedtls_platform_zeroize(ppp->mschapv2_hash_hash, sizeof(ppp->mschapv2_hash_hash));
  mbedtls_platform_zeroize(ppp->mschapv2_nt_response, sizeof(ppp->mschapv2_nt_response));
  ppp->mppe_keys_ready = 0;
  return 0;
}

typedef struct {
  ppp_transport_t *transport;
  const ppp_session_t *ppp;
} ppp_mp_tx_emit_ctx_t;

static int ppp_mp_emit_link_frame(void *ctx, const uint8_t *mp_payload, size_t mp_payload_len) {
  const ppp_mp_tx_emit_ctx_t *emit_ctx = (const ppp_mp_tx_emit_ctx_t *)ctx;
  uint8_t frame[4096];
  size_t prefix = ppp_session_frame_prefix(frame, sizeof(frame), PROTO_MP, emit_ctx->ppp);
  if (prefix == 0u || mp_payload_len > sizeof(frame) - prefix) {
    errno = EMSGSIZE;
    return -1;
  }
  memcpy(frame + prefix, mp_payload, mp_payload_len);
  return ppp_transport_send(emit_ctx->transport, frame, prefix + mp_payload_len) < 0 ? -1 : 0;
}

static int ppp_send_multilink_frame(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *packet, size_t len) {
  size_t max_link_payload = (ppp->peer_mru >= 64u) ? ppp->peer_mru : 1500u;
  ppp_mp_tx_emit_ctx_t emit_ctx = {.transport = transport, .ppp = ppp};
  return ppp_mp_fragment_send(&ppp->mp, packet, len, max_link_payload, ppp_mp_emit_link_frame, &emit_ctx) < 0 ? -1 : 0;
}

int ppp_encapsulate_and_send_over_transport(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *ip_packet,
                                            size_t len) {
  if (transport == NULL || ip_packet == NULL || len == 0u) {
    errno = EINVAL;
    return -1;
  }
  if (len > 3900u) {
    errno = EMSGSIZE;
    return -1;
  }
  uint8_t ip_copy[4000];
  memcpy(ip_copy, ip_packet, len);

  uint8_t ip_ver = (uint8_t)(ip_copy[0] >> 4);
  uint16_t net_proto = PROTO_IP;
  const uint8_t *net_payload = ip_copy;
  size_t net_len = len;
  uint8_t vj_buf[4010];

  if (ip_ver == 4u) {
    if (ppp != NULL && !ppp->have_ipv4 && ppp->have_ipv6)
      return 0; /* IPv6-only tunnel drops outbound IPv4 cleanly. */
    tf_ipv4_info_t ipv4_info;
    if (tf_ipv4_parse(ip_copy, len, &ipv4_info) != 0)
      return 0;
    tf_l4_checksum_result_t checksum_status = tf_ipv4_l4_checksum_status(ip_copy, len, &ipv4_info);
    if (checksum_status == TF_L4_CHECKSUM_INVALID) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp outbound invalid l4 checksum proto=%u len=%zu total_len=%zu",
                        (unsigned)ipv4_info.protocol, len, ipv4_info.total_len);
    }
    if (ppp != NULL && ppp->tcp_mss >= 536u) {
      uint16_t old_mss = 0u;
      uint16_t new_mss = 0u;
      if (ppp_clamp_tcp_syn_mss(ip_copy, len, ppp->tcp_mss, &old_mss, &new_mss) > 0 && !ppp->tcp_mss_clamp_logged) {
        ppp->tcp_mss_clamp_logged = 1;
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp tcp syn mss clamp old=%u new=%u link_mtu=%u",
                          (unsigned)old_mss, (unsigned)new_mss, (unsigned)ppp->link_mtu);
      }
    }
    uint8_t fixed_proto = 0u;
    (void)ppp_fix_tun_ipv4_checksums(ip_copy, len, &fixed_proto);

    /* Stage 1: optional Van Jacobson TCP/IPv4 header compression (RFC 1144). */
    if (ppp != NULL && ppp->vj.tx_enabled) {
      if (ppp_vj_compress(&ppp->vj, ip_copy, len, vj_buf, sizeof(vj_buf), &net_proto, &net_len) != 0)
        return -1;
      net_payload = vj_buf;
    }
  } else if (ip_ver == 6u) {
    if (ppp == NULL || !ppp->have_ipv6 || ppp->link_mtu < 1280u)
      return 0;
    tf_ipv6_info_t ipv6_info;
    if (tf_ipv6_parse(ip_copy, len, &ipv6_info) != 0)
      return 0;
    uint16_t mss_v6 = ppp->tcp_mss_v6 >= 1220u ? ppp->tcp_mss_v6 : ppp_tcp_mss_v6_for_link_mtu(ppp->link_mtu);
    (void)tf_ipv6_clamp_tcp_syn_mss(ip_copy, len, mss_v6, NULL, NULL);
    net_proto = PROTO_IPV6;
  } else {
    static time_t s_last_outbound_non_ip_warn;
    time_t now = time(NULL);
    if (now - s_last_outbound_non_ip_warn >= 5) {
      s_last_outbound_non_ip_warn = now;
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp outbound non-ip packet dropped ver=%u len=%zu",
                        (unsigned)ip_ver, len);
    }
    return 0;
  }

  /* Stage 2: optional CCP compression and/or MPPE encryption (0x00FD). */
  uint8_t inner_pkt[4020];
  if (2u + net_len > sizeof(inner_pkt)) {
    errno = EMSGSIZE;
    return -1;
  }
  /* Reject payloads exceeding Multilink tx_mrru before stateful CCP/MPPE transforms mutate TX sequence/history. */
  if (ppp != NULL && ppp->mp.tx_enabled && ppp->mp.tx_mrru > 0u) {
    size_t max_net = (size_t)ppp->mp.tx_mrru;
    if ((ppp->mppe.enabled || ppp->ccp_algo == PPP_COMP_ALGO_MPPC) && max_net > 4u)
      max_net -= 4u;
    if (net_len > max_net) {
      errno = EMSGSIZE;
      return -1;
    }
  }
  util_write_be16(inner_pkt, net_proto);
  memcpy(inner_pkt + 2u, net_payload, net_len);
  size_t inner_len = 2u + net_len;

  uint16_t outer_proto = net_proto;
  const uint8_t *outer_payload = net_payload;
  size_t outer_len = net_len;
  uint8_t ccp_buf[4200];

  if (ppp != NULL && ppp->mppe.enabled && ppp->mppe_tx_mppc && ppp->comp.enabled) {
    if (ppp->mppe.stateful && (ppp->mppe.tx_reset_pending || (ppp->mppe.tx_ccount & 0xffu) == 0xffu))
      ppp_comp_note_tx_reset(&ppp->comp);
    uint8_t comp_body[4100];
    uint8_t mppc_flags = 0u;
    uint16_t mppc_ccount = 0u;
    int clen = ppp_comp_mppc_compress_body(&ppp->comp, inner_pkt, inner_len, comp_body, sizeof(comp_body), &mppc_flags,
                                           &mppc_ccount);
    if (clen <= 0) {
      errno = EINVAL;
      return -1;
    }
    int elen = ppp_mppe_encrypt_with_flags(&ppp->mppe, mppc_flags, comp_body, (size_t)clen, ccp_buf, sizeof(ccp_buf),
                                           NULL, NULL);
    if (elen <= 0) {
      errno = EINVAL;
      return -1;
    }
    outer_proto = PROTO_MPPE_DATA;
    outer_payload = ccp_buf;
    outer_len = (size_t)elen;
  } else if (ppp != NULL && ppp->mppe.enabled) {
    int elen = ppp_mppe_encrypt(&ppp->mppe, inner_pkt, inner_len, ccp_buf, sizeof(ccp_buf));
    if (elen <= 0) {
      errno = EINVAL;
      return -1;
    }
    outer_proto = PROTO_MPPE_DATA;
    outer_payload = ccp_buf;
    outer_len = (size_t)elen;
  } else if (ppp != NULL && ppp->ccp_algo != PPP_COMP_ALGO_NONE && ppp->comp.enabled) {
    int send_comp = 0;
    int clen = ppp_comp_compress(&ppp->comp, inner_pkt, inner_len, ccp_buf, sizeof(ccp_buf), &send_comp);
    if (clen < 0) {
      errno = EINVAL;
      return -1;
    }
    if (send_comp) {
      outer_proto = PROTO_MPPE_DATA;
      outer_payload = ccp_buf;
      outer_len = (size_t)clen;
    }
  }

  /* Stage 3: optional RFC 1990 Multilink encapsulation and fragmentation (0x003D). */
  if (ppp != NULL && ppp->mp.tx_enabled) {
    uint8_t mp_bundle[4220];
    if (2u + outer_len > sizeof(mp_bundle)) {
      errno = EMSGSIZE;
      return -1;
    }
    util_write_be16(mp_bundle, outer_proto);
    memcpy(mp_bundle + 2u, outer_payload, outer_len);
    return ppp_send_multilink_frame(transport, ppp, mp_bundle, 2u + outer_len);
  }

  uint8_t buf[4300];
  size_t prefix = ppp_session_frame_prefix(buf, sizeof(buf), outer_proto, ppp);
  if (prefix == 0u || outer_len > sizeof(buf) - prefix) {
    errno = EMSGSIZE;
    return -1;
  }
  memcpy(buf + prefix, outer_payload, outer_len);
  transport->session = ppp;
  return ppp_transport_send(transport, buf, prefix + outer_len);
}

/** RFC 1661 LCP Code 8 Protocol-Reject: peer used a network protocol we do not implement. */
static int ppp_send_lcp_protocol_reject_transport(ppp_transport_t *transport, ppp_session_t *ppp,
                                                  uint16_t rejected_proto, const uint8_t *rejected_info,
                                                  size_t rejected_info_len) {
  if (transport == NULL)
    return -1;
  uint8_t buf[256];
  const size_t lcp_fixed = 6; /* code + id + length + rejected_protocol */
  const size_t ppp_prefix = ppp_session_frame_prefix(buf, sizeof(buf), PROTO_LCP, ppp);
  if (ppp_prefix == 0u)
    return -1;
  size_t ilen = rejected_info_len;
  if (ilen > sizeof(buf) - ppp_prefix - lcp_fixed)
    ilen = sizeof(buf) - ppp_prefix - lcp_fixed;

  static uint8_t s_proto_reject_id = 200;
  uint8_t id = ++s_proto_reject_id;
  if (id == 0)
    id = 1;

  const size_t lcp_len = lcp_fixed + ilen;
  if (ppp_prefix + lcp_len > sizeof(buf))
    return -1;

  buf[ppp_prefix + 0u] = (uint8_t)LCP_CODE_PROTOCOL_REJECT;
  buf[ppp_prefix + 1u] = id;
  util_write_be16(buf + ppp_prefix + 2u, (uint16_t)lcp_len);
  util_write_be16(buf + ppp_prefix + 4u, rejected_proto);
  if (ilen != 0 && rejected_info != NULL)
    memcpy(buf + ppp_prefix + 6u, rejected_info, ilen);
  return ppp_transport_send(transport, buf, ppp_prefix + lcp_len);
}

/** RFC 1661 LCP Echo-Reply: answer peer keepalive on the data channel. */
static int ppp_send_lcp_echo_reply_transport(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *req_lcp,
                                             size_t req_len) {
  if (transport == NULL)
    return -1;
  uint8_t buf[256];
  uint32_t magic = (ppp != NULL && ppp->lcp_magic_negotiated) ? ppp->local_magic : 0u;
  int total = ppp_build_lcp_echo_reply_frame_with_magic(buf, sizeof(buf), req_lcp, req_len, magic,
                                                        ppp != NULL && ppp->lcp_acfc, ppp != NULL && ppp->lcp_pfc);
  if (total <= 0)
    return -1;
  return ppp_transport_send(transport, buf, (size_t)total);
}

static int ppp_send_ccp_reset_transport(ppp_transport_t *transport, ppp_session_t *ppp, uint8_t code, uint8_t id) {
  if (transport == NULL)
    return -1;
  uint8_t buf[16];
  const size_t ppp_prefix = ppp_session_frame_prefix(buf, sizeof(buf), PROTO_CCP, ppp);
  if (ppp_prefix == 0u || ppp_prefix + 4u > sizeof(buf))
    return -1;
  buf[ppp_prefix + 0u] = code;
  buf[ppp_prefix + 1u] = id;
  util_write_be16(buf + ppp_prefix + 2u, 4u);
  if (ppp != NULL && ppp->mp.tx_enabled)
    return ppp_send_multilink_frame(transport, ppp, buf + ppp_prefix - 2u, 6u);
  return ppp_transport_send(transport, buf, ppp_prefix + 4u);
}

int ppp_send_lcp_echo_request_over_transport(ppp_transport_t *transport, ppp_session_t *ppp, uint8_t id) {
  if (transport == NULL) {
    errno = EINVAL;
    return -1;
  }
  uint8_t buf[32];
  const size_t ppp_prefix = ppp_session_frame_prefix(buf, sizeof(buf), PROTO_LCP, ppp);
  if (ppp_prefix == 0u || ppp_prefix + 8u > sizeof(buf))
    return -1;
  buf[ppp_prefix + 0u] = (uint8_t)LCP_CODE_ECHO_REQUEST;
  buf[ppp_prefix + 1u] = id;
  util_write_be16(buf + ppp_prefix + 2u, 8u);
  uint32_t magic = (ppp != NULL && ppp->lcp_magic_negotiated) ? ppp->local_magic : 0u;
  util_write_be32(buf + ppp_prefix + 4u, magic);
  transport->session = ppp;
  return ppp_transport_send(transport, buf, ppp_prefix + 8u);
}

static uint64_t g_ppp_rx_oversize_drops;
static uint64_t g_ppp_rx_congestion_drops;

static int ppp_write_endpoint_with_backpressure(const uint8_t *p, size_t write_len, packet_endpoint_t *endpoint,
                                                int is_ipv6) {
  if (packet_endpoint_write(endpoint, p, write_len) == 0)
    return 0;
  int err = errno;
  if (err == EAGAIN || err == EWOULDBLOCK || err == ENOBUFS) {
    g_ppp_rx_congestion_drops++;
    static time_t s_last_cong_warn;
    time_t now = time(NULL);
    if (now - s_last_cong_warn >= 3) {
      s_last_cong_warn = now;
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                        "ppp %s write dropped on backpressure errno=%d len=%zu drops=%llu endpoint=%s",
                        is_ipv6 ? "ipv6" : "ipv4", err, write_len, (unsigned long long)g_ppp_rx_congestion_drops,
                        endpoint != NULL && endpoint->name != NULL ? endpoint->name : "unknown");
    }
    return 0;
  }
  static time_t s_last_write_warn;
  time_t now = time(NULL);
  if (now - s_last_write_warn >= 3) {
    s_last_write_warn = now;
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp %s write endpoint=%s failed errno=%d len=%zu",
                      is_ipv6 ? "ipv6" : "ip", endpoint != NULL && endpoint->name != NULL ? endpoint->name : "unknown",
                      err, write_len);
  }
  errno = err;
  return -1;
}

static int ppp_deliver_ipv4_payload(const ppp_session_t *ppp, const uint8_t *p, size_t len,
                                    packet_endpoint_t *endpoint) {
  tf_ipv4_info_t ipv4_info;
  if (tf_ipv4_parse(p, len, &ipv4_info) != 0) {
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp inbound malformed ipv4 dropped len=%zu", len);
    return 0;
  }
  /*
   * PPP frames may carry padding after the IPv4 payload. Deliver only the declared IPv4 length
   * to TUN/gVisor so trailing bytes do not become part of the packet stream.
   */
  size_t write_len = ipv4_info.total_len;
  if (write_len > PROXY_MAX_PACKET_BYTES) {
    g_ppp_rx_oversize_drops++;
    static time_t s_last_v4_oversize_warn;
    time_t now = time(NULL);
    if (now - s_last_v4_oversize_warn >= 3) {
      s_last_v4_oversize_warn = now;
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp inbound oversize ipv4 dropped len=%zu drops=%llu", write_len,
                        (unsigned long long)g_ppp_rx_oversize_drops);
    }
    return 0;
  }
  if (write_len < len) {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp inbound ipv4 trimmed original_len=%zu total_len=%zu", len,
                      write_len);
  }
  uint8_t clamped[PROXY_MAX_PACKET_BYTES];
  const uint8_t *deliver_ptr = p;
  if (ppp != NULL && (ppp->tcp_mss >= 536u || ppp->link_mtu >= 576u) && ipv4_info.protocol == TF_IPPROTO_TCP &&
      (util_read_be16(p + 6u) & 0x3fffu) == 0u && ipv4_info.ihl + 20u <= write_len &&
      (p[ipv4_info.ihl + 13u] & 0x02u) != 0u) {
    memcpy(clamped, p, write_len);
    uint16_t mss_v4 = (ppp->tcp_mss >= 536u) ? ppp->tcp_mss : ppp_tcp_mss_for_link_mtu(ppp->link_mtu);
    if (ppp_clamp_tcp_syn_mss(clamped, write_len, mss_v4, NULL, NULL) > 0) {
      (void)ppp_fix_tun_ipv4_checksums(clamped, write_len, NULL);
      deliver_ptr = clamped;
    }
  }
  return ppp_write_endpoint_with_backpressure(deliver_ptr, write_len, endpoint, 0);
}

static int ppp_deliver_ipv6_payload(const ppp_session_t *ppp, const uint8_t *p, size_t len,
                                    packet_endpoint_t *endpoint) {
  tf_ipv6_info_t ipv6_info;
  if (tf_ipv6_parse(p, len, &ipv6_info) != 0) {
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp inbound malformed ipv6 dropped len=%zu", len);
    return 0;
  }
  size_t write_len = ipv6_info.total_len;
  if (write_len > PROXY_MAX_PACKET_BYTES) {
    g_ppp_rx_oversize_drops++;
    static time_t s_last_v6_oversize_warn;
    time_t now = time(NULL);
    if (now - s_last_v6_oversize_warn >= 3) {
      s_last_v6_oversize_warn = now;
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ppp inbound oversize ipv6 dropped len=%zu drops=%llu", write_len,
                        (unsigned long long)g_ppp_rx_oversize_drops);
    }
    return 0;
  }
  /* Absorb link-local ICMPv6 Router Advertisement refreshes so they are not injected into TUN/gVisor. */
  if (ipv6_info.protocol == TF_IPPROTO_ICMPV6 && !ipv6_info.non_first_fragment && p[8] == 0xfeu &&
      (p[9] & 0xc0u) == 0x80u && ipv6_info.l4_offset + 4u <= write_len && p[ipv6_info.l4_offset] == 134u) {
    return 0;
  }
  uint8_t clamped[PROXY_MAX_PACKET_BYTES];
  const uint8_t *deliver_ptr = p;
  if (ppp != NULL && (ppp->tcp_mss_v6 >= 1220u || ppp->link_mtu >= 1280u) && ipv6_info.protocol == TF_IPPROTO_TCP &&
      !ipv6_info.is_fragmented && ipv6_info.l4_offset + 20u <= write_len &&
      (p[ipv6_info.l4_offset + 13u] & 0x02u) != 0u) {
    memcpy(clamped, p, write_len);
    uint16_t mss_v6 = (ppp->tcp_mss_v6 >= 1220u) ? ppp->tcp_mss_v6 : ppp_tcp_mss_v6_for_link_mtu(ppp->link_mtu);
    if (tf_ipv6_clamp_tcp_syn_mss(clamped, write_len, mss_v6, NULL, NULL) > 0) {
      deliver_ptr = clamped;
    }
  }
  return ppp_write_endpoint_with_backpressure(deliver_ptr, write_len, endpoint, 1);
}

static int ppp_deliver_network_inner(ppp_session_t *ppp, uint16_t proto, const uint8_t *payload, size_t payload_len,
                                     packet_endpoint_t *endpoint) {
  if (endpoint == NULL)
    return 0;
  if (proto == PROTO_IP) {
    if (ppp != NULL && !ppp->have_ipv4 && ppp->have_ipv6)
      return 0;
    return ppp_deliver_ipv4_payload(ppp, payload, payload_len, endpoint);
  }
  if (proto == PROTO_IPV6) {
    if (ppp != NULL && !ppp->have_ipv6)
      return 0;
    return ppp_deliver_ipv6_payload(ppp, payload, payload_len, endpoint);
  }
  if (proto == PROTO_VJ_COMP || proto == PROTO_VJ_UNCOMP) {
    if (ppp == NULL || !ppp->vj.rx_enabled || (!ppp->have_ipv4 && ppp->have_ipv6))
      return 0;
    uint8_t ip_out[4096];
    size_t ip_len = 0u;
    if (ppp_vj_decompress(&ppp->vj, proto, payload, payload_len, ip_out, sizeof(ip_out), &ip_len) == 0)
      return ppp_deliver_ipv4_payload(ppp, ip_out, ip_len, endpoint);
  }
  return 0;
}

static int ppp_drain_comp_ooo(ppp_transport_t *transport, ppp_session_t *ppp, packet_endpoint_t *endpoint) {
  ppp_comp_state_t *rx_comp = ppp_session_rx_comp(ppp);
  if (ppp == NULL || ppp->mppe.enabled || ppp->ccp_rx_reset_pending || rx_comp == NULL || !rx_comp->enabled)
    return 0;
  uint8_t dec_buf[4200];
  size_t dec_len = 0u;
  for (;;) {
    int prc = ppp_comp_pop_ready_ooo(rx_comp, dec_buf, sizeof(dec_buf), &dec_len);
    if (prc == 0)
      return 0;
    if (prc == PPP_COMP_NEED_RESET) {
      ppp_vj_note_rx_error(&ppp->vj);
      ppp_maybe_send_ccp_reset(transport, ppp, (int64_t)ppp_now_ms());
      return 0;
    }
    if (prc != 1 || dec_len < 2u)
      return 0;
    uint16_t inner_proto = 0u;
    size_t inner_plen = 0u;
    if (ppp_read_protocol(dec_buf, dec_len, &inner_proto, &inner_plen) != 0 || dec_len < inner_plen)
      continue;
    if (endpoint != NULL) {
      int drc = ppp_deliver_network_inner(ppp, inner_proto, dec_buf + inner_plen, dec_len - inner_plen, endpoint);
      if (drc < 0)
        return drc;
    }
  }
}

static int ppp_dispatch_ppp_frame_internal(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *frame,
                                           size_t len, packet_endpoint_t *endpoint, int allow_mp);

static int ppp_dispatch_reassembled_loop(ppp_transport_t *transport, ppp_session_t *ppp, int initial_rc,
                                         uint8_t *reassembled, size_t reasm_len, size_t cap,
                                         packet_endpoint_t *endpoint, int *dispatched_out) {
  int rrc = initial_rc;
  int dispatched = 0;
  int last_rc = 0;
  while (rrc == 1) {
    if (reasm_len >= 2u) {
      last_rc = ppp_dispatch_ppp_frame_internal(transport, ppp, reassembled, reasm_len, endpoint, 0);
      if (last_rc < 0)
        return last_rc;
      dispatched++;
    }
    rrc = ppp_mp_drain(&ppp->mp, reassembled, cap, &reasm_len);
  }
  if (dispatched_out != NULL)
    *dispatched_out = dispatched;
  return last_rc;
}

static int ppp_dispatch_ppp_frame_internal(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *frame,
                                           size_t len, packet_endpoint_t *endpoint, int allow_mp) {
  if (len < 2)
    return -1;
  const uint8_t log_b0 = frame[0];
  const uint8_t log_b1 = frame[1];
  const size_t log_frame_len = len;
  const uint8_t *p = frame;
  if (p[0] == 0xff && p[1] == 0x03) {
    p += 2;
    len -= 2;
  }
  uint16_t proto = 0u;
  size_t proto_len = 0u;
  if (ppp_read_protocol(p, len, &proto, &proto_len) != 0 || len < proto_len)
    return -1;
  p += proto_len;
  len -= proto_len;

  /* 0x003d: RFC 1990 Multilink Protocol fragment -> reassemble then dispatch reconstructed bundle frame. */
  if (proto == PROTO_MP) {
    if (!allow_mp || ppp == NULL || !ppp->mp.rx_enabled) {
      static time_t s_last_mp_disabled_log;
      time_t now = time(NULL);
      if (now - s_last_mp_disabled_log >= 3) {
        s_last_mp_disabled_log = now;
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp mp: drop 0x003d allow_mp=%d rx_enabled=%d len=%zu", allow_mp,
                          ppp != NULL ? ppp->mp.rx_enabled : -1, len);
      }
      return 0;
    }
    uint8_t reassembled[4200];
    size_t reasm_len = 0u;
    int rrc = ppp_mp_reassemble(&ppp->mp, p, len, reassembled, sizeof(reassembled), &reasm_len);
    if (rrc < 0) {
      static time_t s_last_mp_err_log;
      time_t now = time(NULL);
      if (now - s_last_mp_err_log >= 3) {
        s_last_mp_err_log = now;
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ppp mp: reassemble error rrc=%d short_seq=%d len=%zu", rrc,
                          ppp->mp.rx_short_seq, len);
      }
    }
    return ppp_dispatch_reassembled_loop(transport, ppp, rrc, reassembled, reasm_len, sizeof(reassembled), endpoint,
                                         NULL);
  }

  /* 0x00fd: MPPE/CCP encrypted and/or compressed PPP frame -> decrypt/decompress then deliver inner IPv4/VJ. */
  if (proto == PROTO_MPPE_DATA) {
    if (ppp == NULL)
      return 0;
    uint8_t dec_buf[4200];
    size_t dec_len = 0u;
    if (ppp_unwrap_mppe_or_comp(transport, ppp, p, len, dec_buf, sizeof(dec_buf), &dec_len) != 0)
      return 0;
    uint16_t inner_proto = 0u;
    size_t inner_plen = 0u;
    if (ppp_read_protocol(dec_buf, dec_len, &inner_proto, &inner_plen) != 0 || dec_len < inner_plen)
      return 0;
    int drc = ppp_deliver_network_inner(ppp, inner_proto, dec_buf + inner_plen, dec_len - inner_plen, endpoint);
    if (drc < 0)
      return drc;
    return ppp_drain_comp_ooo(transport, ppp, endpoint);
  }

  /* 0x80fd: runtime CCP Reset-Request / Reset-Ack for stateful MPPE and CCP compression resync. */
  if (proto == PROTO_CCP) {
    ppp_handle_ccp_reset_frame(transport, ppp, p, len);
    return 0;
  }

  /* 0x0021 / 0x0057 / 0x002d / 0x002f: cleartext IPv4/IPv6 or VJ frames (forbidden while MPPE is active). */
  if (proto == PROTO_IP || proto == PROTO_IPV6 || proto == PROTO_VJ_COMP || proto == PROTO_VJ_UNCOMP) {
    if (ppp != NULL && ppp->mppe.enabled)
      return 0;
    ppp_note_rx_uncompressed_proto(ppp, proto, p, len);
    int drc = ppp_deliver_network_inner(ppp, proto, p, len, endpoint);
    if (drc < 0)
      return drc;
    return ppp_drain_comp_ooo(transport, ppp, endpoint);
  }
  /* 0x8057: late peer IPV6CP Configure-Request when enabled, or LCP Protocol-Reject when disabled. */
  if (proto == PROTO_IPV6CP) {
    int mp_mtu_ok = (ppp == NULL) || ((!ppp->mp.tx_enabled || ppp->mp.tx_mrru >= 1280u) &&
                                      (!ppp->mp.rx_enabled || ppp->mp.rx_mrru >= 1280u));
    int allow_v6 = (ppp != NULL && !ppp->disable_ipv6 && ppp->link_mtu >= 1280u && mp_mtu_ok) ? 1 : 0;
    if (allow_v6 && proto_len == 2u && len >= 4u && p[0] == 1u && transport != NULL) {
      if (ppp_ipv6cp_reply_peer_cr(transport, ppp, frame, log_frame_len, p - proto_len, len + proto_len, NULL, NULL,
                                   ppp->local_iid) < 0)
        return -1;
      return 0;
    }
    static int s_ipv6cp_info_once;
    if (!allow_v6 && transport != NULL) {
      if (ppp_send_lcp_protocol_reject_transport(transport, ppp, PROTO_IPV6CP, p, len) >= 0) {
        if (!s_ipv6cp_info_once) {
          s_ipv6cp_info_once = 1;
          tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IPv6CP: sent LCP Protocol-Reject (IPv4-only link)");
        }
      }
    }
    return 0;
  }
  /* 0xc021: post-negotiation LCP (Echo-Request/Reply, Identification/Time-Remaining, Code-Reject). */
  if (proto == PROTO_LCP) {
    if (len >= 4 && (p[0] == (uint8_t)LCP_CODE_ECHO_REPLY || p[0] == (uint8_t)LCP_CODE_CODE_REJECT)) {
      return 0;
    }
    if (len >= 4 && p[0] == (uint8_t)LCP_CODE_ECHO_REQUEST && transport != NULL) {
      if (ppp_send_lcp_echo_reply_transport(transport, ppp, p, len) >= 0)
        return 0;
      return -1;
    }
    if (len >= 4 && p[0] == 5u) {
      int include_ac = (log_b0 == 0xffu && log_b1 == 0x03u) ? 1 : 0;
      if (transport != NULL)
        ppp_send_lcp_terminate_ack(transport, ppp, p[1], include_ac);
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ppp dispatch: peer sent LCP Terminate-Request id=%u",
                        (unsigned)p[1]);
      return PPP_DISPATCH_PEER_CLOSED;
    }
    if (len >= 4 && (p[0] == (uint8_t)LCP_CODE_IDENTIFICATION || p[0] == (uint8_t)LCP_CODE_TIME_REMAINING)) {
      int ext_off = (ppp != NULL && ppp->lcp_ext_mode == TUNNEL_PPP_POLICY_OFF) ||
                    (transport != NULL && transport->lcp_ext_mode == TUNNEL_PPP_POLICY_OFF);
      if (ext_off && transport != NULL) {
        static uint8_t s_dp_crej_id;
        uint8_t crej[256];
        uint8_t cid = ++s_dp_crej_id;
        int cl = ppp_lcp_build_code_reject_frame(crej, sizeof(crej), cid, p, len, ppp != NULL && ppp->lcp_acfc,
                                                 ppp != NULL && ppp->lcp_pfc);
        if (cl > 0)
          (void)ppp_transport_send(transport, crej, (size_t)cl);
      }
      return 0;
    }
    static time_t s_last_lcp_dataplane_warn;
    time_t now_lcp = time(NULL);
    if (now_lcp - s_last_lcp_dataplane_warn >= 5) {
      s_last_lcp_dataplane_warn = now_lcp;
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                        "ppp dispatch LCP on data channel code=%u inner_len=%zu (echo handled if code=9)",
                        len >= 1 ? (unsigned)p[0] : 0u, len);
    }
    return 0;
  }
  /* 0x8021: late peer IPCP Configure-Request on dataplane -> ACK so peer opens IPCP instead of blackholing. */
  if (proto == PROTO_IPCP) {
    if (proto_len == 2u && len >= 4u && p[0] == 1u && transport != NULL) {
      int allow_vj = (transport->sw_compression_mode != TUNNEL_PPP_POLICY_OFF) ? 1 : 0;
      if (ppp_ipcp_reply_peer_cr(transport, ppp, frame, log_frame_len, p - proto_len, len + proto_len, NULL, NULL,
                                 allow_vj, NULL, NULL, NULL) < 0)
        return -1;
    }
    return 0;
  }
  static time_t s_last_nonip_warn;
  time_t now = time(NULL);
  /* IPv6CP is expected in IPv4-only mode and is too noisy to warn for every peer retry. */
  if (proto != 0x8281u && now - s_last_nonip_warn >= 3) {
    s_last_nonip_warn = now;
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                      "ppp dispatch non-ip proto=0x%04x frame_prefix=%02x%02x ppp_len=%zu (IPv4 0x0021 only)",
                      (unsigned)proto, (unsigned)log_b0, (unsigned)log_b1, log_frame_len);
  }
  return 0;
}

int ppp_dispatch_ppp_frame_over_transport(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *frame,
                                          size_t len, packet_endpoint_t *endpoint) {
  int prev_bundle = 0;
  if (transport != NULL)
    transport->session = ppp;
  if (ppp != NULL) {
    prev_bundle = ppp->mp_bundle_active;
    ppp->mp_bundle_active = 1;
  }
  int rc = ppp_dispatch_ppp_frame_internal(transport, ppp, frame, len, endpoint, 1);
  if (ppp != NULL)
    ppp->mp_bundle_active = prev_bundle;
  return rc;
}

int ppp_has_pending_comp_rx(const ppp_session_t *ppp) {
  if (ppp == NULL)
    return 0;
  const ppp_comp_state_t *rx_comp = ppp->comp_rx_separate ? &ppp->comp_rx : &ppp->comp;
  return (ppp->ccp_rx_reset_pending || ppp_comp_has_pending_ooo(rx_comp)) ? 1 : 0;
}

int ppp_flush_pending_mp_over_transport(ppp_transport_t *transport, ppp_session_t *ppp, int64_t now_ms,
                                        packet_endpoint_t *endpoint) {
  if (ppp == NULL)
    return 0;
  ppp_comp_state_t *rx_comp = ppp_session_rx_comp(ppp);
  if (rx_comp != NULL && rx_comp->enabled && !ppp->ccp_rx_reset_pending &&
      ppp_comp_check_ooo_expired(rx_comp, now_ms, PPP_COMP_OOO_TIMEOUT_MS)) {
    ppp_vj_note_rx_error(&ppp->vj);
    ppp_maybe_send_ccp_reset(transport, ppp, now_ms);
  } else if ((ppp->mppe.enabled || (rx_comp != NULL && rx_comp->enabled)) && ppp->ccp_rx_reset_pending &&
             (now_ms - ppp->ccp_rx_reset_sent_ms) >= 1000ll) {
    ppp_maybe_send_ccp_reset(transport, ppp, now_ms);
  }
  if (!ppp->mp.rx_enabled)
    return 0;
  int prev_bundle = ppp->mp_bundle_active;
  if (transport != NULL)
    transport->session = ppp;
  ppp->mp_bundle_active = 1;
  uint8_t reassembled[4200];
  size_t reasm_len = 0u;
  int dispatched = 0;
  int rrc = ppp_mp_flush_expired(&ppp->mp, now_ms, PPP_MP_GAP_TIMEOUT_MS, reassembled, sizeof(reassembled), &reasm_len);
  int rc = ppp_dispatch_reassembled_loop(transport, ppp, rrc, reassembled, reasm_len, sizeof(reassembled), endpoint,
                                         &dispatched);
  ppp->mp_bundle_active = prev_bundle;
  return (rc < 0) ? -1 : dispatched;
}
