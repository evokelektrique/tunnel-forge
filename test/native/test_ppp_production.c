#include "../../android/app/src/main/cpp/ppp.c"
#include <assert.h>
#include <mbedtls/md4.h>
#include <mbedtls/sha1.h>
/* Script the transport, keeping the real CHAP parser, MD5 and authentication loop. */
static unsigned received, sent;
static int test_mode;
static int failure[3];
void tunnel_set_failure(int kind, int code, int general_error) {
  failure[0] = kind;
  failure[1] = code;
  failure[2] = general_error;
}
static uint8_t response_ids[8];
static uint8_t response_hashes[8][16];
static int fake_recv(void *ctx, uint8_t *buf, size_t cap, int timeout_ms) {
  (void)ctx;
  (void)timeout_ms;
  uint8_t chap[23] = {0};
  util_write_be16(chap, PROTO_CHAP);
  chap[2] = received < 3 ? 1 : (test_mode == 1 ? 4 : 3);
  chap[3] = received == 0 ? 7 : 8;
  util_write_be16(chap + 4, received < 3 ? 21 : 4);
  chap[6] = 16;
  size_t length = received++ < 3 ? sizeof(chap) : 6;
  if (test_mode >= 2) {
    util_write_be16(chap, PROTO_PAP);
    chap[2] = 3;
    chap[3] = 1;
    util_write_be16(chap + 4, 5);
    chap[6] = test_mode == 3 ? 1 : 0; /* Mode 3 truncates the NAK message. */
    length = 7;
  }
  assert(length <= cap);
  memcpy(buf, chap, length);
  return (int)length;
}
int tunnel_should_stop(void) { return 0; }
void tunnel_engine_log(int p, const char *tag, const char *fmt, ...) {
  (void)p;
  (void)tag;
  (void)fmt;
}
int packet_endpoint_write(packet_endpoint_t *endpoint, const uint8_t *buf, size_t len) {
  if (endpoint == NULL || endpoint->write_packet == NULL)
    return -1;
  return endpoint->write_packet(endpoint->ctx, buf, len);
}

typedef struct {
  const uint8_t *frames[8];
  size_t lens[8];
  size_t count;
  size_t idx;
  size_t tx_count;
} audit_ppp_mock_t;

static int audit_ppp_mock_send(void *ctx, const uint8_t *ppp, size_t len) {
  (void)ppp;
  (void)len;
  audit_ppp_mock_t *m = (audit_ppp_mock_t *)ctx;
  m->tx_count++;
  return 0;
}

static int audit_ppp_mock_recv(void *ctx, uint8_t *out, size_t cap, int timeout_ms) {
  (void)timeout_ms;
  audit_ppp_mock_t *m = (audit_ppp_mock_t *)ctx;
  if (m->idx >= m->count)
    return -1;
  size_t flen = m->lens[m->idx];
  if (flen > cap)
    return -1;
  memcpy(out, m->frames[m->idx], flen);
  m->idx++;
  return (int)flen;
}

typedef struct {
  size_t write_count;
  uint8_t last[2048];
  size_t last_len;
} audit_ep_ctx_t;

static int audit_ep_write_errno(void *ctx, const uint8_t *buf, size_t len) {
  (void)ctx;
  (void)buf;
  (void)len;
  errno = EAGAIN;
  return -1;
}

static int audit_ep_write_enobufs(void *ctx, const uint8_t *buf, size_t len) {
  (void)ctx;
  (void)buf;
  (void)len;
  errno = ENOBUFS;
  return -1;
}

typedef struct {
  size_t attempts;
  size_t fail_on_attempt;
  size_t write_count;
} flaky_ep_ctx_t;

static int audit_ep_write_fail_once_eagain(void *ctx, const uint8_t *buf, size_t len) {
  flaky_ep_ctx_t *f = (flaky_ep_ctx_t *)ctx;
  (void)buf;
  (void)len;
  f->attempts++;
  if (f->attempts == f->fail_on_attempt) {
    errno = EAGAIN;
    return -1;
  }
  f->write_count++;
  return 0;
}

static int audit_ep_write(void *ctx, const uint8_t *buf, size_t len) {
  audit_ep_ctx_t *ep = (audit_ep_ctx_t *)ctx;
  ep->write_count++;
  if (buf != NULL && len <= sizeof(ep->last)) {
    memcpy(ep->last, buf, len);
    ep->last_len = len;
  }
  return 0;
}
static int fake_send(void *ctx, const uint8_t *in, size_t n) {
  (void)ctx;
  if (test_mode >= 2) {
    assert(n >= 8 && util_read_be16(in + 2) == PROTO_PAP);
    sent++;
    return (int)n;
  }
  assert(n >= 25 && in[4] == 2 && sent < sizeof(response_ids));
  memcpy(response_hashes[sent], in + 9, 16);
  response_ids[sent++] = in[5];
  return (int)n;
}

typedef struct {
  const uint8_t *frames[8];
  size_t lens[8];
  size_t count;
  size_t idx;
  uint8_t tx[8][64];
  size_t tx_lens[8];
  size_t tx_count;
} mru_mock_t;

static int mru_mock_send(void *ctx, const uint8_t *ppp, size_t len) {
  mru_mock_t *m = (mru_mock_t *)ctx;
  if (m->tx_count < 8u && len <= sizeof(m->tx[0])) {
    memcpy(m->tx[m->tx_count], ppp, len);
    m->tx_lens[m->tx_count] = len;
  }
  m->tx_count++;
  return 0;
}

static int mru_mock_send_bytes(void *ctx, const uint8_t *ppp, size_t len) {
  mru_mock_send(ctx, ppp, len);
  return (int)len;
}

static int mru_mock_send_err(void *ctx, const uint8_t *ppp, size_t len) {
  (void)ctx;
  (void)ppp;
  (void)len;
  return -1;
}

static int mru_mock_recv(void *ctx, uint8_t *out, size_t cap, int timeout_ms) {
  (void)timeout_ms;
  mru_mock_t *m = (mru_mock_t *)ctx;
  if (m->idx >= m->count || m->lens[m->idx] > cap)
    return -1;
  size_t flen = m->lens[m->idx];
  memcpy(out, m->frames[m->idx], flen);
  m->idx++;
  return (int)flen;
}

typedef struct {
  const uint8_t *frames[12];
  size_t lens[12];
  size_t count;
  size_t idx;
  uint8_t tx[12][2048];
  size_t tx_lens[12];
  size_t tx_count;
  uint8_t dyn_magic_cr[20];
} dp_mock_t;

static int dp_mock_send(void *ctx, const uint8_t *ppp, size_t len) {
  dp_mock_t *m = (dp_mock_t *)ctx;
  if (m->tx_count < 12u && len <= sizeof(m->tx[0])) {
    memcpy(m->tx[m->tx_count], ppp, len);
    m->tx_lens[m->tx_count] = len;
  }
  m->tx_count++;
  return 0;
}

static int dp_mock_recv(void *ctx, uint8_t *out, size_t cap, int timeout_ms) {
  (void)timeout_ms;
  dp_mock_t *m = (dp_mock_t *)ctx;
  if (m->idx >= m->count || m->lens[m->idx] > cap)
    return -1;
  size_t flen = m->lens[m->idx];
  memcpy(out, m->frames[m->idx], flen);
  m->idx++;
  return (int)flen;
}

static int dp_mock_loopback_recv(void *ctx, uint8_t *out, size_t cap, int timeout_ms) {
  (void)timeout_ms;
  dp_mock_t *m = (dp_mock_t *)ctx;
  if (m->idx == 0u) {
    uint32_t our_magic = 0u;
    assert(m->tx_count >= 1u);
    assert(ppp_lcp_parse_u32_option(m->tx[0] + 4u, m->tx_lens[0] - 4u, PPP_LCP_OPT_MAGIC, &our_magic) == 0);
    uint8_t loopback_cr[] = {0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 14, PPP_LCP_OPT_MAGIC, 6, 0, 0, 0, 0, 3, 4, 0xc0, 0x23};
    util_write_be32(loopback_cr + 10u, our_magic);
    memcpy(m->dyn_magic_cr, loopback_cr, sizeof(loopback_cr));
    memcpy(out, m->dyn_magic_cr, sizeof(loopback_cr));
    m->idx++;
    return (int)sizeof(loopback_cr);
  }
  return dp_mock_recv(ctx, out, cap, timeout_ms);
}

static size_t make_test_tcp_ipv4(uint8_t *out, uint16_t ip_id, uint32_t seq, uint16_t payload_len) {
  size_t total = 40u + payload_len;
  memset(out, 0, total);
  out[0] = 0x45u;
  util_write_be16(out + 2u, (uint16_t)total);
  util_write_be16(out + 4u, ip_id);
  out[8] = 64u;
  out[9] = TF_IPPROTO_TCP;
  out[12] = 10u;
  out[15] = 2u;
  out[16] = 172u;
  out[17] = 16u;
  out[19] = 1u;
  util_write_be16(out + 10u, tf_inet_checksum_fold(tf_csum_acc_bytes(0u, out, 20u)));

  uint8_t *tcp = out + 20u;
  util_write_be16(tcp + 0u, 12345u);
  util_write_be16(tcp + 2u, 443u);
  util_write_be32(tcp + 4u, seq);
  util_write_be32(tcp + 8u, 9000u);
  tcp[12] = 0x50u;
  tcp[13] = 0x10u; /* ACK */
  util_write_be16(tcp + 14u, 65535u);
  for (size_t i = 0u; i < payload_len; i++)
    out[40u + i] = (uint8_t)((i & 7u) < 4u ? 'A' : ('0' + (i & 3u)));

  uint32_t sum = tf_csum_acc_bytes(0u, out + 12u, 4u);
  sum = tf_csum_acc_bytes(sum, out + 16u, 4u);
  sum += (uint32_t)TF_IPPROTO_TCP;
  sum += (uint32_t)(20u + payload_len);
  sum = tf_csum_acc_bytes(sum, tcp, 20u + payload_len);
  util_write_be16(tcp + 16u, tf_inet_checksum_fold(sum));
  return total;
}

static void test_ppp_policies_and_dataplane(void) {
  /* 1. LCP extensions Auto: negotiates Magic/PFC/ACFC/SDP, absorbs Identification, detects Magic loopback. */
  {
    static const uint8_t peer_ext_cr[] = {
        0xff, 0x03, 0xc0, 0x21, 1,   1,   0,   20,  1,   4,   0x05, 0x78,
        5,    6,    0xde, 0xad, 0xbe, 0xef, 7, 2,   8,   2,   10,   2,
        3,    4,    0xc0, 0x23,
    };
    /* Adjust length byte carefully: 4 + MRU(4) + Magic(6) + PFC(2) + ACFC(2) + SDP(2) + Auth(4) = 24 bytes! */
    uint8_t fixed_peer_cr[28];
    memcpy(fixed_peer_cr, peer_ext_cr, sizeof(fixed_peer_cr));
    util_write_be16(fixed_peer_cr + 6u, 24u);

    static const uint8_t peer_ident[] = {0xff, 0x03, 0xc0, 0x21, 12, 9, 0, 10, 0xde, 0xad, 0xbe, 0xef, 'O', 'K'};
    static const uint8_t peer_ack[] = {0xff, 0x03, 0xc0, 0x21, 2, 1, 0, 4};

    dp_mock_t mock = {.frames = {peer_ident, fixed_peer_cr, peer_ack},
                      .lens = {sizeof(peer_ident), sizeof(fixed_peer_cr), sizeof(peer_ack)},
                      .count = 3};
    ppp_transport_t t = {.ctx = &mock, .send_frame = dp_mock_send, .recv_frame = dp_mock_recv};
    ppp_session_t sess;
    memset(&sess, 0, sizeof(sess));
    sess.link_mtu = 1450u;
    ppp_auth_kind_t auth = PPP_AUTH_MSCHAPV2;
    assert(ppp_lcp_negotiate_transport(&t, &auth, &sess) == 0);
    assert(ppp_lcp_has_option(mock.tx[0] + 4u, mock.tx_lens[0] - 4u, PPP_LCP_OPT_MAGIC));
    assert(ppp_lcp_has_option(mock.tx[0] + 4u, mock.tx_lens[0] - 4u, PPP_LCP_OPT_PFC));
    assert(ppp_lcp_has_option(mock.tx[0] + 4u, mock.tx_lens[0] - 4u, PPP_LCP_OPT_ACFC));
    assert(sess.lcp_acfc == 1 && sess.lcp_pfc == 1 && sess.lcp_sdp_negotiated == 1);
    assert(sess.lcp_magic_negotiated == 1 && sess.peer_magic == 0xdeadbeefu);
    assert(mock.tx_count == 2u); /* Initial CR + Ack (no Code-Reject sent on Identification) */
    ppp_session_clear_secrets(&sess);

    /* Loopback magic detection sends Configure-Nak. */
    static const uint8_t clean_cr[] = {
        0xff, 0x03, 0xc0, 0x21, 1, 2, 0, 14, PPP_LCP_OPT_MAGIC, 6, 0x11, 0x22, 0x33, 0x44, 3, 4, 0xc0, 0x23};
    dp_mock_t lb = {.frames = {NULL, clean_cr, peer_ack},
                    .lens = {0u, sizeof(clean_cr), sizeof(peer_ack)},
                    .count = 3};
    t.ctx = &lb;
    t.recv_frame = dp_mock_loopback_recv;
    memset(&sess, 0, sizeof(sess));
    sess.link_mtu = 1450u;
    assert(ppp_lcp_negotiate_transport(&t, &auth, &sess) == 0);
    assert(lb.tx_count == 3u && lb.tx[1][4] == 3u); /* TX[1] is Configure-Nak for loopback */
    ppp_session_clear_secrets(&sess);
  }

  /* 2. LCP extensions Off: omits 5/7/8, rejects 5/7/8/10/9/11/13, and Code-Rejects 12/13. */
  {
    static const uint8_t bad_ext_cr[] = {
        0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 22, PPP_LCP_OPT_MAGIC, 6, 1, 2, 3, 4, PPP_LCP_OPT_PFC, 2,
        PPP_LCP_OPT_ACFC, 2, PPP_LCP_OPT_SDP, 2, PPP_LCP_OPT_FCS_ALT, 4, 0, 0, 3, 4, 0xc0, 0x23};
    uint8_t fixed_bad[28];
    memcpy(fixed_bad, bad_ext_cr, sizeof(fixed_bad));
    util_write_be16(fixed_bad + 6u, 24u);

    static const uint8_t ok_cr[] = {0xff, 0x03, 0xc0, 0x21, 1, 2, 0, 8, 3, 4, 0xc0, 0x23};
    static const uint8_t ident[] = {0xff, 0x03, 0xc0, 0x21, 12, 4, 0, 8, 0, 0, 0, 1};
    static const uint8_t ack[] = {0xff, 0x03, 0xc0, 0x21, 2, 1, 0, 4};

    dp_mock_t mock = {.frames = {fixed_bad, ident, ok_cr, ack},
                      .lens = {sizeof(fixed_bad), sizeof(ident), sizeof(ok_cr), sizeof(ack)},
                      .count = 4};
    ppp_transport_t t = {.ctx = &mock,
                         .send_frame = dp_mock_send,
                         .recv_frame = dp_mock_recv,
                         .lcp_ext_mode = TUNNEL_PPP_POLICY_OFF};
    ppp_session_t sess;
    memset(&sess, 0, sizeof(sess));
    sess.link_mtu = 1450u;
    ppp_auth_kind_t auth = PPP_AUTH_MSCHAPV2;
    assert(ppp_lcp_negotiate_transport(&t, &auth, &sess) == 0);
    assert(!ppp_lcp_has_option(mock.tx[0] + 4u, mock.tx_lens[0] - 4u, PPP_LCP_OPT_MAGIC));
    assert(!ppp_lcp_has_option(mock.tx[0] + 4u, mock.tx_lens[0] - 4u, PPP_LCP_OPT_PFC));
    assert(!ppp_lcp_has_option(mock.tx[0] + 4u, mock.tx_lens[0] - 4u, PPP_LCP_OPT_ACFC));
    assert(mock.tx_count == 4u);
    assert(mock.tx[1][4] == 4u); /* Configure-Reject for 5/7/8/10/9 */
    assert(mock.tx[2][4] == PPP_LCP_CODE_CODE_REJECT);
    assert(mock.tx[3][4] == 2u); /* Ack for clean CR */
    assert(sess.lcp_acfc == 0 && sess.lcp_pfc == 0 && sess.lcp_magic_negotiated == 0);

    /* Dataplane Time-Remaining (13) triggers Code-Reject when lcp_ext_mode == OFF. */
    static const uint8_t time_rem[] = {0xff, 0x03, 0xc0, 0x21, PPP_LCP_CODE_TIME_REMAINING, 7, 0, 12, 0, 0, 0, 0, 0, 0, 0, 60};
    mock.tx_count = 0u;
    audit_ep_ctx_t ep_ctx = {0};
    packet_endpoint_t ep = {.ctx = &ep_ctx, .write_packet = audit_ep_write, .name = "audit"};
    assert(ppp_dispatch_ppp_frame_over_transport(&t, &sess, time_rem, sizeof(time_rem), &ep) == 0);
    assert(mock.tx_count == 1u && mock.tx[0][4] == PPP_LCP_CODE_CODE_REJECT);
    ppp_session_clear_secrets(&sess);
  }

  /* 3. Multilink On vs Off vs Auto + end-to-end 0x003D fragmentation and reassembly. */
  {
    /* On: fails with -6 when peer Configure-Rejects MRRU (17). */
    static const uint8_t rej_mrru[] = {0xff, 0x03, 0xc0, 0x21, 4, 1, 0, 8, PPP_LCP_OPT_MRRU, 4, 0x05, 0xdc};
    dp_mock_t mock_fail = {.frames = {rej_mrru}, .lens = {sizeof(rej_mrru)}, .count = 1};
    ppp_transport_t t = {.ctx = &mock_fail,
                         .send_frame = dp_mock_send,
                         .recv_frame = dp_mock_recv,
                         .multilink_mode = TUNNEL_PPP_POLICY_ON};
    ppp_session_t sess;
    memset(&sess, 0, sizeof(sess));
    sess.link_mtu = 1450u;
    ppp_auth_kind_t auth = PPP_AUTH_MSCHAPV2;
    assert(ppp_lcp_negotiate_transport(&t, &auth, &sess) == PPP_NEGOTIATE_MULTILINK_FAILED);
    ppp_session_clear_secrets(&sess);

    /* Auto: omits MRRU initially, upgrades to symmetric MRRU + SSNHF (18) + Endpoint Discriminator when peer offers
     * MRRU, ignores stale Ack for id=1, and fragments & reassembles 700B IP packet at peer_mru=576. */
    static const uint8_t peer_mp_cr[] = {0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 18, 1, 4, 0x02, 0x40,
                                         PPP_LCP_OPT_MRRU, 4, 0x05, 0xdc, PPP_LCP_OPT_SHORT_SEQ, 2, 3, 4, 0xc0, 0x23};
    static const uint8_t ack1[] = {0xff, 0x03, 0xc0, 0x21, 2, 1, 0, 4};
    static const uint8_t ack2[] = {0xff, 0x03, 0xc0, 0x21, 2, 2, 0, 4};
    dp_mock_t mock_mp = {.frames = {peer_mp_cr, ack1, ack2},
                         .lens = {sizeof(peer_mp_cr), sizeof(ack1), sizeof(ack2)},
                         .count = 3};
    t.ctx = &mock_mp;
    t.multilink_mode = TUNNEL_PPP_POLICY_AUTO;
    memset(&sess, 0, sizeof(sess));
    sess.link_mtu = 1450u;
    assert(ppp_lcp_negotiate_transport(&t, &auth, &sess) == 0);
    assert(mock_mp.tx_count == 3u);
    assert(!ppp_lcp_has_option(mock_mp.tx[0] + 4u, mock_mp.tx_lens[0] - 4u, PPP_LCP_OPT_MRRU));
    /* Symmetric upgrade CR (id=2) is sent before ConfAck for peer's CR. */
    assert(mock_mp.tx[1][4] == 1u && mock_mp.tx[1][5] == 2u);
    assert(ppp_lcp_has_option(mock_mp.tx[1] + 4u, mock_mp.tx_lens[1] - 4u, PPP_LCP_OPT_MRRU));
    assert(ppp_lcp_has_option(mock_mp.tx[1] + 4u, mock_mp.tx_lens[1] - 4u, PPP_LCP_OPT_SHORT_SEQ));
    assert(ppp_lcp_has_option(mock_mp.tx[1] + 4u, mock_mp.tx_lens[1] - 4u, PPP_LCP_OPT_ENDPOINT_DISC));
    assert(mock_mp.tx[2][4] == 2u && mock_mp.tx[2][5] == 1u);
    assert(sess.mp.tx_enabled == 1 && sess.mp.rx_enabled == 1 && sess.mp.tx_short_seq == 1 &&
           sess.mp.rx_short_seq == 1);
    assert(sess.peer_mru == 576u);

    uint8_t ip_pkt[700];
    size_t ip_len = make_test_tcp_ipv4(ip_pkt, 50u, 100u, 660u);
    mock_mp.tx_count = 0u;
    assert(ppp_encapsulate_and_send_over_transport(&t, &sess, ip_pkt, ip_len) == 0);
    assert(mock_mp.tx_count == 2u); /* Split into 2 link fragments at peer_mru=576 */

    /* Reassemble captured 0x003D frames on peer session configured with rx_short_seq=1. */
    ppp_session_t rx_sess;
    memset(&rx_sess, 0, sizeof(rx_sess));
    assert(ppp_mp_init(&rx_sess.mp, 0, 1, 0, 1, 1500u, 1500u) == 0);
    audit_ep_ctx_t ep_ctx = {0};
    packet_endpoint_t ep = {.ctx = &ep_ctx, .write_packet = audit_ep_write, .name = "audit"};
    assert(ppp_dispatch_ppp_frame_over_transport(NULL, &rx_sess, mock_mp.tx[0], mock_mp.tx_lens[0], &ep) == 0);
    assert(ep_ctx.write_count == 0u);
    assert(ppp_dispatch_ppp_frame_over_transport(NULL, &rx_sess, mock_mp.tx[1], mock_mp.tx_lens[1], &ep) == 0);
    assert(ep_ctx.write_count == 1u);
    assert(ep_ctx.last_len == ip_len && memcmp(ep_ctx.last, ip_pkt, ip_len) == 0);
    ppp_session_clear_secrets(&sess);
    ppp_session_clear_secrets(&rx_sess);

    /* Auto against pppd-style peer: EAP + MRRU 1400 (no SSNHF) + stale Ack id=1 -> symmetric CR id=2 without SSNHF. */
    static const uint8_t pppd_cr1_eap[] = {0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 16, 1, 4, 0x05, 0x78,
                                           3, 4, 0xc2, 0x27, PPP_LCP_OPT_MRRU, 4, 0x05, 0x78};
    static const uint8_t pppd_cr2_mschap[] = {0xff, 0x03, 0xc0, 0x21, 1, 2, 0, 17, 1, 4, 0x05, 0x78,
                                              3, 5, 0xc2, 0x23, 0x81, PPP_LCP_OPT_MRRU, 4, 0x05, 0x78};
    dp_mock_t mock_pppd = {.frames = {ack1, pppd_cr1_eap, ack2, pppd_cr2_mschap},
                           .lens = {sizeof(ack1), sizeof(pppd_cr1_eap), sizeof(ack2), sizeof(pppd_cr2_mschap)},
                           .count = 4};
    t.ctx = &mock_pppd;
    t.multilink_mode = TUNNEL_PPP_POLICY_AUTO;
    memset(&sess, 0, sizeof(sess));
    sess.link_mtu = 1450u;
    assert(ppp_lcp_negotiate_transport(&t, &auth, &sess) == 0);
    assert(auth == PPP_AUTH_MSCHAPV2);
    assert(mock_pppd.tx_count == 4u);
    assert(mock_pppd.tx[1][4] == 1u && mock_pppd.tx[1][5] == 2u);
    assert(ppp_lcp_has_option(mock_pppd.tx[1] + 4u, mock_pppd.tx_lens[1] - 4u, PPP_LCP_OPT_MRRU));
    assert(!ppp_lcp_has_option(mock_pppd.tx[1] + 4u, mock_pppd.tx_lens[1] - 4u, PPP_LCP_OPT_SHORT_SEQ));
    assert(mock_pppd.tx[2][4] == 3u && mock_pppd.tx[2][5] == 1u); /* Auth ConfNak */
    assert(mock_pppd.tx[3][4] == 2u && mock_pppd.tx[3][5] == 2u); /* ConfAck for peer CR id=2 */
    /* Auto single-link MP (tx_mrru <= peer_mru, long seq) reserves 4B MP header + 2B proto to avoid 2-frag splits. */
    assert(sess.mp.tx_enabled == 1 && sess.mp.rx_enabled == 1 && sess.mp.tx_short_seq == 0 &&
           sess.mp.rx_short_seq == 0 && sess.link_mtu == 1394u);
    ppp_session_clear_secrets(&sess);

    /* Auto fallback: peer offered MRRU in its CR, then Configure-Rejects our upgraded MRRU (id=2). */
    static const uint8_t rej_mrru2[] = {0xff, 0x03, 0xc0, 0x21, 4, 2, 0, 8, PPP_LCP_OPT_MRRU, 4, 0x05, 0xdc};
    static const uint8_t ack3[] = {0xff, 0x03, 0xc0, 0x21, 2, 3, 0, 4};
    dp_mock_t mock_asym = {.frames = {peer_mp_cr, rej_mrru2, ack3},
                           .lens = {sizeof(peer_mp_cr), sizeof(rej_mrru2), sizeof(ack3)},
                           .count = 3};
    t.ctx = &mock_asym;
    t.multilink_mode = TUNNEL_PPP_POLICY_AUTO;
    memset(&sess, 0, sizeof(sess));
    sess.link_mtu = 1450u;
    assert(ppp_lcp_negotiate_transport(&t, &auth, &sess) == 0);
    assert(sess.mp.tx_enabled == 1 && sess.mp.rx_enabled == 0);
    ppp_session_clear_secrets(&sess);
  }

  /* A multilink peer runs IPCP and CCP in the bundle as soon as authentication completes. */
  {
    static const uint8_t lcp_request[] = {0xc0, 0x21, 1, 1, 0, 12, 3, 4, 0xc0, 0x23, 17, 4, 0x05, 0xdc};
    static const uint8_t lcp_reject[] = {0xc0, 0x21, 4, 1, 0, 6, 18, 2};
    static const uint8_t lcp_ack[] = {0xc0, 0x21, 2, 2, 0, 4};
    static const uint8_t pap_ack[] = {0xc0, 0x23, 2, 1, 0, 5, 0};
    static const uint8_t ccp_request[] = {0x00, 0x3d, 0xc0, 0, 0, 0, 0x80, 0xfd, 1, 1, 0, 8, 26, 4, 0x78, 0};
    static const uint8_t ipcp_request[] = {0x00, 0x3d, 0xc0, 0, 0, 1, 0x80, 0x21, 1, 1, 0, 10, 3, 6, 10, 0, 0, 1};
    static const uint8_t ipcp_nak[] = {0x00, 0x3d, 0xc0, 0, 0, 2, 0x80, 0x21, 3, 1, 0, 10, 3, 6, 10, 0, 0, 2};
    static const uint8_t ipcp_ack[] = {0x00, 0x3d, 0xc0, 0, 0, 3, 0x80, 0x21, 2, 2, 0, 10, 3, 6, 10, 0, 0, 2};
    dp_mock_t mock = {.frames = {lcp_request, lcp_reject, lcp_ack, pap_ack, ccp_request, ipcp_request, ipcp_nak, ipcp_ack},
                      .lens = {sizeof(lcp_request), sizeof(lcp_reject), sizeof(lcp_ack), sizeof(pap_ack),
                               sizeof(ccp_request), sizeof(ipcp_request), sizeof(ipcp_nak), sizeof(ipcp_ack)},
                      .count = 8};
    ppp_transport_t transport = {.ctx = &mock, .send_frame = dp_mock_send, .recv_frame = dp_mock_recv,
                                 .multilink_mode = TUNNEL_PPP_POLICY_ON, .sw_compression_mode = TUNNEL_PPP_POLICY_OFF,
                                 .disable_ipv6 = 1};
    ppp_session_t session;
    assert(ppp_negotiate_over_transport(&transport, "test", "test", 1400, &session) == 0);
    assert(session.mp.rx_next_seq == 4u && session.mp.tx_seq == 4u);
    assert(session.local_ip[3] == 2u);
    assert(ppp_send_ccp_reset_transport(&transport, &session, CCP_CODE_RESET_REQUEST, 7u) == 0);
    assert(session.mp.tx_seq == 5u);

    static const uint16_t expected_protos[] = {PROTO_IPCP, PROTO_CCP, PROTO_IPCP, PROTO_IPCP, PROTO_CCP};
    static const uint8_t expected_codes[] = {1u, 4u, 2u, 1u, CCP_CODE_RESET_REQUEST};
    size_t first_bundle_frame = mock.tx_count - 5u;
    for (size_t i = 0; i < 5u; i++) {
      const uint8_t *frame = mock.tx[first_bundle_frame + i];
      assert(util_read_be16(frame + 2u) == PROTO_MP && frame[7] == i);
      assert(util_read_be16(frame + 8u) == expected_protos[i] && frame[10] == expected_codes[i]);
    }
    ppp_session_clear_secrets(&session);
  }

  /* 4. Software compression On + VJ + full TX->RX Deflate+VJ dataplane round-trip, and failure on rejection. */
  {
    /* Protocol-Reject for CCP when sw_compression_mode == ON fails with PPP_NEGOTIATE_COMPRESSION_FAILED (-5). */
    static const uint8_t proto_rej_ccp[] = {0xff, 0x03, 0xc0, 0x21, 8, 1, 0, 10, 0x80, 0xfd, 1, 1, 0, 4};
    dp_mock_t mock_rej = {.frames = {proto_rej_ccp}, .lens = {sizeof(proto_rej_ccp)}, .count = 1};
    ppp_transport_t t = {.ctx = &mock_rej,
                         .send_frame = dp_mock_send,
                         .recv_frame = dp_mock_recv,
                         .sw_compression_mode = TUNNEL_PPP_POLICY_ON};
    ppp_session_t sess;
    memset(&sess, 0, sizeof(sess));
    assert(ppp_ipcp_negotiate_transport(&t, &sess) == PPP_NEGOTIATE_COMPRESSION_FAILED);
    ppp_session_clear_secrets(&sess);

    /* Full negotiation of Deflate (26) + IPCP VJ (2) and dataplane round-trip. */
    static const uint8_t ccp_cr_deflate[] = {0xff, 0x03, 0x80, 0xfd, 1, 1, 0, 8, PPP_COMP_OPT_DEFLATE, 4, 0x78, 0x00};
    static const uint8_t ccp_ack_deflate[] = {0xff, 0x03, 0x80, 0xfd, 2, 1, 0, 8, PPP_COMP_OPT_DEFLATE, 4, 0x78, 0x00};
    static const uint8_t ipcp_cr_vj[] = {
        0xff, 0x03, 0x80, 0x21, 1, 1, 0, 16, IPCP_OPT_VJ_COMP, 6, 0x00, 0x2d, 15, 1, 3, 6, 172, 16, 0, 1};
    static const uint8_t ipcp_ack_vj[] = {
        0xff, 0x03, 0x80, 0x21, 2, 1, 0, 16, IPCP_OPT_VJ_COMP, 6, 0x00, 0x2d, 15, 1, 3, 6, 10, 0, 0, 2};
    dp_mock_t mock_ok = {.frames = {ccp_cr_deflate, ccp_ack_deflate, ipcp_cr_vj, ipcp_ack_vj},
                         .lens = {sizeof(ccp_cr_deflate), sizeof(ccp_ack_deflate), sizeof(ipcp_cr_vj),
                                  sizeof(ipcp_ack_vj)},
                         .count = 4};
    t.ctx = &mock_ok;
    memset(&sess, 0, sizeof(sess));
    sess.link_mtu = 1450u;
    sess.peer_mru = 1450u;
    assert(ppp_ipcp_negotiate_transport(&t, &sess) == 0);
    assert(sess.ccp_algo == PPP_COMP_ALGO_DEFLATE && sess.ccp_rx_algo == PPP_COMP_ALGO_DEFLATE);
    assert(sess.vj.tx_enabled == 1 && sess.vj.rx_enabled == 1);

    /* TX on sess -> RX on peer_sess verifying VJ 0x002f/0x002d + Deflate 0x00fd recovery! */
    ppp_session_t peer_sess;
    memset(&peer_sess, 0, sizeof(peer_sess));
    assert(ppp_comp_init(&peer_sess.comp, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);
    peer_sess.ccp_algo = PPP_COMP_ALGO_DEFLATE;
    peer_sess.ccp_rx_algo = PPP_COMP_ALGO_DEFLATE;
    assert(ppp_vj_init(&peer_sess.vj, 0, 15u, 1, 1, 15u, 1) == 0);

    audit_ep_ctx_t ep_ctx = {0};
    packet_endpoint_t ep = {.ctx = &ep_ctx, .write_packet = audit_ep_write, .name = "audit"};
    for (int p = 0; p < 3; p++) {
      uint8_t ip_pkt[240];
      size_t ip_len = make_test_tcp_ipv4(ip_pkt, (uint16_t)(10 + p), (uint32_t)(1000 + p * 120), 180u);
      mock_ok.tx_count = 0u;
      assert(ppp_encapsulate_and_send_over_transport(&t, &sess, ip_pkt, ip_len) == 0);
      assert(mock_ok.tx_count == 1u);
      assert(ppp_dispatch_ppp_frame_over_transport(NULL, &peer_sess, mock_ok.tx[0], mock_ok.tx_lens[0], &ep) == 0);
      assert(ep_ctx.write_count == (size_t)(p + 1));
      assert(ep_ctx.last_len == ip_len && memcmp(ep_ctx.last, ip_pkt, ip_len) == 0);
    }
    ppp_session_clear_secrets(&sess);
    ppp_session_clear_secrets(&peer_sess);
  }

  /* 5. Combined MPPC+MPPE on PPTP with sw_compression_mode == ON vs Off. */
  {
    static const uint8_t nak_no_mppc[] = {0xff, 0x03, 0x80, 0xfd, 3, 1, 0, 10, 18, 6, 0x01, 0x00, 0x00, 0x40};
    dp_mock_t mock_strip = {.frames = {nak_no_mppc}, .lens = {sizeof(nak_no_mppc)}, .count = 1};
    ppp_transport_t t = {.ctx = &mock_strip,
                         .send_frame = dp_mock_send,
                         .recv_frame = dp_mock_recv,
                         .enable_mppe = 1,
                         .mppe_mode = TUNNEL_MPPE_ON,
                         .sw_compression_mode = TUNNEL_PPP_POLICY_ON};
    ppp_session_t sess;
    memset(&sess, 0, sizeof(sess));
    sess.mppe_keys_ready = 1;
    memset(sess.mschapv2_hash_hash, 0x11, 16);
    memset(sess.mschapv2_nt_response, 0x22, 24);
    assert(ppp_ipcp_negotiate_transport(&t, &sess) == PPP_NEGOTIATE_COMPRESSION_FAILED);
    ppp_session_clear_secrets(&sess);

    static const uint8_t ccp_cr_both[] = {0xff, 0x03, 0x80, 0xfd, 1, 1, 0, 10, 18, 6, 0x01, 0x00, 0x00, 0x41};
    static const uint8_t ccp_ack_both[] = {0xff, 0x03, 0x80, 0xfd, 2, 1, 0, 10, 18, 6, 0x01, 0x00, 0x00, 0x41};
    static const uint8_t ipcp_cr[] = {0xff, 0x03, 0x80, 0x21, 1, 1, 0, 10, 3, 6, 172, 16, 0, 1};
    static const uint8_t ipcp_ack[] = {0xff, 0x03, 0x80, 0x21, 2, 1, 0, 10, 3, 6, 10, 0, 0, 2};
    dp_mock_t mock_both = {.frames = {ccp_cr_both, ccp_ack_both, ipcp_cr, ipcp_ack},
                           .lens = {sizeof(ccp_cr_both), sizeof(ccp_ack_both), sizeof(ipcp_cr), sizeof(ipcp_ack)},
                           .count = 4};
    t.ctx = &mock_both;
    memset(&sess, 0, sizeof(sess));
    sess.mppe_keys_ready = 1;
    memset(sess.mschapv2_hash_hash, 0x11, 16);
    memset(sess.mschapv2_nt_response, 0x22, 24);
    assert(ppp_ipcp_negotiate_transport(&t, &sess) == 0);
    assert(sess.mppe.enabled == 1 && sess.mppe_tx_mppc == 1 && sess.mppe_rx_mppc == 1 &&
           sess.ccp_algo == PPP_COMP_ALGO_MPPC);
    ppp_session_clear_secrets(&sess);

    /* sw_compression_mode == OFF rejects peer IPCP VJ Option 2 and Deflate CCP CR. */
    static const uint8_t ipcp_peer_vj[] = {0xff, 0x03, 0x80, 0x21, 1, 5, 0, 10, IPCP_OPT_VJ_COMP, 6, 0, 0x2d, 15, 1};
    static const uint8_t ccp_defl[] = {0xff, 0x03, 0x80, 0xfd, 1, 6, 0, 8, PPP_COMP_OPT_DEFLATE, 4, 0x78, 0};
    static const uint8_t ipcp_plain_cr[] = {0xff, 0x03, 0x80, 0x21, 1, 7, 0, 10, 3, 6, 172, 16, 0, 1};
    dp_mock_t mock_off = {.frames = {ipcp_peer_vj, ccp_defl, ipcp_plain_cr, ipcp_ack},
                          .lens = {sizeof(ipcp_peer_vj), sizeof(ccp_defl), sizeof(ipcp_plain_cr), sizeof(ipcp_ack)},
                          .count = 4};
    t.ctx = &mock_off;
    t.enable_mppe = 0;
    t.sw_compression_mode = TUNNEL_PPP_POLICY_OFF;
    memset(&sess, 0, sizeof(sess));
    assert(ppp_ipcp_negotiate_transport(&t, &sess) == 0);
    assert(sess.vj.tx_enabled == 0 && sess.vj.rx_enabled == 0 && sess.ccp_algo == PPP_COMP_ALGO_NONE);
    assert(mock_off.tx[1][4] == 4u && util_read_be16(mock_off.tx[1] + 2u) == PROTO_IPCP); /* IPCP Reject VJ */
    assert(mock_off.tx[2][4] == 4u && util_read_be16(mock_off.tx[2] + 2u) == PROTO_CCP);  /* CCP Reject Deflate */
    ppp_session_clear_secrets(&sess);
  }

  /* 6. Standalone MPPC over L2TP/RRAS (allow_mppe=0, sw_comp=auto): proposes RFC 2118 0x00000001 only. */
  {
    static const uint8_t rras_ccp_cr[] = {0xff, 0x03, 0x80, 0xfd, 1, 1, 0, 10, 18, 6, 0x00, 0x00, 0x00, 0x01};
    static const uint8_t rras_ccp_rej[] = {0xff, 0x03, 0x80, 0xfd, 4, 1, 0, 8, 26, 4, 0x78, 0};
    static const uint8_t rras_ccp_ack[] = {0xff, 0x03, 0x80, 0xfd, 2, 2, 0, 10, 18, 6, 0x00, 0x00, 0x00, 0x01};
    static const uint8_t rras_ipcp_cr[] = {0xff, 0x03, 0x80, 0x21, 1, 5, 0, 10, 3, 6, 192, 168, 0, 201};
    static const uint8_t rras_ipcp_rej[] = {0xff, 0x03, 0x80, 0x21, 4, 1, 0, 10, 2, 6, 0x00, 0x2d, 15, 1};
    static const uint8_t rras_ipcp_ack[] = {0xff, 0x03, 0x80, 0x21, 2, 2, 0, 10, 3, 6, 192, 168, 0, 207};
    dp_mock_t mock_rras = {
        .frames = {rras_ccp_cr, rras_ipcp_cr, rras_ccp_rej, rras_ipcp_rej, rras_ccp_ack, rras_ipcp_ack},
        .lens = {sizeof(rras_ccp_cr), sizeof(rras_ipcp_cr), sizeof(rras_ccp_rej), sizeof(rras_ipcp_rej),
                 sizeof(rras_ccp_ack), sizeof(rras_ipcp_ack)},
        .count = 6};
    ppp_transport_t t = {.ctx = &mock_rras,
                         .send_frame = dp_mock_send,
                         .recv_frame = dp_mock_recv,
                         .enable_mppe = 0,
                         .sw_compression_mode = TUNNEL_PPP_POLICY_AUTO,
                         .disable_ipv6 = 1};
    ppp_session_t sess;
    memset(&sess, 0, sizeof(sess));
    sess.link_mtu = 1450u;
    sess.peer_mru = 1400u;
    assert(ppp_ipcp_negotiate_transport(&t, &sess) == 0);
    assert(sess.ccp_algo == PPP_COMP_ALGO_MPPC && sess.ccp_rx_algo == PPP_COMP_ALGO_MPPC);
    assert(sess.comp.stateful == 1 && sess.comp_rx_separate == 0);
    /* Verify client's retried CCP CR id=2 proposed exactly 0x00000001 (no stateless bit). */
    int found_cr2 = 0;
    for (size_t k = 0u; k < mock_rras.tx_count; k++) {
      if (mock_rras.tx_lens[k] == 14u && util_read_be16(mock_rras.tx[k] + 2u) == PROTO_CCP &&
          mock_rras.tx[k][4] == 1u && mock_rras.tx[k][5] == 2u) {
        assert(util_read_be32(mock_rras.tx[k] + 10u) == MPPE_BIT_MPPC);
        found_cr2 = 1;
      }
    }
    assert(found_cr2 == 1);

    /* Round-trip an incompressible IPv4 packet followed by a compressible one through stateful MPPC. */
    ppp_session_t peer_sess;
    memset(&peer_sess, 0, sizeof(peer_sess));
    peer_sess.have_ipv4 = 1;
    assert(ppp_comp_init(&peer_sess.comp, PPP_COMP_ALGO_MPPC, 1, 0u) == 0);
    peer_sess.ccp_algo = PPP_COMP_ALGO_MPPC;
    peer_sess.ccp_rx_algo = PPP_COMP_ALGO_MPPC;

    audit_ep_ctx_t ep_ctx = {0};
    packet_endpoint_t ep = {.ctx = &ep_ctx, .write_packet = audit_ep_write, .name = "audit"};
    uint8_t ip_rand[80];
    size_t ip_rand_len = make_test_tcp_ipv4(ip_rand, 1u, 0x13579bdfu, 40u);
    uint32_t rng = 0x2468ace1u;
    for (size_t i = 40u; i < ip_rand_len; i++) {
      rng ^= rng << 13u;
      rng ^= rng >> 17u;
      rng ^= rng << 5u;
      ip_rand[i] = (uint8_t)(rng & 0xffu);
    }
    mock_rras.tx_count = 0u;
    assert(ppp_encapsulate_and_send_over_transport(&t, &sess, ip_rand, ip_rand_len) == 0);
    assert(mock_rras.tx_count == 1u);
    assert(ppp_dispatch_ppp_frame_over_transport(NULL, &peer_sess, mock_rras.tx[0], mock_rras.tx_lens[0], &ep) == 0);
    assert(ep_ctx.write_count == 1u && ep_ctx.last_len == ip_rand_len);

    uint8_t ip_comp[240];
    size_t ip_comp_len = make_test_tcp_ipv4(ip_comp, 2u, 0x13579c07u, 180u);
    mock_rras.tx_count = 0u;
    assert(ppp_encapsulate_and_send_over_transport(&t, &sess, ip_comp, ip_comp_len) == 0);
    assert(mock_rras.tx_count == 1u);
    assert(ppp_dispatch_ppp_frame_over_transport(NULL, &peer_sess, mock_rras.tx[0], mock_rras.tx_lens[0], &ep) == 0);
    assert(ep_ctx.write_count == 2u && ep_ctx.last_len == ip_comp_len);

    ppp_session_clear_secrets(&sess);
    ppp_session_clear_secrets(&peer_sess);
  }
}

/* RFC 2759 section 9.2 known-answer vectors. */
static const uint8_t kat_auth_chal[16] = {0x5B, 0x5D, 0x7C, 0x7D, 0x7B, 0x3F, 0x2F, 0x3E,
                                          0x3C, 0x2C, 0x60, 0x21, 0x32, 0x26, 0x26, 0x28};
static const uint8_t kat_peer_chal[16] = {0x21, 0x40, 0x23, 0x24, 0x25, 0x5E, 0x26, 0x2A,
                                          0x28, 0x29, 0x5F, 0x2B, 0x3A, 0x33, 0x7C, 0x7E};
static const uint8_t kat_nt_response[24] = {0x82, 0x30, 0x9E, 0xCD, 0x8D, 0x70, 0x8B, 0x5E, 0xA0, 0x8F, 0xAA, 0x39,
                                            0x81, 0xCD, 0x83, 0x54, 0x42, 0x33, 0x11, 0x4A, 0x3D, 0x85, 0xD6, 0xDF};
static const uint8_t kat_hash_hash[16] = {0x41, 0xC0, 0x0C, 0x58, 0x4B, 0xD2, 0xD9, 0x1C,
                                          0x40, 0x17, 0xA2, 0xA1, 0x2F, 0xA5, 0x9F, 0x3F};

static int kat_verify_len(const char *msg, size_t len, const char *user) {
  return ppp_mschapv2_verify_authenticator_response(kat_hash_hash, kat_nt_response, kat_peer_chal, kat_auth_chal, user,
                                                    (const uint8_t *)msg, len);
}

static int kat_verify(const char *msg, const char *user) { return kat_verify_len(msg, strlen(msg), user); }

static void test_mschapv2_authenticator_response_kat(void) {
  uint8_t peer[16];
  uint8_t val49[49];
  uint8_t hh[16];
  memcpy(peer, kat_peer_chal, sizeof(peer));
  assert(ppp_mschapv2_response_value("User", "clientPass", kat_auth_chal, peer, val49) == 0);
  assert(memcmp(val49 + 24, kat_nt_response, 24) == 0);
  assert(ppp_mschapv2_nt_password_hash_hash("clientPass", hh) == 0 && memcmp(hh, kat_hash_hash, 16) == 0);

  assert(kat_verify("S=407A5589115FD0D6209F510FE9C04566932CDA56", "User") == 0);
  assert(kat_verify("S=407A5589115FD0D6209F510FE9C04566932CDA56 M=Welcome", "User") == 0);
  assert(kat_verify("S=407A5589115FD0D6209F510FE9C04566932CDA56\tM=Welcome", "User") == 0);
  assert(kat_verify_len("S=407A5589115FD0D6209F510FE9C04566932CDA56\0", 43u, "User") == 0);
  assert(kat_verify("S=407A5589115FD0D6209F510FE9C04566932CDA56", "DOMAIN\\User") == 0);
  assert(kat_verify("S=407a5589115fd0d6209f510fe9c04566932cda56", "User") == 0);

  assert(kat_verify("407A5589115FD0D6209F510FE9C04566932CDA56xx", "User") == -1);
  assert(kat_verify("M=Welcome", "User") == -1);
  assert(kat_verify("S=407A5589115FD0D6209F510FE9C04566932CDA5", "User") == -1);
  assert(kat_verify("S=407A5589115FD0D6209F510FE9C04566932CDA57", "User") == -1);
  assert(kat_verify("S=407A5589115FD0D6209F510FE9C04566932CDAG6", "User") == -1);
  assert(kat_verify("S=407A5589115FD0D6209F510FE9C04566932CDA56AB", "User") == -1);
  assert(kat_verify("s=407A5589115FD0D6209F510FE9C04566932CDA56", "User") == -1);
  assert(kat_verify("S=407A5589115FD0D6209F510FE9C04566932CDA56", "Other") == -1);
  assert(ppp_mschapv2_verify_authenticator_response(kat_hash_hash, kat_nt_response, kat_peer_chal, kat_auth_chal,
                                                    "User", NULL, 42u) == -1);
}

/* Scripted MS-CHAPv2 peer that derives S= from the Response we actually sent (random PeerChallenge). */
enum { MS_CHAL, MS_OK_VALID, MS_OK_VALID_M, MS_OK_FORGED, MS_OK_MISSING, MS_FAIL };
static const uint8_t ms_auth_chal[16] = {0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18,
                                         0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90};
static const char ms_user[] = "CORP\\alice";
static const char ms_pass[] = "s3cretPass";

typedef struct {
  int kind[8];
  uint8_t id[8];
  size_t count;
  size_t idx;
  uint8_t tx[512];
  size_t tx_len;
  size_t tx_count;
} ms_mock_t;

static int ms_mock_send(void *ctx, const uint8_t *ppp, size_t len) {
  ms_mock_t *m = (ms_mock_t *)ctx;
  if (len <= sizeof(m->tx)) {
    memcpy(m->tx, ppp, len);
    m->tx_len = len;
  }
  m->tx_count++;
  return 0;
}

/* Independent RFC 2759 section 8.7 GenerateAuthenticatorResponse for the test peer. */
static void ms_expected_auth_resp(const uint8_t val49[49], uint8_t out[20]) {
  uint8_t buf[128];
  uint8_t digest[20];
  uint8_t chal[20];
  assert(ppp_mschapv2_nt_password_hash_hash(ms_pass, buf) == 0);
  memcpy(buf + 16, val49 + 24, 24);
  memcpy(buf + 40, "Magic server to client signing constant", 39);
  assert(mbedtls_sha1_ret(buf, 79, digest) == 0);
  memcpy(buf, val49, 16);
  memcpy(buf + 16, ms_auth_chal, 16);
  memcpy(buf + 32, "alice", 5);
  assert(mbedtls_sha1_ret(buf, 37, chal) == 0);
  memcpy(buf, digest, 20);
  memcpy(buf + 20, chal, 8);
  memcpy(buf + 28, "Pad to make it do more than one iteration", 41);
  assert(mbedtls_sha1_ret(buf, 69, out) == 0);
}

static int ms_mock_recv(void *ctx, uint8_t *out, size_t cap, int timeout_ms) {
  (void)timeout_ms;
  ms_mock_t *m = (ms_mock_t *)ctx;
  if (m->idx >= m->count)
    return -1;
  int kind = m->kind[m->idx];
  uint8_t id = m->id[m->idx++];
  uint8_t f[128];
  size_t o = 0;
  f[o++] = 0xff;
  f[o++] = 0x03;
  f[o++] = 0xc2;
  f[o++] = 0x23;
  f[o++] = kind == MS_CHAL ? 1 : (kind == MS_FAIL ? 4 : 3);
  f[o++] = id;
  o += 2;
  if (kind == MS_CHAL) {
    f[o++] = 16;
    memcpy(f + o, ms_auth_chal, 16);
    o += 16;
    memcpy(f + o, "srv", 3);
    o += 3;
  } else if (kind == MS_FAIL) {
    memcpy(f + o, "E=691 R=0 V=3", 13);
    o += 13;
  } else if (kind == MS_OK_MISSING) {
    memcpy(f + o, "M=Welcome", 9);
    o += 9;
  } else {
    static const char hex[] = "0123456789ABCDEF";
    uint8_t ar[20];
    assert(m->tx_len >= 9u + 49u && m->tx[4] == 2u);
    ms_expected_auth_resp(m->tx + 9, ar);
    if (kind == MS_OK_FORGED)
      ar[7] ^= 0x01u;
    f[o++] = 'S';
    f[o++] = '=';
    for (size_t i = 0; i < 20u; i++) {
      f[o++] = (uint8_t)hex[ar[i] >> 4];
      f[o++] = (uint8_t)hex[ar[i] & 0x0fu];
    }
    if (kind == MS_OK_VALID_M) {
      memcpy(f + o, " M=Welcome", 10);
      o += 10;
    }
  }
  util_write_be16(f + 6, (uint16_t)(o - 4u));
  assert(o <= cap);
  memcpy(out, f, o);
  return (int)o;
}

static int ms_run(ms_mock_t *m, int mppe, ppp_session_t *sess) {
  memset(sess, 0, sizeof(*sess));
  ppp_transport_t t = {.ctx = m, .send_frame = ms_mock_send, .recv_frame = ms_mock_recv};
  t.enable_mppe = mppe;
  t.mppe_mode = mppe ? 1 : TUNNEL_MPPE_OFF;
  failure[0] = failure[1] = failure[2] = 0;
  return ppp_auth_mschapv2_transport(&t, ms_user, ms_pass, sess);
}

static int all_zero(const uint8_t *p, size_t n) {
  uint8_t acc = 0;
  for (size_t i = 0; i < n; i++)
    acc |= p[i];
  return acc == 0;
}

static void test_mschapv2_mutual_auth_transport(void) {
  static ppp_session_t sess;
  uint8_t hh[16];
  /* shortcut: PeerChallenge comes from /dev/urandom, absent on native Windows hosts; skip there, runs on Linux CI. */
  uint8_t probe[1];
  if (urandom_bytes(probe, sizeof(probe)) != 0) {
    fprintf(stderr, "skip: MS-CHAPv2 transport tests need /dev/urandom\n");
    return;
  }
  assert(ppp_mschapv2_nt_password_hash_hash(ms_pass, hh) == 0);

  /* MPPE off: Success/Failure with a stale CHAP id are ignored; matching id with valid S= wins. */
  ms_mock_t ok = {.kind = {MS_CHAL, MS_OK_VALID, MS_FAIL, MS_OK_VALID_M}, .id = {9, 10, 10, 9}, .count = 4};
  assert(ms_run(&ok, 0, &sess) == 0);
  assert(ok.idx == 4u && ok.tx_count == 1u && ok.tx[5] == 9u && failure[0] == 0);
  assert(sess.mppe_keys_ready == 0 && all_zero(sess.mschapv2_hash_hash, 16) && all_zero(sess.mschapv2_nt_response, 24));

  /* Only a mismatched-id Success: keep polling and never authenticate. */
  ms_mock_t stale = {.kind = {MS_CHAL, MS_OK_VALID}, .id = {9, 8}, .count = 2};
  assert(ms_run(&stale, 0, &sess) == -1);

  static const int bad_kinds[2] = {MS_OK_FORGED, MS_OK_MISSING};
  for (int mppe = 0; mppe <= 1; mppe++) {
    for (size_t k = 0; k < 2u; k++) {
      ms_mock_t bad = {.kind = {MS_CHAL, bad_kinds[k], MS_OK_VALID}, .id = {9, 9, 9}, .count = 3};
      assert(ms_run(&bad, mppe, &sess) == -1);
      assert(bad.idx == 2u && failure[0] == 4 && failure[1] == 4);
      assert(sess.mppe_keys_ready == 0);
      assert(all_zero(sess.mschapv2_hash_hash, 16) && all_zero(sess.mschapv2_nt_response, 24));
    }
  }

  /* MPPE on: key material is published only after S= verifies. */
  ms_mock_t mppe_ok = {.kind = {MS_CHAL, MS_OK_VALID}, .id = {9, 9}, .count = 2};
  assert(ms_run(&mppe_ok, 1, &sess) == 0);
  assert(sess.mppe_keys_ready == 1);
  assert(memcmp(sess.mschapv2_hash_hash, hh, 16) == 0);
  assert(memcmp(sess.mschapv2_nt_response, mppe_ok.tx + 9 + 24, 24) == 0);
}

int main(void) {
  test_mschapv2_authenticator_response_kat();
  test_mschapv2_mutual_auth_transport();
  uint8_t packet[256];
  int mru = 1, accm = 1, auth = 0, removed_accm, removed_auth;
  const uint8_t reject[] = {4, 1, 0, 8, 1, 4, 5, 120};
  ppp_lcp_apply_conf_reject(reject, sizeof(reject), &accm, &auth, &removed_accm, &removed_auth, &mru);
  assert(mru == 0 && accm == 1 && auth == 0);
  int n = ppp_lcp_build_cr(packet, sizeof(packet), 1, PPP_AUTH_MSCHAPV2, 1400, 1, 0, 0, mru);
  assert(n == 8 && util_read_be16(packet + 6) == 4);
  /* pppd with plain `auth`: MRU 1410, ACCM, auth EAP, magic. EAP must be Nak'd with MS-CHAPv2, never acked. */
  const uint8_t eap_cr[] = {0xff, 0x03, 0xc0, 0x21, 1, 1, 0,    24,   1, 4, 0x05, 0x82, 2,    6,
                            0,    0,    0,    0,    3, 4, 0xc2, 0x27, 5, 6, 0x56, 0xef, 0x1e, 0x20};
  ppp_auth_kind_t peer_auth = PPP_AUTH_PAP;
  assert(lcp_parse_peer_auth_for_policy(eap_cr + 4, sizeof(eap_cr) - 4, -1, &peer_auth, NULL) == -1 &&
         peer_auth == PPP_AUTH_PAP);
  assert(lcp_build_reject_for_policy(eap_cr, 2, eap_cr + 2, sizeof(eap_cr) - 2, TUNNEL_PPP_POLICY_AUTO,
                                     TUNNEL_PPP_POLICY_AUTO, packet, sizeof(packet)) == 0);
  n = lcp_build_nak_for_disallowed_auth(eap_cr, 2, eap_cr + 2, sizeof(eap_cr) - 2, -1, packet, sizeof(packet));
  const uint8_t eap_nak[] = {0xff, 0x03, 0xc0, 0x21, 3, 1, 0, 9, 3, 5, 0xc2, 0x23, 0x81};
  assert(n == (int)sizeof(eap_nak) && memcmp(packet, eap_nak, sizeof(eap_nak)) == 0);
  /* MS-CHAPv1 (algorithm 0x80) is not implemented either. */
  uint8_t chap_cr[] = {0xc0, 0x21, 1, 2, 0, 9, 3, 5, 0xc2, 0x23, 0x80};
  assert(lcp_parse_peer_auth_for_policy(chap_cr + 2, sizeof(chap_cr) - 2, -1, &peer_auth, NULL) == -1);
  assert(lcp_build_nak_for_disallowed_auth(chap_cr, 0, chap_cr, sizeof(chap_cr), -1, packet, sizeof(packet)) == 11);
  assert(packet[2] == 3 && packet[3] == 2 && packet[10] == 0x81);
  /* Supported protocols are acked and adopted. */
  chap_cr[10] = 0x81;
  assert(lcp_build_nak_for_disallowed_auth(chap_cr, 0, chap_cr, sizeof(chap_cr), -1, packet, sizeof(packet)) == 0);
  assert(lcp_parse_peer_auth_for_policy(chap_cr + 2, sizeof(chap_cr) - 2, -1, &peer_auth, NULL) == 0 &&
         peer_auth == PPP_AUTH_MSCHAPV2);
  chap_cr[10] = 0x05;
  assert(lcp_build_nak_for_disallowed_auth(chap_cr, 0, chap_cr, sizeof(chap_cr), -1, packet, sizeof(packet)) == 0);
  assert(lcp_parse_peer_auth_for_policy(chap_cr + 2, sizeof(chap_cr) - 2, -1, &peer_auth, NULL) == 0 &&
         peer_auth == PPP_AUTH_CHAP_MD5);
  const uint8_t pap_cr[] = {0xc0, 0x21, 1, 3, 0, 8, 3, 4, 0xc0, 0x23};
  assert(lcp_build_nak_for_disallowed_auth(pap_cr, 0, pap_cr, sizeof(pap_cr), -1, packet, sizeof(packet)) == 0);
  assert(lcp_parse_peer_auth_for_policy(pap_cr + 2, sizeof(pap_cr) - 2, -1, &peer_auth, NULL) == 0 &&
         peer_auth == PPP_AUTH_PAP);
  uint8_t challenge[23] = {0xc2, 0x23, 1, 7, 0, 21, 16};
  assert(chap_challenge_valid(challenge, sizeof(challenge), 1));
  assert(chap_challenge_valid(challenge, sizeof(challenge), 0));
  assert(!chap_challenge_valid(challenge, sizeof(challenge) - 1, 1));
  assert(chap_repeated_challenge(challenge, sizeof(challenge), 7));
  assert(!chap_repeated_challenge(challenge, sizeof(challenge), 8));
  assert(!chap_repeated_challenge(challenge, sizeof(challenge) - 1, 7));
  challenge[6] = 17;
  assert(!chap_challenge_valid(challenge, sizeof(challenge), 1));
  const uint8_t success[] = {0xc2, 0x23, 3, 1, 0, 4};
  assert(chap_result_code(success, sizeof(success)) == 3);
  assert(chap_result_code(success, sizeof(success) - 1) == 0);
  ppp_transport_t transport = {.send_frame = fake_send, .recv_frame = fake_recv};
  assert(ppp_auth_chap_md5_transport(&transport, "fixture", "fixture") == 0);
  assert(received == 4 && sent == 3);
  assert(response_ids[0] == 7 && response_ids[1] == 8 && response_ids[2] == 8);
  assert(memcmp(response_hashes[0], response_hashes[1], 16) != 0);
  assert(memcmp(response_hashes[1], response_hashes[2], 16) == 0);
  received = sent = 0;
  test_mode = 1;
  assert(ppp_auth_chap_md5_transport(&transport, "fixture", "fixture") == -1);
  assert(failure[0] == 4 && failure[1] == 4);
  received = sent = 0;
  test_mode = 2;
  assert(ppp_auth_pap_transport(&transport, "fixture", "fixture") == -1);
  assert(failure[0] == 5 && failure[1] == 3);
  received = sent = 0;
  test_mode = 3;
  tunnel_set_failure(0, 0, 0);
  assert(ppp_auth_pap_transport(&transport, "fixture", "fixture") == -1);
  assert(received == 12 && failure[0] == 0);

  /* RFC 1994 CHAP-MD5 must support up to 255-byte usernames (matching RFC 1334 PAP). */
  char user255[256];
  memset(user255, 'a', 255);
  user255[255] = '\0';
  received = sent = 0;
  test_mode = 0;
  assert(ppp_auth_chap_md5_transport(&transport, user255, "fixture") == 0);

  /* RFC 2759 MS-CHAPv2 accepts 256 UTF-16LE chars and rejects > 256 UTF-16LE units. */
  char pw256[257];
  memset(pw256, 'p', 256);
  pw256[256] = '\0';
  char pw257[258];
  memset(pw257, 'p', 257);
  pw257[257] = '\0';
  uint8_t chal[16] = {1};
  uint8_t pchal[16] = {2};
  uint8_t val49[49];
  uint8_t hh[16];
  assert(ppp_mschapv2_response_value("user", pw256, chal, pchal, val49) == 0);
  assert(ppp_mschapv2_nt_password_hash_hash(pw256, hh) == 0);
  assert(ppp_mschapv2_response_value("user", pw257, chal, pchal, val49) == -1);
  assert(ppp_mschapv2_nt_password_hash_hash(pw257, hh) == -1);

  /* RFC 2759 UTF-8 to UTF-16LE: U+00E9 ("é") matches MD4(0xe9 0x00), and 129 U+1F600 (258 UTF-16 units) fail. */
  uint8_t hh_utf8[16];
  assert(ppp_mschapv2_nt_password_hash_hash("\xc3\xa9", hh_utf8) == 0);
  const uint8_t eacute_md4_md4[16] = {0x9d, 0x70, 0xf6, 0x6f, 0x42, 0xe8, 0x63, 0x62,
                                      0x7b, 0x82, 0x0c, 0x8f, 0xd8, 0x4d, 0x39, 0xf2};
  /* Compute reference dynamically using mbedtls_md4 on {0xe9, 0x00} instead of magic constant. */
  (void)eacute_md4_md4;
  uint8_t eacute_u16[2] = {0xe9, 0x00};
  uint8_t h1[16], h2[16];
  assert(mbedtls_md4_ret(eacute_u16, sizeof(eacute_u16), h1) == 0);
  assert(mbedtls_md4_ret(h1, sizeof(h1), h2) == 0);
  assert(memcmp(hh_utf8, h2, 16) == 0);

  char pw_emojis[129 * 4 + 1];
  for (int i = 0; i < 129; i++) {
    pw_emojis[i * 4 + 0] = (char)0xf0;
    pw_emojis[i * 4 + 1] = (char)0x9f;
    pw_emojis[i * 4 + 2] = (char)0x98;
    pw_emojis[i * 4 + 3] = (char)0x80;
  }
  pw_emojis[129 * 4] = '\0';
  assert(ppp_mschapv2_nt_password_hash_hash(pw_emojis, hh) == -1);

  /* Policy-aware LCP auth Nak & mismatch detection. */
  const uint8_t peer_pap_cr[] = {0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 8, 3, 4, 0xc0, 0x23};
  assert(lcp_build_nak_for_disallowed_auth(peer_pap_cr, 2, peer_pap_cr + 2, sizeof(peer_pap_cr) - 2,
                                           (int)PPP_AUTH_MSCHAPV2, packet, sizeof(packet)) == 13);
  assert(packet[4] == 3 && packet[8] == 3 && packet[12] == 0x81);
  assert(lcp_build_nak_for_disallowed_auth(peer_pap_cr, 2, peer_pap_cr + 2, sizeof(peer_pap_cr) - 2, (int)PPP_AUTH_PAP,
                                           packet, sizeof(packet)) == 0);

  const uint8_t peer_chap_cr[] = {0xff, 0x03, 0xc0, 0x21, 1, 2, 0, 9, 3, 5, 0xc2, 0x23, 0x05};
  assert(lcp_build_nak_for_disallowed_auth(peer_chap_cr, 2, peer_chap_cr + 2, sizeof(peer_chap_cr) - 2,
                                           (int)PPP_AUTH_PAP, packet, sizeof(packet)) == 12);
  assert(packet[4] == 3 && packet[8] == 3 && packet[10] == 0xc0 && packet[11] == 0x23);

  /* LCP mismatch returns PPP_NEGOTIATE_AUTH_MISMATCH when peer refuses pinned auth. */
  {
    static const uint8_t lcp_term[] = {0xff, 0x03, 0xc0, 0x21, 5, 1, 0, 4};
    audit_ppp_mock_t mock_mismatch = {
        .frames = {peer_pap_cr, lcp_term},
        .lens = {sizeof(peer_pap_cr), sizeof(lcp_term)},
        .count = 2,
    };
    ppp_transport_t t_mm = {
        .ctx = &mock_mismatch,
        .send_frame = audit_ppp_mock_send,
        .recv_frame = audit_ppp_mock_recv,
        .enable_mppe = 1,
        .auth_policy = TUNNEL_PPP_AUTH_CHAP_MD5,
        .mppe_mode = TUNNEL_MPPE_AUTO,
    };
    ppp_session_t sess_mm;
    memset(&sess_mm, 0, sizeof(sess_mm));
    sess_mm.link_mtu = 1450;
    ppp_auth_kind_t out_auth = PPP_AUTH_PAP;
    assert(ppp_lcp_negotiate_transport(&t_mm, &out_auth, &sess_mm) == PPP_NEGOTIATE_AUTH_MISMATCH);
  }

  /* MPPE On fails when peer sends LCP Protocol-Reject for CCP. */
  {
    static const uint8_t ipcp_peer_cr[] = {0xff, 0x03, 0x80, 0x21, 1, 1, 0, 10, 3, 6, 10, 0, 0, 1};
    static const uint8_t ipcp_ack[] = {0xff, 0x03, 0x80, 0x21, 2, 1, 0, 10, 3, 6, 10, 0, 0, 2};
    static const uint8_t ccp_proto_rej[] = {0xff, 0x03, 0xc0, 0x21, 8, 1, 0, 8, 0x80, 0xfd};
    audit_ppp_mock_t mock_on_rej = {
        .frames = {ipcp_peer_cr, ipcp_ack, ccp_proto_rej},
        .lens = {sizeof(ipcp_peer_cr), sizeof(ipcp_ack), sizeof(ccp_proto_rej)},
        .count = 3,
    };
    ppp_transport_t t_on = {
        .ctx = &mock_on_rej,
        .send_frame = audit_ppp_mock_send,
        .recv_frame = audit_ppp_mock_recv,
        .enable_mppe = 1,
        .auth_policy = TUNNEL_PPP_AUTH_AUTO,
        .mppe_mode = TUNNEL_MPPE_ON,
    };
    ppp_session_t sess_on;
    memset(&sess_on, 0, sizeof(sess_on));
    sess_on.mppe_keys_ready = 1;
    assert(ppp_ipcp_negotiate_transport(&t_on, &sess_on) == PPP_NEGOTIATE_MPPE_FAILED);

    /* Same frames with Protocol-Reject before IPCP Ack in MPPE Auto succeed in cleartext. */
    audit_ppp_mock_t mock_auto_rej = {
        .frames = {ipcp_peer_cr, ccp_proto_rej, ipcp_ack},
        .lens = {sizeof(ipcp_peer_cr), sizeof(ccp_proto_rej), sizeof(ipcp_ack)},
        .count = 3,
    };
    t_on.ctx = &mock_auto_rej;
    t_on.mppe_mode = TUNNEL_MPPE_AUTO;
    memset(&sess_on, 0, sizeof(sess_on));
    sess_on.mppe_keys_ready = 1;
    assert(ppp_ipcp_negotiate_transport(&t_on, &sess_on) == 0);
    assert(sess_on.mppe.enabled == 0);
  }

  /* MPPE Off rejects peer MPPE CR and fails with PPP_NEGOTIATE_MPPE_REQUIRED_BY_PEER when peer terminates. */
  {
    static const uint8_t peer_mppe_cr[] = {0xff, 0x03, 0x80, 0xfd, 1, 1, 0, 10, 18, 6, 1, 0, 0, 0x40};
    static const uint8_t lcp_term[] = {0xff, 0x03, 0xc0, 0x21, 5, 1, 0, 4};
    audit_ppp_mock_t mock_off_req = {
        .frames = {peer_mppe_cr, lcp_term},
        .lens = {sizeof(peer_mppe_cr), sizeof(lcp_term)},
        .count = 2,
    };
    ppp_transport_t t_off = {
        .ctx = &mock_off_req,
        .send_frame = audit_ppp_mock_send,
        .recv_frame = audit_ppp_mock_recv,
        .enable_mppe = 1,
        .auth_policy = TUNNEL_PPP_AUTH_AUTO,
        .mppe_mode = TUNNEL_MPPE_OFF,
    };
    ppp_session_t sess_off;
    memset(&sess_off, 0, sizeof(sess_off));
    assert(ppp_ipcp_negotiate_transport(&t_off, &sess_off) == PPP_NEGOTIATE_MPPE_REQUIRED_BY_PEER);

    /* Empty CCP CR in MPPE Off succeeds in cleartext. */
    static const uint8_t empty_ccp_cr[] = {0xff, 0x03, 0x80, 0xfd, 1, 1, 0, 4};
    static const uint8_t ipcp_peer_cr[] = {0xff, 0x03, 0x80, 0x21, 1, 1, 0, 10, 3, 6, 10, 0, 0, 1};
    static const uint8_t ipcp_ack[] = {0xff, 0x03, 0x80, 0x21, 2, 1, 0, 10, 3, 6, 10, 0, 0, 2};
    audit_ppp_mock_t mock_off_ok = {
        .frames = {empty_ccp_cr, ipcp_peer_cr, ipcp_ack},
        .lens = {sizeof(empty_ccp_cr), sizeof(ipcp_peer_cr), sizeof(ipcp_ack)},
        .count = 3,
    };
    t_off.ctx = &mock_off_ok;
    memset(&sess_off, 0, sizeof(sess_off));
    assert(ppp_ipcp_negotiate_transport(&t_off, &sess_off) == 0);
    assert(sess_off.mppe.enabled == 0);
  }

  /* RFC 1661 LCP MRU negotiation (auto vs manual cap, peer CR MRU, Configure-Nak, Configure-Reject). */
  {
    assert(ppp_sanitize_link_mtu(0) == 1450u);
    assert(ppp_sanitize_link_mtu(-1) == 1450u);
    assert(ppp_sanitize_link_mtu(1380) == 1380u);
    assert(ppp_sanitize_link_mtu(500) == 576u);
    assert(ppp_sanitize_link_mtu(1600) == 1500u);

    static const uint8_t peer_cr_mru_1400[] = {0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 12, 1, 4, 0x05, 0x78, 3, 4, 0xc0, 0x23};
    static const uint8_t peer_ack_id1[] = {0xff, 0x03, 0xc0, 0x21, 2, 1, 0, 4};
    static const uint8_t peer_ack_id2[] = {0xff, 0x03, 0xc0, 0x21, 2, 2, 0, 4};

    /* 1. Auto mode (tun_mtu=0 -> cap 1450): peer advertises MRU 1400 -> link_mtu=1400, tcp_mss=1360. */
    {
      mru_mock_t mock = {.frames = {peer_cr_mru_1400, peer_ack_id1},
                         .lens = {sizeof(peer_cr_mru_1400), sizeof(peer_ack_id1)},
                         .count = 2};
      ppp_transport_t t = {.ctx = &mock, .send_frame = mru_mock_send, .recv_frame = mru_mock_recv};
      ppp_session_t sess;
      memset(&sess, 0, sizeof(sess));
      sess.link_mtu = ppp_sanitize_link_mtu(0);
      ppp_auth_kind_t auth = PPP_AUTH_MSCHAPV2;
      assert(ppp_lcp_negotiate_transport(&t, &auth, &sess) == 0);
      assert(sess.link_mtu == 1400u);
      assert(sess.tcp_mss == 1360u);
    }

    /* 2. Auto mode: peer sends MRU-only Configure-Nak 1280 -> re-sends CR with MRU 1280, auth untouched. */
    {
      static const uint8_t peer_cr_chap[] = {0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 9, 3, 5, 0xc2, 0x23, 0x05};
      static const uint8_t nak_mru_1280[] = {0xff, 0x03, 0xc0, 0x21, 3, 1, 0, 8, 1, 4, 0x05, 0x00};
      mru_mock_t mock = {.frames = {peer_cr_chap, nak_mru_1280, peer_ack_id2},
                         .lens = {sizeof(peer_cr_chap), sizeof(nak_mru_1280), sizeof(peer_ack_id2)},
                         .count = 3};
      ppp_transport_t t = {.ctx = &mock, .send_frame = mru_mock_send, .recv_frame = mru_mock_recv};
      ppp_session_t sess;
      memset(&sess, 0, sizeof(sess));
      sess.link_mtu = ppp_sanitize_link_mtu(0);
      ppp_auth_kind_t auth = PPP_AUTH_MSCHAPV2;
      assert(ppp_lcp_negotiate_transport(&t, &auth, &sess) == 0);
      assert(auth == PPP_AUTH_CHAP_MD5);
      assert(sess.link_mtu == 1280u);
      assert(sess.tcp_mss == 1240u);
      /* Last TX packet is our re-sent CR id=2 with MRU 1280. */
      uint16_t resent_mru = 0;
      assert(mock.tx_count >= 3u);
      const uint8_t *last_tx = mock.tx[mock.tx_count - 1u];
      size_t last_len = mock.tx_lens[mock.tx_count - 1u];
      assert(last_len > 4u);
      assert(ppp_lcp_parse_mru(last_tx + 4u, last_len - 4u, &resent_mru) == 0);
      assert(resent_mru == 1280u);
    }

    /* 3. Auto mode: peer omits MRU -> falls back to 1280 for maximum compatibility. */
    {
      static const uint8_t peer_cr_no_mru[] = {0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 8, 3, 4, 0xc0, 0x23};
      mru_mock_t mock = {
          .frames = {peer_cr_no_mru, peer_ack_id1}, .lens = {sizeof(peer_cr_no_mru), sizeof(peer_ack_id1)}, .count = 2};
      ppp_transport_t t = {.ctx = &mock, .send_frame = mru_mock_send, .recv_frame = mru_mock_recv};
      ppp_session_t sess;
      memset(&sess, 0, sizeof(sess));
      sess.link_mtu = ppp_sanitize_link_mtu(0);
      ppp_auth_kind_t auth = PPP_AUTH_MSCHAPV2;
      assert(ppp_lcp_negotiate_transport(&t, &auth, &sess) == 0);
      assert(sess.link_mtu == 1280u);
    }

    /* 4. Auto mode: peer sends Configure-Nak with MRU 1500 + peer advertises MRU 1500 -> stays capped at 1450. */
    {
      static const uint8_t peer_cr_mru_1500[] = {0xff, 0x03, 0xc0, 0x21, 1, 1, 0,    12,
                                                 1,    4,    0x05, 0xdc, 3, 4, 0xc0, 0x23};
      static const uint8_t nak_mru_1500[] = {0xff, 0x03, 0xc0, 0x21, 3, 1, 0, 8, 1, 4, 0x05, 0xdc};
      mru_mock_t mock = {.frames = {peer_cr_mru_1500, nak_mru_1500, peer_ack_id2},
                         .lens = {sizeof(peer_cr_mru_1500), sizeof(nak_mru_1500), sizeof(peer_ack_id2)},
                         .count = 3};
      ppp_transport_t t = {.ctx = &mock, .send_frame = mru_mock_send, .recv_frame = mru_mock_recv};
      ppp_session_t sess;
      memset(&sess, 0, sizeof(sess));
      sess.link_mtu = ppp_sanitize_link_mtu(0);
      ppp_auth_kind_t auth = PPP_AUTH_MSCHAPV2;
      assert(ppp_lcp_negotiate_transport(&t, &auth, &sess) == 0);
      assert(sess.link_mtu == 1450u);
    }

    /* 5. Manual mode (1380): peer MRU 1450 -> 1380; peer MRU 1300 -> lowered to 1300. */
    {
      static const uint8_t peer_cr_mru_1450[] = {0xff, 0x03, 0xc0, 0x21, 1, 1, 0,    12,
                                                 1,    4,    0x05, 0xaa, 3, 4, 0xc0, 0x23};
      mru_mock_t mock_hi = {.frames = {peer_cr_mru_1450, peer_ack_id1},
                            .lens = {sizeof(peer_cr_mru_1450), sizeof(peer_ack_id1)},
                            .count = 2};
      ppp_transport_t t = {.ctx = &mock_hi, .send_frame = mru_mock_send, .recv_frame = mru_mock_recv};
      ppp_session_t sess;
      memset(&sess, 0, sizeof(sess));
      sess.link_mtu_manual = 1;
      sess.link_mtu = ppp_sanitize_link_mtu(1380);
      ppp_auth_kind_t auth = PPP_AUTH_MSCHAPV2;
      assert(ppp_lcp_negotiate_transport(&t, &auth, &sess) == 0);
      assert(sess.link_mtu == 1380u);

      static const uint8_t peer_cr_mru_1300[] = {0xff, 0x03, 0xc0, 0x21, 1, 1, 0,    12,
                                                 1,    4,    0x05, 0x14, 3, 4, 0xc0, 0x23};
      mru_mock_t mock_lo = {.frames = {peer_cr_mru_1300, peer_ack_id1},
                            .lens = {sizeof(peer_cr_mru_1300), sizeof(peer_ack_id1)},
                            .count = 2};
      t.ctx = &mock_lo;
      memset(&sess, 0, sizeof(sess));
      sess.link_mtu_manual = 1;
      sess.link_mtu = ppp_sanitize_link_mtu(1380);
      assert(ppp_lcp_negotiate_transport(&t, &auth, &sess) == 0);
      assert(sess.link_mtu == 1300u);
    }

    /* 6. Peer Configure-Rejects MRU option in auto mode -> falls back to min(1280, peer_mru, cap). */
    {
      static const uint8_t rej_mru[] = {0xff, 0x03, 0xc0, 0x21, 4, 1, 0, 8, 1, 4, 0x05, 0xaa};
      mru_mock_t mock = {.frames = {peer_cr_mru_1400, rej_mru, peer_ack_id2},
                         .lens = {sizeof(peer_cr_mru_1400), sizeof(rej_mru), sizeof(peer_ack_id2)},
                         .count = 3};
      ppp_transport_t t = {.ctx = &mock, .send_frame = mru_mock_send, .recv_frame = mru_mock_recv};
      ppp_session_t sess;
      memset(&sess, 0, sizeof(sess));
      sess.link_mtu = ppp_sanitize_link_mtu(0);
      ppp_auth_kind_t auth = PPP_AUTH_MSCHAPV2;
      assert(ppp_lcp_negotiate_transport(&t, &auth, &sess) == 0);
      assert(sess.link_mtu == 1280u);
    }

    /* 7. Simultaneous-open LCP does not immediately resend CR id=1 on peer's first CR id=1. */
    {
      mru_mock_t mock = {.frames = {peer_cr_mru_1400, peer_ack_id1},
                         .lens = {sizeof(peer_cr_mru_1400), sizeof(peer_ack_id1)},
                         .count = 2};
      ppp_transport_t t = {.ctx = &mock, .send_frame = mru_mock_send, .recv_frame = mru_mock_recv};
      ppp_session_t sess;
      memset(&sess, 0, sizeof(sess));
      sess.link_mtu = ppp_sanitize_link_mtu(0);
      ppp_auth_kind_t auth = PPP_AUTH_MSCHAPV2;
      assert(ppp_lcp_negotiate_transport(&t, &auth, &sess) == 0);
      assert(mock.tx_count == 2u);
      assert(mock.tx[0][4] == 1u && mock.tx[1][4] == 2u);
    }
  }

  /* Late LCP Configure-Reject during auth recovers cleanly by sending a fresh Configure-Request id=3. */
  {
    static const uint8_t peer_restart_cr[] = {0xff, 0x03, 0xc0, 0x21, 1, 2, 0, 8, 3, 4, 0xc0, 0x23};
    static const uint8_t stale_rej_id1[] = {0xff, 0x03, 0xc0, 0x21, 4, 1, 0, 10, 2, 6, 0, 0, 0, 0};
    static const uint8_t late_rej_accm[] = {0xff, 0x03, 0xc0, 0x21, 4, 2, 0, 10, 2, 6, 0, 0, 0, 0};
    static const uint8_t late_ack_id3[] = {0xff, 0x03, 0xc0, 0x21, 2, 3, 0, 4};
    static const uint8_t chap_chal[] = {0xff, 0x03, 0xc2, 0x23, 1, 7,  0,  21, 16, 1,  2,  3, 4,
                                        5,    6,    7,    8,    9, 10, 11, 12, 13, 14, 15, 16};
    static const uint8_t chap_ok[] = {0xff, 0x03, 0xc2, 0x23, 3, 7, 0, 4};
    mru_mock_t mock = {.frames = {peer_restart_cr, stale_rej_id1, late_rej_accm, late_ack_id3, chap_chal, chap_ok},
                       .lens = {sizeof(peer_restart_cr), sizeof(stale_rej_id1), sizeof(late_rej_accm),
                                sizeof(late_ack_id3), sizeof(chap_chal), sizeof(chap_ok)},
                       .count = 6};
    ppp_session_t sess;
    memset(&sess, 0, sizeof(sess));
    sess.lcp_opened = 1;
    sess.lcp_cr_id = 2u;
    sess.lcp_cr_opts.mru = 1450u;
    sess.lcp_cr_opts.include_address_control = 1;
    sess.lcp_cr_opts.include_mru = 1;
    sess.lcp_cr_opts.auth = PPP_AUTH_MSCHAPV2;
    ppp_transport_t t = {.ctx = &mock,
                         .send_frame = mru_mock_send,
                         .recv_frame = mru_mock_recv,
                         .session = &sess};
    assert(ppp_auth_chap_md5_transport(&t, "user", "pass") == 0);
    assert(mock.tx_count == 3u);
    assert(util_read_be16(mock.tx[0] + 2u) == PROTO_LCP && mock.tx[0][4] == 2u && mock.tx[0][5] == 2u);
    assert(util_read_be16(mock.tx[1] + 2u) == PROTO_LCP && mock.tx[1][4] == 1u && mock.tx[1][5] == 3u);
    assert(util_read_be16(mock.tx[2] + 2u) == PROTO_CHAP && mock.tx[2][4] == 2u && mock.tx[2][5] == 7u);
  }

  /* RFC 1994 section 4.3: CHAP-MD5 ignores Success/Failure whose identifier does not match the Response. */
  {
    static const uint8_t chal7[] = {0xff, 0x03, 0xc2, 0x23, 1, 7,  0,  21, 16, 1,  2,  3, 4,
                                    5,    6,    7,    8,    9, 10, 11, 12, 13, 14, 15, 16};
    static const uint8_t fail6[] = {0xff, 0x03, 0xc2, 0x23, 4, 6, 0, 4};
    static const uint8_t ok6[] = {0xff, 0x03, 0xc2, 0x23, 3, 6, 0, 4};
    static const uint8_t ok7[] = {0xff, 0x03, 0xc2, 0x23, 3, 7, 0, 4};
    mru_mock_t mock = {.frames = {chal7, fail6, ok6, ok7},
                       .lens = {sizeof(chal7), sizeof(fail6), sizeof(ok6), sizeof(ok7)},
                       .count = 4};
    ppp_transport_t t = {.ctx = &mock, .send_frame = mru_mock_send, .recv_frame = mru_mock_recv};
    failure[0] = 0;
    assert(ppp_auth_chap_md5_transport(&t, "user", "pass") == 0);
    assert(mock.idx == 4u && mock.tx_count == 1u && failure[0] == 0);
    mru_mock_t stale = {.frames = {chal7, ok6}, .lens = {sizeof(chal7), sizeof(ok6)}, .count = 2};
    t.ctx = &stale;
    assert(ppp_auth_chap_md5_transport(&t, "user", "pass") == -1);
  }

  /* IPCP must wait for peer Configure-Request even after our Configure-Request is ACKed first. */
  {
    static const uint8_t ipcp_ack_id1[] = {0xff, 0x03, 0x80, 0x21, 2, 1, 0, 10, 3, 6, 10, 0, 0, 2};
    static const uint8_t ipcp_peer_cr_9[] = {0xff, 0x03, 0x80, 0x21, 1, 9, 0, 10, 3, 6, 172, 16, 200, 5};
    mru_mock_t mock = {
        .frames = {ipcp_ack_id1, ipcp_peer_cr_9}, .lens = {sizeof(ipcp_ack_id1), sizeof(ipcp_peer_cr_9)}, .count = 2};
    ppp_transport_t t = {.ctx = &mock,
                         .send_frame = mru_mock_send,
                         .recv_frame = mru_mock_recv,
                         .sw_compression_mode = TUNNEL_PPP_POLICY_OFF};
    ppp_session_t sess;
    memset(&sess, 0, sizeof(sess));
    assert(ppp_ipcp_negotiate_transport(&t, &sess) == 0);
    assert(sess.have_ip == 1);
    assert(sess.peer_ip[0] == 172 && sess.peer_ip[1] == 16 && sess.peer_ip[2] == 200 && sess.peer_ip[3] == 5);
    assert(mock.tx_count == 2u);
    assert(util_read_be16(mock.tx[1] + 2u) == PROTO_IPCP && mock.tx[1][4] == 2u && mock.tx[1][5] == 9u);
  }

  /* Dataplane late IPCP Configure-Request (0x8021) is ACKed rather than dropped; outbound IPv6 is dropped cleanly. */
  {
    static const uint8_t late_ipcp_cr[] = {0xff, 0x03, 0x80, 0x21, 1, 12, 0, 10, 3, 6, 172, 16, 200, 5};
    mru_mock_t mock = {0};
    ppp_transport_t t = {.ctx = &mock, .send_frame = mru_mock_send, .recv_frame = mru_mock_recv};
    ppp_session_t sess;
    memset(&sess, 0, sizeof(sess));
    audit_ep_ctx_t ep_ctx = {0};
    packet_endpoint_t ep = {.ctx = &ep_ctx, .write_packet = audit_ep_write, .name = "audit"};
    assert(ppp_dispatch_ppp_frame_over_transport(&t, &sess, late_ipcp_cr, sizeof(late_ipcp_cr), &ep) == 0);
    assert(mock.tx_count == 1u);
    assert(util_read_be16(mock.tx[0] + 2u) == PROTO_IPCP && mock.tx[0][4] == 2u && mock.tx[0][5] == 12u);
    assert(ppp_dispatch_ppp_frame_over_transport(NULL, &sess, late_ipcp_cr, sizeof(late_ipcp_cr), &ep) == 0);

    /* IPv6 Router Solicitation header (version=6, payload_len=8) must be dropped without sending PPP 0x0021. */
    uint8_t ipv6_rs[48] = {0};
    ipv6_rs[0] = 0x60u;
    ipv6_rs[5] = 8u;
    ipv6_rs[6] = 58u;
    ipv6_rs[7] = 255u;
    mock.tx_count = 0u;
    assert(ppp_encapsulate_and_send_over_transport(&t, &sess, ipv6_rs, sizeof(ipv6_rs)) == 0);
    assert(mock.tx_count == 0u);
  }

  /* Cleartext PROTO_IP must be dropped while mppe.enabled == 1 and delivered when mppe.enabled == 0. */
  {
    audit_ep_ctx_t ep_ctx = {0};
    packet_endpoint_t ep = {.ctx = &ep_ctx, .write_packet = audit_ep_write, .name = "audit"};
    static const uint8_t cleartext_ip_frame[] = {
        0xff, 0x03, 0x00, 0x21, 0x45, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00,
        0x40, 0x11, 0x00, 0x00, 10,   0,    0,    1,    10,   0,    0,    2,
    };
    ppp_session_t sess;
    memset(&sess, 0, sizeof(sess));
    uint8_t hh_mppe[16] = {1};
    uint8_t ntr_mppe[24] = {2};
    assert(ppp_mppe_init_client(&sess.mppe, hh_mppe, ntr_mppe, 0) == 0);
    (void)ppp_dispatch_ppp_frame_over_transport(NULL, &sess, cleartext_ip_frame, sizeof(cleartext_ip_frame), &ep);
    assert(ep_ctx.write_count == 0u);
    ppp_mppe_zero(&sess.mppe);

    memset(&sess, 0, sizeof(sess));
    assert(ppp_dispatch_ppp_frame_over_transport(NULL, &sess, cleartext_ip_frame, sizeof(cleartext_ip_frame), &ep) ==
           0);
    assert(ep_ctx.write_count == 1u);

    /* Cleartext PROTO_IPV6 (0x0057) must also be dropped while mppe.enabled == 1 and delivered when disabled. */
    uint8_t cleartext_ip6_frame[4u + 48u] = {0};
    cleartext_ip6_frame[0] = 0xffu;
    cleartext_ip6_frame[1] = 0x03u;
    cleartext_ip6_frame[2] = 0x00u;
    cleartext_ip6_frame[3] = 0x57u;
    cleartext_ip6_frame[4] = 0x60u;
    cleartext_ip6_frame[9] = 8u; /* payload_len = 8 */
    cleartext_ip6_frame[10] = 17u; /* UDP */
    cleartext_ip6_frame[11] = 64u;
    cleartext_ip6_frame[12] = 0x20u;
    cleartext_ip6_frame[13] = 0x01u;
    cleartext_ip6_frame[28] = 0x20u;
    cleartext_ip6_frame[29] = 0x01u;

    ep_ctx.write_count = 0u;
    memset(&sess, 0, sizeof(sess));
    sess.have_ipv6 = 1;
    assert(ppp_mppe_init_client(&sess.mppe, hh_mppe, ntr_mppe, 0) == 0);
    (void)ppp_dispatch_ppp_frame_over_transport(NULL, &sess, cleartext_ip6_frame, sizeof(cleartext_ip6_frame), &ep);
    assert(ep_ctx.write_count == 0u);
    ppp_mppe_zero(&sess.mppe);

    memset(&sess, 0, sizeof(sess));
    sess.have_ipv6 = 1;
    assert(ppp_dispatch_ppp_frame_over_transport(NULL, &sess, cleartext_ip6_frame, sizeof(cleartext_ip6_frame), &ep) ==
           0);
    assert(ep_ctx.write_count == 1u);

    /* Link-local ICMPv6 RA refresh on 0x0057 must be absorbed cleanly without forwarding to TUN/gVisor. */
    uint8_t ra_refresh[4u + 56u] = {0};
    ra_refresh[0] = 0xffu;
    ra_refresh[1] = 0x03u;
    ra_refresh[2] = 0x00u;
    ra_refresh[3] = 0x57u;
    ra_refresh[4] = 0x60u;
    ra_refresh[9] = 16u;
    ra_refresh[10] = TF_IPPROTO_ICMPV6;
    ra_refresh[11] = 255u;
    ra_refresh[12] = 0xfeu;
    ra_refresh[13] = 0x80u;
    ra_refresh[28] = 0xffu;
    ra_refresh[29] = 0x02u;
    ra_refresh[43] = 1u;
    ra_refresh[44] = 134u; /* Router Advertisement */
    ep_ctx.write_count = 0u;
    assert(ppp_dispatch_ppp_frame_over_transport(NULL, &sess, ra_refresh, sizeof(ra_refresh), &ep) == 0);
    assert(ep_ctx.write_count == 0u);

    /* Outbound IPv6 must bypass VJ compression and emit PROTO_IPV6 (0x0057). */
    mru_mock_t mock6 = {0};
    ppp_transport_t t6 = {.ctx = &mock6, .send_frame = mru_mock_send, .recv_frame = mru_mock_recv};
    memset(&sess, 0, sizeof(sess));
    sess.have_ipv4 = 1;
    sess.have_ipv6 = 1;
    sess.link_mtu = 1400u;
    assert(ppp_vj_init(&sess.vj, 1, 15u, 1, 1, 15u, 1) == 0);
    assert(ppp_encapsulate_and_send_over_transport(&t6, &sess, cleartext_ip6_frame + 4u, 48u) == 0);
    assert(mock6.tx_count == 1u && mock6.tx_lens[0] >= 52u);
    assert(util_read_be16(mock6.tx[0] + 2u) == PROTO_IPV6);

    /* IPV6CP peer CR: Option 2 rejected (Conf-Rej), IID collision rejected with Conf-Nak. */
    mock6.tx_count = 0u;
    uint8_t local_iid[8] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
    uint8_t cr_opt2[20] = {0xff, 0x03, 0x80, 0x57, 1, 9, 0, 16, 1, 10, 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 2, 2};
    int seen = 0, inc_ac = 1;
    assert(ppp_ipv6cp_reply_peer_cr(&t6, &sess, cr_opt2, sizeof(cr_opt2), cr_opt2 + 2u, sizeof(cr_opt2) - 2u, &seen,
                                    &inc_ac, local_iid) == 1);
    assert(mock6.tx_count == 1u && mock6.tx[0][4] == 4u); /* Configure-Reject */

    mock6.tx_count = 0u;
    uint8_t cr_collide[18] = {0xff, 0x03, 0x80, 0x57, 1, 10, 0, 14, 1, 10, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
    assert(ppp_ipv6cp_reply_peer_cr(&t6, &sess, cr_collide, sizeof(cr_collide), cr_collide + 2u,
                                    sizeof(cr_collide) - 2u, &seen, &inc_ac, local_iid) == 1);
    assert(mock6.tx_count == 1u && mock6.tx[0][4] == 3u); /* Configure-Nak */

    /* MTU < 1280 gate: if IPCP is rejected with link_mtu < 1280 and IPv6 enabled, return PPP_NEGOTIATE_IPV6_MTU_TOO_SMALL. */
    mru_mock_t mock_mtu = {0};
    static const uint8_t lcp_rej_ipcp[] = {0xff, 0x03, 0xc0, 0x21, 8, 1, 0, 8, 0x80, 0x21, 0x01, 0x01};
    mock_mtu.frames[0] = lcp_rej_ipcp;
    mock_mtu.lens[0] = sizeof(lcp_rej_ipcp);
    mock_mtu.count = 1u;
    ppp_transport_t t_mtu = {
        .ctx = &mock_mtu, .send_frame = mru_mock_send, .recv_frame = mru_mock_recv, .disable_ipv6 = 0};
    memset(&sess, 0, sizeof(sess));
    sess.link_mtu = 1200u;
    sess.disable_ipv6 = 0;
    assert(ppp_ipcp_negotiate_transport(&t_mtu, &sess) == PPP_NEGOTIATE_IPV6_MTU_TOO_SMALL);

    /* LCP Protocol-Reject for IPV6CP (0x8057) cleanly falls back to IPv4-only. */
    mru_mock_t mock_v4only = {0};
    static const uint8_t lcp_rej_v6[] = {0xff, 0x03, 0xc0, 0x21, 8, 2, 0, 8, 0x80, 0x57, 0x01, 0x01};
    static const uint8_t peer_ipcp_cr[] = {0xff, 0x03, 0x80, 0x21, 1, 1, 0, 10, 3, 6, 10, 0, 0, 1};
    static const uint8_t peer_ipcp_ack[] = {0xff, 0x03, 0x80, 0x21, 2, 1, 0, 10, 3, 6, 10, 0, 0, 2};
    mock_v4only.frames[0] = lcp_rej_v6;
    mock_v4only.lens[0] = sizeof(lcp_rej_v6);
    mock_v4only.frames[1] = peer_ipcp_cr;
    mock_v4only.lens[1] = sizeof(peer_ipcp_cr);
    mock_v4only.frames[2] = peer_ipcp_ack;
    mock_v4only.lens[2] = sizeof(peer_ipcp_ack);
    mock_v4only.count = 3u;
    ppp_transport_t t_v4only = {
        .ctx = &mock_v4only, .send_frame = mru_mock_send, .recv_frame = mru_mock_recv, .disable_ipv6 = 0};
    memset(&sess, 0, sizeof(sess));
    sess.link_mtu = 1400u;
    assert(ppp_ipcp_negotiate_transport(&t_v4only, &sess) == 0);
    assert(sess.have_ipv4 == 1 && sess.have_ipv6 == 0);

    /* Multilink bundle MRRU < 1280 also triggers PPP_NEGOTIATE_IPV6_MTU_TOO_SMALL when IPCP rejected. */
    mock_mtu.idx = 0u;
    mock_mtu.tx_count = 0u;
    memset(&sess, 0, sizeof(sess));
    sess.link_mtu = 1400u;
    sess.mp.tx_enabled = 1;
    sess.mp.tx_mrru = 1200u;
    assert(ppp_ipcp_negotiate_transport(&t_mtu, &sess) == PPP_NEGOTIATE_IPV6_MTU_TOO_SMALL);

    /* Autoconfig IO send_ipv6 must normalize positive send_frame byte count to 0 and preserve -1 errors. */
    mru_mock_t mock_ac = {0};
    ppp_transport_t t_ac_ok = {.ctx = &mock_ac, .send_frame = mru_mock_send_bytes, .recv_frame = mru_mock_recv};
    ppp_transport_t t_ac_err = {.ctx = &mock_ac, .send_frame = mru_mock_send_err, .recv_frame = mru_mock_recv};
    memset(&sess, 0, sizeof(sess));
    sess.have_ipv6 = 1;
    sess.link_mtu = 1400u;
    ppp_v6_autoconfig_ctx_t ac_ok = {.transport = &t_ac_ok, .ppp = &sess};
    ppp_v6_autoconfig_ctx_t ac_err = {.transport = &t_ac_err, .ppp = &sess};
    assert(ppp_v6_ac_send_ipv6(&ac_ok, cleartext_ip6_frame + 4u, 48u) == 0);
    assert(mock_ac.tx_count == 1u);
    assert(ppp_v6_ac_send_ipv6(&ac_err, cleartext_ip6_frame + 4u, 48u) == -1);

    /* Autoconfig RX must handle CCP Reset-Request/Reset-Ack and decompress resynced Deflate frames. */
    uint8_t plain_ra[90];
    memset(plain_ra, 0, sizeof(plain_ra));
    util_write_be16(plain_ra, PROTO_IPV6);
    uint8_t *ip6 = plain_ra + 2u;
    ip6[0] = 0x60u;
    util_write_be16(ip6 + 4u, 48u);
    ip6[6] = TF_IPPROTO_ICMPV6;
    ip6[7] = 255u;
    ip6[8] = 0xfeu;
    ip6[9] = 0x80u;
    ip6[23] = 1u;
    ip6[24] = 0xffu;
    ip6[25] = 0x02u;
    ip6[39] = 1u;
    ip6[40] = 134u;
    ip6[44] = 64u;
    util_write_be16(ip6 + 46u, 1800u);
    ip6[56] = 3u;
    ip6[57] = 4u;
    ip6[58] = 64u;
    ip6[59] = 0xc0u;
    util_write_be32(ip6 + 60u, 86400u);
    util_write_be32(ip6 + 64u, 14400u);
    ip6[72] = 0x20u;
    ip6[73] = 0x01u;
    ip6[74] = 0x0du;
    ip6[75] = 0xb8u;
    util_write_be16(ip6 + 42u, tf_ipv6_l4_checksum(ip6 + 8u, ip6 + 24u, TF_IPPROTO_ICMPV6, ip6 + 40u, 48u));

    ppp_comp_state_t peer_tx;
    memset(&peer_tx, 0, sizeof(peer_tx));
    assert(ppp_comp_init(&peer_tx, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);
    uint8_t f_lost[160], f_seq0[160], scratch_drop[160];
    int compressed = 0;
    /* Skip beyond PPP_COMP_OOO_WINDOW so peer gap triggers an immediate CCP Reset-Request before Reset-Ack. */
    for (size_t d = 0u; d <= PPP_COMP_OOO_WINDOW; d++) {
      assert(ppp_comp_compress(&peer_tx, plain_ra, sizeof(plain_ra), scratch_drop + 4u, sizeof(scratch_drop) - 4u,
                               &compressed) > 0 &&
             compressed == 1);
    }
    f_lost[0] = 0xffu;
    f_lost[1] = 0x03u;
    util_write_be16(f_lost + 2u, PROTO_MPPE_DATA);
    int clen1 = ppp_comp_compress(&peer_tx, plain_ra, sizeof(plain_ra), f_lost + 4u, sizeof(f_lost) - 4u, &compressed);
    assert(clen1 > 0 && compressed == 1);

    ppp_comp_note_tx_reset(&peer_tx);
    f_seq0[0] = 0xffu;
    f_seq0[1] = 0x03u;
    util_write_be16(f_seq0 + 2u, PROTO_MPPE_DATA);
    int clen0 = ppp_comp_compress(&peer_tx, plain_ra, sizeof(plain_ra), f_seq0 + 4u, sizeof(f_seq0) - 4u, &compressed);
    assert(clen0 > 0 && compressed == 1);
    ppp_comp_free(&peer_tx);

    static const uint8_t ccp_reset_ack[] = {0xffu, 0x03u, 0x80u, 0xfdu, CCP_CODE_RESET_ACK, 2u, 0u, 4u};
    dp_mock_t mock_reset = {
        .frames = {f_lost, ccp_reset_ack, f_seq0},
        .lens = {4u + (size_t)clen1, sizeof(ccp_reset_ack), 4u + (size_t)clen0},
        .count = 3u,
    };
    ppp_transport_t t_reset = {.ctx = &mock_reset, .send_frame = dp_mock_send, .recv_frame = dp_mock_recv};
    memset(&sess, 0, sizeof(sess));
    assert(ppp_comp_init(&sess.comp, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);
    sess.ccp_algo = PPP_COMP_ALGO_DEFLATE;
    sess.ccp_rx_algo = PPP_COMP_ALGO_DEFLATE;
    sess.have_ipv6 = 1;
    sess.link_mtu = 1360u;
    ppp_v6_autoconfig_ctx_t ac_reset = {.transport = &t_reset, .ppp = &sess};
    tf_ipv6_autoconfig_io_t ac_io_reset = {
        .ctx = &ac_reset, .send_ipv6 = ppp_v6_ac_send_ipv6, .recv_ppp_body = ppp_v6_ac_recv_body};
    tf_ipv6_autoconfig_result_t ac_res_reset;
    uint8_t local_iid_reset[8] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
    assert(ppp_ipv6_autoconfig_run(&ac_io_reset, local_iid_reset, 1000, &ac_res_reset) == 0);
    assert(ac_res_reset.has_addr == 1 && ac_res_reset.prefix_len == 64u);
    assert(ac_res_reset.addr[0] == 0x20u && ac_res_reset.addr[1] == 0x01u);
    int saw_reset_req = 0;
    for (size_t ti = 0u; ti < mock_reset.tx_count; ti++) {
      if (mock_reset.tx_lens[ti] >= 8u && util_read_be16(mock_reset.tx[ti] + 2u) == PROTO_CCP &&
          mock_reset.tx[ti][4] == CCP_CODE_RESET_REQUEST) {
        saw_reset_req = 1;
      }
    }
    assert(saw_reset_req == 1);
    ppp_session_clear_secrets(&sess);
  }
  /* Regression: Multilink MRRU=1400 + Deflate accepts 1400B IP packets and rejects 1401B without mutating tx_seq. */
  {
    dp_mock_t mock_mp = {0};
    ppp_transport_t t_mp = {.ctx = &mock_mp, .send_frame = dp_mock_send, .recv_frame = dp_mock_recv};
    ppp_session_t sess;
    memset(&sess, 0, sizeof(sess));
    assert(ppp_mp_init(&sess.mp, 1, 1, 0, 0, 1400u, 1400u) == 0);
    assert(ppp_comp_init(&sess.comp, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);
    sess.ccp_algo = PPP_COMP_ALGO_DEFLATE;
    sess.ccp_rx_algo = PPP_COMP_ALGO_DEFLATE;
    sess.have_ipv4 = 1;
    sess.link_mtu = 1400u;
    sess.peer_mru = 1400u;
    sess.tcp_mss = 1360u;

    /* High-entropy 1400-byte IPv4/UDP packet forces uncompressed fallback (2B proto + 1400B IP = 1402B MP bundle). */
    uint8_t ip1400[1400];
    memset(ip1400, 0, sizeof(ip1400));
    ip1400[0] = 0x45u;
    util_write_be16(ip1400 + 2u, 1400u);
    ip1400[8] = 64u;
    ip1400[9] = 17u;
    ip1400[12] = 10u;
    ip1400[15] = 10u;
    ip1400[16] = 1u;
    ip1400[19] = 1u;
    util_write_be16(ip1400 + 20u, 12345u);
    util_write_be16(ip1400 + 22u, 443u);
    util_write_be16(ip1400 + 24u, 1380u);
    uint32_t lcg = 0x12345678u;
    for (size_t i = 28u; i < sizeof(ip1400); i++) {
      lcg = lcg * 1664525u + 1013904223u;
      ip1400[i] = (uint8_t)(lcg >> 24);
    }

    errno = EAGAIN;
    assert(ppp_encapsulate_and_send_over_transport(&t_mp, &sess, ip1400, sizeof(ip1400)) == 0);
    assert(mock_mp.tx_count == 2u);
    assert(sess.comp.tx_seq == 1u);

    /* Verify RX reassembly also accepts the reconstructed 1402-byte bundle with rx_mrru=1400. */
    uint8_t reasm[1500];
    size_t reasm_len = 0u;
    assert(ppp_mp_reassemble(&sess.mp, mock_mp.tx[0] + 4u, mock_mp.tx_lens[0] - 4u, reasm, sizeof(reasm),
                             &reasm_len) == 0);
    assert(ppp_mp_reassemble(&sess.mp, mock_mp.tx[1] + 4u, mock_mp.tx_lens[1] - 4u, reasm, sizeof(reasm),
                             &reasm_len) == 1);
    assert(reasm_len == 1402u && util_read_be16(reasm) == PROTO_IP);

    /* Oversized 1401-byte IPv4 packet must fail with EMSGSIZE BEFORE advancing Deflate tx_seq. */
    uint8_t ip1401[1401];
    memcpy(ip1401, ip1400, sizeof(ip1400));
    ip1401[1400] = 0x5au;
    util_write_be16(ip1401 + 2u, 1401u);
    util_write_be16(ip1401 + 24u, 1381u);
    errno = EAGAIN;
    assert(ppp_encapsulate_and_send_over_transport(&t_mp, &sess, ip1401, sizeof(ip1401)) == -1);
    assert(errno == EMSGSIZE);
    assert(sess.comp.tx_seq == 1u);

    /* Subsequent small packet keeps contiguous Deflate tx_seq (1 -> 2). */
    uint8_t ip60[60];
    memset(ip60, 0, sizeof(ip60));
    ip60[0] = 0x45u;
    util_write_be16(ip60 + 2u, 60u);
    ip60[8] = 64u;
    ip60[9] = 17u;
    ip60[12] = 10u;
    ip60[15] = 10u;
    ip60[16] = 1u;
    ip60[19] = 1u;
    util_write_be16(ip60 + 20u, 12345u);
    util_write_be16(ip60 + 22u, 53u);
    util_write_be16(ip60 + 24u, 40u);
    assert(ppp_encapsulate_and_send_over_transport(&t_mp, &sess, ip60, sizeof(ip60)) == 0);
    assert(sess.comp.tx_seq == 2u);

    ppp_session_clear_secrets(&sess);
  }
  /* Regression: MP dispatch drains all ready packets on gap skip, timer flush unsticks low-rate gaps,
   * and Auto MRRU caps to our_mru - mp_overhead (1380 -> 1374). */
  {
    ppp_session_t tx_sess, rx_sess;
    memset(&tx_sess, 0, sizeof(tx_sess));
    memset(&rx_sess, 0, sizeof(rx_sess));
    assert(ppp_mp_init(&tx_sess.mp, 1, 0, 0, 0, 1400u, 1400u) == 0);
    assert(ppp_mp_init(&rx_sess.mp, 0, 1, 0, 0, 1400u, 1400u) == 0);
    tx_sess.have_ipv4 = 1;
    tx_sess.peer_mru = 1400u;
    tx_sess.link_mtu = 1380u;
    rx_sess.have_ipv4 = 1;
    rx_sess.link_mtu = 1380u;
    rx_sess.mp.rx_seq_initialized = 1;
    rx_sess.mp.rx_next_seq = 0u;

    dp_mock_t tx_cap = {0};
    ppp_transport_t t_cap = {.ctx = &tx_cap, .send_frame = dp_mock_send, .recv_frame = dp_mock_recv};
    for (uint16_t k = 0u; k < 6u; k++) {
      uint8_t ip_pkt[64];
      size_t ip_len = make_test_tcp_ipv4(ip_pkt, (uint16_t)(1000u + k), 443u, 24u);
      assert(ppp_encapsulate_and_send_over_transport(&t_cap, &tx_sess, ip_pkt, ip_len) == 0);
    }
    assert(tx_cap.tx_count == 6u);

    audit_ep_ctx_t ep_ctx = {0};
    packet_endpoint_t ep = {.ctx = &ep_ctx, .write_packet = audit_ep_write, .name = "audit"};
    /* Drop seq 0; deliver seq 1..3 (buffered), then seq 4 flushes & drains all 4 packets immediately. */
    for (size_t i = 1u; i <= 3u; i++) {
      assert(ppp_dispatch_ppp_frame_over_transport(NULL, &rx_sess, tx_cap.tx[i], tx_cap.tx_lens[i], &ep) == 0);
      assert(ep_ctx.write_count == 0u);
    }
    assert(ppp_dispatch_ppp_frame_over_transport(NULL, &rx_sess, tx_cap.tx[4], tx_cap.tx_lens[4], &ep) == 0);
    assert(ep_ctx.write_count == 4u);

    /* Drop seq 5 (rx_next_seq is now 5); deliver seq 6 -> stays buffered until 50 ms timeout, then flushes. */
    uint8_t ip6[64];
    size_t ip6_len = make_test_tcp_ipv4(ip6, 2000u, 443u, 24u);
    assert(ppp_encapsulate_and_send_over_transport(&t_cap, &tx_sess, ip6, ip6_len) == 0); /* tx_cap[6] has seq 6 */
    assert(ppp_dispatch_ppp_frame_over_transport(NULL, &rx_sess, tx_cap.tx[6], tx_cap.tx_lens[6], &ep) == 0);
    assert(ep_ctx.write_count == 4u);
    assert(ppp_flush_pending_mp_over_transport(NULL, &rx_sess, 2000LL, &ep) == 0);
    assert(ppp_flush_pending_mp_over_transport(NULL, &rx_sess, 2049LL, &ep) == 0);
    assert(ep_ctx.write_count == 4u);
    assert(ppp_flush_pending_mp_over_transport(NULL, &rx_sess, 2050LL, &ep) == 1);
    assert(ep_ctx.write_count == 5u);
    assert(ep_ctx.last_len == ip6_len && memcmp(ep_ctx.last, ip6, ip6_len) == 0);
    ppp_session_clear_secrets(&tx_sess);
    ppp_session_clear_secrets(&rx_sess);

    /* Auto MRRU cap for link_mtu=1380 long-seq peer (pppd): advertises MRRU=1374 instead of 1500. */
    static const uint8_t ack1_c[] = {0xff, 0x03, 0xc0, 0x21, 2, 1, 0, 4};
    static const uint8_t pppd_cr_c[] = {0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 17, 1, 4, 0x05, 0x78,
                                        3, 5, 0xc2, 0x23, 0x81, PPP_LCP_OPT_MRRU, 4, 0x05, 0x78};
    static const uint8_t ack2_c[] = {0xff, 0x03, 0xc0, 0x21, 2, 2, 0, 4};
    dp_mock_t mock_mrru = {.frames = {ack1_c, pppd_cr_c, ack2_c},
                           .lens = {sizeof(ack1_c), sizeof(pppd_cr_c), sizeof(ack2_c)},
                           .count = 3};
    ppp_transport_t t_mrru = {.ctx = &mock_mrru,
                              .send_frame = dp_mock_send,
                              .recv_frame = dp_mock_recv,
                              .multilink_mode = TUNNEL_PPP_POLICY_AUTO};
    ppp_session_t sess_mrru;
    memset(&sess_mrru, 0, sizeof(sess_mrru));
    sess_mrru.link_mtu = 1380u;
    ppp_auth_kind_t auth_mrru = PPP_AUTH_MSCHAPV2;
    assert(ppp_lcp_negotiate_transport(&t_mrru, &auth_mrru, &sess_mrru) == 0);
    uint16_t adv_mrru = 0u;
    assert(ppp_lcp_parse_u16_option(mock_mrru.tx[1] + 4u, mock_mrru.tx_lens[1] - 4u, PPP_LCP_OPT_MRRU, &adv_mrru) == 0);
    assert(adv_mrru == 1374u);
    assert(sess_mrru.mp.rx_mrru == 1374u && sess_mrru.link_mtu == 1374u);
    ppp_session_clear_secrets(&sess_mrru);
  }
  test_ppp_policies_and_dataplane();

  /* Regression: Deflate dataplane reorders small/large bursts cleanly and throttles CCP ResetReq to 1 per epoch. */
  {
    ppp_comp_state_t peer_tx;
    memset(&peer_tx, 0, sizeof(peer_tx));
    assert(ppp_comp_init(&peer_tx, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);

    ppp_session_t rx_sess;
    memset(&rx_sess, 0, sizeof(rx_sess));
    assert(ppp_comp_init(&rx_sess.comp, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);
    rx_sess.ccp_algo = PPP_COMP_ALGO_DEFLATE;
    rx_sess.ccp_rx_algo = PPP_COMP_ALGO_DEFLATE;
    rx_sess.ccp_rx_reset_id = 1u;
    rx_sess.have_ipv4 = 1;
    rx_sess.link_mtu = 1360u;

    dp_mock_t tx_out = {0};
    ppp_transport_t t_out = {.ctx = &tx_out, .send_frame = dp_mock_send, .recv_frame = dp_mock_recv};
    audit_ep_ctx_t ep_ctx = {0};
    packet_endpoint_t ep = {.ctx = &ep_ctx, .write_packet = audit_ep_write, .name = "audit_ccp"};

    uint8_t ip_pkts[14][160], ppp_frames[14][260];
    size_t ppp_lens[14];
    size_t ilen_0 = make_test_tcp_ipv4(ip_pkts[0], 6000u, 443u, 80u);
    size_t ilen_1 = make_test_tcp_ipv4(ip_pkts[1], 6001u, 443u, 80u);
    size_t ilen_2 = make_test_tcp_ipv4(ip_pkts[2], 6002u, 443u, 80u);
    uint8_t in0[162], in1[162], in2[162];
    util_write_be16(in0, PROTO_IP);
    memcpy(in0 + 2u, ip_pkts[0], ilen_0);
    util_write_be16(in1, PROTO_IP);
    memcpy(in1 + 2u, ip_pkts[1], ilen_1);
    util_write_be16(in2, PROTO_IP);
    memcpy(in2 + 2u, ip_pkts[2], ilen_2);
    int sc0 = 0, sc1 = 0, sc2 = 0;
    int c0 = ppp_comp_compress(&peer_tx, in0, 2u + ilen_0, ppp_frames[0] + 4u, 250u, &sc0);
    int c1 = ppp_comp_compress(&peer_tx, in1, 2u + ilen_1, ppp_frames[1] + 4u, 250u, &sc1);
    int c2 = ppp_comp_compress(&peer_tx, in2, 2u + ilen_2, ppp_frames[2] + 4u, 250u, &sc2);
    assert(c0 > 0 && sc0 == 1 && c1 > 0 && sc1 == 1 && c2 > 0 && sc2 == 1);
    for (int j = 0; j < 3; j++) {
      ppp_frames[j][0] = 0xffu;
      ppp_frames[j][1] = 0x03u;
      util_write_be16(ppp_frames[j] + 2u, PROTO_MPPE_DATA);
    }
    ppp_lens[0] = 4u + (size_t)c0;
    ppp_lens[1] = 4u + (size_t)c1;
    ppp_lens[2] = 4u + (size_t)c2;

    /* Deliver seq 2 before seq 1 after seq 0 -> all 3 deliver cleanly with zero ResetReqs! */
    assert(ppp_dispatch_ppp_frame_over_transport(&t_out, &rx_sess, ppp_frames[0], ppp_lens[0], &ep) == 0);
    assert(ppp_dispatch_ppp_frame_over_transport(&t_out, &rx_sess, ppp_frames[2], ppp_lens[2], &ep) == 0);
    assert(ep_ctx.write_count == 1u && tx_out.tx_count == 0u);
    assert(ppp_dispatch_ppp_frame_over_transport(&t_out, &rx_sess, ppp_frames[1], ppp_lens[1], &ep) == 0);
    assert(ep_ctx.write_count == 3u && tx_out.tx_count == 0u && rx_sess.comp.rx_seq == 3u);

    /* Burst gap > window triggers ONLY ONE ResetReq id=2; stale ResetAck id=99 ignored; ResetAck id=2 recovers. */
    for (uint16_t k = 3u; k < 14u; k++) {
      size_t ik = make_test_tcp_ipv4(ip_pkts[k], (uint16_t)(6000u + k), 443u, 80u);
      uint8_t ink[162];
      util_write_be16(ink, PROTO_IP); memcpy(ink + 2u, ip_pkts[k], ik);
      int sck = 0;
      int ck = ppp_comp_compress(&peer_tx, ink, 2u + ik, ppp_frames[k] + 4u, 250u, &sck);
      assert(ck > 0 && sck == 1);
      ppp_frames[k][0] = 0xffu; ppp_frames[k][1] = 0x03u; util_write_be16(ppp_frames[k] + 2u, PROTO_MPPE_DATA);
      ppp_lens[k] = 4u + (size_t)ck;
    }
    /* Skip k=3..11 (9 packets), feed k=12, k=13, plus uncompressed 0x0021 while reset pending. */
    assert(ppp_dispatch_ppp_frame_over_transport(&t_out, &rx_sess, ppp_frames[12], ppp_lens[12], &ep) == 0);
    assert(ppp_dispatch_ppp_frame_over_transport(&t_out, &rx_sess, ppp_frames[13], ppp_lens[13], &ep) == 0);
    assert(tx_out.tx_count == 1u);
    assert(util_read_be16(tx_out.tx[0] + 2u) == PROTO_CCP && tx_out.tx[0][4] == CCP_CODE_RESET_REQUEST);
    uint8_t sent_rid = tx_out.tx[0][5];
    assert(rx_sess.ccp_rx_reset_pending == 1);

    uint8_t uncomp_raw[164];
    uncomp_raw[0] = 0xffu; uncomp_raw[1] = 0x03u; util_write_be16(uncomp_raw + 2u, PROTO_IP);
    memcpy(uncomp_raw + 4u, ip_pkts[0], ilen_0);
    assert(ppp_dispatch_ppp_frame_over_transport(&t_out, &rx_sess, uncomp_raw, 4u + ilen_0, &ep) == 0);
    assert(rx_sess.comp.rx_seq == 3u); /* Unsynced uncompressed frame delivered without mutating rx_seq. */

    /* Stale ResetAck with wrong id does not clear reset pending. */
    uint8_t stale_ack[8] = {0xffu, 0x03u, 0x80u, 0xfdu, CCP_CODE_RESET_ACK, (uint8_t)(sent_rid + 1u), 0u, 4u};
    assert(ppp_dispatch_ppp_frame_over_transport(&t_out, &rx_sess, stale_ack, sizeof(stale_ack), &ep) == 0);
    assert(rx_sess.ccp_rx_reset_pending == 1);

    /* Matching ResetAck resets rx_seq=0 and lets post-reset seq 0 decompress cleanly. */
    uint8_t ok_ack[8] = {0xffu, 0x03u, 0x80u, 0xfdu, CCP_CODE_RESET_ACK, sent_rid, 0u, 4u};
    assert(ppp_dispatch_ppp_frame_over_transport(&t_out, &rx_sess, ok_ack, sizeof(ok_ack), &ep) == 0);
    assert(rx_sess.ccp_rx_reset_pending == 0 && rx_sess.comp.rx_seq == 0u);

    ppp_comp_note_tx_reset(&peer_tx);
    uint8_t post_frame[260], post_in[162];
    util_write_be16(post_in, PROTO_IP); memcpy(post_in + 2u, ip_pkts[0], ilen_0);
    int sc_post = 0;
    int c_post = ppp_comp_compress(&peer_tx, post_in, 2u + ilen_0, post_frame + 4u, 250u, &sc_post);
    assert(c_post > 0 && sc_post == 1);
    post_frame[0] = 0xffu; post_frame[1] = 0x03u; util_write_be16(post_frame + 2u, PROTO_MPPE_DATA);
    size_t writes_before = ep_ctx.write_count;
    assert(ppp_dispatch_ppp_frame_over_transport(&t_out, &rx_sess, post_frame, 4u + (size_t)c_post, &ep) == 0);
    assert(ep_ctx.write_count == writes_before + 1u && tx_out.tx_count == 1u);

    ppp_comp_free(&peer_tx);
    ppp_session_clear_secrets(&rx_sess);
  }

  /* Regression (#1): ppp_now_ms uses CLOCK_MONOTONIC, OOO expires via flush, and CCP ResetReq keeps same ID on retry. */
  {
    ppp_comp_state_t peer_tx;
    memset(&peer_tx, 0, sizeof(peer_tx));
    assert(ppp_comp_init(&peer_tx, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);

    ppp_session_t rx_sess;
    memset(&rx_sess, 0, sizeof(rx_sess));
    assert(ppp_comp_init(&rx_sess.comp, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);
    rx_sess.ccp_algo = PPP_COMP_ALGO_DEFLATE;
    rx_sess.ccp_rx_algo = PPP_COMP_ALGO_DEFLATE;
    rx_sess.ccp_rx_reset_id = 1u;
    rx_sess.have_ipv4 = 1;
    rx_sess.link_mtu = 1360u;

    dp_mock_t tx_out = {0};
    ppp_transport_t t_out = {.ctx = &tx_out, .send_frame = dp_mock_send, .recv_frame = dp_mock_recv};
    audit_ep_ctx_t ep_ctx = {0};
    packet_endpoint_t ep = {.ctx = &ep_ctx, .write_packet = audit_ep_write, .name = "mono_ooo"};

    uint8_t ip0[160], ip1[160], in0[162], in1[162], f0[260], f1[260];
    size_t l0 = make_test_tcp_ipv4(ip0, 7000u, 443u, 80u);
    size_t l1 = make_test_tcp_ipv4(ip1, 7001u, 443u, 80u);
    util_write_be16(in0, PROTO_IP);
    memcpy(in0 + 2u, ip0, l0);
    util_write_be16(in1, PROTO_IP);
    memcpy(in1 + 2u, ip1, l1);
    int sc0 = 0, sc1 = 0;
    int c0 = ppp_comp_compress(&peer_tx, in0, 2u + l0, f0 + 4u, 250u, &sc0);
    int c1 = ppp_comp_compress(&peer_tx, in1, 2u + l1, f1 + 4u, 250u, &sc1);
    assert(c0 > 0 && sc0 == 1 && c1 > 0 && sc1 == 1);
    f1[0] = 0xffu;
    f1[1] = 0x03u;
    util_write_be16(f1 + 2u, PROTO_MPPE_DATA);

    /* Deliver seq=1 while expecting seq=0 -> queued at CLOCK_MONOTONIC timestamp. */
    assert(ppp_dispatch_ppp_frame_over_transport(&t_out, &rx_sess, f1, 4u + (size_t)c1, &ep) == 0);
    assert(ppp_has_pending_comp_rx(&rx_sess) == 1);
    int64_t now_mono = (int64_t)ppp_now_ms();
    assert(ppp_flush_pending_mp_over_transport(&t_out, &rx_sess, now_mono + 5ll, &ep) == 0);
    assert(tx_out.tx_count == 0u && rx_sess.ccp_rx_reset_pending == 0);

    /* Flush past 40ms triggers Reset-Request id=2; flushing >=1000ms later retries with SAME id=2. */
    assert(ppp_flush_pending_mp_over_transport(&t_out, &rx_sess, now_mono + 100ll, &ep) >= 0);
    assert(rx_sess.ccp_rx_reset_pending == 1 && tx_out.tx_count == 1u);
    assert(tx_out.tx[0][4] == CCP_CODE_RESET_REQUEST && tx_out.tx[0][5] == 2u);
    assert(ppp_flush_pending_mp_over_transport(&t_out, &rx_sess, now_mono + 1150ll, &ep) >= 0);
    assert(tx_out.tx_count == 2u && tx_out.tx[1][4] == CCP_CODE_RESET_REQUEST && tx_out.tx[1][5] == 2u);

    ppp_comp_free(&peer_tx);
    ppp_session_clear_secrets(&rx_sess);
  }

  /* Regression (#1, #2): Pure MPPE retries CCP ResetReq and standalone MPPC clears reset_pending on FLUSHED packet. */
  {
    ppp_session_t mppe_sess;
    memset(&mppe_sess, 0, sizeof(mppe_sess));
    uint8_t hh[16] = {1}, nt[24] = {2};
    assert(ppp_mppe_init_client(&mppe_sess.mppe, hh, nt, 1) == 0);
    mppe_sess.ccp_rx_reset_pending = 1;
    mppe_sess.ccp_rx_reset_id = 5u;
    mppe_sess.ccp_rx_reset_sent_ms = 1000ll;
    dp_mock_t tx_mppe = {0};
    ppp_transport_t t_mppe = {.ctx = &tx_mppe, .send_frame = dp_mock_send, .recv_frame = dp_mock_recv};
    audit_ep_ctx_t ep_ctx = {0};
    packet_endpoint_t ep = {.ctx = &ep_ctx, .write_packet = audit_ep_write, .name = "mppe_retry"};
    assert(ppp_flush_pending_mp_over_transport(&t_mppe, &mppe_sess, 2500ll, &ep) == 0);
    assert(tx_mppe.tx_count == 1u && tx_mppe.tx[0][4] == CCP_CODE_RESET_REQUEST && tx_mppe.tx[0][5] == 5u);
    ppp_session_clear_secrets(&mppe_sess);

    /* Standalone MPPC: while ccp_rx_reset_pending == 1, a flushed MPPC packet still enters and clears the flag. */
    ppp_comp_state_t peer_mppc;
    memset(&peer_mppc, 0, sizeof(peer_mppc));
    assert(ppp_comp_init(&peer_mppc, PPP_COMP_ALGO_MPPC, 1, 0u) == 0);
    ppp_comp_note_tx_reset(&peer_mppc);
    ppp_session_t rx_mppc;
    memset(&rx_mppc, 0, sizeof(rx_mppc));
    assert(ppp_comp_init(&rx_mppc.comp, PPP_COMP_ALGO_MPPC, 1, 0u) == 0);
    rx_mppc.ccp_algo = PPP_COMP_ALGO_MPPC;
    rx_mppc.ccp_rx_algo = PPP_COMP_ALGO_MPPC;
    rx_mppc.ccp_rx_reset_pending = 1;
    rx_mppc.ccp_rx_reset_id = 3u;
    rx_mppc.have_ipv4 = 1;
    rx_mppc.link_mtu = 1360u;

    uint8_t ip[160], inner[162], mppc_frame[260];
    size_t ilen = make_test_tcp_ipv4(ip, 7100u, 443u, 80u);
    util_write_be16(inner, PROTO_IP);
    memcpy(inner + 2u, ip, ilen);
    int sc = 0;
    int clen = ppp_comp_compress(&peer_mppc, inner, 2u + ilen, mppc_frame + 4u, 250u, &sc);
    assert(clen > 0 && sc == 1);
    mppc_frame[0] = 0xffu;
    mppc_frame[1] = 0x03u;
    util_write_be16(mppc_frame + 2u, PROTO_MPPE_DATA);
    dp_mock_t tx_mppc = {0};
    ppp_transport_t t_mppc = {.ctx = &tx_mppc, .send_frame = dp_mock_send, .recv_frame = dp_mock_recv};
    memset(&ep_ctx, 0, sizeof(ep_ctx));
    assert(ppp_dispatch_ppp_frame_over_transport(&t_mppc, &rx_mppc, mppc_frame, 4u + (size_t)clen, &ep) == 0);
    assert(rx_mppc.ccp_rx_reset_pending == 0 && ep_ctx.write_count == 1u);
    ppp_comp_free(&peer_mppc);
    ppp_session_clear_secrets(&rx_mppc);
  }

  /* Regression (#3, #37): Multilink + MPPE/MPPC shrinks link_mtu by 4B and pre-checks TX MPPC before tx_seq bump. */
  {
    ppp_session_t ml_sess;
    memset(&ml_sess, 0, sizeof(ml_sess));
    ml_sess.have_ipv4 = 1;
    ml_sess.link_mtu = 1380u;
    ml_sess.peer_mru = 1500u;
    assert(ppp_mp_init(&ml_sess.mp, 1, 1, 1, 1, 1380u, 1380u) == 0);
    ppp_ccp_neg_t cneg;
    memset(&cneg, 0, sizeof(cneg));
    cneg.enabled = 1;
    cneg.peer_acked = 1;
    cneg.we_acked_peer = 1;
    cneg.tx_algo = PPP_COMP_ALGO_MPPC;
    cneg.rx_algo = PPP_COMP_ALGO_MPPC;
    cneg.tx_stateful = 1;
    cneg.rx_stateful = 1;
    assert(ccp_try_activate(&cneg, &ml_sess) == 0);
    assert(ml_sess.link_mtu == 1376u);
    assert(ml_sess.tcp_mss == ppp_tcp_mss_for_link_mtu(1376u));

    dp_mock_t tx_ml = {0};
    ppp_transport_t t_ml = {.ctx = &tx_ml, .send_frame = dp_mock_send, .recv_frame = dp_mock_recv};
    uint8_t oversized[1377];
    memset(oversized, 0x45, sizeof(oversized));
    oversized[0] = 0x45u;
    util_write_be16(oversized + 2u, 1377u);
    oversized[9] = 17u;
    errno = 0;
    assert(ppp_encapsulate_and_send_over_transport(&t_ml, &ml_sess, oversized, sizeof(oversized)) == -1);
    assert(errno == EMSGSIZE && ml_sess.comp.tx_seq == 0u);

    uint8_t exact[1376];
    memset(exact, 0x45, sizeof(exact));
    exact[0] = 0x45u;
    util_write_be16(exact + 2u, 1376u);
    exact[9] = 17u;
    assert(ppp_encapsulate_and_send_over_transport(&t_ml, &ml_sess, exact, sizeof(exact)) == 0);
    assert(tx_ml.tx_count > 0u);
    ppp_session_clear_secrets(&ml_sess);

    /* manual_mtu == 0 keeps Auto-MTU mode even when outer cap tun_mtu=1380 is passed. */
    static const uint8_t lcp_req[] = {0xc0, 0x21, 1, 1, 0, 8, 3, 4, 0xc0, 0x23};
    static const uint8_t lcp_ack[] = {0xc0, 0x21, 2, 1, 0, 4};
    static const uint8_t pap_ack[] = {0xc0, 0x23, 2, 1, 0, 5, 0};
    static const uint8_t ipcp_req[] = {0x80, 0x21, 1, 1, 0, 10, 3, 6, 10, 0, 0, 1};
    static const uint8_t ipcp_nak[] = {0x80, 0x21, 3, 1, 0, 10, 3, 6, 10, 0, 0, 2};
    static const uint8_t ipcp_ack[] = {0x80, 0x21, 2, 2, 0, 10, 3, 6, 10, 0, 0, 2};
    dp_mock_t auto_mock = {.frames = {lcp_req, lcp_ack, pap_ack, ipcp_req, ipcp_nak, ipcp_ack},
                           .lens = {sizeof(lcp_req), sizeof(lcp_ack), sizeof(pap_ack), sizeof(ipcp_req),
                                    sizeof(ipcp_nak), sizeof(ipcp_ack)},
                           .count = 6};
    ppp_transport_t auto_t = {.ctx = &auto_mock,
                              .send_frame = dp_mock_send,
                              .recv_frame = dp_mock_recv,
                              .sw_compression_mode = TUNNEL_PPP_POLICY_OFF,
                              .multilink_mode = TUNNEL_PPP_POLICY_OFF,
                              .disable_ipv6 = 1,
                              .manual_mtu = 0};
    ppp_session_t auto_sess;
    assert(ppp_negotiate_over_transport(&auto_t, "test", "test", 1380, &auto_sess) == 0);
    assert(auto_sess.link_mtu_manual == 0);
    ppp_session_clear_secrets(&auto_sess);
  }

  /* Phase 3 regressions: CCP empty CR / Nak narrowing / Term-Req, dataplane LCP Term-Req, asymmetric MPPE+MPPC RX. */
  {
    dp_mock_t mock = {0};
    ppp_transport_t t = {.ctx = &mock, .send_frame = dp_mock_send, .recv_frame = dp_mock_recv};
    ppp_ccp_neg_t ccp;
    memset(&ccp, 0, sizeof(ccp));
    ccp.enabled = 1;
    ccp.sw_allowed = 1;
    ccp.in_cr_deflate = 1;
    ccp.in_cr_mppc = 1;
    ccp.our_deflate_wbits = 15u;
    ccp.our_mppc_bits = MPPE_BIT_STATELESS | MPPE_BIT_MPPC;
    ccp.cr_id = 1u;
    /* Empty peer CR ACK must set we_acked_peer = 1. */
    static const uint8_t empty_cr[] = {0xff, 0x03, 0x80, 0xfd, 1, 9, 0, 4};
    assert(ccp_handle_peer_cr(&t, &ccp, empty_cr, sizeof(empty_cr), 2u, empty_cr + 4u, 4u) == 0);
    assert(ccp.we_acked_peer == 1);
    /* Configure-Nak picking Deflate(12) must narrow in_cr_* to Deflate only. */
    static const uint8_t nak_deflate[] = {3, 1, 0, 8, 26, 4, 0x48, 0};
    assert(ccp_handle_peer_nak_or_reject(&t, &ccp, 3u, nak_deflate, sizeof(nak_deflate), 1) == 0);
    assert(ccp.in_cr_deflate == 1 && ccp.in_cr_mppc == 0 && ccp.our_deflate_wbits == 12u);

    /* Standalone CCP CR offers only Deflate (26) + MPPC (18), and rejects BSD-Compress (21). */
    ppp_transport_t sw_t = {.ctx = &mock, .send_frame = dp_mock_send, .recv_frame = dp_mock_recv,
                            .sw_compression_mode = TUNNEL_PPP_POLICY_AUTO};
    ppp_ccp_neg_t sw_ccp;
    ccp_init_neg(&sw_ccp, &sw_t, NULL);
    uint8_t cr_buf[64];
    int cr_len = ccp_build_cr_from_state(&sw_ccp, cr_buf, sizeof(cr_buf));
    assert(cr_len == 18 && util_read_be16(cr_buf + 6u) == 14u && cr_buf[8] == PPP_COMP_OPT_DEFLATE &&
           cr_buf[12] == PPP_COMP_OPT_MPPE_MPPC);

    mock.tx_count = 0u;
    static const uint8_t bsd_only_cr[] = {0xff, 0x03, 0x80, 0xfd, 1, 10, 0, 7, 21, 3, 0x2f};
    assert(ccp_handle_peer_cr(&sw_t, &sw_ccp, bsd_only_cr, sizeof(bsd_only_cr), 2u, bsd_only_cr + 4u, 7u) == 0);
    assert(sw_ccp.we_acked_peer == 0 && mock.tx_count == 1u && mock.tx[0][4] == 4u && mock.tx[0][5] == 10u &&
           mock.tx[0][8] == 21u);

    mock.tx_count = 0u;
    static const uint8_t deflate_bsd_cr[] = {0xff, 0x03, 0x80, 0xfd, 1, 11, 0, 11, 26, 4, 0x78, 0x00, 21, 3, 0x2f};
    assert(ccp_handle_peer_cr(&sw_t, &sw_ccp, deflate_bsd_cr, sizeof(deflate_bsd_cr), 2u, deflate_bsd_cr + 4u, 11u) == 0);
    assert(sw_ccp.we_acked_peer == 0 && mock.tx_count == 1u && mock.tx[0][4] == 4u && mock.tx[0][5] == 11u &&
           util_read_be16(mock.tx[0] + 6u) == 7u && mock.tx[0][8] == 21u);

    /* Dataplane LCP Terminate-Request ACKs with Terminate-Ack and returns PPP_DISPATCH_PEER_CLOSED. */
    mock.tx_count = 0u;
    ppp_session_t sess;
    memset(&sess, 0, sizeof(sess));
    static const uint8_t lcp_term[] = {0xff, 0x03, 0xc0, 0x21, 5, 42, 0, 4};
    assert(ppp_dispatch_ppp_frame_over_transport(&t, &sess, lcp_term, sizeof(lcp_term), NULL) ==
           PPP_DISPATCH_PEER_CLOSED);
    assert(mock.tx_count == 1u && mock.tx[0][4] == 6u && mock.tx[0][5] == 42u);

    /* Asymmetric MPPE+MPPC (RX MPPC only) activates mppe_rx_mppc with comp_rx_separate. */
    ppp_session_t asym;
    memset(&asym, 0, sizeof(asym));
    assert(ppp_mschapv2_nt_password_hash_hash("asymPass", asym.mschapv2_hash_hash) == 0);
    memset(asym.mschapv2_nt_response, 0x2au, sizeof(asym.mschapv2_nt_response));
    asym.link_mtu = 1400u;
    ppp_ccp_neg_t ac;
    memset(&ac, 0, sizeof(ac));
    ac.enabled = 1;
    ac.allow_mppe = 1;
    ac.peer_acked = 1;
    ac.we_acked_peer = 1;
    ac.tx_mppe = 1;
    ac.rx_mppe = 1;
    ac.tx_algo = PPP_COMP_ALGO_NONE;
    ac.rx_algo = PPP_COMP_ALGO_MPPC;
    assert(ccp_try_activate(&ac, &asym) == 0);
    assert(asym.mppe.enabled == 1 && asym.mppe_tx_mppc == 0 && asym.mppe_rx_mppc == 1 &&
           asym.comp_rx_separate == 1 && asym.comp_rx.enabled == 1);
    ppp_session_clear_secrets(&asym);
  }

  /* 4. Inbound SYN-ACK MSS clamping (IPv4 & IPv6), oversize > 4096 drop, and EAGAIN/ENOBUFS non-fatal drops. */
  {
    ppp_session_t sess;
    memset(&sess, 0, sizeof(sess));
    sess.have_ipv4 = 1;
    sess.have_ipv6 = 1;
    sess.link_mtu = 1380u;
    sess.tcp_mss = ppp_tcp_mss_for_link_mtu(1380u);       /* 1340 */
    sess.tcp_mss_v6 = ppp_tcp_mss_v6_for_link_mtu(1380u); /* 1320 */

    /* IPv4 SYN-ACK with MSS=1460 is clamped to 1340 with valid recomputed TCP checksum. */
    uint8_t syn4[44];
    memset(syn4, 0, sizeof(syn4));
    syn4[0] = 0x45u;
    util_write_be16(syn4 + 2u, sizeof(syn4));
    syn4[8] = 64u;
    syn4[9] = TF_IPPROTO_TCP;
    syn4[12] = 93u;
    syn4[15] = 34u;
    syn4[16] = 10u;
    syn4[19] = 2u;
    util_write_be16(syn4 + 10u, tf_inet_checksum_fold(tf_csum_acc_bytes(0u, syn4, 20u)));
    util_write_be16(syn4 + 20u, 443u);
    util_write_be16(syn4 + 22u, 42000u);
    syn4[32] = 0x60u; /* 24-byte TCP header */
    syn4[33] = 0x12u; /* SYN|ACK */
    syn4[40] = 2u;
    syn4[41] = 4u;
    util_write_be16(syn4 + 42u, 1460u);
    uint32_t s4 = tf_csum_acc_bytes(0u, syn4 + 12u, 4u);
    s4 = tf_csum_acc_bytes(s4, syn4 + 16u, 4u);
    s4 += (uint32_t)TF_IPPROTO_TCP + 24u;
    s4 = tf_csum_acc_bytes(s4, syn4 + 20u, 24u);
    util_write_be16(syn4 + 36u, tf_inet_checksum_fold(s4));

    audit_ep_ctx_t ep_ctx = {0};
    packet_endpoint_t ep = {.ctx = &ep_ctx, .write_packet = audit_ep_write, .name = "clamp_v4"};
    assert(ppp_deliver_ipv4_payload(&sess, syn4, sizeof(syn4), &ep) == 0);
    assert(ep_ctx.write_count == 1u && ep_ctx.last_len == sizeof(syn4));
    assert(util_read_be16(ep_ctx.last + 42u) == 1340u);
    tf_ipv4_info_t v4info;
    assert(tf_ipv4_parse(ep_ctx.last, ep_ctx.last_len, &v4info) == 0);
    assert(tf_ipv4_l4_checksum_status(ep_ctx.last, ep_ctx.last_len, &v4info) == TF_L4_CHECKSUM_VALID);

    /* IPv6 SYN-ACK with MSS=1440 is clamped to 1320 with valid recomputed checksum. */
    uint8_t syn6[64];
    memset(syn6, 0, sizeof(syn6));
    syn6[0] = 0x60u;
    util_write_be16(syn6 + 4u, 24u);
    syn6[6] = TF_IPPROTO_TCP;
    syn6[7] = 64u;
    syn6[8] = 0x20u;
    syn6[9] = 0x01u;
    syn6[23] = 1u;
    syn6[24] = 0x20u;
    syn6[25] = 0x01u;
    syn6[39] = 2u;
    util_write_be16(syn6 + 40u, 443u);
    util_write_be16(syn6 + 42u, 42000u);
    syn6[52] = 0x60u;
    syn6[53] = 0x12u;
    syn6[60] = 2u;
    syn6[61] = 4u;
    util_write_be16(syn6 + 62u, 1440u);
    uint16_t c6 = tf_ipv6_l4_checksum(syn6 + 8u, syn6 + 24u, TF_IPPROTO_TCP, syn6 + 40u, 24u);
    util_write_be16(syn6 + 56u, c6);

    memset(&ep_ctx, 0, sizeof(ep_ctx));
    ep.name = "clamp_v6";
    assert(ppp_deliver_ipv6_payload(&sess, syn6, sizeof(syn6), &ep) == 0);
    assert(ep_ctx.write_count == 1u && ep_ctx.last_len == sizeof(syn6));
    assert(util_read_be16(ep_ctx.last + 62u) == 1320u);
    assert(tf_ipv6_l4_checksum(ep_ctx.last + 8u, ep_ctx.last + 24u, TF_IPPROTO_TCP, ep_ctx.last + 40u, 24u) == 0u);

    /* Inbound IPv4 packet exceeding PROXY_MAX_PACKET_BYTES (4096) is dropped cleanly (returns 0). */
    uint8_t oversize[PROXY_MAX_PACKET_BYTES + 16u];
    memset(oversize, 0, sizeof(oversize));
    oversize[0] = 0x45u;
    util_write_be16(oversize + 2u, (uint16_t)sizeof(oversize));
    oversize[9] = TF_IPPROTO_UDP;
    memset(&ep_ctx, 0, sizeof(ep_ctx));
    uint64_t drops_before = g_ppp_rx_oversize_drops;
    assert(ppp_deliver_ipv4_payload(&sess, oversize, sizeof(oversize), &ep) == 0);
    assert(ep_ctx.write_count == 0u && g_ppp_rx_oversize_drops == drops_before + 1u);

    /* EAGAIN and ENOBUFS from endpoint write drop single packet without returning -1. */
    packet_endpoint_t ep_eagain = {.ctx = NULL, .write_packet = audit_ep_write_errno, .name = "eagain"};
    packet_endpoint_t ep_enobufs = {.ctx = NULL, .write_packet = audit_ep_write_enobufs, .name = "enobufs"};
    uint64_t cong_before = g_ppp_rx_congestion_drops;
    assert(ppp_deliver_ipv4_payload(&sess, syn4, sizeof(syn4), &ep_eagain) == 0);
    assert(ppp_deliver_ipv6_payload(&sess, syn6, sizeof(syn6), &ep_enobufs) == 0);
    assert(g_ppp_rx_congestion_drops == cong_before + 2u);

    /* Multilink drain continues after EAGAIN on the first drained packet. */
    {
      ppp_session_t mp_tx, mp_rx;
      memset(&mp_tx, 0, sizeof(mp_tx));
      memset(&mp_rx, 0, sizeof(mp_rx));
      assert(ppp_mp_init(&mp_tx.mp, 1, 0, 0, 0, 1400u, 1400u) == 0);
      assert(ppp_mp_init(&mp_rx.mp, 0, 1, 0, 0, 1400u, 1400u) == 0);
      mp_tx.have_ipv4 = 1;
      mp_tx.peer_mru = 1400u;
      mp_tx.link_mtu = 1380u;
      mp_rx.have_ipv4 = 1;
      mp_rx.link_mtu = 1380u;
      mp_rx.mp.rx_seq_initialized = 1;
      mp_rx.mp.rx_next_seq = 0u;
      dp_mock_t tx_cap = {0};
      ppp_transport_t t_cap = {.ctx = &tx_cap, .send_frame = dp_mock_send, .recv_frame = dp_mock_recv};
      for (uint16_t k = 0u; k < 5u; k++) {
        uint8_t ip_pkt[64];
        size_t ip_len = make_test_tcp_ipv4(ip_pkt, (uint16_t)(3000u + k), 443u, 24u);
        assert(ppp_encapsulate_and_send_over_transport(&t_cap, &mp_tx, ip_pkt, ip_len) == 0);
      }
      assert(tx_cap.tx_count == 5u);
      flaky_ep_ctx_t flaky = {.attempts = 0u, .fail_on_attempt = 1u, .write_count = 0u};
      packet_endpoint_t ep_flaky = {.ctx = &flaky, .write_packet = audit_ep_write_fail_once_eagain, .name = "mp_flaky"};
      /* Drop seq 0; buffer seq 1..3; seq 4 skips gap and drains all 4 while first hits EAGAIN. */
      for (size_t i = 1u; i <= 3u; i++) {
        assert(ppp_dispatch_ppp_frame_over_transport(NULL, &mp_rx, tx_cap.tx[i], tx_cap.tx_lens[i], &ep_flaky) == 0);
      }
      uint64_t mp_cong_before = g_ppp_rx_congestion_drops;
      assert(ppp_dispatch_ppp_frame_over_transport(NULL, &mp_rx, tx_cap.tx[4], tx_cap.tx_lens[4], &ep_flaky) == 0);
      assert(g_ppp_rx_congestion_drops == mp_cong_before + 1u);
      assert(flaky.write_count == 3u);
      ppp_session_clear_secrets(&mp_tx);
      ppp_session_clear_secrets(&mp_rx);
    }

    /* Compression OOO drain continues after EAGAIN on the in-order packet (seq 0). */
    {
      ppp_comp_state_t peer_tx;
      memset(&peer_tx, 0, sizeof(peer_tx));
      assert(ppp_comp_init(&peer_tx, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);
      ppp_session_t comp_rx;
      memset(&comp_rx, 0, sizeof(comp_rx));
      assert(ppp_comp_init(&comp_rx.comp, PPP_COMP_ALGO_DEFLATE, 1, 15u) == 0);
      comp_rx.ccp_algo = PPP_COMP_ALGO_DEFLATE;
      comp_rx.ccp_rx_algo = PPP_COMP_ALGO_DEFLATE;
      comp_rx.ccp_rx_reset_id = 1u;
      comp_rx.have_ipv4 = 1;
      comp_rx.link_mtu = 1360u;

      dp_mock_t tx_out = {0};
      ppp_transport_t t_out = {.ctx = &tx_out, .send_frame = dp_mock_send, .recv_frame = dp_mock_recv};
      uint8_t ip_pkts[3][160], ppp_frames[3][260];
      size_t ppp_lens[3];
      for (int j = 0; j < 3; j++) {
        size_t ilen = make_test_tcp_ipv4(ip_pkts[j], (uint16_t)(7000 + j), 443u, 80u);
        uint8_t in[162];
        util_write_be16(in, PROTO_IP);
        memcpy(in + 2u, ip_pkts[j], ilen);
        int sc = 0;
        int clen = ppp_comp_compress(&peer_tx, in, 2u + ilen, ppp_frames[j] + 4u, 250u, &sc);
        assert(clen > 0 && sc == 1);
        ppp_frames[j][0] = 0xffu;
        ppp_frames[j][1] = 0x03u;
        util_write_be16(ppp_frames[j] + 2u, PROTO_MPPE_DATA);
        ppp_lens[j] = 4u + (size_t)clen;
      }

      flaky_ep_ctx_t flaky = {.attempts = 0u, .fail_on_attempt = 1u, .write_count = 0u};
      packet_endpoint_t ep_flaky = {.ctx = &flaky, .write_packet = audit_ep_write_fail_once_eagain, .name = "comp_flaky"};
      assert(ppp_dispatch_ppp_frame_over_transport(&t_out, &comp_rx, ppp_frames[1], ppp_lens[1], &ep_flaky) == 0);
      assert(ppp_dispatch_ppp_frame_over_transport(&t_out, &comp_rx, ppp_frames[2], ppp_lens[2], &ep_flaky) == 0);
      assert(flaky.attempts == 0u);
      uint64_t comp_cong_before = g_ppp_rx_congestion_drops;
      assert(ppp_dispatch_ppp_frame_over_transport(&t_out, &comp_rx, ppp_frames[0], ppp_lens[0], &ep_flaky) == 0);
      assert(g_ppp_rx_congestion_drops == comp_cong_before + 1u);
      assert(flaky.write_count == 2u);
      assert(comp_rx.comp.rx_seq == 3u);
      ppp_comp_free(&peer_tx);
      ppp_session_clear_secrets(&comp_rx);
    }
  }
  return 0;
}
