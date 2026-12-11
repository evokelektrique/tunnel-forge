#define ppp_dispatch_ppp_frame_over_transport fixture_ppp_dispatch_ppp_frame_over_transport
#include "../../android/app/src/main/cpp/l2tp.c"
#include <assert.h>
#include <sys/socket.h>
#include <unistd.h>
int tunnel_should_stop(void) { return 0; }
static int failure[3];
void tunnel_set_failure(int kind, int code, int general_error) {
  failure[0] = kind;
  failure[1] = code;
  failure[2] = general_error;
}
void tunnel_engine_log(int prio, const char *tag, const char *fmt, ...) {
  (void)prio;
  (void)tag;
  (void)fmt;
}
void esp_log_drop_counters(const char *ctx, int reset) {
  (void)ctx;
  (void)reset;
}
void esp_decrypt_last_fail_snprint(char *buf, size_t len) {
  if (len)
    buf[0] = 0;
}
void tunnel_log(const char *fmt, ...) { (void)fmt; }
void esp_keys_reset_cache(esp_keys_t *k) { (void)k; }
void esp_reset_drop_counters(void) {}
void esp_keys_cleanup(esp_keys_t *k) { (void)k; }
int esp_try_decrypt(esp_keys_t *k, const uint8_t *in, size_t n, uint8_t *out, size_t *len) {
  (void)k;
  (void)in;
  (void)n;
  (void)out;
  (void)len;
  return -1;
}
static int v3_hs_client_fd = -1;
static int v3_hs_peer_fd = -1;
static uint32_t v3_hs_client_ccid = 0u;
static uint32_t v3_hs_client_sid = 0u;
static int v3_hs_saw_iccn = 0;
static uint8_t last_esp_tx[256];
static size_t last_esp_tx_len = 0u;
static unsigned esp_tx_count = 0u;

int esp_encrypt_send(int fd, esp_keys_t *k, const struct sockaddr *p, socklen_t plen, const uint8_t *data, size_t n) {
  (void)k;
  (void)p;
  (void)plen;
  esp_tx_count++;
  last_esp_tx_len = n;
  if (data != NULL && n > 0u) {
    size_t copy = n <= sizeof(last_esp_tx) ? n : sizeof(last_esp_tx);
    memcpy(last_esp_tx, data, copy);
  }
  if (v3_hs_client_fd >= 0 && fd == v3_hs_client_fd && n >= L2TP_CTRL_HDR && (util_read_be16(data) & 0x800Fu) == 0x8003u) {
    uint16_t mt = 0u;
    if (l2tp_ctrl_msg_type(data, n, &mt) == 0) {
      uint8_t avps[128];
      uint8_t rep[256];
      size_t ao = 0u;
      size_t rlen = 0u;
      if (mt == L2TP_MSG_SCCRQ) {
        assert(util_read_be32(data + 4u) == 0u);
        assert(l2tp_avp_first_u32(data, n, L2TP_AVP_ASSIGNED_CCID, &v3_hs_client_ccid) == 0 && v3_hs_client_ccid != 0u);
        assert(l2tp_avp_pw_cap_contains(data, n, L2TP_PW_TYPE_PPP) == 0);
        uint8_t pw_caps[2] = {0x00u, 0x07u};
        assert(l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_SCCRP) == 0);
        assert(l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_ROUTER_ID, 0xC6336401u) == 0);
        assert(l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_ASSIGNED_CCID, 0x2468ACE0u) == 0);
        assert(l2tp_avp_append_bytes(avps, sizeof(avps), &ao, L2TP_AVP_PW_CAP_LIST, pw_caps, sizeof(pw_caps), 1) == 0);
        assert(l2tpv3_ctrl_build(rep, sizeof(rep), v3_hs_client_ccid, 0u, 1u, avps, ao, &rlen) == 0);
        assert(send(v3_hs_peer_fd, rep, rlen, 0) == (ssize_t)rlen);
      } else if (mt == L2TP_MSG_ICRQ) {
        assert(util_read_be32(data + 4u) == 0x2468ACE0u);
        assert(l2tp_avp_first_u32(data, n, L2TP_AVP_LOCAL_SESSION_ID, &v3_hs_client_sid) == 0 &&
               v3_hs_client_sid != 0u);
        uint16_t pw = 0u;
        assert(l2tp_avp_first_u16(data, n, L2TP_AVP_PW_TYPE, &pw) == 0 && pw == L2TP_PW_TYPE_PPP);
        const uint8_t peer_cookie[4] = {0xCAu, 0xFEu, 0xBAu, 0xBEu};
        assert(l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_ICRP) == 0);
        assert(l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_LOCAL_SESSION_ID, 0x13579BDFu) == 0);
        assert(l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_REMOTE_SESSION_ID, v3_hs_client_sid) == 0);
        assert(l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_PW_TYPE, L2TP_PW_TYPE_PPP) == 0);
        assert(l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_L2_SPEC_SUBLAYER, L2TP_L2SS_DEFAULT) == 0);
        assert(l2tp_avp_append_bytes(avps, sizeof(avps), &ao, L2TP_AVP_ASSIGNED_COOKIE, peer_cookie, sizeof(peer_cookie),
                                      0) == 0);
        assert(l2tpv3_ctrl_build(rep, sizeof(rep), v3_hs_client_ccid, 2u, 3u, avps, ao, &rlen) == 0);
        assert(send(v3_hs_peer_fd, rep, rlen, 0) == (ssize_t)rlen);
      } else if (mt == L2TP_MSG_ICCN) {
        assert(util_read_be32(data + 4u) == 0x2468ACE0u);
        uint32_t lsid = 0u, rsid = 0u;
        assert(l2tp_avp_first_u32(data, n, L2TP_AVP_LOCAL_SESSION_ID, &lsid) == 0 && lsid == v3_hs_client_sid);
        assert(l2tp_avp_first_u32(data, n, L2TP_AVP_REMOTE_SESSION_ID, &rsid) == 0 && rsid == 0x13579BDFu);
        v3_hs_saw_iccn = 1;
      }
    }
  }
  return (int)n;
}

static const uint8_t expected_ppp[] = {0xff, 0x03, 0x00, 0x21};

int ppp_dispatch_ppp_frame_over_transport(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *frame,
                                          size_t len, packet_endpoint_t *endpoint) {
  (void)transport;
  (void)endpoint;
  assert(ppp != NULL);
  assert(len == sizeof(expected_ppp) && memcmp(frame, expected_ppp, len) == 0);
  return 17;
}

int main(void) {
  uint16_t first, next;
  assert(new_tunnel_id(&first) == 0 && first != 0);
  int different = 0;
  for (int i = 0; i < 100; i++) {
    assert(new_tunnel_id(&next) == 0 && next != 0);
    different |= next != first;
  }
  assert(different);

  uint8_t avps[64];
  size_t off = 0;
  avp_u16(avps, &off, 6, 1);
  assert(util_read_be16(avps) == 8);
  avp_u16(avps, &off, L2TP_AVP_MSG_TYPE, L2TP_MSG_SCCRQ);
  assert(util_read_be16(avps + 8) == 0x8008);
  int sockets[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets) == 0);
  uint8_t ack[12] = {0xc8, 2, 0, 12};
  assert(send(sockets[0], ack, sizeof(ack), 0) == sizeof(ack));
  esp_keys_t esp = {0};
  l2tp_session_t session = {0};
  uint8_t incoming[128];
  uint16_t mt;
  assert(recv_ctrl_update_nr(sockets[1], &esp, NULL, incoming, sizeof(incoming), 100, &session, &mt, NULL, NULL,
                             NULL) == 12);
  assert(mt == 0 && session.recv_nr_expected == 0); /* ZLB consumes no sequence number. */
  assert(send(sockets[0], ack, sizeof(ack), 0) == sizeof(ack));
  size_t length;
  off = 0;
  assert(l2tp_avp_append_u16(avps, sizeof(avps), &off, L2TP_AVP_MSG_TYPE, L2TP_MSG_SCCRP) == 0);
  assert(l2tp_ctrl_build(incoming, sizeof(incoming), 0, 0, 0, 1, avps, off, &length) == 0);
  assert(send(sockets[0], incoming, length, 0) == (ssize_t)length);
  assert(recv_until_mt(sockets[1], &esp, NULL, 0, incoming, sizeof(incoming), &session, L2TP_MSG_SCCRP) == (int)length);
  assert(session.recv_nr_expected == 1);

  assert(build_scccn_avps(avps, sizeof(avps), &off) == 0 && off == 8);
  assert(l2tp_ctrl_build(incoming, sizeof(incoming), 0x51ce, 0, 1, 1, avps, off, &length) == 0);
  assert(l2tp_ctrl_msg_type(incoming, length, &mt) == 0 && mt == L2TP_MSG_SCCCN);
  uint16_t unexpected_tid = 0;
  assert(l2tp_avp_first_u16(incoming, length, L2TP_AVP_ASSIGNED_TUNNEL, &unexpected_tid) == -1);

  uint8_t scccn_ack[12] = {0xc8, 2, 0, 12, 0x35, 0x19, 0, 0, 0, 1, 0, 2};
  assert(send(sockets[0], scccn_ack, sizeof(scccn_ack), 0) == sizeof(scccn_ack));
  assert(wait_ctrl_ack(sockets[1], &esp, NULL, 0, &session, 2, 100) == 0);
  assert(wait_ctrl_ack(sockets[1], &esp, NULL, 0, &session, 2, 20) == 1);

  off = 0;
  assert(l2tp_avp_append_u16(avps, sizeof(avps), &off, L2TP_AVP_MSG_TYPE, 4) == 0);
  assert(l2tp_avp_append_result(avps, sizeof(avps), &off, 2, 8) == 0);
  assert(l2tp_ctrl_build(incoming, sizeof(incoming), 0, 0, 1, 1, avps, off, &length) == 0);
  assert(send(sockets[0], incoming, length, 0) == (ssize_t)length);
  assert(recv_ctrl_update_nr(sockets[1], &esp, NULL, incoming, sizeof(incoming), 100, &session, &mt, NULL, NULL,
                             NULL) == -1);
  assert(failure[0] == 2 && failure[1] == 2 && failure[2] == 8);
  failure[0] = failure[1] = failure[2] = 0;
  assert(send(sockets[0], incoming, length, 0) == (ssize_t)length);
  assert(wait_ctrl_ack(sockets[1], &esp, NULL, 0, &session, 2, 100) == -1);
  assert(failure[0] == 2 && failure[1] == 2 && failure[2] == 8);
  failure[0] = failure[1] = failure[2] = 0;
  off = 0;
  assert(l2tp_avp_append_u16(avps, sizeof(avps), &off, L2TP_AVP_MSG_TYPE, L2TP_MSG_CDN) == 0);
  assert(l2tp_avp_append_result(avps, sizeof(avps), &off, 1, 0) == 0);
  assert(l2tp_ctrl_build(incoming, sizeof(incoming), 0, 0, 2, 1, avps, off, &length) == 0);
  assert(l2tp_dispatch_incoming(sockets[1], NULL, NULL, 0, &session, incoming, length, NULL, NULL, NULL) ==
         L2TP_DISPATCH_REMOTE_CLOSED);
  assert(failure[0] == 3 && failure[1] == 1 && failure[2] == 0);

  session.peer_tunnel_id = 0x12;
  session.peer_session_id = 0x34;
  const uint8_t data[] = {0x40, 0x02, 0, 12, 0, 0x12, 0, 0x34, 0xff, 0x03, 0, 0x21};
  ppp_session_t ppp = {0};
  packet_endpoint_t endpoint = {0};
  assert(l2tp_dispatch_incoming(sockets[1], NULL, NULL, 0, &session, data, sizeof(data), &endpoint, NULL, &ppp) == 17);

  /* Handshake control receiver must skip orphaned data packets (flags=0x0002) and wrong-TID control frames. */
  {
    l2tp_session_t hs = {0};
    hs.peer_tunnel_id = 12613u;
    const uint8_t stale_data[] = {0x00, 0x02, 0xd8, 0x0e, 0xa0, 0x71, 0xff, 0x03, 0xc0, 0x21, 0x01, 0x01};
    uint8_t wrong_tid_sccrp[64];
    uint8_t right_tid_sccrp[64];
    size_t wrong_len = 0, right_len = 0;
    off = 0;
    assert(l2tp_avp_append_u16(avps, sizeof(avps), &off, L2TP_AVP_MSG_TYPE, L2TP_MSG_SCCRP) == 0);
    assert(l2tp_avp_append_u16(avps, sizeof(avps), &off, L2TP_AVP_ASSIGNED_TUNNEL, 267u) == 0);
    assert(l2tp_ctrl_build(wrong_tid_sccrp, sizeof(wrong_tid_sccrp), 49162u, 0u, 0u, 1u, avps, off, &wrong_len) == 0);
    off = 0;
    assert(l2tp_avp_append_u16(avps, sizeof(avps), &off, L2TP_AVP_MSG_TYPE, L2TP_MSG_SCCRP) == 0);
    assert(l2tp_avp_append_u16(avps, sizeof(avps), &off, L2TP_AVP_ASSIGNED_TUNNEL, 271u) == 0);
    assert(l2tp_ctrl_build(right_tid_sccrp, sizeof(right_tid_sccrp), 12613u, 0u, 0u, 1u, avps, off, &right_len) == 0);

    assert(send(sockets[0], stale_data, sizeof(stale_data), 0) == (ssize_t)sizeof(stale_data));
    assert(send(sockets[0], wrong_tid_sccrp, wrong_len, 0) == (ssize_t)wrong_len);
    assert(send(sockets[0], right_tid_sccrp, right_len, 0) == (ssize_t)right_len);

    uint16_t got_mt = 0;
    assert(recv_ctrl_update_nr(sockets[1], &esp, NULL, incoming, sizeof(incoming), 200, &hs, &got_mt, NULL, NULL,
                               NULL) == (int)right_len);
    assert(got_mt == L2TP_MSG_SCCRP);
    uint16_t picked_remote_tid = 0;
    assert(l2tp_avp_first_u16(incoming, right_len, L2TP_AVP_ASSIGNED_TUNNEL, &picked_remote_tid) == 0);
    assert(picked_remote_tid == 271u);
    assert(hs.recv_nr_expected == 1u);
  }

  /* RFC 3931 (L2TPv3 over UDP): handshake, cookie + Default L2SS data path, SLI/ACK, and teardown. */
  {
    int v3_socks[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, v3_socks) == 0);
    l2tp_session_t v3s = {0};
    v3s.version = 3;
    v3s.v3_local_ccid = 0x11223344u;
    v3s.v3_remote_ccid = 0x55667788u;
    v3s.v3_local_sid = 0xAABBCCDDu;
    v3s.v3_remote_sid = 0x10203040u;
    v3s.v3_rx_cookie_len = 8u;
    v3s.v3_tx_cookie_len = 4u;
    v3s.v3_rx_l2ss = L2TP_L2SS_DEFAULT;
    v3s.v3_tx_l2ss = L2TP_L2SS_DEFAULT;
    for (uint8_t i = 0u; i < 8u; i++)
      v3s.v3_rx_cookie[i] = (uint8_t)(0xA0u + i);
    for (uint8_t i = 0u; i < 4u; i++)
      v3s.v3_tx_cookie[i] = (uint8_t)(0xB0u + i);

    /* Explicit L2TP_MSG_ACK (20) does not advance recv_nr_expected or reject. */
    uint8_t ack_pkt[64];
    size_t ack_len = 0u;
    off = 0u;
    assert(l2tp_avp_append_u16(avps, sizeof(avps), &off, L2TP_AVP_MSG_TYPE, L2TP_MSG_ACK) == 0);
    assert(l2tpv3_ctrl_build(ack_pkt, sizeof(ack_pkt), v3s.v3_local_ccid, 5u, 1u, avps, off, &ack_len) == 0);
    assert(send(v3_socks[0], ack_pkt, ack_len, 0) == (ssize_t)ack_len);
    uint16_t got_mt = 0u;
    assert(recv_ctrl_update_nr(v3_socks[1], &esp, NULL, incoming, sizeof(incoming), 200, &v3s, &got_mt, NULL, NULL,
                               NULL) == (int)ack_len);
    assert(got_mt == L2TP_MSG_ACK && v3s.recv_nr_expected == 0u);

    /* Inbound v3 data packet with valid 8-byte cookie + 4-byte Default L2SS dispatches PPP payload. */
    uint8_t v3_data[64];
    util_write_be16(v3_data + 0u, 0x0003u);
    util_write_be16(v3_data + 2u, 0x0000u);
    util_write_be32(v3_data + 4u, v3s.v3_local_sid);
    memcpy(v3_data + 8u, v3s.v3_rx_cookie, 8u);
    util_write_be32(v3_data + 16u, 0x40000001u); /* Default L2SS S=1 seq=1 */
    memcpy(v3_data + 20u, expected_ppp, sizeof(expected_ppp));
    assert(l2tp_dispatch_incoming(v3_socks[1], NULL, NULL, 0, &v3s, v3_data, 20u + sizeof(expected_ppp), &endpoint,
                                  NULL, &ppp) == 17);

    /* Corrupt cookie must be rejected cleanly (extract returns -1; dispatch drops silently with 0). */
    v3_data[9] ^= 0x01u;
    const uint8_t *ppp_out = NULL;
    size_t ppp_out_len = 0u;
    assert(l2tp_data_extract_ppp(v3_data, 20u + sizeof(expected_ppp), &v3s, &ppp_out, &ppp_out_len, 0) == -1);
    assert(l2tp_dispatch_incoming(v3_socks[1], NULL, NULL, 0, &v3s, v3_data, 20u + sizeof(expected_ppp), &endpoint,
                                  NULL, &ppp) == 0);

    /* Outbound v3 send_ppp, HELLO, and teardown succeed. */
    struct sockaddr_storage dummy_peer;
    memset(&dummy_peer, 0, sizeof(dummy_peer));
    assert(l2tp_send_ppp(v3_socks[1], &esp, (const struct sockaddr *)&dummy_peer, sizeof(dummy_peer), &v3s,
                         expected_ppp, sizeof(expected_ppp)) == (int)(8u + 4u + 4u + sizeof(expected_ppp)));
    assert(l2tp_send_hello(v3_socks[1], &esp, (const struct sockaddr *)&dummy_peer, sizeof(dummy_peer), &v3s) == 0);
    assert(l2tp_send_teardown(v3_socks[1], &esp, (const struct sockaddr *)&dummy_peer, sizeof(dummy_peer), &v3s) == 0);

    /* Inbound v3 SLI returns L2TP_DISPATCH_OK; v3 CDN returns L2TP_DISPATCH_REMOTE_CLOSED. */
    uint8_t v3_ctrl[64];
    size_t v3_ctrl_len = 0u;
    off = 0u;
    assert(l2tp_avp_append_u16(avps, sizeof(avps), &off, L2TP_AVP_MSG_TYPE, L2TP_MSG_SLI) == 0);
    assert(l2tpv3_ctrl_build(v3_ctrl, sizeof(v3_ctrl), v3s.v3_local_ccid, 0u, 1u, avps, off, &v3_ctrl_len) == 0);
    assert(l2tp_dispatch_incoming(v3_socks[1], NULL, NULL, 0, &v3s, v3_ctrl, v3_ctrl_len, NULL, NULL, NULL) ==
           L2TP_DISPATCH_OK);

    off = 0u;
    assert(l2tp_avp_append_u16(avps, sizeof(avps), &off, L2TP_AVP_MSG_TYPE, L2TP_MSG_CDN) == 0);
    assert(l2tp_avp_append_result(avps, sizeof(avps), &off, 1, 0) == 0);
    assert(l2tp_avp_append_u32(avps, sizeof(avps), &off, L2TP_AVP_REMOTE_SESSION_ID, v3s.v3_local_sid) == 0);
    assert(l2tpv3_ctrl_build(v3_ctrl, sizeof(v3_ctrl), v3s.v3_local_ccid, 1u, 1u, avps, off, &v3_ctrl_len) == 0);
    assert(l2tp_dispatch_incoming(v3_socks[1], NULL, NULL, 0, &v3s, v3_ctrl, v3_ctrl_len, NULL, NULL, NULL) ==
           L2TP_DISPATCH_REMOTE_CLOSED);

    close(v3_socks[0]);
    close(v3_socks[1]);
  }

  /* RFC 3931 (L2TPv3 over IP protocol 115): control (sid=0 prefix) and data (sid at offset 0) framing. */
  {
    int ip115_socks[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ip115_socks) == 0);
    l2tp_session_t v3ip = {0};
    v3ip.version = 3;
    v3ip.v3_ip_encap = 1;
    v3ip.v3_local_ccid = 0x11223344u;
    v3ip.v3_remote_ccid = 0x55667788u;
    v3ip.v3_local_sid = 0xAABBCCDDu;
    v3ip.v3_remote_sid = 0x10203040u;
    v3ip.v3_rx_cookie_len = 4u;
    v3ip.v3_tx_cookie_len = 4u;
    v3ip.v3_rx_l2ss = L2TP_L2SS_DEFAULT;
    v3ip.v3_tx_l2ss = L2TP_L2SS_DEFAULT;
    for (uint8_t i = 0u; i < 4u; i++) {
      v3ip.v3_rx_cookie[i] = (uint8_t)(0xA0u + i);
      v3ip.v3_tx_cookie[i] = (uint8_t)(0xB0u + i);
    }

    uint8_t ip115_ctrl[64];
    size_t inner_len = 0u;
    off = 0u;
    assert(l2tp_avp_append_u16(avps, sizeof(avps), &off, L2TP_AVP_MSG_TYPE, L2TP_MSG_SLI) == 0);
    util_write_be32(ip115_ctrl, 0u);
    assert(l2tpv3_ctrl_build(ip115_ctrl + 4u, sizeof(ip115_ctrl) - 4u, v3ip.v3_local_ccid, 0u, 1u, avps, off,
                             &inner_len) == 0);
    assert(l2tp_dispatch_incoming(ip115_socks[1], NULL, NULL, 0, &v3ip, ip115_ctrl, 4u + inner_len, NULL, NULL, NULL) ==
           L2TP_DISPATCH_OK);

    uint8_t ip115_data[64];
    util_write_be32(ip115_data + 0u, v3ip.v3_local_sid);
    memcpy(ip115_data + 4u, v3ip.v3_rx_cookie, 4u);
    util_write_be32(ip115_data + 8u, 0u);
    memcpy(ip115_data + 12u, expected_ppp, sizeof(expected_ppp));
    assert(l2tp_dispatch_incoming(ip115_socks[1], NULL, NULL, 0, &v3ip, ip115_data, 12u + sizeof(expected_ppp),
                                  &endpoint, NULL, &ppp) == 17);

    struct sockaddr_storage dummy_peer;
    memset(&dummy_peer, 0, sizeof(dummy_peer));

    /* Control vs data classification must use 4-byte sid==0 for IP115 so bit-31 local_sid is never misread as T=1. */
    assert(l2tp_is_control_packet(&v3ip, ip115_ctrl, 4u + inner_len) == 1);
    assert(l2tp_is_control_packet(&v3ip, ip115_data, 12u + sizeof(expected_ppp)) == 0);
    assert(l2tp_is_control_packet(&v3ip, ip115_ctrl, 3u) == 0);
    l2tp_session_t v2s = {.version = 2};
    uint8_t v2_ctrl[2] = {0xC8u, 0x02u};
    uint8_t v2_data[2] = {0x02u, 0x02u};
    assert(l2tp_is_control_packet(&v2s, v2_ctrl, sizeof(v2_ctrl)) == 1);
    assert(l2tp_is_control_packet(&v2s, v2_data, sizeof(v2_data)) == 0);

    /* HELLO over IP115 with active ESP context must emit a 16-byte ZLB (4-byte sid=0 + 12-byte ctrl hdr). */
    off = 0u;
    assert(l2tp_avp_append_u16(avps, sizeof(avps), &off, L2TP_AVP_MSG_TYPE, L2TP_MSG_HELLO) == 0);
    util_write_be32(ip115_ctrl, 0u);
    assert(l2tpv3_ctrl_build(ip115_ctrl + 4u, sizeof(ip115_ctrl) - 4u, v3ip.v3_local_ccid, 1u, 1u, avps, off,
                             &inner_len) == 0);
    unsigned tx_before = esp_tx_count;
    last_esp_tx_len = 0u;
    assert(l2tp_dispatch_incoming(ip115_socks[1], &esp, (const struct sockaddr *)&dummy_peer, sizeof(dummy_peer),
                                  &v3ip, ip115_ctrl, 4u + inner_len, NULL, NULL, NULL) == L2TP_DISPATCH_OK);
    assert(esp_tx_count == tx_before + 1u);
    assert(last_esp_tx_len == 4u + L2TP_CTRL_HDR);
    assert(util_read_be32(last_esp_tx) == 0u);
    assert(util_read_be16(last_esp_tx + 4u) == 0xC803u);
    assert(util_read_be16(last_esp_tx + 6u) == L2TP_CTRL_HDR);
    assert(util_read_be32(last_esp_tx + 8u) == v3ip.v3_remote_ccid);

    assert(l2tp_send_ppp(ip115_socks[1], &esp, (const struct sockaddr *)&dummy_peer, sizeof(dummy_peer), &v3ip,
                         expected_ppp, sizeof(expected_ppp)) == (int)(4u + 4u + 4u + sizeof(expected_ppp)));
    close(ip115_socks[0]);
    close(ip115_socks[1]);
  }

  /* End-to-end l2tp_handshake (v3) over socketpair: SCCRQ -> SCCRP -> SCCCN -> ICRQ -> ICRP -> ICCN. */
  {
    int hs_socks[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, hs_socks) == 0);
    v3_hs_client_fd = hs_socks[1];
    v3_hs_peer_fd = hs_socks[0];
    v3_hs_client_ccid = 0u;
    v3_hs_client_sid = 0u;
    v3_hs_saw_iccn = 0;

    l2tp_session_t v3_hs = {0};
    v3_hs.version = 3;
    esp_keys_t cleartext_esp = {0};
    struct sockaddr_storage dummy_peer;
    memset(&dummy_peer, 0, sizeof(dummy_peer));
    assert(l2tp_handshake(hs_socks[1], &cleartext_esp, (const struct sockaddr *)&dummy_peer, sizeof(dummy_peer),
                          &v3_hs) == 0);
    assert(v3_hs_saw_iccn == 1);
    assert(v3_hs.version == 3);
    assert(v3_hs.v3_local_ccid == v3_hs_client_ccid && v3_hs.v3_remote_ccid == 0x2468ACE0u);
    assert(v3_hs.v3_local_sid == v3_hs_client_sid && v3_hs.v3_remote_sid == 0x13579BDFu);
    assert(v3_hs.v3_rx_cookie_len == 8u && v3_hs.v3_tx_cookie_len == 4u);
    assert(v3_hs.v3_rx_l2ss == L2TP_L2SS_DEFAULT && v3_hs.v3_tx_l2ss == L2TP_L2SS_DEFAULT);

    /* Handshake must leave transport attached so PPP transport send works immediately. */
    assert(v3_hs.esp_fd == hs_socks[1]);
    assert(v3_hs.esp == &cleartext_esp);
    assert(v3_hs.peer == (const struct sockaddr *)&dummy_peer);
    assert(v3_hs.peer_len == sizeof(dummy_peer));
    ppp_transport_t hs_ppp_transport;
    l2tp_init_ppp_transport(&v3_hs, &hs_ppp_transport, 0, 0, 0, 0, 0);
    const uint8_t lcp_probe[] = {0xffu, 0x03u, 0xc0u, 0x21u, 0x01u, 0x01u, 0x00u, 0x04u};
    unsigned hs_tx_before = esp_tx_count;
    last_esp_tx_len = 0u;
    assert(hs_ppp_transport.send_frame(hs_ppp_transport.ctx, lcp_probe, sizeof(lcp_probe)) > 0);
    assert(esp_tx_count == hs_tx_before + 1u);
    assert(last_esp_tx_len > sizeof(lcp_probe));

    v3_hs_client_fd = -1;
    v3_hs_peer_fd = -1;
    close(hs_socks[0]);
    close(hs_socks[1]);
  }

  /* Phase 3 regressions: L=1 payload trim, duplicate Hello preserves recv_nr_expected, null l2tp_send_ppp. */
  {
    l2tp_session_t s_trim;
    memset(&s_trim, 0, sizeof(s_trim));
    s_trim.version = 2;
    s_trim.peer_tunnel_id = 0x1111u;
    s_trim.peer_session_id = 0x2222u;
    const uint8_t l1_padded[] = {
        0x40u, 0x02u, 0x00u, 0x0cu, /* flags L=1, declared len = 12 (8 hdr + 4 PPP) */
        0x11u, 0x11u, 0x22u, 0x22u, 0xffu, 0x03u, 0xc0u, 0x21u, 0xaau, 0xbbu, 0xccu, 0xddu, /* 4B trailing padding */
    };
    const uint8_t *ppp_out = NULL;
    size_t ppp_len = 0u;
    assert(l2tp_data_extract_ppp(l1_padded, sizeof(l1_padded), &s_trim, &ppp_out, &ppp_len, 0) == 0);
    assert(ppp_len == 4u && ppp_out == l1_padded + 8u);

    esp_keys_t dummy_esp = {0};
    struct sockaddr_storage dpeer;
    memset(&dpeer, 0, sizeof(dpeer));
    assert(l2tp_send_ppp(-1, &dummy_esp, (const struct sockaddr *)&dpeer, sizeof(dpeer), NULL, l1_padded, 4u) == -1);

    /* Duplicate HELLO (Ns != recv_nr_expected) must send ZLB ACK without rewinding recv_nr_expected. */
    l2tp_session_t s_dup = {0};
    s_dup.version = 2;
    s_dup.tunnel_id = 10u;
    s_dup.session_id = 0u;
    s_dup.peer_tunnel_id = 20u;
    s_dup.recv_nr_expected = 5u;
    uint8_t dup_hello[32];
    size_t dh_len = 0u;
    uint8_t havps[16];
    size_t hao = 0u;
    assert(l2tp_avp_append_u16(havps, sizeof(havps), &hao, L2TP_AVP_MSG_TYPE, L2TP_MSG_HELLO) == 0);
    assert(l2tp_ctrl_build(dup_hello, sizeof(dup_hello), 20u, 0u, 2u, 1u, havps, hao, &dh_len) == 0);
    unsigned zlb_before = esp_tx_count;
    assert(l2tp_dispatch_incoming(sockets[1], &dummy_esp, (const struct sockaddr *)&dpeer, sizeof(dpeer), &s_dup,
                                  dup_hello, dh_len, NULL, NULL, NULL) == L2TP_DISPATCH_OK);
    assert(s_dup.recv_nr_expected == 5u && esp_tx_count == zlb_before + 1u);
  }

  close(sockets[0]);
  close(sockets[1]);
  return 0;
}
