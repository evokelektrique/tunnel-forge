#include "../../android/app/src/main/cpp/l2tp_avps.h"
#include "../../android/app/src/main/cpp/util_endian.h"

#include <stdio.h>
#include <string.h>

static int fail(const char *msg) {
  fprintf(stderr, "FAIL: %s\n", msg);
  return 1;
}

int main(void) {
  /* SCCRP-like: hdr + Message Type 2 + Assigned Tunnel 0x0009 = 0x0707 */
  uint8_t pkt[64];
  memset(pkt, 0, sizeof(pkt));
  util_write_be16(pkt + 0, 0xC802);
  util_write_be16(pkt + 2, 24);
  util_write_be16(pkt + 4, 0);
  util_write_be16(pkt + 6, 0);
  util_write_be16(pkt + 8, 0);
  util_write_be16(pkt + 10, 0);
  size_t o = 12;
  util_write_be16(pkt + o, 0x8000u | (6u + 2u));
  o += 2;
  util_write_be16(pkt + o, 0);
  o += 2;
  util_write_be16(pkt + o, L2TP_AVP_MSG_TYPE);
  o += 2;
  util_write_be16(pkt + o, L2TP_MSG_SCCRP);
  o += 2;
  util_write_be16(pkt + o, 0x8000u | (6u + 2u));
  o += 2;
  util_write_be16(pkt + o, 0);
  o += 2;
  util_write_be16(pkt + o, L2TP_AVP_ASSIGNED_TUNNEL);
  o += 2;
  util_write_be16(pkt + o, 0x0707);
  o += 2;
  util_write_be16(pkt + 2, (uint16_t)o);

  uint16_t tid = 0;
  if (l2tp_avp_first_u16(pkt, o, L2TP_AVP_ASSIGNED_TUNNEL, &tid) != 0) return fail("assigned tunnel");
  if (tid != 0x0707) return fail("tid value");

  uint16_t mt = 0;
  if (l2tp_ctrl_msg_type(pkt, o, &mt) != 0) return fail("msg type");
  if (mt != L2TP_MSG_SCCRP) return fail("msg type value");

  if (l2tp_ctrl_result_ok(pkt, o) != 0) return fail("result ok");

  uint16_t ns = 0, nr = 0;
  util_write_be16(pkt + 8, 3);
  util_write_be16(pkt + 10, 9);
  if (l2tp_ctrl_get_ns_nr(pkt, o, &ns, &nr) != 0) return fail("ns nr");
  if (ns != 3 || nr != 9) return fail("ns nr values");

  memset(pkt, 0, sizeof(pkt));
  util_write_be16(pkt + 0, 0xC802);
  util_write_be16(pkt + 4, 0x1001);
  util_write_be16(pkt + 8, 7);
  util_write_be16(pkt + 10, 4);
  o = 12;
  if (l2tp_avp_append_u16(pkt, sizeof(pkt), &o, L2TP_AVP_MSG_TYPE, L2TP_MSG_HELLO) != 0) {
    return fail("append hello");
  }
  util_write_be16(pkt + 2, (uint16_t)o);
  mt = 0;
  if (l2tp_ctrl_msg_type(pkt, o, &mt) != 0) return fail("hello msg type");
  if (mt != L2TP_MSG_HELLO) return fail("hello msg type value");

  memset(pkt, 0, sizeof(pkt));
  util_write_be16(pkt + 0, 0xC802);
  util_write_be16(pkt + 4, 0x1001);
  util_write_be16(pkt + 8, 8);
  util_write_be16(pkt + 10, 5);
  o = 12;
  if (l2tp_avp_append_u16(pkt, sizeof(pkt), &o, L2TP_AVP_MSG_TYPE, L2TP_MSG_STOPCCN) != 0) {
    return fail("append stopccn");
  }
  util_write_be16(pkt + o, 0x8000u | (6u + 8u));
  o += 2u;
  util_write_be16(pkt + o, 0);
  o += 2u;
  util_write_be16(pkt + o, L2TP_AVP_RESULT_CODE);
  o += 2u;
  util_write_be16(pkt + o, 3);
  o += 2u;
  util_write_be16(pkt + o, 0);
  o += 2u;
  memcpy(pkt + o, "bye!", 4u);
  o += 4u;
  util_write_be16(pkt + 2, (uint16_t)o);
  uint16_t result_code = 0;
  uint16_t error_code = 0;
  char error_msg[16];
  error_msg[0] = '\0';
  if (l2tp_ctrl_msg_type(pkt, o, &mt) != 0) return fail("stopccn msg type");
  if (mt != L2TP_MSG_STOPCCN) return fail("stopccn msg type value");
  if (l2tp_ctrl_result_details(pkt, o, &result_code, &error_code, error_msg, sizeof(error_msg)) != 0) {
    return fail("stopccn result details");
  }
  if (result_code != 3 || error_code != 0) return fail("stopccn result values");
  if (strcmp(error_msg, "bye!") != 0) return fail("stopccn result message");

  uint8_t avps[64];
  size_t ao = 0;
  size_t pkt_len = 0;
  memset(pkt, 0, sizeof(pkt));
  if (l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_CDN) != 0) {
    return fail("append cdn msg type");
  }
  if (l2tp_avp_append_result(avps, sizeof(avps), &ao, 3, 0) != 0) {
    return fail("append cdn result");
  }
  if (l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_ASSIGNED_SESSION, 0x687f) != 0) {
    return fail("append cdn assigned session");
  }
  if (l2tp_ctrl_build(pkt, sizeof(pkt), 0x01f6, 0x01ac, 3, 2, avps, ao, &pkt_len) != 0) {
    return fail("build cdn");
  }
  if (pkt_len != 38u) return fail("cdn length");
  if (util_read_be16(pkt + 0) != 0xc802u) return fail("cdn flags");
  if (util_read_be16(pkt + 2) != pkt_len) return fail("cdn len field");
  if (util_read_be16(pkt + 4) != 0x01f6u || util_read_be16(pkt + 6) != 0x01acu) return fail("cdn ids");
  if (util_read_be16(pkt + 8) != 3u || util_read_be16(pkt + 10) != 2u) return fail("cdn ns nr");
  if (l2tp_ctrl_msg_type(pkt, pkt_len, &mt) != 0 || mt != L2TP_MSG_CDN) return fail("cdn mt");
  if (l2tp_ctrl_result_details(pkt, pkt_len, &result_code, &error_code, NULL, 0) != 0) return fail("cdn result");
  if (result_code != 3 || error_code != 0) return fail("cdn result values");
  uint16_t assigned_session = 0;
  if (l2tp_avp_first_u16(pkt, pkt_len, L2TP_AVP_ASSIGNED_SESSION, &assigned_session) != 0) {
    return fail("cdn assigned session");
  }
  if (assigned_session != 0x687fu) return fail("cdn assigned session value");

  ao = 0;
  if (l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_CALL_SERIAL, 0x01020304u) != 0) {
    return fail("append call serial");
  }
  if (ao != 10u) return fail("call serial length");
  if (util_read_be16(avps + 0) != 0x800au) return fail("call serial avp length");
  if (util_read_be16(avps + 4) != L2TP_AVP_CALL_SERIAL) return fail("call serial type");
  if (util_read_be32(avps + 6) != 0x01020304u) return fail("call serial value");

  ao = 0;
  memset(pkt, 0, sizeof(pkt));
  if (l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_STOPCCN) != 0) {
    return fail("append stop msg type");
  }
  if (l2tp_avp_append_result(avps, sizeof(avps), &ao, 6, 0) != 0) {
    return fail("append stop result");
  }
  if (l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_ASSIGNED_TUNNEL, 0x1001) != 0) {
    return fail("append stop assigned tunnel");
  }
  if (l2tp_ctrl_build(pkt, sizeof(pkt), 0x01f6, 0, 4, 2, avps, ao, &pkt_len) != 0) {
    return fail("build stopccn");
  }
  if (pkt_len != 38u) return fail("stopccn length");
  if (util_read_be16(pkt + 4) != 0x01f6u || util_read_be16(pkt + 6) != 0u) return fail("stopccn ids");
  if (l2tp_ctrl_msg_type(pkt, pkt_len, &mt) != 0 || mt != L2TP_MSG_STOPCCN) return fail("stopccn built mt");
  if (l2tp_ctrl_result_details(pkt, pkt_len, &result_code, &error_code, NULL, 0) != 0) return fail("stop result");
  if (result_code != 6 || error_code != 0) return fail("stop result values");
  uint16_t assigned_tunnel = 0;
  if (l2tp_avp_first_u16(pkt, pkt_len, L2TP_AVP_ASSIGNED_TUNNEL, &assigned_tunnel) != 0) {
    return fail("stop assigned tunnel");
  }
  if (assigned_tunnel != 0x1001u) return fail("stop assigned tunnel value");

  /* RFC 3931 (L2TPv3) header, 32-bit AVPs, bytes AVP, and PW Capabilities List. */
  ao = 0;
  memset(pkt, 0, sizeof(pkt));
  const uint8_t pw_caps[4] = {0x00u, 0x05u, 0x00u, 0x07u};
  const uint8_t cookie[8] = {0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u};
  if (l2tp_avp_append_u16(avps, sizeof(avps), &ao, L2TP_AVP_MSG_TYPE, L2TP_MSG_ICRP) != 0) {
    return fail("v3 msg type");
  }
  if (l2tp_avp_append_u32(avps, sizeof(avps), &ao, L2TP_AVP_LOCAL_SESSION_ID, 0x12345678u) != 0) {
    return fail("v3 local sid");
  }
  if (l2tp_avp_append_bytes(avps, sizeof(avps), &ao, L2TP_AVP_PW_CAP_LIST, pw_caps, sizeof(pw_caps), 1) != 0) {
    return fail("v3 pw caps");
  }
  if (l2tp_avp_append_bytes(avps, sizeof(avps), &ao, L2TP_AVP_ASSIGNED_COOKIE, cookie, sizeof(cookie), 0) != 0) {
    return fail("v3 cookie");
  }
  if (l2tpv3_ctrl_build(pkt, sizeof(pkt), 0x89ABCDEFu, 4, 3, avps, ao, &pkt_len) != 0) {
    return fail("build v3 ctrl");
  }
  if (util_read_be16(pkt + 0) != 0xC803u) return fail("v3 flags/ver");
  if (util_read_be32(pkt + 4) != 0x89ABCDEFu) return fail("v3 ccid");
  if (util_read_be16(pkt + 8) != 4u || util_read_be16(pkt + 10) != 3u) return fail("v3 ns nr");
  uint32_t got_sid32 = 0u;
  if (l2tp_avp_first_u32(pkt, pkt_len, L2TP_AVP_LOCAL_SESSION_ID, &got_sid32) != 0 || got_sid32 != 0x12345678u) {
    return fail("v3 read u32");
  }
  if (l2tp_avp_pw_cap_contains(pkt, pkt_len, L2TP_PW_TYPE_PPP) != 0) return fail("v3 pw ppp present");
  if (l2tp_avp_pw_cap_contains(pkt, pkt_len, 0x0001u) != -1) return fail("v3 pw missing rejected");
  uint8_t got_cookie[8];
  size_t got_cookie_len = 0u;
  if (l2tp_avp_first_bytes(pkt, pkt_len, L2TP_AVP_ASSIGNED_COOKIE, got_cookie, sizeof(got_cookie), &got_cookie_len) != 0 ||
      got_cookie_len != sizeof(cookie) || memcmp(got_cookie, cookie, sizeof(cookie)) != 0) {
    return fail("v3 cookie read");
  }
  if (l2tp_avp_first_bytes(pkt, pkt_len, L2TP_AVP_ROUTER_ID, got_cookie, sizeof(got_cookie), &got_cookie_len) != 1) {
    return fail("v3 absent avp");
  }

  printf("ok\n");
  return 0;
}
