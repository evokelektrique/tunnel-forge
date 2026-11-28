#include "../../android/app/src/main/cpp/ppp_wire.h"
#include "../../android/app/src/main/cpp/util_endian.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int lcp_has_option(const uint8_t *ppp, size_t len, uint8_t want_type) {
  size_t p = 0;
  if (len >= 2u && ppp[0] == 0xffu && ppp[1] == 0x03u) p += 2u;
  if (p + 6u > len) return 0;
  if (util_read_be16(ppp + p) != PPP_WIRE_PROTO_LCP) return 0;
  p += 2u;
  uint16_t lcp_len = util_read_be16(ppp + p + 2u);
  if (lcp_len < 4u || p + (size_t)lcp_len > len) return 0;
  size_t i = p + 4u;
  size_t end = p + (size_t)lcp_len;
  while (i + 2u <= end) {
    uint8_t t = ppp[i];
    uint8_t ol = ppp[i + 1u];
    if (ol < 2u || i + (size_t)ol > end) break;
    if (t == want_type) return 1;
    i += (size_t)ol;
  }
  return 0;
}

static int lcp_read_mru(const uint8_t *ppp, size_t len, uint16_t *mru_out) {
  size_t p = 0;
  if (len >= 2u && ppp[0] == 0xffu && ppp[1] == 0x03u) p += 2u;
  if (p + 10u > len) return -1;
  if (util_read_be16(ppp + p) != PPP_WIRE_PROTO_LCP) return -1;
  p += 2u;
  uint16_t lcp_len = util_read_be16(ppp + p + 2u);
  if (lcp_len < 8u || p + (size_t)lcp_len > len) return -1;
  size_t i = p + 4u;
  size_t end = p + (size_t)lcp_len;
  while (i + 4u <= end) {
    uint8_t t = ppp[i];
    uint8_t ol = ppp[i + 1u];
    if (ol < 2u || i + (size_t)ol > end) break;
    if (t == 1u && ol >= 4u) {
      if (mru_out != NULL) *mru_out = util_read_be16(ppp + i + 2u);
      return 0;
    }
    i += (size_t)ol;
  }
  return -1;
}

static int test_selected_mru_is_preserved(void) {
  uint8_t cr[128];
  uint16_t parsed_mru = 0;
  const uint16_t selected_mru = 1450u;

  int n = ppp_lcp_build_cr(cr, sizeof(cr), 1, PPP_AUTH_MSCHAPV2, selected_mru, 1, 1, 1, 1);
  if (n <= 0) return 1;
  if (lcp_read_mru(cr, (size_t)n, &parsed_mru) != 0) return 2;
  if (parsed_mru != selected_mru) return 3;

  n = ppp_lcp_build_cr(cr, sizeof(cr), 2, PPP_AUTH_CHAP_MD5, selected_mru, 1, 1, 0, 1);
  if (n <= 0) return 4;
  if (lcp_read_mru(cr, (size_t)n, &parsed_mru) != 0) return 5;
  if (parsed_mru != selected_mru) return 6;
  return 0;
}

static int test_reject_accm_and_auth_strips_future_cr(void) {
  uint8_t cr[128];
  int include_accm = 1;
  int include_auth = 1;
  int removed_accm = 0;
  int removed_auth = 0;

  int n = ppp_lcp_build_cr(cr, sizeof(cr), 1, PPP_AUTH_MSCHAPV2, 1500, 1, include_accm, include_auth, 1);
  if (n <= 0) return 1;
  if (!lcp_has_option(cr, (size_t)n, 1) || !lcp_has_option(cr, (size_t)n, 2) || !lcp_has_option(cr, (size_t)n, 3)) return 2;

  const uint8_t conf_reject[] = {
      0x04, 0x01, 0x00, 0x0f,
      0x02, 0x06, 0x00, 0x00, 0x00, 0x00,
      0x03, 0x05, 0xc2, 0x23, 0x81,
  };
  ppp_lcp_apply_conf_reject(conf_reject, sizeof(conf_reject), &include_accm, &include_auth, &removed_accm,
                            &removed_auth, NULL);
  if (include_accm != 0 || include_auth != 0 || removed_accm != 1 || removed_auth != 1) return 3;

  n = ppp_lcp_build_cr(cr, sizeof(cr), 2, PPP_AUTH_MSCHAPV2, 1500, 1, include_accm, include_auth, 1);
  if (n <= 0) return 4;
  if (!lcp_has_option(cr, (size_t)n, 1)) return 5;
  if (lcp_has_option(cr, (size_t)n, 2)) return 6;
  if (lcp_has_option(cr, (size_t)n, 3)) return 7;
  return 0;
}

static int test_reject_unrelated_option_keeps_accm_and_auth(void) {
  int include_accm = 1;
  int include_auth = 1;
  int removed_accm = 1;
  int removed_auth = 1;
  const uint8_t conf_reject[] = {
      0x04, 0x05, 0x00, 0x08,
      0x05, 0x04, 0x12, 0x34,
  };
  ppp_lcp_apply_conf_reject(conf_reject, sizeof(conf_reject), &include_accm, &include_auth, &removed_accm,
                            &removed_auth, NULL);
  if (include_accm != 1 || include_auth != 1 || removed_accm != 0 || removed_auth != 0) return 1;
  return 0;
}

static int test_small_caps_reject_truncated_lcp_frames(void) {
  uint8_t cr[64];

  if (ppp_lcp_build_cr(cr, 39u, 1, PPP_AUTH_MSCHAPV2, 1500, 1, 1, 1, 1) != -1) return 1;
  if (ppp_lcp_build_cr(cr, 35u, 1, PPP_AUTH_MSCHAPV2, 1500, 0, 1, 1, 1) != -1) return 2;
  if (ppp_lcp_build_cr(cr, 40u, 1, PPP_AUTH_MSCHAPV2, 1500, 1, 1, 1, 1) <= 0) return 3;
  if (ppp_lcp_build_cr(cr, 36u, 1, PPP_AUTH_MSCHAPV2, 1500, 0, 1, 1, 1) <= 0) return 4;

  return 0;
}

static int test_lcp_mru_and_option_helpers(void) {
  const uint8_t lcp_with_mru_and_auth[] = {
      0x01, 0x01, 0x00, 0x0d,
      0x01, 0x04, 0x05, 0x78, /* MRU 1400 */
      0x03, 0x05, 0xc2, 0x23, 0x81,
  };
  uint16_t mru = 0;
  if (ppp_lcp_parse_mru(lcp_with_mru_and_auth, sizeof(lcp_with_mru_and_auth), &mru) != 0) return 1;
  if (mru != 1400u) return 2;
  if (!ppp_lcp_has_option(lcp_with_mru_and_auth, sizeof(lcp_with_mru_and_auth), 3u)) return 3;
  if (ppp_lcp_has_option(lcp_with_mru_and_auth, sizeof(lcp_with_mru_and_auth), 2u)) return 4;

  const uint8_t lcp_no_mru[] = {0x03, 0x01, 0x00, 0x08, 0x03, 0x04, 0xc0, 0x23};
  if (ppp_lcp_parse_mru(lcp_no_mru, sizeof(lcp_no_mru), &mru) != -1) return 5;
  if (!ppp_lcp_has_option(lcp_no_mru, sizeof(lcp_no_mru), 3u)) return 6;

  const uint8_t lcp_bad_mru_len[] = {0x01, 0x01, 0x00, 0x09, 0x01, 0x05, 0x05, 0x78, 0x00};
  if (ppp_lcp_parse_mru(lcp_bad_mru_len, sizeof(lcp_bad_mru_len), &mru) != -1) return 7;
  return 0;
}

static int test_lcp_extensions_and_multilink_wire(void) {
  uint8_t cr[128];
  ppp_lcp_cr_opts_t opts;
  memset(&opts, 0, sizeof(opts));
  opts.auth = PPP_AUTH_MSCHAPV2;
  opts.mru = 1450u;
  opts.magic = 0x12345678u;
  opts.mrru = 1500u;
  opts.ep_class = 1u;
  opts.ep_len = 8u;
  for (uint8_t k = 0u; k < 8u; k++)
    opts.ep_addr[k] = (uint8_t)(k + 1u);
  opts.include_address_control = 1;
  opts.include_mru = 1;
  opts.include_accm = 1;
  opts.include_magic = 1;
  opts.include_pfc = 1;
  opts.include_acfc = 1;
  opts.include_mrru = 1;
  opts.include_short_seq = 1;
  opts.include_endpoint_disc = 1;

  int n = ppp_lcp_build_cr_ex(cr, sizeof(cr), 9u, &opts);
  if (n <= 0) return 1;
  if (!lcp_has_option(cr, (size_t)n, PPP_LCP_OPT_MAGIC)) return 2;
  if (!lcp_has_option(cr, (size_t)n, PPP_LCP_OPT_PFC)) return 3;
  if (!lcp_has_option(cr, (size_t)n, PPP_LCP_OPT_ACFC)) return 4;
  if (!lcp_has_option(cr, (size_t)n, PPP_LCP_OPT_MRRU)) return 5;
  if (!lcp_has_option(cr, (size_t)n, PPP_LCP_OPT_SHORT_SEQ)) return 6;
  if (!lcp_has_option(cr, (size_t)n, PPP_LCP_OPT_ENDPOINT_DISC)) return 7;

  uint32_t magic = 0u;
  uint16_t mrru = 0u;
  if (ppp_lcp_parse_u32_option(cr + 4u, (size_t)(n - 4), PPP_LCP_OPT_MAGIC, &magic) != 0 || magic != 0x12345678u)
    return 8;
  if (ppp_lcp_parse_u16_option(cr + 4u, (size_t)(n - 4), PPP_LCP_OPT_MRRU, &mrru) != 0 || mrru != 1500u) return 9;

  /* Configure-Reject of PFC/ACFC/MRRU strips those options cleanly. */
  const uint8_t rej[] = {0x04, 0x09, 0x00, 0x0c, PPP_LCP_OPT_PFC, 0x02, PPP_LCP_OPT_ACFC, 0x02, PPP_LCP_OPT_MRRU, 0x04, 0x05, 0xdc};
  ppp_lcp_apply_conf_reject_ex(rej, sizeof(rej), &opts, NULL, NULL);
  if (opts.include_pfc || opts.include_acfc || opts.include_mrru) return 10;
  if (!opts.include_magic || !opts.include_short_seq || !opts.include_endpoint_disc) return 11;

  /* Echo-Reply with local magic & Code-Reject for Identification. */
  const uint8_t echo_req[] = {PPP_LCP_CODE_ECHO_REQUEST, 0x2au, 0x00, 0x0c, 0xaa, 0xbb, 0xcc, 0xdd, 'h', 'i', '!', '?'};
  uint8_t erep[64];
  int er = ppp_build_lcp_echo_reply_frame_with_magic(erep, sizeof(erep), echo_req, sizeof(echo_req), 0x12345678u, 0, 0);
  if (er != 16 || util_read_be32(erep + 8u) != 0x12345678u) return 12;

  const uint8_t ident[] = {PPP_LCP_CODE_IDENTIFICATION, 0x05u, 0x00, 0x0a, 0xaa, 0xbb, 0xcc, 0xdd, 'T', 'F'};
  uint8_t crej[64];
  int crl = ppp_lcp_build_code_reject_frame(crej, sizeof(crej), 0x01u, ident, sizeof(ident), 0, 0);
  if (crl != 18 || crej[4] != PPP_LCP_CODE_CODE_REJECT || crej[8] != PPP_LCP_CODE_IDENTIFICATION) return 13;
  return 0;
}

int main(void) {
  int rc = test_selected_mru_is_preserved();
  if (rc != 0) {
    fprintf(stderr, "test_selected_mru_is_preserved failed: %d\n", rc);
    return 1;
  }
  rc = test_reject_accm_and_auth_strips_future_cr();
  if (rc != 0) {
    fprintf(stderr, "test_reject_accm_and_auth_strips_future_cr failed: %d\n", rc);
    return 1;
  }
  rc = test_reject_unrelated_option_keeps_accm_and_auth();
  if (rc != 0) {
    fprintf(stderr, "test_reject_unrelated_option_keeps_accm_and_auth failed: %d\n", rc);
    return 1;
  }
  rc = test_small_caps_reject_truncated_lcp_frames();
  if (rc != 0) {
    fprintf(stderr, "test_small_caps_reject_truncated_lcp_frames failed: %d\n", rc);
    return 1;
  }
  rc = test_lcp_mru_and_option_helpers();
  if (rc != 0) {
    fprintf(stderr, "test_lcp_mru_and_option_helpers failed: %d\n", rc);
    return 1;
  }
  rc = test_lcp_extensions_and_multilink_wire();
  if (rc != 0) {
    fprintf(stderr, "test_lcp_extensions_and_multilink_wire failed: %d\n", rc);
    return 1;
  }
  puts("test_ppp_lcp: ok");
  return 0;
}
