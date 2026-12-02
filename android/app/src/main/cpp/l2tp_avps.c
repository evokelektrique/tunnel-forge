/*
 * Walk L2TP control-message AVPs (RFC 2661 & RFC 3931): message type, Result Code, Ns/Nr, and helpers for
 * handshake success/failure parsing.
 */
#include "l2tp_avps.h"

#include "util_endian.h"

#include <string.h>

static int l2tp_avp_append_raw_flags(uint8_t *buf, size_t cap, size_t *off, uint16_t attr_type, const void *value,
                                     size_t value_len, int mandatory) {
  if (buf == NULL || off == NULL || (value_len > 0u && value == NULL))
    return -1;
  if (value_len > 0x03ffu - 6u)
    return -1;
  size_t total = 6u + value_len;
  if (*off > cap || cap - *off < total)
    return -1;
  uint16_t m_bit = mandatory ? 0x8000u : 0u;
  util_write_be16(buf + *off + 0, (uint16_t)(m_bit | total));
  util_write_be16(buf + *off + 2, 0);
  util_write_be16(buf + *off + 4, attr_type);
  if (value_len > 0u)
    memcpy(buf + *off + 6, value, value_len);
  *off += total;
  return 0;
}

int l2tp_avp_append_bytes(uint8_t *buf, size_t cap, size_t *off, uint16_t attr_type, const void *value,
                          size_t value_len, int mandatory) {
  return l2tp_avp_append_raw_flags(buf, cap, off, attr_type, value, value_len, mandatory);
}

int l2tp_avp_append_u16_flags(uint8_t *buf, size_t cap, size_t *off, uint16_t attr_type, uint16_t value,
                              int mandatory) {
  uint8_t tmp[2];
  util_write_be16(tmp, value);
  return l2tp_avp_append_raw_flags(buf, cap, off, attr_type, tmp, sizeof(tmp), mandatory);
}

int l2tp_avp_append_u16(uint8_t *buf, size_t cap, size_t *off, uint16_t attr_type, uint16_t value) {
  return l2tp_avp_append_u16_flags(buf, cap, off, attr_type, value, 1);
}

int l2tp_avp_append_u32_flags(uint8_t *buf, size_t cap, size_t *off, uint16_t attr_type, uint32_t value,
                              int mandatory) {
  uint8_t tmp[4];
  util_write_be32(tmp, value);
  return l2tp_avp_append_raw_flags(buf, cap, off, attr_type, tmp, sizeof(tmp), mandatory);
}

int l2tp_avp_append_u32(uint8_t *buf, size_t cap, size_t *off, uint16_t attr_type, uint32_t value) {
  return l2tp_avp_append_u32_flags(buf, cap, off, attr_type, value, 1);
}

int l2tp_avp_append_result(uint8_t *buf, size_t cap, size_t *off, uint16_t result_code, uint16_t error_code) {
  uint8_t tmp[4];
  util_write_be16(tmp + 0, result_code);
  util_write_be16(tmp + 2, error_code);
  return l2tp_avp_append_raw_flags(buf, cap, off, L2TP_AVP_RESULT_CODE, tmp, sizeof(tmp), 1);
}

int l2tp_ctrl_build(uint8_t *out, size_t cap, uint16_t tunnel_id, uint16_t session_id, uint16_t ns, uint16_t nr,
                    const uint8_t *avps, size_t avp_len, size_t *out_len) {
  if (out == NULL || out_len == NULL)
    return -1;
  if (avp_len > 0 && avps == NULL)
    return -1;
  size_t total = L2TP_CTRL_HDR + avp_len;
  if (total > cap || total > UINT16_MAX)
    return -1;
  util_write_be16(out + 0, 0xC802);
  util_write_be16(out + 2, (uint16_t)total);
  util_write_be16(out + 4, tunnel_id);
  util_write_be16(out + 6, session_id);
  util_write_be16(out + 8, ns);
  util_write_be16(out + 10, nr);
  if (avp_len > 0)
    memcpy(out + L2TP_CTRL_HDR, avps, avp_len);
  *out_len = total;
  return 0;
}

int l2tpv3_ctrl_build(uint8_t *out, size_t cap, uint32_t ccid, uint16_t ns, uint16_t nr, const uint8_t *avps,
                      size_t avp_len, size_t *out_len) {
  if (out == NULL || out_len == NULL)
    return -1;
  if (avp_len > 0 && avps == NULL)
    return -1;
  size_t total = L2TP_CTRL_HDR + avp_len;
  if (total > cap || total > UINT16_MAX)
    return -1;
  util_write_be16(out + 0, 0xC803u);
  util_write_be16(out + 2, (uint16_t)total);
  util_write_be32(out + 4, ccid);
  util_write_be16(out + 8, ns);
  util_write_be16(out + 10, nr);
  if (avp_len > 0)
    memcpy(out + L2TP_CTRL_HDR, avps, avp_len);
  *out_len = total;
  return 0;
}

int l2tp_avp_first_u16(const uint8_t *pkt, size_t len, uint16_t attr_type, uint16_t *out) {
  if (pkt == NULL || out == NULL || len < L2TP_CTRL_HDR)
    return -1;
  size_t off = L2TP_CTRL_HDR;
  while (off + 6 <= len) {
    uint16_t h = util_read_be16(pkt + off);
    uint16_t alen = (uint16_t)(h & 0x03ffu);
    if (alen < 6 || off + alen > len)
      return -1;
    uint16_t atype = util_read_be16(pkt + off + 4);
    if (atype == attr_type && alen >= 8) {
      *out = util_read_be16(pkt + off + 6);
      return 0;
    }
    off += alen;
  }
  return -1;
}

int l2tp_avp_first_u32(const uint8_t *pkt, size_t len, uint16_t attr_type, uint32_t *out) {
  if (pkt == NULL || out == NULL || len < L2TP_CTRL_HDR)
    return -1;
  size_t off = L2TP_CTRL_HDR;
  while (off + 6 <= len) {
    uint16_t h = util_read_be16(pkt + off);
    uint16_t alen = (uint16_t)(h & 0x03ffu);
    if (alen < 6 || off + alen > len)
      return -1;
    uint16_t atype = util_read_be16(pkt + off + 4);
    if (atype == attr_type && alen >= 10) {
      *out = util_read_be32(pkt + off + 6);
      return 0;
    }
    off += alen;
  }
  return -1;
}

int l2tp_avp_first_bytes(const uint8_t *pkt, size_t len, uint16_t attr_type, uint8_t *out, size_t out_cap,
                         size_t *out_len) {
  if (pkt == NULL || out_len == NULL || len < L2TP_CTRL_HDR)
    return -1;
  *out_len = 0u;
  size_t off = L2TP_CTRL_HDR;
  while (off + 6 <= len) {
    uint16_t h = util_read_be16(pkt + off);
    uint16_t alen = (uint16_t)(h & 0x03ffu);
    if (alen < 6 || off + alen > len)
      return -1;
    uint16_t atype = util_read_be16(pkt + off + 4);
    if (atype == attr_type) {
      size_t vlen = (size_t)(alen - 6u);
      if (vlen > out_cap || (vlen > 0u && out == NULL))
        return -1;
      if (vlen > 0u)
        memcpy(out, pkt + off + 6, vlen);
      *out_len = vlen;
      return 0;
    }
    off += alen;
  }
  return 1;
}

int l2tp_avp_pw_cap_contains(const uint8_t *pkt, size_t len, uint16_t pw_type) {
  if (pkt == NULL || len < L2TP_CTRL_HDR)
    return -1;
  size_t off = L2TP_CTRL_HDR;
  while (off + 6 <= len) {
    uint16_t h = util_read_be16(pkt + off);
    uint16_t alen = (uint16_t)(h & 0x03ffu);
    if (alen < 6 || off + alen > len)
      return -1;
    uint16_t atype = util_read_be16(pkt + off + 4);
    if (atype == L2TP_AVP_PW_CAP_LIST) {
      size_t vlen = (size_t)(alen - 6u);
      if (vlen == 0u || (vlen % 2u) != 0u)
        return -1;
      for (size_t i = 0u; i < vlen; i += 2u) {
        if (util_read_be16(pkt + off + 6u + i) == pw_type)
          return 0;
      }
      return -1;
    }
    off += alen;
  }
  return 1;
}

int l2tp_ctrl_msg_type(const uint8_t *pkt, size_t len, uint16_t *mt) {
  return l2tp_avp_first_u16(pkt, len, L2TP_AVP_MSG_TYPE, mt);
}

int l2tp_ctrl_get_ns_nr(const uint8_t *pkt, size_t len, uint16_t *ns, uint16_t *nr) {
  if (pkt == NULL || ns == NULL || nr == NULL || len < L2TP_CTRL_HDR)
    return -1;
  *ns = util_read_be16(pkt + 8);
  *nr = util_read_be16(pkt + 10);
  return 0;
}

int l2tp_ctrl_result_ok(const uint8_t *pkt, size_t len) {
  if (len < L2TP_CTRL_HDR)
    return -1;
  size_t off = L2TP_CTRL_HDR;
  while (off + 6 <= len) {
    uint16_t h = util_read_be16(pkt + off);
    uint16_t alen = (uint16_t)(h & 0x03ffu);
    if (alen < 6 || off + alen > len)
      return -1;
    uint16_t atype = util_read_be16(pkt + off + 4);
    if (atype == L2TP_AVP_RESULT_CODE) {
      if (alen < 10)
        return -1;
      uint16_t result = util_read_be16(pkt + off + 6);
      if (result != 0)
        return -1;
      return 0;
    }
    off += alen;
  }
  return 0;
}

int l2tp_ctrl_result_details(const uint8_t *pkt, size_t len, uint16_t *result_code, uint16_t *error_code,
                             char *error_msg, size_t error_msg_cap) {
  if (pkt == NULL || len < L2TP_CTRL_HDR)
    return -1;
  if (result_code != NULL)
    *result_code = 0;
  if (error_code != NULL)
    *error_code = 0;
  if (error_msg != NULL && error_msg_cap > 0)
    error_msg[0] = '\0';

  size_t off = L2TP_CTRL_HDR;
  while (off + 6 <= len) {
    uint16_t h = util_read_be16(pkt + off);
    uint16_t alen = (uint16_t)(h & 0x03ffu);
    if (alen < 6 || off + alen > len)
      return -1;
    uint16_t atype = util_read_be16(pkt + off + 4);
    if (atype == L2TP_AVP_RESULT_CODE) {
      size_t vlen = (size_t)(alen - 6u);
      if (vlen < 2)
        return -1;
      if (result_code != NULL)
        *result_code = util_read_be16(pkt + off + 6);
      if (vlen >= 4 && error_code != NULL)
        *error_code = util_read_be16(pkt + off + 8);
      if (vlen > 4 && error_msg != NULL && error_msg_cap > 0) {
        size_t msg_len = vlen - 4u;
        size_t copy_len = msg_len < (error_msg_cap - 1u) ? msg_len : (error_msg_cap - 1u);
        memcpy(error_msg, pkt + off + 10, copy_len);
        error_msg[copy_len] = '\0';
      }
      return 0;
    }
    off += alen;
  }
  return 1;
}
