#ifndef TUNNEL_FORGE_L2TP_AVPS_H
#define TUNNEL_FORGE_L2TP_AVPS_H

#include <stddef.h>
#include <stdint.h>

#define L2TP_AVP_MSG_TYPE 0
#define L2TP_AVP_RESULT_CODE 1
#define L2TP_AVP_HOST_NAME 7
#define L2TP_AVP_ASSIGNED_TUNNEL 9
#define L2TP_AVP_RECV_WINDOW 10
#define L2TP_AVP_ASSIGNED_SESSION 14
#define L2TP_AVP_CALL_SERIAL 15
#define L2TP_AVP_FRAMING_TYPE 19
#define L2TP_AVP_TX_CONNECT_SPEED 24

/* RFC 3931 (L2TPv3) AVPs */
#define L2TP_AVP_ROUTER_ID 60
#define L2TP_AVP_ASSIGNED_CCID 61
#define L2TP_AVP_PW_CAP_LIST 62
#define L2TP_AVP_REMOTE_SESSION_ID 63
#define L2TP_AVP_LOCAL_SESSION_ID 64
#define L2TP_AVP_ASSIGNED_COOKIE 65
#define L2TP_AVP_PW_TYPE 68
#define L2TP_AVP_L2_SPEC_SUBLAYER 69
#define L2TP_AVP_DATA_SEQUENCING 70

#define L2TP_PW_TYPE_PPP 0x0007u
#define L2TP_L2SS_NONE 0u
#define L2TP_L2SS_DEFAULT 1u

#define L2TP_MSG_SCCRQ 1
#define L2TP_MSG_SCCRP 2
#define L2TP_MSG_SCCCN 3
#define L2TP_MSG_STOPCCN 4
#define L2TP_MSG_HELLO 6
#define L2TP_MSG_ICRQ 10
#define L2TP_MSG_ICRP 11
#define L2TP_MSG_ICCN 12
#define L2TP_MSG_CDN 14
#define L2TP_MSG_SLI 16
#define L2TP_MSG_ACK 20

/** Minimum L2TP control header size (flags/ver, len, tid/ccid, sid/ccid_lo, ns, nr). */
#define L2TP_CTRL_HDR 12

/** Append a mandatory uint16 AVP to an AVP buffer. */
int l2tp_avp_append_u16(uint8_t *buf, size_t cap, size_t *off, uint16_t attr_type, uint16_t value);

/** Append a uint16 AVP with explicit Mandatory (M) flag. */
int l2tp_avp_append_u16_flags(uint8_t *buf, size_t cap, size_t *off, uint16_t attr_type, uint16_t value,
                              int mandatory);

/** Append a mandatory uint32 AVP to an AVP buffer. */
int l2tp_avp_append_u32(uint8_t *buf, size_t cap, size_t *off, uint16_t attr_type, uint32_t value);

/** Append a uint32 AVP with explicit Mandatory (M) flag. */
int l2tp_avp_append_u32_flags(uint8_t *buf, size_t cap, size_t *off, uint16_t attr_type, uint32_t value,
                              int mandatory);

/** Append an arbitrary byte-slice AVP with explicit Mandatory (M) flag. */
int l2tp_avp_append_bytes(uint8_t *buf, size_t cap, size_t *off, uint16_t attr_type, const void *value,
                          size_t value_len, int mandatory);

/** Append a mandatory Result Code AVP with result+error and no message. */
int l2tp_avp_append_result(uint8_t *buf, size_t cap, size_t *off, uint16_t result_code, uint16_t error_code);

/** Build an L2TPv2 control packet around a prebuilt AVP buffer. */
int l2tp_ctrl_build(uint8_t *out, size_t cap, uint16_t tunnel_id, uint16_t session_id, uint16_t ns, uint16_t nr,
                    const uint8_t *avps, size_t avp_len, size_t *out_len);

/** Build an L2TPv3 (RFC 3931) control packet around a prebuilt AVP buffer. */
int l2tpv3_ctrl_build(uint8_t *out, size_t cap, uint32_t ccid, uint16_t ns, uint16_t nr, const uint8_t *avps,
                      size_t avp_len, size_t *out_len);

/** Find first AVP of [attr_type] with value length >= 2; read first u16 of value into [out]. */
int l2tp_avp_first_u16(const uint8_t *pkt, size_t len, uint16_t attr_type, uint16_t *out);

/** Find first AVP of [attr_type] with value length >= 4; read first u32 of value into [out]. */
int l2tp_avp_first_u32(const uint8_t *pkt, size_t len, uint16_t attr_type, uint32_t *out);

/**
 * Find first AVP of [attr_type] and copy its value bytes.
 * Returns 0 on success, 1 when AVP is absent, -1 on malformed framing or value_len > out_cap.
 */
int l2tp_avp_first_bytes(const uint8_t *pkt, size_t len, uint16_t attr_type, uint8_t *out, size_t out_cap,
                         size_t *out_len);

/**
 * Check Pseudowire Capabilities List AVP (type 62) for [pw_type].
 * Returns 0 if found, 1 if AVP absent, -1 if present without [pw_type] or malformed.
 */
int l2tp_avp_pw_cap_contains(const uint8_t *pkt, size_t len, uint16_t pw_type);

/** Read Result Code AVP (type 1): returns 0 if absent or result code is 0; -1 on error/nonzero. */
int l2tp_ctrl_result_ok(const uint8_t *pkt, size_t len);

/**
 * Read Result Code AVP (type 1) details.
 * Returns:
 *   0 when AVP is present and parsed,
 *   1 when AVP is absent,
 *  -1 on malformed AVP.
 */
int l2tp_ctrl_result_details(const uint8_t *pkt, size_t len, uint16_t *result_code, uint16_t *error_code,
                             char *error_msg, size_t error_msg_cap);

/** Message Type AVP (type 0) value. */
int l2tp_ctrl_msg_type(const uint8_t *pkt, size_t len, uint16_t *mt);

/** Read Ns/Nr from fixed control header (after 12-byte prefix). @return 0 on success. */
int l2tp_ctrl_get_ns_nr(const uint8_t *pkt, size_t len, uint16_t *ns, uint16_t *nr);

#endif
