#ifndef TUNNEL_FORGE_L2TP_H
#define TUNNEL_FORGE_L2TP_H

#include "esp_udp.h"
#include "packet_endpoint.h"
#include "ppp.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

typedef struct {
  /** Protocol version: 0 or 2 = L2TPv2 (RFC 2661); 3 = L2TPv3 (RFC 3931). */
  int version;
  /** Nonzero for L2TPv3 over IP protocol 115 (RFC 3931 sec 4.1.1) instead of UDP 1701. */
  int v3_ip_encap;
  /** Remote tunnel/session IDs (place in outbound L2TPv2 headers toward peer). */
  uint16_t tunnel_id;
  uint16_t session_id;
  /** Local IDs we assigned (peer places these in L2TPv2 headers toward us). */
  uint16_t peer_tunnel_id;
  uint16_t peer_session_id;
  /** L2TPv3 (RFC 3931) 32-bit Control Connection IDs and Session IDs. */
  uint32_t v3_local_ccid;
  uint32_t v3_remote_ccid;
  uint32_t v3_local_sid;
  uint32_t v3_remote_sid;
  /** L2TPv3 (RFC 3931) per-direction session cookies (0, 4, or 8 bytes) and L2-Specific Sublayer. */
  uint8_t v3_tx_cookie[8];
  uint8_t v3_tx_cookie_len;
  uint8_t v3_rx_cookie[8];
  uint8_t v3_rx_cookie_len;
  uint8_t v3_tx_l2ss;
  uint8_t v3_rx_l2ss;
  uint32_t v3_tx_seq;
  /** Control-plane sequence: next Ns to send; Nr to send (= last peer Ns + 1 mod 2^16). */
  uint16_t send_ns;
  uint16_t recv_nr_expected;
  /** Bound lower-layer transport context for persistent PPP transport adapter callbacks. */
  int esp_fd;
  esp_keys_t *esp;
  const struct sockaddr *peer;
  socklen_t peer_len;
} l2tp_session_t;

#define L2TP_DISPATCH_ERROR (-1)
#define L2TP_DISPATCH_OK 0
#define L2TP_DISPATCH_REMOTE_CLOSED 1

/** Attach ESP/UDP peer transport context to @p s for persistent PPP adapter callbacks. */
void l2tp_attach_transport(l2tp_session_t *s, int esp_fd, esp_keys_t *esp, const struct sockaddr *peer,
                           socklen_t peer_len);

/** Initialize a persistent ppp_transport_t adapter backed by @p s (requires l2tp_attach_transport). */
void l2tp_init_ppp_transport(l2tp_session_t *s, ppp_transport_t *transport, int auth_policy, int lcp_ext_mode,
                             int sw_compression_mode, int multilink_mode, int disable_ipv6);

/**
 * L2TPv2/v3 control handshake over ESP (or cleartext) to @p peer. Fills tunnel/session ids in @p s.
 * @return 0 on ICCN complete; -1 on I/O or protocol failure.
 */
int l2tp_handshake(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s);

/**
 * Return 1 if @p data (@p len bytes) is an L2TP control message (RFC 2661 T-bit or RFC 3931 IP Session ID == 0),
 * 0 otherwise (data frame or too short).
 */
int l2tp_is_control_packet(const l2tp_session_t *s, const uint8_t *data, size_t len);

/**
 * RFC 2661/3931 L2TP data channel: extract PPP payload (handles L/S/O bits; L=0 short header).
 * If diag != 0, rate-limited WARN on failure (dataplane); if 0, silent.
 */
int l2tp_data_extract_ppp(const uint8_t *plain, size_t plain_len, const l2tp_session_t *s, const uint8_t **ppp_out,
                          size_t *ppp_len_out, int diag);

/**
 * Demux one decrypted L2TP payload: control messages vs data channel PPP toward @p endpoint.
 * @return L2TP_DISPATCH_* code; REMOTE_CLOSED when peer tears down session.
 */
int l2tp_dispatch_incoming(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len,
                           l2tp_session_t *s, const uint8_t *data, size_t len, packet_endpoint_t *endpoint,
                           ppp_transport_t *ppp_transport, ppp_session_t *ppp);

/** Wrap @p ppp_len bytes in L2TP data header and esp_encrypt_send to peer. */
int l2tp_send_ppp(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s,
                  const uint8_t *ppp, size_t ppp_len);

/** Best-effort graceful close: CDN for the call, then STOPCCN for the control tunnel. */
int l2tp_send_teardown(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s);

/** Send an L2TPv2/v3 HELLO control keepalive on the established tunnel; returns 0 or -1 with errno preserved. */
int l2tp_send_hello(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s);

#endif
