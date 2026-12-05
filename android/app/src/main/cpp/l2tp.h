#ifndef TUNNEL_FORGE_L2TP_H
#define TUNNEL_FORGE_L2TP_H

#include "esp_udp.h"
#include "packet_endpoint.h"
#include "ppp_comp.h"
#include "ppp_mp.h"
#include "ppp_mppe.h"
#include "ppp_vj.h"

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
  int lcp_opened;
} l2tp_session_t;

typedef struct {
  /** Set to 1 when per-profile Disable IPv6 is enabled. */
  int disable_ipv6;
  /** Negotiated network-layer flags. */
  int have_ipv4;
  int have_ipv6;
  /** Our IPv4 from IPCP (Configure-Ack / NAK-assigned); use for TUN addAddress when available. */
  uint8_t local_ip[4];
  /** Peer IPv4 from their IPCP Configure-Request option 3 (link remote), if present. */
  uint8_t peer_ip[4];
  uint8_t primary_dns[4];
  uint8_t secondary_dns[4];
  int have_ip;
  int have_primary_dns;
  int have_secondary_dns;
  /** Negotiated IPV6CP interface IDs and Phase-1 SLAAC/DHCPv6 address & DNS state. */
  uint8_t local_iid[8];
  uint8_t peer_iid[8];
  uint8_t local_ipv6[16];
  uint8_t local_ipv6_prefix_len;
  uint8_t dns1_ipv6[16];
  uint8_t dns2_ipv6[16];
  int ipv6_dns_count;
  /** Effective inner link MTU after PPP LCP MRU negotiation. */
  uint16_t link_mtu;
  /** Peer link MRU advertised via peer LCP Configure-Request (used for Multilink fragmentation). */
  uint16_t peer_mru;
  /** Non-zero when the caller provided an explicit manual MTU rather than auto negotiation. */
  int link_mtu_manual;
  /** TCP MSS clamp derived from [link_mtu] for outbound IPv4 SYN packets. */
  uint16_t tcp_mss;
  /** TCP MSS clamp derived from [link_mtu] for outbound IPv6 SYN packets. */
  uint16_t tcp_mss_v6;
  /** LCP option 8 (ACFC) accepted via peer Configure-Request: if set, omit FF 03 on outbound PPP frames. */
  int lcp_acfc;
  /** LCP option 7 (PFC) accepted via peer Configure-Request: if set, compress low-byte PPP protocol fields. */
  int lcp_pfc;
  /** Active LCP extensions policy persisted onto session for dataplane Code-Reject decisions. */
  int lcp_ext_mode;
  /** Negotiated LCP Magic-Number (option 5) and Self-Describing-Padding (option 10) flags. */
  uint32_t local_magic;
  uint32_t peer_magic;
  int lcp_magic_negotiated;
  int lcp_sdp_negotiated;
  int tcp_mss_clamp_logged;
  /** MS-CHAPv2 key derivation inputs for PPTP MPPE (zeroed when session closes). */
  int mppe_keys_ready;
  uint8_t mschapv2_hash_hash[16];
  uint8_t mschapv2_nt_response[24];
  ppp_mppe_state_t mppe;
  /** CCP software compression state (`ppp_comp_algo_t`), standalone or paired with MPPE (MPPC). */
  int ccp_algo;
  int ccp_rx_algo;
  int mppe_with_mppc;
  int comp_rx_separate;
  ppp_comp_state_t comp;
  ppp_comp_state_t comp_rx;
  /** IPCP Van Jacobson TCP/IP header compression state. */
  ppp_vj_state_t vj;
  /** RFC 1990 PPP Multilink Protocol fragmentation and reassembly state. */
  ppp_mp_state_t mp;
} ppp_session_t;

#define L2TP_DISPATCH_ERROR (-1)
#define L2TP_DISPATCH_OK 0
#define L2TP_DISPATCH_REMOTE_CLOSED 1

/**
 * L2TPv2 control handshake over ESP (or cleartext) to @p peer. Fills tunnel/session ids in @p s.
 * @return 0 on ICCN complete; -1 on I/O or protocol failure.
 */
int l2tp_handshake(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s);

/**
 * Return 1 if @p data (@p len bytes) is an L2TP control message (RFC 2661 T-bit or RFC 3931 IP Session ID == 0),
 * 0 otherwise (data frame or too short).
 */
int l2tp_is_control_packet(const l2tp_session_t *s, const uint8_t *data, size_t len);

/**
 * RFC 2661 L2TPv2 data channel: extract PPP payload (handles L/S/O bits; L=0 short header).
 * If diag != 0, rate-limited WARN on failure (dataplane); if 0, silent (e.g. recv_ppp already logs).
 */
int l2tp_data_extract_ppp(const uint8_t *plain, size_t plain_len, const l2tp_session_t *s, const uint8_t **ppp_out,
                          size_t *ppp_len_out, int diag);

/**
 * Demux one decrypted L2TP payload: control messages vs data channel PPP toward @p endpoint.
 * @return L2TP_DISPATCH_* code; REMOTE_CLOSED when peer tears down session.
 */
int l2tp_dispatch_incoming(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len,
                           l2tp_session_t *s, const uint8_t *data, size_t len, packet_endpoint_t *endpoint,
                           ppp_session_t *ppp);

/** Wrap @p ppp_len bytes in L2TP data header and esp_encrypt_send to peer. */
int l2tp_send_ppp(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s,
                  const uint8_t *ppp, size_t ppp_len);

/** Best-effort graceful close: CDN for the call, then STOPCCN for the control tunnel. */
int l2tp_send_teardown(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s);

/** Send an L2TPv2 HELLO control keepalive on the established tunnel; returns 0 or -1 with errno preserved. */
int l2tp_send_hello(int esp_fd, esp_keys_t *esp, const struct sockaddr *peer, socklen_t peer_len, l2tp_session_t *s);

#endif
