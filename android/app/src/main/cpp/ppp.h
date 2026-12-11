#ifndef TUNNEL_FORGE_PPP_H
#define TUNNEL_FORGE_PPP_H

#include "packet_endpoint.h"
#include "ppp_comp.h"
#include "ppp_mp.h"
#include "ppp_mppe.h"
#include "ppp_vj.h"
#include "ppp_wire.h"

#include <stddef.h>
#include <stdint.h>

/** Return values from ppp_negotiate_over_transport() when CCP/MPPE/compression/multilink/auth negotiation fails. */
#define PPP_NEGOTIATE_MPPE_FAILED (-2)
#define PPP_NEGOTIATE_MPPE_REQUIRED_BY_PEER (-3)
#define PPP_NEGOTIATE_AUTH_MISMATCH (-4)
#define PPP_NEGOTIATE_COMPRESSION_FAILED (-5)
#define PPP_NEGOTIATE_MULTILINK_FAILED (-6)
#define PPP_NEGOTIATE_IPV6_MTU_TOO_SMALL (-7)
/** Return value from ppp_dispatch_ppp_frame_over_transport() when peer sends LCP Terminate-Request. */
#define PPP_DISPATCH_PEER_CLOSED (-2)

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
  /** Internal LCP state retained after open so late peer Configure-Nak/Reject renegotiates cleanly. */
  int lcp_opened;
  uint8_t lcp_cr_id;
  ppp_lcp_cr_opts_t lcp_cr_opts;
  /** Internal flag: non-zero when IPCP/CCP negotiation frames should be wrapped inside Multilink. */
  int mp_bundle_active;
  /** MS-CHAPv2 key derivation inputs for PPTP MPPE (zeroed when session closes). */
  int mppe_keys_ready;
  uint8_t mschapv2_hash_hash[16];
  uint8_t mschapv2_nt_response[24];
  ppp_mppe_state_t mppe;
  /** CCP software compression state (`ppp_comp_algo_t`), standalone or paired with MPPE (MPPC). */
  int ccp_algo;
  int ccp_rx_algo;
  int mppe_tx_mppc;
  int mppe_rx_mppc;
  int comp_rx_separate;
  ppp_comp_state_t comp;
  ppp_comp_state_t comp_rx;
  /** CCP RX reset-epoch state to send one Reset-Request per loss and ignore stale Reset-Acks. */
  int ccp_rx_reset_pending;
  uint8_t ccp_rx_reset_id;
  int64_t ccp_rx_reset_sent_ms;
  /** IPCP Van Jacobson TCP/IP header compression state. */
  ppp_vj_state_t vj;
  /** RFC 1990 PPP Multilink Protocol fragmentation and reassembly state. */
  ppp_mp_state_t mp;
} ppp_session_t;

/** Transport adapter seam shared by L2TP (ESP/UDP) and PPTP (Enhanced GRE over root helper). */
typedef struct {
  void *ctx;
  int (*send_frame)(void *ctx, const uint8_t *ppp, size_t len);
  /** Returns PPP frame length (>0), -1 on timeout/error, -2 on remote peer teardown. */
  int (*recv_frame)(void *ctx, uint8_t *out, size_t cap, int timeout_ms);
  int enable_mppe;
  int auth_policy;         /**< TUNNEL_PPP_AUTH_* (0 = AUTO) */
  int mppe_mode;           /**< TUNNEL_MPPE_* (0 = AUTO, 1 = ON, 2 = OFF) */
  int lcp_ext_mode;        /**< TUNNEL_PPP_POLICY_* (0 = AUTO, 2 = OFF) */
  int sw_compression_mode; /**< TUNNEL_PPP_POLICY_* (0 = AUTO, 1 = ON, 2 = OFF) */
  int multilink_mode;      /**< TUNNEL_PPP_POLICY_* (0 = AUTO, 1 = ON, 2 = OFF) */
  int disable_ipv6;        /**< Non-zero skips IPV6CP negotiation */
  int manual_mtu;          /**< Non-zero when the caller explicitly configured a manual TUN MTU */
  /** Internal binding to active session state (managed exclusively by ppp.c). */
  ppp_session_t *session;
} ppp_transport_t;

/** LCP + auth + optional CCP/MPPE (PPTP) + IPCP/IPV6CP over a persistent PPP transport adapter. */
int ppp_negotiate_over_transport(ppp_transport_t *transport, const char *user, const char *password, int tun_mtu,
                                 ppp_session_t *ppp);

/** TUN IP packet -> optional MPPE/compression/multilink -> PPP frame -> transport. */
int ppp_encapsulate_and_send_over_transport(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *ip_packet,
                                            size_t len);

/** Inbound PPP frame from transport: MPPE decrypt, IPv4/IPv6 to endpoint, CCP Reset, IPv6CP, LCP Echo. */
int ppp_dispatch_ppp_frame_over_transport(ppp_transport_t *transport, ppp_session_t *ppp, const uint8_t *frame,
                                          size_t len, packet_endpoint_t *endpoint);

/** Flush expired Multilink RX gap fragments (plus any contiguous packets behind them); returns >= 0 count or -1. */
int ppp_flush_pending_mp_over_transport(ppp_transport_t *transport, ppp_session_t *ppp, int64_t now_ms,
                                        packet_endpoint_t *endpoint);

/** Non-zero while CCP compression has queued out-of-order frames or awaits a Reset-Ack. */
int ppp_has_pending_comp_rx(const ppp_session_t *ppp);

/** Send an RFC 1661 LCP Echo-Request probe over transport; returns >= 0 or -1 with errno preserved. */
int ppp_send_lcp_echo_request_over_transport(ppp_transport_t *transport, ppp_session_t *ppp, uint8_t id);

/** Zero MPPE keys, MS-CHAPv2 secrets, and compression/VJ/multilink heap state stored in @p ppp. */
void ppp_session_clear_secrets(ppp_session_t *ppp);

#endif
