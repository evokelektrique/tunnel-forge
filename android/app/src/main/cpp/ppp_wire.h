#ifndef TUNNEL_FORGE_PPP_WIRE_H
#define TUNNEL_FORGE_PPP_WIRE_H

#include <stddef.h>
#include <stdint.h>

#define PPP_WIRE_PROTO_IP 0x0021u
#define PPP_WIRE_PROTO_VJ_COMP 0x002du
#define PPP_WIRE_PROTO_VJ_UNCOMP 0x002fu
#define PPP_WIRE_PROTO_MP 0x003du
#define PPP_WIRE_PROTO_IPV6 0x0057u
#define PPP_WIRE_PROTO_MPPE_DATA 0x00fdu
#define PPP_WIRE_PROTO_IPCP 0x8021u
#define PPP_WIRE_PROTO_IPV6CP 0x8057u
#define PPP_WIRE_PROTO_CCP 0x80fdu
#define PPP_WIRE_PROTO_LCP 0xc021u
#define PPP_WIRE_PROTO_PAP 0xc023u
#define PPP_WIRE_PROTO_CHAP 0xc223u

#define PPP_LCP_CODE_CODE_REJECT 7u
#define PPP_LCP_CODE_ECHO_REQUEST 9u
#define PPP_LCP_CODE_ECHO_REPLY 10u
#define PPP_LCP_CODE_IDENTIFICATION 12u
#define PPP_LCP_CODE_TIME_REMAINING 13u

#define PPP_LCP_OPT_MRU 1u
#define PPP_LCP_OPT_ACCM 2u
#define PPP_LCP_OPT_AUTH 3u
#define PPP_LCP_OPT_MAGIC 5u
#define PPP_LCP_OPT_PFC 7u
#define PPP_LCP_OPT_ACFC 8u
#define PPP_LCP_OPT_FCS_ALT 9u
#define PPP_LCP_OPT_SDP 10u
#define PPP_LCP_OPT_NUMBERED_MODE 11u
#define PPP_LCP_OPT_CALLBACK 13u
#define PPP_LCP_OPT_MRRU 17u
#define PPP_LCP_OPT_SHORT_SEQ 18u
#define PPP_LCP_OPT_ENDPOINT_DISC 19u

#define IPCP_OPT_VJ_COMP 2u
#define IPCP_OPT_IP_ADDRESS 3u
#define IPCP_OPT_PRIMARY_DNS 129u
#define IPCP_OPT_SECONDARY_DNS 131u

#define IPV6CP_OPT_IFACE_ID 1u
#define IPV6CP_OPT_COMP_PROTO 2u

typedef enum {
  PPP_AUTH_PAP = 0,
  PPP_AUTH_MSCHAPV2,
  PPP_AUTH_CHAP_MD5,
} ppp_auth_kind_t;

typedef struct {
  ppp_auth_kind_t auth;
  uint16_t mru;
  uint32_t magic;
  uint16_t mrru;
  uint8_t ep_class;
  uint8_t ep_len;
  uint8_t ep_addr[20];
  int include_address_control;
  int include_mru;
  int include_accm;
  int include_auth;
  int include_magic;
  int include_pfc;
  int include_acfc;
  int include_mrru;
  int include_short_seq;
  int include_endpoint_disc;
} ppp_lcp_cr_opts_t;

int ppp_lcp_build_cr_ex(uint8_t *out, size_t cap, uint8_t id, const ppp_lcp_cr_opts_t *opts);

int ppp_lcp_build_cr(uint8_t *out, size_t cap, uint8_t id, ppp_auth_kind_t auth, uint16_t mru,
                     int include_address_control, int include_accm, int include_auth, int include_mru);

void ppp_lcp_apply_conf_reject_ex(const uint8_t *lcp, size_t lcp_len, ppp_lcp_cr_opts_t *opts, int *removed_accm,
                                  int *removed_auth);

void ppp_lcp_apply_conf_reject(const uint8_t *lcp, size_t lcp_len, int *include_accm, int *include_auth,
                               int *removed_accm, int *removed_auth, int *include_mru);

int ppp_lcp_parse_u16_option(const uint8_t *lcp, size_t lcp_len, uint8_t option_type, uint16_t *val_out);

int ppp_lcp_parse_u32_option(const uint8_t *lcp, size_t lcp_len, uint8_t option_type, uint32_t *val_out);

int ppp_lcp_parse_mru(const uint8_t *lcp, size_t lcp_len, uint16_t *mru_out);

int ppp_lcp_has_option(const uint8_t *lcp, size_t lcp_len, uint8_t option_type);

int ppp_ipcp_opts_first_ipv4_option(const uint8_t *ipcp, uint16_t ipcplen, uint8_t option_type, uint8_t ip_out[4]);

int ppp_ipcp_parse_vj(const uint8_t *ipcp, uint16_t ipcplen, uint8_t *max_slot_id_out, int *comp_slot_id_out);

int ppp_ipcp_build_cr_ex(uint8_t *out, size_t cap, uint8_t id, const uint8_t ip[4], int include_address_control,
                         int include_ip_opt, const uint8_t primary_dns[4], int include_primary_dns_opt,
                         const uint8_t secondary_dns[4], int include_secondary_dns_opt, int include_vj_opt,
                         uint8_t vj_max_slot_id, int vj_comp_slot_id);

int ppp_ipcp_build_cr(uint8_t *out, size_t cap, uint8_t id, const uint8_t ip[4], int include_address_control,
                      int include_ip_opt, const uint8_t primary_dns[4], int include_primary_dns_opt,
                      const uint8_t secondary_dns[4], int include_secondary_dns_opt);

int ppp_ipv6cp_build_cr(uint8_t *out, size_t cap, uint8_t id, const uint8_t iid[8], int include_address_control);

int ppp_ipv6cp_parse_iid(const uint8_t *ipv6cp, uint16_t len, uint8_t iid_out[8]);

size_t ppp_write_frame_prefix(uint8_t *buf, size_t cap, uint16_t proto, int lcp_acfc, int lcp_pfc);

size_t ppp_ip_frame_len(size_t ip_len, int lcp_acfc, int lcp_pfc);

int ppp_build_ip_frame(uint8_t *out, size_t cap, const uint8_t *ip, size_t ip_len, int lcp_acfc, int lcp_pfc);

int ppp_build_lcp_echo_reply_frame_with_magic(uint8_t *out, size_t cap, const uint8_t *req_lcp, size_t req_len,
                                              uint32_t local_magic, int lcp_acfc, int lcp_pfc);

int ppp_build_lcp_echo_reply_frame(uint8_t *out, size_t cap, const uint8_t *req_lcp, size_t req_len, int lcp_acfc,
                                   int lcp_pfc);

int ppp_lcp_build_code_reject_frame(uint8_t *out, size_t cap, uint8_t id, const uint8_t *rejected_lcp,
                                    size_t rejected_len, int lcp_acfc, int lcp_pfc);

int ppp_lcp_build_identification_frame(uint8_t *out, size_t cap, uint8_t id, uint32_t magic, const char *msg,
                                       int lcp_acfc, int lcp_pfc);

int ppp_clamp_tcp_syn_mss(uint8_t *pkt, size_t len, uint16_t clamp_mss, uint16_t *old_mss_out, uint16_t *new_mss_out);

int ppp_fix_tun_ipv4_checksums(uint8_t *pkt, size_t len, uint8_t *fixed_proto_out);

#endif
