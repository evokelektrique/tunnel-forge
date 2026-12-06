#ifndef TUNNEL_FORGE_IKEV1_H
#define TUNNEL_FORGE_IKEV1_H

#include "esp_udp.h"
#include "l2tp_root.h"

#include <stdint.h>
#include <sys/socket.h>

#define IKE_CONNECT_ERR_IPV6_NATT_REQUIRED (-3)
#define IKE_CONNECT_ERR_CERT_VERIFY_FAILED (-4)
#define IKE_CONNECT_ERR_CERT_INVALID (-5)

typedef struct {
  int auth_mode; /* TUNNEL_IPSEC_AUTH_NONE / PSK / CERT */
  const char *psk;
  const char *client_cert_pem;
  const char *client_key_pem;
  const char *ca_cert_pem; /* Custom CA PEM or AndroidCAStore PEM bundle */
  int has_custom_ca;       /* 1 -> emit CERTREQ for custom CA Subject DN */
  int verify_server_cert;  /* 1 -> enforce server Name, IDir, and KU/EKU checks */
} ike_auth_config_t;

typedef struct {
  uint8_t icookie[8];
  uint8_t rcookie[8];
  /** Phase-1 PRF outputs (lengths follow negotiated transforms). */
  uint8_t skeyid[32];
  size_t skeyid_len;
  uint8_t skeyid_e[32];
  size_t skeyid_e_len;
  uint8_t skeyid_a[32];
  size_t skeyid_a_len;
  uint8_t skeyid_d[32];
  size_t skeyid_d_len;
  uint8_t iv_phase1[16];
  int nat_t;
  /** Phase 1 uses AES-CBC instead of 3DES (key width in p1_aes_bits; 0 defaults to 128 when p1_aes is set). */
  int p1_aes;
  int p1_aes_bits;
  /** Phase 1 uses SHA-256 instead of SHA-1 for PRF, hashes, and IV derivation. */
  int p1_sha256;
  /** Connected UDP socket used for IKE/XFRM L2TP or ESP (-1 when Tier 2 uses root helper stream). */
  int esp_fd;
  /** Non-zero when Kernel XFRM caps TUN/PPP MTU to avoid inner UDP fragmentation past SP selectors. */
  int xfrm_max_tun_mtu;
  /** Optional heap-owned root helper session (non-NULL when root L2TP backend is active). */
  l2tp_root_t *root;
  struct sockaddr_storage peer;
  socklen_t peer_len;
} ike_session_t;

/**
 * Establishes transport for L2TP/UDP to @p server.
 * If @p psk is empty, skips IKE/IPsec and uses plaintext UDP.
 * Otherwise: IKEv1 Main Mode (PSK) with AES-128-CBC or 3DES phase-1 (MODP2048), Quick Mode ESP-UDP
 * (AES-128-CBC or 3DES-CBC / HMAC-SHA1-96). Without NAT-T, ESP+L2TP use UDP 1701 after IKE completes.
 * Returns 0 on success; fills @p esp with SPI/keys when IPsec is used.
 */
int ikev1_connect(const char *server, const char *psk, ike_session_t *ike, esp_keys_t *esp);

/**
 * Root-capable L2TP IKEv1 connect with Kernel XFRM -> raw ESP / UDP4500 -> userspace VPN fallback.
 * When @p root_cfg is NULL or !root_cfg->use_root, behaves identically to ikev1_connect().
 */
int ikev1_connect_ex(const char *server, const char *psk, ike_session_t *ike, esp_keys_t *esp,
                     const l2tp_root_config_t *root_cfg, int disable_ipv6);

/**
 * Full IKEv1 connect supporting None, PSK, and X.509 RSA Signature authentication.
 */
int ikev1_connect_auth(const char *server, const ike_auth_config_t *auth_cfg, ike_session_t *ike, esp_keys_t *esp,
                       const l2tp_root_config_t *root_cfg, int disable_ipv6);

/**
 * Best-effort encrypted ISAKMP Informational Delete for active ESP and Phase-1 SAs.
 * No-op when cleartext L2TP is used or Phase-1 keying material/socket is unavailable.
 */
void ikev1_send_delete(ike_session_t *ike, const esp_keys_t *esp);

#endif
