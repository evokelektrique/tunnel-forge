/*
 * IKEv1 Main Mode (PSK) and Quick Mode for ESP-over-UDP (RFC 2408/2409, NAT-T RFC 3947/3948).
 * Uses mbedtls for DH (MODP2048), PRF, and phase-1 ciphers. Empty PSK selects cleartext L2TP only
 * (cleartext_l2tp); otherwise opens the shared UDP socket used for IKE and ESP.
 */
#include "ikev1.h"
#include "ikev1_internal.h"

#include "engine.h"
#include "ike_cert.h"
#include <mbedtls/constant_time.h>
#include <mbedtls/platform_util.h>

#include <android/log.h>
#include <arpa/inet.h>
#include <errno.h>
#include <mbedtls/cipher.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/dhm.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ecp.h>
#include <mbedtls/entropy.h>
#include <mbedtls/md.h>
#include <mbedtls/md5.h>
#include <mbedtls/sha1.h>
#include <mbedtls/sha256.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

#define LOG_TAG "tunnel_engine"
#define IKE_ROOT_FALLBACK (-2)
#define IKE_MAX_MSG_BYTES 16384u
#define IKE_FRAG_MAX_COUNT 16u
#define IKE_FRAG_THRESHOLD 1200u
#define IKE_FRAG_CHUNK 1160u
#if defined(TUNNEL_FORGE_DEBUG_ESP_KEYMAT) && TUNNEL_FORGE_DEBUG_ESP_KEYMAT
static unsigned s_ike_keymap_log_once;
static unsigned s_ike_keymat_variants_log_once;
#endif

#ifndef TUNNEL_FORGE_KEYMAT_VARIANT
#define TUNNEL_FORGE_KEYMAT_VARIANT 1
#endif

// Maximum IKE DH public key size (MODP4096 = 512B; ECP-384 = 96B raw X||Y).
#define IKE_DH_PUBKEY_BYTES 512

/* --- Diagnostics, sockets, ISAKMP crypto primitives (shared by Main and Quick Mode) --- */

static void ike_hex_dump(const char *prefix, const uint8_t *data, size_t len, size_t max_show) {
  size_t n = len < max_show ? len : max_show;
  char line[220];
  for (size_t i = 0; i < n; i += 16) {
    char *p = line;
    size_t rem = sizeof(line);
    int w = snprintf(p, rem, "%s +%04zu: ", prefix, i);
    if (w < 0 || (size_t)w >= rem)
      break;
    p += (size_t)w;
    rem -= (size_t)w;
    for (size_t j = 0; j < 16 && i + j < n; j++) {
      w = snprintf(p, rem, "%02x ", data[i + j]);
      if (w < 0 || (size_t)w >= rem)
        break;
      p += (size_t)w;
      rem -= (size_t)w;
    }
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "%s", line);
  }
  if (len > max_show) {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "%s ... (%zu bytes total, truncated)", prefix, len);
  }
}

static void ike_log_isakmp_summary(const char *ctx, const uint8_t *in, int inlen) {
  if (in == NULL || inlen < 28) {
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "%s: short or null packet (inlen=%d)", ctx, inlen);
    return;
  }
  uint32_t isakmp_len = util_read_be32(in + 24);
  uint32_t mid = util_read_be32(in + 20);
  tunnel_engine_log(
      ANDROID_LOG_DEBUG, LOG_TAG,
      "%s: inlen=%d isakmp_len=%u first_np=%u exch=%u flags=0x%02x msgid=%u icookie=%02x%02x... rcookie=%02x%02x...",
      ctx, inlen, isakmp_len, in[16], in[18], in[19], mid, in[0], in[1], in[8], in[9]);

  /* Cleartext payload walk is meaningless when the body is ciphertext (false "invalid payload len"). */
  if (in[19] & IKE_FLAG_ENC) {
    ike_hex_dump(ctx, in, (size_t)inlen, 128);
    return;
  }

  const uint8_t *p = in + 28;
  int left = inlen - 28;
  uint8_t np = in[16];
  for (int depth = 0; left >= 4 && np != IKE_PT_NONE && depth < 24; depth++) {
    uint16_t plen = util_read_be16(p + 2);
    if (plen < 4 || plen > (size_t)left) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "%s: invalid payload len=%u left=%d at depth=%d", ctx,
                        (unsigned)plen, left, depth);
      break;
    }
    const uint8_t *body = p + 4;
    size_t blen = plen - 4;
    if (np == IKE_PT_NOTIFY && blen >= 8) {
      uint32_t doi = util_read_be32(body);
      uint8_t proto = body[4];
      uint8_t spi_sz = body[5];
      uint16_t ntype = util_read_be16(body + 6);
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                        "%s: NOTIFY doi=%u proto=%u spi_len=%u type=%u (0x%04x) - server may reject proposal/PSK", ctx,
                        doi, proto, spi_sz, ntype, ntype);
    } else {
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "%s: payload[%d] type=%u total_len=%u body_len=%zu", ctx, depth, np,
                        (unsigned)plen, blen);
    }
    np = p[0];
    p += plen;
    left -= (int)plen;
  }
  ike_hex_dump(ctx, in, (size_t)inlen, 128);
}

static void ike_log_endpoint(const char *tag, const struct sockaddr *sa, socklen_t salen) {
  (void)salen;
  char host[INET6_ADDRSTRLEN];
  if (sa->sa_family == AF_INET) {
    const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
    if (inet_ntop(AF_INET, &sin->sin_addr, host, sizeof(host)) == NULL) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "%s: inet_ntop failed", tag);
      return;
    }
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "%s: %s:%u", tag, host, (unsigned)ntohs(sin->sin_port));
  } else if (sa->sa_family == AF_INET6) {
    const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
    if (inet_ntop(AF_INET6, &sin6->sin6_addr, host, sizeof(host)) == NULL) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "%s: inet_ntop6 failed", tag);
      return;
    }
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "%s: [%s]:%u", tag, host, (unsigned)ntohs(sin6->sin6_port));
  } else {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "%s: family=%d", tag, sa->sa_family);
  }
}

extern const uint8_t rfc3526_modp2048_p[256];
extern const uint8_t rfc3526_modp3072_p[384];
extern const uint8_t rfc3526_modp4096_p[512];

static const uint8_t k_vid_rfc3947[IKE_VID_RFC3947_LEN] = {0x4a, 0x13, 0x1c, 0x81, 0x07, 0x03, 0x58, 0x45,
                                                           0x5c, 0x57, 0x28, 0xf2, 0x0e, 0x95, 0x45, 0x2f};
static const uint8_t k_vid_frag[IKE_VID_FRAG_LEN] = {0x40, 0x48, 0xb7, 0xd5, 0x6e, 0xbc, 0xe8, 0x85, 0x25, 0xe7,
                                                     0xde, 0x7f, 0x00, 0xd6, 0xc2, 0xd3, 0x80, 0x00, 0x00, 0x00};

static int resolve_udp_candidates(const char *host, uint16_t port, int disable_ipv6, struct sockaddr_storage *outs,
                                  socklen_t *olens, size_t max_outs, size_t *out_count) {
  if (host == NULL || outs == NULL || olens == NULL || max_outs == 0u || out_count == NULL)
    return -1;
  *out_count = 0u;

  char clean_host[256];
  size_t hlen = strlen(host);
  if (hlen >= 2u && hlen < sizeof(clean_host) && host[0] == '[' && host[hlen - 1u] == ']') {
    memcpy(clean_host, host + 1u, hlen - 2u);
    clean_host[hlen - 2u] = '\0';
    host = clean_host;
  }

  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = disable_ipv6 ? AF_INET : AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  hints.ai_protocol = IPPROTO_UDP;
  struct addrinfo *res = NULL;
  char portbuf[8];
  snprintf(portbuf, sizeof(portbuf), "%u", (unsigned)port);
  int r = getaddrinfo(host, portbuf, &hints, &res);
  if (r != 0 || res == NULL) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "resolve_udp host=%s port=%s: %s", host, portbuf,
                      r ? gai_strerror(r) : "getaddrinfo returned null");
    return -1;
  }
  struct sockaddr_storage v4_cands[4];
  socklen_t v4_lens[4] = {0};
  size_t v4_count = 0u;
  struct sockaddr_storage v6_cands[4];
  socklen_t v6_lens[4] = {0};
  size_t v6_count = 0u;
  size_t total = 0u;
  for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
    if ((it->ai_family != AF_INET && it->ai_family != AF_INET6) || it->ai_addr == NULL ||
        it->ai_addrlen > sizeof(outs[0])) {
      continue;
    }
    if (disable_ipv6 && it->ai_family == AF_INET6)
      continue;
    total++;
    if (it->ai_family == AF_INET) {
      const struct sockaddr_in *cand = (const struct sockaddr_in *)it->ai_addr;
      int dup = 0;
      for (size_t j = 0u; j < v4_count; j++) {
        const struct sockaddr_in *existing = (const struct sockaddr_in *)&v4_cands[j];
        if (existing->sin_addr.s_addr == cand->sin_addr.s_addr && existing->sin_port == cand->sin_port) {
          dup = 1;
          break;
        }
      }
      if (!dup && v4_count < 4u) {
        memcpy(&v4_cands[v4_count], it->ai_addr, it->ai_addrlen);
        v4_lens[v4_count] = (socklen_t)it->ai_addrlen;
        v4_count++;
      }
    } else {
      const struct sockaddr_in6 *cand6 = (const struct sockaddr_in6 *)it->ai_addr;
      int dup = 0;
      for (size_t j = 0u; j < v6_count; j++) {
        const struct sockaddr_in6 *existing6 = (const struct sockaddr_in6 *)&v6_cands[j];
        if (memcmp(&existing6->sin6_addr, &cand6->sin6_addr, 16u) == 0 && existing6->sin6_port == cand6->sin6_port &&
            existing6->sin6_scope_id == cand6->sin6_scope_id) {
          dup = 1;
          break;
        }
      }
      if (!dup && v6_count < 4u) {
        memcpy(&v6_cands[v6_count], it->ai_addr, it->ai_addrlen);
        v6_lens[v6_count] = (socklen_t)it->ai_addrlen;
        v6_count++;
      }
    }
  }
  freeaddrinfo(res);
  for (size_t i = 0u; i < v4_count && *out_count < max_outs; i++) {
    outs[*out_count] = v4_cands[i];
    olens[*out_count] = v4_lens[i];
    (*out_count)++;
  }
  for (size_t i = 0u; i < v6_count && *out_count < max_outs; i++) {
    outs[*out_count] = v6_cands[i];
    olens[*out_count] = v6_lens[i];
    (*out_count)++;
  }
  if (*out_count == 0u) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "resolve_udp host=%s port=%s: no IP addresses", host, portbuf);
    return -1;
  }
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE resolve host=%s port=%u v4=%zu v6=%zu total=%zu", host,
                    (unsigned)port, v4_count, v6_count, total);
  return 0;
}

static int resolve_udp(const char *host, uint16_t port, int disable_ipv6, struct sockaddr_storage *out,
                       socklen_t *olen) {
  size_t count = 0u;
  return resolve_udp_candidates(host, port, disable_ipv6, out, olen, 1u, &count);
}

/* Disable kernel DF / PMTU rejection on IPv4/IPv6 UDP sockets so large ESP-over-UDP packets fragment cleanly. */
static void ike_disable_ipv4_pmtud(int fd) {
#if defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_DONT)
  int val = IP_PMTUDISC_DONT;
  if (setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &val, (socklen_t)sizeof(val)) != 0) {
    int err = errno;
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE: setsockopt(IP_MTU_DISCOVER=DONT) errno=%d (%s)", err,
                      strerror(err));
  } else {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE: setsockopt(IP_MTU_DISCOVER=DONT) ok fd=%d", fd);
  }
#else
  (void)fd;
#endif
}

static void ike_disable_ipv6_pmtud(int fd) {
#if defined(IPV6_MTU_DISCOVER) && defined(IPV6_PMTUDISC_DONT)
  int val = IPV6_PMTUDISC_DONT;
  if (setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &val, (socklen_t)sizeof(val)) != 0) {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE: setsockopt(IPV6_MTU_DISCOVER=DONT) errno=%d", errno);
  }
#else
  (void)fd;
#endif
}

/* Best-effort local UDP port bind (e.g. port 500 or RFC 3947 port 4500); falls back to ephemeral on failure. */
static void ike_try_bind_local_port(int fd, int family, uint16_t port) {
  if (family == AF_INET6) {
    struct sockaddr_in6 local6;
    memset(&local6, 0, sizeof(local6));
    local6.sin6_family = AF_INET6;
    local6.sin6_addr = in6addr_any;
    local6.sin6_port = htons(port);
    if (bind(fd, (struct sockaddr *)&local6, (socklen_t)sizeof(local6)) != 0) {
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE: bind6 local port %u skipped errno=%d", (unsigned)port, errno);
    } else {
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE: bound6 local port %u", (unsigned)port);
    }
    return;
  }
  struct sockaddr_in local;
  memset(&local, 0, sizeof(local));
  local.sin_family = AF_INET;
  local.sin_addr.s_addr = htonl(INADDR_ANY);
  local.sin_port = htons(port);
  if (bind(fd, (struct sockaddr *)&local, (socklen_t)sizeof(local)) != 0) {
    int err = errno;
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE: bind local port %u skipped errno=%d (%s; using ephemeral)",
                      (unsigned)port, err, strerror(err));
  } else {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE: bound local port %u", (unsigned)port);
  }
}

static int ike_open_udp_socket_once(const struct sockaddr_storage *peer, socklen_t peer_len, uint16_t attempt_port,
                                    const char *label, int *out_errno, int *out_connect_failed) {
  if (out_errno != NULL)
    *out_errno = 0;
  if (out_connect_failed != NULL)
    *out_connect_failed = 0;
  int fd = socket(peer->ss_family, SOCK_DGRAM, IPPROTO_UDP);
  if (fd < 0) {
    int err = errno;
    if (out_errno != NULL)
      *out_errno = err;
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: socket(%s) errno=%d (%s)", label, err, strerror(err));
    return -1;
  }
  if (peer->ss_family == AF_INET) {
    ike_disable_ipv4_pmtud(fd);
  } else if (peer->ss_family == AF_INET6) {
    ike_disable_ipv6_pmtud(fd);
  }
#ifdef __linux__
  {
    int buf_sz = 524288;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, (socklen_t)sizeof(buf_sz));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, (socklen_t)sizeof(buf_sz));
  }
#endif
  if (util_protect_fd(fd) != 0) {
    if (out_errno != NULL)
      *out_errno = EACCES;
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: protect(%s, fd=%d) failed", label, fd);
    close(fd);
    return -1;
  }
  if (attempt_port != 0u) {
    ike_try_bind_local_port(fd, peer->ss_family, attempt_port);
  }
  if (connect(fd, (const struct sockaddr *)peer, peer_len) == 0) {
    struct sockaddr_storage lss;
    socklen_t lsl = sizeof(lss);
    if (getsockname(fd, (struct sockaddr *)&lss, &lsl) == 0) {
      char ep_label[64];
      snprintf(ep_label, sizeof(ep_label), "IKE local endpoint (%s)", label);
      ike_log_endpoint(ep_label, (struct sockaddr *)&lss, lsl);
    } else {
      int err = errno;
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE: getsockname(%s) errno=%d (%s)", label, err, strerror(err));
    }
    return fd;
  }
  int err = errno;
  close(fd);
  if (out_errno != NULL)
    *out_errno = err;
  if (out_connect_failed != NULL)
    *out_connect_failed = 1;
  return -1;
}

static int ike_open_udp_socket(const struct sockaddr_storage *peer, socklen_t peer_len, uint16_t bind_local_port,
                               int allow_ephemeral_fallback, const char *label, int *out_errno) {
  if (out_errno != NULL)
    *out_errno = 0;
  if (peer == NULL || peer_len == 0) {
    if (out_errno != NULL)
      *out_errno = EINVAL;
    return -1;
  }
  int err = 0;
  int connect_failed = 0;
  int fd = ike_open_udp_socket_once(peer, peer_len, bind_local_port, label, &err, &connect_failed);
  if (fd < 0 && connect_failed && bind_local_port != 0u && allow_ephemeral_fallback) {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                      "IKE: connect(%s) after local port %u bind failed errno=%d (%s); retrying ephemeral", label,
                      (unsigned)bind_local_port, err, strerror(err));
    fd = ike_open_udp_socket_once(peer, peer_len, 0u, label, &err, &connect_failed);
  }
  if (fd < 0) {
    if (out_errno != NULL)
      *out_errno = err;
    if (connect_failed)
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: connect(%s) errno=%d (%s)", label, err, strerror(err));
  }
  return fd;
}

static int cleartext_l2tp(const char *server, int disable_ipv6, ike_session_t *ike, esp_keys_t *esp) {
  memset(ike, 0, sizeof(*ike));
  ike->esp_fd = -1;
  memset(esp, 0, sizeof(*esp));
  struct sockaddr_storage cands[8];
  socklen_t cand_lens[8] = {0};
  size_t n_cands = 0u;
  if (resolve_udp_candidates(server, L2TP_PORT, disable_ipv6, cands, cand_lens, 8u, &n_cands) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "cleartext_l2tp: resolve %s failed", server);
    return -1;
  }
  int fd = -1;
  for (size_t i = 0u; i < n_cands; i++) {
    ike_log_endpoint("cleartext_l2tp peer", (struct sockaddr *)&cands[i], cand_lens[i]);
    fd = ike_open_udp_socket(&cands[i], cand_lens[i], 0u, 0, "cleartext_l2tp", NULL);
    if (fd >= 0) {
      memcpy(&ike->peer, &cands[i], cand_lens[i]);
      ike->peer_len = cand_lens[i];
      break;
    }
  }
  if (fd < 0)
    return -1;
  ike->esp_fd = fd;
  esp->udp_encap = 0;
  tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "L2TP without IPsec: plaintext UDP to server (IPsec skipped)");
  return 0;
}

static int cleartext_l2tp_ip115(const char *server, int disable_ipv6, ike_session_t *ike, esp_keys_t *esp,
                                const l2tp_root_config_t *root_cfg) {
  memset(ike, 0, sizeof(*ike));
  ike->esp_fd = -1;
  memset(esp, 0, sizeof(*esp));
  if (root_cfg == NULL || !root_cfg->use_root || root_cfg->helper_path[0] == '\0')
    return -1;
  struct sockaddr_storage cands[8];
  socklen_t cand_lens[8] = {0};
  size_t n_cands = 0u;
  if (resolve_udp_candidates(server, L2TP_PORT, disable_ipv6, cands, cand_lens, 8u, &n_cands) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "cleartext_l2tp_ip115: resolve %s failed", server);
    return -1;
  }

  l2tp_root_t *root = (l2tp_root_t *)calloc(1u, sizeof(l2tp_root_t));
  if (root == NULL)
    return -1;
  l2tp_root_init(root);
  int start_rc = l2tp_root_start(root, root_cfg->helper_path, 1, root_cfg->bind_iface, root_cfg->bind_iface_v6);
  if (start_rc != TUNNEL_EXIT_OK) {
    free(root);
    return -1;
  }
  int err = 0;
  int opened = 0;
  for (size_t i = 0u; i < n_cands; i++) {
    uint8_t ip_peer[16] = {0};
    uint8_t wfam = TF_L2TP_XFRM_FAMILY_IPV4;
    if (cands[i].ss_family == AF_INET) {
      const struct sockaddr_in *sin = (const struct sockaddr_in *)&cands[i];
      memcpy(ip_peer, &sin->sin_addr.s_addr, 4u);
      wfam = TF_L2TP_XFRM_FAMILY_IPV4;
    } else if (cands[i].ss_family == AF_INET6) {
      const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&cands[i];
      memcpy(ip_peer, &sin6->sin6_addr, 16u);
      wfam = TF_L2TP_XFRM_FAMILY_IPV6;
    } else {
      continue;
    }
    if (l2tp_root_open_raw_proto(root, wfam, ip_peer, 115u, NULL, &err) == 0 &&
        l2tp_root_start_stream(root, (int)TF_L2TP_STREAM_RAW_ESP, &err) == 0) {
      memcpy(&ike->peer, &cands[i], cand_lens[i]);
      ike->peer_len = cand_lens[i];
      opened = 1;
      break;
    }
  }
  if (!opened) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "L2TPv3 IP115 cleartext open failed errno=%d", err);
    l2tp_root_stop(root);
    free(root);
    return -1;
  }
  esp->enc_key_len = 0u;
  esp->udp_encap = 0;
  esp->inner_proto = 115u;
  esp->io_ctx = root;
  esp->io_send = l2tp_root_stream_send;
  esp->io_recv = l2tp_root_stream_recv_wait;
  ike->esp_fd = -1;
  ike->root = root;
  ike->xfrm_max_tun_mtu = (ike->peer.ss_family == AF_INET6) ? 1400 : 1420;
  tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                    "L2TPv3 IP protocol 115 without IPsec: plaintext raw IP/115 via root helper");
  return 0;
}

static size_t ike_hash_len(int use_sha256) { return use_sha256 ? 32u : 20u; }

static int prf_hmac_sha1(const uint8_t *key, size_t keylen, const uint8_t *data, size_t datalen, uint8_t out[20]) {
  const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  if (mbedtls_md_setup(&ctx, md, 1) != 0) {
    mbedtls_md_free(&ctx);
    return -1;
  }
  mbedtls_md_hmac_starts(&ctx, key, keylen);
  mbedtls_md_hmac_update(&ctx, data, datalen);
  mbedtls_md_hmac_finish(&ctx, out);
  mbedtls_md_free(&ctx);
  return 0;
}

static int ike_prf(int use_sha256, const uint8_t *key, size_t keylen, const uint8_t *data, size_t datalen,
                   uint8_t out[32]) {
  if (!use_sha256)
    return prf_hmac_sha1(key, keylen, data, datalen, out);
  const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  if (md == NULL || mbedtls_md_setup(&ctx, md, 1) != 0) {
    mbedtls_md_free(&ctx);
    return -1;
  }
  mbedtls_md_hmac_starts(&ctx, key, keylen);
  mbedtls_md_hmac_update(&ctx, data, datalen);
  mbedtls_md_hmac_finish(&ctx, out);
  mbedtls_md_free(&ctx);
  return 0;
}

static void ike_digest(int use_sha256, const uint8_t *data, size_t datalen, uint8_t out[32]) {
  if (use_sha256) {
    mbedtls_sha256_ret(data, datalen, out, 0);
  } else {
    mbedtls_sha1_ret(data, datalen, out);
  }
}

/* IKEv1 represents MODP public values and the shared secret at the negotiated
 * group width.  Do not feed a shorter, minimally encoded MPI into HASH_* or
 * SKEYID_* when the value starts with zero bytes. */
static int normalize_dh_value(uint8_t *buf, size_t *len, size_t capacity, size_t width) {
  if (buf == NULL || len == NULL || width == 0 || width > capacity || *len > width)
    return -1;
  if (*len < width) {
    size_t pad = width - *len;
    memmove(buf + pad, buf, *len);
    memset(buf, 0, pad);
  }
  *len = width;
  return 0;
}

/**
 * Send one IKE datagram and wait for a matching UDP reply with bounded retries.
 *
 * Behavior:
 * - Optionally wraps outbound payload with the RFC 3948 4-byte non-ESP marker when prefix4500 is set.
 * - Uses a short retry schedule derived from timeout_ms, with poll slicing to keep cancellation responsive.
 * - Strips the 4-byte non-ESP marker from inbound replies on NAT-T paths before returning.
 *
 * @return received payload size on success, -1 on cancellation, timeout, poll/send/recv failures.
 */
static long long ike_now_ms(void);

typedef struct {
  uint8_t icookie[8];
  uint8_t rcookie[8];
  uint16_t frag_id;
  uint8_t active;
  uint8_t last_num;
  uint8_t *slots[IKE_FRAG_MAX_COUNT];
  size_t slot_lens[IKE_FRAG_MAX_COUNT];
  size_t total_bytes;
} ike_frag_reasm_t;

static void ike_frag_reasm_init(ike_frag_reasm_t *r) {
  if (r != NULL)
    memset(r, 0, sizeof(*r));
}

static void ike_frag_reasm_free(ike_frag_reasm_t *r) {
  if (r == NULL)
    return;
  for (size_t i = 0u; i < IKE_FRAG_MAX_COUNT; i++) {
    if (r->slots[i] != NULL) {
      free(r->slots[i]);
      r->slots[i] = NULL;
    }
    r->slot_lens[i] = 0u;
  }
  r->active = 0u;
  r->last_num = 0u;
  r->frag_id = 0u;
  r->total_bytes = 0u;
}

static int ike_frag_is_fragment(const uint8_t *pkt, size_t len) {
  return (pkt != NULL && len >= 36u && pkt[16] == IKE_PT_FRAG && (pkt[19] & IKE_FLAG_ENC) == 0u);
}

/*
 * Feed one IKEv1 fragmentation datagram (Payload Type 132) into the reassembler.
 * Returns: 1 = complete reassembled ISAKMP message written to out/out_len,
 *          0 = valid fragment stored (waiting for remaining fragments),
 *         -1 = malformed, conflicting, or oversized fragment.
 */
static int ike_frag_reasm_feed(ike_frag_reasm_t *r, const uint8_t *pkt, size_t len, uint8_t *out, size_t out_cap,
                               size_t *out_len) {
  if (r == NULL || !ike_frag_is_fragment(pkt, len) || out == NULL || out_len == NULL)
    return -1;
  uint32_t isakmp_len = util_read_be32(pkt + 24);
  if (isakmp_len < 36u || isakmp_len > len)
    return -1;
  uint16_t plen = util_read_be16(pkt + 30);
  if (plen < 8u || 28u + (size_t)plen > isakmp_len)
    return -1;

  uint16_t frag_id = util_read_be16(pkt + 32);
  uint8_t frag_num = pkt[34];
  uint8_t frag_flags = pkt[35];
  if (frag_num < 1u || frag_num > IKE_FRAG_MAX_COUNT)
    return -1;

  const uint8_t *data = pkt + 36u;
  size_t dlen = (size_t)plen - 8u;
  if (dlen == 0u || dlen > IKE_MAX_MSG_BYTES)
    return -1;

  if (!r->active) {
    memcpy(r->icookie, pkt, 8u);
    memcpy(r->rcookie, pkt + 8u, 8u);
    r->frag_id = frag_id;
    r->active = 1u;
  } else {
    if (memcmp(r->icookie, pkt, 8u) != 0 || memcmp(r->rcookie, pkt + 8u, 8u) != 0)
      return -1;
    if (r->frag_id != frag_id) {
      /* Peer started a new fragmented transmission (e.g. retransmit with new frag_id). */
      ike_frag_reasm_free(r);
      memcpy(r->icookie, pkt, 8u);
      memcpy(r->rcookie, pkt + 8u, 8u);
      r->frag_id = frag_id;
      r->active = 1u;
    }
  }

  size_t idx = (size_t)(frag_num - 1u);
  if (r->last_num != 0u && frag_num > r->last_num)
    return -1;

  if ((frag_flags & 0x01u) != 0u) {
    if (r->last_num != 0u && r->last_num != frag_num)
      return -1;
    for (size_t i = (size_t)frag_num; i < IKE_FRAG_MAX_COUNT; i++) {
      if (r->slots[i] != NULL)
        return -1;
    }
    r->last_num = frag_num;
  }

  if (r->slots[idx] != NULL) {
    if (r->slot_lens[idx] == dlen && memcmp(r->slots[idx], data, dlen) == 0)
      return 0; /* Identical duplicate fragment; keep waiting. */
    return -1;
  }

  if (r->total_bytes + dlen > IKE_MAX_MSG_BYTES)
    return -1;

  uint8_t *copy = (uint8_t *)malloc(dlen);
  if (copy == NULL)
    return -1;
  memcpy(copy, data, dlen);
  r->slots[idx] = copy;
  r->slot_lens[idx] = dlen;
  r->total_bytes += dlen;

  if (r->last_num == 0u)
    return 0;
  for (size_t i = 0u; i < (size_t)r->last_num; i++) {
    if (r->slots[i] == NULL)
      return 0;
  }

  if (r->total_bytes < 28u || r->total_bytes > out_cap) {
    ike_frag_reasm_free(r);
    return -1;
  }
  size_t pos = 0u;
  for (size_t i = 0u; i < (size_t)r->last_num; i++) {
    memcpy(out + pos, r->slots[i], r->slot_lens[i]);
    pos += r->slot_lens[i];
  }
  ike_frag_reasm_free(r);

  if (util_read_be32(out + 24) != (uint32_t)pos)
    return -1;
  *out_len = pos;
  return 1;
}

static int ike_build_fragment(const uint8_t *full_pkt, size_t full_len, uint16_t frag_id, uint8_t frag_num, int is_last,
                              size_t offset, size_t chunk_len, uint8_t *frag_out, size_t frag_cap,
                              size_t *frag_len_out) {
  if (full_pkt == NULL || full_len < 28u || chunk_len == 0u || offset > full_len || chunk_len > full_len - offset ||
      frag_out == NULL || frag_len_out == NULL) {
    return -1;
  }
  size_t total = 28u + 8u + chunk_len;
  if (total > frag_cap || 8u + chunk_len > 65535u)
    return -1;

  memcpy(frag_out, full_pkt, 16u); /* ICOOKIE + RCOOKIE */
  frag_out[16] = IKE_PT_FRAG;
  frag_out[17] = 0x10u;
  frag_out[18] = full_pkt[18];                /* Exchange type */
  frag_out[19] = 0u;                          /* Fragment wrapper is unencrypted */
  memcpy(frag_out + 20u, full_pkt + 20u, 4u); /* Message ID */
  util_write_be32(frag_out + 24u, (uint32_t)total);

  frag_out[28] = IKE_PT_NONE;
  frag_out[29] = 0u;
  util_write_be16(frag_out + 30u, (uint16_t)(8u + chunk_len));
  util_write_be16(frag_out + 32u, frag_id);
  frag_out[34] = frag_num;
  frag_out[35] = is_last ? 0x01u : 0x00u;
  memcpy(frag_out + 36u, full_pkt + offset, chunk_len);
  *frag_len_out = total;
  return 0;
}

static int ike_send_datagram(int fd, l2tp_root_t *root, const struct sockaddr *peer, socklen_t peer_len,
                             const uint8_t *pkt, size_t pkt_len, int prefix4500, int *out_errno) {
  uint8_t stack_wr[2048];
  uint8_t *heap_wr = NULL;
  const uint8_t *sendptr = pkt;
  size_t sendlen = pkt_len;
  if (prefix4500) {
    if (pkt_len > IKE_MAX_MSG_BYTES) {
      if (out_errno != NULL)
        *out_errno = EMSGSIZE;
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_datagram: packet too large (%zu)", pkt_len);
      return -1;
    }
    sendlen = pkt_len + 4u;
    uint8_t *dst = stack_wr;
    if (sendlen > sizeof(stack_wr)) {
      heap_wr = (uint8_t *)malloc(sendlen);
      if (heap_wr == NULL) {
        if (out_errno != NULL)
          *out_errno = ENOMEM;
        return -1;
      }
      dst = heap_wr;
    }
    memset(dst, 0, 4u);
    memcpy(dst + 4u, pkt, pkt_len);
    sendptr = dst;
  }

  int rc = 0;
  if (root != NULL) {
    int send_err = 0;
    if (l2tp_root_udp_send(root, sendptr, sendlen, &send_err) != 0) {
      if (out_errno != NULL)
        *out_errno = send_err;
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_datagram(root): send failed errno=%d (%s) nat_t=%d",
                        send_err, strerror(send_err), prefix4500);
      rc = -1;
    }
  } else {
    ssize_t ns = sendto(fd, sendptr, sendlen, 0, peer, peer_len);
    if (ns != (ssize_t)sendlen) {
      int err = errno;
      if (out_errno != NULL)
        *out_errno = err;
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_datagram: sendto ret=%zd want=%zu errno=%d (%s) nat_t=%d",
                        ns, sendlen, err, strerror(err), prefix4500);
      rc = -1;
    }
  }
  free(heap_wr);
  return rc;
}

static int ike_send_packet_maybe_frag(int fd, l2tp_root_t *root, const struct sockaddr *peer, socklen_t peer_len,
                                      const uint8_t *pkt, size_t pkt_len, int prefix4500, int allow_frag,
                                      uint16_t frag_id, int *out_errno) {
  if (!allow_frag || pkt_len <= IKE_FRAG_THRESHOLD) {
    return ike_send_datagram(fd, root, peer, peer_len, pkt, pkt_len, prefix4500, out_errno);
  }
  size_t frag_count = (pkt_len + IKE_FRAG_CHUNK - 1u) / IKE_FRAG_CHUNK;
  if (frag_count > IKE_FRAG_MAX_COUNT) {
    if (out_errno != NULL)
      *out_errno = EMSGSIZE;
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send: packet requires %zu fragments (max %u)", frag_count,
                      (unsigned)IKE_FRAG_MAX_COUNT);
    return -1;
  }
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE: sending %zu-byte message as %zu fragments (frag_id=%u)", pkt_len,
                    frag_count, (unsigned)frag_id);
  uint8_t frag_buf[28u + 8u + IKE_FRAG_CHUNK];
  size_t off = 0u;
  for (size_t i = 0u; i < frag_count; i++) {
    size_t chunk = pkt_len - off;
    if (chunk > IKE_FRAG_CHUNK)
      chunk = IKE_FRAG_CHUNK;
    size_t frag_len = 0u;
    if (ike_build_fragment(pkt, pkt_len, frag_id, (uint8_t)(i + 1u), (i + 1u == frag_count), off, chunk, frag_buf,
                           sizeof(frag_buf), &frag_len) != 0) {
      if (out_errno != NULL)
        *out_errno = EINVAL;
      return -1;
    }
    if (ike_send_datagram(fd, root, peer, peer_len, frag_buf, frag_len, prefix4500, out_errno) != 0)
      return -1;
    off += chunk;
  }
  return 0;
}

static int ike_recv_only(int fd, l2tp_root_t *root, uint8_t *in, size_t in_cap, int timeout_ms, int prefix4500) {
  if (root == NULL && fd < 0)
    return -1;
  ike_frag_reasm_t reasm;
  ike_frag_reasm_init(&reasm);
  int waited = 0;
  struct pollfd pfd = {.fd = fd, .events = POLLIN};
  while (waited < timeout_ms) {
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ike_recv_only: canceled while waiting");
      ike_frag_reasm_free(&reasm);
      return -1;
    }
    int slice = timeout_ms - waited;
    if (slice > 200)
      slice = 200;
    ssize_t n;
    if (root != NULL) {
      int recv_err = 0;
      long long t0 = ike_now_ms();
      int rn = l2tp_root_udp_recv(root, in, in_cap, slice, 0, &recv_err);
      int spent = (int)(ike_now_ms() - t0);
      waited += (spent > 0) ? spent : slice;
      if (rn < 0) {
        if (recv_err == ETIMEDOUT || recv_err == EAGAIN || recv_err == EWOULDBLOCK)
          continue;
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_recv_only(root): recv errno=%d", recv_err);
        ike_frag_reasm_free(&reasm);
        return -1;
      }
      n = (ssize_t)rn;
    } else {
      int pr = poll(&pfd, 1, slice);
      waited += slice;
      if (pr < 0) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_recv_only: poll errno=%d", errno);
        ike_frag_reasm_free(&reasm);
        return -1;
      }
      if (pr == 0)
        continue;
      n = recv(fd, in, in_cap, 0);
      if (n <= 0) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_recv_only: recv ret=%zd errno=%d", n, errno);
        ike_frag_reasm_free(&reasm);
        return -1;
      }
    }
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ike_recv_only: got UDP datagram %zd bytes nat_t=%d", n, prefix4500);
    if (prefix4500 && (n < 4 || util_read_be32(in) != 0u))
      continue;
    if (prefix4500 && n >= 4 && util_read_be32(in) == 0u) {
      memmove(in, in + 4, (size_t)n - 4);
      n -= 4;
    }
    if (ike_frag_is_fragment(in, (size_t)n)) {
      size_t full_len = 0u;
      int frc = ike_frag_reasm_feed(&reasm, in, (size_t)n, in, in_cap, &full_len);
      if (frc == 1) {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ike_recv_only: reassembled fragmented message (%zu bytes)",
                          full_len);
        return (int)full_len;
      }
      if (frc < 0) {
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ike_recv_only: dropped invalid IKE fragment");
        ike_frag_reasm_free(&reasm);
      }
      continue;
    }
    ike_frag_reasm_free(&reasm);
    return (int)n;
  }
  ike_frag_reasm_free(&reasm);
  tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_recv_only: no datagram within %d ms", timeout_ms);
  return -1;
}

static long long ike_now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ((long long)ts.tv_sec * 1000ll) + ((long long)ts.tv_nsec / 1000000ll);
}

/**
 * Poll a userspace UDP socket in 200 ms slices so cancellation is noticed promptly.
 *
 * Returns received byte count (>0), 0 on attempt timeout, or -1 on error/cancellation.
 */
static ssize_t ike_poll_recv_socket(int fd, uint8_t *in, size_t in_cap, int wait, int prefix4500, int attempt,
                                    int *attempt_waited, int *elapsed_total, int *remaining, int *out_errno) {
  int pr = 0;
  struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
  while (*attempt_waited < wait) {
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ike_send_recv: canceled while waiting for reply");
      return -1;
    }
    int slice = wait - *attempt_waited;
    if (slice > 200)
      slice = 200;
    pr = poll(&pfd, 1, slice);
    *attempt_waited += slice;
    *elapsed_total += slice;
    *remaining -= slice;
    if (pr != 0)
      break;
  }
  if (pr < 0) {
    int err = errno;
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ike_send_recv: canceled after poll interruption");
      return -1;
    }
    if (out_errno != NULL)
      *out_errno = err;
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_recv: poll errno=%d (%s)", err, strerror(err));
    return -1;
  }
  if (pr == 0) {
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ike_send_recv: canceled after wait budget expired");
      return -1;
    }
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ike_send_recv: no reply after %d ms (attempt %d, revents=0x%x)",
                      *attempt_waited, attempt + 1, (unsigned)pfd.revents);
    return 0;
  }
  /* Surface async ICMP/socket errors only when no readable datagram arrived with the event. */
  if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (pfd.revents & POLLIN) == 0) {
    int so_err = 0;
    socklen_t so_len = (socklen_t)sizeof(so_err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0)
      so_err = errno;
    if (out_errno != NULL)
      *out_errno = so_err != 0 ? so_err : EIO;
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                      "ike_send_recv: socket error revents=0x%x so_error=%d (%s) nat_t=%d attempt=%d",
                      (unsigned)pfd.revents, so_err, strerror(so_err), prefix4500, attempt + 1);
    return -1;
  }
  ssize_t n = recv(fd, in, in_cap, 0);
  if (n <= 0) {
    int err = (n < 0) ? errno : ECONNRESET;
    if (out_errno != NULL)
      *out_errno = err;
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_recv: recv ret=%zd errno=%d (%s) revents=0x%x nat_t=%d", n,
                      err, strerror(err), (unsigned)pfd.revents, prefix4500);
    return -1;
  }
  return n;
}

/**
 * Receive one UDP reply via the root helper for a single retry attempt.
 *
 * Returns received byte count (>0), 0 on attempt timeout, or -1 on error/cancellation.
 */
static ssize_t ike_root_recv_attempt(l2tp_root_t *root, uint8_t *in, size_t in_cap, int wait, int prefix4500,
                                     int attempt, int *attempt_waited, int *elapsed_total, int *remaining,
                                     int *out_errno) {
  int recv_err = 0;
  long long t0 = ike_now_ms();
  int rn = l2tp_root_udp_recv(root, in, in_cap, wait - *attempt_waited, 0, &recv_err);
  int spent = (int)(ike_now_ms() - t0);
  if (spent < 0)
    spent = 0;
  *attempt_waited += (spent > 0) ? spent : (wait - *attempt_waited);
  *elapsed_total += spent;
  *remaining -= spent;
  if (rn < 0) {
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ike_send_recv(root): canceled while waiting for reply");
      return -1;
    }
    if (recv_err == ETIMEDOUT || recv_err == EAGAIN || recv_err == EWOULDBLOCK) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ike_send_recv(root): no reply after %d ms (attempt %d)",
                        *attempt_waited, attempt + 1);
      return 0;
    }
    if (out_errno != NULL)
      *out_errno = recv_err;
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_recv(root): recv failed errno=%d (%s) nat_t=%d", recv_err,
                      strerror(recv_err), prefix4500);
    return -1;
  }
  return (ssize_t)rn;
}

/**
 * Send an IKE packet (optionally fragmented) and wait with backoff for a complete reply.
 * Strips the 4-byte RFC 3948 non-ESP marker when @p prefix4500 is set and reassembles IKE fragments.
 */
static int ike_send_recv_frag_ex(int fd, l2tp_root_t *root, const struct sockaddr *peer, socklen_t peer_len,
                                 const uint8_t *out, size_t out_len, uint8_t *in, size_t in_cap, int timeout_ms,
                                 int prefix4500, int allow_frag, uint16_t frag_id, int *out_errno) {
  if (out_errno != NULL)
    *out_errno = 0;
  if (root == NULL && fd < 0) {
    if (out_errno != NULL)
      *out_errno = EBADF;
    return -1;
  }

  static const int retry_ms[] = {2000, 4000, 5000, 5000};
  int attempts = (timeout_ms >= 16000) ? 4 : (timeout_ms >= 10000) ? 3 : (timeout_ms >= 4000) ? 2 : 1;
  int remaining = timeout_ms;
  int elapsed_total = 0;
  ike_frag_reasm_t reasm;
  ike_frag_reasm_init(&reasm);

  /* Retry loop: re-send request each attempt until full (or reassembled) reply arrives or budget expires. */
  for (int attempt = 0; attempt < attempts && remaining > 0; attempt++) {
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ike_send_recv: canceled before send");
      ike_frag_reasm_free(&reasm);
      return -1;
    }
    if (ike_send_packet_maybe_frag(fd, root, peer, peer_len, out, out_len, prefix4500, allow_frag,
                                   (uint16_t)(frag_id + (uint16_t)attempt), out_errno) != 0) {
      ike_frag_reasm_free(&reasm);
      return -1;
    }
    int wait = (attempt < 4) ? retry_ms[attempt] : 5000;
    if (wait > remaining)
      wait = remaining;
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ike_send_recv: attempt %d/%d wait=%d ms remaining=%d ms",
                      attempt + 1, attempts, wait, remaining);

    int attempt_waited = 0;
    while (attempt_waited < wait) {
      ssize_t n = (root != NULL) ? ike_root_recv_attempt(root, in, in_cap, wait, prefix4500, attempt, &attempt_waited,
                                                         &elapsed_total, &remaining, out_errno)
                                 : ike_poll_recv_socket(fd, in, in_cap, wait, prefix4500, attempt, &attempt_waited,
                                                        &elapsed_total, &remaining, out_errno);
      if (n == 0)
        break;
      if (n < 0) {
        ike_frag_reasm_free(&reasm);
        return -1;
      }
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                        "ike_send_recv: got UDP reply %zd bytes nat_t=%d (attempt %d, elapsed~%d ms)", n, prefix4500,
                        attempt + 1, elapsed_total);
      /* RFC 3948: NAT-T IKE carries a 4-byte zero non-ESP marker; skip 0xFF keepalives and ESP packets. */
      if (prefix4500) {
        if ((n == 1 && in[0] == 0xffu) || n < 4 || util_read_be32(in) != 0u) {
          tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ike_send_recv: skipping NAT-T keepalive or ESP len=%zd", n);
          continue;
        }
        memmove(in, in + 4, (size_t)n - 4);
        n -= 4;
      }
      if (ike_frag_is_fragment(in, (size_t)n)) {
        size_t full_len = 0u;
        int frc = ike_frag_reasm_feed(&reasm, in, (size_t)n, in, in_cap, &full_len);
        if (frc == 1) {
          tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ike_send_recv: reassembled IKE message (%zu bytes)", full_len);
          return (int)full_len;
        }
        if (frc < 0) {
          tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ike_send_recv: dropped invalid IKE fragment");
          ike_frag_reasm_free(&reasm);
        }
        continue;
      }
      ike_frag_reasm_free(&reasm);
      return (int)n;
    }
  }
  ike_frag_reasm_free(&reasm);
  if (out_errno != NULL && *out_errno == 0)
    *out_errno = ETIMEDOUT;
  tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_recv: all %d attempts failed (elapsed~%d ms / budget %d ms)",
                    attempts, elapsed_total, timeout_ms);
  return -1;
}

static int ike_send_recv_ex(int fd, l2tp_root_t *root, const struct sockaddr *peer, socklen_t peer_len,
                            const uint8_t *out, size_t out_len, uint8_t *in, size_t in_cap, int timeout_ms,
                            int prefix4500, int *out_errno) {
  return ike_send_recv_frag_ex(fd, root, peer, peer_len, out, out_len, in, in_cap, timeout_ms, prefix4500, 0, 0u,
                               out_errno);
}

static int ike_send_recv(int fd, l2tp_root_t *root, const struct sockaddr *peer, socklen_t peer_len, const uint8_t *out,
                         size_t out_len, uint8_t *in, size_t in_cap, int timeout_ms, int prefix4500) {
  return ike_send_recv_ex(fd, root, peer, peer_len, out, out_len, in, in_cap, timeout_ms, prefix4500, NULL);
}

static int isakmp_3des_decrypt(const uint8_t key24[24], const uint8_t iv_in[8], const uint8_t *ct, size_t ct_len,
                               uint8_t *plain, size_t plain_cap, size_t *plain_len, uint8_t iv_out[8]);
static int isakmp_aes_decrypt(const uint8_t *key, int key_bits, const uint8_t iv_in[16], const uint8_t *ct,
                              size_t ct_len, uint8_t *plain, size_t plain_cap, size_t *plain_len, uint8_t iv_out[16]);
static void qm_first_iv_alg(int use_sha256, const uint8_t *p1_last, size_t block_len, uint32_t msg_id, uint8_t *iv_out);

/** Send Quick Mode msg3 on the NAT-T socket (optional 4-byte RFC 3948 prefix). */
static int ike_send_qm3_payload(int fd, l2tp_root_t *root, const struct sockaddr *peer, socklen_t peer_len,
                                const uint8_t *pkt, size_t pkt_len, int prefix4500) {
  uint8_t wr[4096];
  const uint8_t *sendptr = pkt;
  size_t sendlen = pkt_len;
  if (prefix4500) {
    if (pkt_len + 4 > sizeof(wr)) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_qm3_payload: packet too large for NAT-T wrapper");
      return -1;
    }
    memset(wr, 0, 4);
    memcpy(wr + 4, pkt, pkt_len);
    sendptr = wr;
    sendlen = pkt_len + 4;
  }
  if (root != NULL) {
    int send_err = 0;
    if (l2tp_root_udp_send(root, sendptr, sendlen, &send_err) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_qm3_payload(root): send failed errno=%d", send_err);
      return -1;
    }
    return 0;
  }
  ssize_t ns = sendto(fd, sendptr, sendlen, 0, peer, peer_len);
  if (ns != (ssize_t)sendlen) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_qm3_payload: sendto ret=%zd want=%zu errno=%d", ns, sendlen,
                      errno);
    return -1;
  }
  return 0;
}

static int ike_effective_aes_bits(int p1_aes_flag) {
  if (p1_aes_flag == 256)
    return 256;
  if (p1_aes_flag == 128 || p1_aes_flag == 1)
    return 128;
  return 0;
}

/**
 * True if datagram is Libreswan's Quick Mode msg2 retransmit: decrypt with IV chain from QM1 (qm1_tail)
 * and inner payloads include SA. Other Quick encrypted packets with the same msgid are logged by the caller.
 */
static int ike_is_duplicate_qm2_retransmit(int p1_aes, const uint8_t *aeskey, const uint8_t *deskey,
                                           const uint8_t *qm1_tail, const uint8_t *in, int inlen, uint32_t qm_mid) {
  if (inlen < 28 || in[17] != 0x10)
    return 0;
  if (in[18] != IKE_EXCH_QUICK || (in[19] & IKE_FLAG_ENC) == 0)
    return 0;
  if (util_read_be32(in + 20) != qm_mid)
    return 0;
  if (in[16] != IKE_PT_HASH)
    return 0;
  size_t enc_len = (size_t)inlen - 28;
  if (enc_len < 16)
    return 0;
  uint8_t dec[768];
  size_t dec_len = 0;
  uint8_t iv_out[16];
  int aes_bits = ike_effective_aes_bits(p1_aes);
  if (aes_bits != 0) {
    if (isakmp_aes_decrypt(aeskey, aes_bits, qm1_tail, in + 28, enc_len, dec, sizeof(dec), &dec_len, iv_out) != 0)
      return 0;
  } else {
    if (isakmp_3des_decrypt(deskey, qm1_tail, in + 28, enc_len, dec, sizeof(dec), &dec_len, iv_out) != 0)
      return 0;
  }
  size_t walk = 0;
  uint8_t cur = in[16];
  while (walk + 4 <= dec_len && cur != IKE_PT_NONE) {
    uint16_t pl = util_read_be16(dec + walk + 2);
    if (pl < 4 || walk + pl > dec_len)
      return 0;
    if (cur == IKE_PT_SA)
      return 1;
    cur = dec[walk];
    walk += pl;
  }
  return 0;
}

/**
 * Parse and authenticate Commit-bit Quick Mode msg4 (HASH -> NOTIFY).
 * Tries qm3_iv_out first, then re-derived Phase 1 QM IV if the peer reset its IV chain.
 * @return 1 if a valid authenticated NOTIFY was parsed (type written to notify_type_out), 0 otherwise.
 */
static int ike_parse_qm4_notify(int p1_aes, int use_sha256, const uint8_t *aeskey, const uint8_t *deskey,
                                const uint8_t *skeyid_a, size_t skeyid_a_len, const uint8_t *p1_last_block,
                                const uint8_t *qm3_iv_out, const uint8_t *pkt, int pkt_len, uint32_t qm_mid,
                                uint16_t *notify_type_out) {
  if (pkt == NULL || pkt_len < 28 || notify_type_out == NULL)
    return 0;
  if (pkt[17] != 0x10 || pkt[18] != IKE_EXCH_QUICK || (pkt[19] & IKE_FLAG_ENC) == 0)
    return 0;
  if (util_read_be32(pkt + 20) != qm_mid || util_read_be32(pkt + 24) != (uint32_t)pkt_len)
    return 0;
  size_t hlen = ike_hash_len(use_sha256);
  size_t hash_plen = 4u + hlen;
  if (pkt[16] != IKE_PT_HASH || skeyid_a == NULL || skeyid_a_len != hlen)
    return 0;
  int aes_bits = ike_effective_aes_bits(p1_aes);
  size_t enc_len = (size_t)pkt_len - 28u;
  size_t blk_sz = aes_bits != 0 ? 16u : 8u;
  if (enc_len < blk_sz || enc_len > 512u || (enc_len % blk_sz) != 0u)
    return 0;
  if (aes_bits != 0 ? (aeskey == NULL) : (deskey == NULL))
    return 0;

  uint8_t derived_iv[16];
  memset(derived_iv, 0, sizeof(derived_iv));
  if (p1_last_block != NULL)
    qm_first_iv_alg(use_sha256, p1_last_block, blk_sz, qm_mid, derived_iv);

  const uint8_t *iv_cands[2] = {qm3_iv_out, p1_last_block != NULL ? derived_iv : NULL};
  for (size_t c = 0u; c < 2u; c++) {
    if (iv_cands[c] == NULL)
      continue;
    uint8_t dec[512];
    size_t dec_len = 0u;
    uint8_t iv_out[16];
    int dec_rc =
        (aes_bits != 0)
            ? isakmp_aes_decrypt(aeskey, aes_bits, iv_cands[c], pkt + 28, enc_len, dec, sizeof(dec), &dec_len, iv_out)
            : isakmp_3des_decrypt(deskey, iv_cands[c], pkt + 28, enc_len, dec, sizeof(dec), &dec_len, iv_out);
    if (dec_rc != 0 || dec_len < hash_plen || util_read_be16(dec + 2u) != hash_plen)
      continue;

    size_t walk = hash_plen;
    uint8_t np = dec[0];
    int found_notify = 0;
    uint16_t ntype = 0u;
    int valid_chain = 1;
    while (np != IKE_PT_NONE) {
      if (walk + 4u > dec_len) {
        valid_chain = 0;
        break;
      }
      uint16_t pl = util_read_be16(dec + walk + 2u);
      if (pl < 4u || (size_t)pl > dec_len - walk) {
        valid_chain = 0;
        break;
      }
      if (np == IKE_PT_NOTIFY && pl >= 12u) {
        uint8_t spi_sz = dec[walk + 4u + 5u];
        if ((size_t)pl >= 12u + (size_t)spi_sz && !found_notify) {
          found_notify = 1;
          ntype = util_read_be16(dec + walk + 4u + 6u);
        }
      }
      np = dec[walk];
      walk += pl;
    }
    if (!valid_chain || np != IKE_PT_NONE || walk <= hash_plen || !found_notify)
      continue;

    size_t after_hash_len = walk - hash_plen;
    uint8_t hash_in[4u + 512u];
    util_write_be32(hash_in, qm_mid);
    memcpy(hash_in + 4u, dec + hash_plen, after_hash_len);
    uint8_t expected_hash[32];
    if (ike_prf(use_sha256, skeyid_a, skeyid_a_len, hash_in, 4u + after_hash_len, expected_hash) != 0)
      return 0;
    if (mbedtls_ct_memcmp(expected_hash, dec + 4u, hlen) == 0) {
      *notify_type_out = ntype;
      return 1;
    }
  }
  return 0;
}

/**
 * Wait for QM3 completion: ignore duplicate server QM2 (common Libreswan retransmit), resend QM3.
 * Uses real elapsed time with a short quiet settle window so silent peers do not stall L2TP setup for 16 s,
 * and stops without consuming early ESP traffic when peer starts L2TP immediately.
 */
static int ike_qm3_finish_recv_loop(int fd, l2tp_root_t *root, const struct sockaddr *peer, socklen_t peer_len,
                                    const uint8_t *qm3_pkt, size_t qm3_len, uint8_t *in, size_t in_cap, int prefix4500,
                                    uint32_t qm_mid, int p1_aes, int p1_sha256, const uint8_t *aeskey,
                                    const uint8_t *deskey, const uint8_t *qm1_tail, const uint8_t *skeyid_a,
                                    size_t skeyid_a_len, const uint8_t *p1_last_block, const uint8_t *qm3_iv_out) {
  const long long idle_settle_ms = 1200ll;
  const long long max_total_ms = 6000ll;
  const int slice_ms = 250;
  int resend_count = 0;

  if (ike_send_qm3_payload(fd, root, peer, peer_len, qm3_pkt, qm3_len, prefix4500) != 0)
    return -1;

  long long start_ms = ike_now_ms();
  long long last_qm3_ms = start_ms;

  for (;;) {
    long long now_ms = ike_now_ms();
    long long total_rem = max_total_ms - (now_ms - start_ms);
    long long settle_rem = idle_settle_ms - (now_ms - last_qm3_ms);
    /* Bound each wait by both total deadline and idle-settle window so silent peers don't stall L2TP. */
    long long rem_ms = total_rem < settle_rem ? total_rem : settle_rem;
    if (rem_ms <= 0ll)
      break;
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "Quick Mode msg3: canceled while waiting for completion");
      return -1;
    }
    int wait_ms = rem_ms < (long long)slice_ms ? (int)rem_ms : slice_ms;
    ssize_t n = 0;
    if (root != NULL) {
      int recv_err = 0;
      int peek_n = l2tp_root_udp_recv(root, in, in_cap, wait_ms, 1, &recv_err);
      if (peek_n < 0) {
        if (tunnel_should_stop()) {
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "Quick Mode msg3: canceled while waiting for completion");
          return -1;
        }
        if (recv_err == ETIMEDOUT || recv_err == EAGAIN || recv_err == EWOULDBLOCK)
          continue;
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_qm3_finish_recv_loop(root): peek errno=%d", recv_err);
        return -1;
      }
      if (prefix4500 && peek_n >= 4 && util_read_be32(in) != 0u) {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                          "Quick Mode msg3: peer started ESP traffic early (%lld ms); proceeding to L2TP",
                          ike_now_ms() - start_ms);
        return 0;
      }
      int rn = l2tp_root_udp_recv(root, in, in_cap, 0, 0, &recv_err);
      if (rn < 0) {
        if (recv_err == ETIMEDOUT || recv_err == EAGAIN || recv_err == EWOULDBLOCK)
          continue;
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_qm3_finish_recv_loop(root): recv errno=%d", recv_err);
        return -1;
      }
      n = (ssize_t)rn;
    } else {
      struct pollfd pfd = {.fd = fd, .events = POLLIN};
      int pr = poll(&pfd, 1, wait_ms);
      if (pr < 0) {
        if (errno == EINTR)
          continue;
        if (tunnel_should_stop()) {
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "Quick Mode msg3: canceled after poll interruption");
          return -1;
        }
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_qm3_finish_recv_loop: poll errno=%d", errno);
        return -1;
      }
      if (pr == 0)
        continue;

      /* Peek before consuming so early peer ESP/L2TP frames remain queued for l2tp_handshake(). */
      ssize_t peek_n = recv(fd, in, in_cap, MSG_PEEK);
      if (peek_n < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
          continue;
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_qm3_finish_recv_loop: peek errno=%d", errno);
        return -1;
      }
      if (prefix4500 && peek_n >= 4 && util_read_be32(in) != 0u) {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                          "Quick Mode msg3: peer started ESP traffic early (%lld ms); proceeding to L2TP",
                          ike_now_ms() - start_ms);
        return 0;
      }

      n = recv(fd, in, in_cap, 0);
      if (n < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
          continue;
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_qm3_finish_recv_loop: recv errno=%d", errno);
        return -1;
      }
    }
    if (n == 0)
      continue;

    const uint8_t *p = in;
    ssize_t nl = n;
    if (prefix4500 && nl >= 4 && util_read_be32(p) == 0u) {
      p += 4;
      nl -= 4;
    }
    /* Drop truncated frames and non-ISAKMP 1.0 packets that may share the NAT-T socket. */
    if (nl < 28)
      continue;
    if (p[17] != 0x10)
      continue;

    /* Informational reply (e.g. Initial-Contact/Connected) confirms peer accepted QM3. */
    if (p[18] == IKE_EXCH_INFO) {
      ike_log_isakmp_summary("Quick Mode msg3 peer reply (Informational)", p, (int)nl);
      return 0;
    }

    /* Resend HASH(3) on duplicate QM2 (Libreswan retransmit) up to cap so peer exits Quick Mode,
     * or process Commit-bit QM4 NOTIFY (e.g. CONNECTED = 16384). */
    if (p[18] == IKE_EXCH_QUICK && (p[19] & IKE_FLAG_ENC) && util_read_be32(p + 20) == qm_mid) {
      if (ike_is_duplicate_qm2_retransmit(p1_aes, aeskey, deskey, qm1_tail, p, (int)nl, qm_mid)) {
        tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                          "Quick Mode: server msg2 retransmit while waiting for QM3 ack; resending HASH(3) (resend=%d)",
                          resend_count);
        if (resend_count < 16 && ike_send_qm3_payload(fd, root, peer, peer_len, qm3_pkt, qm3_len, prefix4500) == 0) {
          resend_count++;
          last_qm3_ms = ike_now_ms();
        }
        continue;
      }
      uint16_t qm4_notify = 0u;
      if (ike_parse_qm4_notify(p1_aes, p1_sha256, aeskey, deskey, skeyid_a, skeyid_a_len, p1_last_block, qm3_iv_out, p,
                               (int)nl, qm_mid, &qm4_notify)) {
        if (qm4_notify >= 16384u) {
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                            "Quick Mode msg4: received status NOTIFY type=%u (0x%04x); Quick Mode complete (%lld ms)",
                            (unsigned)qm4_notify, (unsigned)qm4_notify, ike_now_ms() - start_ms);
          return 0;
        }
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode msg4: peer sent error NOTIFY type=%u (0x%04x)",
                          (unsigned)qm4_notify, (unsigned)qm4_notify);
        return -1;
      }
    }

    ike_log_isakmp_summary("Quick Mode msg3 unexpected packet while waiting", p, (int)nl);
  }

  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                    "Quick Mode msg3: finished settle wait (%lld ms) without Informational (ok)",
                    ike_now_ms() - start_ms);
  return 0;
}

static void natd_hash_ip_alg(int use_sha256, const uint8_t cky_i[8], const uint8_t cky_r[8], const uint8_t *ip,
                             size_t ip_len, uint16_t port_be, uint8_t out[32], size_t *out_len) {
  uint8_t in[8 + 8 + 16 + 2];
  size_t off = 0u;
  memcpy(in + off, cky_i, 8u);
  off += 8u;
  memcpy(in + off, cky_r, 8u);
  off += 8u;
  memcpy(in + off, ip, ip_len);
  off += ip_len;
  memcpy(in + off, &port_be, 2u);
  off += 2u;
  ike_digest(use_sha256, in, off, out);
  if (out_len != NULL)
    *out_len = ike_hash_len(use_sha256);
}

static int sockaddr_to_ip(const struct sockaddr *sa, socklen_t salen, int *af_out, uint8_t ip_out[16],
                          size_t *ip_len_out, uint16_t *port_be) {
  (void)salen;
  if (sa->sa_family == AF_INET) {
    const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
    *af_out = AF_INET;
    *ip_len_out = 4u;
    memset(ip_out, 0, 16u);
    memcpy(ip_out, &sin->sin_addr.s_addr, 4u);
    *port_be = sin->sin_port;
    return 0;
  }
  if (sa->sa_family == AF_INET6) {
    const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
    *af_out = AF_INET6;
    *ip_len_out = 16u;
    memcpy(ip_out, &sin6->sin6_addr, 16u);
    *port_be = sin6->sin6_port;
    return 0;
  }
  return -1;
}

typedef struct {
  const uint8_t *sa_pkt;
  size_t sa_pkt_len;
  const uint8_t *ke_r;
  size_t ke_r_len;
  const uint8_t *nr;
  size_t nr_len;
  const uint8_t *id_r;
  size_t id_r_len;
  const uint8_t *hash_r;
  size_t hash_r_len;
  uint8_t natd[4][32];
  size_t natd_lens[4];
  int natd_count;
} am2_t;

static int parse_payload_chain(const uint8_t *in, int inlen, am2_t *o) {
  memset(o, 0, sizeof(*o));
  if (inlen < 28)
    return -1;
  const uint8_t *p = in + 28;
  int left = inlen - 28;
  uint8_t np = in[16];
  while (left >= 4 && np != IKE_PT_NONE) {
    uint16_t plen = util_read_be16(p + 2);
    if (plen < 4 || plen > (size_t)left)
      return -1;
    const uint8_t *body = p + 4;
    size_t blen = plen - 4;
    switch (np) {
    case IKE_PT_SA:
      o->sa_pkt = p;
      o->sa_pkt_len = plen;
      break;
    case IKE_PT_KE:
      o->ke_r = body;
      o->ke_r_len = blen;
      break;
    case IKE_PT_NONCE:
      o->nr = body;
      o->nr_len = blen;
      break;
    case IKE_PT_ID:
      o->id_r = body;
      o->id_r_len = blen;
      break;
    case IKE_PT_HASH:
      o->hash_r = body;
      o->hash_r_len = blen;
      break;
    case IKE_PT_NAT_D:
      if ((blen == 20u || blen == 32u) && o->natd_count < 4) {
        memcpy(o->natd[o->natd_count], body, blen);
        o->natd_lens[o->natd_count] = blen;
        o->natd_count++;
      }
      break;
    default:
      break;
    }
    np = p[0];
    p += plen;
    left -= (int)plen;
  }
  if (o->ke_r == NULL || o->nr == NULL || o->hash_r == NULL || o->sa_pkt_len == 0)
    return -1;
  return 0;
}

/* RFC 2409 Appendix B key expansion from SKEYID_e for 3DES (24B), AES-128 (16B), or AES-256 (32B). */
static int derive_p1_key(int use_sha256, const uint8_t *skeyid_e, size_t skeyid_e_len, uint8_t *key_out,
                         size_t key_len) {
  if (skeyid_e == NULL || key_out == NULL || key_len == 0u)
    return -1;
  size_t hlen = ike_hash_len(use_sha256);
  if (skeyid_e_len < hlen)
    return -1;
  if (skeyid_e_len >= key_len) {
    memcpy(key_out, skeyid_e, key_len);
    return 0;
  }
  uint8_t prev[32];
  uint8_t cur[32];
  size_t off = 0u;
  int first = 1;
  while (off < key_len) {
    uint8_t z = 0u;
    int rc = first ? ike_prf(use_sha256, skeyid_e, skeyid_e_len, &z, 1u, cur)
                   : ike_prf(use_sha256, skeyid_e, skeyid_e_len, prev, hlen, cur);
    if (rc != 0) {
      mbedtls_platform_zeroize(prev, sizeof(prev));
      mbedtls_platform_zeroize(cur, sizeof(cur));
      return -1;
    }
    first = 0;
    memcpy(prev, cur, hlen);
    size_t take = key_len - off;
    if (take > hlen)
      take = hlen;
    memcpy(key_out + off, cur, take);
    off += take;
  }
  mbedtls_platform_zeroize(prev, sizeof(prev));
  mbedtls_platform_zeroize(cur, sizeof(cur));
  return 0;
}

static void phase1_iv_alg(int use_sha256, const uint8_t *gxi, size_t gxi_len, const uint8_t *gxr, size_t gxr_len,
                          uint8_t *iv_out, size_t iv_len) {
  uint8_t h[32];
  if (use_sha256) {
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    mbedtls_sha256_starts_ret(&sha, 0);
    mbedtls_sha256_update_ret(&sha, gxi, gxi_len);
    mbedtls_sha256_update_ret(&sha, gxr, gxr_len);
    mbedtls_sha256_finish_ret(&sha, h);
    mbedtls_sha256_free(&sha);
  } else {
    mbedtls_sha1_context sha;
    mbedtls_sha1_init(&sha);
    mbedtls_sha1_starts_ret(&sha);
    mbedtls_sha1_update_ret(&sha, gxi, gxi_len);
    mbedtls_sha1_update_ret(&sha, gxr, gxr_len);
    mbedtls_sha1_finish_ret(&sha, h);
    mbedtls_sha1_free(&sha);
  }
  memcpy(iv_out, h, iv_len);
}

static void qm_first_iv_alg(int use_sha256, const uint8_t *p1_last, size_t block_len, uint32_t msg_id,
                            uint8_t *iv_out) {
  uint8_t in[20];
  memcpy(in, p1_last, block_len);
  util_write_be32(in + block_len, msg_id);
  uint8_t h[32];
  ike_digest(use_sha256, in, block_len + 4u, h);
  memcpy(iv_out, h, block_len);
}

static int isakmp_3des_encrypt_cap(const uint8_t key24[24], uint8_t iv_io[8], const uint8_t *plain, size_t plain_len,
                                   uint8_t *out, size_t out_cap, size_t *out_len) {
  size_t pad = 8u - (plain_len % 8u); /* pad is always in [1..8] */
  if (plain_len > IKE_MAX_MSG_BYTES - pad || plain_len + pad > out_cap)
    return -1;
  size_t tot = plain_len + pad;
  uint8_t stack_buf[512];
  uint8_t *buf = stack_buf;
  uint8_t *heap_buf = NULL;
  if (tot > sizeof(stack_buf)) {
    heap_buf = (uint8_t *)malloc(tot);
    if (heap_buf == NULL)
      return -1;
    buf = heap_buf;
  }
  memcpy(buf, plain, plain_len);
  memset(buf + plain_len, 0, pad);

  mbedtls_cipher_context_t ciph;
  mbedtls_cipher_init(&ciph);
  const mbedtls_cipher_info_t *info = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_EDE3_CBC);
  int ok = 0;
  size_t olen = 0u;
  if (info != NULL && mbedtls_cipher_setup(&ciph, info) == 0 &&
      mbedtls_cipher_setkey(&ciph, key24, 192, MBEDTLS_ENCRYPT) == 0 &&
      mbedtls_cipher_set_padding_mode(&ciph, MBEDTLS_PADDING_NONE) == 0 &&
      mbedtls_cipher_crypt(&ciph, iv_io, 8u, buf, tot, out, &olen) == 0 && olen >= 8u) {
    ok = 1;
  }
  mbedtls_cipher_free(&ciph);
  mbedtls_platform_zeroize(buf, tot);
  free(heap_buf);
  if (!ok)
    return -1;
  memcpy(iv_io, out + olen - 8u, 8u);
  *out_len = olen;
  return 0;
}

static int isakmp_3des_decrypt(const uint8_t key24[24], const uint8_t iv_in[8], const uint8_t *ct, size_t ct_len,
                               uint8_t *plain, size_t plain_cap, size_t *plain_len, uint8_t iv_out[8]) {
  if (ct == NULL || plain == NULL || plain_len == NULL || ct_len == 0u || ct_len > plain_cap || (ct_len % 8u) != 0u)
    return -1;
  uint8_t iv[8];
  memcpy(iv, iv_in, 8);
  mbedtls_cipher_context_t ciph;
  mbedtls_cipher_init(&ciph);
  const mbedtls_cipher_info_t *info = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_EDE3_CBC);
  if (info == NULL || mbedtls_cipher_setup(&ciph, info) != 0 ||
      mbedtls_cipher_setkey(&ciph, key24, 192, MBEDTLS_DECRYPT) != 0 ||
      mbedtls_cipher_set_padding_mode(&ciph, MBEDTLS_PADDING_NONE) != 0) {
    mbedtls_cipher_free(&ciph);
    return -1;
  }
  size_t olen = 0;
  if (mbedtls_cipher_crypt(&ciph, iv, 8, ct, ct_len, plain, &olen) != 0) {
    mbedtls_cipher_free(&ciph);
    return -1;
  }
  mbedtls_cipher_free(&ciph);
  *plain_len = olen;
  if (ct_len >= 8)
    memcpy(iv_out, ct + ct_len - 8, 8);
  return 0;
}

/* Parse an encrypted Informational exchange after MM5 and detect notify type.
 * Returns: >0 = notify type seen (e.g. IKE_N_INVALID_HASH_INFORMATION), 0 = no notify, -1 = decrypt/parse failure. */
static int info_extract_notify_type(const uint8_t *pkt, int pkt_len, int p1_aes_bits, int p1_sha256,
                                    const uint8_t *aeskey, const uint8_t *deskey24, const uint8_t msg5_last_block[16]) {
  if (pkt == NULL || pkt_len < 28)
    return -1;
  if (pkt[18] != IKE_EXCH_INFO || (pkt[19] & IKE_FLAG_ENC) == 0)
    return 0;

  size_t enc_len = (size_t)pkt_len - 28;
  if (enc_len < 8)
    return -1;

  uint32_t mid = util_read_be32(pkt + 20);
  uint8_t plain[512];
  size_t plain_len = 0;
  uint8_t iv_out[16];
  int dec_ok = 0;
  int aes_bits = ike_effective_aes_bits(p1_aes_bits);

  if (aes_bits != 0) {
    uint8_t iv[16];
    if (mid == 0) {
      memcpy(iv, msg5_last_block, 16);
    } else {
      qm_first_iv_alg(p1_sha256, msg5_last_block, 16u, mid, iv);
    }
    dec_ok =
        (isakmp_aes_decrypt(aeskey, aes_bits, iv, pkt + 28, enc_len, plain, sizeof(plain), &plain_len, iv_out) == 0);
  } else {
    uint8_t iv8[8];
    if (mid == 0) {
      memcpy(iv8, msg5_last_block, 8);
    } else {
      qm_first_iv_alg(p1_sha256, msg5_last_block, 8u, mid, iv8);
    }
    dec_ok = (isakmp_3des_decrypt(deskey24, iv8, pkt + 28, enc_len, plain, sizeof(plain), &plain_len, iv_out) == 0);
  }
  if (!dec_ok)
    return -1;

  uint8_t np = pkt[16];
  size_t walk = 0;
  while (walk + 4 <= plain_len) {
    uint16_t pl = util_read_be16(plain + walk + 2);
    if (pl < 4 || walk + pl > plain_len)
      return -1;
    const uint8_t *body = plain + walk + 4;
    size_t blen = pl - 4;
    if (np == IKE_PT_NOTIFY && blen >= 8) {
      uint16_t ntype = util_read_be16(body + 6);
      return (int)ntype;
    }
    np = plain[walk];
    walk += pl;
    if (np == IKE_PT_NONE)
      break;
  }
  return 0;
}

static int isakmp_aes_encrypt(const uint8_t *key, int key_bits, uint8_t iv_io[16], const uint8_t *plain,
                              size_t plain_len, uint8_t *out, size_t out_cap, size_t *out_len) {
  if (key == NULL || (key_bits != 128 && key_bits != 256) || iv_io == NULL || plain == NULL || out == NULL ||
      out_len == NULL) {
    return -1;
  }
  size_t pad = 16u - (plain_len % 16u); /* pad is always in [1..16] */
  if (plain_len > IKE_MAX_MSG_BYTES - pad || plain_len + pad > out_cap)
    return -1;
  size_t tot = plain_len + pad;
  uint8_t stack_buf[512];
  uint8_t *buf = stack_buf;
  uint8_t *heap_buf = NULL;
  if (tot > sizeof(stack_buf)) {
    heap_buf = (uint8_t *)malloc(tot);
    if (heap_buf == NULL)
      return -1;
    buf = heap_buf;
  }
  memcpy(buf, plain, plain_len);
  memset(buf + plain_len, 0, pad);

  mbedtls_cipher_context_t ciph;
  mbedtls_cipher_init(&ciph);
  const mbedtls_cipher_info_t *info =
      mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_AES, key_bits, MBEDTLS_MODE_CBC);
  uint8_t ivc[16];
  memcpy(ivc, iv_io, 16u);
  size_t olen = 0u;
  int ok = 0;
  if (info != NULL && mbedtls_cipher_setup(&ciph, info) == 0 &&
      mbedtls_cipher_setkey(&ciph, key, key_bits, MBEDTLS_ENCRYPT) == 0 &&
      mbedtls_cipher_set_padding_mode(&ciph, MBEDTLS_PADDING_NONE) == 0 &&
      mbedtls_cipher_crypt(&ciph, ivc, 16u, buf, tot, out, &olen) == 0 && olen >= 16u) {
    ok = 1;
  }
  mbedtls_cipher_free(&ciph);
  mbedtls_platform_zeroize(buf, tot);
  free(heap_buf);
  if (!ok)
    return -1;
  memcpy(iv_io, out + olen - 16u, 16u);
  *out_len = olen;
  return 0;
}

static int isakmp_aes_decrypt(const uint8_t *key, int key_bits, const uint8_t iv_in[16], const uint8_t *ct,
                              size_t ct_len, uint8_t *plain, size_t plain_cap, size_t *plain_len, uint8_t iv_out[16]) {
  if (key == NULL || (key_bits != 128 && key_bits != 256) || ct == NULL || plain == NULL || plain_len == NULL ||
      ct_len == 0u || ct_len > plain_cap || (ct_len % 16u) != 0u) {
    return -1;
  }
  uint8_t iv[16];
  memcpy(iv, iv_in, 16);
  mbedtls_cipher_context_t ciph;
  mbedtls_cipher_init(&ciph);
  const mbedtls_cipher_info_t *info =
      mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_AES, key_bits, MBEDTLS_MODE_CBC);
  if (info == NULL || mbedtls_cipher_setup(&ciph, info) != 0 ||
      mbedtls_cipher_setkey(&ciph, key, key_bits, MBEDTLS_DECRYPT) != 0 ||
      mbedtls_cipher_set_padding_mode(&ciph, MBEDTLS_PADDING_NONE) != 0) {
    mbedtls_cipher_free(&ciph);
    return -1;
  }
  size_t olen = 0;
  if (mbedtls_cipher_crypt(&ciph, iv, 16, ct, ct_len, plain, &olen) != 0) {
    mbedtls_cipher_free(&ciph);
    return -1;
  }
  mbedtls_cipher_free(&ciph);
  if (olen == 0)
    return -1;
  /* Payload lengths delimit IKE padding; trailing zero bytes may belong to a valid HASH. */
  *plain_len = olen;
  if (ct_len >= 16)
    memcpy(iv_out, ct + ct_len - 16, 16);
  return 0;
}

typedef enum {
  IKE_MM1_PRIMARY = 0,
  IKE_MM1_COMPAT = 1,
} ike_mm1_profile_t;

typedef struct {
  uint16_t cipher;
  uint16_t key_bits; /* 0 = omit KEY_LENGTH (3DES) */
  uint16_t hash;
  uint16_t dh_group;
} p1_transform_spec_t;

/* Ordered strongest-first across ECP-384, MODP4096, MODP3072, MODP2048, then MODP1024 fallback.
 * Indices [6..12] preserve the exact original 7-transform legacy proposal. */
static const p1_transform_spec_t k_p1_transform_specs[13] = {
    {7u, 256u, IKE_HASH_SHA2_256, 20u}, {7u, 128u, IKE_HASH_SHA2_256, 20u}, {7u, 256u, IKE_HASH_SHA2_256, 16u},
    {7u, 128u, IKE_HASH_SHA2_256, 16u}, {7u, 256u, IKE_HASH_SHA2_256, 15u}, {7u, 128u, IKE_HASH_SHA2_256, 15u},
    {7u, 256u, IKE_HASH_SHA2_256, 14u}, {7u, 128u, IKE_HASH_SHA2_256, 14u}, {7u, 256u, IKE_HASH_SHA1, 14u},
    {7u, 128u, IKE_HASH_SHA1, 14u},     {5u, 0u, IKE_HASH_SHA1, 14u},       {7u, 128u, IKE_HASH_SHA1, 2u},
    {5u, 0u, IKE_HASH_SHA1, 2u},
};
#define IKE_P1_TRANSFORM_COUNT (sizeof(k_p1_transform_specs) / sizeof(k_p1_transform_specs[0]))
#define IKE_P1_LEGACY_OFFSET 6u
#define IKE_P1_LEGACY_COUNT (IKE_P1_TRANSFORM_COUNT - IKE_P1_LEGACY_OFFSET)

static size_t build_p1_sa_for_auth_ex(uint8_t *b, size_t cap, int include_lifetimes, uint16_t auth_method,
                                      int legacy_only) {
  static const uint8_t attrs_life[] = {0x80, 0x0b, 0x00, 0x01, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x00, 0x70, 0x80};
  const size_t life_len = include_lifetimes ? sizeof(attrs_life) : 0u;
  const size_t start = legacy_only ? IKE_P1_LEGACY_OFFSET : 0u;
  const size_t n_specs = legacy_only ? IKE_P1_LEGACY_COUNT : IKE_P1_TRANSFORM_COUNT;
  size_t need = 8u + 8u;
  for (size_t i = 0u; i < n_specs; i++) {
    const p1_transform_spec_t *sp = &k_p1_transform_specs[start + i];
    need += 8u + (sp->key_bits != 0u ? 20u : 16u) + life_len;
  }
  if (b == NULL || cap < need)
    return 0u;

  size_t o = 0u;
  util_write_be32(b + o, 1u); /* DOI = IPSEC */
  o += 4u;
  util_write_be32(b + o, 1u); /* Situation = SIT_IDENTITY_ONLY */
  o += 4u;

  /* One ISAKMP Proposal with all Transform payloads (Libreswan 5.x rejects multiple chained Proposal payloads). */
  size_t prop0 = o;
  b[o++] = IKE_PT_NONE;
  b[o++] = 0u;
  size_t prop_len_m = o;
  o += 2u;
  b[o++] = 1u;
  b[o++] = 1u;
  b[o++] = 0u;
  b[o++] = (uint8_t)n_specs;

  for (size_t i = 0u; i < n_specs; i++) {
    const p1_transform_spec_t *sp = &k_p1_transform_specs[start + i];
    const size_t t_start = o;
    b[o++] = (i + 1u == n_specs) ? IKE_PT_NONE : IKE_PT_T;
    b[o++] = 0u;
    size_t t_len_m = o;
    o += 2u;
    b[o++] = (uint8_t)(i + 1u);
    b[o++] = 1u; /* KEY_IKE */
    b[o++] = 0u;
    b[o++] = 0u;

    /* TV Encryption Algorithm (1) */
    util_write_be16(b + o, 0x8001u);
    util_write_be16(b + o + 2u, sp->cipher);
    o += 4u;
    if (sp->key_bits != 0u) {
      /* TV Key Length (14) */
      util_write_be16(b + o, 0x800eu);
      util_write_be16(b + o + 2u, sp->key_bits);
      o += 4u;
    }
    /* TV Hash Algorithm (2) */
    util_write_be16(b + o, 0x8002u);
    util_write_be16(b + o + 2u, sp->hash);
    o += 4u;
    /* TV Authentication Method (3) */
    util_write_be16(b + o, 0x8003u);
    util_write_be16(b + o + 2u, auth_method);
    o += 4u;
    /* TV Group Description (4) */
    util_write_be16(b + o, 0x8004u);
    util_write_be16(b + o + 2u, sp->dh_group);
    o += 4u;

    if (include_lifetimes) {
      memcpy(b + o, attrs_life, sizeof(attrs_life));
      o += sizeof(attrs_life);
    }
    util_write_be16(b + t_len_m, (uint16_t)(o - t_start));
  }
  util_write_be16(b + prop_len_m, (uint16_t)(o - prop0));
  return o;
}

static size_t build_p1_sa_for_auth(uint8_t *b, size_t cap, int include_lifetimes, uint16_t auth_method) {
  return build_p1_sa_for_auth_ex(b, cap, include_lifetimes, auth_method, 0);
}

static size_t ike_build_mm1_packet(uint8_t *pkt, size_t pkt_cap, const uint8_t icookie[8], const uint8_t *sa_inner,
                                   size_t sa_len, ike_mm1_profile_t profile) {
  typedef struct {
    const uint8_t *bytes;
    size_t len;
  } vid_entry_t;
  static const uint8_t k_vid_natt_draft02_nl[16] = {0x90, 0xcb, 0x80, 0x91, 0x3e, 0xbb, 0x69, 0x6e,
                                                    0x08, 0x63, 0x81, 0xb5, 0xec, 0x42, 0x7b, 0x1f};
  static const uint8_t k_vid_natt_draft02[16] = {0xcd, 0x60, 0x46, 0x43, 0x35, 0xdf, 0x21, 0xf8,
                                                 0x7c, 0xfd, 0xb2, 0xfc, 0x68, 0xb6, 0xa4, 0x48};
  static const uint8_t k_vid_natt_draft03[16] = {0x7d, 0x94, 0x19, 0xa6, 0x53, 0x10, 0xca, 0x6f,
                                                 0x2c, 0x17, 0x9d, 0x92, 0x15, 0x52, 0x9d, 0x56};
  static const uint8_t k_vid_dpd[16] = {0xaf, 0xca, 0xd7, 0x13, 0x68, 0xa1, 0xf1, 0xc9,
                                        0x6b, 0x86, 0x96, 0xfc, 0x77, 0x57, 0x01, 0x00};
  static const vid_entry_t primary_vids[] = {
      {k_vid_rfc3947, sizeof(k_vid_rfc3947)},
      {k_vid_frag, sizeof(k_vid_frag)},
  };
  static const vid_entry_t compat_vids[] = {
      {k_vid_rfc3947, sizeof(k_vid_rfc3947)},
      {k_vid_frag, sizeof(k_vid_frag)},
      {k_vid_natt_draft02_nl, sizeof(k_vid_natt_draft02_nl)},
      {k_vid_natt_draft02, sizeof(k_vid_natt_draft02)},
      {k_vid_natt_draft03, sizeof(k_vid_natt_draft03)},
      {k_vid_dpd, sizeof(k_vid_dpd)},
  };
  const vid_entry_t *vids = (profile == IKE_MM1_COMPAT) ? compat_vids : primary_vids;
  const size_t vid_count = (profile == IKE_MM1_COMPAT) ? (sizeof(compat_vids) / sizeof(compat_vids[0]))
                                                       : (sizeof(primary_vids) / sizeof(primary_vids[0]));
  size_t total = 28u + 4u + sa_len;
  for (size_t i = 0u; i < vid_count; i++)
    total += 4u + vids[i].len;
  if (pkt == NULL || icookie == NULL || sa_inner == NULL || sa_len == 0u || pkt_cap < total)
    return 0u;

  size_t o = 0u;
  memcpy(pkt + o, icookie, 8u);
  o += 8u;
  memset(pkt + o, 0, 8u);
  o += 8u;
  pkt[o++] = IKE_PT_SA;
  pkt[o++] = 0x10u;
  pkt[o++] = IKE_EXCH_MAIN;
  pkt[o++] = 0u;
  util_write_be32(pkt + o, 0u);
  o += 4u;
  size_t len_m1 = o;
  o += 4u;

  pkt[o++] = IKE_PT_VID;
  pkt[o++] = 0u;
  util_write_be16(pkt + o, (uint16_t)(4u + sa_len));
  o += 2u;
  memcpy(pkt + o, sa_inner, sa_len);
  o += sa_len;

  for (size_t i = 0u; i < vid_count; i++) {
    pkt[o++] = (i + 1u < vid_count) ? IKE_PT_VID : IKE_PT_NONE;
    pkt[o++] = 0u;
    util_write_be16(pkt + o, (uint16_t)(4u + vids[i].len));
    o += 2u;
    memcpy(pkt + o, vids[i].bytes, vids[i].len);
    o += vids[i].len;
  }
  util_write_be32(pkt + len_m1, (uint32_t)o);
  return o;
}

// Build Phase 2 ESP SA payload body (DOI + Situation + Proposal + Transform).
// Proposes AES-128-CBC (id=12) and 3DES-CBC (id=3), both with HMAC-SHA1-96 and transport mode.
// Phase 2 SA attribute types are from the IPSEC DOI (RFC 2407 sec 4.5):
//   type 4 = ENCAPSULATION_MODE (2=Transport, 4=UDP-Encap-Transport)
//   type 5 = AUTH_ALGORITHM    (2=HMAC-SHA1-96)
//   type 6  = KEY_LENGTH        (128 for AES-128)
static size_t build_p2_esp_sa(uint8_t *b, size_t cap, uint32_t spi_be, int use4500) {
  size_t o = 0;
  if (o + 56 > cap)
    return 0;
  const uint8_t encap_mode = use4500 ? 0x04u : 0x02u;
  util_write_be32(b + o, 1);
  o += 4; /* DOI = IPSEC (1) */
  util_write_be32(b + o, 1);
  o += 4; /* Situation = SIT_IDENTITY_ONLY (1) */
  size_t p0 = o;
  b[o++] = IKE_PT_NONE; /* next proposal */
  b[o++] = 0;           /* reserved */
  size_t p_len_m = o;
  o += 2;
  b[o++] = 1; /* proposal # */
  b[o++] = 3; /* protocol = ESP */
  b[o++] = 4; /* SPI size */
  b[o++] = 2; /* # transforms */
  util_write_be32(b + o, spi_be);
  o += 4;
  size_t t0 = o;
  b[o++] = IKE_PT_T; /* next transform */
  b[o++] = 0;        /* reserved */
  size_t t_len_m = o;
  o += 2;
  b[o++] = 1;  /* transform # */
  b[o++] = 12; /* transform ID = ESP_AES (12) */
  b[o++] = 0;
  b[o++] = 0; /* reserved */
  /* ENCAPSULATION_MODE: 4=UDP-Encap-Transport (RFC 3947) when NAT-T, 2=Transport when raw ESP */
  b[o++] = 0x80;
  b[o++] = 0x04;
  b[o++] = 0x00;
  b[o++] = encap_mode;
  /* AUTH_ALGORITHM = HMAC-SHA1-96 (type 5, value 2) */
  b[o++] = 0x80;
  b[o++] = 0x05;
  b[o++] = 0x00;
  b[o++] = 0x02;
  /* KEY_LENGTH = 128 bits (IPsec DOI type 6, value 128) */
  b[o++] = 0x80;
  b[o++] = 0x06;
  b[o++] = 0x00;
  b[o++] = 0x80;
  util_write_be16(b + t_len_m, (uint16_t)(o - t0));

  size_t t1 = o;
  b[o++] = IKE_PT_NONE; /* next transform = NONE */
  b[o++] = 0;
  size_t t1_len_m = o;
  o += 2;
  b[o++] = 2; /* transform # */
  b[o++] = 3; /* transform ID = ESP_3DES (3) */
  b[o++] = 0;
  b[o++] = 0;
  /* ENCAPSULATION_MODE: 4=UDP-Encap-Transport when NAT-T, 2=Transport when raw ESP. */
  b[o++] = 0x80;
  b[o++] = 0x04;
  b[o++] = 0x00;
  b[o++] = encap_mode;
  /* AUTH_ALGORITHM = HMAC-SHA1-96 (2). */
  b[o++] = 0x80;
  b[o++] = 0x05;
  b[o++] = 0x00;
  b[o++] = 0x02;
  /* RFC 2407: fixed-length ciphers omit the KEY_LENGTH attribute. */
  util_write_be16(b + t1_len_m, (uint16_t)(o - t1));
  util_write_be16(b + p_len_m, (uint16_t)(o - p0));
  return o;
}

static int nat_need_4500_len(const am2_t *a, const uint8_t *h_us, const uint8_t *h_peer, size_t h_len) {
  if (a->natd_count == 0)
    return 0;
  int su = 0, sp = 0;
  for (int i = 0; i < a->natd_count; i++) {
    if (a->natd_lens[i] == h_len && memcmp(a->natd[i], h_us, h_len) == 0)
      su = 1;
    if (a->natd_lens[i] == h_len && memcmp(a->natd[i], h_peer, h_len) == 0)
      sp = 1;
  }
  return !(su && sp);
}

typedef struct {
  uint32_t spi_r;
  uint8_t cipher;
  size_t enc_key_len;
} esp_qm_selection_t;

static int parse_qm_esp_transform(const uint8_t *transform, size_t transform_len, uint8_t *cipher,
                                  size_t *enc_key_len) {
  if (transform == NULL || cipher == NULL || enc_key_len == NULL || transform_len < 8)
    return -1;
  uint8_t id = transform[5];
  if (id == ESP_CIPHER_AES_CBC) {
    *cipher = ESP_CIPHER_AES_CBC;
    *enc_key_len = 16;
  } else if (id == ESP_CIPHER_3DES_CBC) {
    *cipher = ESP_CIPHER_3DES_CBC;
    *enc_key_len = 24;
  } else {
    return -1;
  }

  /* Validate attributes present in the selected transform without requiring optional extensions. */
  size_t off = 8;
  while (off + 4 <= transform_len) {
    uint16_t attr_type = util_read_be16(transform + off);
    uint16_t attr_value = util_read_be16(transform + off + 2);
    int basic = (attr_type & 0x8000u) != 0;
    size_t attr_size = basic ? 4u : 4u + attr_value;
    if (off + attr_size > transform_len)
      return -1;
    uint16_t type = (uint16_t)(attr_type & 0x7fffu);
    if (type == 6 && ((!basic && attr_value != 2) || (basic && attr_value == 0)))
      return -1;
    if (type == 6) {
      uint16_t bits = basic ? attr_value : util_read_be16(transform + off + 4);
      if ((*cipher == ESP_CIPHER_AES_CBC && bits != 128) || (*cipher == ESP_CIPHER_3DES_CBC && bits != 192))
        return -1;
    }
    off += attr_size;
  }
  return off == transform_len ? 0 : -1;
}

/* Parse MM2 ISAKMP SA + VID payloads and extract Phase 1 cipher, hash, DH group, frag VID, and raw SA body. */
static int extract_mm2_p1_selection_slice(const uint8_t *in, size_t inlen, uint16_t expected_auth,
                                          size_t offered_offset, size_t offered_count, uint8_t *sa2_body,
                                          size_t sa2_cap, size_t *sa2_body_len, int *p1_aes_bits, int *p1_sha256,
                                          unsigned *dh_group, int *peer_supports_frag) {
  if (in == NULL || sa2_body == NULL || sa2_body_len == NULL || p1_aes_bits == NULL || p1_sha256 == NULL ||
      dh_group == NULL || inlen < 28 || offered_count == 0u || offered_offset > IKE_P1_TRANSFORM_COUNT ||
      offered_count > IKE_P1_TRANSFORM_COUNT - offered_offset) {
    return -1;
  }
  *sa2_body_len = 0u;
  *p1_aes_bits = 0;
  *p1_sha256 = 0;
  *dh_group = 0u;
  if (peer_supports_frag != NULL)
    *peer_supports_frag = 0;

  const uint8_t *mp = in + 28;
  size_t left = inlen - 28;
  uint8_t np = in[16];
  while (np && left >= 4) {
    size_t pl = util_read_be16(mp + 2);
    if (pl < 4 || pl > left)
      return -1;
    if (np == IKE_PT_SA) {
      if (pl < 28 || pl - 4 > sa2_cap)
        return -1;
      memcpy(sa2_body, mp + 4, pl - 4);
      *sa2_body_len = pl - 4;
      const uint8_t *proposal = mp + 12;
      size_t spi_size = proposal[6];
      if (proposal[5] != 1 || spi_size > 16 || proposal[7] != 1)
        return -1;
      size_t proposal_len = util_read_be16(proposal + 2);
      if (proposal_len != pl - 12 || proposal_len < 16u + spi_size)
        return -1;
      const uint8_t *tr = proposal + 8 + spi_size;
      size_t tl = util_read_be16(tr + 2);
      /* Some peers (e.g. Yamaha RTX) leave Next Payload = Transform (3) on a single MM2 transform. */
      if (tl != proposal_len - 8u - spi_size || (tr[0] != IKE_PT_NONE && tr[0] != IKE_PT_T) || tr[5] != 1)
        return -1;
      unsigned cipher = 0, hash = 0, auth = 0, group = 0, bits = 0;
      int has_cipher = 0, has_hash = 0, has_auth = 0, has_group = 0, has_bits = 0;
      for (size_t off = 8; off < tl;) {
        if (tl - off < 4)
          return -1;
        unsigned type = util_read_be16(tr + off), val = util_read_be16(tr + off + 2);
        unsigned attr_id = type & 0x7fffu;
        if (!(type & 0x8000u)) {
          if (val > tl - off - 4)
            return -1;
          /* Reject TLV encoding of the negotiated transform tuple attributes (RFC 2408 §4.2). */
          if (attr_id == 1u || attr_id == 2u || attr_id == 3u || attr_id == 4u || attr_id == 14u)
            return -1;
          off += 4 + val;
          continue;
        }
        switch (attr_id) {
        case 1u:
          if (has_cipher)
            return -1;
          has_cipher = 1;
          cipher = val;
          break;
        case 2u:
          if (has_hash)
            return -1;
          has_hash = 1;
          hash = val;
          break;
        case 3u:
          if (has_auth)
            return -1;
          has_auth = 1;
          auth = val;
          break;
        case 4u:
          if (has_group)
            return -1;
          has_group = 1;
          group = val;
          break;
        case 14u:
          if (has_bits)
            return -1;
          has_bits = 1;
          bits = val;
          break;
        default:
          break;
        }
        off += 4;
      }
      if (!has_cipher || !has_hash || !has_auth || !has_group || auth != expected_auth)
        return -1;
      if (cipher == 5u && has_bits)
        return -1;
      if (cipher == 7u && !has_bits)
        return -1;
      const unsigned eff_bits = has_bits ? bits : 0u;
      int matched = 0;
      for (size_t i = offered_offset; i < offered_offset + offered_count; i++) {
        const p1_transform_spec_t *sp = &k_p1_transform_specs[i];
        if (cipher == sp->cipher && eff_bits == sp->key_bits && hash == sp->hash && group == sp->dh_group) {
          matched = 1;
          break;
        }
      }
      if (!matched)
        return -1;
      *p1_aes_bits = (cipher == 7u) ? (int)eff_bits : 0;
      *p1_sha256 = (hash == IKE_HASH_SHA2_256) ? 1 : 0;
      *dh_group = group;
    } else if (np == IKE_PT_VID && peer_supports_frag != NULL) {
      size_t blen = pl - 4u;
      if (blen >= IKE_VID_FRAG_PREFIX_LEN && memcmp(mp + 4, k_vid_frag, IKE_VID_FRAG_PREFIX_LEN) == 0) {
        *peer_supports_frag = 1;
      }
    }
    np = mp[0];
    mp += pl;
    left -= pl;
  }
  return *dh_group ? 0 : -1;
}

static int extract_mm2_p1_selection_ex(const uint8_t *in, size_t inlen, uint16_t expected_auth, uint8_t *sa2_body,
                                       size_t sa2_cap, size_t *sa2_body_len, int *p1_aes_bits, int *p1_sha256,
                                       unsigned *dh_group, int *peer_supports_frag) {
  return extract_mm2_p1_selection_slice(in, inlen, expected_auth, 0u, IKE_P1_TRANSFORM_COUNT, sa2_body, sa2_cap,
                                        sa2_body_len, p1_aes_bits, p1_sha256, dh_group, peer_supports_frag);
}

/* QM2 SA may contain multiple Proposal substructures; some servers echo the initiator SPI
 * before the responder SPI. Outbound ESP must use our spi_i; inbound keymat uses peer SPI. */
static int extract_qm2_esp_selection(const uint8_t *sa_hdr, size_t sa_pl_len, uint32_t our_esp_spi,
                                     esp_qm_selection_t *out) {
  if (sa_hdr == NULL || out == NULL || sa_pl_len < 4 + 16)
    return -1;
  const uint8_t *b = sa_hdr + 4;
  size_t inner = sa_pl_len - 4;
  const uint8_t *p = b + 8;
  size_t left = inner - 8;
  uint32_t last_spi = 0;
  uint32_t peer_spi = 0;
  uint8_t selected_cipher = 0;
  size_t selected_key_len = 0;
  while (left >= 8) {
    uint16_t plen = util_read_be16(p + 2);
    if (plen < 8 || plen > left)
      return -1;
    uint8_t spi_size = p[6];
    if (p[5] == 3 && spi_size == 4 && plen >= (size_t)8 + spi_size) {
      uint32_t spi = util_read_be32(p + 8);
      if (spi != 0) {
        last_spi = spi;
        if (spi != our_esp_spi)
          peer_spi = spi;
      }
      size_t transforms_off = 8u + spi_size;
      size_t transform_left = plen - transforms_off;
      const uint8_t *t = p + transforms_off;
      while (transform_left >= 8) {
        uint16_t tlen = util_read_be16(t + 2);
        if (tlen < 8 || tlen > transform_left)
          return -1;
        uint8_t cipher = 0;
        size_t key_len = 0;
        if (parse_qm_esp_transform(t, tlen, &cipher, &key_len) == 0 && selected_cipher == 0) {
          selected_cipher = cipher;
          selected_key_len = key_len;
        }
        uint8_t next = t[0];
        t += tlen;
        transform_left -= tlen;
        if (next == IKE_PT_NONE)
          break;
      }
      if (transform_left != 0)
        return -1;
    }
    uint8_t next = p[0];
    p += plen;
    left -= plen;
    if (next == IKE_PT_NONE)
      break;
  }
  if (left != 0 || selected_cipher == 0 || peer_spi == 0) {
    if (peer_spi == 0 && last_spi == our_esp_spi)
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                        "Quick Mode SA parse ambiguous: only initiator SPI %08x seen in QM2 SA", (unsigned)our_esp_spi);
    return -1;
  }
  out->spi_r = peer_spi;
  out->cipher = selected_cipher;
  out->enc_key_len = selected_key_len;
  return 0;
}

/* IKEv1 Quick Mode KEYMAT expansion (RFC 2409 Appendix B):
 * K1 = prf(SKEYID_d, S)
 * K2 = prf(SKEYID_d, K1 | S)
 * K3 = prf(SKEYID_d, K2 | S) ... */
static int keymat_expand_ikev1_alg(int use_sha256, const uint8_t *skd, size_t skd_len, const uint8_t *seed,
                                   size_t seed_len, uint8_t *out, size_t need) {
  size_t hlen = ike_hash_len(use_sha256);
  size_t off = 0u;
  uint8_t block[32];
  uint8_t prev[32];
  int have_prev = 0;
  while (off < need) {
    uint8_t inb[192];
    if (seed_len > sizeof(inb) || hlen + seed_len > sizeof(inb))
      return -1;
    size_t ix = 0u;
    if (have_prev) {
      memcpy(inb, prev, hlen);
      ix = hlen;
    }
    have_prev = 1;
    memcpy(inb + ix, seed, seed_len);
    ix += seed_len;
    if (ike_prf(use_sha256, skd, skd_len, inb, ix, block) != 0) {
      mbedtls_platform_zeroize(block, sizeof(block));
      mbedtls_platform_zeroize(prev, sizeof(prev));
      return -1;
    }
    memcpy(prev, block, hlen);
    size_t take = hlen;
    if (off + take > need)
      take = need - off;
    memcpy(out + off, block, take);
    off += take;
  }
  mbedtls_platform_zeroize(block, sizeof(block));
  mbedtls_platform_zeroize(prev, sizeof(prev));
  return 0;
}

static int ike_install_esp_keymat_alg(esp_keys_t *esp, int use_sha256, const uint8_t *skeyid_d, size_t skeyid_d_len,
                                      uint32_t spi_i, uint32_t spi_r, const uint8_t *ni_qm, size_t ni_qm_len,
                                      const uint8_t *nr_qm, size_t nr_qm_len, uint8_t cipher, size_t esp_enc_key_len,
                                      int ip_af, const uint8_t ip_us[16], const uint8_t ip_peer[16]) {
  if (esp == NULL || skeyid_d == NULL || ni_qm == NULL || nr_qm == NULL || ni_qm_len > 64u || nr_qm_len > 64u ||
      esp_enc_key_len > 24u)
    return -1;
  const size_t esp_keymat_len = esp_enc_key_len + 20u;
  uint8_t keymat_a_i[44], keymat_a_r[44];
  {
    /* Variant A: per-SA, seed = proto|spi|Ni|Nr */
    uint8_t seed_r[1 + 4 + 64 + 64], seed_i[1 + 4 + 64 + 64];
    size_t sl_r = 0, sl_i = 0;
    seed_r[sl_r++] = 3;
    util_write_be32(seed_r + sl_r, spi_r);
    sl_r += 4;
    memcpy(seed_r + sl_r, ni_qm, ni_qm_len);
    sl_r += ni_qm_len;
    memcpy(seed_r + sl_r, nr_qm, nr_qm_len);
    sl_r += nr_qm_len;
    seed_i[sl_i++] = 3;
    util_write_be32(seed_i + sl_i, spi_i);
    sl_i += 4;
    memcpy(seed_i + sl_i, ni_qm, ni_qm_len);
    sl_i += ni_qm_len;
    memcpy(seed_i + sl_i, nr_qm, nr_qm_len);
    sl_i += nr_qm_len;
    if (keymat_expand_ikev1_alg(use_sha256, skeyid_d, skeyid_d_len, seed_r, sl_r, keymat_a_r, esp_keymat_len) != 0 ||
        keymat_expand_ikev1_alg(use_sha256, skeyid_d, skeyid_d_len, seed_i, sl_i, keymat_a_i, esp_keymat_len) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: keymat expansion variant A failed");
      return -1;
    }
  }
#if (defined(TUNNEL_FORGE_DEBUG_ESP_KEYMAT) && TUNNEL_FORGE_DEBUG_ESP_KEYMAT) || TUNNEL_FORGE_KEYMAT_VARIANT == 2
  uint8_t keymat_b_i[44], keymat_b_r[44];
  {
    /* Variant B: one stream, seed = proto|spi_i|spi_r|Ni|Nr, split to i/r blocks */
    uint8_t seed[1 + 4 + 4 + 64 + 64];
    size_t sl = 0;
    seed[sl++] = 3;
    util_write_be32(seed + sl, spi_i);
    sl += 4;
    util_write_be32(seed + sl, spi_r);
    sl += 4;
    memcpy(seed + sl, ni_qm, ni_qm_len);
    sl += ni_qm_len;
    memcpy(seed + sl, nr_qm, nr_qm_len);
    sl += nr_qm_len;
    uint8_t stream[88];
    if (keymat_expand_ikev1_alg(use_sha256, skeyid_d, skeyid_d_len, seed, sl, stream, esp_keymat_len * 2u) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: keymat expansion variant B failed");
      return -1;
    }
    memcpy(keymat_b_i, stream, esp_keymat_len);
    memcpy(keymat_b_r, stream + esp_keymat_len, esp_keymat_len);
    mbedtls_platform_zeroize(stream, sizeof(stream));
  }
#endif
#if (defined(TUNNEL_FORGE_DEBUG_ESP_KEYMAT) && TUNNEL_FORGE_DEBUG_ESP_KEYMAT) || TUNNEL_FORGE_KEYMAT_VARIANT == 3
  uint8_t keymat_c_i[44], keymat_c_r[44];
  {
    /* Variant C: one stream, seed = proto|spi_i|spi_r|Nr|Ni, split to i/r blocks */
    uint8_t seed[1 + 4 + 4 + 64 + 64];
    size_t sl = 0;
    seed[sl++] = 3;
    util_write_be32(seed + sl, spi_i);
    sl += 4;
    util_write_be32(seed + sl, spi_r);
    sl += 4;
    memcpy(seed + sl, nr_qm, nr_qm_len);
    sl += nr_qm_len;
    memcpy(seed + sl, ni_qm, ni_qm_len);
    sl += ni_qm_len;
    uint8_t stream[88];
    if (keymat_expand_ikev1_alg(use_sha256, skeyid_d, skeyid_d_len, seed, sl, stream, esp_keymat_len * 2u) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: keymat expansion variant C failed");
      return -1;
    }
    memcpy(keymat_c_i, stream, esp_keymat_len);
    memcpy(keymat_c_r, stream + esp_keymat_len, esp_keymat_len);
    mbedtls_platform_zeroize(stream, sizeof(stream));
  }
#endif

  const uint8_t *keymat_i = keymat_a_i;
  const uint8_t *keymat_r = keymat_a_r;
  enum { KEYMAT_VARIANT_A = 1, KEYMAT_VARIANT_B = 2, KEYMAT_VARIANT_C = 3 };
  const int active_keymat_variant = TUNNEL_FORGE_KEYMAT_VARIANT;
#if defined(TUNNEL_FORGE_DEBUG_ESP_KEYMAT) && TUNNEL_FORGE_DEBUG_ESP_KEYMAT
  const char *keymat_variant = "A";
#endif
#if (defined(TUNNEL_FORGE_DEBUG_ESP_KEYMAT) && TUNNEL_FORGE_DEBUG_ESP_KEYMAT) || TUNNEL_FORGE_KEYMAT_VARIANT == 2
  if (active_keymat_variant == KEYMAT_VARIANT_B) {
    keymat_i = keymat_b_i;
    keymat_r = keymat_b_r;
#if defined(TUNNEL_FORGE_DEBUG_ESP_KEYMAT) && TUNNEL_FORGE_DEBUG_ESP_KEYMAT
    keymat_variant = "B";
#endif
  }
#endif
#if (defined(TUNNEL_FORGE_DEBUG_ESP_KEYMAT) && TUNNEL_FORGE_DEBUG_ESP_KEYMAT) || TUNNEL_FORGE_KEYMAT_VARIANT == 3
  if (active_keymat_variant == KEYMAT_VARIANT_C) {
    keymat_i = keymat_c_i;
    keymat_r = keymat_c_r;
#if defined(TUNNEL_FORGE_DEBUG_ESP_KEYMAT) && TUNNEL_FORGE_DEBUG_ESP_KEYMAT
    keymat_variant = "C";
#endif
  }
#endif
  (void)active_keymat_variant;

  /* Libreswan transport-mode SA directions are opposite of local "initiator/responder" labels:
   * client outbound must use the peer's inbound SPI/material from QM2. */
  esp->spi_i = spi_r;
  esp->spi_r = spi_i;
  esp->enc_key_len = esp_enc_key_len;
  esp->auth_key_len = 20;
  esp->cipher = cipher;
  esp->ip_af = (uint8_t)ip_af;
  size_t ip_copy_len = (ip_af == AF_INET6) ? 16u : 4u;
  memset(esp->ip_src, 0, sizeof(esp->ip_src));
  memset(esp->ip_dst, 0, sizeof(esp->ip_dst));
  memcpy(esp->ip_src, ip_us, ip_copy_len);
  memcpy(esp->ip_dst, ip_peer, ip_copy_len);
  memcpy(esp->enc_key, keymat_r, esp_enc_key_len);
  memcpy(esp->auth_key, keymat_r + esp_enc_key_len, 20);
  memcpy(esp->enc_key + esp_enc_key_len, keymat_i, esp_enc_key_len);
  memcpy(esp->auth_key + 20, keymat_i + esp_enc_key_len, 20);
  esp->seq_i = 1;
  esp->replay_bitmap = 0;
  esp->replay_top = 0;
  esp->outbound_profile = 0;

#if defined(TUNNEL_FORGE_DEBUG_ESP_KEYMAT) && TUNNEL_FORGE_DEBUG_ESP_KEYMAT
  if (s_ike_keymat_variants_log_once == 0) {
    s_ike_keymat_variants_log_once = 1;
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                      "IKE keymat probe: build=kmat-v3 macro=%d active=%s spi_i=%08x spi_r=%08x", active_keymat_variant,
                      keymat_variant, (unsigned)spi_i, (unsigned)spi_r);
    tunnel_engine_log(
        ANDROID_LOG_DEBUG, LOG_TAG,
        "IKE keymat A cipher=%u: out=%02x%02x%02x%02x/%02x%02x%02x%02x in=%02x%02x%02x%02x/%02x%02x%02x%02x",
        (unsigned)cipher, keymat_a_r[0], keymat_a_r[1], keymat_a_r[2], keymat_a_r[3], keymat_a_r[esp_enc_key_len],
        keymat_a_r[esp_enc_key_len + 1], keymat_a_r[esp_enc_key_len + 2], keymat_a_r[esp_enc_key_len + 3],
        keymat_a_i[0], keymat_a_i[1], keymat_a_i[2], keymat_a_i[3], keymat_a_i[esp_enc_key_len],
        keymat_a_i[esp_enc_key_len + 1], keymat_a_i[esp_enc_key_len + 2], keymat_a_i[esp_enc_key_len + 3]);
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE keymat A K1/K2 out=%02x%02x%02x%02x/%02x%02x%02x%02x",
                      keymat_a_r[0], keymat_a_r[1], keymat_a_r[2], keymat_a_r[3], keymat_a_r[esp_enc_key_len],
                      keymat_a_r[esp_enc_key_len + 1], keymat_a_r[esp_enc_key_len + 2],
                      keymat_a_r[esp_enc_key_len + 3]);
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                      "IKE keymat B: out=%02x%02x%02x%02x/%02x%02x%02x%02x in=%02x%02x%02x%02x/%02x%02x%02x%02x",
                      keymat_b_r[0], keymat_b_r[1], keymat_b_r[2], keymat_b_r[3], keymat_b_r[esp_enc_key_len],
                      keymat_b_r[esp_enc_key_len + 1], keymat_b_r[esp_enc_key_len + 2], keymat_b_r[esp_enc_key_len + 3],
                      keymat_b_i[0], keymat_b_i[1], keymat_b_i[2], keymat_b_i[3], keymat_b_i[esp_enc_key_len],
                      keymat_b_i[esp_enc_key_len + 1], keymat_b_i[esp_enc_key_len + 2],
                      keymat_b_i[esp_enc_key_len + 3]);
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE keymat B K1/K2 out=%02x%02x%02x%02x/%02x%02x%02x%02x",
                      keymat_b_r[0], keymat_b_r[1], keymat_b_r[2], keymat_b_r[3], keymat_b_r[esp_enc_key_len],
                      keymat_b_r[esp_enc_key_len + 1], keymat_b_r[esp_enc_key_len + 2],
                      keymat_b_r[esp_enc_key_len + 3]);
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                      "IKE keymat C: out=%02x%02x%02x%02x/%02x%02x%02x%02x in=%02x%02x%02x%02x/%02x%02x%02x%02x",
                      keymat_c_r[0], keymat_c_r[1], keymat_c_r[2], keymat_c_r[3], keymat_c_r[esp_enc_key_len],
                      keymat_c_r[esp_enc_key_len + 1], keymat_c_r[esp_enc_key_len + 2], keymat_c_r[esp_enc_key_len + 3],
                      keymat_c_i[0], keymat_c_i[1], keymat_c_i[2], keymat_c_i[3], keymat_c_i[esp_enc_key_len],
                      keymat_c_i[esp_enc_key_len + 1], keymat_c_i[esp_enc_key_len + 2],
                      keymat_c_i[esp_enc_key_len + 3]);
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE keymat C K1/K2 out=%02x%02x%02x%02x/%02x%02x%02x%02x",
                      keymat_c_r[0], keymat_c_r[1], keymat_c_r[2], keymat_c_r[3], keymat_c_r[esp_enc_key_len],
                      keymat_c_r[esp_enc_key_len + 1], keymat_c_r[esp_enc_key_len + 2],
                      keymat_c_r[esp_enc_key_len + 3]);
  }
  tunnel_engine_log(
      ANDROID_LOG_DEBUG, LOG_TAG,
      "DEBUG_ESP_KEYMAT: spi_i=%08x spi_r=%08x variant=%s - compare keymat_* to gateway `ip xfrm state` (enc+auth)",
      (unsigned)spi_i, (unsigned)spi_r, keymat_variant);
  ike_hex_dump("keymat_i out(enc|auth)", keymat_i, esp_keymat_len, esp_keymat_len);
  ike_hex_dump("keymat_r in(enc|auth)", keymat_r, esp_keymat_len, esp_keymat_len);
  if (s_ike_keymap_log_once == 0) {
    s_ike_keymap_log_once = 1;
    tunnel_engine_log(
        ANDROID_LOG_DEBUG, LOG_TAG,
        "IKE keymap one-shot: cipher=%u client_out_spi=%08x client_in_spi=%08x out_enc=%02x%02x%02x%02x "
        "out_auth=%02x%02x%02x%02x in_enc=%02x%02x%02x%02x in_auth=%02x%02x%02x%02x",
        (unsigned)esp->cipher, (unsigned)esp->spi_i, (unsigned)esp->spi_r, esp->enc_key[0], esp->enc_key[1],
        esp->enc_key[2], esp->enc_key[3], esp->auth_key[0], esp->auth_key[1], esp->auth_key[2], esp->auth_key[3],
        esp->enc_key[esp->enc_key_len], esp->enc_key[esp->enc_key_len + 1], esp->enc_key[esp->enc_key_len + 2],
        esp->enc_key[esp->enc_key_len + 3], esp->auth_key[20], esp->auth_key[21], esp->auth_key[22], esp->auth_key[23]);
  }
#endif
  mbedtls_platform_zeroize(keymat_a_i, sizeof(keymat_a_i));
  mbedtls_platform_zeroize(keymat_a_r, sizeof(keymat_a_r));
#if (defined(TUNNEL_FORGE_DEBUG_ESP_KEYMAT) && TUNNEL_FORGE_DEBUG_ESP_KEYMAT) || TUNNEL_FORGE_KEYMAT_VARIANT == 2
  mbedtls_platform_zeroize(keymat_b_i, sizeof(keymat_b_i));
  mbedtls_platform_zeroize(keymat_b_r, sizeof(keymat_b_r));
#endif
#if (defined(TUNNEL_FORGE_DEBUG_ESP_KEYMAT) && TUNNEL_FORGE_DEBUG_ESP_KEYMAT) || TUNNEL_FORGE_KEYMAT_VARIANT == 3
  mbedtls_platform_zeroize(keymat_c_i, sizeof(keymat_c_i));
  mbedtls_platform_zeroize(keymat_c_r, sizeof(keymat_c_r));
#endif
  return 0;
}

/* --- IKEv1 Main Mode + Quick Mode until ESP keys and udp_encap socket are ready --- */

static int ike_bytes_all_zero(const uint8_t *buf, size_t len) {
  for (size_t i = 0u; i < len; i++) {
    if (buf[i] != 0u)
      return 0;
  }
  return 1;
}

/**
 * Configure root-privileged transport (Tier 1 Kernel XFRM or Tier 2 raw ESP / UDP-4500 stream) after Quick Mode.
 */
static int ike_finalize_root_transport(l2tp_root_t *root, int ip_af, const uint8_t ip_us[16], const uint8_t ip_peer[16],
                                       uint16_t ike_port_us_be, uint32_t spi_i, int use4500, int v3_ip115,
                                       int disable_ipv6, ike_session_t *ike, esp_keys_t *esp) {
  const int is_v6 = (ip_af == AF_INET6);
  const uint8_t wfam = is_v6 ? TF_L2TP_XFRM_FAMILY_IPV6 : TF_L2TP_XFRM_FAMILY_IPV4;
  const size_t addr_len = is_v6 ? 16u : 4u;

  if (v3_ip115) {
    /* L2TPv3 IP115 uses raw IP protocol 115 socket + kernel XFRM policy (Tier 1) without UDP/1701. */
    esp->inner_proto = 115u;
    uint8_t l2tp_ip[16] = {0};
    int raw_err = 0;
    if (l2tp_root_open_raw_proto(root, wfam, ip_peer, 115u, l2tp_ip, &raw_err) == 0) {
      if (ike_bytes_all_zero(l2tp_ip, addr_len) && ip_us != NULL)
        memcpy(l2tp_ip, ip_us, addr_len);
      tf_l2tp_xfrm_spec_t xspec;
      memset(&xspec, 0, sizeof(xspec));
      xspec.family = wfam;
      memcpy(xspec.local_ip, l2tp_ip, addr_len);
      memcpy(xspec.peer_ip, ip_peer, addr_len);
      xspec.ike_local_port_be = ike_port_us_be;
      util_write_be32((uint8_t *)&xspec.spi_out_be, esp->spi_i);
      util_write_be32((uint8_t *)&xspec.spi_in_be, esp->spi_r);
      xspec.reqid = (spi_i & 0x7fffffffu) | 1u;
      xspec.cipher = esp->cipher;
      xspec.enc_key_len = (uint8_t)esp->enc_key_len;
      xspec.auth_key_len = (uint8_t)esp->auth_key_len;
      xspec.use4500 = use4500 ? 1u : 0u;
      xspec.proto = 115u;
      memcpy(xspec.enc_key_out, esp->enc_key, esp->enc_key_len);
      memcpy(xspec.auth_key_out, esp->auth_key, esp->auth_key_len);
      memcpy(xspec.enc_key_in, esp->enc_key + esp->enc_key_len, esp->enc_key_len);
      memcpy(xspec.auth_key_in, esp->auth_key + 20u, esp->auth_key_len);

      int encap_err = 0;
      int xfrm_err = 0;
      int stream_err = 0;
      int encap_ok = (!use4500 || l2tp_root_set_encap(root, 2, &encap_err) == 0);
      int xfrm_ok = (encap_ok && l2tp_root_xfrm_install(root, &xspec, &xfrm_err) == 0);
      mbedtls_platform_zeroize(&xspec, sizeof(xspec));
      if (xfrm_ok && l2tp_root_start_stream(root, (int)TF_L2TP_STREAM_RAW_ESP, &stream_err) == 0) {
        /* Wipe userspace ESP keys because the kernel handles encryption, while keeping SPIs for rekey/logs. */
        uint32_t spi_i_keep = esp->spi_i;
        uint32_t spi_r_keep = esp->spi_r;
        mbedtls_platform_zeroize(esp->enc_key, sizeof(esp->enc_key));
        mbedtls_platform_zeroize(esp->auth_key, sizeof(esp->auth_key));
        esp->enc_key_len = 0u;
        esp->auth_key_len = 0u;
        esp->udp_encap = 0;
        esp->spi_i = spi_i_keep;
        esp->spi_r = spi_r_keep;
        esp->io_ctx = root;
        esp->io_send = l2tp_root_stream_send;
        esp->io_recv = l2tp_root_stream_recv_wait;
        ike->esp_fd = -1;
        ike->xfrm_max_tun_mtu = is_v6 ? 1380 : 1400;
        ike->root = root;
        tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                          "L2TPv3 IP115 root Tier 1 active: Kernel XFRM + SOCK_RAW(115) (af=%d nat_t=%d)", ip_af,
                          use4500);
        return 0;
      }
      /* Roll back partial XFRM/encap state before falling through to Tier 2 userspace ESP. */
      if (xfrm_ok)
        l2tp_root_xfrm_delete(root);
      if (encap_ok && use4500)
        (void)l2tp_root_set_encap(root, 0, NULL);
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                        "L2TPv3 IP115 Kernel XFRM unavailable (encap=%d xfrm=%d stream=%d); trying Tier 2 fallback",
                        encap_err, xfrm_err, stream_err);
    } else {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "L2TPv3 IP115 SOCK_RAW(115) failed errno=%d; trying Tier 2 fallback",
                        raw_err);
    }
  } else {
    /* Build exact connected peer UDP/1701 endpoint so kernel XFRM matches the negotiated outer peer IP. */
    struct sockaddr_storage peer_1701;
    socklen_t peer_1701_len = 0;
    memset(&peer_1701, 0, sizeof(peer_1701));
    if (is_v6) {
      struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&peer_1701;
      s6->sin6_family = AF_INET6;
      memcpy(&s6->sin6_addr, ip_peer, 16u);
      s6->sin6_port = htons(L2TP_PORT);
      peer_1701_len = (socklen_t)sizeof(*s6);
    } else {
      struct sockaddr_in *s4 = (struct sockaddr_in *)&peer_1701;
      s4->sin_family = AF_INET;
      memcpy(&s4->sin_addr.s_addr, ip_peer, 4u);
      s4->sin_port = htons(L2TP_PORT);
      peer_1701_len = (socklen_t)sizeof(*s4);
    }

    int l2tp_fd = ike_open_udp_socket(&peer_1701, peer_1701_len, 0u, 0, "l2tp_xfrm", NULL);
    if (l2tp_fd >= 0) {
#if defined(__linux__) && defined(SO_NO_CHECK)
      if (!is_v6 && use4500) {
        /* IPv4 NAT-T only: RFC 8200 forbids zero UDP checksums on IPv6. */
        int no_check = 1;
        if (setsockopt(l2tp_fd, SOL_SOCKET, SO_NO_CHECK, &no_check, (socklen_t)sizeof(no_check)) != 0) {
          tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE: setsockopt(SO_NO_CHECK) skipped errno=%d", errno);
        }
      }
#endif
      struct sockaddr_storage lss_l2tp;
      socklen_t lsl_l2tp = sizeof(lss_l2tp);
      int l2tp_af = AF_INET;
      uint8_t l2tp_ip[16] = {0};
      size_t l2tp_ip_len = 0u;
      uint16_t l2tp_port_be = 0u;
      if (getsockname(l2tp_fd, (struct sockaddr *)&lss_l2tp, &lsl_l2tp) == 0 &&
          sockaddr_to_ip((struct sockaddr *)&lss_l2tp, lsl_l2tp, &l2tp_af, l2tp_ip, &l2tp_ip_len, &l2tp_port_be) == 0 &&
          l2tp_af == ip_af) {
        tf_l2tp_xfrm_spec_t xspec;
        memset(&xspec, 0, sizeof(xspec));
        xspec.family = wfam;
        memcpy(xspec.local_ip, l2tp_ip, addr_len);
        memcpy(xspec.peer_ip, ip_peer, addr_len);
        xspec.l2tp_local_port_be = l2tp_port_be;
        xspec.ike_local_port_be = ike_port_us_be;
        util_write_be32((uint8_t *)&xspec.spi_out_be, esp->spi_i);
        util_write_be32((uint8_t *)&xspec.spi_in_be, esp->spi_r);
        /* Derive non-zero per-session XFRM reqid without colliding across reconnects. */
        xspec.reqid = (spi_i & 0x7fffffffu) | 1u;
        xspec.cipher = esp->cipher;
        xspec.enc_key_len = (uint8_t)esp->enc_key_len;
        xspec.auth_key_len = (uint8_t)esp->auth_key_len;
        xspec.use4500 = use4500 ? 1u : 0u;
        memcpy(xspec.enc_key_out, esp->enc_key, esp->enc_key_len);
        memcpy(xspec.auth_key_out, esp->auth_key, esp->auth_key_len);
        memcpy(xspec.enc_key_in, esp->enc_key + esp->enc_key_len, esp->enc_key_len);
        memcpy(xspec.auth_key_in, esp->auth_key + 20u, esp->auth_key_len);

        int encap_err = 0;
        int xfrm_err = 0;
        int encap_ok = (!use4500 || l2tp_root_set_encap(root, 2, &encap_err) == 0);
        int xfrm_ok = (encap_ok && l2tp_root_xfrm_install(root, &xspec, &xfrm_err) == 0);
        mbedtls_platform_zeroize(&xspec, sizeof(xspec));
        if (xfrm_ok) {
          /* Re-connect after XFRM install so l2tp_fd refreshes sk_dst_cache to the xfrm_dst bundle immediately. */
          (void)connect(l2tp_fd, (const struct sockaddr *)&peer_1701, peer_1701_len);
          int xfrm_ip_mtu = 0;
#if defined(__linux__)
          socklen_t mtu_len = (socklen_t)sizeof(xfrm_ip_mtu);
          if (is_v6) {
#if defined(IPV6_MTU)
            if (getsockopt(l2tp_fd, IPPROTO_IPV6, IPV6_MTU, &xfrm_ip_mtu, &mtu_len) != 0)
              xfrm_ip_mtu = 0;
#endif
          } else {
#if defined(IP_MTU)
            if (getsockopt(l2tp_fd, IPPROTO_IP, IP_MTU, &xfrm_ip_mtu, &mtu_len) != 0)
              xfrm_ip_mtu = 0;
#endif
          }
#endif
          int max_tun_mtu = is_v6 ? 1360 : 1380;
          int hdr_overhead = is_v6 ? 60 : 40;
          if (xfrm_ip_mtu > 576 + hdr_overhead) {
            max_tun_mtu = xfrm_ip_mtu - hdr_overhead;
            if (max_tun_mtu > (is_v6 ? 1480 : 1500))
              max_tun_mtu = is_v6 ? 1480 : 1500;
          }
          if (!disable_ipv6 && max_tun_mtu < 1280 && (xfrm_ip_mtu == 0 || xfrm_ip_mtu >= 1280 + hdr_overhead)) {
            max_tun_mtu = 1280;
          }
          uint32_t spi_i_keep = esp->spi_i;
          uint32_t spi_r_keep = esp->spi_r;
          mbedtls_platform_zeroize(esp->enc_key, sizeof(esp->enc_key));
          mbedtls_platform_zeroize(esp->auth_key, sizeof(esp->auth_key));
          esp->enc_key_len = 0u;
          esp->auth_key_len = 0u;
          esp->udp_encap = 0;
          esp->spi_i = spi_i_keep;
          esp->spi_r = spi_r_keep;
          memcpy(&ike->peer, &peer_1701, peer_1701_len);
          ike->peer_len = peer_1701_len;
          ike->esp_fd = l2tp_fd;
          ike->xfrm_max_tun_mtu = max_tun_mtu;
          ike->root = root;
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                            "L2TP root Tier 1 active: Kernel XFRM (af=%d nat_t=%d local_port=%u ip_mtu=%d "
                            "max_tun_mtu=%d)",
                            ip_af, use4500, (unsigned)ntohs(l2tp_port_be), xfrm_ip_mtu, max_tun_mtu);
          return 0;
        }
        if (encap_ok && use4500)
          (void)l2tp_root_set_encap(root, 0, NULL);
        if (is_v6 && use4500 && (encap_err == ENOPROTOOPT || encap_err == EOPNOTSUPP)) {
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                            "L2TP IPv6 UDP_ENCAP unsupported by kernel (errno=%d); falling back to Tier 2 ESP-UDP",
                            encap_err);
        } else {
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                            "L2TP Kernel XFRM unavailable (encap_err=%d xfrm_err=%d); trying Tier 2 fallback",
                            encap_err, xfrm_err);
        }
      }
      close(l2tp_fd);
    }
  }

  /* Tier 2 fallback: tunnel ESP frames through the root helper via raw ESP (non-NAT) or UDP/4500. */
  int tier2_err = 0;
  if (!use4500) {
    if (l2tp_root_open_raw_esp(root, wfam, ip_peer, &tier2_err) == 0 &&
        l2tp_root_start_stream(root, (int)TF_L2TP_STREAM_RAW_ESP, &tier2_err) == 0) {
      esp->udp_encap = 0;
      esp->io_ctx = root;
      esp->io_send = l2tp_root_stream_send;
      esp->io_recv = l2tp_root_stream_recv_wait;
      ike->esp_fd = -1;
      ike->root = root;
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                        "L2TP root Tier 2a active: root SOCK_RAW IPPROTO_ESP over helper stream (af=%d)", ip_af);
      return 0;
    }
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "L2TP root Tier 2a raw ESP failed errno=%d", tier2_err);
    return IKE_ROOT_FALLBACK;
  }

  if (l2tp_root_start_stream(root, (int)TF_L2TP_STREAM_UDP4500, &tier2_err) == 0) {
    esp->udp_encap = 1;
    esp->io_ctx = root;
    esp->io_send = l2tp_root_stream_send;
    esp->io_recv = l2tp_root_stream_recv_wait;
    ike->esp_fd = -1;
    ike->root = root;
    tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                      "L2TP root Tier 2b active: userspace ESP-UDP 4500 over root socket (af=%d)", ip_af);
    return 0;
  }
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "L2TP root Tier 2b UDP 4500 stream failed errno=%d", tier2_err);
  return IKE_ROOT_FALLBACK;
}

/** Negotiation scratchpad shared across Main Mode and Quick Mode helpers. */
typedef struct {
  const char *server;
  int verify_server_cert;
  ike_session_t *ike;
  esp_keys_t *esp;
  l2tp_root_t *root;
  int v3_ip115;
  int disable_ipv6;
  int is_cert;
  const char *psk;
  uint16_t auth_method;

  ike_cert_credentials_t cert_creds;
  mbedtls_entropy_context entropy;
  mbedtls_ctr_drbg_context ctr;
  mbedtls_dhm_context dhm;
  mbedtls_mpi P;
  mbedtls_mpi G;
  /* Explicit ECDH primitives avoid depending on MBEDTLS_ECDH_LEGACY_CONTEXT in mbedTLS 2.28.9. */
  mbedtls_ecp_group ecp_grp;
  mbedtls_mpi ecdh_d;
  mbedtls_ecp_point ecdh_Q;
  mbedtls_ecp_point ecdh_Qp;
  mbedtls_mpi ecdh_z;
  int ecdh_init;
  int rng_init;

  uint8_t *in;
  uint8_t *id_body_heap;
  uint8_t id_body_stack[20];
  uint8_t *id_body;
  size_t id_body_len;

  int fd;
  int ret_code;
  struct sockaddr_storage peer_active;
  socklen_t peer_active_len;
  int p1_prefix;
  int prefix;
  int use4500;
  int ip_af;
  size_t ip_len_us;
  size_t ip_len_peer;
  uint8_t ip_us[16];
  uint8_t ip_peer[16];
  uint16_t port_us_be;
  uint16_t port_peer_be;

  uint8_t icookie[8];
  uint8_t ni[32];
  uint8_t sa_inner[1024];
  size_t sa_len;
  uint8_t sa2_body[1024];
  size_t sa2_body_len;
  size_t p1_offered_offset;
  size_t p1_offered_count;
  int p1_aes_bits;
  int p1_sha256;
  int peer_supports_frag;
  int send_certreq;
  size_t hlen;
  unsigned dh_group;

  uint8_t pubkey[IKE_DH_PUBKEY_BYTES];
  size_t pubkey_len;
  uint8_t ke_r_buf[512];
  size_t ke_r_len;
  uint8_t nr_buf[256];
  size_t nr_len;
  uint8_t gxy[512];
  size_t gxy_len;
  size_t shared_secret_len;
  uint8_t h_us[32];
  uint8_t h_peer[32];
  size_t natd_len;
  am2_t am4;

  uint8_t skeyid[32];
  uint8_t skeyid_d[32];
  uint8_t skeyid_a[32];
  uint8_t skeyid_e[32];
  uint8_t deskey[24];
  uint8_t aeskey[32];
  uint8_t p1_iv[16];
  uint8_t msg5_iv_out[16];
  uint8_t p1_last_block[16];
  const uint8_t *sa_hash_used;
  size_t sa_hash_used_len;
  const char *sa_hash_used_tag;

  uint32_t qm_mid;
  uint32_t spi_i;
  uint32_t spi_r;
  uint8_t ni_qm[16];
  uint8_t nr_qm[64];
  size_t nr_qm_len;
  uint8_t qm1_tail[16];
  uint8_t qm2_iv_out[16];
  esp_qm_selection_t qm_selection;
} ike_neg_state_t;

static void ike_neg_ecdh_free(ike_neg_state_t *s) {
  if (s == NULL || !s->ecdh_init)
    return;
  mbedtls_mpi_free(&s->ecdh_z);
  mbedtls_ecp_point_free(&s->ecdh_Qp);
  mbedtls_ecp_point_free(&s->ecdh_Q);
  mbedtls_mpi_free(&s->ecdh_d);
  mbedtls_ecp_group_free(&s->ecp_grp);
  s->ecdh_init = 0;
}

/** Zeroize secret material and release sockets/heap/mbedTLS state for @p s. */
static void ike_neg_cleanup(ike_neg_state_t *s, int close_fd) {
  if (s == NULL)
    return;
  if (close_fd && s->fd >= 0) {
    close(s->fd);
    s->fd = -1;
  }
  mbedtls_platform_zeroize(s->gxy, sizeof(s->gxy));
  mbedtls_platform_zeroize(s->skeyid, sizeof(s->skeyid));
  mbedtls_platform_zeroize(s->skeyid_d, sizeof(s->skeyid_d));
  mbedtls_platform_zeroize(s->skeyid_a, sizeof(s->skeyid_a));
  mbedtls_platform_zeroize(s->skeyid_e, sizeof(s->skeyid_e));
  mbedtls_platform_zeroize(s->aeskey, sizeof(s->aeskey));
  mbedtls_platform_zeroize(s->deskey, sizeof(s->deskey));
  free(s->id_body_heap);
  free(s->in);
  mbedtls_mpi_free(&s->P);
  mbedtls_mpi_free(&s->G);
  mbedtls_dhm_free(&s->dhm);
  ike_neg_ecdh_free(s);
  if (s->rng_init) {
    mbedtls_ctr_drbg_free(&s->ctr);
    mbedtls_entropy_free(&s->entropy);
  }
  ike_cert_free(&s->cert_creds);
  mbedtls_platform_zeroize(s, sizeof(*s));
}

typedef struct {
  const char *label;
  uint16_t remote_port;
  uint16_t local_bind_port;
  int prefix4500;
  ike_mm1_profile_t profile;
  int legacy_only;
  int timeout_ms;
} ike_mm1_stage_t;

static int ike_mm1_reply_is_rejection(const uint8_t *in, int inlen, const uint8_t icookie[8]) {
  if (in == NULL || inlen < 28 || icookie == NULL)
    return 0;
  if (memcmp(in, icookie, 8u) != 0)
    return 0;
  return in[18] != IKE_EXCH_MAIN;
}

static int ike_neg_probe_mm1_stages(ike_neg_state_t *s, const struct sockaddr_storage *peers500,
                                    const socklen_t *peers500_len, size_t n_peers500, const ike_mm1_stage_t *stages,
                                    size_t n_stages) {
  int stage_err[6] = {0, 0, 0, 0, 0, 0};
  int stages_tried = 0;
  int inlen = -1;
  uint8_t pkt[2048];

  for (size_t sidx = 0u; sidx < n_stages && inlen < 28; sidx++) {
    if (tunnel_should_stop())
      break;
    stages_tried++;
    const ike_mm1_stage_t *st = &stages[sidx];
    int tried_any_cand = 0;
    for (size_t cidx = 0u; cidx < n_peers500; cidx++) {
      if (tunnel_should_stop())
        break;
      struct sockaddr_storage cand = peers500[cidx];
      socklen_t cand_len = peers500_len[cidx];
      tried_any_cand = 1;
      if (cand.ss_family == AF_INET) {
        ((struct sockaddr_in *)&cand)->sin_port = htons(st->remote_port);
      } else if (cand.ss_family == AF_INET6) {
        ((struct sockaddr_in6 *)&cand)->sin6_port = htons(st->remote_port);
      } else {
        continue;
      }
      char peer_label[64];
      snprintf(peer_label, sizeof(peer_label), "IKE peer (%s cand %zu/%zu)", st->label, cidx + 1u, n_peers500);
      ike_log_endpoint(peer_label, (struct sockaddr *)&cand, cand_len);

      int open_err = 0;
      /* Route UDP I/O through the root helper when active so kernel XFRM owns the source port. */
      if (s->root != NULL) {
        int cand_af = AF_INET;
        uint8_t cand_ip[16] = {0};
        size_t cand_ip_len = 0u;
        uint16_t cand_port_be = 0u;
        if (sockaddr_to_ip((struct sockaddr *)&cand, cand_len, &cand_af, cand_ip, &cand_ip_len, &cand_port_be) != 0)
          continue;
        uint8_t cand_wfam = (cand_af == AF_INET6) ? TF_L2TP_XFRM_FAMILY_IPV6 : TF_L2TP_XFRM_FAMILY_IPV4;
        if (l2tp_root_open_udp(s->root, cand_wfam, cand_ip, ntohs(cand_port_be), st->local_bind_port, 1, NULL, NULL,
                               &open_err) != 0) {
          if (sidx < 6u)
            stage_err[sidx] = open_err;
          continue;
        }
        s->fd = -1;
      } else {
        s->fd = ike_open_udp_socket(&cand, cand_len, st->local_bind_port, 1, st->label, &open_err);
        if (s->fd < 0) {
          if (sidx < 6u)
            stage_err[sidx] = open_err;
          continue;
        }
      }
      memcpy(&s->peer_active, &cand, cand_len);
      s->peer_active_len = cand_len;
      s->p1_prefix = st->prefix4500;
      s->esp->udp_encap = st->prefix4500;

      int try_legacy = st->legacy_only;
      int io_err = 0;
      for (;;) {
        if (tunnel_should_stop()) {
          inlen = -1;
          break;
        }
        mbedtls_ctr_drbg_random(&s->ctr, s->icookie, sizeof(s->icookie));
        memcpy(s->ike->icookie, s->icookie, 8);
        s->p1_offered_offset = try_legacy ? IKE_P1_LEGACY_OFFSET : 0u;
        s->p1_offered_count = try_legacy ? IKE_P1_LEGACY_COUNT : IKE_P1_TRANSFORM_COUNT;
        s->sa_len = build_p1_sa_for_auth_ex(s->sa_inner, sizeof(s->sa_inner), st->profile == IKE_MM1_COMPAT,
                                            s->auth_method, try_legacy);
        if (s->sa_len == 0u) {
          tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: build_p1_sa failed (%s)", st->label);
          if (s->fd >= 0) {
            close(s->fd);
            s->fd = -1;
          }
          return -1;
        }
        size_t o = ike_build_mm1_packet(pkt, sizeof(pkt), s->icookie, s->sa_inner, s->sa_len, st->profile);
        if (o == 0u) {
          tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: build_mm1_packet failed (%s)", st->label);
          if (s->fd >= 0) {
            close(s->fd);
            s->fd = -1;
          }
          return -1;
        }
        tunnel_log("IKE Main Mode msg1 (%s legacy=%d) -> %zu bytes (transport=%s root=%d)", st->label, try_legacy, o,
                   s->p1_prefix ? "UDP4500+marker" : "UDP500", s->root != NULL ? 1 : 0);
        inlen = ike_send_recv_ex(s->fd, s->root, (struct sockaddr *)&s->peer_active, s->peer_active_len, pkt, o,
                                 s->in, IKE_MAX_MSG_BYTES, st->timeout_ms, s->p1_prefix, &io_err);
        if (inlen >= 28 && s->in[18] == IKE_EXCH_MAIN && memcmp(s->in, s->icookie, 8u) == 0)
          return inlen;
        /* Legacy gateways may reject the 13-transform proposal with Informational/Notify; retry immediately. */
        if (inlen >= 28 && !try_legacy && ike_mm1_reply_is_rejection(s->in, inlen, s->icookie)) {
          ike_log_isakmp_summary("IKE MM1 expanded rejected", s->in, inlen);
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                            "IKE MM1 (%s): peer rejected expanded proposal; retrying legacy 7-transform SA",
                            st->label);
          try_legacy = 1;
          continue;
        }
        inlen = -1;
        break;
      }
      /* Close the userspace socket before probing the next candidate or port stage. */
      if (sidx < 6u)
        stage_err[sidx] = io_err;
      if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
      }
    }
    /* Root helper only supports IPv4 UDP/500 in some builds; let userspace try IPv6/compat. */
    if (s->root != NULL && !tried_any_cand) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "IKE(root): peer has no IPv4 candidate; falling back to userspace");
      s->ret_code = IKE_ROOT_FALLBACK;
      return -1;
    }
  }
  tunnel_engine_log(
      ANDROID_LOG_ERROR, LOG_TAG,
      "IKE MM msg2: no valid reply (stages=%d udp500_primary_err=%d udp500_legacy_err=%d udp500_compat_err=%d "
      "udp4500_err=%d candidates=%zu; check router/firewall/IPsec passthrough or UDP 500 source-port policy)",
      stages_tried, stage_err[0], stage_err[1], stage_err[2], stage_err[4], n_peers500);
  /* Fall back to userspace IKE when the root helper timed out without cancellation. */
  if (s->root != NULL && !tunnel_should_stop())
    s->ret_code = IKE_ROOT_FALLBACK;
  return -1;
}

/**
 * Probe MM1 profiles (expanded 13-transform with automatic 7-transform legacy fallback) across peer addresses.
 *
 * Returns MM2 byte length (>= 28) on success, or -1 if no stage yields a valid reply.
 */
static int ike_neg_probe_mm1(ike_neg_state_t *s, const struct sockaddr_storage *peers500, const socklen_t *peers500_len,
                             size_t n_peers500) {
  /* Escalate from standard UDP/500 to compat lifetimes and finally UDP/4500 NAT-T, each with legacy fallback. */
  static const ike_mm1_stage_t stages[6] = {
      {"UDP500-primary", IKE_PORT, IKE_PORT, 0, IKE_MM1_PRIMARY, 0, 4000},
      {"UDP500-primary-legacy", IKE_PORT, IKE_PORT, 0, IKE_MM1_PRIMARY, 1, 3000},
      {"UDP500-compat", IKE_PORT, IKE_PORT, 0, IKE_MM1_COMPAT, 0, 3000},
      {"UDP500-compat-legacy", IKE_PORT, IKE_PORT, 0, IKE_MM1_COMPAT, 1, 3000},
      {"UDP4500-compat", NAT_T_PORT, NAT_T_PORT, 1, IKE_MM1_COMPAT, 0, 3000},
      {"UDP4500-compat-legacy", NAT_T_PORT, NAT_T_PORT, 1, IKE_MM1_COMPAT, 1, 3000},
  };
  return ike_neg_probe_mm1_stages(s, peers500, peers500_len, n_peers500, stages, sizeof(stages) / sizeof(stages[0]));
}

/** Capture local/peer endpoints and extract the Phase 1 transform selected in MM2. */
static int ike_neg_parse_mm2(ike_neg_state_t *s, int inlen) {
  struct sockaddr_storage lss;
  socklen_t lsl = sizeof(lss);
  if (s->root != NULL) {
    /* Refresh local IP/port from helper's connected IKE socket (IPv4 or IPv6). */
    int peer_af = AF_INET;
    uint8_t peer_ip_tmp[16] = {0};
    size_t peer_ip_len_tmp = 0u;
    uint16_t peer_p_be = 0u;
    uint8_t local_ip_tmp[16] = {0};
    uint16_t p_be = 0u;
    if (sockaddr_to_ip((struct sockaddr *)&s->peer_active, s->peer_active_len, &peer_af, peer_ip_tmp, &peer_ip_len_tmp,
                       &peer_p_be) != 0) {
      return -1;
    }
    uint8_t peer_wfam = (peer_af == AF_INET6) ? TF_L2TP_XFRM_FAMILY_IPV6 : TF_L2TP_XFRM_FAMILY_IPV4;
    if (l2tp_root_connect_udp(s->root, peer_wfam, peer_ip_tmp, ntohs(peer_p_be), local_ip_tmp, &p_be, NULL) != 0)
      return -1;
    memset(&lss, 0, sizeof(lss));
    if (peer_af == AF_INET6) {
      struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&lss;
      s6->sin6_family = AF_INET6;
      memcpy(&s6->sin6_addr, local_ip_tmp, 16u);
      s6->sin6_port = p_be;
      lsl = (socklen_t)sizeof(*s6);
    } else {
      struct sockaddr_in *s4 = (struct sockaddr_in *)&lss;
      s4->sin_family = AF_INET;
      memcpy(&s4->sin_addr.s_addr, local_ip_tmp, 4u);
      s4->sin_port = p_be;
      lsl = (socklen_t)sizeof(*s4);
    }
  } else if (getsockname(s->fd, (struct sockaddr *)&lss, &lsl) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: getsockname after MM2 errno=%d", errno);
    return -1;
  }

  if (sockaddr_to_ip((struct sockaddr *)&lss, lsl, &s->ip_af, s->ip_us, &s->ip_len_us, &s->port_us_be) != 0 ||
      sockaddr_to_ip((struct sockaddr *)&s->peer_active, s->peer_active_len, &s->ip_af, s->ip_peer, &s->ip_len_peer,
                     &s->port_peer_be) != 0 ||
      s->ip_len_us != s->ip_len_peer) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: unsupported local/peer address family");
    return -1;
  }
  s->id_body_len = (s->ip_af == AF_INET6) ? 20u : 8u;
  s->id_body_stack[0] = (s->ip_af == AF_INET6) ? IKE_ID_IPV6_ADDR : IKE_ID_IPV4_ADDR;
  s->id_body_stack[1] = s->id_body_stack[2] = s->id_body_stack[3] = 0u;
  memcpy(s->id_body_stack + 4u, s->ip_us, s->ip_len_us);
  ike_log_isakmp_summary("IKE MM msg2", s->in, inlen);
  memcpy(s->ike->rcookie, s->in + 8, 8);

  if (extract_mm2_p1_selection_slice(s->in, (size_t)inlen, s->auth_method, s->p1_offered_offset, s->p1_offered_count,
                                     s->sa2_body, sizeof(s->sa2_body), &s->sa2_body_len, &s->p1_aes_bits, &s->p1_sha256,
                                     &s->dh_group, &s->peer_supports_frag) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM2: unsupported or malformed SA payload (auth=%u)",
                      (unsigned)s->auth_method);
    return -1;
  }
  s->ike->p1_aes = (s->p1_aes_bits != 0) ? 1 : 0;
  s->ike->p1_aes_bits = s->p1_aes_bits;
  s->ike->p1_sha256 = s->p1_sha256;
  s->hlen = ike_hash_len(s->p1_sha256);

  if (s->sa2_body_len == 0) {
    memcpy(s->sa2_body, s->sa_inner, s->sa_len);
    s->sa2_body_len = s->sa_len;
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE MM2: SA payload not found, using MM1 SA for HASH_R");
  } else {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE MM2: saved SA body %zu bytes for HASH_R", s->sa2_body_len);
  }
  return 0;
}

/** Configure the negotiated DH group (2, 14, 15, 16, or 20) and generate our public key. */
static int ike_neg_setup_dh(ike_neg_state_t *s) {
  static const uint8_t modp1024[128] = {
      0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34, 0xC4, 0xC6, 0x62,
      0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74, 0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13,
      0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD, 0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30,
      0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37, 0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76,
      0x62, 0x5E, 0x7E, 0xC6, 0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7,
      0xED, 0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6, 0x49, 0x28,
      0x66, 0x51, 0xEC, 0xE6, 0x53, 0x81, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
  if (s->dh_group == 20u) {
    /* RFC 5903 §7: ECP-384 KE is raw X (48B BE) || Y (48B BE) with no 0x04 prefix. */
    if (!s->ecdh_init || mbedtls_ecp_group_load(&s->ecp_grp, MBEDTLS_ECP_DP_SECP384R1) != 0 ||
        mbedtls_ecdh_gen_public(&s->ecp_grp, &s->ecdh_d, &s->ecdh_Q, mbedtls_ctr_drbg_random, &s->ctr) != 0 ||
        mbedtls_mpi_write_binary(&s->ecdh_Q.X, s->pubkey, 48u) != 0 ||
        mbedtls_mpi_write_binary(&s->ecdh_Q.Y, s->pubkey + 48u, 48u) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: ECP-384 DH setup failed");
      return -1;
    }
    s->pubkey_len = 96u;
    s->shared_secret_len = 48u;
  } else {
    const uint8_t *prime = NULL;
    size_t modulus_bytes = 0u;
    switch (s->dh_group) {
    case 16u:
      prime = rfc3526_modp4096_p;
      modulus_bytes = 512u;
      break;
    case 15u:
      prime = rfc3526_modp3072_p;
      modulus_bytes = 384u;
      break;
    case 14u:
      prime = rfc3526_modp2048_p;
      modulus_bytes = 256u;
      break;
    case 2u:
      prime = modp1024;
      modulus_bytes = 128u;
      break;
    default:
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: unsupported DH group=%u", s->dh_group);
      return -1;
    }
    s->pubkey_len = modulus_bytes;
    s->shared_secret_len = modulus_bytes;
    if (mbedtls_mpi_read_binary(&s->P, prime, modulus_bytes) != 0 || mbedtls_mpi_lset(&s->G, 2) != 0 ||
        mbedtls_dhm_set_group(&s->dhm, &s->P, &s->G) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: DH group setup failed (group=%u)", s->dh_group);
      return -1;
    }
    mbedtls_mpi_free(&s->P);
    mbedtls_mpi_free(&s->G);

    if (mbedtls_dhm_make_public(&s->dhm, (int)s->dhm.len, s->pubkey, s->pubkey_len, mbedtls_ctr_drbg_random, &s->ctr) !=
        0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: dhm_make_public failed (group=%u)", s->dh_group);
      return -1;
    }
  }
  tunnel_log("IKE selected DH group=%u", s->dh_group);
  tunnel_log("IKE P1 transform from server: %s / %s / %s (frag=%d)",
             s->p1_aes_bits == 256 ? "AES-256-CBC" : (s->p1_aes_bits == 128 ? "AES-128-CBC" : "3DES-CBC"),
             s->p1_sha256 ? "SHA-256" : "SHA-1", s->is_cert ? "RSA-SIG" : "PSK", s->peer_supports_frag);
  return 0;
}

static int ike_neg_compute_shared_secret(ike_neg_state_t *s, const uint8_t *ke_r, size_t ke_r_len) {
  if (s == NULL || ke_r == NULL || ke_r_len == 0u || ke_r_len > sizeof(s->ke_r_buf))
    return -1;
  memcpy(s->ke_r_buf, ke_r, ke_r_len);
  s->ke_r_len = ke_r_len;

  if (s->dh_group == 20u) {
    /* RFC 5903 §7: ECP-384 KE must be exact 96B (X||Y); never left-pad a short KE. */
    if (!s->ecdh_init || s->ke_r_len != 96u || s->pubkey_len != 96u || s->shared_secret_len != 48u) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM4: invalid ECP-384 KE length=%zu", s->ke_r_len);
      return -1;
    }
    if (mbedtls_mpi_read_binary(&s->ecdh_Qp.X, s->ke_r_buf, 48u) != 0 ||
        mbedtls_mpi_read_binary(&s->ecdh_Qp.Y, s->ke_r_buf + 48u, 48u) != 0 || mbedtls_mpi_lset(&s->ecdh_Qp.Z, 1) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM4: failed to load ECP-384 responder point");
      return -1;
    }
    if (mbedtls_ecp_check_pubkey(&s->ecp_grp, &s->ecdh_Qp) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM4: invalid ECP-384 responder public key");
      return -1;
    }
    if (mbedtls_ecdh_compute_shared(&s->ecp_grp, &s->ecdh_z, &s->ecdh_Qp, &s->ecdh_d, mbedtls_ctr_drbg_random,
                                    &s->ctr) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: ecdh_compute_shared failed");
      return -1;
    }
    if (mbedtls_mpi_write_binary(&s->ecdh_z, s->gxy, 48u) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: ECP-384 shared secret export failed");
      return -1;
    }
    s->gxy_len = 48u;
    ike_neg_ecdh_free(s);
    return 0;
  }

  if (s->dh_group != 16u && s->dh_group != 15u && s->dh_group != 14u && s->dh_group != 2u) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: unsupported DH group=%u", s->dh_group);
    return -1;
  }
  if (normalize_dh_value(s->ke_r_buf, &s->ke_r_len, sizeof(s->ke_r_buf), s->pubkey_len) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM4: responder KE is not a valid DH value");
    return -1;
  }
  if (mbedtls_dhm_read_public(&s->dhm, s->ke_r_buf, s->ke_r_len) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: dhm_read_public failed (bad KE from peer?)");
    return -1;
  }
  if (mbedtls_dhm_calc_secret(&s->dhm, s->gxy, sizeof(s->gxy), &s->gxy_len, mbedtls_ctr_drbg_random, &s->ctr) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: dhm_calc_secret failed");
    return -1;
  }
  mbedtls_dhm_free(&s->dhm);
  if (normalize_dh_value(s->gxy, &s->gxy_len, sizeof(s->gxy), s->shared_secret_len) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: DH shared secret is not a valid DH value");
    return -1;
  }
  return 0;
}

/** Assemble IKEv1 Main Mode message 3 (KE | Ni | NAT-D(src) | NAT-D(peer) | [CERTREQ]). */
static size_t ike_neg_build_mm3(const ike_neg_state_t *s, uint8_t *pkt, size_t pkt_cap) {
  size_t o = 0u;
  memcpy(pkt + o, s->ike->icookie, 8u);
  o += 8u;
  memcpy(pkt + o, s->ike->rcookie, 8u);
  o += 8u;
  pkt[o++] = IKE_PT_KE;
  pkt[o++] = 0x10u;
  pkt[o++] = IKE_EXCH_MAIN;
  pkt[o++] = 0u;
  util_write_be32(pkt + o, 0u);
  o += 4u;
  size_t len_m3 = o;
  o += 4u;

  pkt[o++] = IKE_PT_NONCE;
  pkt[o++] = 0u;
  util_write_be16(pkt + o, (uint16_t)(4u + s->pubkey_len));
  o += 2u;
  memcpy(pkt + o, s->pubkey, s->pubkey_len);
  o += s->pubkey_len;

  pkt[o++] = IKE_PT_NAT_D;
  pkt[o++] = 0u;
  util_write_be16(pkt + o, (uint16_t)(4u + sizeof(s->ni)));
  o += 2u;
  memcpy(pkt + o, s->ni, sizeof(s->ni));
  o += sizeof(s->ni);

  pkt[o++] = IKE_PT_NAT_D;
  pkt[o++] = 0u;
  util_write_be16(pkt + o, (uint16_t)(4u + s->natd_len));
  o += 2u;
  memcpy(pkt + o, s->h_us, s->natd_len);
  o += s->natd_len;

  pkt[o++] = s->send_certreq ? IKE_PT_CR : IKE_PT_NONE;
  pkt[o++] = 0u;
  util_write_be16(pkt + o, (uint16_t)(4u + s->natd_len));
  o += 2u;
  memcpy(pkt + o, s->h_peer, s->natd_len);
  o += s->natd_len;

  if (s->send_certreq) {
    size_t ca_dn_len = s->cert_creds.trust_ca.subject_raw.len;
    if (o + 5u + ca_dn_len > pkt_cap) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM3: CERTREQ DN too large");
      return 0u;
    }
    pkt[o++] = IKE_PT_NONE;
    pkt[o++] = 0u;
    util_write_be16(pkt + o, (uint16_t)(5u + ca_dn_len));
    o += 2u;
    pkt[o++] = IKE_CERT_ENC_X509_SIG;
    memcpy(pkt + o, s->cert_creds.trust_ca.subject_raw.p, ca_dn_len);
    o += ca_dn_len;
  }

  util_write_be32(pkt + len_m3, (uint32_t)o);
  return o;
}

/** Exchange MM3/MM4, compute NAT-D hashes, and derive the DH shared secret @c g^xy. */
static int ike_neg_send_mm3_recv_mm4(ike_neg_state_t *s) {
  /* Refresh local/remote tuple for NAT-D so userspace sockets trigger NAT-T when behind Android VPN/NAT. */
  if (s->root == NULL) {
    struct sockaddr_storage lss;
    socklen_t lsl = sizeof(lss);
    if (getsockname(s->fd, (struct sockaddr *)&lss, &lsl) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: getsockname before MM3 errno=%d", errno);
      return -1;
    }
    if (sockaddr_to_ip((struct sockaddr *)&lss, lsl, &s->ip_af, s->ip_us, &s->ip_len_us, &s->port_us_be) != 0 ||
        sockaddr_to_ip((struct sockaddr *)&s->peer_active, s->peer_active_len, &s->ip_af, s->ip_peer, &s->ip_len_peer,
                       &s->port_peer_be) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: unsupported address family (MM3 NAT-D)");
      return -1;
    }
  }
  s->id_body_len = (s->ip_af == AF_INET6) ? 20u : 8u;
  s->id_body_stack[0] = (s->ip_af == AF_INET6) ? IKE_ID_IPV6_ADDR : IKE_ID_IPV4_ADDR;
  memcpy(s->id_body_stack + 4u, s->ip_us, s->ip_len_us);
  tunnel_log("IKE Phase1 transport locked: %s prefix=%d", s->p1_prefix ? "UDP4500" : "UDP500", s->p1_prefix);

  /* RFC 3947 §3: NAT-D uses the negotiated Phase 1 hash algorithm (SHA-1 or SHA-256). */
  s->natd_len = s->hlen;
  if (s->root != NULL) {
    natd_hash_ip_alg(s->p1_sha256, s->icookie, s->ike->rcookie, s->ip_us, s->ip_len_us, s->port_us_be, s->h_us,
                     &s->natd_len);
  } else {
    /* Force a NAT-D mismatch in unprivileged userspace mode so the peer floats to UDP/4500 NAT-T. */
    uint8_t fake_ip[16] = {0};
    natd_hash_ip_alg(s->p1_sha256, s->icookie, s->ike->rcookie, fake_ip, s->ip_len_us, 0u, s->h_us, &s->natd_len);
  }
  natd_hash_ip_alg(s->p1_sha256, s->icookie, s->ike->rcookie, s->ip_peer, s->ip_len_peer, s->port_peer_be, s->h_peer,
                   &s->natd_len);

  s->send_certreq = (s->is_cert && s->cert_creds.has_custom_ca && s->cert_creds.trust_ca.subject_raw.p != NULL &&
                     s->cert_creds.trust_ca.subject_raw.len > 0u && s->cert_creds.trust_ca.subject_raw.len <= 1024u);

  uint8_t pkt[2048];
  size_t o = ike_neg_build_mm3(s, pkt, sizeof(pkt));
  if (o == 0u)
    return -1;

  tunnel_log("IKE Main Mode msg3 -> %zu bytes (nat_t_prefix=%d certreq=%d)", o, s->p1_prefix, s->send_certreq);
  int inlen = ike_send_recv(s->fd, s->root, (struct sockaddr *)&s->peer_active, s->peer_active_len, pkt, o, s->in,
                            IKE_MAX_MSG_BYTES, 8000, s->p1_prefix);
  if (inlen < 28) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg4: no valid reply");
    return -1;
  }
  ike_log_isakmp_summary("IKE MM msg4", s->in, inlen);

  parse_payload_chain(s->in, inlen, &s->am4);
  if (s->am4.ke_r == NULL || s->am4.ke_r_len == 0 || s->am4.nr == NULL || s->am4.nr_len == 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg4: KE or Nonce missing");
    return -1;
  }
  if (s->am4.nr_len > sizeof(s->nr_buf)) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM4: nr too large");
    return -1;
  }
  if (ike_neg_compute_shared_secret(s, s->am4.ke_r, s->am4.ke_r_len) != 0)
    return -1;
  memcpy(s->nr_buf, s->am4.nr, s->am4.nr_len);
  s->nr_len = s->am4.nr_len;
  return 0;
}

/** Float IKE/ESP transport to UDP/4500 before MM5 when NAT-T is negotiated. */
static int ike_neg_float_natt_4500(ike_neg_state_t *s) {
  if (s->p1_prefix) {
    s->use4500 = 1;
    s->prefix = 1;
    tunnel_log("NAT-T: Phase 1 already on UDP 4500; MM5 and Quick Mode will use the same socket");
    return 0;
  }
  s->use4500 = nat_need_4500_len(&s->am4, s->h_us, s->h_peer, s->natd_len);
  tunnel_log("NAT-T (UDP 4500) needed=%d natd_payloads=%d before MM5", s->use4500, s->am4.natd_count);
  s->prefix = 0;
  if (!s->use4500) {
    s->esp->udp_encap = 0;
    if (s->root == NULL && s->ip_af == AF_INET6) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: IPv6 peer declined NAT-T; raw ESP requires root on Android.");
      s->ret_code = IKE_CONNECT_ERR_IPV6_NATT_REQUIRED;
      return -1;
    }
    return 0;
  }
  if (s->peer_active.ss_family == AF_INET) {
    ((struct sockaddr_in *)&s->peer_active)->sin_port = htons(NAT_T_PORT);
  } else if (s->peer_active.ss_family == AF_INET6) {
    ((struct sockaddr_in6 *)&s->peer_active)->sin6_port = htons(NAT_T_PORT);
  } else if (resolve_udp(s->server, NAT_T_PORT, s->disable_ipv6, &s->peer_active, &s->peer_active_len) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: resolve NAT-T :4500 failed");
    return -1;
  }
  ike_log_endpoint("IKE peer:4500", (struct sockaddr *)&s->peer_active, s->peer_active_len);
  if (s->root != NULL) {
    int err = 0;
    uint8_t wfam = (s->ip_af == AF_INET6) ? TF_L2TP_XFRM_FAMILY_IPV6 : TF_L2TP_XFRM_FAMILY_IPV4;
    int float_rc =
        (s->port_us_be == htons(IKE_PORT))
            ? l2tp_root_open_udp(s->root, wfam, s->ip_peer, NAT_T_PORT, NAT_T_PORT, 1, s->ip_us, &s->port_us_be, &err)
            : l2tp_root_connect_udp(s->root, wfam, s->ip_peer, NAT_T_PORT, s->ip_us, &s->port_us_be, &err);
    if (float_rc != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE(root): float(4500) errno=%d (%s)", err, strerror(err));
      return -1;
    }
    memcpy(s->id_body_stack + 4, s->ip_us, s->ip_len_us);
  } else if (connect(s->fd, (struct sockaddr *)&s->peer_active, s->peer_active_len) != 0) {
    int err = errno;
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: connect(4500) errno=%d (%s)", err, strerror(err));
    return -1;
  }
  s->p1_prefix = 1;
  s->prefix = 1;
  s->esp->udp_encap = 1;
  tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "NAT-T: using UDP 4500 before MM5");
  return 0;
}

/** Derive RFC 2409 SKEYID, SKEYID_d/a/e, client IDii, and Phase 1 cipher keys/IV. */
static int ike_neg_derive_p1_keys(ike_neg_state_t *s) {
  /* RFC 2409 §5.1: PSK uses prf(PSK, Ni|Nr), RSA-SIG uses prf(Ni|Nr, g^xy). */
  uint8_t nonces[32 + 256];
  if (sizeof(s->ni) + s->nr_len > sizeof(nonces)) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: SKEYID nonce material too large");
    return -1;
  }
  memcpy(nonces, s->ni, sizeof(s->ni));
  memcpy(nonces + sizeof(s->ni), s->nr_buf, s->nr_len);
  int sk_rc = s->is_cert ? ike_prf(s->p1_sha256, nonces, sizeof(s->ni) + s->nr_len, s->gxy, s->gxy_len, s->skeyid)
                         : ike_prf(s->p1_sha256, (const uint8_t *)s->psk, strlen(s->psk), nonces,
                                   sizeof(s->ni) + s->nr_len, s->skeyid);
  if (sk_rc != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: prf SKEYID failed");
    return -1;
  }

  /* Derive SKEYID_d (z=0), SKEYID_a (z=1), and SKEYID_e (z=2) sequentially. */
  uint8_t *sk_targets[3] = {s->skeyid_d, s->skeyid_a, s->skeyid_e};
  uint8_t mat[32 + 560];
  for (uint8_t z = 0u; z < 3u; z++) {
    size_t ml = 0u;
    if (z > 0u) {
      memcpy(mat + ml, sk_targets[z - 1u], s->hlen);
      ml += s->hlen;
    }
    memcpy(mat + ml, s->gxy, s->gxy_len);
    ml += s->gxy_len;
    memcpy(mat + ml, s->ike->icookie, 8u);
    ml += 8u;
    memcpy(mat + ml, s->ike->rcookie, 8u);
    ml += 8u;
    mat[ml++] = z;
    if (ike_prf(s->p1_sha256, s->skeyid, s->hlen, mat, ml, sk_targets[z]) != 0) {
      mbedtls_platform_zeroize(mat, sizeof(mat));
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: prf skeyid_%c failed", "dae"[z]);
      return -1;
    }
  }
  mbedtls_platform_zeroize(mat, sizeof(mat));

  /* For RSA signature auth, IDii is ID_DER_ASN1_DN (9) with exact DER Subject bytes (RFC 4945 §3.1). */
  if (s->is_cert) {
    size_t subj_len = s->cert_creds.client_chain.subject_raw.len;
    if (s->cert_creds.client_chain.subject_raw.p == NULL || subj_len == 0u || subj_len > 2048u) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: invalid client Subject DN length=%zu", subj_len);
      s->ret_code = IKE_CONNECT_ERR_CERT_INVALID;
      return -1;
    }
    s->id_body_len = 4u + subj_len;
    s->id_body_heap = (uint8_t *)malloc(s->id_body_len);
    if (s->id_body_heap == NULL)
      return -1;
    s->id_body_heap[0] = IKE_ID_DER_ASN1_DN;
    s->id_body_heap[1] = 0u;
    s->id_body_heap[2] = 0u;
    s->id_body_heap[3] = 0u;
    memcpy(s->id_body_heap + 4u, s->cert_creds.client_chain.subject_raw.p, subj_len);
    s->id_body = s->id_body_heap;
  }

  if (s->p1_aes_bits != 0) {
    size_t klen = (s->p1_aes_bits == 256) ? 32u : 16u;
    if (derive_p1_key(s->p1_sha256, s->skeyid_e, s->hlen, s->aeskey, klen) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM: derive AES-%d key failed", s->p1_aes_bits);
      return -1;
    }
    phase1_iv_alg(s->p1_sha256, s->pubkey, s->pubkey_len, s->ke_r_buf, s->ke_r_len, s->p1_iv, 16u);
  } else {
    if (derive_p1_key(s->p1_sha256, s->skeyid_e, s->hlen, s->deskey, 24u) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM: derive 3DES key failed");
      return -1;
    }
    phase1_iv_alg(s->p1_sha256, s->pubkey, s->pubkey_len, s->ke_r_buf, s->ke_r_len, s->p1_iv, 8u);
    memset(s->p1_iv + 8, 0, 8);
  }
  return 0;
}

/** Compute RFC 2409 Phase 1 auth digest: prf(SKEYID, g1 | g2 | c1 | c2 | SA | ID). */
static int ike_compute_p1_auth_hash(const ike_neg_state_t *s, const uint8_t *g1, size_t g1_len, const uint8_t *g2,
                                    size_t g2_len, const uint8_t c1[8], const uint8_t c2[8], const uint8_t *sa,
                                    size_t sa_len, const uint8_t *id, size_t id_len, const char *label,
                                    const char *sa_tag, uint8_t out[32]) {
  size_t hl = g1_len + g2_len + 8u + 8u + sa_len + id_len;
  uint8_t *hb = (uint8_t *)malloc(hl ? hl : 1u);
  if (hb == NULL) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: malloc %s material failed", label);
    return -1;
  }
  size_t q = 0u;
  memcpy(hb + q, g1, g1_len);
  q += g1_len;
  memcpy(hb + q, g2, g2_len);
  q += g2_len;
  memcpy(hb + q, c1, 8u);
  q += 8u;
  memcpy(hb + q, c2, 8u);
  q += 8u;
  memcpy(hb + q, sa, sa_len);
  q += sa_len;
  memcpy(hb + q, id, id_len);
  q += id_len;
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "%s material [%s]: g1=%zu g2=%zu sa_len=%zu id_len=%zu total=%zu",
                    label, sa_tag, g1_len, g2_len, sa_len, id_len, q);
  int hrc = ike_prf(s->p1_sha256, s->skeyid, s->hlen, hb, q, out);
  free(hb);
  return hrc;
}

/** Assemble plaintext inner payloads for MM5 (PSK or RSA-SIG with client CERT chain). */
static int ike_neg_build_mm5_inner(ike_neg_state_t *s, const uint8_t *hash_i, const mbedtls_x509_crt *send_certs[4],
                                   size_t send_cert_count, uint8_t **inner_out, size_t *inner_len_out) {
  uint8_t sig_i[MBEDTLS_MPI_MAX_SIZE];
  size_t sig_i_len = 0u;
  size_t inner5_need = 4u + s->id_body_len;
  if (s->is_cert) {
    if (ike_cert_sign_ikev1_hash(&s->cert_creds, mbedtls_ctr_drbg_random, &s->ctr, hash_i, s->hlen, sig_i,
                                 sizeof(sig_i), &sig_i_len) != IKE_CERT_OK) {
      s->ret_code = IKE_CONNECT_ERR_CERT_INVALID;
      return -1;
    }
    for (size_t ci = 0u; ci < send_cert_count; ci++)
      inner5_need += 5u + send_certs[ci]->raw.len;
    if (s->send_certreq)
      inner5_need += 5u + s->cert_creds.trust_ca.subject_raw.len;
    inner5_need += 4u + sig_i_len;
  } else {
    inner5_need += 4u + s->hlen;
  }
  if (inner5_need > IKE_MAX_MSG_BYTES - 48u) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg5: inner payload too large (%zu)", inner5_need);
    s->ret_code = s->is_cert ? IKE_CONNECT_ERR_CERT_INVALID : -1;
    return -1;
  }

  uint8_t *inner5 = (uint8_t *)malloc(inner5_need);
  if (inner5 == NULL)
    return -1;
  size_t i5 = 0u;
  if (s->is_cert) {
    inner5[i5++] = (send_cert_count > 0u) ? IKE_PT_CERT : (s->send_certreq ? IKE_PT_CR : IKE_PT_SIG);
    inner5[i5++] = 0u;
    util_write_be16(inner5 + i5, (uint16_t)(4u + s->id_body_len));
    i5 += 2u;
    memcpy(inner5 + i5, s->id_body, s->id_body_len);
    i5 += s->id_body_len;

    for (size_t ci = 0u; ci < send_cert_count; ci++) {
      uint8_t next_pt = (ci + 1u < send_cert_count) ? IKE_PT_CERT : (s->send_certreq ? IKE_PT_CR : IKE_PT_SIG);
      inner5[i5++] = next_pt;
      inner5[i5++] = 0u;
      util_write_be16(inner5 + i5, (uint16_t)(5u + send_certs[ci]->raw.len));
      i5 += 2u;
      inner5[i5++] = IKE_CERT_ENC_X509_SIG;
      memcpy(inner5 + i5, send_certs[ci]->raw.p, send_certs[ci]->raw.len);
      i5 += send_certs[ci]->raw.len;
    }

    if (s->send_certreq) {
      size_t ca_dn_len = s->cert_creds.trust_ca.subject_raw.len;
      inner5[i5++] = IKE_PT_SIG;
      inner5[i5++] = 0u;
      util_write_be16(inner5 + i5, (uint16_t)(5u + ca_dn_len));
      i5 += 2u;
      inner5[i5++] = IKE_CERT_ENC_X509_SIG;
      memcpy(inner5 + i5, s->cert_creds.trust_ca.subject_raw.p, ca_dn_len);
      i5 += ca_dn_len;
    }

    inner5[i5++] = IKE_PT_NONE;
    inner5[i5++] = 0u;
    util_write_be16(inner5 + i5, (uint16_t)(4u + sig_i_len));
    i5 += 2u;
    memcpy(inner5 + i5, sig_i, sig_i_len);
    i5 += sig_i_len;
  } else {
    inner5[i5++] = IKE_PT_HASH;
    inner5[i5++] = 0u;
    util_write_be16(inner5 + i5, (uint16_t)(4u + s->id_body_len));
    i5 += 2u;
    memcpy(inner5 + i5, s->id_body, s->id_body_len);
    i5 += s->id_body_len;

    inner5[i5++] = IKE_PT_NONE;
    inner5[i5++] = 0u;
    util_write_be16(inner5 + i5, (uint16_t)(4u + s->hlen));
    i5 += 2u;
    memcpy(inner5 + i5, hash_i, s->hlen);
    i5 += s->hlen;
  }
  *inner_out = inner5;
  *inner_len_out = i5;
  return 0;
}

/**
 * Encrypt and send MM5 (retrying MM2 SA hash fallback on INVALID_HASH or timeout).
 *
 * Returns MM6 byte length (>= 28) on success, or -1 on abort/timeout.
 */
static int ike_neg_send_mm5(ike_neg_state_t *s) {
  /* RFC 2409 uses SAi_b from MM1 for HASH_I/HASH_R. Keep MM2-selected SA as compatibility fallback. */
  const uint8_t *sa_hash_primary = s->sa_inner;
  size_t sa_hash_primary_len = s->sa_len;
  const char *sa_hash_primary_tag = "MM1-offered SA";
  const uint8_t *sa_hash_alt = NULL;
  size_t sa_hash_alt_len = 0u;
  const char *sa_hash_alt_tag = "";
  if (s->sa2_body_len && (s->sa2_body_len != s->sa_len || memcmp(s->sa2_body, s->sa_inner, s->sa_len) != 0)) {
    sa_hash_alt = s->sa2_body;
    sa_hash_alt_len = s->sa2_body_len;
    sa_hash_alt_tag = "MM2-selected SA";
  }

  /* Collect client leaf + non-root intermediate certs to include in MM5 CERT payloads. */
  const mbedtls_x509_crt *send_certs[4];
  size_t send_cert_count = 0u;
  if (s->is_cert) {
    for (const mbedtls_x509_crt *c = &s->cert_creds.client_chain; c != NULL && send_cert_count < 4u; c = c->next) {
      if (c->raw.p == NULL || c->raw.len == 0u)
        continue;
      if (send_cert_count > 0u && c->subject_raw.len == c->issuer_raw.len &&
          memcmp(c->subject_raw.p, c->issuer_raw.p, c->subject_raw.len) == 0) {
        continue; /* Omit self-signed root CA from client CERT chain. */
      }
      send_certs[send_cert_count++] = c;
    }
  }

  int mm5_attempts = sa_hash_alt ? 2 : 1;
  for (int mm5_try = 0; mm5_try < mm5_attempts; mm5_try++) {
    const uint8_t *sa_hash = (mm5_try == 0) ? sa_hash_primary : sa_hash_alt;
    size_t sa_hash_len = (mm5_try == 0) ? sa_hash_primary_len : sa_hash_alt_len;
    const char *sa_hash_tag = (mm5_try == 0) ? sa_hash_primary_tag : sa_hash_alt_tag;

    uint8_t hash_i[32];
    if (ike_compute_p1_auth_hash(s, s->pubkey, s->pubkey_len, s->ke_r_buf, s->ke_r_len, s->ike->icookie,
                                 s->ike->rcookie, sa_hash, sa_hash_len, s->id_body, s->id_body_len, "HASH_I",
                                 sa_hash_tag, hash_i) != 0) {
      return -1;
    }

    uint8_t *inner5 = NULL;
    size_t i5 = 0u;
    if (ike_neg_build_mm5_inner(s, hash_i, send_certs, send_cert_count, &inner5, &i5) != 0)
      return -1;
    size_t ct5_cap = i5 + 16u;
    uint8_t *mm5_pkt = (uint8_t *)malloc(28u + ct5_cap);
    if (mm5_pkt == NULL) {
      mbedtls_platform_zeroize(inner5, i5);
      free(inner5);
      return -1;
    }

    size_t ct5l = 0u;
    int enc_rc = -1;
    /* Preserve the final CBC block in msg5_iv_out for decrypting MM6 and Informational replies. */
    if (s->p1_aes_bits != 0) {
      uint8_t iv5[16];
      memcpy(iv5, s->p1_iv, 16u);
      enc_rc = isakmp_aes_encrypt(s->aeskey, s->p1_aes_bits, iv5, inner5, i5, mm5_pkt + 28u, ct5_cap, &ct5l);
      if (enc_rc == 0)
        memcpy(s->msg5_iv_out, iv5, 16u);
    } else {
      uint8_t iv5[8];
      memcpy(iv5, s->p1_iv, 8u);
      enc_rc = isakmp_3des_encrypt_cap(s->deskey, iv5, inner5, i5, mm5_pkt + 28u, ct5_cap, &ct5l);
      if (enc_rc == 0) {
        memcpy(s->msg5_iv_out, iv5, 8u);
        memset(s->msg5_iv_out + 8u, 0, 8u);
      }
    }
    mbedtls_platform_zeroize(inner5, i5);
    free(inner5);
    if (enc_rc != 0) {
      free(mm5_pkt);
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg5: encrypt failed");
      return -1;
    }

    size_t mm5_len = 28u + ct5l;
    /* Frame ISAKMP Main Mode encrypted header; fragment when peer advertised frag VID. */
    memcpy(mm5_pkt, s->ike->icookie, 8u);
    memcpy(mm5_pkt + 8u, s->ike->rcookie, 8u);
    mm5_pkt[16] = IKE_PT_ID;
    mm5_pkt[17] = 0x10u;
    mm5_pkt[18] = IKE_EXCH_MAIN;
    mm5_pkt[19] = IKE_FLAG_ENC;
    util_write_be32(mm5_pkt + 20u, 0u);
    util_write_be32(mm5_pkt + 24u, (uint32_t)mm5_len);

    tunnel_log("IKE Main Mode msg5 (encrypted) try=%d/%d hash_sa=%s len=%zu -> %zu bytes (nat_t=%d frag=%d)",
               mm5_try + 1, mm5_attempts, sa_hash_tag, sa_hash_len, mm5_len, s->p1_prefix, s->peer_supports_frag);
    int inlen = ike_send_recv_frag_ex(s->fd, s->root, (struct sockaddr *)&s->peer_active, s->peer_active_len, mm5_pkt,
                                      mm5_len, s->in, IKE_MAX_MSG_BYTES, 8000, s->p1_prefix, s->peer_supports_frag,
                                      (uint16_t)(1u + mm5_try), NULL);
    free(mm5_pkt);
    /* Ignore delayed cleartext Main Mode retransmits (e.g. MM4) while expecting encrypted MM6. */
    for (int stale_mm = 0; stale_mm < 4 && inlen >= 28 && s->in[18] == IKE_EXCH_MAIN && (s->in[19] & IKE_FLAG_ENC) == 0;
         stale_mm++) {
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE MM msg5: skipping stale cleartext Main Mode reply");
      inlen = ike_recv_only(s->fd, s->root, s->in, IKE_MAX_MSG_BYTES, 2500, s->prefix);
    }
    if (inlen >= 28 && s->in[18] == IKE_EXCH_MAIN && (s->in[19] & IKE_FLAG_ENC) != 0) {
      s->sa_hash_used = sa_hash;
      s->sa_hash_used_len = sa_hash_len;
      s->sa_hash_used_tag = sa_hash_tag;
      return inlen;
    }
    const char *retry_reason = "unexpected_exchange";
    int notify_type = 0;
    if (inlen < 28) {
      retry_reason = "timeout";
    } else if (s->in[18] == IKE_EXCH_INFO && (s->in[19] & IKE_FLAG_ENC)) {
      /* Classify encrypted Informational notify to decide if MM2 SA fallback can recover. */
      notify_type =
          info_extract_notify_type(s->in, inlen, s->p1_aes_bits, s->p1_sha256, s->aeskey, s->deskey, s->msg5_iv_out);
      if (notify_type == IKE_N_INVALID_HASH_INFORMATION)
        retry_reason = "invalid_hash_notify";
      else if (notify_type == IKE_N_AUTHENTICATION_FAILED)
        retry_reason = "authentication_failed_notify";
      else if (notify_type == IKE_N_INVALID_CERT_AUTHORITY)
        retry_reason = "invalid_cert_authority_notify";
      else if (notify_type == IKE_N_INVALID_ID_INFORMATION)
        retry_reason = "invalid_id_notify";
      else if (notify_type < 0)
        retry_reason = "info_decrypt_failed";
      else
        retry_reason = "informational_notify";
    }
    if (mm5_try + 1 < mm5_attempts &&
        (strcmp(retry_reason, "timeout") == 0 || strcmp(retry_reason, "invalid_hash_notify") == 0)) {
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE MM msg5: retrying alternate SA hash source after %s (%s)",
                        retry_reason, sa_hash_tag);
      continue;
    }
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                      "IKE MM msg5: aborting after %s (notify=%d exchange=%u flags=0x%02x inlen=%d)", retry_reason,
                      notify_type, inlen >= 19 ? s->in[18] : 0u, inlen >= 20 ? s->in[19] : 0u, inlen);
    break;
  }
  tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg6: no valid reply after %d msg5 attempt(s)", mm5_attempts);
  return -1;
}

/** Decrypt MM6 and verify the peer's HASH_R (PSK) or certificate chain + SIG_R (RSA-SIG). */
static int ike_neg_verify_mm6(ike_neg_state_t *s, int inlen) {
  ike_log_isakmp_summary("IKE MM msg6", s->in, inlen);
  size_t enc6_len = (size_t)inlen - 28u;
  if (enc6_len < 8u || enc6_len > IKE_MAX_MSG_BYTES) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg6: invalid ciphertext length=%zu", enc6_len);
    return -1;
  }
  uint8_t *dec6 = (uint8_t *)malloc(enc6_len);
  if (dec6 == NULL)
    return -1;
  size_t dec6_len = 0u;
  uint8_t iv6_out[16];
  int dec6_rc = -1;
  /* Decrypt MM6 using the last ciphertext block of MM5; save MM6's last block as Phase 1 IV. */
  if (s->p1_aes_bits != 0) {
    dec6_rc = isakmp_aes_decrypt(s->aeskey, s->p1_aes_bits, s->msg5_iv_out, s->in + 28, enc6_len, dec6, enc6_len,
                                 &dec6_len, iv6_out);
    if (dec6_rc == 0)
      memcpy(s->p1_last_block, iv6_out, 16u);
  } else {
    dec6_rc = isakmp_3des_decrypt(s->deskey, s->msg5_iv_out, s->in + 28, enc6_len, dec6, enc6_len, &dec6_len, iv6_out);
    if (dec6_rc == 0) {
      memcpy(s->p1_last_block, iv6_out, 8u);
      memset(s->p1_last_block + 8u, 0, 8u);
    }
  }
  if (dec6_rc != 0) {
    free(dec6);
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg6: decrypt failed");
    return -1;
  }
  ike_hex_dump("MM msg6 inner", dec6, dec6_len, 96);

  const uint8_t *id_r = NULL;
  size_t id_r_len = 0u;
  const uint8_t *hash_r = NULL;
  size_t hash_r_len = 0u;
  const uint8_t *sig_r = NULL;
  size_t sig_r_len = 0u;
  const uint8_t *peer_der_certs[8];
  size_t peer_der_lens[8];
  size_t peer_cert_count = 0u;
  /* Walk decrypted MM6 payload chain for responder ID, HASH_R/SIG_R, and X.509 CERT payloads. */
  for (size_t walk = 0u, cur = s->in[16]; walk + 4u <= dec6_len;) {
    uint16_t pl = util_read_be16(dec6 + walk + 2u);
    if (pl < 4u || walk + pl > dec6_len)
      break;
    const uint8_t *bd = dec6 + walk + 4u;
    size_t bl = (size_t)pl - 4u;
    if (cur == IKE_PT_ID && id_r == NULL) {
      id_r = bd;
      id_r_len = bl;
    } else if (cur == IKE_PT_HASH && hash_r == NULL) {
      hash_r = bd;
      hash_r_len = bl;
    } else if (cur == IKE_PT_SIG && sig_r == NULL) {
      sig_r = bd;
      sig_r_len = bl;
    } else if (cur == IKE_PT_CERT && bl > 1u && bd[0] == IKE_CERT_ENC_X509_SIG && peer_cert_count < 8u) {
      peer_der_certs[peer_cert_count] = bd + 1u;
      peer_der_lens[peer_cert_count] = bl - 1u;
      peer_cert_count++;
    }
    cur = dec6[walk];
    walk += pl;
    if (cur == IKE_PT_NONE)
      break;
  }

  if (id_r == NULL || (!s->is_cert && (hash_r == NULL || hash_r_len < s->hlen)) ||
      (s->is_cert && (sig_r == NULL || sig_r_len == 0u || peer_cert_count == 0u))) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg6: missing auth payloads (cert=%d id=%d certs=%zu sig=%d)",
                      s->is_cert, id_r != NULL, peer_cert_count, sig_r != NULL);
    free(dec6);
    if (s->is_cert)
      s->ret_code = IKE_CONNECT_ERR_CERT_VERIFY_FAILED;
    return -1;
  }

  uint8_t hash_r_calc[32];
  if (ike_compute_p1_auth_hash(s, s->ke_r_buf, s->ke_r_len, s->pubkey, s->pubkey_len, s->ike->rcookie, s->ike->icookie,
                               s->sa_hash_used, s->sa_hash_used_len, id_r, id_r_len, "HASH_R", s->sa_hash_used_tag,
                               hash_r_calc) != 0) {
    free(dec6);
    return -1;
  }

  if (s->is_cert) {
    /* Verify responder certificate chain, identity, and RSA signature over HASH_R. */
    int vrc = ike_cert_verify_server(&s->cert_creds, peer_der_certs, peer_der_lens, peer_cert_count, s->server, id_r,
                                     id_r_len, s->verify_server_cert, hash_r_calc, s->hlen,
                                     s->p1_sha256 ? MBEDTLS_MD_SHA256 : MBEDTLS_MD_SHA1, sig_r, sig_r_len);
    free(dec6);
    if (vrc != IKE_CERT_OK) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM: server certificate/signature verification failed");
      s->ret_code = IKE_CONNECT_ERR_CERT_VERIFY_FAILED;
      return -1;
    }
    tunnel_log("IKE MM: server certificate and SIG_R verified (certs=%zu verify_name_usage=%d)", peer_cert_count,
               s->verify_server_cert);
  } else {
    /* Constant-time comparison avoids leaking HASH_R prefix bytes on auth failure. */
    int eq = (mbedtls_ct_memcmp(hash_r_calc, hash_r, s->hlen) == 0);
    if (!eq) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM: HASH_R mismatch - wrong PSK, ID, or transform");
      ike_hex_dump("hash_r_peer", hash_r, s->hlen, s->hlen);
      ike_hex_dump("hash_r_calc", hash_r_calc, s->hlen, s->hlen);
      free(dec6);
      return -1;
    }
    free(dec6);
    tunnel_log("IKE MM: HASH_R ok (PSK verifies for Phase 1)");
  }
  return 0;
}

/**
 * Serialize Quick Mode msg1 plaintext (HASH(1) | SA | Ni | IDci | IDcr [| NAT-OAi | NAT-OAr])
 * and compute RFC 2409 / RFC 3947 HASH(1) directly over the assembled post-HASH payloads.
 */
static int ike_build_qm1_plaintext(int use_sha256, const uint8_t *skeyid_a, size_t skeyid_a_len, uint32_t qm_mid,
                                   const uint8_t *esp_sa, size_t esp_sa_len, const uint8_t *ni_qm, size_t ni_qm_len,
                                   int ip_af, const uint8_t *ip_us, size_t ip_len_us, const uint8_t *ip_peer,
                                   size_t ip_len_peer, uint8_t id_proto, uint16_t id_ci_port, uint16_t id_cr_port,
                                   int include_nat_oa, uint8_t *out, size_t out_cap, size_t *out_len) {
  size_t hlen = ike_hash_len(use_sha256);
  if (skeyid_a == NULL || skeyid_a_len != hlen || esp_sa == NULL || esp_sa_len == 0u || ni_qm == NULL ||
      ni_qm_len == 0u || ip_us == NULL || ip_peer == NULL || out == NULL || out_len == NULL) {
    return -1;
  }
  uint8_t id_type;
  size_t addr_len;
  if (ip_af == AF_INET) {
    id_type = 1u;
    addr_len = 4u;
  } else if (ip_af == AF_INET6) {
    id_type = 5u;
    addr_len = 16u;
  } else {
    return -1;
  }
  if (ip_len_us != addr_len || ip_len_peer != addr_len || esp_sa_len > 65531u || ni_qm_len > 65531u)
    return -1;

  size_t hash_plen = 4u + hlen;
  size_t sa_plen = 4u + esp_sa_len;
  size_t ni_plen = 4u + ni_qm_len;
  size_t id_plen = 8u + addr_len;
  size_t natoa_plen = include_nat_oa ? (8u + addr_len) : 0u;
  size_t total_len = hash_plen + sa_plen + ni_plen + 2u * id_plen + 2u * natoa_plen;
  size_t after_hash_len = total_len - hash_plen;
  if (total_len > out_cap || after_hash_len > 512u)
    return -1;

  size_t pq = 0u;
  /* Reserve HASH(1) slot first; filled below after serializing all post-HASH payloads. */
  out[pq++] = IKE_PT_SA;
  out[pq++] = 0u;
  util_write_be16(out + pq, (uint16_t)hash_plen);
  pq += 2u;
  memset(out + pq, 0, hlen);
  pq += hlen;

  /* SA and Ni payloads follow HASH(1) per RFC 2409 §5.5 Quick Mode order. */
  out[pq++] = IKE_PT_NONCE;
  out[pq++] = 0u;
  util_write_be16(out + pq, (uint16_t)sa_plen);
  pq += 2u;
  memcpy(out + pq, esp_sa, esp_sa_len);
  pq += esp_sa_len;

  out[pq++] = IKE_PT_ID;
  out[pq++] = 0u;
  util_write_be16(out + pq, (uint16_t)ni_plen);
  pq += 2u;
  memcpy(out + pq, ni_qm, ni_qm_len);
  pq += ni_qm_len;

  /* IDci and IDcr bind ESP transport mode to the client/server L2TP UDP endpoints. */
  out[pq++] = IKE_PT_ID;
  out[pq++] = 0u;
  util_write_be16(out + pq, (uint16_t)id_plen);
  pq += 2u;
  out[pq++] = id_type;
  out[pq++] = id_proto;
  util_write_be16(out + pq, id_ci_port);
  pq += 2u;
  memcpy(out + pq, ip_us, addr_len);
  pq += addr_len;

  out[pq++] = include_nat_oa ? IKE_PT_NAT_OA : IKE_PT_NONE;
  out[pq++] = 0u;
  util_write_be16(out + pq, (uint16_t)id_plen);
  pq += 2u;
  out[pq++] = id_type;
  out[pq++] = id_proto;
  util_write_be16(out + pq, id_cr_port);
  pq += 2u;
  memcpy(out + pq, ip_peer, addr_len);
  pq += addr_len;

  /* Append RFC 3947 NAT-OAi/NAT-OAr (reserved bytes zero) for transport-mode NAT-T peers. */
  if (include_nat_oa) {
    out[pq++] = IKE_PT_NAT_OA;
    out[pq++] = 0u;
    util_write_be16(out + pq, (uint16_t)natoa_plen);
    pq += 2u;
    out[pq++] = id_type;
    out[pq++] = 0u;
    out[pq++] = 0u;
    out[pq++] = 0u;
    memcpy(out + pq, ip_us, addr_len);
    pq += addr_len;

    out[pq++] = IKE_PT_NONE;
    out[pq++] = 0u;
    util_write_be16(out + pq, (uint16_t)natoa_plen);
    pq += 2u;
    out[pq++] = id_type;
    out[pq++] = 0u;
    out[pq++] = 0u;
    out[pq++] = 0u;
    memcpy(out + pq, ip_peer, addr_len);
    pq += addr_len;
  }

  /* Compute HASH(1) = prf(SKEYID_a, M-ID | SA | Ni | IDci | IDcr [| NAT-OAi | NAT-OAr]). */
  uint8_t hash_in[4u + 512u];
  util_write_be32(hash_in, qm_mid);
  memcpy(hash_in + 4u, out + hash_plen, after_hash_len);
  if (ike_prf(use_sha256, skeyid_a, skeyid_a_len, hash_in, 4u + after_hash_len, out + 4u) != 0)
    return -1;
  *out_len = pq;
  return 0;
}

/** Log non-PII QM2 payload types, lengths, Commit flag, ID selectors, and NAT-OA match metadata. */
static void ike_log_qm2_payload_summary(uint8_t flags, uint8_t first_np, const uint8_t *dec_qm, size_t qm2_payload_end,
                                        int ip_af, const uint8_t *ip_us, size_t ip_len_us, const uint8_t *ip_peer,
                                        size_t ip_len_peer) {
  char chain_buf[192];
  size_t c_off = 0u;
  chain_buf[0] = '\0';
  int count = 0;
  int id_idx = 0;
  int natoa_idx = 0;
  uint8_t expected_id_type = (ip_af == AF_INET6) ? 5u : 1u;

  size_t walk = 0u;
  uint8_t cur = first_np;
  while (walk + 4u <= qm2_payload_end && cur != IKE_PT_NONE) {
    uint16_t pl = util_read_be16(dec_qm + walk + 2u);
    if (pl < 4u || walk + pl > qm2_payload_end)
      break;
    count++;
    if (c_off + 16u < sizeof(chain_buf)) {
      int w = snprintf(chain_buf + c_off, sizeof(chain_buf) - c_off, "%s%u:%u", c_off > 0u ? "," : "", (unsigned)cur,
                       (unsigned)pl);
      if (w > 0 && (size_t)w < sizeof(chain_buf) - c_off)
        c_off += (size_t)w;
    }
    const uint8_t *bd = dec_qm + walk + 4u;
    size_t bl = (size_t)pl - 4u;
    if (cur == IKE_PT_ID && bl >= 4u) {
      uint8_t id_type = bd[0];
      uint8_t proto = bd[1];
      uint16_t port = util_read_be16(bd + 2u);
      size_t addr_len = bl - 4u;
      int matches_us =
          (id_type == expected_id_type && addr_len == ip_len_us && memcmp(bd + 4u, ip_us, addr_len) == 0) ? 1 : 0;
      int matches_peer =
          (id_type == expected_id_type && addr_len == ip_len_peer && memcmp(bd + 4u, ip_peer, addr_len) == 0) ? 1 : 0;
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                        "Quick Mode msg2 ID[%d]: type=%u proto=%u port=%u addr_len=%zu matches_us=%d matches_peer=%d",
                        id_idx, (unsigned)id_type, (unsigned)proto, (unsigned)port, addr_len, matches_us, matches_peer);
      id_idx++;
    } else if (cur == IKE_PT_NAT_OA && bl >= 4u) {
      uint8_t id_type = bd[0];
      size_t addr_len = bl - 4u;
      int matches_us =
          (id_type == expected_id_type && addr_len == ip_len_us && memcmp(bd + 4u, ip_us, addr_len) == 0) ? 1 : 0;
      int matches_peer =
          (id_type == expected_id_type && addr_len == ip_len_peer && memcmp(bd + 4u, ip_peer, addr_len) == 0) ? 1 : 0;
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                        "Quick Mode msg2 NAT-OA[%d]: type=%u addr_len=%zu matches_us=%d matches_peer=%d", natoa_idx,
                        (unsigned)id_type, addr_len, matches_us, matches_peer);
      natoa_idx++;
    }
    cur = dec_qm[walk];
    walk += pl;
  }
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "Quick Mode msg2 summary: commit_bit=%d payloads=%d chain=[%s]",
                    (flags & IKE_FLAG_COMMIT) ? 1 : 0, count, chain_buf);
}

/** Build, encrypt, and send Quick Mode message 1; returns raw reply length (>= 28), -2 on retryable timeout, or -1. */
static int ike_neg_send_qm1(ike_neg_state_t *s, int qm_try, int qm_max_tries, int include_nat_oa, uint16_t id_ci_port) {
  /* M-ID must be non-zero so Quick Mode IV derivation differs from Phase 1 Informational. */
  mbedtls_ctr_drbg_random(&s->ctr, (uint8_t *)&s->qm_mid, sizeof(s->qm_mid));
  if (s->qm_mid == 0u)
    s->qm_mid = 1u;
  mbedtls_ctr_drbg_random(&s->ctr, (uint8_t *)&s->spi_i, sizeof(s->spi_i));

  uint8_t esp_sa[256];
  size_t esp_sa_len = build_p2_esp_sa(esp_sa, sizeof(esp_sa), s->spi_i, s->use4500);
  if (esp_sa_len == 0u) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: build_p2_esp_sa failed");
    return -1;
  }
  mbedtls_ctr_drbg_random(&s->ctr, s->ni_qm, sizeof(s->ni_qm));

  uint8_t qm_id_proto = s->v3_ip115 ? 115u : 17u;
  uint16_t qm_cr_port = s->v3_ip115 ? 0u : L2TP_PORT;
  uint8_t plain_qm[512];
  size_t pq = 0u;
  if (ike_build_qm1_plaintext(s->p1_sha256, s->skeyid_a, s->hlen, s->qm_mid, esp_sa, esp_sa_len, s->ni_qm,
                              sizeof(s->ni_qm), s->ip_af, s->ip_us, s->ip_len_us, s->ip_peer, s->ip_len_peer,
                              qm_id_proto, id_ci_port, qm_cr_port, include_nat_oa, plain_qm, sizeof(plain_qm),
                              &pq) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE QM: ike_build_qm1_plaintext failed");
    return -1;
  }

  uint8_t ct_qm[768];
  size_t ct_qm_len = 0u;
  /* Derive initial QM IV from Phase 1 last block and M-ID; save tail IV for decrypting QM2. */
  if (s->p1_aes_bits != 0) {
    uint8_t iv_qm[16];
    qm_first_iv_alg(s->p1_sha256, s->p1_last_block, 16u, s->qm_mid, iv_qm);
    if (isakmp_aes_encrypt(s->aeskey, s->p1_aes_bits, iv_qm, plain_qm, pq, ct_qm, sizeof(ct_qm), &ct_qm_len) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE QM: encrypt msg1 AES failed");
      return -1;
    }
    memcpy(s->qm1_tail, iv_qm, 16u);
  } else {
    uint8_t iv_qm[8];
    qm_first_iv_alg(s->p1_sha256, s->p1_last_block, 8u, s->qm_mid, iv_qm);
    if (isakmp_3des_encrypt_cap(s->deskey, iv_qm, plain_qm, pq, ct_qm, sizeof(ct_qm), &ct_qm_len) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE QM: encrypt msg1 3DES failed");
      return -1;
    }
    memcpy(s->qm1_tail, iv_qm, 8u);
    memset(s->qm1_tail + 8u, 0, 8u);
  }

  uint8_t pkt[2048];
  size_t o = 0u;
  memcpy(pkt + o, s->ike->icookie, 8u);
  o += 8u;
  memcpy(pkt + o, s->ike->rcookie, 8u);
  o += 8u;
  pkt[o++] = IKE_PT_HASH;
  pkt[o++] = 0x10u;
  pkt[o++] = IKE_EXCH_QUICK;
  pkt[o++] = IKE_FLAG_ENC;
  util_write_be32(pkt + o, s->qm_mid);
  o += 4u;
  size_t len_mark = o;
  o += 4u;
  memcpy(pkt + o, ct_qm, ct_qm_len);
  o += ct_qm_len;
  util_write_be32(pkt + len_mark, (uint32_t)o);

  tunnel_log("IKE Quick Mode msg1 try=%d/%d -> %zu bytes (nat_t=%d nat_oa=%d idci_port=%u)", qm_try + 1, qm_max_tries,
             o, s->prefix, include_nat_oa, (unsigned)id_ci_port);
  int inlen = ike_send_recv(s->fd, s->root, (struct sockaddr *)&s->peer_active, s->peer_active_len, pkt, o, s->in,
                            IKE_MAX_MSG_BYTES, 10000, s->prefix);
  if (inlen < 28) {
    if (!tunnel_should_stop() && qm_try + 1 < qm_max_tries) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                        "Quick Mode msg1: no reply (timeout); retrying legacy QM1 (port=0, no NAT-OA)");
      return -2;
    }
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: no reply (timeout or send error; see ike_send_recv)");
    return -1;
  }
  return inlen;
}

/** Filter Informational notifies arriving before QM2; returns QM2 length, -2 if legacy QM1 retry is warranted, or -1.
 */
static int ike_neg_recv_qm2(ike_neg_state_t *s, int inlen, int can_retry_legacy) {
  for (int qm_info_skips = 0;;) {
    /* Cookies and declared length must match before any payload is trusted. */
    if (inlen < 28 || util_read_be32(s->in + 24) != (uint32_t)inlen || memcmp(s->in, s->ike->icookie, 8u) != 0 ||
        memcmp(s->in + 8, s->ike->rcookie, 8u) != 0) {
      return -1;
    }
    ike_log_isakmp_summary("Quick Mode reply (msg2)", s->in, inlen);
    if (s->in[18] == IKE_EXCH_MAIN && qm_info_skips < 4) {
      qm_info_skips++;
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                        "Quick Mode: skipping stale Main Mode message while waiting for QM2 (skip %d)", qm_info_skips);
      inlen = ike_recv_only(s->fd, s->root, s->in, IKE_MAX_MSG_BYTES, 2500, s->prefix);
      continue;
    }
    /* Anything other than an encrypted Informational is the QM2 candidate. */
    if (s->in[18] != IKE_EXCH_INFO || (s->in[19] & IKE_FLAG_ENC) == 0)
      return inlen;

    int info_fatal = 0;
    int info_status = 0;
    uint32_t info_mid = util_read_be32(s->in + 20);
    size_t info_enc_len = (size_t)inlen - 28u;
    /* Decrypt and authenticate Informational payloads before classifying status vs fatal notify. */
    if (info_enc_len >= (s->p1_aes_bits != 0 ? 16u : 8u) && info_enc_len <= 512u) {
      uint8_t info_plain[512];
      size_t info_plain_len = 0u;
      uint8_t info_iv_out[16];
      uint8_t info_iv[16];
      if (s->p1_aes_bits != 0) {
        qm_first_iv_alg(s->p1_sha256, s->p1_last_block, 16u, info_mid, info_iv);
        if (isakmp_aes_decrypt(s->aeskey, s->p1_aes_bits, info_iv, s->in + 28, info_enc_len, info_plain,
                               sizeof(info_plain), &info_plain_len, info_iv_out) != 0) {
          return -1;
        }
      } else {
        uint8_t iv8[8];
        qm_first_iv_alg(s->p1_sha256, s->p1_last_block, 8u, info_mid, iv8);
        memcpy(info_iv, iv8, 8u);
        if (isakmp_3des_decrypt(s->deskey, info_iv, s->in + 28, info_enc_len, info_plain, sizeof(info_plain),
                                &info_plain_len, info_iv_out) != 0) {
          return -1;
        }
      }
      /* The plaintext must start with a HASH payload of the expected size. */
      size_t hash_pl_len = 4u + s->hlen;
      if (info_plain_len < hash_pl_len || s->in[16] != IKE_PT_HASH || util_read_be16(info_plain + 2) != hash_pl_len)
        return -1;
      /* Walk payload boundaries strictly to exclude trailing CBC padding from Informational HASH. */
      uint8_t hash_input[516], expected_hash[32];
      size_t payload_end = hash_pl_len;
      uint8_t np_check = info_plain[0];
      while (np_check) {
        if (payload_end + 4u > info_plain_len)
          return -1;
        size_t pl = util_read_be16(info_plain + payload_end + 2u);
        if (pl < 4u || pl > info_plain_len - payload_end)
          return -1;
        np_check = info_plain[payload_end];
        payload_end += pl;
      }
      /* HASH(1) = prf(SKEYID_a, msgid | payloads following the HASH payload). */
      util_write_be32(hash_input, info_mid);
      memcpy(hash_input + 4, info_plain + hash_pl_len, payload_end - hash_pl_len);
      if (ike_prf(s->p1_sha256, s->skeyid_a, s->hlen, hash_input, 4u + payload_end - hash_pl_len, expected_hash) != 0 ||
          mbedtls_ct_memcmp(expected_hash, info_plain + 4, s->hlen) != 0) {
        return -1;
      }
      uint8_t info_np = s->in[16];
      /* RFC 2408: notify types < 16384 are fatal errors; >= 16384 are benign status notices. */
      for (size_t w = 0u; w + 4u <= info_plain_len;) {
        uint16_t pl = util_read_be16(info_plain + w + 2u);
        if (pl < 4u || w + pl > info_plain_len)
          break;
        if (info_np == IKE_PT_NOTIFY && pl >= 12u) {
          uint16_t ntype = util_read_be16(info_plain + w + 4u + 6u);
          if (ntype < 16384u) {
            info_fatal = 1;
            tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                              "Quick Mode: server sent NOTIFY type=%u (0x%04x) - proposal rejected", (unsigned)ntype,
                              (unsigned)ntype);
          } else {
            info_status++;
            tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                              "Quick Mode: ignoring status NOTIFY type=%u (0x%04x) while waiting for QM2",
                              (unsigned)ntype, (unsigned)ntype);
          }
        } else if (info_np == IKE_PT_DELETE) {
          info_fatal = 1;
        }
        info_np = info_plain[w];
        w += pl;
        if (info_np == IKE_PT_NONE)
          break;
      }
    }
    /* Skip up to 4 benign status notifies (e.g. INITIAL-CONTACT/DPD) while awaiting QM2. */
    if (!info_fatal && info_status && qm_info_skips < 4) {
      qm_info_skips++;
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                        "Quick Mode: non-fatal Informational received, waiting for QM2 (skip %d)", qm_info_skips);
      inlen = ike_recv_only(s->fd, s->root, s->in, IKE_MAX_MSG_BYTES, 2500, s->prefix);
      if (inlen < 28) {
        if (!tunnel_should_stop() && can_retry_legacy) {
          tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                            "Quick Mode: timed out waiting for QM2; retrying legacy QM1 (port=0, no NAT-OA)");
          return -2;
        }
        return -1;
      }
      continue;
    }
    /* Signal single fallback retry to legacy QM1 when a peer rejects NAT-OA or port 1701 selectors. */
    if (!tunnel_should_stop() && can_retry_legacy) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                        "Quick Mode: server rejected QM1 with Informational; retrying legacy QM1 (port=0, no NAT-OA)");
      return -2;
    }
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                      "Quick Mode: server replied with Informational Exchange (not QM2); ESP proposal likely rejected");
    return -1;
  }
}

/** Decrypt QM2, extract peer ESP SA + Nr, and verify HASH(2). */
static int ike_neg_parse_verify_qm2(ike_neg_state_t *s, int inlen) {
  if (s->in[18] != IKE_EXCH_QUICK || (s->in[19] & IKE_FLAG_ENC) == 0 || util_read_be32(s->in + 20) != s->qm_mid) {
    tunnel_engine_log(
        ANDROID_LOG_ERROR, LOG_TAG,
        "Quick Mode: unexpected reply exch/flags/msgid (want exch=32 enc+mid=%u got exch=%u flags=0x%02x mid=%u)",
        s->qm_mid, s->in[18], s->in[19], util_read_be32(s->in + 20));
    return -1;
  }
  size_t enc_len = (size_t)inlen - 28u;
  if (enc_len < 8u) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: ciphertext too short enc_len=%zu", enc_len);
    return -1;
  }
  uint8_t dec_qm[768];
  size_t dec_len = 0u;
  /* Decrypt QM2 using QM1's trailing CBC block and keep QM2's trailing block for QM3. */
  if (s->p1_aes_bits != 0) {
    if (isakmp_aes_decrypt(s->aeskey, s->p1_aes_bits, s->qm1_tail, s->in + 28, enc_len, dec_qm, sizeof(dec_qm),
                           &dec_len, s->qm2_iv_out) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: AES decrypt msg2 failed (wrong P1 key/IV?)");
      return -1;
    }
  } else {
    if (isakmp_3des_decrypt(s->deskey, s->qm1_tail, s->in + 28, enc_len, dec_qm, sizeof(dec_qm), &dec_len,
                            s->qm2_iv_out) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: 3DES decrypt msg2 failed");
      return -1;
    }
    memset(s->qm2_iv_out + 8u, 0, 8u);
  }
  tunnel_log("Quick Mode msg2 plaintext parse len=%zu", dec_len);
  ike_hex_dump("QM msg2 inner", dec_qm, dec_len, 96);

  const uint8_t *nr_ptr = NULL;
  size_t nr_len = 0u;
  const uint8_t *hash2 = NULL;
  size_t hash2_len = 0u;
  size_t after_hash_off = 0u;
  size_t qm2_payload_end = 0u;
  int qm2_chain_terminated = 0;
  int qm2_chain_malformed = 0;
  s->spi_r = 0u;
  memset(&s->qm_selection, 0, sizeof(s->qm_selection));

  size_t walk = 0u;
  uint8_t cur = s->in[16];
  /* Walk payloads strictly to IKE_PT_NONE so trailing padding is excluded from HASH(2). */
  while (walk + 4u <= dec_len && cur != IKE_PT_NONE) {
    uint16_t pl = util_read_be16(dec_qm + walk + 2u);
    if (pl < 4u || walk + pl > dec_len) {
      qm2_chain_malformed = 1;
      break;
    }
    const uint8_t *bd = dec_qm + walk + 4u;
    size_t bl = (size_t)pl - 4u;
    if (cur == IKE_PT_HASH && hash2 == NULL) {
      hash2 = bd;
      hash2_len = bl;
      after_hash_off = walk + pl;
    } else if (cur == IKE_PT_SA) {
      if (extract_qm2_esp_selection(dec_qm + walk, pl, s->spi_i, &s->qm_selection) != 0) {
        qm2_chain_malformed = 1;
        break;
      }
      s->spi_r = s->qm_selection.spi_r;
    } else if (cur == IKE_PT_NONCE && nr_ptr == NULL) {
      nr_ptr = bd;
      nr_len = bl;
    }
    uint8_t next = dec_qm[walk];
    walk += pl;
    if (next == IKE_PT_NONE) {
      qm2_payload_end = walk;
      qm2_chain_terminated = 1;
      break;
    }
    cur = next;
  }
  if (!qm2_chain_terminated && !qm2_chain_malformed && walk >= dec_len)
    qm2_chain_malformed = 1;
  if (!qm2_chain_terminated || qm2_payload_end == 0u || qm2_chain_malformed) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: invalid QM2 payloads (terminated=%d nr_len=%zu)",
                      qm2_chain_terminated, nr_len);
    return -1;
  }
  ike_log_qm2_payload_summary(s->in[19], s->in[16], dec_qm, qm2_payload_end, s->ip_af, s->ip_us, s->ip_len_us,
                              s->ip_peer, s->ip_len_peer);
  if (nr_ptr == NULL || hash2 == NULL || s->spi_r == 0u || s->qm_selection.cipher == 0u || after_hash_off == 0u ||
      after_hash_off >= qm2_payload_end || nr_len == 0u || nr_len > sizeof(s->nr_qm)) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: invalid QM2 payloads (terminated=%d nr_len=%zu)",
                      qm2_chain_terminated, nr_len);
    return -1;
  }
  /* Copy Nr out of stack dec_qm before returning so later QM3/keymat steps stay valid. */
  memcpy(s->nr_qm, nr_ptr, nr_len);
  s->nr_qm_len = nr_len;
  tunnel_log("Quick Mode: peer spi_r=%08x cipher=%s nr_len=%zu", (unsigned)s->spi_r,
             s->qm_selection.cipher == ESP_CIPHER_3DES_CBC ? "3DES-CBC" : "AES-128-CBC", s->nr_qm_len);

  /* HASH(2) = prf(SKEYID_a, M-ID | Ni_b | SA | Nr | [IDci | IDcr]) (RFC 2409 §5.5). */
  size_t after_hash_len = qm2_payload_end - after_hash_off;
  uint8_t *h2chk = (uint8_t *)malloc(4u + sizeof(s->ni_qm) + after_hash_len);
  if (h2chk == NULL) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: malloc HASH(2) material failed");
    return -1;
  }
  util_write_be32(h2chk, s->qm_mid);
  memcpy(h2chk + 4u, s->ni_qm, sizeof(s->ni_qm));
  memcpy(h2chk + 4u + sizeof(s->ni_qm), dec_qm + after_hash_off, after_hash_len);
  uint8_t h2c[32];
  int h2rc = ike_prf(s->p1_sha256, s->skeyid_a, s->hlen, h2chk, 4u + sizeof(s->ni_qm) + after_hash_len, h2c);
  free(h2chk);
  if (h2rc != 0 || hash2_len < s->hlen || mbedtls_ct_memcmp(h2c, hash2, s->hlen) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: HASH(2) mismatch (ESP proposal rejected?)");
    return -1;
  }
  tunnel_log("Quick Mode: HASH(2) ok");
  return 0;
}

/** Build, encrypt, and transmit Quick Mode message 3 and settle any immediate Informational replies. */
static int ike_neg_send_qm3(ike_neg_state_t *s) {
  uint8_t h3in[1 + 4 + 16 + 64];
  size_t h3l = 0u;
  h3in[h3l++] = 0u;
  util_write_be32(h3in + h3l, s->qm_mid);
  h3l += 4u;
  memcpy(h3in + h3l, s->ni_qm, sizeof(s->ni_qm));
  h3l += sizeof(s->ni_qm);
  memcpy(h3in + h3l, s->nr_qm, s->nr_qm_len);
  h3l += s->nr_qm_len;
  uint8_t h3[32];
  if (ike_prf(s->p1_sha256, s->skeyid_a, s->hlen, h3in, h3l, h3) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: prf HASH(3) failed");
    return -1;
  }

  uint8_t inner3[64];
  size_t i3 = 0u;
  inner3[i3++] = IKE_PT_NONE;
  inner3[i3++] = 0u;
  util_write_be16(inner3 + i3, (uint16_t)(4u + s->hlen));
  i3 += 2u;
  memcpy(inner3 + i3, h3, s->hlen);
  i3 += s->hlen;

  uint8_t ct3b[64];
  size_t c3l = 0u;
  uint8_t qm3_iv_out[16];
  memset(qm3_iv_out, 0, sizeof(qm3_iv_out));
  if (s->p1_aes_bits != 0) {
    memcpy(qm3_iv_out, s->qm2_iv_out, 16u);
    if (isakmp_aes_encrypt(s->aeskey, s->p1_aes_bits, qm3_iv_out, inner3, i3, ct3b, sizeof(ct3b), &c3l) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: encrypt msg3 AES failed");
      return -1;
    }
  } else {
    memcpy(qm3_iv_out, s->qm2_iv_out, 8u);
    if (isakmp_3des_encrypt_cap(s->deskey, qm3_iv_out, inner3, i3, ct3b, sizeof(ct3b), &c3l) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: encrypt msg3 3DES failed");
      return -1;
    }
  }

  uint8_t pkt[256];
  size_t o = 0u;
  memcpy(pkt + o, s->ike->icookie, 8u);
  o += 8u;
  memcpy(pkt + o, s->ike->rcookie, 8u);
  o += 8u;
  pkt[o++] = IKE_PT_HASH;
  pkt[o++] = 0x10u;
  pkt[o++] = IKE_EXCH_QUICK;
  pkt[o++] = IKE_FLAG_ENC;
  util_write_be32(pkt + o, s->qm_mid);
  o += 4u;
  size_t len_mark = o;
  o += 4u;
  memcpy(pkt + o, ct3b, c3l);
  o += c3l;
  util_write_be32(pkt + len_mark, (uint32_t)o);

  tunnel_log("IKE Quick Mode msg3 -> %zu bytes", o);
  if (ike_qm3_finish_recv_loop(s->fd, s->root, (struct sockaddr *)&s->peer_active, s->peer_active_len, pkt, o, s->in,
                               IKE_MAX_MSG_BYTES, s->prefix, s->qm_mid, s->p1_aes_bits, s->p1_sha256, s->aeskey,
                               s->deskey, s->qm1_tail, s->skeyid_a, s->hlen, s->p1_last_block, qm3_iv_out) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode msg3: send or recv loop failed");
    return -1;
  }
  if (s->root == NULL && !s->use4500) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                      "IKE: NAT-T was not negotiated; raw ESP requires root (impossible on Android).");
    if (s->ip_af == AF_INET6)
      s->ret_code = IKE_CONNECT_ERR_IPV6_NATT_REQUIRED;
    return -1;
  }
  return 0;
}

/**
 * Perform IKEv1 Main Mode + Quick Mode to derive ESP transport keys and connected socket state.
 *
 * @return 0 on success, negative error code on negotiation failure or cancellation.
 */
static int ipsec_negotiate_internal(const char *server, const ike_auth_config_t *auth_cfg, ike_session_t *ike,
                                    esp_keys_t *esp, l2tp_root_t *root, int v3_ip115, int disable_ipv6) {
  memset(ike, 0, sizeof(*ike));
  ike->esp_fd = -1;
  memset(esp, 0, sizeof(*esp));
  if (server == NULL || auth_cfg == NULL)
    return -1;

  ike_neg_state_t s_buf;
  memset(&s_buf, 0, sizeof(s_buf));
  ike_neg_state_t *s = &s_buf;
  s->server = server;
  s->verify_server_cert = auth_cfg->verify_server_cert ? 1 : 0;
  s->ike = ike;
  s->esp = esp;
  s->root = root;
  s->v3_ip115 = v3_ip115;
  s->disable_ipv6 = disable_ipv6;
  s->is_cert = (auth_cfg->auth_mode == TUNNEL_IPSEC_AUTH_CERT);
  s->psk = (auth_cfg->psk != NULL) ? auth_cfg->psk : "";
  s->auth_method = s->is_cert ? IKE_AUTH_RSA_SIG : IKE_AUTH_PSK;
  s->fd = -1;
  s->ret_code = -1;
  s->id_body = s->id_body_stack;
  s->id_body_len = 8u;
  s->id_body_stack[0] = IKE_ID_IPV4_ADDR;

  /* Phase 1: initialize credentials, DRBG, and candidate peer addresses. */
  ike_cert_init(&s->cert_creds);
  mbedtls_dhm_init(&s->dhm);
  mbedtls_mpi_init(&s->P);
  mbedtls_mpi_init(&s->G);
  mbedtls_ecp_group_init(&s->ecp_grp);
  mbedtls_mpi_init(&s->ecdh_d);
  mbedtls_ecp_point_init(&s->ecdh_Q);
  mbedtls_ecp_point_init(&s->ecdh_Qp);
  mbedtls_mpi_init(&s->ecdh_z);
  s->ecdh_init = 1;

  if (s->is_cert) {
    tunnel_log("IKE begin server=%s auth=cert custom_ca=%d verify_server=%d", server, auth_cfg->has_custom_ca ? 1 : 0,
               auth_cfg->verify_server_cert ? 1 : 0);
    if (ike_cert_load(&s->cert_creds, auth_cfg->client_cert_pem, auth_cfg->client_key_pem, auth_cfg->ca_cert_pem,
                      auth_cfg->has_custom_ca) != IKE_CERT_OK) {
      ike_neg_cleanup(s, 0);
      return IKE_CONNECT_ERR_CERT_INVALID;
    }
  } else {
    tunnel_log("IKE begin server=%s auth=psk psk_len=%zu (PSK not logged)", server, strlen(s->psk));
  }

  mbedtls_entropy_init(&s->entropy);
  mbedtls_ctr_drbg_init(&s->ctr);
  s->rng_init = 1;
  const char *pers = "tunnel_forge_ike";
  if (mbedtls_ctr_drbg_seed(&s->ctr, mbedtls_entropy_func, &s->entropy, (const uint8_t *)pers, strlen(pers)) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: mbedtls_ctr_drbg_seed failed");
    ike_neg_cleanup(s, 0);
    return -1;
  }

  struct sockaddr_storage peers500[8];
  socklen_t peers500_len[8] = {0};
  size_t n_peers500 = 0u;
  if (resolve_udp_candidates(server, IKE_PORT, disable_ipv6, peers500, peers500_len, 8u, &n_peers500) != 0) {
    ike_neg_cleanup(s, 0);
    return -1;
  }
  s->in = (uint8_t *)malloc(IKE_MAX_MSG_BYTES);
  if (s->in == NULL) {
    ike_neg_cleanup(s, 0);
    return -1;
  }
  memcpy(&s->peer_active, &peers500[0], peers500_len[0]);
  s->peer_active_len = peers500_len[0];
  mbedtls_ctr_drbg_random(&s->ctr, s->ni, sizeof(s->ni));

  /* Phase 2: Main Mode 1..4 (proposal probe, DH key exchange, NAT-D, UDP/4500 float, P1 keys). */
  int mm2_len = ike_neg_probe_mm1(s, peers500, peers500_len, n_peers500);
  if (mm2_len < 28 || ike_neg_parse_mm2(s, mm2_len) != 0 || ike_neg_setup_dh(s) != 0 ||
      ike_neg_send_mm3_recv_mm4(s) != 0 || ike_neg_float_natt_4500(s) != 0 || ike_neg_derive_p1_keys(s) != 0) {
    goto fail;
  }
  /* Phase 3: Main Mode 5..6 (authenticate client and verify responder HASH_R or cert/SIG_R). */
  int mm6_len = ike_neg_send_mm5(s);
  if (mm6_len < 28 || ike_neg_verify_mm6(s, mm6_len) != 0)
    goto fail;

  /* Phase 4: Quick Mode 1..3 (propose NAT-OA + port 1701 on UDP 4500 with single-retry legacy QM1 fallback). */
  const int qm_has_natoa = s->use4500 ? 1 : 0;
  const uint16_t qm_primary_ci_port = (s->root == NULL && !s->v3_ip115) ? L2TP_PORT : 0u;
  const int qm_max_tries = (qm_has_natoa || qm_primary_ci_port != 0u) ? 2 : 1;
  int qm2_len = -1;
  for (int qm_try = 0; qm_try < qm_max_tries; qm_try++) {
    int include_nat_oa = (qm_try == 0) ? qm_has_natoa : 0;
    uint16_t id_ci_port = (qm_try == 0) ? qm_primary_ci_port : 0u;
    int can_retry_legacy = (qm_try + 1 < qm_max_tries) ? 1 : 0;
    int qm2_raw_len = ike_neg_send_qm1(s, qm_try, qm_max_tries, include_nat_oa, id_ci_port);
    if (qm2_raw_len == -2)
      continue;
    if (qm2_raw_len < 28)
      goto fail;
    qm2_len = ike_neg_recv_qm2(s, qm2_raw_len, can_retry_legacy);
    if (qm2_len == -2)
      continue;
    break;
  }
  if (qm2_len < 28 || ike_neg_parse_verify_qm2(s, qm2_len) != 0 || ike_neg_send_qm3(s) != 0)
    goto fail;

  /* Phase 5: install ESP keymat and bind root XFRM/stream transport when root is active. */
  if (ike_install_esp_keymat_alg(esp, s->p1_sha256, s->skeyid_d, s->hlen, s->spi_i, s->spi_r, s->ni_qm,
                                 sizeof(s->ni_qm), s->nr_qm, s->nr_qm_len, s->qm_selection.cipher,
                                 s->qm_selection.enc_key_len, s->ip_af, s->ip_us, s->ip_peer) != 0) {
    goto fail;
  }
  memcpy(&ike->peer, &s->peer_active, s->peer_active_len);
  ike->peer_len = s->peer_active_len;
  ike->esp_fd = s->fd;
  memcpy(ike->skeyid, s->skeyid, s->hlen);
  ike->skeyid_len = s->hlen;
  memcpy(ike->skeyid_d, s->skeyid_d, s->hlen);
  ike->skeyid_d_len = s->hlen;
  memcpy(ike->skeyid_a, s->skeyid_a, s->hlen);
  ike->skeyid_a_len = s->hlen;
  memcpy(ike->skeyid_e, s->skeyid_e, s->hlen);
  ike->skeyid_e_len = s->hlen;
  memcpy(ike->iv_phase1, s->p1_last_block, sizeof(ike->iv_phase1));
  ike->nat_t = s->use4500 ? 1 : 0;

  if (root != NULL) {
    int root_rc = ike_finalize_root_transport(root, s->ip_af, s->ip_us, s->ip_peer, s->port_us_be, s->spi_i, s->use4500,
                                              v3_ip115, disable_ipv6, ike, esp);
    if (root_rc != 0) {
      esp_keys_cleanup(esp);
      s->ret_code = root_rc;
      s->fd = -1;
      goto fail;
    }
  }

  tunnel_log("IKE+QM ok spi_i=%08x spi_r=%08x cipher=%s udp_encap=%d root=%d", (unsigned)s->spi_i, (unsigned)s->spi_r,
             esp->cipher == ESP_CIPHER_3DES_CBC ? "3DES-CBC" : "AES-128-CBC", esp->udp_encap,
             ike->root != NULL ? 1 : 0);
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE QM SA map: outbound_spi=%08x inbound_spi=%08x profile=%s",
                    (unsigned)esp->spi_i, (unsigned)esp->spi_r, esp->outbound_profile ? "alt-direction" : "primary");
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE QM keys: outer_af=%d ip_len=%zu (ESP inner UDP pseudo-hdr ready)",
                    s->ip_af, s->ip_len_us);
  ike_log_endpoint("IKE QM peer (NAT-T/ESP)", (struct sockaddr *)&ike->peer, ike->peer_len);
  ike_neg_cleanup(s, 0);
  return 0;

fail: {
  int rc = s->ret_code;
  ike_neg_cleanup(s, 1);
  tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE ipsec_negotiate failed rc=%d (scroll up for tunnel_engine)", rc);
  return rc;
}
}

/* --- Public entry: cleartext L2TP shortcut vs full IPsec negotiation --- */

int ikev1_connect_auth(const char *server, const ike_auth_config_t *auth_cfg, ike_session_t *ike, esp_keys_t *esp,
                       const l2tp_root_config_t *root_cfg, int disable_ipv6) {
  if (server == NULL || auth_cfg == NULL || ike == NULL || esp == NULL)
    return -1;
  int v3_ip115 = (root_cfg != NULL && root_cfg->use_root && root_cfg->v3_ip_encap) ? 1 : 0;

  if (auth_cfg->auth_mode == TUNNEL_IPSEC_AUTH_NONE) {
    if (v3_ip115) {
      tunnel_log("ikev1_connect: auth=none -> cleartext L2TPv3 over IP 115 (no IPsec)");
      return cleartext_l2tp_ip115(server, disable_ipv6, ike, esp, root_cfg);
    }
    tunnel_log("ikev1_connect: auth=none -> cleartext L2TP (no IPsec)");
    return cleartext_l2tp(server, disable_ipv6, ike, esp);
  }
  if (auth_cfg->auth_mode == TUNNEL_IPSEC_AUTH_PSK && (auth_cfg->psk == NULL || auth_cfg->psk[0] == '\0')) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ikev1_connect: PSK auth selected with empty PSK");
    return -1;
  }
  if (auth_cfg->auth_mode == TUNNEL_IPSEC_AUTH_CERT &&
      (auth_cfg->client_cert_pem == NULL || auth_cfg->client_cert_pem[0] == '\0' || auth_cfg->client_key_pem == NULL ||
       auth_cfg->client_key_pem[0] == '\0' || auth_cfg->ca_cert_pem == NULL || auth_cfg->ca_cert_pem[0] == '\0')) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ikev1_connect: cert auth selected with missing cert/key/CA");
    return IKE_CONNECT_ERR_CERT_INVALID;
  }

  if (root_cfg != NULL && root_cfg->use_root && root_cfg->helper_path[0] != '\0') {
    l2tp_root_t *root = (l2tp_root_t *)calloc(1u, sizeof(l2tp_root_t));
    if (root != NULL) {
      l2tp_root_init(root);
      int start_rc = l2tp_root_start(root, root_cfg->helper_path, 1, root_cfg->bind_iface, root_cfg->bind_iface_v6);
      if (start_rc == TUNNEL_EXIT_OK) {
        tunnel_log("ikev1_connect: trying root L2TP/IPsec backend (ip115=%d auth=%d)", v3_ip115, auth_cfg->auth_mode);
        int nrc = ipsec_negotiate_internal(server, auth_cfg, ike, esp, root, v3_ip115, disable_ipv6);
        if (nrc == 0)
          return 0;
        l2tp_root_stop(root);
        free(root);
        if (!v3_ip115 && nrc == IKE_ROOT_FALLBACK && !tunnel_should_stop()) {
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                            "L2TP root backend failed before tunnel setup; falling back to default userspace VPN");
          return ipsec_negotiate_internal(server, auth_cfg, ike, esp, NULL, 0, disable_ipv6);
        }
        if (nrc == IKE_CONNECT_ERR_IPV6_NATT_REQUIRED || nrc == IKE_CONNECT_ERR_CERT_VERIFY_FAILED ||
            nrc == IKE_CONNECT_ERR_CERT_INVALID) {
          return nrc;
        }
        return -1;
      }
      free(root);
      if (tunnel_should_stop())
        return -1;
      if (v3_ip115) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "L2TPv3 IP115 requires root helper (start rc=%d)", start_rc);
        return -1;
      }
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                        "L2TP root helper unavailable (rc=%d); falling back to default userspace VPN", start_rc);
    }
  }
  return ipsec_negotiate_internal(server, auth_cfg, ike, esp, NULL, 0, disable_ipv6);
}

void ikev1_send_delete(ike_session_t *ike, const esp_keys_t *esp) {
  if (ike == NULL || (ike->esp_fd < 0 && ike->root == NULL) || ike->peer_len == 0) {
    return;
  }
  const int use_sha256 = ike->p1_sha256 ? 1 : 0;
  const size_t hlen = ike_hash_len(use_sha256);
  if (ike->skeyid_a_len < hlen || ike->skeyid_e_len < hlen)
    return;

  uint32_t mid = 0u;
  if (getrandom(&mid, sizeof(mid), 0) != (ssize_t)sizeof(mid) || mid == 0u) {
    mid = 1u;
  }

  uint8_t del_body[64];
  size_t db = 0u;
  const int have_esp = (esp != NULL && esp->spi_r != 0u);
  if (have_esp) {
    del_body[db++] = IKE_PT_DELETE;
    del_body[db++] = 0u;
    util_write_be16(del_body + db, 16u);
    db += 2u;
    util_write_be32(del_body + db, 1u); /* DOI = IPSEC */
    db += 4u;
    del_body[db++] = 3u; /* Protocol = ESP */
    del_body[db++] = 4u; /* SPI size */
    util_write_be16(del_body + db, 1u);
    db += 2u;
    util_write_be32(del_body + db, esp->spi_r);
    db += 4u;
  }

  del_body[db++] = IKE_PT_NONE;
  del_body[db++] = 0u;
  util_write_be16(del_body + db, 28u);
  db += 2u;
  util_write_be32(del_body + db, 1u); /* DOI = IPSEC */
  db += 4u;
  del_body[db++] = 1u;  /* Protocol = ISAKMP */
  del_body[db++] = 16u; /* SPI size = cookies */
  util_write_be16(del_body + db, 1u);
  db += 2u;
  memcpy(del_body + db, ike->icookie, 8u);
  db += 8u;
  memcpy(del_body + db, ike->rcookie, 8u);
  db += 8u;

  uint8_t hash_in[4 + sizeof(del_body)];
  util_write_be32(hash_in, mid);
  memcpy(hash_in + 4u, del_body, db);
  uint8_t hash_del[32];
  if (ike_prf(use_sha256, ike->skeyid_a, hlen, hash_in, 4u + db, hash_del) != 0)
    return;

  uint8_t plain[36 + sizeof(del_body)];
  size_t pl = 0u;
  plain[pl++] = IKE_PT_DELETE;
  plain[pl++] = 0u;
  util_write_be16(plain + pl, (uint16_t)(4u + hlen));
  pl += 2u;
  memcpy(plain + pl, hash_del, hlen);
  pl += hlen;
  memcpy(plain + pl, del_body, db);
  pl += db;

  uint8_t ct[160];
  size_t ctl = 0u;
  int aes_bits = ike->p1_aes ? (ike->p1_aes_bits == 256 ? 256 : 128) : 0;
  if (aes_bits != 0) {
    uint8_t aeskey[32];
    uint8_t iv[16];
    size_t klen = (aes_bits == 256) ? 32u : 16u;
    int ok = (derive_p1_key(use_sha256, ike->skeyid_e, hlen, aeskey, klen) == 0);
    if (ok) {
      qm_first_iv_alg(use_sha256, ike->iv_phase1, 16u, mid, iv);
      ok = (isakmp_aes_encrypt(aeskey, aes_bits, iv, plain, pl, ct, sizeof(ct), &ctl) == 0);
    }
    mbedtls_platform_zeroize(aeskey, sizeof(aeskey));
    if (!ok)
      return;
  } else {
    uint8_t deskey[24];
    uint8_t iv8[8];
    int ok = (derive_p1_key(use_sha256, ike->skeyid_e, hlen, deskey, 24u) == 0);
    if (ok) {
      qm_first_iv_alg(use_sha256, ike->iv_phase1, 8u, mid, iv8);
      ok = (isakmp_3des_encrypt_cap(deskey, iv8, plain, pl, ct, sizeof(ct), &ctl) == 0);
    }
    mbedtls_platform_zeroize(deskey, sizeof(deskey));
    if (!ok)
      return;
  }

  uint8_t pkt[28 + sizeof(ct)];
  size_t o = 0u;
  memcpy(pkt + o, ike->icookie, 8u);
  o += 8u;
  memcpy(pkt + o, ike->rcookie, 8u);
  o += 8u;
  pkt[o++] = IKE_PT_HASH;
  pkt[o++] = 0x10u;
  pkt[o++] = IKE_EXCH_INFO;
  pkt[o++] = IKE_FLAG_ENC;
  util_write_be32(pkt + o, mid);
  o += 4u;
  util_write_be32(pkt + o, (uint32_t)(28u + ctl));
  o += 4u;
  memcpy(pkt + o, ct, ctl);
  o += ctl;

  int sent_ok = (ike->root != NULL) ? (l2tp_root_ike_send_async(ike->root, pkt, o, ike->nat_t) == 0)
                                    : (ike_send_qm3_payload(ike->esp_fd, NULL, (struct sockaddr *)&ike->peer,
                                                            ike->peer_len, pkt, o, ike->nat_t) == 0);
  if (sent_ok) {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE: sent Informational Delete (esp=%d spi_r=%08x)", have_esp,
                      esp != NULL ? (unsigned)esp->spi_r : 0u);
  } else {
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "IKE: Informational Delete send failed (root=%d nat_t=%d)",
                      ike->root != NULL ? 1 : 0, ike->nat_t);
  }
}
