/*
 * IKEv1 Main Mode (PSK) and Quick Mode for ESP-over-UDP (RFC 2408/2409, NAT-T RFC 3947/3948).
 * Uses mbedtls for DH (MODP2048), PRF, and phase-1 ciphers. Empty PSK selects cleartext L2TP only
 * (cleartext_l2tp); otherwise opens the shared UDP socket used for IKE and ESP.
 */
#include "ikev1.h"
#include "ikev1_internal.h"

#include "engine.h"
#include <mbedtls/constant_time.h>

#include <android/log.h>
#include <arpa/inet.h>
#include <errno.h>
#include <mbedtls/cipher.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/dhm.h>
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
#include <sys/time.h>
#include <unistd.h>

#define LOG_TAG "tunnel_engine"
#define IKE_ROOT_FALLBACK (-2)
#if defined(TUNNEL_FORGE_DEBUG_ESP_KEYMAT) && TUNNEL_FORGE_DEBUG_ESP_KEYMAT
static unsigned s_ike_keymap_log_once;
static unsigned s_ike_keymat_variants_log_once;
#endif

#ifndef TUNNEL_FORGE_KEYMAT_VARIANT
#define TUNNEL_FORGE_KEYMAT_VARIANT 1
#endif

// IKE DH group 14 (MODP2048): must match Phase 1 proposal and mbedtls_mpi_read_binary below.
#define IKE_DH_PUBKEY_BYTES 256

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

static const uint8_t k_vid_rfc3947[IKE_VID_RFC3947_LEN] = {0x4a, 0x13, 0x1c, 0x81, 0x07, 0x03, 0x58, 0x45,
                                                           0x5c, 0x57, 0x28, 0xf2, 0x0e, 0x95, 0x45, 0x2f};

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
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "IKE: setsockopt(IP_MTU_DISCOVER=DONT) errno=%d (%s)", err,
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
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "IKE: getsockname(%s) errno=%d (%s)", label, err, strerror(err));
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
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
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
  tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "L2TP without IPsec: plaintext UDP to server (IPsec skipped)");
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
  tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                    "L2TPv3 IP protocol 115 without IPsec: plaintext raw IP/115 via root helper");
  return 0;
}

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

static int ike_recv_only(int fd, l2tp_root_t *root, uint8_t *in, size_t in_cap, int timeout_ms, int prefix4500) {
  if (root == NULL && fd < 0)
    return -1;
  int waited = 0;
  struct pollfd pfd = {.fd = fd, .events = POLLIN};
  while (waited < timeout_ms) {
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ike_recv_only: canceled while waiting");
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
        return -1;
      }
      n = (ssize_t)rn;
    } else {
      int pr = poll(&pfd, 1, slice);
      waited += slice;
      if (pr < 0) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_recv_only: poll errno=%d", errno);
        return -1;
      }
      if (pr == 0)
        continue;
      n = recv(fd, in, in_cap, 0);
      if (n <= 0) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_recv_only: recv ret=%zd errno=%d", n, errno);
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
    return (int)n;
  }
  tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_recv_only: no datagram within %d ms", timeout_ms);
  return -1;
}

static long long ike_now_ms(void) {
  struct timeval now;
  gettimeofday(&now, NULL);
  return ((long long)now.tv_sec * 1000ll) + ((long long)now.tv_usec / 1000ll);
}

static int ike_send_recv_ex(int fd, l2tp_root_t *root, const struct sockaddr *peer, socklen_t peer_len,
                            const uint8_t *out, size_t out_len, uint8_t *in, size_t in_cap, int timeout_ms,
                            int prefix4500, int *out_errno) {
  if (out_errno != NULL)
    *out_errno = 0;
  if (root == NULL && fd < 0) {
    if (out_errno != NULL)
      *out_errno = EBADF;
    return -1;
  }
  uint8_t wr[4096];
  const uint8_t *sendptr = out;
  size_t sendlen = out_len;
  /* On UDP port 4500, the zero marker distinguishes IKE from ESP. */
  if (prefix4500) {
    if (out_len + 4 > sizeof(wr)) {
      if (out_errno != NULL)
        *out_errno = EMSGSIZE;
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_recv: packet too large for NAT-T wrapper");
      return -1;
    }
    memset(wr, 0, 4);
    memcpy(wr + 4, out, out_len);
    sendptr = wr;
    sendlen = out_len + 4;
  }

  static const int retry_ms[] = {2000, 4000, 5000, 5000};
  int attempts = (timeout_ms >= 16000) ? 4 : (timeout_ms >= 10000) ? 3 : (timeout_ms >= 4000) ? 2 : 1;
  int remaining = timeout_ms;
  int elapsed_total = 0;

  /* Retry loop: re-send request each attempt until reply or timeout budget is exhausted. */
  for (int attempt = 0; attempt < attempts && remaining > 0; attempt++) {
    if (tunnel_should_stop()) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ike_send_recv: canceled before send");
      return -1;
    }
    if (root != NULL) {
      int send_err = 0;
      if (l2tp_root_udp_send(root, sendptr, sendlen, &send_err) != 0) {
        if (out_errno != NULL)
          *out_errno = send_err;
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_recv(root): send failed errno=%d (%s) nat_t=%d",
                          send_err, strerror(send_err), prefix4500);
        return -1;
      }
    } else {
      ssize_t ns = sendto(fd, sendptr, sendlen, 0, peer, peer_len);
      if (ns != (ssize_t)sendlen) {
        int err = errno;
        if (out_errno != NULL)
          *out_errno = err;
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_recv: sendto ret=%zd want=%zu errno=%d (%s) nat_t=%d",
                          ns, sendlen, err, strerror(err), prefix4500);
        return -1;
      }
    }
    int wait = (attempt < 4) ? retry_ms[attempt] : 5000;
    if (wait > remaining)
      wait = remaining;
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "ike_send_recv: attempt %d/%d wait=%d ms remaining=%d ms",
                      attempt + 1, attempts, wait, remaining);

    ssize_t n = -1;
    if (root != NULL) {
      int recv_err = 0;
      /* Charge the actual helper wait to the retry budget, including IPC time. */
      long long t0 = ike_now_ms();
      int rn = l2tp_root_udp_recv(root, in, in_cap, wait, 0, &recv_err);
      int spent = (int)(ike_now_ms() - t0);
      if (spent < 0)
        spent = 0;
      elapsed_total += spent;
      remaining -= spent;
      if (rn < 0) {
        if (tunnel_should_stop()) {
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ike_send_recv(root): canceled while waiting for reply");
          return -1;
        }
        if (recv_err == ETIMEDOUT || recv_err == EAGAIN || recv_err == EWOULDBLOCK) {
          tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "ike_send_recv(root): no reply after %d ms (attempt %d)", spent,
                            attempt + 1);
          continue;
        }
        if (out_errno != NULL)
          *out_errno = recv_err;
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_recv(root): recv failed errno=%d (%s) nat_t=%d",
                          recv_err, strerror(recv_err), prefix4500);
        return -1;
      }
      n = (ssize_t)rn;
    } else {
      /* Poll in small slices so stop requests are honored promptly. */
      int waited = 0;
      int pr = 0;
      struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
      while (waited < wait) {
        if (tunnel_should_stop()) {
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "ike_send_recv: canceled while waiting for reply");
          return -1;
        }
        int slice = wait - waited;
        if (slice > 200)
          slice = 200;
        pr = poll(&pfd, 1, slice);
        waited += slice;
        elapsed_total += slice;
        if (pr != 0)
          break;
      }
      remaining -= waited;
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
                          waited, attempt + 1, (unsigned)pfd.revents);
        continue;
      }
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
      n = recv(fd, in, in_cap, 0);
      if (n <= 0) {
        int err = (n < 0) ? errno : ECONNRESET;
        if (out_errno != NULL)
          *out_errno = err;
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_recv: recv ret=%zd errno=%d (%s) revents=0x%x nat_t=%d",
                          n, err, strerror(err), (unsigned)pfd.revents, prefix4500);
        return -1;
      }
    }
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                      "ike_send_recv: got UDP reply %zd bytes nat_t=%d (attempt %d, elapsed~%d ms)", n, prefix4500,
                      attempt + 1, elapsed_total);
    /* NAT-T receive path: strip RFC 3948 non-ESP marker before higher-layer parsing. */
    if (prefix4500 && n >= 4 && util_read_be32(in) == 0u) {
      memmove(in, in + 4, (size_t)n - 4);
      n -= 4;
    }
    return (int)n;
  }
  if (out_errno != NULL && *out_errno == 0)
    *out_errno = ETIMEDOUT;
  tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "ike_send_recv: all %d attempts failed (elapsed~%d ms / budget %d ms)",
                    attempts, elapsed_total, timeout_ms);
  return -1;
}

static int ike_send_recv(int fd, l2tp_root_t *root, const struct sockaddr *peer, socklen_t peer_len, const uint8_t *out,
                         size_t out_len, uint8_t *in, size_t in_cap, int timeout_ms, int prefix4500) {
  return ike_send_recv_ex(fd, root, peer, peer_len, out, out_len, in, in_cap, timeout_ms, prefix4500, NULL);
}

static int isakmp_3des_decrypt(const uint8_t key24[24], const uint8_t iv_in[8], const uint8_t *ct, size_t ct_len,
                               uint8_t *plain, size_t plain_cap, size_t *plain_len, uint8_t iv_out[8]);
static int isakmp_aes128_decrypt(const uint8_t key16[16], const uint8_t iv_in[16], const uint8_t *ct, size_t ct_len,
                                 uint8_t *plain, size_t plain_cap, size_t *plain_len, uint8_t iv_out[16]);
static void qm_first_iv_sha1(const uint8_t p1_last_block[8], uint32_t msg_id, uint8_t iv8[8]);
static void qm_first_iv_aes(const uint8_t p1_last[16], uint32_t mid, uint8_t iv[16]);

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
  if (p1_aes) {
    if (isakmp_aes128_decrypt(aeskey, qm1_tail, in + 28, enc_len, dec, sizeof(dec), &dec_len, iv_out) != 0)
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
static int ike_parse_qm4_notify(int p1_aes, const uint8_t *aeskey, const uint8_t *deskey, const uint8_t *skeyid_a,
                                size_t skeyid_a_len, const uint8_t *p1_last_block, const uint8_t *qm3_iv_out,
                                const uint8_t *pkt, int pkt_len, uint32_t qm_mid, uint16_t *notify_type_out) {
  if (pkt == NULL || pkt_len < 28 || notify_type_out == NULL)
    return 0;
  if (pkt[17] != 0x10 || pkt[18] != IKE_EXCH_QUICK || (pkt[19] & IKE_FLAG_ENC) == 0)
    return 0;
  if (util_read_be32(pkt + 20) != qm_mid || util_read_be32(pkt + 24) != (uint32_t)pkt_len)
    return 0;
  if (pkt[16] != IKE_PT_HASH || skeyid_a == NULL || skeyid_a_len != 20u)
    return 0;
  size_t enc_len = (size_t)pkt_len - 28u;
  size_t blk_sz = p1_aes ? 16u : 8u;
  if (enc_len < blk_sz || enc_len > 512u || (enc_len % blk_sz) != 0u)
    return 0;
  if (p1_aes ? (aeskey == NULL) : (deskey == NULL))
    return 0;

  uint8_t derived_iv[16];
  if (p1_last_block != NULL) {
    if (p1_aes) {
      qm_first_iv_aes(p1_last_block, qm_mid, derived_iv);
    } else {
      uint8_t iv8[8];
      qm_first_iv_sha1(p1_last_block, qm_mid, iv8);
      memcpy(derived_iv, iv8, 8u);
      memset(derived_iv + 8u, 0, 8u);
    }
  }

  const uint8_t *iv_cands[2] = {qm3_iv_out, p1_last_block != NULL ? derived_iv : NULL};
  for (size_t c = 0u; c < 2u; c++) {
    if (iv_cands[c] == NULL)
      continue;
    uint8_t dec[512];
    size_t dec_len = 0u;
    uint8_t iv_out[16];
    int dec_rc = p1_aes ? isakmp_aes128_decrypt(aeskey, iv_cands[c], pkt + 28, enc_len, dec, sizeof(dec), &dec_len,
                                                iv_out)
                        : isakmp_3des_decrypt(deskey, iv_cands[c], pkt + 28, enc_len, dec, sizeof(dec), &dec_len,
                                              iv_out);
    if (dec_rc != 0 || dec_len < 24u || util_read_be16(dec + 2u) != 24u)
      continue;

    size_t walk = 24u;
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
    if (!valid_chain || np != IKE_PT_NONE || walk <= 24u || !found_notify)
      continue;

    size_t after_hash_len = walk - 24u;
    uint8_t hash_in[4u + 512u];
    util_write_be32(hash_in, qm_mid);
    memcpy(hash_in + 4u, dec + 24u, after_hash_len);
    uint8_t expected_hash[20];
    if (prf_hmac_sha1(skeyid_a, skeyid_a_len, hash_in, 4u + after_hash_len, expected_hash) != 0)
      return 0;
    if (mbedtls_ct_memcmp(expected_hash, dec + 4u, 20u) == 0) {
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
                                    uint32_t qm_mid, int p1_aes, const uint8_t *aeskey, const uint8_t *deskey,
                                    const uint8_t *qm1_tail, const uint8_t *skeyid_a, size_t skeyid_a_len,
                                    const uint8_t *p1_last_block, const uint8_t *qm3_iv_out) {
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
      if (ike_parse_qm4_notify(p1_aes, aeskey, deskey, skeyid_a, skeyid_a_len, p1_last_block, qm3_iv_out, p, (int)nl,
                               qm_mid, &qm4_notify)) {
        if (qm4_notify >= 16384u) {
          tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                            "Quick Mode msg4: received status NOTIFY type=%u (0x%04x); Quick Mode complete (%lld ms)",
                            (unsigned)qm4_notify, (unsigned)qm4_notify, ike_now_ms() - start_ms);
          return 0;
        }
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                          "Quick Mode msg4: peer sent error NOTIFY type=%u (0x%04x)", (unsigned)qm4_notify,
                          (unsigned)qm4_notify);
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

static void natd_hash_ip(const uint8_t cky_i[8], const uint8_t cky_r[8], const uint8_t *ip, size_t ip_len,
                         uint16_t port_be, uint8_t out[20]) {
  uint8_t in[8 + 8 + 16 + 2];
  size_t off = 0u;
  memcpy(in + off, cky_i, 8u);
  off += 8u;
  memcpy(in + off, cky_r, 8u);
  off += 8u;
  memcpy(in + off, ip, ip_len);
  off += ip_len;
  util_write_be16(in + off, port_be);
  off += 2u;
  mbedtls_sha1_ret(in, off, out);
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
  uint8_t natd[4][20];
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
      if (blen >= 20 && o->natd_count < 4)
        memcpy(o->natd[o->natd_count++], body, 20);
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

static int derive_3des_key(const uint8_t skeyid_e[20], uint8_t key24[24]) {
  uint8_t k1[20], k2[20];
  uint8_t z = 0;
  if (prf_hmac_sha1(skeyid_e, 20, &z, 1, k1) != 0)
    return -1;
  if (prf_hmac_sha1(skeyid_e, 20, k1, sizeof(k1), k2) != 0)
    return -1;
  /* RFC 2409 Appendix B expands SKEYID_e as K1 || K2 || ... and
   * truncates the stream to the cipher key length.  SHA-1 produces
   * 20-byte blocks, so a 3DES-192 key is all of K1 plus four bytes of K2. */
  memcpy(key24, k1, sizeof(k1));
  memcpy(key24 + sizeof(k1), k2, 24 - sizeof(k1));
  return 0;
}

static void phase1_iv_sha1(const uint8_t *gxi, size_t gxi_len, const uint8_t *gxr, size_t gxr_len, uint8_t iv8[8]) {
  mbedtls_sha1_context sha;
  mbedtls_sha1_init(&sha);
  mbedtls_sha1_starts_ret(&sha);
  mbedtls_sha1_update_ret(&sha, gxi, gxi_len);
  mbedtls_sha1_update_ret(&sha, gxr, gxr_len);
  uint8_t h[20];
  mbedtls_sha1_finish_ret(&sha, h);
  mbedtls_sha1_free(&sha);
  memcpy(iv8, h, 8);
}

static void qm_first_iv_sha1(const uint8_t p1_last_block[8], uint32_t msg_id, uint8_t iv8[8]) {
  uint8_t in[12];
  memcpy(in, p1_last_block, 8);
  util_write_be32(in + 8, msg_id);
  mbedtls_sha1_context sha;
  mbedtls_sha1_init(&sha);
  mbedtls_sha1_starts_ret(&sha);
  mbedtls_sha1_update_ret(&sha, in, sizeof(in));
  uint8_t h[20];
  mbedtls_sha1_finish_ret(&sha, h);
  mbedtls_sha1_free(&sha);
  memcpy(iv8, h, 8);
}

static int isakmp_3des_encrypt(const uint8_t key24[24], uint8_t iv_io[8], const uint8_t *plain, size_t plain_len,
                               uint8_t *out, size_t *out_len) {
  size_t pad = 8 - (plain_len % 8); // pad is always in [1..8]
  uint8_t buf[512];
  if (plain_len > sizeof(buf) - pad)
    return -1;
  memcpy(buf, plain, plain_len);
  memset(buf + plain_len, 0, pad);
  size_t tot = plain_len + pad;

  mbedtls_cipher_context_t ciph;
  mbedtls_cipher_init(&ciph);
  const mbedtls_cipher_info_t *info = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_EDE3_CBC);
  if (info == NULL || mbedtls_cipher_setup(&ciph, info) != 0 ||
      mbedtls_cipher_setkey(&ciph, key24, 192, MBEDTLS_ENCRYPT) != 0 ||
      mbedtls_cipher_set_padding_mode(&ciph, MBEDTLS_PADDING_NONE) != 0) {
    mbedtls_cipher_free(&ciph);
    return -1;
  }
  size_t olen = 0;
  if (mbedtls_cipher_crypt(&ciph, iv_io, 8, buf, tot, out, &olen) != 0) {
    mbedtls_cipher_free(&ciph);
    return -1;
  }
  mbedtls_cipher_free(&ciph);
  memcpy(iv_io, out + olen - 8, 8);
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

static int derive_aes128_key(const uint8_t skeyid_e[20], uint8_t key16[16]) {
  // RFC 2409 sec 5.2: when SKEYID_e (20 bytes) >= key length (16), Ka = first 16 bytes.
  memcpy(key16, skeyid_e, 16);
  return 0;
}

static void phase1_iv_aes128(const uint8_t *gxi, size_t gxil, const uint8_t *gxr, size_t gxrl, uint8_t iv[16]) {
  uint8_t tmp[512];
  if (gxil + gxrl > sizeof(tmp)) {
    memset(iv, 0, 16);
    return;
  }
  memcpy(tmp, gxi, gxil);
  memcpy(tmp + gxil, gxr, gxrl);
  // RFC 2409 sec 5: IV = hash(g^xi | g^xr) using the negotiated hash (SHA-1).
  uint8_t h[20];
  mbedtls_sha1_context sha;
  mbedtls_sha1_init(&sha);
  mbedtls_sha1_starts_ret(&sha);
  mbedtls_sha1_update_ret(&sha, tmp, gxil + gxrl);
  mbedtls_sha1_finish_ret(&sha, h);
  mbedtls_sha1_free(&sha);
  memcpy(iv, h, 16);
}

static void qm_first_iv_aes(const uint8_t p1_last[16], uint32_t mid, uint8_t iv[16]) {
  uint8_t inb[20];
  memcpy(inb, p1_last, 16);
  util_write_be32(inb + 16, mid);
  // RFC 2409 sec 5.3: QM IV = hash(last_p1_msg | MsgID) using negotiated hash (SHA-1).
  uint8_t h[20];
  mbedtls_sha1_context sha;
  mbedtls_sha1_init(&sha);
  mbedtls_sha1_starts_ret(&sha);
  mbedtls_sha1_update_ret(&sha, inb, 20);
  mbedtls_sha1_finish_ret(&sha, h);
  mbedtls_sha1_free(&sha);
  memcpy(iv, h, 16);
}

/* Parse an encrypted Informational exchange after MM5 and detect INVALID_HASH_INFORMATION.
 * Returns: 1 = invalid-hash notify seen, 0 = informational without that notify, -1 = decrypt/parse failure. */
static int info_has_invalid_hash_notify(const uint8_t *pkt, int pkt_len, int p1_aes, const uint8_t *aeskey16,
                                        const uint8_t *deskey24, const uint8_t msg5_last_block[16]) {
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

  if (p1_aes) {
    uint8_t iv[16];
    if (mid == 0) {
      memcpy(iv, msg5_last_block, 16);
    } else {
      qm_first_iv_aes(msg5_last_block, mid, iv);
    }
    dec_ok = (isakmp_aes128_decrypt(aeskey16, iv, pkt + 28, enc_len, plain, sizeof(plain), &plain_len, iv_out) == 0);
  } else {
    uint8_t iv8[8];
    if (mid == 0) {
      memcpy(iv8, msg5_last_block, 8);
    } else {
      qm_first_iv_sha1(msg5_last_block, mid, iv8);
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
      if (ntype == IKE_N_INVALID_HASH_INFORMATION)
        return 1;
    }
    np = plain[walk];
    walk += pl;
    if (np == IKE_PT_NONE)
      break;
  }
  return 0;
}

static int isakmp_aes128_encrypt(const uint8_t key16[16], uint8_t iv_io[16], const uint8_t *plain, size_t plain_len,
                                 uint8_t *out, size_t *out_len) {
  size_t pad = 16 - (plain_len % 16); // pad is always in [1..16]
  uint8_t buf[512];
  if (plain_len > sizeof(buf) - pad)
    return -1;
  memcpy(buf, plain, plain_len);
  memset(buf + plain_len, 0, pad);
  size_t tot = plain_len + pad;
  mbedtls_cipher_context_t ciph;
  mbedtls_cipher_init(&ciph);
  const mbedtls_cipher_info_t *info = mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_AES, 128, MBEDTLS_MODE_CBC);
  if (info == NULL || mbedtls_cipher_setup(&ciph, info) != 0 ||
      mbedtls_cipher_setkey(&ciph, key16, 128, MBEDTLS_ENCRYPT) != 0 ||
      mbedtls_cipher_set_padding_mode(&ciph, MBEDTLS_PADDING_NONE) != 0) {
    mbedtls_cipher_free(&ciph);
    return -1;
  }
  uint8_t ivc[16];
  memcpy(ivc, iv_io, 16);
  size_t olen = 0;
  if (mbedtls_cipher_crypt(&ciph, ivc, 16, buf, tot, out, &olen) != 0) {
    mbedtls_cipher_free(&ciph);
    return -1;
  }
  mbedtls_cipher_free(&ciph);
  memcpy(iv_io, out + olen - 16, 16);
  *out_len = olen;
  return 0;
}

static int isakmp_aes128_decrypt(const uint8_t key16[16], const uint8_t iv_in[16], const uint8_t *ct, size_t ct_len,
                                 uint8_t *plain, size_t plain_cap, size_t *plain_len, uint8_t iv_out[16]) {
  if (ct == NULL || plain == NULL || plain_len == NULL || ct_len == 0u || ct_len > plain_cap || (ct_len % 16u) != 0u)
    return -1;
  uint8_t iv[16];
  memcpy(iv, iv_in, 16);
  mbedtls_cipher_context_t ciph;
  mbedtls_cipher_init(&ciph);
  const mbedtls_cipher_info_t *info = mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_AES, 128, MBEDTLS_MODE_CBC);
  if (info == NULL || mbedtls_cipher_setup(&ciph, info) != 0 ||
      mbedtls_cipher_setkey(&ciph, key16, 128, MBEDTLS_DECRYPT) != 0 ||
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

static size_t build_p1_sa(uint8_t *b, size_t cap, int include_lifetimes) {
  /* Group 0x000e = MODP2048 (RFC 3526), required by default Libreswan l2tp-psk (modp2048). */
  static const uint8_t attrs_aes[] = {0x80, 0x01, 0x00, 0x07, 0x80, 0x0e, 0x00, 0x80, 0x80, 0x02,
                                      0x00, 0x02, 0x80, 0x03, 0x00, 0x01, 0x80, 0x04, 0x00, 0x0e};
  static const uint8_t attrs_3des[] = {0x80, 0x01, 0x00, 0x05, 0x80, 0x02, 0x00, 0x02,
                                       0x80, 0x03, 0x00, 0x01, 0x80, 0x04, 0x00, 0x0e};
  /* Optional Phase-1 lifetime attributes (TV LIFE_TYPE=1 Seconds + TLV LIFE_DURATION=28800s). */
  static const uint8_t attrs_life[] = {0x80, 0x0b, 0x00, 0x01, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x00, 0x70, 0x80};
  const size_t life_len = include_lifetimes ? sizeof(attrs_life) : 0u;
  const size_t need = 8u + 8u + 2u * ((8u + sizeof(attrs_aes) + life_len) + (8u + sizeof(attrs_3des) + life_len));
  if (b == NULL || cap < need)
    return 0u;

  size_t o = 0u;
  util_write_be32(b + o, 1u);
  o += 4u;
  util_write_be32(b + o, 1u);
  o += 4u;

  /*
   * One ISAKMP Proposal with four Transform payloads (AES/3DES x MODP2048/MODP1024). Libreswan 5.x rejects
   * two chained Proposal payloads inside the SA ("Proposal must be alone in Oakley SA").
   */
  size_t prop0 = o;
  b[o++] = IKE_PT_NONE;
  b[o++] = 0u;
  size_t prop_len_m = o;
  o += 2u;
  b[o++] = 1u;
  b[o++] = 1u;
  b[o++] = 0u;
  b[o++] = 4u;

  for (unsigned i = 0u; i < 4u; i++) {
    const int is_3des = (i % 2u) == 1u;
    const uint8_t dh_group = (i < 2u) ? 0x0eu : 0x02u;
    const uint8_t *attrs = is_3des ? attrs_3des : attrs_aes;
    const size_t attr_len = is_3des ? sizeof(attrs_3des) : sizeof(attrs_aes);
    const size_t t_start = o;
    b[o++] = (i == 3u) ? IKE_PT_NONE : IKE_PT_T;
    b[o++] = 0u;
    size_t t_len_m = o;
    o += 2u;
    b[o++] = (uint8_t)(i + 1u);
    b[o++] = 1u;
    b[o++] = 0u;
    b[o++] = 0u;
    memcpy(b + o, attrs, attr_len);
    b[o + attr_len - 1u] = dh_group;
    o += attr_len;
    if (include_lifetimes) {
      memcpy(b + o, attrs_life, sizeof(attrs_life));
      o += sizeof(attrs_life);
    }
    util_write_be16(b + t_len_m, (uint16_t)(o - t_start));
  }
  util_write_be16(b + prop_len_m, (uint16_t)(o - prop0));
  return o;
}

static size_t ike_build_mm1_packet(uint8_t *pkt, size_t pkt_cap, const uint8_t icookie[8], const uint8_t *sa_inner,
                                   size_t sa_len, ike_mm1_profile_t profile) {
  static const uint8_t k_vid_natt_draft02_nl[16] = {0x90, 0xcb, 0x80, 0x91, 0x3e, 0xbb, 0x69, 0x6e,
                                                    0x08, 0x63, 0x81, 0xb5, 0xec, 0x42, 0x7b, 0x1f};
  static const uint8_t k_vid_natt_draft02[16] = {0xcd, 0x60, 0x46, 0x43, 0x35, 0xdf, 0x21, 0xf8,
                                                 0x7c, 0xfd, 0xb2, 0xfc, 0x68, 0xb6, 0xa4, 0x48};
  static const uint8_t k_vid_natt_draft03[16] = {0x7d, 0x94, 0x19, 0xa6, 0x53, 0x10, 0xca, 0x6f,
                                                 0x2c, 0x17, 0x9d, 0x92, 0x15, 0x52, 0x9d, 0x56};
  static const uint8_t k_vid_dpd[16] = {0xaf, 0xca, 0xd7, 0x13, 0x68, 0xa1, 0xf1, 0xc9,
                                        0x6b, 0x86, 0x96, 0xfc, 0x77, 0x57, 0x01, 0x00};
  const uint8_t *compat_vids[] = {k_vid_rfc3947, k_vid_natt_draft02_nl, k_vid_natt_draft02, k_vid_natt_draft03,
                                  k_vid_dpd};
  const size_t vid_count = (profile == IKE_MM1_COMPAT) ? (sizeof(compat_vids) / sizeof(compat_vids[0])) : 1u;
  const size_t total = 28u + 4u + sa_len + vid_count * (4u + IKE_VID_RFC3947_LEN);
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
    const uint8_t *vid = (profile == IKE_MM1_COMPAT) ? compat_vids[i] : k_vid_rfc3947;
    pkt[o++] = (i + 1u < vid_count) ? IKE_PT_VID : IKE_PT_NONE;
    pkt[o++] = 0u;
    util_write_be16(pkt + o, (uint16_t)(4u + IKE_VID_RFC3947_LEN));
    o += 2u;
    memcpy(pkt + o, vid, IKE_VID_RFC3947_LEN);
    o += IKE_VID_RFC3947_LEN;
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

static int nat_need_4500(const am2_t *a, const uint8_t h_us[20], const uint8_t h_peer[20]) {
  if (a->natd_count == 0)
    return 0;
  int su = 0, sp = 0;
  for (int i = 0; i < a->natd_count; i++) {
    if (memcmp(a->natd[i], h_us, 20) == 0)
      su = 1;
    if (memcmp(a->natd[i], h_peer, 20) == 0)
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

/* Parse MM2 ISAKMP SA payload and extract Phase 1 cipher, DH group, and raw SA body. */
static int extract_mm2_p1_selection(const uint8_t *in, size_t inlen, uint8_t *sa2_body, size_t sa2_cap,
                                    size_t *sa2_body_len, int *p1_aes, unsigned *dh_group) {
  if (in == NULL || sa2_body == NULL || sa2_body_len == NULL || p1_aes == NULL || dh_group == NULL || inlen < 28)
    return -1;
  *sa2_body_len = 0;
  *p1_aes = 0;
  *dh_group = 0;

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
      for (size_t off = 8; off < tl;) {
        if (tl - off < 4)
          return -1;
        unsigned type = util_read_be16(tr + off), val = util_read_be16(tr + off + 2);
        if (!(type & 0x8000u)) {
          if (val > tl - off - 4)
            return -1;
          off += 4 + val;
          continue;
        }
        switch (type & 0x7fffu) {
        case 1:
          cipher = val;
          break;
        case 2:
          hash = val;
          break;
        case 3:
          auth = val;
          break;
        case 4:
          group = val;
          break;
        case 14:
          bits = val;
          break;
        }
        off += 4;
      }
      if ((cipher != 7 && cipher != 5) || hash != 2 || auth != 1 || (group != 14 && group != 2) ||
          (cipher == 7 && bits != 128))
        return -1;
      *p1_aes = cipher == 7;
      *dh_group = group;
    }
    np = mp[0];
    mp += pl;
    left -= pl;
  }
  return *dh_group ? 0 : -1;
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
static int keymat_expand_ikev1(const uint8_t *skd, size_t skd_len, const uint8_t *seed, size_t seed_len, uint8_t *out,
                               size_t need) {
  size_t off = 0;
  uint8_t block[20];
  uint8_t prev[20];
  int have_prev = 0;
  while (off < need) {
    uint8_t inb[128];
    if (seed_len > sizeof(inb) || 20 + seed_len > sizeof(inb))
      return -1;
    size_t ix = 0;
    if (have_prev) {
      memcpy(inb, prev, 20);
      ix = 20;
    }
    have_prev = 1;
    memcpy(inb + ix, seed, seed_len);
    ix += seed_len;
    if (prf_hmac_sha1(skd, skd_len, inb, ix, block) != 0)
      return -1;
    memcpy(prev, block, sizeof(block));
    size_t take = 20;
    if (off + take > need)
      take = need - off;
    memcpy(out + off, block, take);
    off += take;
  }
  return 0;
}

static int ike_install_esp_keymat(esp_keys_t *esp, const uint8_t *skeyid_d, size_t skeyid_d_len, uint32_t spi_i,
                                  uint32_t spi_r, const uint8_t *ni_qm, size_t ni_qm_len, const uint8_t *nr_qm,
                                  size_t nr_qm_len, uint8_t cipher, size_t esp_enc_key_len, int ip_af,
                                  const uint8_t ip_us[16], const uint8_t ip_peer[16]) {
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
    if (keymat_expand_ikev1(skeyid_d, skeyid_d_len, seed_r, sl_r, keymat_a_r, esp_keymat_len) != 0 ||
        keymat_expand_ikev1(skeyid_d, skeyid_d_len, seed_i, sl_i, keymat_a_i, esp_keymat_len) != 0) {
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
    if (keymat_expand_ikev1(skeyid_d, skeyid_d_len, seed, sl, stream, esp_keymat_len * 2u) != 0) {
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
    if (keymat_expand_ikev1(skeyid_d, skeyid_d_len, seed, sl, stream, esp_keymat_len * 2u) != 0) {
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
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                        "L2TPv3 IP115 Kernel XFRM unavailable (encap=%d xfrm=%d stream=%d); trying Tier 2 fallback",
                        encap_err, xfrm_err, stream_err);
    } else {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "L2TPv3 IP115 SOCK_RAW(115) failed errno=%d; trying Tier 2 fallback",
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
          tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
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
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "L2TP root Tier 2a raw ESP failed errno=%d", tier2_err);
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
  tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "L2TP root Tier 2b UDP 4500 stream failed errno=%d", tier2_err);
  return IKE_ROOT_FALLBACK;
}

/**
 * Serialize Quick Mode msg1 plaintext (HASH(1) | SA | Ni | IDci | IDcr [| NAT-OAi | NAT-OAr])
 * and compute RFC 2409 / RFC 3947 HASH(1) directly over the assembled post-HASH payloads.
 */
static int ike_build_qm1_plaintext(const uint8_t *skeyid_a, size_t skeyid_a_len, uint32_t qm_mid,
                                   const uint8_t *esp_sa, size_t esp_sa_len, const uint8_t *ni_qm,
                                   size_t ni_qm_len, int ip_af, const uint8_t *ip_us, size_t ip_len_us,
                                   const uint8_t *ip_peer, size_t ip_len_peer, uint8_t id_proto, uint16_t id_ci_port,
                                   uint16_t id_cr_port, int include_nat_oa, uint8_t *out, size_t out_cap,
                                   size_t *out_len) {
  if (skeyid_a == NULL || skeyid_a_len != 20u || esp_sa == NULL || esp_sa_len == 0u || ni_qm == NULL ||
      ni_qm_len == 0u || ip_us == NULL || ip_peer == NULL || out == NULL || out_len == NULL)
    return -1;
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

  size_t hash_plen = 24u;
  size_t sa_plen = 4u + esp_sa_len;
  size_t ni_plen = 4u + ni_qm_len;
  size_t id_plen = 8u + addr_len;
  size_t natoa_plen = include_nat_oa ? (8u + addr_len) : 0u;
  size_t total_len = hash_plen + sa_plen + ni_plen + 2u * id_plen + 2u * natoa_plen;
  size_t after_hash_len = total_len - hash_plen;
  if (total_len > out_cap || after_hash_len > 512u)
    return -1;

  size_t pq = 0u;
  out[pq++] = IKE_PT_SA;
  out[pq++] = 0u;
  util_write_be16(out + pq, (uint16_t)hash_plen);
  pq += 2u;
  memset(out + pq, 0, 20u);
  pq += 20u;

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

  uint8_t hash_in[4u + 512u];
  util_write_be32(hash_in, qm_mid);
  memcpy(hash_in + 4u, out + 24u, after_hash_len);
  if (prf_hmac_sha1(skeyid_a, skeyid_a_len, hash_in, 4u + after_hash_len, out + 4u) != 0)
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
      int matches_us = (id_type == expected_id_type && addr_len == ip_len_us && memcmp(bd + 4u, ip_us, addr_len) == 0)
                           ? 1
                           : 0;
      int matches_peer =
          (id_type == expected_id_type && addr_len == ip_len_peer && memcmp(bd + 4u, ip_peer, addr_len) == 0) ? 1 : 0;
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                        "Quick Mode msg2 ID[%d]: type=%u proto=%u port=%u addr_len=%zu matches_us=%d matches_peer=%d",
                        id_idx, (unsigned)id_type, (unsigned)proto, (unsigned)port, addr_len, matches_us, matches_peer);
      id_idx++;
    } else if (cur == IKE_PT_NAT_OA && bl >= 4u) {
      uint8_t id_type = bd[0];
      size_t addr_len = bl - 4u;
      int matches_us = (id_type == expected_id_type && addr_len == ip_len_us && memcmp(bd + 4u, ip_us, addr_len) == 0)
                           ? 1
                           : 0;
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

/**
 * Perform IKEv1 Main Mode + Quick Mode to derive ESP transport keys and connected socket state.
 *
 * High-level phases:
 * 1) Resolve peer endpoint and initialize RNG/DH state.
 * 2) Run Main Mode exchange (MM1..MM6), including NAT-T transport fallback and cookie/state capture.
 * 3) Derive phase-1 and phase-2 key material, authenticate peer responses, and negotiate ESP proposal.
 * 4) Complete Quick Mode and finalize ESP socket/profile fields in @p ike and @p esp.
 *
 * Side effects:
 * - Initializes/overwrites session structs and connected socket descriptors.
 * - Updates NAT-T mode, peer endpoint selection, SPI/key material, replay state, and negotiation flags.
 *
 * @return 0 on success, -1 on negotiation failure or cancellation.
 */
static int ipsec_negotiate_internal(const char *server, const char *psk, ike_session_t *ike, esp_keys_t *esp,
                                    l2tp_root_t *root, int v3_ip115, int disable_ipv6) {
  memset(ike, 0, sizeof(*ike));
  ike->esp_fd = -1;
  memset(esp, 0, sizeof(*esp));
  tunnel_log("IKE begin server=%s psk_len=%zu (PSK not logged)", server, strlen(psk));

  mbedtls_entropy_context entropy;
  mbedtls_ctr_drbg_context ctr;
  mbedtls_entropy_init(&entropy);
  mbedtls_ctr_drbg_init(&ctr);
  const char *pers = "tunnel_forge_ike";
  if (mbedtls_ctr_drbg_seed(&ctr, mbedtls_entropy_func, &entropy, (const uint8_t *)pers, strlen(pers)) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: mbedtls_ctr_drbg_seed failed");
    mbedtls_ctr_drbg_free(&ctr);
    mbedtls_entropy_free(&entropy);
    return -1;
  }

  struct sockaddr_storage peers500[8];
  socklen_t peers500_len[8] = {0};
  size_t n_peers500 = 0u;
  if (resolve_udp_candidates(server, IKE_PORT, disable_ipv6, peers500, peers500_len, 8u, &n_peers500) != 0) {
    mbedtls_ctr_drbg_free(&ctr);
    mbedtls_entropy_free(&entropy);
    return -1;
  }

  mbedtls_dhm_context dhm;
  mbedtls_dhm_init(&dhm);
  mbedtls_mpi P, G;
  mbedtls_mpi_init(&P);
  mbedtls_mpi_init(&G);
  uint8_t pubkey[IKE_DH_PUBKEY_BYTES];
  size_t pubkey_len = sizeof(pubkey);
  uint8_t icookie[8];
  memset(icookie, 0, sizeof(icookie));
  memset(ike->rcookie, 0, 8);

  uint8_t ni[32];
  mbedtls_ctr_drbg_random(&ctr, ni, sizeof(ni));

  uint8_t sa_inner[256];
  size_t sa_len = 0u;
  uint8_t id_body[20];
  size_t id_body_len = 8u;
  memset(id_body, 0, sizeof(id_body));
  id_body[0] = 1;

  uint8_t pkt[2048];
  uint8_t in[8192];
  size_t o = 0u;
  int inlen = -1;
  int fd = -1;

  struct sockaddr_storage peer_active;
  socklen_t peer_active_len = peers500_len[0];
  memcpy(&peer_active, &peers500[0], peers500_len[0]);
  int p1_prefix = 0;

  typedef struct {
    const char *label;
    uint16_t remote_port;
    uint16_t local_bind_port;
    int prefix4500;
    ike_mm1_profile_t profile;
    int timeout_ms;
  } mm1_stage_t;
  static const mm1_stage_t stages[3] = {
      {"UDP500-primary", IKE_PORT, IKE_PORT, 0, IKE_MM1_PRIMARY, 6000},
      {"UDP500-compat", IKE_PORT, IKE_PORT, 0, IKE_MM1_COMPAT, 4000},
      {"UDP4500-compat", NAT_T_PORT, NAT_T_PORT, 1, IKE_MM1_COMPAT, 4000},
  };
  int stage_err[3] = {0, 0, 0};
  int stages_tried = 0;

  for (size_t sidx = 0u; sidx < sizeof(stages) / sizeof(stages[0]) && inlen < 28; sidx++) {
    if (tunnel_should_stop())
      break;
    stages_tried++;
    const mm1_stage_t *st = &stages[sidx];
    mbedtls_ctr_drbg_random(&ctr, icookie, sizeof(icookie));
    memcpy(ike->icookie, icookie, 8);
    sa_len = build_p1_sa(sa_inner, sizeof(sa_inner), st->profile == IKE_MM1_COMPAT);
    if (sa_len == 0u) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: build_p1_sa failed (%s)", st->label);
      mbedtls_dhm_free(&dhm);
      goto fail_early;
    }
    o = ike_build_mm1_packet(pkt, sizeof(pkt), icookie, sa_inner, sa_len, st->profile);
    if (o == 0u) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: build_mm1_packet failed (%s)", st->label);
      mbedtls_dhm_free(&dhm);
      goto fail_early;
    }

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
      if (root != NULL) {
        int cand_af = AF_INET;
        uint8_t cand_ip[16] = {0};
        size_t cand_ip_len = 0u;
        uint16_t cand_port_be = 0u;
        if (sockaddr_to_ip((struct sockaddr *)&cand, cand_len, &cand_af, cand_ip, &cand_ip_len, &cand_port_be) != 0)
          continue;
        uint8_t cand_wfam = (cand_af == AF_INET6) ? TF_L2TP_XFRM_FAMILY_IPV6 : TF_L2TP_XFRM_FAMILY_IPV4;
        if (l2tp_root_open_udp(root, cand_wfam, cand_ip, ntohs(cand_port_be), st->local_bind_port, 1, NULL, NULL,
                               &open_err) != 0) {
          stage_err[sidx] = open_err;
          continue;
        }
        fd = -1;
      } else {
        fd = ike_open_udp_socket(&cand, cand_len, st->local_bind_port, 1, st->label, &open_err);
        if (fd < 0) {
          stage_err[sidx] = open_err;
          continue;
        }
      }
      memcpy(&peer_active, &cand, cand_len);
      peer_active_len = cand_len;
      p1_prefix = st->prefix4500;
      esp->udp_encap = st->prefix4500;
      tunnel_log("IKE Main Mode msg1 (%s) -> %zu bytes (transport=%s root=%d)", st->label, o,
                 p1_prefix ? "UDP4500+marker" : "UDP500", root != NULL ? 1 : 0);
      int io_err = 0;
      inlen = ike_send_recv_ex(fd, root, (struct sockaddr *)&peer_active, peer_active_len, pkt, o, in, sizeof(in),
                               st->timeout_ms, p1_prefix, &io_err);
      if (inlen >= 28) {
        break;
      }
      stage_err[sidx] = io_err;
      if (fd >= 0) {
        close(fd);
        fd = -1;
      }
    }
    if (root != NULL && !tried_any_cand) {
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "IKE(root): peer has no IPv4 candidate; falling back to userspace");
      mbedtls_dhm_free(&dhm);
      mbedtls_ctr_drbg_free(&ctr);
      mbedtls_entropy_free(&entropy);
      return IKE_ROOT_FALLBACK;
    }
  }
  if (inlen < 28 || (root == NULL && fd < 0)) {
    tunnel_engine_log(
        ANDROID_LOG_ERROR, LOG_TAG,
        "IKE MM msg2: no valid reply (stages=%d udp500_primary_err=%d udp500_compat_err=%d "
        "udp4500_err=%d candidates=%zu; check router/firewall/IPsec passthrough or UDP 500 source-port policy)",
        stages_tried, stage_err[0], stage_err[1], stage_err[2], n_peers500);
    mbedtls_dhm_free(&dhm);
    if (root != NULL && !tunnel_should_stop()) {
      mbedtls_ctr_drbg_free(&ctr);
      mbedtls_entropy_free(&entropy);
      return IKE_ROOT_FALLBACK;
    }
    goto fail_fd;
  }

  struct sockaddr_storage lss;
  socklen_t lsl = sizeof(lss);
  if (root != NULL) {
    /* Refresh local IP/port from helper's connected IKE socket (IPv4 or IPv6). */
    int peer_af = AF_INET;
    uint8_t peer_ip_tmp[16] = {0};
    size_t peer_ip_len_tmp = 0u;
    uint16_t peer_p_be = 0u;
    uint8_t local_ip_tmp[16] = {0};
    uint16_t p_be = 0u;
    if (sockaddr_to_ip((struct sockaddr *)&peer_active, peer_active_len, &peer_af, peer_ip_tmp, &peer_ip_len_tmp,
                       &peer_p_be) != 0) {
      mbedtls_dhm_free(&dhm);
      goto fail_fd;
    }
    uint8_t peer_wfam = (peer_af == AF_INET6) ? TF_L2TP_XFRM_FAMILY_IPV6 : TF_L2TP_XFRM_FAMILY_IPV4;
    if (l2tp_root_connect_udp(root, peer_wfam, peer_ip_tmp, ntohs(peer_p_be), local_ip_tmp, &p_be, NULL) != 0) {
      mbedtls_dhm_free(&dhm);
      goto fail_fd;
    }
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
  } else if (getsockname(fd, (struct sockaddr *)&lss, &lsl) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: getsockname after MM2 errno=%d", errno);
    mbedtls_dhm_free(&dhm);
    goto fail_fd;
  }
  int ip_af = AF_INET;
  size_t ip_len_us = 4u;
  size_t ip_len_peer = 4u;
  uint8_t ip_us[16], ip_peer[16];
  uint16_t port_us_be = 0u, port_peer_be = 0u;
  if (sockaddr_to_ip((struct sockaddr *)&lss, lsl, &ip_af, ip_us, &ip_len_us, &port_us_be) != 0 ||
      sockaddr_to_ip((struct sockaddr *)&peer_active, peer_active_len, &ip_af, ip_peer, &ip_len_peer, &port_peer_be) !=
          0 ||
      ip_len_us != ip_len_peer) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: unsupported local/peer address family");
    mbedtls_dhm_free(&dhm);
    goto fail_fd;
  }
  id_body_len = (ip_af == AF_INET6) ? 20u : 8u;
  id_body[0] = (ip_af == AF_INET6) ? 5u : 1u;
  id_body[1] = id_body[2] = id_body[3] = 0u;
  memcpy(id_body + 4u, ip_us, ip_len_us);
  ike_log_isakmp_summary("IKE MM msg2", in, inlen);
  memcpy(ike->rcookie, in + 8, 8);

  /* Persist MM2-selected SA body for HASH_R verification compatibility with peers. */
  // RFC 2409: HASH_I and HASH_R both use SAi_b from MM1, but Libreswan computes HASH_R over the
  // SA body it sent in MM2, so verify HASH_R against this body.
  uint8_t sa2_body[256];
  size_t sa2_body_len = 0;

  ike->p1_aes = 0;
  unsigned dh_group = 0;
  if (extract_mm2_p1_selection(in, (size_t)inlen, sa2_body, sizeof(sa2_body), &sa2_body_len, &ike->p1_aes, &dh_group) !=
      0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM2: unsupported or malformed SA payload");
    mbedtls_dhm_free(&dhm);
    goto fail_fd;
  }
  if (sa2_body_len == 0) {
    /* Fallback: should not happen; use MM1 SA body */
    memcpy(sa2_body, sa_inner, sa_len);
    sa2_body_len = sa_len;
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "IKE MM2: SA payload not found, using MM1 SA for HASH_R");
  } else {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE MM2: saved SA body %zu bytes for HASH_R", sa2_body_len);
  }
  static const uint8_t modp1024[128] = {
      0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34, 0xC4, 0xC6, 0x62,
      0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74, 0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13,
      0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD, 0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30,
      0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37, 0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76,
      0x62, 0x5E, 0x7E, 0xC6, 0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7,
      0xED, 0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6, 0x49, 0x28,
      0x66, 0x51, 0xEC, 0xE6, 0x53, 0x81, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
  pubkey_len = dh_group == 2 ? 128u : 256u;
  if (mbedtls_mpi_read_binary(&P, dh_group == 2 ? modp1024 : rfc3526_modp2048_p, pubkey_len) != 0 ||
      mbedtls_mpi_lset(&G, 2) != 0 || mbedtls_dhm_set_group(&dhm, &P, &G) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: DH group setup failed");
    mbedtls_mpi_free(&P);
    mbedtls_mpi_free(&G);
    mbedtls_dhm_free(&dhm);
    goto fail_fd;
  }
  mbedtls_mpi_free(&P);
  mbedtls_mpi_free(&G);

  if (mbedtls_dhm_make_public(&dhm, (int)dhm.len, pubkey, pubkey_len, mbedtls_ctr_drbg_random, &ctr) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: dhm_make_public failed");
    mbedtls_dhm_free(&dhm);
    goto fail_fd;
  }

  tunnel_log("IKE selected DH group=%u", dh_group);
  tunnel_log("IKE P1 transform from server: %s", ike->p1_aes ? "AES-128-CBC" : "3DES-CBC");

  /* Refresh local/remote tuple for NAT-D (must match source port peer sees). */
  if (root == NULL) {
    lsl = sizeof(lss);
    if (getsockname(fd, (struct sockaddr *)&lss, &lsl) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: getsockname before MM3 errno=%d", errno);
      mbedtls_dhm_free(&dhm);
      goto fail_fd;
    }
    if (sockaddr_to_ip((struct sockaddr *)&lss, lsl, &ip_af, ip_us, &ip_len_us, &port_us_be) != 0 ||
        sockaddr_to_ip((struct sockaddr *)&peer_active, peer_active_len, &ip_af, ip_peer, &ip_len_peer,
                       &port_peer_be) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: unsupported address family (MM3 NAT-D)");
      mbedtls_dhm_free(&dhm);
      goto fail_fd;
    }
  }
  id_body_len = (ip_af == AF_INET6) ? 20u : 8u;
  id_body[0] = (ip_af == AF_INET6) ? 5u : 1u;
  memcpy(id_body + 4u, ip_us, ip_len_us);
  tunnel_log("IKE Phase1 transport locked: %s prefix=%d", p1_prefix ? "UDP4500" : "UDP500", p1_prefix);

  // IKEv1 Main Mode message 3: KE, Ni, NAT-D (src), NAT-D (peer).
  // Userspace mode forces NAT-T so UDP 4500 carries ESP; root mode uses real NAT-D so
  // non-NAT paths can negotiate direct Kernel XFRM / raw ESP without UDP encapsulation.
  uint8_t h_us[20], h_peer[20];
  if (root != NULL) {
    natd_hash_ip(icookie, ike->rcookie, ip_us, ip_len_us, port_us_be, h_us);
  } else {
    uint8_t fake_ip[16] = {0};
    uint16_t fake_port = 0;
    natd_hash_ip(icookie, ike->rcookie, fake_ip, ip_len_us, fake_port, h_us);
  }
  natd_hash_ip(icookie, ike->rcookie, ip_peer, ip_len_peer, port_peer_be, h_peer);

  o = 0;
  memcpy(pkt + o, ike->icookie, 8);
  o += 8;
  memcpy(pkt + o, ike->rcookie, 8);
  o += 8;
  pkt[o++] = IKE_PT_KE;
  pkt[o++] = 0x10;
  pkt[o++] = IKE_EXCH_MAIN;
  pkt[o++] = 0;
  util_write_be32(pkt + o, 0);
  o += 4;
  size_t len_m3 = o;
  o += 4;

  pkt[o++] = IKE_PT_NONCE;
  pkt[o++] = 0;
  util_write_be16(pkt + o, (uint16_t)(4 + pubkey_len));
  o += 2;
  memcpy(pkt + o, pubkey, pubkey_len);
  o += pubkey_len;

  pkt[o++] = IKE_PT_NAT_D;
  pkt[o++] = 0;
  util_write_be16(pkt + o, (uint16_t)(4 + sizeof(ni)));
  o += 2;
  memcpy(pkt + o, ni, sizeof(ni));
  o += sizeof(ni);

  pkt[o++] = IKE_PT_NAT_D;
  pkt[o++] = 0;
  util_write_be16(pkt + o, (uint16_t)(4 + 20));
  o += 2;
  memcpy(pkt + o, h_us, 20);
  o += 20;

  pkt[o++] = IKE_PT_NONE;
  pkt[o++] = 0;
  util_write_be16(pkt + o, (uint16_t)(4 + 20));
  o += 2;
  memcpy(pkt + o, h_peer, 20);
  o += 20;

  util_write_be32(pkt + len_m3, (uint32_t)o);

  tunnel_log("IKE Main Mode msg3 -> %zu bytes (nat_t_prefix=%d)", o, p1_prefix);
  inlen = ike_send_recv(fd, root, (struct sockaddr *)&peer_active, peer_active_len, pkt, o, in, sizeof(in), 8000,
                        p1_prefix);
  if (inlen < 28) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg4: no valid reply");
    mbedtls_dhm_free(&dhm);
    goto fail_fd;
  }
  ike_log_isakmp_summary("IKE MM msg4", in, inlen);

  am2_t am4;
  /* MM4 has only KE + Nonce (no HASH/SA unlike Aggressive Mode AM2).
   * parse_payload_chain returns -1 when hash_r/sa_pkt are absent, so ignore
   * its return value and only validate the fields we actually need. */
  parse_payload_chain(in, inlen, &am4);
  if (am4.ke_r == NULL || am4.ke_r_len == 0 || am4.nr == NULL || am4.nr_len == 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg4: KE or Nonce missing");
    mbedtls_dhm_free(&dhm);
    goto fail_fd;
  }

  /* am4.ke_r and am4.nr are raw pointers into in[].  That buffer is reused for MM6,
   * so they must be copied out NOW before ike_send_recv() for MM5/MM6 overwrites in[].
   * Without this copy, HASH_R would be computed over MM6 ciphertext bytes, not g^xr. */
  uint8_t ke_r_buf[512];
  size_t ke_r_len;
  uint8_t nr_buf[256];
  size_t nr_len;
  if (am4.ke_r_len > sizeof(ke_r_buf) || am4.nr_len > sizeof(nr_buf)) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM4: ke_r or nr too large");
    goto fail_fd;
  }
  memcpy(ke_r_buf, am4.ke_r, am4.ke_r_len);
  ke_r_len = am4.ke_r_len;
  if (normalize_dh_value(ke_r_buf, &ke_r_len, sizeof(ke_r_buf), pubkey_len) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM4: responder KE is not a valid MODP2048 value");
    goto fail_fd;
  }
  memcpy(nr_buf, am4.nr, am4.nr_len);
  nr_len = am4.nr_len;

  // DH shared secret.
  if (mbedtls_dhm_read_public(&dhm, ke_r_buf, ke_r_len) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: dhm_read_public failed (bad KE from peer?)");
    mbedtls_dhm_free(&dhm);
    goto fail_fd;
  }
  uint8_t gxy[512];
  size_t gxy_len = 0;
  if (mbedtls_dhm_calc_secret(&dhm, gxy, sizeof(gxy), &gxy_len, mbedtls_ctr_drbg_random, &ctr) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: dhm_calc_secret failed");
    mbedtls_dhm_free(&dhm);
    goto fail_fd;
  }
  mbedtls_dhm_free(&dhm);
  if (normalize_dh_value(gxy, &gxy_len, sizeof(gxy), pubkey_len) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: DH shared secret is not a valid MODP2048 value");
    goto fail_fd;
  }

  /* NAT-T is negotiated in MM3/MM4.  Libreswan expects encrypted MM5/MM6 on
   * UDP 4500, so switch sockets before sending MM5 rather than after MM6. */
  int use4500;
  int prefix;
  if (p1_prefix) {
    use4500 = 1;
    prefix = 1;
    tunnel_log("NAT-T: Phase 1 already on UDP 4500; MM5 and Quick Mode will use the same socket");
  } else {
    use4500 = nat_need_4500(&am4, h_us, h_peer);
    tunnel_log("NAT-T (UDP 4500) needed=%d natd_payloads=%d before MM5", use4500, am4.natd_count);
    prefix = 0;
    if (use4500) {
      if (peer_active.ss_family == AF_INET) {
        ((struct sockaddr_in *)&peer_active)->sin_port = htons(NAT_T_PORT);
      } else if (peer_active.ss_family == AF_INET6) {
        ((struct sockaddr_in6 *)&peer_active)->sin6_port = htons(NAT_T_PORT);
      } else if (resolve_udp(server, NAT_T_PORT, disable_ipv6, &peer_active, &peer_active_len) != 0) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: resolve NAT-T :4500 failed");
        goto fail_fd;
      }
      ike_log_endpoint("IKE peer:4500", (struct sockaddr *)&peer_active, peer_active_len);
      if (root != NULL) {
        int err = 0;
        uint8_t wfam = (ip_af == AF_INET6) ? TF_L2TP_XFRM_FAMILY_IPV6 : TF_L2TP_XFRM_FAMILY_IPV4;
        int float_rc =
            (port_us_be == htons(IKE_PORT))
                ? l2tp_root_open_udp(root, wfam, ip_peer, NAT_T_PORT, NAT_T_PORT, 1, ip_us, &port_us_be, &err)
                : l2tp_root_connect_udp(root, wfam, ip_peer, NAT_T_PORT, ip_us, &port_us_be, &err);
        if (float_rc != 0) {
          tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE(root): float(4500) errno=%d (%s)", err, strerror(err));
          goto fail_fd;
        }
        memcpy(id_body + 4, ip_us, ip_len_us);
      } else if (connect(fd, (struct sockaddr *)&peer_active, peer_active_len) != 0) {
        int err = errno;
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: connect(4500) errno=%d (%s)", err, strerror(err));
        goto fail_fd;
      }
      p1_prefix = 1;
      prefix = 1;
      esp->udp_encap = 1;
      tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG, "NAT-T: using UDP 4500 before MM5");
    } else {
      esp->udp_encap = 0;
      if (root == NULL && ip_af == AF_INET6) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                          "IKE: IPv6 peer declined NAT-T; raw ESP requires root on Android.");
        if (fd >= 0)
          close(fd);
        mbedtls_ctr_drbg_free(&ctr);
        mbedtls_entropy_free(&entropy);
        return IKE_CONNECT_ERR_IPV6_NATT_REQUIRED;
      }
    }
  }

  // SKEYID = prf(PSK, Ni | Nr) (RFC 2409 sec 5, PSK).
  uint8_t skeyid[20];
  {
    uint8_t mat[128];
    if (sizeof(ni) + nr_len > sizeof(mat)) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: SKEYID material too large");
      goto fail_fd;
    }
    memcpy(mat, ni, sizeof(ni));
    memcpy(mat + sizeof(ni), nr_buf, nr_len);
    if (prf_hmac_sha1((const uint8_t *)psk, strlen(psk), mat, sizeof(ni) + nr_len, skeyid) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: prf SKEYID failed");
      goto fail_fd;
    }
  }

  uint8_t skeyid_d[20], skeyid_a[20], skeyid_e[20];
  {
    uint8_t z0 = 0, z1 = 1, z2 = 2;
    uint8_t m1[8 + 512];
    size_t m1l = 0;
    memcpy(m1 + m1l, gxy, gxy_len);
    m1l += gxy_len;
    memcpy(m1 + m1l, ike->icookie, 8);
    m1l += 8;
    memcpy(m1 + m1l, ike->rcookie, 8);
    m1l += 8;
    m1[m1l++] = z0;
    if (prf_hmac_sha1(skeyid, sizeof(skeyid), m1, m1l, skeyid_d) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: prf skeyid_d failed");
      goto fail_fd;
    }

    uint8_t m2[20 + 8 + 512];
    size_t m2l = 0;
    memcpy(m2 + m2l, skeyid_d, 20);
    m2l += 20;
    memcpy(m2 + m2l, gxy, gxy_len);
    m2l += gxy_len;
    memcpy(m2 + m2l, ike->icookie, 8);
    m2l += 8;
    memcpy(m2 + m2l, ike->rcookie, 8);
    m2l += 8;
    m2[m2l++] = z1;
    if (prf_hmac_sha1(skeyid, sizeof(skeyid), m2, m2l, skeyid_a) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: prf skeyid_a failed");
      goto fail_fd;
    }

    uint8_t m3[20 + 8 + 512];
    size_t m3l = 0;
    memcpy(m3 + m3l, skeyid_a, 20);
    m3l += 20;
    memcpy(m3 + m3l, gxy, gxy_len);
    m3l += gxy_len;
    memcpy(m3 + m3l, ike->icookie, 8);
    m3l += 8;
    memcpy(m3 + m3l, ike->rcookie, 8);
    m3l += 8;
    m3[m3l++] = z2;
    if (prf_hmac_sha1(skeyid, sizeof(skeyid), m3, m3l, skeyid_e) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: prf skeyid_e failed");
      goto fail_fd;
    }
  }

  // Derive cipher keys and Phase 1 IV.
  uint8_t deskey[24];
  uint8_t aeskey[16];
  uint8_t p1_iv[16];
  if (ike->p1_aes) {
    if (derive_aes128_key(skeyid_e, aeskey) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM: derive_aes128_key failed");
      goto fail_fd;
    }
    phase1_iv_aes128(pubkey, pubkey_len, ke_r_buf, ke_r_len, p1_iv);
  } else {
    if (derive_3des_key(skeyid_e, deskey) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM: derive_3des_key failed");
      goto fail_fd;
    }
    uint8_t iv8[8];
    phase1_iv_sha1(pubkey, pubkey_len, ke_r_buf, ke_r_len, iv8);
    memcpy(p1_iv, iv8, 8);
    memset(p1_iv + 8, 0, 8);
  }

  /* RFC 2409 uses SAi_b from MM1 for HASH_I/HASH_R. Keep MM2-selected SA as compatibility fallback. */
  const uint8_t *sa_hash_primary = sa_inner;
  size_t sa_hash_primary_len = sa_len;
  const char *sa_hash_primary_tag = "MM1-offered SA";
  const uint8_t *sa_hash_alt = NULL;
  size_t sa_hash_alt_len = 0;
  const char *sa_hash_alt_tag = "";
  if (sa2_body_len && (sa2_body_len != sa_len || memcmp(sa2_body, sa_inner, sa_len) != 0)) {
    sa_hash_alt = sa2_body;
    sa_hash_alt_len = sa2_body_len;
    sa_hash_alt_tag = "MM2-selected SA";
  }

  uint8_t msg5_iv_out[16];
  const uint8_t *sa_hash_used = sa_hash_primary;
  size_t sa_hash_used_len = sa_hash_primary_len;
  const char *sa_hash_used_tag = sa_hash_primary_tag;

  inlen = -1;
  int mm5_attempts = sa_hash_alt ? 2 : 1;
  for (int mm5_try = 0; mm5_try < mm5_attempts; mm5_try++) {
    const uint8_t *sa_hash = (mm5_try == 0) ? sa_hash_primary : sa_hash_alt;
    size_t sa_hash_len = (mm5_try == 0) ? sa_hash_primary_len : sa_hash_alt_len;
    const char *sa_hash_tag = (mm5_try == 0) ? sa_hash_primary_tag : sa_hash_alt_tag;

    // HASH_I = prf(SKEYID, g^xi | g^xr | CKY-I | CKY-R | SAi_b | IDii_b).
    uint8_t hash_i[20];
    {
      size_t hl = pubkey_len + ke_r_len + 8 + 8 + sa_hash_len + id_body_len;
      uint8_t *hb = malloc(hl ? hl : 1);
      if (!hb) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: malloc HASH_I material failed");
        goto fail_fd;
      }
      size_t q = 0;
      memcpy(hb + q, pubkey, pubkey_len);
      q += pubkey_len;
      memcpy(hb + q, ke_r_buf, ke_r_len);
      q += ke_r_len;
      memcpy(hb + q, ike->icookie, 8);
      q += 8;
      memcpy(hb + q, ike->rcookie, 8);
      q += 8;
      memcpy(hb + q, sa_hash, sa_hash_len);
      q += sa_hash_len;
      memcpy(hb + q, id_body, id_body_len);
      q += id_body_len;
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                        "HASH_I material [%s]: pubkey_len=%zu ke_r_len=%zu sa_len=%zu id_body_len=%zu total=%zu",
                        sa_hash_tag, pubkey_len, ke_r_len, sa_hash_len, id_body_len, q);
      ike_hex_dump("HASH_I sa", sa_hash, sa_hash_len, sa_hash_len);
      ike_hex_dump("HASH_I id_body", id_body, id_body_len, id_body_len);
      if (prf_hmac_sha1(skeyid, sizeof(skeyid), hb, q, hash_i) != 0) {
        free(hb);
        goto fail_fd;
      }
      free(hb);
    }

    // Main Mode message 5: encrypted (IDii + HASH_I).
    uint8_t inner5[64];
    size_t i5 = 0;
    inner5[i5++] = IKE_PT_HASH;
    inner5[i5++] = 0;
    util_write_be16(inner5 + i5, (uint16_t)(4 + id_body_len));
    i5 += 2;
    memcpy(inner5 + i5, id_body, id_body_len);
    i5 += id_body_len;
    inner5[i5++] = IKE_PT_NONE;
    inner5[i5++] = 0;
    util_write_be16(inner5 + i5, (uint16_t)(4 + sizeof(hash_i)));
    i5 += 2;
    memcpy(inner5 + i5, hash_i, sizeof(hash_i));
    i5 += sizeof(hash_i);

    uint8_t ct5[128];
    size_t ct5l = 0;
    if (ike->p1_aes) {
      uint8_t iv5[16];
      memcpy(iv5, p1_iv, 16);
      if (isakmp_aes128_encrypt(aeskey, iv5, inner5, i5, ct5, &ct5l) != 0) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg5: AES encrypt failed");
        goto fail_fd;
      }
      memcpy(msg5_iv_out, iv5, 16);
    } else {
      uint8_t iv5[8];
      memcpy(iv5, p1_iv, 8);
      if (isakmp_3des_encrypt(deskey, iv5, inner5, i5, ct5, &ct5l) != 0) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg5: 3DES encrypt failed");
        goto fail_fd;
      }
      memcpy(msg5_iv_out, iv5, 8);
      memset(msg5_iv_out + 8, 0, 8);
    }

    o = 0;
    memcpy(pkt + o, ike->icookie, 8);
    o += 8;
    memcpy(pkt + o, ike->rcookie, 8);
    o += 8;
    pkt[o++] = IKE_PT_ID;
    pkt[o++] = 0x10;
    pkt[o++] = IKE_EXCH_MAIN;
    pkt[o++] = IKE_FLAG_ENC;
    util_write_be32(pkt + o, 0);
    o += 4;
    size_t len_m5 = o;
    o += 4;
    memcpy(pkt + o, ct5, ct5l);
    o += ct5l;
    util_write_be32(pkt + len_m5, (uint32_t)o);

    tunnel_log("IKE Main Mode msg5 (encrypted) try=%d/%d hash_sa=%s len=%zu -> %zu bytes (nat_t_prefix=%d)",
               mm5_try + 1, mm5_attempts, sa_hash_tag, sa_hash_len, o, p1_prefix);
    inlen = ike_send_recv(fd, root, (struct sockaddr *)&peer_active, peer_active_len, pkt, o, in, sizeof(in), 8000,
                          p1_prefix);
    if (inlen >= 28 && in[18] == IKE_EXCH_MAIN) {
      sa_hash_used = sa_hash;
      sa_hash_used_len = sa_hash_len;
      sa_hash_used_tag = sa_hash_tag;
      break;
    }
    const char *retry_reason = "unexpected_exchange";
    if (inlen < 28) {
      retry_reason = "timeout";
    } else if (in[18] == IKE_EXCH_INFO && (in[19] & IKE_FLAG_ENC)) {
      int info_kind = info_has_invalid_hash_notify(in, inlen, ike->p1_aes, aeskey, deskey, msg5_iv_out);
      if (info_kind == 1) {
        retry_reason = "invalid_hash_notify";
      } else if (info_kind < 0) {
        retry_reason = "info_decrypt_failed";
      } else {
        retry_reason = "informational_notify";
      }
    }
    if (mm5_try + 1 < mm5_attempts &&
        (strcmp(retry_reason, "timeout") == 0 || strcmp(retry_reason, "invalid_hash_notify") == 0)) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "IKE MM msg5: retrying alternate SA hash source after %s (%s)",
                        retry_reason, sa_hash_tag);
      continue;
    }
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg5: aborting after %s (exchange=%u flags=0x%02x inlen=%d)",
                      retry_reason, inlen >= 19 ? in[18] : 0u, inlen >= 20 ? in[19] : 0u, inlen);
    inlen = -1;
    break;
  }
  if (inlen < 28) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg6: no valid reply after %d msg5 attempt(s)", mm5_attempts);
    goto fail_fd;
  }
  ike_log_isakmp_summary("IKE MM msg6", in, inlen);

  // Decrypt MM6: IDir + HASH_R.
  uint8_t p1_last_block[16];
  {
    size_t enc6_len = (size_t)inlen - 28;
    if (enc6_len < 8) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg6: ciphertext too short");
      goto fail_fd;
    }
    uint8_t dec6[256];
    size_t dec6_len = 0;
    const uint8_t *iv6_in = msg5_iv_out;
    uint8_t iv6_out[16];
    if (ike->p1_aes) {
      if (isakmp_aes128_decrypt(aeskey, iv6_in, in + 28, enc6_len, dec6, sizeof(dec6), &dec6_len, iv6_out) != 0) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg6: AES decrypt failed");
        goto fail_fd;
      }
      memcpy(p1_last_block, iv6_out, 16);
    } else {
      if (isakmp_3des_decrypt(deskey, iv6_in, in + 28, enc6_len, dec6, sizeof(dec6), &dec6_len, iv6_out) != 0) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg6: 3DES decrypt failed");
        goto fail_fd;
      }
      memcpy(p1_last_block, iv6_out, 8);
      memset(p1_last_block + 8, 0, 8);
    }
    ike_hex_dump("MM msg6 inner", dec6, dec6_len, 96);

    const uint8_t *id_r = NULL;
    size_t id_r_len = 0;
    const uint8_t *hash_r = NULL;
    size_t hash_r_len = 0;
    {
      size_t walk = 0;
      uint8_t cur = in[16];
      while (walk + 4 <= dec6_len) {
        uint16_t pl = util_read_be16(dec6 + walk + 2);
        if (pl < 4 || walk + pl > dec6_len)
          break;
        if (cur == IKE_PT_ID) {
          id_r = dec6 + walk + 4;
          id_r_len = pl - 4;
        } else if (cur == IKE_PT_HASH) {
          hash_r = dec6 + walk + 4;
          hash_r_len = pl - 4;
        }
        cur = dec6[walk];
        walk += pl;
        if (cur == IKE_PT_NONE)
          break;
      }
    }
    if (id_r == NULL || hash_r == NULL || hash_r_len < 20) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM msg6: missing IDir or HASH_R");
      goto fail_fd;
    }

    uint8_t hash_r_calc[20];
    {
      // HASH_R = prf(SKEYID, g^xr | g^xi | CKY-R | CKY-I | SAi_b | IDir_b) (RFC 2409 sec 5.1).
      // ke_r_buf is the owned copy of g^xr; am4.ke_r would be stale (points into in[] overwritten by MM6).
      size_t hl = ke_r_len + pubkey_len + 8 + 8 + sa_hash_used_len + id_r_len;
      uint8_t *hb = malloc(hl ? hl : 1);
      if (!hb) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: malloc HASH_R material failed");
        goto fail_fd;
      }
      size_t q = 0;
      memcpy(hb + q, ke_r_buf, ke_r_len);
      q += ke_r_len;
      memcpy(hb + q, pubkey, pubkey_len);
      q += pubkey_len;
      memcpy(hb + q, ike->rcookie, 8);
      q += 8;
      memcpy(hb + q, ike->icookie, 8);
      q += 8;
      memcpy(hb + q, sa_hash_used, sa_hash_used_len);
      q += sa_hash_used_len;
      memcpy(hb + q, id_r, id_r_len);
      q += id_r_len;
      tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG,
                        "HASH_R material [%s]: ke_r_len=%zu pubkey_len=%zu sa_len=%zu id_r_len=%zu total=%zu",
                        sa_hash_used_tag, ke_r_len, pubkey_len, sa_hash_used_len, id_r_len, q);
      ike_hex_dump("HASH_R sa", sa_hash_used, sa_hash_used_len, sa_hash_used_len);
      ike_hex_dump("HASH_R id_r", id_r, id_r_len, id_r_len);
      if (prf_hmac_sha1(skeyid, sizeof(skeyid), hb, q, hash_r_calc) != 0) {
        free(hb);
        goto fail_fd;
      }
      free(hb);
    }
    if (memcmp(hash_r_calc, hash_r, 20) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE MM: HASH_R mismatch - wrong PSK, ID, or transform");
      ike_hex_dump("hash_r_peer", hash_r, 20, 20);
      ike_hex_dump("hash_r_calc", hash_r_calc, 20, 20);
      goto fail_fd;
    }
    tunnel_log("IKE MM: HASH_R ok (PSK verifies for Phase 1)");
  }

  size_t len_mark;
  uint32_t qm_mid = 0u;
  uint32_t spi_i = 0u;
  uint8_t ni_qm[16];
  uint8_t qm1_tail[16];
  const int qm_has_natoa = use4500 ? 1 : 0;
  const uint16_t qm_primary_ci_port = (root == NULL && !v3_ip115) ? L2TP_PORT : 0u;
  const uint16_t qm_cr_port = v3_ip115 ? 0u : L2TP_PORT;
  const uint8_t qm_id_proto = v3_ip115 ? 115u : 17u;
  const int qm_max_tries = (qm_has_natoa || qm_primary_ci_port != 0u) ? 2 : 1;

  for (int qm_try = 0; qm_try < qm_max_tries; qm_try++) {
    int include_nat_oa = (qm_try == 0) ? qm_has_natoa : 0;
    uint16_t id_ci_port = (qm_try == 0) ? qm_primary_ci_port : 0u;

    mbedtls_ctr_drbg_random(&ctr, (uint8_t *)&qm_mid, sizeof(qm_mid));
    if (qm_mid == 0u)
      qm_mid = 1u;
    mbedtls_ctr_drbg_random(&ctr, (uint8_t *)&spi_i, sizeof(spi_i));

    uint8_t esp_sa[256];
    size_t esp_sa_len = build_p2_esp_sa(esp_sa, sizeof(esp_sa), spi_i, use4500);
    if (esp_sa_len == 0u) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE: build_p2_esp_sa failed");
      goto fail_fd;
    }

    mbedtls_ctr_drbg_random(&ctr, ni_qm, sizeof(ni_qm));

    uint8_t plain_qm[512];
    size_t pq = 0u;
    if (ike_build_qm1_plaintext(skeyid_a, sizeof(skeyid_a), qm_mid, esp_sa, esp_sa_len, ni_qm, sizeof(ni_qm), ip_af,
                                ip_us, ip_len_us, ip_peer, ip_len_peer, qm_id_proto, id_ci_port, qm_cr_port,
                                include_nat_oa, plain_qm, sizeof(plain_qm), &pq) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE QM: ike_build_qm1_plaintext failed");
      goto fail_fd;
    }

    uint8_t ct_qm[768];
    size_t ct_qm_len = 0u;
    if (ike->p1_aes) {
      uint8_t iv_qm[16];
      qm_first_iv_aes(p1_last_block, qm_mid, iv_qm);
      if (isakmp_aes128_encrypt(aeskey, iv_qm, plain_qm, pq, ct_qm, &ct_qm_len) != 0) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE QM: encrypt msg1 AES failed");
        goto fail_fd;
      }
      memcpy(qm1_tail, iv_qm, 16u);
    } else {
      uint8_t iv_qm[8];
      qm_first_iv_sha1(p1_last_block, qm_mid, iv_qm);
      if (isakmp_3des_encrypt(deskey, iv_qm, plain_qm, pq, ct_qm, &ct_qm_len) != 0) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE QM: encrypt msg1 3DES failed");
        goto fail_fd;
      }
      memcpy(qm1_tail, iv_qm, 8u);
      memset(qm1_tail + 8u, 0, 8u);
    }

    o = 0u;
    memcpy(pkt + o, ike->icookie, 8u);
    o += 8u;
    memcpy(pkt + o, ike->rcookie, 8u);
    o += 8u;
    pkt[o++] = IKE_PT_HASH; /* first encrypted payload is HASH(1) */
    pkt[o++] = 0x10;
    pkt[o++] = IKE_EXCH_QUICK;
    pkt[o++] = IKE_FLAG_ENC;
    util_write_be32(pkt + o, qm_mid);
    o += 4u;
    len_mark = o;
    o += 4u;
    memcpy(pkt + o, ct_qm, ct_qm_len);
    o += ct_qm_len;
    util_write_be32(pkt + len_mark, (uint32_t)o);

    tunnel_log("IKE Quick Mode msg1 try=%d/%d -> %zu bytes (nat_t=%d nat_oa=%d idci_port=%u)", qm_try + 1,
               qm_max_tries, o, prefix, include_nat_oa, (unsigned)id_ci_port);
    int qm_info_skips = 0;
    inlen = ike_send_recv(fd, root, (struct sockaddr *)&peer_active, peer_active_len, pkt, o, in, sizeof(in), 10000,
                          prefix);
    if (inlen < 28) {
      if (!tunnel_should_stop() && qm_try + 1 < qm_max_tries) {
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                          "Quick Mode msg1: no reply (timeout); retrying legacy QM1 (port=0, no NAT-OA)");
        continue;
      }
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                        "Quick Mode: no reply (timeout or send error; see ike_send_recv)");
      goto fail_fd;
    }
  qm2_received:
    if (util_read_be32(in + 24) != (uint32_t)inlen || memcmp(in, ike->icookie, 8) != 0 ||
        memcmp(in + 8, ike->rcookie, 8) != 0)
      goto fail_fd;
    ike_log_isakmp_summary("Quick Mode reply (msg2)", in, inlen);

    if (in[18] == IKE_EXCH_INFO && (in[19] & IKE_FLAG_ENC)) {
      /* Status notifies (type >= 16384, e.g. INITIAL-CONTACT 24578 sent by MikroTik right after Phase 1,
       * or DPD R-U-THERE) are not errors: skip them and keep waiting for QM2. Only error notifies
       * (type < 16384, e.g. NO-PROPOSAL-CHOSEN) or a DELETE abort Quick Mode. */
      int info_fatal = 0;
      int info_status = 0;
      uint32_t info_mid = util_read_be32(in + 20);
      size_t info_enc_len = (size_t)inlen - 28;
      if (info_enc_len >= (ike->p1_aes ? 16u : 8u) && info_enc_len <= 256) {
        uint8_t info_plain[256];
        size_t info_plain_len = 0;
        uint8_t info_iv_out[16];
        uint8_t info_iv[16];
        if (ike->p1_aes) {
          qm_first_iv_aes(p1_last_block, info_mid, info_iv);
          if (isakmp_aes128_decrypt(aeskey, info_iv, in + 28, info_enc_len, info_plain, sizeof(info_plain),
                                    &info_plain_len, info_iv_out) != 0)
            goto fail_fd;
        } else {
          uint8_t iv8[8];
          qm_first_iv_sha1(p1_last_block, info_mid, iv8);
          memcpy(info_iv, iv8, 8);
          if (isakmp_3des_decrypt(deskey, info_iv, in + 28, info_enc_len, info_plain, sizeof(info_plain),
                                  &info_plain_len, info_iv_out) != 0)
            goto fail_fd;
        }
        if (info_plain_len < 24 || in[16] != IKE_PT_HASH || util_read_be16(info_plain + 2) != 24)
          goto fail_fd;
        uint8_t hash_input[260], expected_hash[20];
        size_t payload_end = 24;
        uint8_t np_check = info_plain[0];
        while (np_check) {
          if (payload_end + 4 > info_plain_len)
            goto fail_fd;
          size_t pl = util_read_be16(info_plain + payload_end + 2);
          if (pl < 4 || pl > info_plain_len - payload_end)
            goto fail_fd;
          np_check = info_plain[payload_end];
          payload_end += pl;
        }
        util_write_be32(hash_input, info_mid);
        memcpy(hash_input + 4, info_plain + 24, payload_end - 24);
        if (prf_hmac_sha1(skeyid_a, sizeof(skeyid_a), hash_input, 4 + payload_end - 24, expected_hash) != 0 ||
            mbedtls_ct_memcmp(expected_hash, info_plain + 4, 20) != 0)
          goto fail_fd;
        uint8_t info_np = in[16];
        size_t w = 0;
        while (w + 4 <= info_plain_len) {
          uint16_t pl = util_read_be16(info_plain + w + 2);
          if (pl < 4 || w + pl > info_plain_len)
            break;
          if (info_np == IKE_PT_NOTIFY && pl >= 12) {
            uint16_t ntype = util_read_be16(info_plain + w + 4 + 6);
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
      if (!info_fatal && info_status && qm_info_skips < 4) {
        qm_info_skips++;
        tunnel_engine_log(ANDROID_LOG_INFO, LOG_TAG,
                          "Quick Mode: non-fatal Informational received, waiting for QM2 (skip %d)", qm_info_skips);
        inlen = ike_recv_only(fd, root, in, sizeof(in), 2500, prefix);
        if (inlen < 28) {
          if (!tunnel_should_stop() && qm_try + 1 < qm_max_tries) {
            tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                              "Quick Mode: timed out waiting for QM2; retrying legacy QM1 (port=0, no NAT-OA)");
            continue;
          }
          goto fail_fd;
        }
        goto qm2_received;
      }
      if (!tunnel_should_stop() && qm_try + 1 < qm_max_tries) {
        tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                          "Quick Mode: server rejected QM1 with Informational; retrying legacy QM1 (port=0, no NAT-OA)");
        continue;
      }
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                        "Quick Mode: server replied with Informational Exchange (not QM2); ESP proposal likely rejected");
      goto fail_fd;
    }

    if (in[18] != IKE_EXCH_QUICK || (in[19] & IKE_FLAG_ENC) == 0 || util_read_be32(in + 20) != qm_mid) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                        "Quick Mode: unexpected reply exch/flags/msgid (want exch=32 enc+mid=%u got exch=%u flags=0x%02x mid=%u)",
                        qm_mid, in[18], in[19], util_read_be32(in + 20));
      goto fail_fd;
    }
    break;
  }

  size_t enc_len = (size_t)inlen - 28;
  if (enc_len < 8) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: ciphertext too short enc_len=%zu", enc_len);
    goto fail_fd;
  }
  uint8_t dec_qm[768];
  size_t dec_len = 0;
  uint8_t qm2_iv_out[16];
  if (ike->p1_aes) {
    if (isakmp_aes128_decrypt(aeskey, qm1_tail, in + 28, enc_len, dec_qm, sizeof(dec_qm), &dec_len, qm2_iv_out) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: AES decrypt msg2 failed (wrong P1 key/IV?)");
      goto fail_fd;
    }
  } else {
    if (isakmp_3des_decrypt(deskey, qm1_tail, in + 28, enc_len, dec_qm, sizeof(dec_qm), &dec_len, qm2_iv_out) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: 3DES decrypt msg2 failed");
      goto fail_fd;
    }
    memset(qm2_iv_out + 8, 0, 8);
  }
  tunnel_log("Quick Mode msg2 plaintext parse len=%zu", dec_len);
  ike_hex_dump("QM msg2 inner", dec_qm, dec_len, 96);

  const uint8_t *nr_qm = NULL;
  size_t nr_qm_len = 0;
  const uint8_t *hash2 = NULL;
  size_t hash2_len = 0;
  size_t after_hash_off = 0;
  size_t qm2_payload_end = 0;
  uint32_t spi_r = 0;
  esp_qm_selection_t qm_selection = {0};
  int qm2_chain_terminated = 0;
  int qm2_chain_malformed = 0;
  {
    size_t walk = 0;
    uint8_t cur = in[16];
    while (walk + 4 <= dec_len && cur != IKE_PT_NONE) {
      uint16_t pl = util_read_be16(dec_qm + walk + 2);
      if (pl < 4 || walk + pl > dec_len) {
        qm2_chain_malformed = 1;
        break;
      }
      const uint8_t *bd = dec_qm + walk + 4;
      size_t bl = pl - 4;
      if (cur == IKE_PT_HASH && hash2 == NULL) {
        hash2 = bd;
        hash2_len = bl;
        after_hash_off = walk + pl;
      } else if (cur == IKE_PT_SA) {
        if (extract_qm2_esp_selection(dec_qm + walk, pl, spi_i, &qm_selection) != 0) {
          qm2_chain_malformed = 1;
          break;
        }
        spi_r = qm_selection.spi_r;
      } else if (cur == IKE_PT_NONCE && nr_qm == NULL) {
        nr_qm = bd;
        nr_qm_len = bl;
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
    if (!qm2_chain_terminated && !qm2_chain_malformed) {
      if (walk >= dec_len)
        qm2_chain_malformed = 1;
    }
  }
  if (!qm2_chain_terminated || qm2_payload_end == 0 || qm2_chain_malformed) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                      "Quick Mode: malformed payload chain terminated=%d malformed=%d payload_end=%zu dec_len=%zu",
                      qm2_chain_terminated, qm2_chain_malformed, qm2_payload_end, dec_len);
    goto fail_fd;
  }
  ike_log_qm2_payload_summary(in[19], in[16], dec_qm, qm2_payload_end, ip_af, ip_us, ip_len_us, ip_peer, ip_len_peer);
  if (nr_qm == NULL || hash2 == NULL || spi_r == 0 || qm_selection.cipher == 0 || after_hash_off == 0 ||
      after_hash_off >= qm2_payload_end) {
    tunnel_engine_log(
        ANDROID_LOG_ERROR, LOG_TAG,
        "Quick Mode: missing required payloads nr=%p hash2=%p spi_r=%08x spi_i=%08x cipher=%u after_hash=%zu "
        "payload_end=%zu",
        (void *)nr_qm, (void *)hash2, (unsigned)spi_r, (unsigned)spi_i, (unsigned)qm_selection.cipher, after_hash_off,
        qm2_payload_end);
    goto fail_fd;
  }
  if (nr_qm_len == 0 || nr_qm_len > 64) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: unsupported Nr length=%zu", nr_qm_len);
    goto fail_fd;
  }
  tunnel_log("Quick Mode: peer spi_r=%08x cipher=%s nr_len=%zu", (unsigned)spi_r,
             qm_selection.cipher == ESP_CIPHER_3DES_CBC ? "3DES-CBC" : "AES-128-CBC", nr_qm_len);

  // HASH(2) = prf(SKEYID_a, M-ID | Ni_b | <all payloads after HASH in QM2, with headers>).
  // RFC 2409 sec 5.5: message id concatenated with the entire message after HASH, including
  // payload headers. Ni_b is prepended for HASH(2).
  size_t after_hash_len = qm2_payload_end - after_hash_off;
  uint8_t *h2chk = malloc(4 + sizeof(ni_qm) + after_hash_len);
  if (!h2chk) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: malloc HASH(2) material failed");
    goto fail_fd;
  }
  size_t h2l = 0;
  util_write_be32(h2chk + h2l, qm_mid);
  h2l += 4;
  memcpy(h2chk + h2l, ni_qm, sizeof(ni_qm));
  h2l += sizeof(ni_qm);
  memcpy(h2chk + h2l, dec_qm + after_hash_off, after_hash_len);
  h2l += after_hash_len;
  uint8_t h2c[20];
  if (prf_hmac_sha1(skeyid_a, sizeof(skeyid_a), h2chk, h2l, h2c) != 0) {
    free(h2chk);
    goto fail_fd;
  }
  free(h2chk);
  if (hash2_len < 20) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: HASH(2) payload too short len=%zu", hash2_len);
    goto fail_fd;
  }
  if (memcmp(h2c, hash2, 20) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: HASH(2) mismatch (ESP proposal rejected?)");
    tunnel_log("Quick Mode: HASH(2) material after_hash=%zu payload_end=%zu material_len=%zu", after_hash_off,
               qm2_payload_end, after_hash_len);
    ike_hex_dump("hash2_peer", hash2, 20, 20);
    ike_hex_dump("hash2_calc", h2c, 20, 20);
    goto fail_fd;
  }
  tunnel_log("Quick Mode: HASH(2) ok");

  uint8_t h3in[1 + 4 + 16 + 64];
  size_t h3l = 0;
  h3in[h3l++] = 0;
  util_write_be32(h3in + h3l, qm_mid);
  h3l += 4;
  memcpy(h3in + h3l, ni_qm, sizeof(ni_qm));
  h3l += sizeof(ni_qm);
  memcpy(h3in + h3l, nr_qm, nr_qm_len);
  h3l += nr_qm_len;
  uint8_t h3[20];
  if (prf_hmac_sha1(skeyid_a, sizeof(skeyid_a), h3in, h3l, h3) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: prf HASH(3) failed");
    goto fail_fd;
  }

  uint8_t inner3[64];
  size_t i3 = 0;
  inner3[i3++] = IKE_PT_NONE;
  inner3[i3++] = 0;
  util_write_be16(inner3 + i3, (uint16_t)(4 + sizeof(h3)));
  i3 += 2;
  memcpy(inner3 + i3, h3, sizeof(h3));
  i3 += sizeof(h3);
  uint8_t ct3b[64];
  size_t c3l = 0;
  uint8_t qm3_iv_out[16];
  if (ike->p1_aes) {
    memcpy(qm3_iv_out, qm2_iv_out, 16);
    if (isakmp_aes128_encrypt(aeskey, qm3_iv_out, inner3, i3, ct3b, &c3l) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: encrypt msg3 AES failed");
      goto fail_fd;
    }
  } else {
    memcpy(qm3_iv_out, qm2_iv_out, 8);
    memset(qm3_iv_out + 8, 0, 8);
    if (isakmp_3des_encrypt(deskey, qm3_iv_out, inner3, i3, ct3b, &c3l) != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode: encrypt msg3 3DES failed");
      goto fail_fd;
    }
  }

  o = 0;
  memcpy(pkt + o, ike->icookie, 8);
  o += 8;
  memcpy(pkt + o, ike->rcookie, 8);
  o += 8;
  pkt[o++] = IKE_PT_HASH; /* first encrypted payload is HASH(3) */
  pkt[o++] = 0x10;
  pkt[o++] = IKE_EXCH_QUICK;
  pkt[o++] = IKE_FLAG_ENC;
  util_write_be32(pkt + o, qm_mid);
  o += 4;
  len_mark = o;
  o += 4;
  memcpy(pkt + o, ct3b, c3l);
  o += c3l;
  util_write_be32(pkt + len_mark, (uint32_t)o);
  tunnel_log("IKE Quick Mode msg3 -> %zu bytes", o);
  if (ike_qm3_finish_recv_loop(fd, root, (struct sockaddr *)&peer_active, peer_active_len, pkt, o, in, sizeof(in),
                               prefix, qm_mid, ike->p1_aes, aeskey, deskey, qm1_tail, skeyid_a, sizeof(skeyid_a),
                               p1_last_block, qm3_iv_out) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "Quick Mode msg3: send or recv loop failed");
    goto fail_fd;
  }

  if (root == NULL && !use4500) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG,
                      "IKE: NAT-T was not negotiated; raw ESP requires root (impossible on Android).");
    if (ip_af == AF_INET6) {
      if (fd >= 0)
        close(fd);
      mbedtls_ctr_drbg_free(&ctr);
      mbedtls_entropy_free(&entropy);
      return IKE_CONNECT_ERR_IPV6_NATT_REQUIRED;
    }
    goto fail_fd;
  }

  const size_t esp_enc_key_len = qm_selection.enc_key_len;
  if (ike_install_esp_keymat(esp, skeyid_d, sizeof(skeyid_d), spi_i, spi_r, ni_qm, sizeof(ni_qm), nr_qm, nr_qm_len,
                             qm_selection.cipher, esp_enc_key_len, ip_af, ip_us, ip_peer) != 0) {
    goto fail_fd;
  }

  memcpy(&ike->peer, &peer_active, peer_active_len);
  ike->peer_len = peer_active_len;
  ike->esp_fd = fd;

  memcpy(ike->skeyid, skeyid, sizeof(skeyid));
  ike->skeyid_len = sizeof(skeyid);
  memcpy(ike->skeyid_d, skeyid_d, sizeof(skeyid_d));
  ike->skeyid_d_len = sizeof(skeyid_d);
  memcpy(ike->skeyid_a, skeyid_a, sizeof(skeyid_a));
  ike->skeyid_a_len = sizeof(skeyid_a);
  memcpy(ike->skeyid_e, skeyid_e, sizeof(skeyid_e));
  ike->skeyid_e_len = sizeof(skeyid_e);
  memcpy(ike->iv_phase1, p1_last_block, sizeof(ike->iv_phase1));
  ike->nat_t = use4500 ? 1 : 0;

  if (root != NULL) {
    int root_rc = ike_finalize_root_transport(root, ip_af, ip_us, ip_peer, port_us_be, spi_i, use4500, v3_ip115,
                                              disable_ipv6, ike, esp);
    if (root_rc != 0) {
      esp_keys_cleanup(esp);
      mbedtls_ctr_drbg_free(&ctr);
      mbedtls_entropy_free(&entropy);
      return root_rc;
    }
  }

  mbedtls_ctr_drbg_free(&ctr);
  mbedtls_entropy_free(&entropy);
  tunnel_log("IKE+QM ok spi_i=%08x spi_r=%08x cipher=%s udp_encap=%d root=%d", (unsigned)spi_i, (unsigned)spi_r,
             esp->cipher == ESP_CIPHER_3DES_CBC ? "3DES-CBC" : "AES-128-CBC", esp->udp_encap,
             ike->root != NULL ? 1 : 0);
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE QM SA map: outbound_spi=%08x inbound_spi=%08x profile=%s",
                    (unsigned)esp->spi_i, (unsigned)esp->spi_r, esp->outbound_profile ? "alt-direction" : "primary");
  tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE QM keys: outer_af=%d ip_len=%zu (ESP inner UDP pseudo-hdr ready)",
                    ip_af, ip_len_us);
  ike_log_endpoint("IKE QM peer (NAT-T/ESP)", (struct sockaddr *)&ike->peer, ike->peer_len);
  return 0;

fail_fd:
  if (fd >= 0) {
    close(fd);
  }
fail_early:
  tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE ipsec_negotiate failed (scroll up for tunnel_engine)");
  mbedtls_ctr_drbg_free(&ctr);
  mbedtls_entropy_free(&entropy);
  return -1;
}

/* --- Public entry: cleartext L2TP shortcut vs full IPsec negotiation --- */

int ikev1_connect_ex(const char *server, const char *psk, ike_session_t *ike, esp_keys_t *esp,
                     const l2tp_root_config_t *root_cfg, int disable_ipv6) {
  int v3_ip115 = (root_cfg != NULL && root_cfg->use_root && root_cfg->v3_ip_encap) ? 1 : 0;
  /* Empty PSK = L2TP-only (no IPsec). */
  if (psk == NULL || psk[0] == '\0') {
    if (v3_ip115) {
      tunnel_log("ikev1_connect: empty PSK -> cleartext L2TPv3 over IP 115 (no IPsec)");
      return cleartext_l2tp_ip115(server, disable_ipv6, ike, esp, root_cfg);
    }
    tunnel_log("ikev1_connect: empty PSK -> cleartext L2TP (no IPsec)");
    return cleartext_l2tp(server, disable_ipv6, ike, esp);
  }
  if (root_cfg != NULL && root_cfg->use_root && root_cfg->helper_path[0] != '\0') {
    l2tp_root_t *root = (l2tp_root_t *)calloc(1u, sizeof(l2tp_root_t));
    if (root != NULL) {
      l2tp_root_init(root);
      int start_rc = l2tp_root_start(root, root_cfg->helper_path, 1, root_cfg->bind_iface, root_cfg->bind_iface_v6);
      if (start_rc == TUNNEL_EXIT_OK) {
        tunnel_log("ikev1_connect: trying root L2TP/IPsec backend (ip115=%d)", v3_ip115);
        int nrc = ipsec_negotiate_internal(server, psk, ike, esp, root, v3_ip115, disable_ipv6);
        if (nrc == 0)
          return 0;
        l2tp_root_stop(root);
        free(root);
        if (!v3_ip115 && nrc == IKE_ROOT_FALLBACK && !tunnel_should_stop()) {
          tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                            "L2TP root backend failed before tunnel setup; falling back to default userspace VPN");
          return ipsec_negotiate_internal(server, psk, ike, esp, NULL, 0, disable_ipv6);
        }
        return (nrc == IKE_CONNECT_ERR_IPV6_NATT_REQUIRED) ? IKE_CONNECT_ERR_IPV6_NATT_REQUIRED : -1;
      }
      free(root);
      if (tunnel_should_stop())
        return -1;
      if (v3_ip115) {
        tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "L2TPv3 IP115 requires root helper (start rc=%d)", start_rc);
        return -1;
      }
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG,
                        "L2TP root helper unavailable (rc=%d); falling back to default userspace VPN", start_rc);
    }
  }
  tunnel_log("ikev1_connect: IPsec+IKE path psk_len=%zu", strlen(psk));
  return ipsec_negotiate_internal(server, psk, ike, esp, NULL, 0, disable_ipv6);
}

int ikev1_connect(const char *server, const char *psk, ike_session_t *ike, esp_keys_t *esp) {
  return ikev1_connect_ex(server, psk, ike, esp, NULL, 0);
}

void ikev1_send_delete(ike_session_t *ike, const esp_keys_t *esp) {
  if (ike == NULL || (ike->esp_fd < 0 && ike->root == NULL) || ike->skeyid_a_len < 20u || ike->skeyid_e_len < 20u ||
      ike->peer_len == 0) {
    return;
  }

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
  uint8_t hash_del[20];
  if (prf_hmac_sha1(ike->skeyid_a, 20u, hash_in, 4u + db, hash_del) != 0)
    return;

  uint8_t plain[24 + sizeof(del_body)];
  size_t pl = 0u;
  plain[pl++] = IKE_PT_DELETE;
  plain[pl++] = 0u;
  util_write_be16(plain + pl, 24u);
  pl += 2u;
  memcpy(plain + pl, hash_del, 20u);
  pl += 20u;
  memcpy(plain + pl, del_body, db);
  pl += db;

  uint8_t ct[128];
  size_t ctl = 0u;
  if (ike->p1_aes) {
    uint8_t aeskey[16];
    uint8_t iv[16];
    if (derive_aes128_key(ike->skeyid_e, aeskey) != 0)
      return;
    qm_first_iv_aes(ike->iv_phase1, mid, iv);
    if (isakmp_aes128_encrypt(aeskey, iv, plain, pl, ct, &ctl) != 0)
      return;
  } else {
    uint8_t deskey[24];
    uint8_t iv8[8];
    if (derive_3des_key(ike->skeyid_e, deskey) != 0)
      return;
    qm_first_iv_sha1(ike->iv_phase1, mid, iv8);
    if (isakmp_3des_encrypt(deskey, iv8, plain, pl, ct, &ctl) != 0)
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
