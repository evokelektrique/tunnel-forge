/*
 * X.509 certificate verification and RSA PKCS#1 v1.5 signing for IKEv1 RSA Signatures
 * (RFC 2409 §5.1, RFC 4945, RFC 6125).
 */
#include "ike_cert.h"

#include "engine.h"
#include "ikev1_internal.h"

#include <android/log.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <mbedtls/asn1.h>
#include <mbedtls/oid.h>
#include <mbedtls/pem.h>
#include <mbedtls/pkcs12.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/rsa.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "tunnel_engine"

/* RFC 4945 §5.1.3.12 / Windows RRAS accepted server Extended Key Usage OIDs (DER value bytes). */
static const uint8_t k_oid_eku_server_auth[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01}; /* 1.3.6.1.5.5.7.3.1 */
static const uint8_t k_oid_eku_ipsec_end[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x05};   /* 1.3.6.1.5.5.7.3.5 */
static const uint8_t k_oid_eku_ipsec_tunnel[] = {0x2b, 0x06, 0x01, 0x05,
                                                 0x05, 0x07, 0x03, 0x06};                       /* 1.3.6.1.5.5.7.3.6 */
static const uint8_t k_oid_eku_ipsec_ike[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x11};  /* 1.3.6.1.5.5.7.3.17 */
static const uint8_t k_oid_eku_ike_interm[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x08, 0x02, 0x02}; /* 1.3.6.1.5.5.8.2.2 */
static const uint8_t k_oid_eku_any[] = {0x55, 0x1d, 0x25, 0x00};                                /* 2.5.29.37.0 */

void ike_cert_init(ike_cert_credentials_t *creds) {
  if (creds == NULL)
    return;
  mbedtls_x509_crt_init(&creds->client_chain);
  mbedtls_pk_init(&creds->client_key);
  mbedtls_x509_crt_init(&creds->trust_ca);
  creds->has_client = 0;
  creds->has_trust_ca = 0;
  creds->has_custom_ca = 0;
}

void ike_cert_free(ike_cert_credentials_t *creds) {
  if (creds == NULL)
    return;
  mbedtls_x509_crt_free(&creds->client_chain);
  mbedtls_pk_free(&creds->client_key);
  mbedtls_x509_crt_free(&creds->trust_ca);
  creds->has_client = 0;
  creds->has_trust_ca = 0;
  creds->has_custom_ca = 0;
}

int ike_cert_load(ike_cert_credentials_t *creds, const char *client_cert_pem, const char *client_key_pem,
                  const char *ca_cert_pem, int has_custom_ca) {
  if (creds == NULL)
    return IKE_CERT_ERR_INVALID;
  ike_cert_free(creds);
  ike_cert_init(creds);

  if (client_cert_pem == NULL || client_cert_pem[0] == '\0' || client_key_pem == NULL || client_key_pem[0] == '\0' ||
      ca_cert_pem == NULL || ca_cert_pem[0] == '\0') {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: missing required client cert, key, or CA bundle");
    return IKE_CERT_ERR_INVALID;
  }

  size_t cert_len = strlen(client_cert_pem);
  int rc = mbedtls_x509_crt_parse(&creds->client_chain, (const unsigned char *)client_cert_pem, cert_len + 1u);
  if (rc != 0 || creds->client_chain.raw.len == 0u) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: failed to parse client certificate chain (rc=%d)", rc);
    ike_cert_free(creds);
    return IKE_CERT_ERR_INVALID;
  }

  size_t key_len = strlen(client_key_pem);
  rc = mbedtls_pk_parse_key(&creds->client_key, (const unsigned char *)client_key_pem, key_len + 1u, NULL, 0u);
  if (rc != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: failed to parse client private key (rc=-0x%04x)",
                      (unsigned)(-rc));
    ike_cert_free(creds);
    return IKE_CERT_ERR_INVALID;
  }

  if (mbedtls_pk_get_type(&creds->client_key) != MBEDTLS_PK_RSA ||
      mbedtls_pk_get_type(&creds->client_chain.pk) != MBEDTLS_PK_RSA) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: only RSA client certificates/keys are supported");
    ike_cert_free(creds);
    return IKE_CERT_ERR_INVALID;
  }

  if (mbedtls_pk_check_pair(&creds->client_chain.pk, &creds->client_key) != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: client private key does not match client certificate");
    ike_cert_free(creds);
    return IKE_CERT_ERR_INVALID;
  }

  size_t ca_len = strlen(ca_cert_pem);
  rc = mbedtls_x509_crt_parse(&creds->trust_ca, (const unsigned char *)ca_cert_pem, ca_len + 1u);
  /* System CA bundles may include roots with algorithms unsupported by mbedTLS 2.28 (rc > 0 = skipped count). */
  if (rc < 0 || (has_custom_ca && rc != 0) || creds->trust_ca.raw.len == 0u) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: failed to parse trusted CA bundle (custom=%d rc=%d)",
                      has_custom_ca ? 1 : 0, rc);
    ike_cert_free(creds);
    return IKE_CERT_ERR_INVALID;
  }
  if (rc > 0) {
    tunnel_engine_log(ANDROID_LOG_DEBUG, LOG_TAG, "IKE cert: skipped %d unsupported root CA(s) from system store", rc);
  }

  creds->has_client = 1;
  creds->has_trust_ca = 1;
  creds->has_custom_ca = has_custom_ca ? 1 : 0;
  return IKE_CERT_OK;
}

int ike_cert_sign_ikev1_hash(ike_cert_credentials_t *creds, int (*f_rng)(void *, unsigned char *, size_t), void *p_rng,
                             const uint8_t *hash, size_t hash_len, uint8_t *sig_out, size_t sig_cap,
                             size_t *sig_len_out) {
  if (creds == NULL || !creds->has_client || hash == NULL || hash_len == 0u || sig_out == NULL || sig_len_out == NULL)
    return IKE_CERT_ERR_INVALID;
  mbedtls_rsa_context *rsa = mbedtls_pk_rsa(creds->client_key);
  if (rsa == NULL || rsa->len == 0u || rsa->len > sig_cap)
    return IKE_CERT_ERR_INVALID;

  int rc = mbedtls_rsa_rsassa_pkcs1_v15_sign(rsa, f_rng, p_rng, MBEDTLS_RSA_PRIVATE, MBEDTLS_MD_NONE,
                                             (unsigned int)hash_len, hash, sig_out);
  if (rc != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: RSA sign failed (rc=-0x%04x)", (unsigned)(-rc));
    return IKE_CERT_ERR_INVALID;
  }
  *sig_len_out = rsa->len;
  return IKE_CERT_OK;
}

static int ascii_eq_ci(const char *a, size_t alen, const char *b, size_t blen) {
  if (alen != blen)
    return 0;
  for (size_t i = 0u; i < alen; i++) {
    if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i]))
      return 0;
  }
  return 1;
}

static int has_embedded_nul(const uint8_t *p, size_t len) {
  for (size_t i = 0u; i < len; i++) {
    if (p[i] == 0u)
      return 1;
  }
  return 0;
}

/* RFC 6125 DNS matching: exact case-insensitive match or single-label left-most wildcard (*.example.com). */
static int match_dns_name(const char *pat, size_t pat_len, const char *host, size_t host_len) {
  if (pat == NULL || host == NULL || pat_len == 0u || host_len == 0u)
    return 0;
  if (has_embedded_nul((const uint8_t *)pat, pat_len) || has_embedded_nul((const uint8_t *)host, host_len))
    return 0;
  while (pat_len > 0u && pat[pat_len - 1u] == '.')
    pat_len--;
  while (host_len > 0u && host[host_len - 1u] == '.')
    host_len--;
  if (pat_len == 0u || host_len == 0u)
    return 0;

  if (ascii_eq_ci(pat, pat_len, host, host_len))
    return 1;

  if (pat_len >= 4u && pat[0] == '*' && pat[1] == '.') {
    const char *suffix = pat + 1u; /* Includes leading '.' */
    size_t suffix_len = pat_len - 1u;
    /* Reject wildcards on bare TLD (*.com) or multiple wildcards (*.*.example.com). */
    int dots = 0;
    for (size_t i = 1u; i < suffix_len; i++) {
      if (suffix[i] == '*')
        return 0;
      if (suffix[i] == '.')
        dots++;
    }
    if (dots < 1 || host_len <= suffix_len)
      return 0;
    size_t prefix_len = host_len - suffix_len;
    for (size_t i = 0u; i < prefix_len; i++) {
      if (host[i] == '.')
        return 0; /* Wildcard covers exactly one DNS label. */
    }
    return ascii_eq_ci(suffix, suffix_len, host + prefix_len, suffix_len);
  }
  return 0;
}

static int cert_has_dns_or_ip_san(const mbedtls_x509_crt *crt) {
  if ((crt->ext_types & MBEDTLS_X509_EXT_SUBJECT_ALT_NAME) == 0)
    return 0;
  for (const mbedtls_x509_sequence *cur = &crt->subject_alt_names; cur != NULL; cur = cur->next) {
    if (cur->buf.p == NULL)
      continue;
    int san_type = cur->buf.tag & MBEDTLS_ASN1_TAG_VALUE_MASK;
    if (san_type == MBEDTLS_X509_SAN_DNS_NAME || san_type == MBEDTLS_X509_SAN_IP_ADDRESS)
      return 1;
  }
  return 0;
}

static int cert_match_san_ip(const mbedtls_x509_crt *crt, const uint8_t *ip_bytes, size_t ip_len) {
  if ((crt->ext_types & MBEDTLS_X509_EXT_SUBJECT_ALT_NAME) == 0)
    return 0;
  for (const mbedtls_x509_sequence *cur = &crt->subject_alt_names; cur != NULL; cur = cur->next) {
    if (cur->buf.p == NULL)
      continue;
    int san_type = cur->buf.tag & MBEDTLS_ASN1_TAG_VALUE_MASK;
    if (san_type == MBEDTLS_X509_SAN_IP_ADDRESS && cur->buf.len == ip_len &&
        memcmp(cur->buf.p, ip_bytes, ip_len) == 0) {
      return 1;
    }
  }
  return 0;
}

static int cert_match_san_dns(const mbedtls_x509_crt *crt, const char *host, size_t host_len) {
  if ((crt->ext_types & MBEDTLS_X509_EXT_SUBJECT_ALT_NAME) == 0)
    return 0;
  for (const mbedtls_x509_sequence *cur = &crt->subject_alt_names; cur != NULL; cur = cur->next) {
    if (cur->buf.p == NULL)
      continue;
    int san_type = cur->buf.tag & MBEDTLS_ASN1_TAG_VALUE_MASK;
    if (san_type == MBEDTLS_X509_SAN_DNS_NAME &&
        match_dns_name((const char *)cur->buf.p, cur->buf.len, host, host_len)) {
      return 1;
    }
  }
  return 0;
}

static int cert_match_san_email(const mbedtls_x509_crt *crt, const char *email, size_t email_len) {
  if ((crt->ext_types & MBEDTLS_X509_EXT_SUBJECT_ALT_NAME) == 0 || has_embedded_nul((const uint8_t *)email, email_len))
    return 0;
  for (const mbedtls_x509_sequence *cur = &crt->subject_alt_names; cur != NULL; cur = cur->next) {
    if (cur->buf.p == NULL)
      continue;
    int san_type = cur->buf.tag & MBEDTLS_ASN1_TAG_VALUE_MASK;
    if (san_type == MBEDTLS_X509_SAN_RFC822_NAME && !has_embedded_nul(cur->buf.p, cur->buf.len) &&
        ascii_eq_ci((const char *)cur->buf.p, cur->buf.len, email, email_len)) {
      return 1;
    }
  }
  return 0;
}

static int cert_match_cn_dns(const mbedtls_x509_crt *crt, const char *host, size_t host_len) {
  for (const mbedtls_x509_name *name = &crt->subject; name != NULL; name = name->next) {
    if (MBEDTLS_OID_CMP(MBEDTLS_OID_AT_CN, &name->oid) == 0 && name->val.p != NULL &&
        match_dns_name((const char *)name->val.p, name->val.len, host, host_len)) {
      return 1;
    }
  }
  return 0;
}

static int cert_match_cn_ip(const mbedtls_x509_crt *crt, int af, const uint8_t *ip_bytes, size_t ip_len) {
  for (const mbedtls_x509_name *name = &crt->subject; name != NULL; name = name->next) {
    if (MBEDTLS_OID_CMP(MBEDTLS_OID_AT_CN, &name->oid) != 0 || name->val.p == NULL || name->val.len == 0u ||
        name->val.len >= 64u || has_embedded_nul(name->val.p, name->val.len)) {
      continue;
    }
    char cn_buf[64];
    memcpy(cn_buf, name->val.p, name->val.len);
    cn_buf[name->val.len] = '\0';
    uint8_t parsed[16];
    if (inet_pton(af, cn_buf, parsed) == 1 && memcmp(parsed, ip_bytes, ip_len) == 0)
      return 1;
  }
  return 0;
}

static int ike_cert_check_idir_match(const mbedtls_x509_crt *crt, const uint8_t *id_r, size_t id_r_len) {
  if (crt == NULL || id_r == NULL || id_r_len < 4u)
    return 0;
  uint8_t id_type = id_r[0];
  const uint8_t *data = id_r + 4u;
  size_t data_len = id_r_len - 4u;

  switch (id_type) {
  case IKE_ID_DER_ASN1_DN:
    return (crt->subject_raw.p != NULL && crt->subject_raw.len == data_len &&
            memcmp(crt->subject_raw.p, data, data_len) == 0);
  case IKE_ID_FQDN:
    if (data_len == 0u)
      return 0;
    if (cert_has_dns_or_ip_san(crt))
      return cert_match_san_dns(crt, (const char *)data, data_len);
    return cert_match_cn_dns(crt, (const char *)data, data_len);
  case IKE_ID_USER_FQDN:
    if (data_len == 0u)
      return 0;
    return cert_match_san_email(crt, (const char *)data, data_len);
  case IKE_ID_IPV4_ADDR:
    if (data_len != 4u)
      return 0;
    if (cert_has_dns_or_ip_san(crt))
      return cert_match_san_ip(crt, data, 4u);
    return cert_match_cn_ip(crt, AF_INET, data, 4u);
  case IKE_ID_IPV6_ADDR:
    if (data_len != 16u)
      return 0;
    if (cert_has_dns_or_ip_san(crt))
      return cert_match_san_ip(crt, data, 16u);
    return cert_match_cn_ip(crt, AF_INET6, data, 16u);
  default:
    return 0;
  }
}

static int ike_cert_check_server_host_match(const mbedtls_x509_crt *crt, const char *server_host) {
  if (crt == NULL || server_host == NULL || server_host[0] == '\0')
    return 0;

  char clean[256];
  size_t hlen = strlen(server_host);
  if (hlen >= sizeof(clean))
    return 0;
  if (hlen >= 2u && server_host[0] == '[' && server_host[hlen - 1u] == ']') {
    memcpy(clean, server_host + 1u, hlen - 2u);
    clean[hlen - 2u] = '\0';
    hlen -= 2u;
  } else {
    memcpy(clean, server_host, hlen + 1u);
  }
  if (hlen == 0u)
    return 0;

  uint8_t ip_bytes[16];
  if (inet_pton(AF_INET, clean, ip_bytes) == 1) {
    if (cert_has_dns_or_ip_san(crt))
      return cert_match_san_ip(crt, ip_bytes, 4u);
    return cert_match_cn_ip(crt, AF_INET, ip_bytes, 4u);
  }
  if (inet_pton(AF_INET6, clean, ip_bytes) == 1) {
    if (cert_has_dns_or_ip_san(crt))
      return cert_match_san_ip(crt, ip_bytes, 16u);
    return cert_match_cn_ip(crt, AF_INET6, ip_bytes, 16u);
  }

  if (cert_has_dns_or_ip_san(crt))
    return cert_match_san_dns(crt, clean, hlen);
  return cert_match_cn_dns(crt, clean, hlen);
}

static int oid_equals(const mbedtls_x509_buf *buf, const uint8_t *oid, size_t oid_len) {
  return (buf != NULL && buf->p != NULL && buf->len == oid_len && memcmp(buf->p, oid, oid_len) == 0);
}

static int ike_cert_check_usage(const mbedtls_x509_crt *crt) {
  if (crt == NULL)
    return 0;
  if ((crt->ext_types & MBEDTLS_X509_EXT_KEY_USAGE) != 0) {
    unsigned int allowed_ku = MBEDTLS_X509_KU_DIGITAL_SIGNATURE | MBEDTLS_X509_KU_NON_REPUDIATION;
    if ((crt->key_usage & allowed_ku) == 0u)
      return 0;
  }
  if ((crt->ext_types & MBEDTLS_X509_EXT_EXTENDED_KEY_USAGE) != 0) {
    int eku_ok = 0;
    for (const mbedtls_x509_sequence *cur = &crt->ext_key_usage; cur != NULL; cur = cur->next) {
      if (oid_equals(&cur->buf, k_oid_eku_server_auth, sizeof(k_oid_eku_server_auth)) ||
          oid_equals(&cur->buf, k_oid_eku_ipsec_end, sizeof(k_oid_eku_ipsec_end)) ||
          oid_equals(&cur->buf, k_oid_eku_ipsec_tunnel, sizeof(k_oid_eku_ipsec_tunnel)) ||
          oid_equals(&cur->buf, k_oid_eku_ipsec_ike, sizeof(k_oid_eku_ipsec_ike)) ||
          oid_equals(&cur->buf, k_oid_eku_ike_interm, sizeof(k_oid_eku_ike_interm)) ||
          oid_equals(&cur->buf, k_oid_eku_any, sizeof(k_oid_eku_any))) {
        eku_ok = 1;
        break;
      }
    }
    if (!eku_ok)
      return 0;
  }
  return 1;
}

int ike_cert_verify_server(ike_cert_credentials_t *creds, const uint8_t *const *der_certs, const size_t *der_lens,
                           size_t cert_count, const char *server_host, const uint8_t *id_r, size_t id_r_len,
                           int verify_name_and_usage, const uint8_t *hash_r, size_t hash_r_len,
                           mbedtls_md_type_t hash_md, const uint8_t *sig_r, size_t sig_r_len) {
  if (creds == NULL || !creds->has_trust_ca || der_certs == NULL || der_lens == NULL || cert_count == 0u ||
      hash_r == NULL || hash_r_len == 0u || sig_r == NULL || sig_r_len == 0u) {
    return IKE_CERT_ERR_VERIFY;
  }

  mbedtls_x509_crt peer_chain;
  mbedtls_x509_crt_init(&peer_chain);
  for (size_t i = 0u; i < cert_count; i++) {
    if (der_certs[i] == NULL || der_lens[i] == 0u) {
      mbedtls_x509_crt_free(&peer_chain);
      return IKE_CERT_ERR_VERIFY;
    }
    int prc = mbedtls_x509_crt_parse_der(&peer_chain, der_certs[i], der_lens[i]);
    if (prc != 0) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: responder DER cert[%zu] parse failed (rc=-0x%04x)", i,
                        (unsigned)(-prc));
      mbedtls_x509_crt_free(&peer_chain);
      return IKE_CERT_ERR_VERIFY;
    }
  }

  uint32_t vflags = 0u;
  int vrc = mbedtls_x509_crt_verify_with_profile(&peer_chain, &creds->trust_ca, NULL, &mbedtls_x509_crt_profile_default,
                                                 NULL, &vflags, NULL, NULL);
  if (vrc != 0 || vflags != 0u) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: server certificate chain/date verify failed flags=0x%08x",
                      (unsigned)vflags);
    mbedtls_x509_crt_free(&peer_chain);
    return IKE_CERT_ERR_VERIFY;
  }

  if (mbedtls_pk_get_type(&peer_chain.pk) != MBEDTLS_PK_RSA) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: server certificate public key is not RSA");
    mbedtls_x509_crt_free(&peer_chain);
    return IKE_CERT_ERR_VERIFY;
  }

  if (verify_name_and_usage) {
    if (!ike_cert_check_idir_match(&peer_chain, id_r, id_r_len)) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: responder IDir does not match server certificate");
      mbedtls_x509_crt_free(&peer_chain);
      return IKE_CERT_ERR_VERIFY;
    }
    if (!ike_cert_check_server_host_match(&peer_chain, server_host)) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: server host does not match certificate SAN/CN");
      mbedtls_x509_crt_free(&peer_chain);
      return IKE_CERT_ERR_VERIFY;
    }
    if (!ike_cert_check_usage(&peer_chain)) {
      tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: server certificate KU/EKU not valid for IPsec/IKE");
      mbedtls_x509_crt_free(&peer_chain);
      return IKE_CERT_ERR_VERIFY;
    }
  }

  mbedtls_rsa_context *srv_rsa = mbedtls_pk_rsa(peer_chain.pk);
  if (srv_rsa == NULL || sig_r_len != srv_rsa->len) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: SIG_R length mismatch (got=%zu expected=%zu)", sig_r_len,
                      srv_rsa != NULL ? srv_rsa->len : 0u);
    mbedtls_x509_crt_free(&peer_chain);
    return IKE_CERT_ERR_VERIFY;
  }

  /* RFC 2409 §5.1 signs raw HASH_R (MBEDTLS_MD_NONE); fall back to ASN.1 DigestInfo for non-standard peers. */
  int sig_rc = mbedtls_rsa_rsassa_pkcs1_v15_verify(srv_rsa, NULL, NULL, MBEDTLS_RSA_PUBLIC, MBEDTLS_MD_NONE,
                                                   (unsigned int)hash_r_len, hash_r, sig_r);
  if (sig_rc != 0 && hash_md != MBEDTLS_MD_NONE) {
    sig_rc = mbedtls_rsa_rsassa_pkcs1_v15_verify(srv_rsa, NULL, NULL, MBEDTLS_RSA_PUBLIC, hash_md,
                                                 (unsigned int)hash_r_len, hash_r, sig_r);
  }
  mbedtls_x509_crt_free(&peer_chain);

  if (sig_rc != 0) {
    tunnel_engine_log(ANDROID_LOG_ERROR, LOG_TAG, "IKE cert: server SIG_R signature verification failed");
    return IKE_CERT_ERR_VERIFY;
  }
  return IKE_CERT_OK;
}

static int is_password_error(int rc) {
  int high = -((-rc) & 0xFF80);
  int low = -((-rc) & 0x007F);
  return (rc == MBEDTLS_ERR_PK_PASSWORD_REQUIRED || rc == MBEDTLS_ERR_PK_PASSWORD_MISMATCH ||
          high == MBEDTLS_ERR_PK_PASSWORD_REQUIRED || high == MBEDTLS_ERR_PK_PASSWORD_MISMATCH ||
          high == MBEDTLS_ERR_PEM_PASSWORD_REQUIRED || high == MBEDTLS_ERR_PEM_PASSWORD_MISMATCH ||
          high == MBEDTLS_ERR_PKCS5_PASSWORD_MISMATCH || high == MBEDTLS_ERR_PKCS12_PASSWORD_MISMATCH ||
          low == MBEDTLS_ERR_PEM_PASSWORD_REQUIRED || low == MBEDTLS_ERR_PEM_PASSWORD_MISMATCH);
}

int ike_cert_normalize_private_key_pem(const uint8_t *raw, size_t raw_len, const char *passphrase, char *pem_out,
                                       size_t pem_cap) {
  if (raw == NULL || raw_len == 0u || raw_len > 65536u || pem_out == NULL || pem_cap < 64u)
    return IKE_CERT_ERR_INVALID;

  uint8_t *buf = (uint8_t *)malloc(raw_len + 1u);
  if (buf == NULL)
    return IKE_CERT_ERR_INVALID;
  memcpy(buf, raw, raw_len);
  buf[raw_len] = '\0';

  /* Trim trailing NULs for PEM detection while preserving exact binary length for DER. */
  size_t text_len = raw_len;
  while (text_len > 0u && buf[text_len - 1u] == '\0')
    text_len--;
  int looks_pem = (!has_embedded_nul(buf, text_len) && strstr((const char *)buf, "-----BEGIN ") != NULL);

  const unsigned char *pwd = (passphrase != NULL && passphrase[0] != '\0') ? (const unsigned char *)passphrase : NULL;
  size_t pwd_len = (pwd != NULL) ? strlen(passphrase) : 0u;

  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);
  int rc = looks_pem ? mbedtls_pk_parse_key(&pk, buf, text_len + 1u, pwd, pwd_len)
                     : mbedtls_pk_parse_key(&pk, raw, raw_len, pwd, pwd_len);
  mbedtls_platform_zeroize(buf, raw_len + 1u);
  free(buf);

  if (rc != 0) {
    mbedtls_pk_free(&pk);
    return is_password_error(rc) ? IKE_CERT_ERR_WRONG_PASSWORD : IKE_CERT_ERR_INVALID;
  }

  if (mbedtls_pk_get_type(&pk) != MBEDTLS_PK_RSA) {
    mbedtls_pk_free(&pk);
    return IKE_CERT_ERR_UNSUPPORTED_KEY;
  }

  memset(pem_out, 0, pem_cap);
  rc = mbedtls_pk_write_key_pem(&pk, (unsigned char *)pem_out, pem_cap);
  mbedtls_pk_free(&pk);
  if (rc != 0) {
    mbedtls_platform_zeroize(pem_out, pem_cap);
    return IKE_CERT_ERR_BUFFER;
  }
  return IKE_CERT_OK;
}
