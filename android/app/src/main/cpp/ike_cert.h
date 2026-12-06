#ifndef TUNNEL_FORGE_IKE_CERT_H
#define TUNNEL_FORGE_IKE_CERT_H

/*
 * X.509 certificate and RSA signature helpers for IKEv1 RSA Signatures (RFC 2409 §5.1, RFC 4945).
 * Uses mbedTLS 2.28.9 (mbedx509 + mbedcrypto).
 */

#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>
#include <stddef.h>
#include <stdint.h>

#define IKE_CERT_OK 0
#define IKE_CERT_ERR_INVALID (-1)
#define IKE_CERT_ERR_VERIFY (-2)
#define IKE_CERT_ERR_WRONG_PASSWORD (-3)
#define IKE_CERT_ERR_UNSUPPORTED_KEY (-4)
#define IKE_CERT_ERR_BUFFER (-5)

typedef struct {
  mbedtls_x509_crt client_chain;
  mbedtls_pk_context client_key;
  mbedtls_x509_crt trust_ca;
  int has_client;
  int has_trust_ca;
  int has_custom_ca;
} ike_cert_credentials_t;

void ike_cert_init(ike_cert_credentials_t *creds);
void ike_cert_free(ike_cert_credentials_t *creds);

/**
 * Loads client X.509 certificate chain (PEM), matching RSA private key (PEM),
 * and trusted CA certificate bundle (custom CA PEM or AndroidCAStore PEM bundle).
 * Returns IKE_CERT_OK on success or IKE_CERT_ERR_INVALID on failure.
 */
int ike_cert_load(ike_cert_credentials_t *creds, const char *client_cert_pem, const char *client_key_pem,
                  const char *ca_cert_pem, int has_custom_ca);

/**
 * Signs raw IKEv1 HASH_I using RSASSA-PKCS1-v1_5 with MBEDTLS_MD_NONE (no ASN.1 DigestInfo),
 * matching RFC 2409 §5.1, Libreswan, strongSwan SIGN_RSA_EMSA_PKCS1_NULL, and Windows RRAS.
 */
int ike_cert_sign_ikev1_hash(ike_cert_credentials_t *creds, int (*f_rng)(void *, unsigned char *, size_t), void *p_rng,
                             const uint8_t *hash, size_t hash_len, uint8_t *sig_out, size_t sig_cap,
                             size_t *sig_len_out);

/**
 * Verifies responder DER certificate(s) against creds->trust_ca, optional RFC 4945/6125
 * IDir + server host + KU/EKU attributes when verify_name_and_usage != 0, and RSA SIG_R over HASH_R.
 */
int ike_cert_verify_server(ike_cert_credentials_t *creds, const uint8_t *const *der_certs, const size_t *der_lens,
                           size_t cert_count, const char *server_host, const uint8_t *id_r, size_t id_r_len,
                           int verify_name_and_usage, const uint8_t *hash_r, size_t hash_r_len,
                           mbedtls_md_type_t hash_md, const uint8_t *sig_r, size_t sig_r_len);

/**
 * Parses an encrypted or unencrypted RSA private key (PEM or DER, PKCS#1 or PKCS#8)
 * and writes an unencrypted PEM string to pem_out.
 * Returns IKE_CERT_OK, IKE_CERT_ERR_WRONG_PASSWORD, IKE_CERT_ERR_UNSUPPORTED_KEY,
 * IKE_CERT_ERR_BUFFER, or IKE_CERT_ERR_INVALID.
 */
int ike_cert_normalize_private_key_pem(const uint8_t *raw, size_t raw_len, const char *passphrase, char *pem_out,
                                       size_t pem_cap);

#endif
