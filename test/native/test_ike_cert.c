/*
 * Unit tests for ike_cert.c: X.509 RSA keypair loading, IKEv1 raw-hash RSASSA-PKCS1-v1_5
 * sign/verify (+ DigestInfo fallback), RFC 4945/6125 IDir + SAN/CN + KU/EKU verification,
 * toggle behavior (verify_name_and_usage=1 vs 0), and private key PEM normalization.
 */
#include "ike_cert.h"
#include "ikev1_internal.h"

#include <assert.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecp.h>
#include <mbedtls/entropy.h>
#include <mbedtls/oid.h>
#include <mbedtls/pk.h>
#include <mbedtls/rsa.h>
#include <mbedtls/x509_crt.h>
#include <stdio.h>
#include <string.h>

void tunnel_engine_log(int prio, const char *tag, const char *fmt, ...) {
  (void)prio;
  (void)tag;
  (void)fmt;
}

static void gen_rsa_2048(mbedtls_pk_context *pk, mbedtls_ctr_drbg_context *ctr) {
  mbedtls_pk_init(pk);
  assert(mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA)) == 0);
  assert(mbedtls_rsa_gen_key(mbedtls_pk_rsa(*pk), mbedtls_ctr_drbg_random, ctr, 2048, 65537) == 0);
}

static void gen_ec_p256(mbedtls_pk_context *pk, mbedtls_ctr_drbg_context *ctr) {
  mbedtls_pk_init(pk);
  assert(mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) == 0);
  assert(mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(*pk), mbedtls_ctr_drbg_random, ctr) == 0);
}

static void mint_cert(mbedtls_pk_context *subj_key, mbedtls_pk_context *issuer_key, const char *subject,
                      const char *issuer, const char *serial_str, const char *not_before, const char *not_after,
                      int is_ca, unsigned int key_usage, const uint8_t *san_der, size_t san_len,
                      const uint8_t *eku_der, size_t eku_len, mbedtls_ctr_drbg_context *ctr, uint8_t *der_out,
                      size_t der_cap, size_t *der_len_out, char *pem_out, size_t pem_cap) {
  mbedtls_x509write_cert crt;
  mbedtls_mpi serial;
  mbedtls_x509write_crt_init(&crt);
  mbedtls_mpi_init(&serial);
  assert(mbedtls_mpi_read_string(&serial, 10, serial_str) == 0);

  mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
  mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
  mbedtls_x509write_crt_set_subject_key(&crt, subj_key);
  mbedtls_x509write_crt_set_issuer_key(&crt, issuer_key);
  assert(mbedtls_x509write_crt_set_subject_name(&crt, subject) == 0);
  assert(mbedtls_x509write_crt_set_issuer_name(&crt, issuer) == 0);
  assert(mbedtls_x509write_crt_set_serial(&crt, &serial) == 0);
  assert(mbedtls_x509write_crt_set_validity(&crt, not_before, not_after) == 0);
  assert(mbedtls_x509write_crt_set_basic_constraints(&crt, is_ca, is_ca ? 0 : -1) == 0);
  if (key_usage != 0u) {
    assert(mbedtls_x509write_crt_set_key_usage(&crt, key_usage) == 0);
  }
  if (san_der != NULL && san_len > 0u) {
    assert(mbedtls_x509write_crt_set_extension(&crt, MBEDTLS_OID_SUBJECT_ALT_NAME,
                                               MBEDTLS_OID_SIZE(MBEDTLS_OID_SUBJECT_ALT_NAME), 0, san_der,
                                               san_len) == 0);
  }
  if (eku_der != NULL && eku_len > 0u) {
    assert(mbedtls_x509write_crt_set_extension(&crt, MBEDTLS_OID_EXTENDED_KEY_USAGE,
                                               MBEDTLS_OID_SIZE(MBEDTLS_OID_EXTENDED_KEY_USAGE), 0, eku_der,
                                               eku_len) == 0);
  }

  if (der_out != NULL && der_len_out != NULL) {
    uint8_t tmp[4096];
    int dlen = mbedtls_x509write_crt_der(&crt, tmp, sizeof(tmp), mbedtls_ctr_drbg_random, ctr);
    assert(dlen > 0 && (size_t)dlen <= der_cap);
    memcpy(der_out, tmp + sizeof(tmp) - (size_t)dlen, (size_t)dlen);
    *der_len_out = (size_t)dlen;
  }
  if (pem_out != NULL && pem_cap > 0u) {
    assert(mbedtls_x509write_crt_pem(&crt, (unsigned char *)pem_out, pem_cap, mbedtls_ctr_drbg_random, ctr) == 0);
  }

  mbedtls_mpi_free(&serial);
  mbedtls_x509write_crt_free(&crt);
}

int main(void) {
  mbedtls_entropy_context entropy;
  mbedtls_ctr_drbg_context ctr;
  mbedtls_entropy_init(&entropy);
  mbedtls_ctr_drbg_init(&ctr);
  const char *pers = "test_ike_cert";
  assert(mbedtls_ctr_drbg_seed(&ctr, mbedtls_entropy_func, &entropy, (const uint8_t *)pers, strlen(pers)) == 0);

  /* Generate CA, untrusted CA, server, client, and EC keys. */
  mbedtls_pk_context ca_key, other_ca_key, srv_key, cli_key, ec_key;
  gen_rsa_2048(&ca_key, &ctr);
  gen_rsa_2048(&other_ca_key, &ctr);
  gen_rsa_2048(&srv_key, &ctr);
  gen_rsa_2048(&cli_key, &ctr);
  gen_ec_p256(&ec_key, &ctr);

  char ca_pem[4096], other_ca_pem[4096], cli_cert_pem[4096], cli_key_pem[4096], srv_key_pem[4096];
  assert(mbedtls_pk_write_key_pem(&cli_key, (unsigned char *)cli_key_pem, sizeof(cli_key_pem)) == 0);
  assert(mbedtls_pk_write_key_pem(&srv_key, (unsigned char *)srv_key_pem, sizeof(srv_key_pem)) == 0);

  /* Root CA & Untrusted CA */
  mint_cert(&ca_key, &ca_key, "CN=Test Root CA", "CN=Test Root CA", "1", "20200101000000", "20350101000000", 1,
            MBEDTLS_X509_KU_KEY_CERT_SIGN | MBEDTLS_X509_KU_CRL_SIGN, NULL, 0u, NULL, 0u, &ctr, NULL, 0u, NULL, ca_pem,
            sizeof(ca_pem));
  mint_cert(&other_ca_key, &other_ca_key, "CN=Untrusted CA", "CN=Untrusted CA", "2", "20200101000000", "20350101000000",
            1, MBEDTLS_X509_KU_KEY_CERT_SIGN | MBEDTLS_X509_KU_CRL_SIGN, NULL, 0u, NULL, 0u, &ctr, NULL, 0u, NULL,
            other_ca_pem, sizeof(other_ca_pem));

  /* Client cert signed by trusted CA */
  mint_cert(&cli_key, &ca_key, "CN=tunnelforge-client", "CN=Test Root CA", "10", "20200101000000", "20350101000000", 0,
            MBEDTLS_X509_KU_DIGITAL_SIGNATURE, NULL, 0u, NULL, 0u, &ctr, NULL, 0u, NULL, cli_cert_pem,
            sizeof(cli_cert_pem));

  /* 1. ike_cert_load succeeds with matching cert/key/CA and fails on mismatched key. */
  ike_cert_credentials_t creds;
  ike_cert_init(&creds);
  assert(ike_cert_load(&creds, cli_cert_pem, srv_key_pem, ca_pem, 1) == IKE_CERT_ERR_INVALID);
  assert(ike_cert_load(&creds, cli_cert_pem, cli_key_pem, ca_pem, 1) == IKE_CERT_OK);

  /* 2. Client raw-hash IKEv1 RSA signature round-trip. */
  uint8_t hash_i[32];
  for (size_t i = 0u; i < sizeof(hash_i); i++)
    hash_i[i] = (uint8_t)(0x30u + i);
  uint8_t sig_i[512];
  size_t sig_i_len = 0u;
  assert(ike_cert_sign_ikev1_hash(&creds, mbedtls_ctr_drbg_random, &ctr, hash_i, sizeof(hash_i), sig_i, sizeof(sig_i),
                                  &sig_i_len) == IKE_CERT_OK);
  assert(sig_i_len == 256u);
  assert(mbedtls_rsa_rsassa_pkcs1_v15_verify(mbedtls_pk_rsa(creds.client_chain.pk), NULL, NULL, MBEDTLS_RSA_PUBLIC,
                                             MBEDTLS_MD_NONE, (unsigned int)sizeof(hash_i), hash_i, sig_i) == 0);

  /* 3. Server cert with IPv4 SAN (188.121.122.51) + IPv6 SAN (2001:db8::1) + DNS wildcard SAN (*.vpn.example.com),
   *    KU=digitalSignature, EKU=serverAuth + ipsecIKE. */
  const uint8_t san_valid[] = {
      0x30, 0x2b,
      /* iPAddress (0x87) 188.121.122.51 */
      0x87, 0x04, 188, 121, 122, 51,
      /* iPAddress (0x87) 2001:db8::1 */
      0x87, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
      /* dNSName (0x82) "*.vpn.example.com" (17 bytes) */
      0x82, 0x11, '*', '.', 'v', 'p', 'n', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm',
  };
  const uint8_t eku_valid[] = {
      0x30, 0x14,
      0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, /* serverAuth */
      0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x11, /* ipsecIKE */
  };
  uint8_t srv_der[4096];
  size_t srv_der_len = 0u;
  mint_cert(&srv_key, &ca_key, "CN=188.121.122.51", "CN=Test Root CA", "20", "20200101000000", "20350101000000", 0,
            MBEDTLS_X509_KU_DIGITAL_SIGNATURE, san_valid, sizeof(san_valid), eku_valid, sizeof(eku_valid), &ctr,
            srv_der, sizeof(srv_der), &srv_der_len, NULL, 0u);

  /* Extract server subject_raw to build ID_DER_ASN1_DN responder ID payload. */
  mbedtls_x509_crt parsed_srv;
  mbedtls_x509_crt_init(&parsed_srv);
  assert(mbedtls_x509_crt_parse_der(&parsed_srv, srv_der, srv_der_len) == 0);
  uint8_t id_dn[256];
  id_dn[0] = IKE_ID_DER_ASN1_DN;
  id_dn[1] = id_dn[2] = id_dn[3] = 0u;
  memcpy(id_dn + 4u, parsed_srv.subject_raw.p, parsed_srv.subject_raw.len);
  size_t id_dn_len = 4u + parsed_srv.subject_raw.len;
  mbedtls_x509_crt_free(&parsed_srv);

  uint8_t hash_r[32];
  for (size_t i = 0u; i < sizeof(hash_r); i++)
    hash_r[i] = (uint8_t)(0x70u + i);
  uint8_t sig_r_raw[256], sig_r_digestinfo[256];
  assert(mbedtls_rsa_rsassa_pkcs1_v15_sign(mbedtls_pk_rsa(srv_key), mbedtls_ctr_drbg_random, &ctr, MBEDTLS_RSA_PRIVATE,
                                           MBEDTLS_MD_NONE, (unsigned int)sizeof(hash_r), hash_r, sig_r_raw) == 0);
  assert(mbedtls_rsa_rsassa_pkcs1_v15_sign(mbedtls_pk_rsa(srv_key), mbedtls_ctr_drbg_random, &ctr, MBEDTLS_RSA_PRIVATE,
                                           MBEDTLS_MD_SHA256, (unsigned int)sizeof(hash_r), hash_r,
                                           sig_r_digestinfo) == 0);

  const uint8_t *certs_arr[1] = {srv_der};
  size_t lens_arr[1] = {srv_der_len};

  /* Valid IPv4 SAN + ID_DER_ASN1_DN + raw IKEv1 sig passes. */
  assert(ike_cert_verify_server(&creds, certs_arr, lens_arr, 1u, "188.121.122.51", id_dn, id_dn_len, 1, hash_r,
                                sizeof(hash_r), MBEDTLS_MD_SHA256, sig_r_raw, sizeof(sig_r_raw)) == IKE_CERT_OK);
  /* DigestInfo fallback signature also passes. */
  assert(ike_cert_verify_server(&creds, certs_arr, lens_arr, 1u, "188.121.122.51", id_dn, id_dn_len, 1, hash_r,
                                sizeof(hash_r), MBEDTLS_MD_SHA256, sig_r_digestinfo,
                                sizeof(sig_r_digestinfo)) == IKE_CERT_OK);
  /* IPv6 bracketed literal matches IPv6 SAN. */
  assert(ike_cert_verify_server(&creds, certs_arr, lens_arr, 1u, "[2001:db8::1]", id_dn, id_dn_len, 1, hash_r,
                                sizeof(hash_r), MBEDTLS_MD_SHA256, sig_r_raw, sizeof(sig_r_raw)) == IKE_CERT_OK);
  /* Wildcard DNS SAN matches single label, rejects multi-label and bare domain. */
  assert(ike_cert_verify_server(&creds, certs_arr, lens_arr, 1u, "eu1.vpn.example.com", id_dn, id_dn_len, 1, hash_r,
                                sizeof(hash_r), MBEDTLS_MD_SHA256, sig_r_raw, sizeof(sig_r_raw)) == IKE_CERT_OK);
  assert(ike_cert_verify_server(&creds, certs_arr, lens_arr, 1u, "a.b.vpn.example.com", id_dn, id_dn_len, 1, hash_r,
                                sizeof(hash_r), MBEDTLS_MD_SHA256, sig_r_raw, sizeof(sig_r_raw)) ==
         IKE_CERT_ERR_VERIFY);
  assert(ike_cert_verify_server(&creds, certs_arr, lens_arr, 1u, "vpn.example.com", id_dn, id_dn_len, 1, hash_r,
                                sizeof(hash_r), MBEDTLS_MD_SHA256, sig_r_raw, sizeof(sig_r_raw)) ==
         IKE_CERT_ERR_VERIFY);

  /* ID_IPV4_ADDR responder ID also matches IPv4 SAN. */
  uint8_t id_ip4[8] = {IKE_ID_IPV4_ADDR, 0, 0, 0, 188, 121, 122, 51};
  assert(ike_cert_verify_server(&creds, certs_arr, lens_arr, 1u, "188.121.122.51", id_ip4, sizeof(id_ip4), 1, hash_r,
                                sizeof(hash_r), MBEDTLS_MD_SHA256, sig_r_raw, sizeof(sig_r_raw)) == IKE_CERT_OK);

  /* Mismatched host fails when verify_name_and_usage=1, passes when verify_name_and_usage=0. */
  assert(ike_cert_verify_server(&creds, certs_arr, lens_arr, 1u, "198.51.100.99", id_dn, id_dn_len, 1, hash_r,
                                sizeof(hash_r), MBEDTLS_MD_SHA256, sig_r_raw, sizeof(sig_r_raw)) ==
         IKE_CERT_ERR_VERIFY);
  assert(ike_cert_verify_server(&creds, certs_arr, lens_arr, 1u, "198.51.100.99", id_dn, id_dn_len, 0, hash_r,
                                sizeof(hash_r), MBEDTLS_MD_SHA256, sig_r_raw, sizeof(sig_r_raw)) == IKE_CERT_OK);

  /* Tampered SIG_R ALWAYS fails even when verify_name_and_usage=0. */
  uint8_t bad_sig[256];
  memcpy(bad_sig, sig_r_raw, sizeof(bad_sig));
  bad_sig[10] ^= 0x01u;
  assert(ike_cert_verify_server(&creds, certs_arr, lens_arr, 1u, "188.121.122.51", id_dn, id_dn_len, 0, hash_r,
                                sizeof(hash_r), MBEDTLS_MD_SHA256, bad_sig, sizeof(bad_sig)) == IKE_CERT_ERR_VERIFY);

  /* 4. Wrong EKU (clientAuth only): fails when verify_name_and_usage=1, passes when 0. */
  const uint8_t eku_client_only[] = {
      0x30, 0x0a,
      0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02, /* clientAuth */
  };
  uint8_t bad_eku_der[4096];
  size_t bad_eku_len = 0u;
  mint_cert(&srv_key, &ca_key, "CN=188.121.122.51", "CN=Test Root CA", "21", "20200101000000", "20350101000000", 0,
            MBEDTLS_X509_KU_DIGITAL_SIGNATURE, san_valid, sizeof(san_valid), eku_client_only, sizeof(eku_client_only),
            &ctr, bad_eku_der, sizeof(bad_eku_der), &bad_eku_len, NULL, 0u);
  const uint8_t *bad_eku_arr[1] = {bad_eku_der};
  size_t bad_eku_lens[1] = {bad_eku_len};
  assert(ike_cert_verify_server(&creds, bad_eku_arr, bad_eku_lens, 1u, "188.121.122.51", id_dn, id_dn_len, 1, hash_r,
                                sizeof(hash_r), MBEDTLS_MD_SHA256, sig_r_raw, sizeof(sig_r_raw)) ==
         IKE_CERT_ERR_VERIFY);
  assert(ike_cert_verify_server(&creds, bad_eku_arr, bad_eku_lens, 1u, "188.121.122.51", id_dn, id_dn_len, 0, hash_r,
                                sizeof(hash_r), MBEDTLS_MD_SHA256, sig_r_raw, sizeof(sig_r_raw)) == IKE_CERT_OK);

  /* 5. Expired server cert ALWAYS fails even when verify_name_and_usage=0. */
  uint8_t expired_der[4096];
  size_t expired_len = 0u;
  mint_cert(&srv_key, &ca_key, "CN=188.121.122.51", "CN=Test Root CA", "22", "20180101000000", "20190101000000", 0,
            MBEDTLS_X509_KU_DIGITAL_SIGNATURE, san_valid, sizeof(san_valid), eku_valid, sizeof(eku_valid), &ctr,
            expired_der, sizeof(expired_der), &expired_len, NULL, 0u);
  const uint8_t *exp_arr[1] = {expired_der};
  size_t exp_lens[1] = {expired_len};
  assert(ike_cert_verify_server(&creds, exp_arr, exp_lens, 1u, "188.121.122.51", id_dn, id_dn_len, 0, hash_r,
                                sizeof(hash_r), MBEDTLS_MD_SHA256, sig_r_raw, sizeof(sig_r_raw)) ==
         IKE_CERT_ERR_VERIFY);

  /* 6. Server cert signed by untrusted CA ALWAYS fails even when verify_name_and_usage=0. */
  uint8_t untrusted_der[4096];
  size_t untrusted_len = 0u;
  mint_cert(&srv_key, &other_ca_key, "CN=188.121.122.51", "CN=Untrusted CA", "23", "20200101000000", "20350101000000",
            0, MBEDTLS_X509_KU_DIGITAL_SIGNATURE, san_valid, sizeof(san_valid), eku_valid, sizeof(eku_valid), &ctr,
            untrusted_der, sizeof(untrusted_der), &untrusted_len, NULL, 0u);
  const uint8_t *unt_arr[1] = {untrusted_der};
  size_t unt_lens[1] = {untrusted_len};
  assert(ike_cert_verify_server(&creds, unt_arr, unt_lens, 1u, "188.121.122.51", id_dn, id_dn_len, 0, hash_r,
                                sizeof(hash_r), MBEDTLS_MD_SHA256, sig_r_raw, sizeof(sig_r_raw)) ==
         IKE_CERT_ERR_VERIFY);

  /* 7. Private key PEM/DER normalization: accepts RSA PEM & DER, rejects EC key and garbage. */
  char norm_pem[4096];
  assert(ike_cert_normalize_private_key_pem((const uint8_t *)cli_key_pem, strlen(cli_key_pem), NULL, norm_pem,
                                            sizeof(norm_pem)) == IKE_CERT_OK);
  assert(strstr(norm_pem, "-----BEGIN RSA PRIVATE KEY-----") != NULL);

  uint8_t key_der_buf[4096];
  int kder_len = mbedtls_pk_write_key_der(&cli_key, key_der_buf, sizeof(key_der_buf));
  assert(kder_len > 0);
  const uint8_t *kder = key_der_buf + sizeof(key_der_buf) - (size_t)kder_len;
  assert(ike_cert_normalize_private_key_pem(kder, (size_t)kder_len, NULL, norm_pem, sizeof(norm_pem)) == IKE_CERT_OK);

  char ec_key_pem[2048];
  assert(mbedtls_pk_write_key_pem(&ec_key, (unsigned char *)ec_key_pem, sizeof(ec_key_pem)) == 0);
  assert(ike_cert_normalize_private_key_pem((const uint8_t *)ec_key_pem, strlen(ec_key_pem), NULL, norm_pem,
                                            sizeof(norm_pem)) == IKE_CERT_ERR_UNSUPPORTED_KEY);

  const char *garbage = "not a key";
  assert(ike_cert_normalize_private_key_pem((const uint8_t *)garbage, strlen(garbage), NULL, norm_pem,
                                            sizeof(norm_pem)) == IKE_CERT_ERR_INVALID);

  ike_cert_free(&creds);
  mbedtls_pk_free(&ca_key);
  mbedtls_pk_free(&other_ca_key);
  mbedtls_pk_free(&srv_key);
  mbedtls_pk_free(&cli_key);
  mbedtls_pk_free(&ec_key);
  mbedtls_ctr_drbg_free(&ctr);
  mbedtls_entropy_free(&entropy);
  return 0;
}
