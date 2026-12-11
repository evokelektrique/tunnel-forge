#include "../../android/app/src/main/cpp/ikev1.c"
#include <assert.h>
void l2tp_root_init(l2tp_root_t *r) {
  if (r != NULL)
    memset(r, 0, sizeof(*r));
}
int l2tp_root_start(l2tp_root_t *r, const char *helper_path, int protect_vpn, const char *bind_iface,
                    const char *bind_iface_v6) {
  (void)r;
  (void)helper_path;
  (void)protect_vpn;
  (void)bind_iface;
  (void)bind_iface_v6;
  return TUNNEL_EXIT_ROOT_UNAVAILABLE;
}
void l2tp_root_stop(l2tp_root_t *r) { (void)r; }
void esp_keys_cleanup(esp_keys_t *k) { (void)k; }
int l2tp_root_open_udp(l2tp_root_t *r, uint8_t family, const uint8_t peer_ip[16], uint16_t remote_port,
                       uint16_t bind_local_port, int allow_ephemeral_fallback, uint8_t local_ip_out[16],
                       uint16_t *local_port_be_out, int *out_errno) {
  (void)r;
  (void)family;
  (void)peer_ip;
  (void)remote_port;
  (void)bind_local_port;
  (void)allow_ephemeral_fallback;
  (void)local_ip_out;
  (void)local_port_be_out;
  if (out_errno != NULL)
    *out_errno = ENOSYS;
  return -1;
}
int l2tp_root_connect_udp(l2tp_root_t *r, uint8_t family, const uint8_t peer_ip[16], uint16_t remote_port,
                          uint8_t local_ip_out[16], uint16_t *local_port_be_out, int *out_errno) {
  (void)r;
  (void)family;
  (void)peer_ip;
  (void)remote_port;
  (void)local_ip_out;
  (void)local_port_be_out;
  if (out_errno != NULL)
    *out_errno = ENOSYS;
  return -1;
}
int l2tp_root_udp_send(l2tp_root_t *r, const uint8_t *data, size_t len, int *out_errno) {
  (void)r;
  (void)data;
  (void)len;
  if (out_errno != NULL)
    *out_errno = ENOSYS;
  return -1;
}
int l2tp_root_udp_recv(l2tp_root_t *r, uint8_t *buf, size_t cap, int timeout_ms, int peek, int *out_errno) {
  (void)r;
  (void)buf;
  (void)cap;
  (void)timeout_ms;
  (void)peek;
  if (out_errno != NULL)
    *out_errno = ENOSYS;
  return -1;
}
int l2tp_root_set_encap(l2tp_root_t *r, int encap_type, int *out_errno) {
  (void)r;
  (void)encap_type;
  if (out_errno != NULL)
    *out_errno = ENOSYS;
  return -1;
}
int l2tp_root_xfrm_install(l2tp_root_t *r, const tf_l2tp_xfrm_spec_t *spec, int *out_errno) {
  (void)r;
  (void)spec;
  if (out_errno != NULL)
    *out_errno = ENOSYS;
  return -1;
}
void l2tp_root_xfrm_delete(l2tp_root_t *r) { (void)r; }
int l2tp_root_open_raw_proto(l2tp_root_t *r, uint8_t family, const uint8_t peer_ip[16], uint8_t ip_proto,
                             uint8_t local_ip_out[16], int *out_errno) {
  (void)r;
  (void)family;
  (void)peer_ip;
  (void)ip_proto;
  (void)local_ip_out;
  if (out_errno != NULL)
    *out_errno = ENOSYS;
  return -1;
}
int l2tp_root_open_raw_esp(l2tp_root_t *r, uint8_t family, const uint8_t peer_ip[16], int *out_errno) {
  (void)r;
  (void)family;
  (void)peer_ip;
  if (out_errno != NULL)
    *out_errno = ENOSYS;
  return -1;
}
int l2tp_root_start_stream(l2tp_root_t *r, int mode, int *out_errno) {
  (void)r;
  (void)mode;
  if (out_errno != NULL)
    *out_errno = ENOSYS;
  return -1;
}
int l2tp_root_ike_send_async(l2tp_root_t *r, const uint8_t *data, size_t len, int nat_t) {
  (void)r;
  (void)data;
  (void)len;
  (void)nat_t;
  return -1;
}
int l2tp_root_stream_send(void *ctx, const uint8_t *data, size_t len) {
  (void)ctx;
  (void)data;
  (void)len;
  return -1;
}
int l2tp_root_stream_recv_wait(void *ctx, uint8_t *buf, size_t cap, int timeout_ms) {
  (void)ctx;
  (void)buf;
  (void)cap;
  (void)timeout_ms;
  return -1;
}
int tunnel_should_stop(void) { return 0; }
int util_protect_fd(int fd) {
  (void)fd;
  return 0;
}
void tunnel_log(const char *fmt, ...) { (void)fmt; }
void tunnel_engine_log(int prio, const char *tag, const char *fmt, ...) {
  (void)prio;
  (void)tag;
  (void)fmt;
}
static size_t build_test_qm4_packet(uint8_t *out, size_t cap, const uint8_t icookie[8], const uint8_t rcookie[8],
                                    uint32_t qm_mid, uint16_t notify_type, int p1_aes, int use_sha256,
                                    const uint8_t *key, const uint8_t *iv_in, const uint8_t *skeyid_a,
                                    int tamper_hash) {
  size_t hlen = ike_hash_len(use_sha256);
  size_t hash_plen = 4u + hlen;
  size_t plain_len = hash_plen + 12u;
  uint8_t plain[48];
  memset(plain, 0, sizeof(plain));
  plain[0] = IKE_PT_NOTIFY;
  util_write_be16(plain + 2, (uint16_t)hash_plen);
  plain[hash_plen] = IKE_PT_NONE;
  util_write_be16(plain + hash_plen + 2u, 12u);
  util_write_be32(plain + hash_plen + 4u, 1u);
  plain[hash_plen + 8u] = 1u;
  plain[hash_plen + 9u] = 0u;
  util_write_be16(plain + hash_plen + 10u, notify_type);

  uint8_t hash_in[4u + 12u];
  util_write_be32(hash_in, qm_mid);
  memcpy(hash_in + 4u, plain + hash_plen, 12u);
  assert(ike_prf(use_sha256, skeyid_a, hlen, hash_in, sizeof(hash_in), plain + 4u) == 0);
  if (tamper_hash)
    plain[4] ^= 0xffu;

  uint8_t ct[80];
  size_t ct_len = 0u;
  uint8_t iv_tmp[16];
  int aes_bits = ike_effective_aes_bits(p1_aes);
  if (aes_bits != 0) {
    memcpy(iv_tmp, iv_in, 16u);
    assert(isakmp_aes_encrypt(key, aes_bits, iv_tmp, plain, plain_len, ct, sizeof(ct), &ct_len) == 0);
  } else {
    memcpy(iv_tmp, iv_in, 8u);
    assert(isakmp_3des_encrypt_cap(key, iv_tmp, plain, plain_len, ct, sizeof(ct), &ct_len) == 0);
  }

  size_t isakmp_len = 28u + ct_len;
  assert(cap >= 4u + isakmp_len);
  memset(out, 0, 4u);
  uint8_t *hdr = out + 4u;
  memcpy(hdr, icookie, 8u);
  memcpy(hdr + 8u, rcookie, 8u);
  hdr[16] = IKE_PT_HASH;
  hdr[17] = 0x10u;
  hdr[18] = IKE_EXCH_QUICK;
  hdr[19] = (uint8_t)(IKE_FLAG_ENC | IKE_FLAG_COMMIT);
  util_write_be32(hdr + 20u, qm_mid);
  util_write_be32(hdr + 24u, (uint32_t)isakmp_len);
  memcpy(hdr + 28u, ct, ct_len);
  return 4u + isakmp_len;
}
int main(void) {
  uint8_t sa[512];
  size_t n = build_p1_sa_for_auth(sa, sizeof(sa), 0, IKE_AUTH_PSK);
  assert(n == 204u && sa[15] == 7);
  size_t off = 16;
  const unsigned groups[] = {14, 14, 14, 14, 14, 2, 2};
  for (unsigned i = 0; i < 7; i++) {
    size_t len = util_read_be16(sa + off + 2);
    assert(len >= 8 && off + len <= n);
    assert(util_read_be16(sa + off + len - 2) == groups[i]);
    assert(sa[off] == (i == 6 ? IKE_PT_NONE : IKE_PT_T));
    off += len;
  }
  assert(off == n);

  uint8_t sa_rsa[512];
  size_t n_rsa = build_p1_sa_for_auth(sa_rsa, sizeof(sa_rsa), 0, IKE_AUTH_RSA_SIG);
  assert(n_rsa == 204u && sa_rsa[15] == 7);
  off = 16u;
  for (unsigned i = 0; i < 7; i++) {
    size_t len = util_read_be16(sa_rsa + off + 2);
    assert(util_read_be16(sa_rsa + off + len - 8) == 0x8003u);
    assert(util_read_be16(sa_rsa + off + len - 6) == IKE_AUTH_RSA_SIG);
    off += len;
  }
  assert(off == n_rsa);

  uint8_t sa_compat[512];
  size_t n_compat = build_p1_sa_for_auth(sa_compat, sizeof(sa_compat), 1, IKE_AUTH_PSK);
  assert(n_compat == 288u && sa_compat[15] == 7);
  off = 16u;
  for (unsigned i = 0; i < 7; i++) {
    size_t len = util_read_be16(sa_compat + off + 2);
    assert(len >= 20u && off + len <= n_compat);
    assert(sa_compat[off] == (i == 6 ? IKE_PT_NONE : IKE_PT_T));
    assert(util_read_be16(sa_compat + off + len - 12u) == 0x800bu);
    assert(util_read_be16(sa_compat + off + len - 10u) == 0x0001u);
    assert(util_read_be16(sa_compat + off + len - 8u) == 0x000cu);
    assert(util_read_be32(sa_compat + off + len - 4u) == 28800u);
    assert(util_read_be16(sa_compat + off + len - 14u) == groups[i]);
    off += len;
  }
  assert(off == n_compat);

  uint8_t icookie[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  uint8_t mm1_pkt[1024];
  size_t mm1_primary_len = ike_build_mm1_packet(mm1_pkt, sizeof(mm1_pkt), icookie, sa, n, IKE_MM1_PRIMARY);
  assert(mm1_primary_len == 280u);
  assert(util_read_be32(mm1_pkt + 24) == 280u);
  size_t mm1_compat_len = ike_build_mm1_packet(mm1_pkt, sizeof(mm1_pkt), icookie, sa_compat, n_compat, IKE_MM1_COMPAT);
  assert(mm1_compat_len == 444u);
  assert(util_read_be32(mm1_pkt + 24) == 444u);
  size_t walk = 28u;
  uint8_t np = mm1_pkt[16];
  int vid_count = 0;
  while (walk + 4u <= mm1_compat_len && np != IKE_PT_NONE) {
    uint16_t pl = util_read_be16(mm1_pkt + walk + 2u);
    assert(pl >= 4u && walk + pl <= mm1_compat_len);
    if (np == IKE_PT_VID)
      vid_count++;
    np = mm1_pkt[walk];
    walk += pl;
  }
  assert(walk == mm1_compat_len && np == IKE_PT_NONE && vid_count == 6);
  uint8_t dh[256] = {1};
  size_t size = 1;
  assert(normalize_dh_value(dh, &size, sizeof(dh), 128) == 0);
  assert(size == 128 && dh[127] == 1);
  /* A real HASH may end in zero. Decryption must not trim it with the padding. */
  uint8_t key[24] = {1}, iv[16] = {0}, plain[36] = {1}, encrypted[64], decoded[64], tail[16];
  plain[34] = 0x5e;
  size_t encrypted_len, decoded_len;
  assert(isakmp_aes_encrypt(key, 128, iv, plain, sizeof(plain), encrypted, sizeof(encrypted), &encrypted_len) == 0);
  memset(iv, 0, sizeof(iv));
  assert(isakmp_aes_decrypt(key, 128, iv, encrypted, encrypted_len, decoded, sizeof(decoded), &decoded_len, tail) == 0);
  assert(decoded_len >= sizeof(plain) && memcmp(decoded, plain, sizeof(plain)) == 0);
  memset(iv, 0, sizeof(iv));
  assert(isakmp_3des_encrypt_cap(key, iv, plain, sizeof(plain), encrypted, sizeof(encrypted), &encrypted_len) == 0);
  memset(iv, 0, sizeof(iv));
  assert(isakmp_3des_decrypt(key, iv, encrypted, encrypted_len, decoded, sizeof(decoded), &decoded_len, tail) == 0);
  assert(decoded_len >= sizeof(plain) && memcmp(decoded, plain, sizeof(plain)) == 0);

  /* Yamaha RTX1220 MM2 leaves Next Payload = Transform (3) on its single selected Transform. */
  const uint8_t yamaha_mm2[96] = {0x5f, 0xf1, 0x75, 0xc0, 0xdf, 0x9c, 0xeb, 0x36, 0x7c, 0x1e, 0x46, 0xe2, 0x8e, 0x73,
                                  0x84, 0x2c, 0x01, 0x10, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x60,
                                  0x0d, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
                                  0x00, 0x24, 0x01, 0x01, 0x00, 0x01, 0x03, 0x00, 0x00, 0x1c, 0x01, 0x01, 0x00, 0x00,
                                  0x80, 0x01, 0x00, 0x07, 0x80, 0x0e, 0x00, 0x80, 0x80, 0x02, 0x00, 0x02, 0x80, 0x03,
                                  0x00, 0x01, 0x80, 0x04, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x14, 0x4a, 0x13, 0x1c, 0x81,
                                  0x07, 0x03, 0x58, 0x45, 0x5c, 0x57, 0x28, 0xf2, 0x0e, 0x95, 0x45, 0x2f};
  uint8_t sa2[256];
  size_t sa2_len = 0;
  int p1_aes_bits = 0;
  int p1_sha256 = 0;
  unsigned dh_group = 0;
  assert(extract_mm2_p1_selection_ex(yamaha_mm2, sizeof(yamaha_mm2), IKE_AUTH_PSK, sa2, sizeof(sa2), &sa2_len,
                                     &p1_aes_bits, &p1_sha256, &dh_group, NULL) == 0);
  assert(sa2_len == 44 && p1_aes_bits == 128 && p1_sha256 == 0 && dh_group == 14);

  uint8_t std_mm2[72] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                         0x18, 0x01, 0x10, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0x00, 0x00,
                         0x00, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x20, 0x01,
                         0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x18, 0x04, 0x01, 0x00, 0x00, 0x80, 0x01, 0x00, 0x05,
                         0x80, 0x02, 0x00, 0x02, 0x80, 0x03, 0x00, 0x01, 0x80, 0x04, 0x00, 0x02};
  assert(extract_mm2_p1_selection_ex(std_mm2, sizeof(std_mm2), IKE_AUTH_PSK, sa2, sizeof(sa2), &sa2_len,
                                     &p1_aes_bits, &p1_sha256, &dh_group, NULL) == 0);
  assert(sa2_len == 40 && p1_aes_bits == 0 && p1_sha256 == 0 && dh_group == 2);

  std_mm2[48] = 0x99;
  assert(extract_mm2_p1_selection_ex(std_mm2, sizeof(std_mm2), IKE_AUTH_PSK, sa2, sizeof(sa2), &sa2_len,
                                     &p1_aes_bits, &p1_sha256, &dh_group, NULL) == -1);

  /* MM2 with AES-256 + SHA-256 + RSA_SIG + MODP2048 + Cisco/MS fragmentation VID. */
  {
    uint8_t rsa_mm2[100] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                            0x18, 0x01, 0x10, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64,
                            /* SA payload (len=48, next=VID) */
                            0x0d, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                            0x24, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1c, 0x01, 0x01, 0x00, 0x00, 0x80, 0x01,
                            0x00, 0x07, 0x80, 0x0e, 0x01, 0x00, 0x80, 0x02, 0x00, 0x04, 0x80, 0x03, 0x00, 0x03, 0x80,
                            0x04, 0x00, 0x0e,
                            /* VID payload (len=24, next=NONE): fragmentation VID */
                            0x00, 0x00, 0x00, 0x18, 0x40, 0x48, 0xb7, 0xd5, 0x6e, 0xbc, 0xe8, 0x85, 0x25, 0xe7, 0xde,
                            0x7f, 0x00, 0xd6, 0xc2, 0xd3, 0x80, 0x00, 0x00, 0x00};
    int aes_bits = 0, sha256 = 0, frag = 0;
    assert(extract_mm2_p1_selection_ex(rsa_mm2, sizeof(rsa_mm2), IKE_AUTH_RSA_SIG, sa2, sizeof(sa2), &sa2_len,
                                       &aes_bits, &sha256, &dh_group, &frag) == 0);
    assert(aes_bits == 256 && sha256 == 1 && dh_group == 14 && frag == 1);
    /* Must reject when PSK auth was expected. */
    assert(extract_mm2_p1_selection_ex(rsa_mm2, sizeof(rsa_mm2), IKE_AUTH_PSK, sa2, sizeof(sa2), &sa2_len, &aes_bits,
                                       &sha256, &dh_group, &frag) == -1);
  }

  /* AES-256 large (>2000B) encrypt/decrypt + RFC 2409 App B key expansion with SHA-1 SKEYID_e (20B -> 32B). */
  {
    uint8_t skeyid_e_sha1[20];
    memset(skeyid_e_sha1, 0x42, sizeof(skeyid_e_sha1));
    uint8_t aes256_key[32];
    assert(derive_p1_key(0, skeyid_e_sha1, sizeof(skeyid_e_sha1), aes256_key, sizeof(aes256_key)) == 0);
    uint8_t big_plain[2345];
    for (size_t i = 0u; i < sizeof(big_plain); i++)
      big_plain[i] = (uint8_t)(i * 13u + 7u);
    uint8_t big_ct[2400], big_dec[2400];
    uint8_t iv256[16] = {9}, iv256_copy[16] = {9}, iv256_out[16];
    size_t ct_len = 0u, dec_len = 0u;
    assert(isakmp_aes_encrypt(aes256_key, 256, iv256, big_plain, sizeof(big_plain), big_ct, sizeof(big_ct), &ct_len) ==
           0);
    assert(ct_len >= sizeof(big_plain) && (ct_len % 16u) == 0u);
    assert(isakmp_aes_decrypt(aes256_key, 256, iv256_copy, big_ct, ct_len, big_dec, sizeof(big_dec), &dec_len,
                              iv256_out) == 0);
    assert(dec_len == ct_len && memcmp(big_dec, big_plain, sizeof(big_plain)) == 0);
    assert(memcmp(iv256, iv256_out, 16u) == 0);
  }

  /* IKEv1 fragmentation split and reassembly: in-order, out-of-order + duplicate, and malformed rejection. */
  {
    uint8_t full[3200];
    memset(full, 0xAB, sizeof(full));
    memcpy(full, icookie, 8u);
    for (size_t i = 0u; i < 8u; i++)
      full[8u + i] = (uint8_t)(0x80u + i);
    full[16] = IKE_PT_ID;
    full[17] = 0x10u;
    full[18] = IKE_EXCH_MAIN;
    full[19] = IKE_FLAG_ENC;
    util_write_be32(full + 20u, 0u);
    util_write_be32(full + 24u, (uint32_t)sizeof(full));

    uint8_t f1[1300], f2[1300], f3[1300];
    size_t f1_len = 0u, f2_len = 0u, f3_len = 0u;
    assert(ike_build_fragment(full, sizeof(full), 1u, 1u, 0, 0u, 1160u, f1, sizeof(f1), &f1_len) == 0);
    assert(ike_build_fragment(full, sizeof(full), 1u, 2u, 0, 1160u, 1160u, f2, sizeof(f2), &f2_len) == 0);
    assert(ike_build_fragment(full, sizeof(full), 1u, 3u, 1, 2320u, sizeof(full) - 2320u, f3, sizeof(f3), &f3_len) ==
           0);

    uint8_t reassembled[4096];
    size_t reasm_len = 0u;
    ike_frag_reasm_t reasm;
    ike_frag_reasm_init(&reasm);
    assert(ike_frag_reasm_feed(&reasm, f1, f1_len, reassembled, sizeof(reassembled), &reasm_len) == 0);
    assert(ike_frag_reasm_feed(&reasm, f2, f2_len, reassembled, sizeof(reassembled), &reasm_len) == 0);
    assert(ike_frag_reasm_feed(&reasm, f3, f3_len, reassembled, sizeof(reassembled), &reasm_len) == 1);
    assert(reasm_len == sizeof(full) && memcmp(reassembled, full, sizeof(full)) == 0);

    /* Out-of-order + identical duplicate tolerance. */
    memset(reassembled, 0, sizeof(reassembled));
    reasm_len = 0u;
    assert(ike_frag_reasm_feed(&reasm, f3, f3_len, reassembled, sizeof(reassembled), &reasm_len) == 0);
    assert(ike_frag_reasm_feed(&reasm, f1, f1_len, reassembled, sizeof(reassembled), &reasm_len) == 0);
    assert(ike_frag_reasm_feed(&reasm, f1, f1_len, reassembled, sizeof(reassembled), &reasm_len) == 0);
    assert(ike_frag_reasm_feed(&reasm, f2, f2_len, reassembled, sizeof(reassembled), &reasm_len) == 1);
    assert(reasm_len == sizeof(full) && memcmp(reassembled, full, sizeof(full)) == 0);

    /* Reject frag_num == 0 and conflicting duplicate payload. */
    uint8_t bad_frag[1300];
    memcpy(bad_frag, f1, f1_len);
    bad_frag[34] = 0u;
    assert(ike_frag_reasm_feed(&reasm, bad_frag, f1_len, reassembled, sizeof(reassembled), &reasm_len) == -1);
    memcpy(bad_frag, f1, f1_len);
    assert(ike_frag_reasm_feed(&reasm, f1, f1_len, reassembled, sizeof(reassembled), &reasm_len) == 0);
    bad_frag[40] ^= 0xFFu;
    assert(ike_frag_reasm_feed(&reasm, bad_frag, f1_len, reassembled, sizeof(reassembled), &reasm_len) == -1);
    ike_frag_reasm_free(&reasm);
  }

  int fd1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  assert(fd1 >= 0);
  ike_disable_ipv4_pmtud(fd1);
  ike_try_bind_local_port(fd1, AF_INET, 0);

  struct sockaddr_storage lss;
  socklen_t lsl = sizeof(lss);
  assert(getsockname(fd1, (struct sockaddr *)&lss, &lsl) == 0);
  assert(lss.ss_family == AF_INET);
  uint16_t bound_port = ntohs(((struct sockaddr_in *)&lss)->sin_port);
  assert(bound_port != 0);

  int fd2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  assert(fd2 >= 0);
  ike_try_bind_local_port(fd2, AF_INET, bound_port);
  close(fd2);
  close(fd1);

  struct sockaddr_storage resolved;
  socklen_t resolved_len = sizeof(resolved);
  assert(resolve_udp("127.0.0.1", IKE_PORT, 0, &resolved, &resolved_len) == 0);
  assert(resolved.ss_family == AF_INET);
  assert(ntohs(((struct sockaddr_in *)&resolved)->sin_port) == IKE_PORT);

  struct sockaddr_storage resolved_list[8];
  socklen_t resolved_lens[8] = {0};
  size_t resolved_count = 0u;
  assert(resolve_udp_candidates("127.0.0.1", IKE_PORT, 0, resolved_list, resolved_lens, 8u, &resolved_count) == 0);
  assert(resolved_count == 1u);

  /* Bracketed IPv6 literal resolves when IPv6 is enabled and fails when disable_ipv6=1. */
  assert(resolve_udp_candidates("[::1]", IKE_PORT, 0, resolved_list, resolved_lens, 8u, &resolved_count) == 0);
  assert(resolved_count == 1u && resolved_list[0].ss_family == AF_INET6);
  assert(resolve_udp_candidates("[::1]", IKE_PORT, 1, resolved_list, resolved_lens, 8u, &resolved_count) != 0);

  /* build_p2_esp_sa proposes ENCAPSULATION_MODE=2 when !use4500 and 4 when use4500. */
  uint8_t p2_raw[128], p2_natt[128];
  size_t p2_raw_len = build_p2_esp_sa(p2_raw, sizeof(p2_raw), 0x11223344u, 0);
  size_t p2_natt_len = build_p2_esp_sa(p2_natt, sizeof(p2_natt), 0x11223344u, 1);
  assert(p2_raw_len > 40u && p2_raw_len == p2_natt_len);
  /* Transform 1 ENCAPSULATION_MODE attribute sits at offset 28..31, Transform 2 at 48..51. */
  assert(p2_raw[28] == 0x80u && p2_raw[29] == 0x04u && p2_raw[31] == 0x02u);
  assert(p2_natt[28] == 0x80u && p2_natt[29] == 0x04u && p2_natt[31] == 0x04u);
  assert(p2_raw[48] == 0x80u && p2_raw[49] == 0x04u && p2_raw[51] == 0x02u);
  assert(p2_natt[48] == 0x80u && p2_natt[49] == 0x04u && p2_natt[51] == 0x04u);

  /* 34-byte IPv6 natd_hash_ip_alg differs from 22-byte IPv4 natd_hash_ip_alg and is deterministic. */
  uint8_t natd_v4[32], natd_v6_a[32], natd_v6_b[32];
  size_t natd_v4_len = 0u, natd_v6_a_len = 0u, natd_v6_b_len = 0u;
  uint8_t rcookie[8] = {9, 10, 11, 12, 13, 14, 15, 16};
  uint8_t v6_addr[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1};
  natd_hash_ip_alg(0, icookie, rcookie, v6_addr, 4u, htons(500u), natd_v4, &natd_v4_len);
  natd_hash_ip_alg(0, icookie, rcookie, v6_addr, 16u, htons(500u), natd_v6_a, &natd_v6_a_len);
  natd_hash_ip_alg(0, icookie, rcookie, v6_addr, 16u, htons(500u), natd_v6_b, &natd_v6_b_len);
  assert(natd_v4_len == 20u && natd_v6_a_len == 20u && natd_v6_b_len == 20u);
  assert(memcmp(natd_v6_a, natd_v6_b, 20u) == 0);
  assert(memcmp(natd_v4, natd_v6_a, 20u) != 0);
  /* Verify RFC 3947 NAT-D encodes port in network byte order (htons(500u) -> {0x01, 0xF4}). */
  {
    uint8_t raw_in[22];
    memcpy(raw_in, icookie, 8u);
    memcpy(raw_in + 8u, rcookie, 8u);
    memcpy(raw_in + 16u, v6_addr, 4u);
    raw_in[20] = 0x01u;
    raw_in[21] = 0xF4u;
    uint8_t expected[32];
    ike_digest(0, raw_in, sizeof(raw_in), expected);
    assert(memcmp(natd_v4, expected, 20u) == 0);
  }

  int open_err = 0;
  int fd_open = ike_open_udp_socket(&resolved, resolved_len, 0u, 1, "test-loopback", &open_err);
  assert(fd_open >= 0 && open_err == 0);
  int so_err = -1;
  socklen_t so_len = (socklen_t)sizeof(so_err);
  assert(getsockopt(fd_open, SOL_SOCKET, SO_ERROR, &so_err, &so_len) == 0);
  assert(so_err == 0);
  close(fd_open);

  /* Oversized ciphertext must fail without writing past output capacity. */
  uint8_t oversized_ct[272] = {0};
  uint8_t dec_buf[1024];
  size_t dec_out_len = 0;
  uint8_t dec_iv_out[16];
  memset(dec_buf, 0xA5, sizeof(dec_buf));
  assert(isakmp_aes_decrypt(key, 128, iv, oversized_ct, sizeof(oversized_ct), dec_buf, 256u, &dec_out_len,
                            dec_iv_out) != 0);
  assert(dec_buf[256] == 0xA5);
  memset(dec_buf, 0xA5, sizeof(dec_buf));
  assert(isakmp_3des_decrypt(key, iv, oversized_ct, 264u, dec_buf, 256u, &dec_out_len, dec_iv_out) != 0);
  assert(dec_buf[256] == 0xA5);

  /* ESP keymat derivation must succeed for both IPv4 and IPv6 with debug keymat logging disabled. */
  esp_keys_t esp_out;
  memset(&esp_out, 0, sizeof(esp_out));
  uint8_t skd[20] = {1, 2, 3, 4};
  uint8_t ni[16] = {5}, nr[16] = {6};
  uint8_t ip_us[16] = {192, 0, 2, 1}, ip_peer[16] = {192, 0, 2, 2};
  assert(ike_install_esp_keymat_alg(&esp_out, 0, skd, sizeof(skd), 0x11223344u, 0x55667788u, ni, sizeof(ni), nr,
                                    sizeof(nr), ESP_CIPHER_AES_CBC, 16u, AF_INET, ip_us, ip_peer) == 0);
  assert(esp_out.ip_af == AF_INET);
  uint8_t ip6_us[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2};
  uint8_t ip6_peer[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1};
  assert(ike_install_esp_keymat_alg(&esp_out, 0, skd, sizeof(skd), 0x11223344u, 0x55667788u, ni, sizeof(ni), nr,
                                    sizeof(nr), ESP_CIPHER_AES_CBC, 16u, AF_INET6, ip6_us, ip6_peer) == 0);
  assert(esp_out.ip_af == AF_INET6 && memcmp(esp_out.ip_src, ip6_us, 16u) == 0 &&
         memcmp(esp_out.ip_dst, ip6_peer, 16u) == 0);
#if defined(TUNNEL_FORGE_DEBUG_ESP_KEYMAT) && TUNNEL_FORGE_DEBUG_ESP_KEYMAT
#error "TUNNEL_FORGE_DEBUG_ESP_KEYMAT must stay disabled in default builds"
#endif

  /* Encrypted ISAKMP Delete emits NAT-T prefix + AES-CBC HASH|DELETE(ESP)|DELETE(ISAKMP), and safe no-ops work. */
  {
    ike_session_t ike_empty;
    memset(&ike_empty, 0, sizeof(ike_empty));
    ike_empty.esp_fd = -1;
    ikev1_send_delete(&ike_empty, NULL);

    int fd_tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    int fd_rx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert(fd_tx >= 0 && fd_rx >= 0);

    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind_addr.sin_port = htons(0);
    assert(bind(fd_tx, (const struct sockaddr *)&bind_addr, (socklen_t)sizeof(bind_addr)) == 0);
    assert(bind(fd_rx, (const struct sockaddr *)&bind_addr, (socklen_t)sizeof(bind_addr)) == 0);

    struct sockaddr_storage tx_addr;
    socklen_t tx_len = (socklen_t)sizeof(tx_addr);
    assert(getsockname(fd_tx, (struct sockaddr *)&tx_addr, &tx_len) == 0);

    struct sockaddr_storage peer_addr;
    socklen_t peer_len = (socklen_t)sizeof(peer_addr);
    assert(getsockname(fd_rx, (struct sockaddr *)&peer_addr, &peer_len) == 0);

    ike_session_t ike;
    memset(&ike, 0, sizeof(ike));
    for (size_t i = 0; i < 8u; i++) {
      ike.icookie[i] = (uint8_t)(0x10u + i);
      ike.rcookie[i] = (uint8_t)(0x20u + i);
    }
    memset(ike.skeyid_a, 0x33u, 20u);
    ike.skeyid_a_len = 20u;
    memset(ike.skeyid_e, 0x44u, 20u);
    ike.skeyid_e_len = 20u;
    memset(ike.iv_phase1, 0x55u, sizeof(ike.iv_phase1));
    ike.nat_t = 1;
    ike.p1_aes = 1;
    ike.esp_fd = fd_tx;
    memcpy(&ike.peer, &peer_addr, peer_len);
    ike.peer_len = peer_len;

    esp_keys_t esp_del;
    memset(&esp_del, 0, sizeof(esp_del));
    esp_del.spi_r = 0xdeadbeefu;

    ikev1_send_delete(&ike, &esp_del);

    struct pollfd rx_pfd = {.fd = fd_rx, .events = POLLIN};
    assert(poll(&rx_pfd, 1, 1000) == 1);
    uint8_t wire[512];
    ssize_t n = recv(fd_rx, wire, sizeof(wire), 0);
    assert(n > 4 + 28);
    assert(util_read_be32(wire) == 0u);
    const uint8_t *hdr = wire + 4;
    size_t hdr_len = (size_t)n - 4u;
    assert(hdr[16] == IKE_PT_HASH && hdr[18] == IKE_EXCH_INFO && (hdr[19] & IKE_FLAG_ENC) != 0u);
    assert(util_read_be32(hdr + 24) == hdr_len);
    uint32_t mid = util_read_be32(hdr + 20);
    assert(mid != 0u);

    uint8_t aeskey[16];
    uint8_t iv[16];
    uint8_t iv_out[16];
    assert(derive_p1_key(0, ike.skeyid_e, 20u, aeskey, sizeof(aeskey)) == 0);
    qm_first_iv_alg(0, ike.iv_phase1, 16u, mid, iv);
    uint8_t plain[256];
    size_t plain_len = 0u;
    assert(isakmp_aes_decrypt(aeskey, 128, iv, hdr + 28, hdr_len - 28u, plain, sizeof(plain), &plain_len, iv_out) == 0);
    assert(plain_len >= 24u + 16u + 28u);
    assert(plain[0] == IKE_PT_DELETE && util_read_be16(plain + 2) == 24u);
    assert(plain[24] == IKE_PT_DELETE && util_read_be16(plain + 26) == 16u && plain[32] == 3u &&
           util_read_be32(plain + 36) == esp_del.spi_r);
    assert(plain[40] == IKE_PT_NONE && util_read_be16(plain + 42) == 28u && plain[48] == 1u &&
           memcmp(plain + 52, ike.icookie, 8u) == 0 && memcmp(plain + 60, ike.rcookie, 8u) == 0);

    uint8_t hash_in[4 + 44];
    util_write_be32(hash_in, mid);
    memcpy(hash_in + 4, plain + 24, 44u);
    uint8_t expected_hash[20];
    assert(prf_hmac_sha1(ike.skeyid_a, 20u, hash_in, sizeof(hash_in), expected_hash) == 0);
    assert(memcmp(plain + 4, expected_hash, 20u) == 0);

    /* Early NAT-T ESP packet (non-zero SPI) stops ike_qm3_finish_recv_loop without consuming the ESP packet. */
    const uint8_t fake_esp[16] = {0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 1};
    assert(sendto(fd_rx, fake_esp, sizeof(fake_esp), 0, (const struct sockaddr *)&tx_addr, tx_len) ==
           (ssize_t)sizeof(fake_esp));
    const uint8_t qm3_dummy[32] = {0};
    assert(ike_qm3_finish_recv_loop(fd_tx, NULL, (struct sockaddr *)&peer_addr, peer_len, qm3_dummy, sizeof(qm3_dummy),
                                    wire, sizeof(wire), 1, 1u, 128, 0, aeskey, NULL, ike.iv_phase1, ike.skeyid_a,
                                    ike.skeyid_a_len, ike.iv_phase1, ike.iv_phase1) == 0);
    uint8_t rx_after[64];
    ssize_t rn = recv(fd_tx, rx_after, sizeof(rx_after), MSG_DONTWAIT);
    assert(rn == (ssize_t)sizeof(fake_esp) && memcmp(rx_after, fake_esp, sizeof(fake_esp)) == 0);

    /* Commit-bit QM4 NOTIFY(CONNECTED=16384) over AES-128 returns 0 immediately, while tampered HASH is rejected. */
    uint8_t qm3_iv_out[16];
    memset(qm3_iv_out, 0x77u, sizeof(qm3_iv_out));
    uint32_t qm4_mid = 0x12345678u;
    uint8_t qm4_wire[128];
    size_t qm4_len = build_test_qm4_packet(qm4_wire, sizeof(qm4_wire), ike.icookie, ike.rcookie, qm4_mid,
                                           IKE_N_CONNECTED, 128, 0, aeskey, qm3_iv_out, ike.skeyid_a, 0);
    assert(qm4_len == 4u + 76u);
    uint16_t parsed_ntype = 0u;
    assert(ike_parse_qm4_notify(128, 0, aeskey, NULL, ike.skeyid_a, ike.skeyid_a_len, ike.iv_phase1, qm3_iv_out,
                                qm4_wire + 4u, (int)(qm4_len - 4u), qm4_mid, &parsed_ntype) == 1);
    assert(parsed_ntype == IKE_N_CONNECTED);
    assert(sendto(fd_rx, qm4_wire, qm4_len, 0, (const struct sockaddr *)&tx_addr, tx_len) == (ssize_t)qm4_len);
    assert(ike_qm3_finish_recv_loop(fd_tx, NULL, (struct sockaddr *)&peer_addr, peer_len, qm3_dummy, sizeof(qm3_dummy),
                                    wire, sizeof(wire), 1, qm4_mid, 128, 0, aeskey, NULL, ike.iv_phase1, ike.skeyid_a,
                                    ike.skeyid_a_len, ike.iv_phase1, qm3_iv_out) == 0);

    /* Commit-bit QM4 NOTIFY(CONNECTED=16384) over AES-256 + SHA-256 authenticates and returns 1. */
    uint8_t aes256_key[32], sk_a256[32];
    memset(aes256_key, 0x5au, sizeof(aes256_key));
    memset(sk_a256, 0x6bu, sizeof(sk_a256));
    size_t qm4_256_len = build_test_qm4_packet(qm4_wire, sizeof(qm4_wire), ike.icookie, ike.rcookie, qm4_mid,
                                               IKE_N_CONNECTED, 256, 1, aes256_key, qm3_iv_out, sk_a256, 0);
    parsed_ntype = 0u;
    assert(ike_parse_qm4_notify(256, 1, aes256_key, NULL, sk_a256, sizeof(sk_a256), ike.iv_phase1, qm3_iv_out,
                                qm4_wire + 4u, (int)(qm4_256_len - 4u), qm4_mid, &parsed_ntype) == 1);
    assert(parsed_ntype == IKE_N_CONNECTED);

    /* Tampered QM4 HASH fails verification. */
    size_t qm4_bad_len = build_test_qm4_packet(qm4_wire, sizeof(qm4_wire), ike.icookie, ike.rcookie, qm4_mid,
                                               IKE_N_CONNECTED, 128, 0, aeskey, qm3_iv_out, ike.skeyid_a, 1);
    assert(ike_parse_qm4_notify(128, 0, aeskey, NULL, ike.skeyid_a, ike.skeyid_a_len, ike.iv_phase1, qm3_iv_out,
                                qm4_wire + 4u, (int)(qm4_bad_len - 4u), qm4_mid, &parsed_ntype) == 0);

    /* Commit-bit QM4 NOTIFY(CONNECTED=16384) over 3DES (matching Windows RRAS) returns 0. */
    uint8_t deskey24[24];
    assert(derive_p1_key(0, ike.skeyid_e, 20u, deskey24, sizeof(deskey24)) == 0);
    size_t qm4_3des_len = build_test_qm4_packet(qm4_wire, sizeof(qm4_wire), ike.icookie, ike.rcookie, qm4_mid,
                                                IKE_N_CONNECTED, 0, 0, deskey24, qm3_iv_out, ike.skeyid_a, 0);
    assert(sendto(fd_rx, qm4_wire, qm4_3des_len, 0, (const struct sockaddr *)&tx_addr, tx_len) ==
           (ssize_t)qm4_3des_len);
    assert(ike_qm3_finish_recv_loop(fd_tx, NULL, (struct sockaddr *)&peer_addr, peer_len, qm3_dummy, sizeof(qm3_dummy),
                                    wire, sizeof(wire), 1, qm4_mid, 0, 0, NULL, deskey24, ike.iv_phase1, ike.skeyid_a,
                                    ike.skeyid_a_len, ike.iv_phase1, qm3_iv_out) == 0);

    /* Commit-bit QM4 error notify (< 16384) fails fast with -1. */
    size_t qm4_err_len = build_test_qm4_packet(qm4_wire, sizeof(qm4_wire), ike.icookie, ike.rcookie, qm4_mid, 14u, 128,
                                               0, aeskey, qm3_iv_out, ike.skeyid_a, 0);
    assert(sendto(fd_rx, qm4_wire, qm4_err_len, 0, (const struct sockaddr *)&tx_addr, tx_len) ==
           (ssize_t)qm4_err_len);
    assert(ike_qm3_finish_recv_loop(fd_tx, NULL, (struct sockaddr *)&peer_addr, peer_len, qm3_dummy, sizeof(qm3_dummy),
                                    wire, sizeof(wire), 1, qm4_mid, 128, 0, aeskey, NULL, ike.iv_phase1, ike.skeyid_a,
                                    ike.skeyid_a_len, ike.iv_phase1, qm3_iv_out) == -1);

    /* Phase 3 regressions: ike_send_recv_frag_ex skips NAT-T keepalives and ESP, ike_neg_recv_qm2 skips stale MM. */
    {
      const uint8_t keepalive_pkt[1] = {0xffu};
      const uint8_t esp_non_ike[12] = {0x12u, 0x34u, 0x56u, 0x78u, 0, 0, 0, 1, 0, 0, 0, 2};
      uint8_t valid_natt_ike[4 + 28];
      memset(valid_natt_ike, 0, sizeof(valid_natt_ike));
      memcpy(valid_natt_ike + 4u, ike.icookie, 8u);
      memcpy(valid_natt_ike + 12u, ike.rcookie, 8u);
      valid_natt_ike[4u + 16u] = IKE_PT_HASH;
      valid_natt_ike[4u + 17u] = 0x10u;
      valid_natt_ike[4u + 18u] = IKE_EXCH_QUICK;
      valid_natt_ike[4u + 19u] = IKE_FLAG_ENC;
      util_write_be32(valid_natt_ike + 4u + 24u, 28u);
      assert(sendto(fd_rx, keepalive_pkt, sizeof(keepalive_pkt), 0, (const struct sockaddr *)&tx_addr, tx_len) ==
             (ssize_t)sizeof(keepalive_pkt));
      assert(sendto(fd_rx, esp_non_ike, sizeof(esp_non_ike), 0, (const struct sockaddr *)&tx_addr, tx_len) ==
             (ssize_t)sizeof(esp_non_ike));
      assert(sendto(fd_rx, valid_natt_ike, sizeof(valid_natt_ike), 0, (const struct sockaddr *)&tx_addr, tx_len) ==
             (ssize_t)sizeof(valid_natt_ike));
      uint8_t req_dummy[28] = {0};
      uint8_t recv_buf[256] = {0};
      int rlen = ike_send_recv_frag_ex(fd_tx, NULL, (struct sockaddr *)&peer_addr, peer_len, req_dummy,
                                       sizeof(req_dummy), recv_buf, sizeof(recv_buf), 2000, 1, 0, 0u, NULL);
      assert(rlen == 28 && recv_buf[18] == IKE_EXCH_QUICK);

      /* Stale IKE_EXCH_MAIN in s->in before QM2 is skipped cleanly to return valid QM2 from socket. */
      ike_neg_state_t neg;
      uint8_t neg_in_buf[512] = {0};
      memset(&neg, 0, sizeof(neg));
      neg.fd = fd_tx;
      neg.ike = &ike;
      neg.in = neg_in_buf;
      neg.prefix = 1;
      memcpy(neg.in, ike.icookie, 8u);
      memcpy(neg.in + 8u, ike.rcookie, 8u);
      neg.in[18] = IKE_EXCH_MAIN;
      neg.in[19] = IKE_FLAG_ENC;
      util_write_be32(neg.in + 24u, 28u);
      assert(sendto(fd_rx, valid_natt_ike, sizeof(valid_natt_ike), 0, (const struct sockaddr *)&tx_addr, tx_len) ==
             (ssize_t)sizeof(valid_natt_ike));
      assert(ike_neg_recv_qm2(&neg, 28, 0) == 28 && neg.in[18] == IKE_EXCH_QUICK);
    }

    close(fd_tx);
    close(fd_rx);
  }

  /* ike_build_qm1_plaintext: IPv4 + NAT-OA + port 1701, IPv6 + NAT-OA, legacy fallback, and SHA-256. */
  {
    uint8_t sk_a[20];
    memset(sk_a, 0x66u, sizeof(sk_a));
    uint8_t ni_qm[16];
    memset(ni_qm, 0x88u, sizeof(ni_qm));
    uint8_t esp_sa[128];
    size_t esp_sa_len = build_p2_esp_sa(esp_sa, sizeof(esp_sa), 0x11223344u, 1);
    assert(esp_sa_len > 0u);
    uint8_t qm1[512];
    size_t qm1_len = 0u;
    uint32_t mid = 0xabcdef01u;

    /* 1) IPv4 + NAT-OA + IDci port 1701. */
    assert(ike_build_qm1_plaintext(0, sk_a, sizeof(sk_a), mid, esp_sa, esp_sa_len, ni_qm, sizeof(ni_qm), AF_INET, ip_us,
                                   4u, ip_peer, 4u, 17u, L2TP_PORT, L2TP_PORT, 1, qm1, sizeof(qm1), &qm1_len) == 0);
    size_t expected_v4 = 24u + (4u + esp_sa_len) + (4u + 16u) + 12u + 12u + 12u + 12u;
    assert(qm1_len == expected_v4);
    assert(qm1[0] == IKE_PT_SA && util_read_be16(qm1 + 2u) == 24u);
    size_t off_ni = 24u + 4u + esp_sa_len;
    assert(qm1[24] == IKE_PT_NONCE && qm1[off_ni] == IKE_PT_ID);
    size_t off_idci = off_ni + 4u + 16u;
    assert(qm1[off_idci] == IKE_PT_ID && util_read_be16(qm1 + off_idci + 2u) == 12u);
    assert(qm1[off_idci + 4u] == 1u && qm1[off_idci + 5u] == 17u && util_read_be16(qm1 + off_idci + 6u) == 1701u);
    assert(memcmp(qm1 + off_idci + 8u, ip_us, 4u) == 0);
    size_t off_idcr = off_idci + 12u;
    assert(qm1[off_idcr] == IKE_PT_NAT_OA && util_read_be16(qm1 + off_idcr + 2u) == 12u);
    assert(qm1[off_idcr + 4u] == 1u && qm1[off_idcr + 5u] == 17u && util_read_be16(qm1 + off_idcr + 6u) == 1701u);
    assert(memcmp(qm1 + off_idcr + 8u, ip_peer, 4u) == 0);
    size_t off_noai = off_idcr + 12u;
    assert(qm1[off_noai] == IKE_PT_NAT_OA && util_read_be16(qm1 + off_noai + 2u) == 12u);
    assert(qm1[off_noai + 4u] == 1u && util_read_be16(qm1 + off_noai + 6u) == 0u &&
           memcmp(qm1 + off_noai + 8u, ip_us, 4u) == 0);
    size_t off_noar = off_noai + 12u;
    assert(qm1[off_noar] == IKE_PT_NONE && util_read_be16(qm1 + off_noar + 2u) == 12u);
    assert(qm1[off_noar + 4u] == 1u && util_read_be16(qm1 + off_noar + 6u) == 0u &&
           memcmp(qm1 + off_noar + 8u, ip_peer, 4u) == 0);
    uint8_t h1_in[516], h1_exp[32];
    util_write_be32(h1_in, mid);
    memcpy(h1_in + 4u, qm1 + 24u, qm1_len - 24u);
    assert(prf_hmac_sha1(sk_a, sizeof(sk_a), h1_in, 4u + qm1_len - 24u, h1_exp) == 0);
    assert(memcmp(qm1 + 4u, h1_exp, 20u) == 0);

    /* 2) IPv6 + NAT-OA (24-byte NAT-OA payloads). */
    assert(ike_build_qm1_plaintext(0, sk_a, sizeof(sk_a), mid, esp_sa, esp_sa_len, ni_qm, sizeof(ni_qm), AF_INET6,
                                   ip6_us, 16u, ip6_peer, 16u, 17u, L2TP_PORT, L2TP_PORT, 1, qm1, sizeof(qm1),
                                   &qm1_len) == 0);
    assert(qm1_len == 24u + (4u + esp_sa_len) + (4u + 16u) + 24u + 24u + 24u + 24u);
    size_t off_v6_noar = qm1_len - 24u;
    assert(qm1[off_v6_noar] == IKE_PT_NONE && util_read_be16(qm1 + off_v6_noar + 2u) == 24u &&
           qm1[off_v6_noar + 4u] == 5u && memcmp(qm1 + off_v6_noar + 8u, ip6_peer, 16u) == 0);
    util_write_be32(h1_in, mid);
    memcpy(h1_in + 4u, qm1 + 24u, qm1_len - 24u);
    assert(prf_hmac_sha1(sk_a, sizeof(sk_a), h1_in, 4u + qm1_len - 24u, h1_exp) == 0);
    assert(memcmp(qm1 + 4u, h1_exp, 20u) == 0);

    /* 3) Legacy mode: IDci port 0, no NAT-OA, IDcr terminates chain. */
    assert(ike_build_qm1_plaintext(0, sk_a, sizeof(sk_a), mid, esp_sa, esp_sa_len, ni_qm, sizeof(ni_qm), AF_INET, ip_us,
                                   4u, ip_peer, 4u, 17u, 0u, L2TP_PORT, 0, qm1, sizeof(qm1), &qm1_len) == 0);
    assert(qm1_len == 24u + (4u + esp_sa_len) + (4u + 16u) + 12u + 12u);
    assert(util_read_be16(qm1 + off_idci + 6u) == 0u);
    assert(qm1[off_idcr] == IKE_PT_NONE);
    util_write_be32(h1_in, mid);
    memcpy(h1_in + 4u, qm1 + 24u, qm1_len - 24u);
    assert(prf_hmac_sha1(sk_a, sizeof(sk_a), h1_in, 4u + qm1_len - 24u, h1_exp) == 0);
    assert(memcmp(qm1 + 4u, h1_exp, 20u) == 0);

    /* 4) SHA-256 Phase 1 + IPv4 NAT-OA produces 36-byte HASH(1) payload. */
    uint8_t sk_a256[32];
    memset(sk_a256, 0x77u, sizeof(sk_a256));
    assert(ike_build_qm1_plaintext(1, sk_a256, sizeof(sk_a256), mid, esp_sa, esp_sa_len, ni_qm, sizeof(ni_qm), AF_INET,
                                   ip_us, 4u, ip_peer, 4u, 17u, L2TP_PORT, L2TP_PORT, 1, qm1, sizeof(qm1),
                                   &qm1_len) == 0);
    assert(qm1_len == 36u + (4u + esp_sa_len) + (4u + 16u) + 12u + 12u + 12u + 12u);
    assert(qm1[0] == IKE_PT_SA && util_read_be16(qm1 + 2u) == 36u);
    util_write_be32(h1_in, mid);
    memcpy(h1_in + 4u, qm1 + 36u, qm1_len - 36u);
    assert(ike_prf(1, sk_a256, sizeof(sk_a256), h1_in, 4u + qm1_len - 36u, h1_exp) == 0);
    assert(memcmp(qm1 + 4u, h1_exp, 32u) == 0);
  }
  return 0;
}
