#include "../../android/app/src/main/cpp/ikev1.c"
#include <assert.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <process.h>
#include <windows.h>
#else
#include <pthread.h>
#endif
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

static size_t build_test_mm2_packet(uint8_t *out, size_t cap, const uint8_t icookie[8], const uint8_t rcookie[8],
                                    uint16_t cipher, int include_bits, uint16_t bits, uint16_t hash, uint16_t auth,
                                    uint16_t group, uint16_t dup_type, uint16_t dup_val) {
  uint8_t attrs[32];
  size_t al = 0u;
  util_write_be16(attrs + al, 0x8001u);
  util_write_be16(attrs + al + 2u, cipher);
  al += 4u;
  if (include_bits) {
    util_write_be16(attrs + al, 0x800eu);
    util_write_be16(attrs + al + 2u, bits);
    al += 4u;
  }
  util_write_be16(attrs + al, 0x8002u);
  util_write_be16(attrs + al + 2u, hash);
  al += 4u;
  util_write_be16(attrs + al, 0x8003u);
  util_write_be16(attrs + al + 2u, auth);
  al += 4u;
  util_write_be16(attrs + al, 0x8004u);
  util_write_be16(attrs + al + 2u, group);
  al += 4u;
  if (dup_type != 0u) {
    util_write_be16(attrs + al, (uint16_t)(0x8000u | dup_type));
    util_write_be16(attrs + al + 2u, dup_val);
    al += 4u;
  }
  size_t t_len = 8u + al;
  size_t prop_len = 8u + t_len;
  size_t sa_len = 12u + prop_len;
  size_t total = 28u + sa_len;
  assert(cap >= total);
  memset(out, 0, total);
  memcpy(out, icookie, 8u);
  memcpy(out + 8u, rcookie, 8u);
  out[16] = IKE_PT_SA;
  out[17] = 0x10u;
  out[18] = IKE_EXCH_MAIN;
  out[19] = 0u;
  util_write_be32(out + 24u, (uint32_t)total);

  size_t o = 28u;
  out[o] = IKE_PT_NONE;
  util_write_be16(out + o + 2u, (uint16_t)sa_len);
  util_write_be32(out + o + 4u, 1u);
  util_write_be32(out + o + 8u, 1u);
  o += 12u;
  out[o] = IKE_PT_NONE;
  util_write_be16(out + o + 2u, (uint16_t)prop_len);
  out[o + 4u] = 1u;
  out[o + 5u] = 1u;
  out[o + 6u] = 0u;
  out[o + 7u] = 1u;
  o += 8u;
  out[o] = IKE_PT_NONE;
  util_write_be16(out + o + 2u, (uint16_t)t_len);
  out[o + 4u] = 1u;
  out[o + 5u] = 1u;
  o += 8u;
  memcpy(out + o, attrs, al);
  return total;
}

static void init_test_neg_rng(ike_neg_state_t *s) {
  memset(s, 0, sizeof(*s));
  s->fd = -1;
  mbedtls_dhm_init(&s->dhm);
  mbedtls_mpi_init(&s->P);
  mbedtls_mpi_init(&s->G);
  mbedtls_ecp_group_init(&s->ecp_grp);
  mbedtls_mpi_init(&s->ecdh_d);
  mbedtls_ecp_point_init(&s->ecdh_Q);
  mbedtls_ecp_point_init(&s->ecdh_Qp);
  mbedtls_mpi_init(&s->ecdh_z);
  s->ecdh_init = 1;
  mbedtls_entropy_init(&s->entropy);
  mbedtls_ctr_drbg_init(&s->ctr);
  s->rng_init = 1;
  const char *pers = "test_ike_dh";
  assert(mbedtls_ctr_drbg_seed(&s->ctr, mbedtls_entropy_func, &s->entropy, (const uint8_t *)pers, strlen(pers)) == 0);
}

static void free_test_neg_rng(ike_neg_state_t *s) { ike_neg_cleanup(s, 1); }

#ifdef _WIN32
typedef SOCKET mock_udp_sock_t;
#pragma push_macro("socket")
#pragma push_macro("bind")
#pragma push_macro("getsockname")
#pragma push_macro("sendto")
#pragma push_macro("poll")
#pragma push_macro("close")
#undef socket
#undef bind
#undef getsockname
#undef sendto
#undef poll
#undef close
static mock_udp_sock_t mock_udp_open_loopback(struct sockaddr_storage *addr_out, socklen_t *len_out) {
  WSADATA wsa;
  assert(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
  SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  assert(s != INVALID_SOCKET);
  struct sockaddr_in baddr;
  memset(&baddr, 0, sizeof(baddr));
  baddr.sin_family = AF_INET;
  baddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  baddr.sin_port = htons(0);
  assert(bind(s, (const struct sockaddr *)&baddr, (int)sizeof(baddr)) == 0);
  int sl = (int)sizeof(*addr_out);
  assert(getsockname(s, (struct sockaddr *)addr_out, &sl) == 0);
  *len_out = (socklen_t)sl;
  return s;
}
static int mock_udp_recvfrom_wait(mock_udp_sock_t s, uint8_t *buf, size_t cap, int timeout_ms,
                                  struct sockaddr_storage *from, socklen_t *from_len) {
  WSAPOLLFD pfd;
  pfd.fd = s;
  pfd.events = POLLIN;
  pfd.revents = 0;
  int pr = WSAPoll(&pfd, 1, timeout_ms);
  if (pr <= 0)
    return pr;
  int fl = (int)sizeof(*from);
  int n = recvfrom(s, (char *)buf, (int)cap, 0, (struct sockaddr *)from, &fl);
  if (n > 0)
    *from_len = (socklen_t)fl;
  return n;
}
static void mock_udp_sendto(mock_udp_sock_t s, const uint8_t *buf, size_t len, const struct sockaddr *to,
                            socklen_t to_len) {
  (void)sendto(s, (const char *)buf, (int)len, 0, to, (int)to_len);
}
static void mock_udp_close(mock_udp_sock_t s) {
  closesocket(s);
  WSACleanup();
}
#pragma pop_macro("close")
#pragma pop_macro("poll")
#pragma pop_macro("sendto")
#pragma pop_macro("getsockname")
#pragma pop_macro("bind")
#pragma pop_macro("socket")
#else
typedef int mock_udp_sock_t;
static mock_udp_sock_t mock_udp_open_loopback(struct sockaddr_storage *addr_out, socklen_t *len_out) {
  int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  assert(s >= 0);
  struct sockaddr_in baddr;
  memset(&baddr, 0, sizeof(baddr));
  baddr.sin_family = AF_INET;
  baddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  baddr.sin_port = htons(0);
  assert(bind(s, (const struct sockaddr *)&baddr, (socklen_t)sizeof(baddr)) == 0);
  *len_out = (socklen_t)sizeof(*addr_out);
  assert(getsockname(s, (struct sockaddr *)addr_out, len_out) == 0);
  return s;
}
static int mock_udp_recvfrom_wait(mock_udp_sock_t s, uint8_t *buf, size_t cap, int timeout_ms,
                                  struct sockaddr_storage *from, socklen_t *from_len) {
  struct pollfd pfd = {.fd = s, .events = POLLIN};
  int pr = poll(&pfd, 1, timeout_ms);
  if (pr <= 0)
    return pr;
  *from_len = (socklen_t)sizeof(*from);
  return (int)recvfrom(s, buf, cap, 0, (struct sockaddr *)from, from_len);
}
static void mock_udp_sendto(mock_udp_sock_t s, const uint8_t *buf, size_t len, const struct sockaddr *to,
                            socklen_t to_len) {
  (void)sendto(s, buf, len, 0, to, to_len);
}
static void mock_udp_close(mock_udp_sock_t s) { close(s); }
#endif

typedef struct {
  mock_udp_sock_t fd;
  int mode; /* 0 = send NO_PROPOSAL_CHOSEN to expanded MM1, 1 = drop oversized (>300B) MM1 */
  int rogue_group20;
  uint16_t reply_cipher;
  int reply_include_bits;
  uint16_t reply_bits;
  uint16_t reply_hash;
  uint16_t reply_group;
  size_t recv_count;
  size_t recv_lens[4];
  uint8_t recv_tcount[4];
} mock_legacy_peer_t;

static void mock_legacy_peer_run(mock_legacy_peer_t *m) {
  const uint8_t rcookie[8] = {0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8};
  for (int iter = 0; iter < 4; iter++) {
    uint8_t buf[2048];
    struct sockaddr_storage from;
    socklen_t from_len = (socklen_t)sizeof(from);
    int n = mock_udp_recvfrom_wait(m->fd, buf, sizeof(buf), 2000, &from, &from_len);
    if (n < 48)
      break;
    uint8_t tcount = buf[28 + 4 + 15];
    if (m->recv_count < 4u) {
      m->recv_lens[m->recv_count] = (size_t)n;
      m->recv_tcount[m->recv_count] = tcount;
      m->recv_count++;
    }
    if (tcount == 13u) {
      if (m->mode == 1)
        continue; /* Silently drop oversized 13-transform MM1. */
      uint8_t info[40];
      memset(info, 0, sizeof(info));
      memcpy(info, buf, 8u);
      memcpy(info + 8u, rcookie, 8u);
      info[16] = IKE_PT_NOTIFY;
      info[17] = 0x10u;
      info[18] = IKE_EXCH_INFO;
      info[19] = 0u;
      util_write_be32(info + 24u, (uint32_t)sizeof(info));
      info[28] = IKE_PT_NONE;
      util_write_be16(info + 30u, 12u);
      util_write_be32(info + 32u, 1u);
      info[36] = 1u;
      info[37] = 0u;
      util_write_be16(info + 38u, 14u); /* NO_PROPOSAL_CHOSEN */
      mock_udp_sendto(m->fd, info, sizeof(info), (struct sockaddr *)&from, from_len);
      continue;
    }
    if (tcount == 7u) {
      uint8_t mm2[128];
      uint16_t grp = m->rogue_group20 ? 20u : m->reply_group;
      size_t ml = build_test_mm2_packet(mm2, sizeof(mm2), buf, rcookie, m->reply_cipher, m->reply_include_bits,
                                        m->reply_bits, m->reply_hash, IKE_AUTH_PSK, grp, 0u, 0u);
      mock_udp_sendto(m->fd, mm2, ml, (struct sockaddr *)&from, from_len);
      break;
    }
  }
}

#ifdef _WIN32
static unsigned __stdcall mock_legacy_peer_thread(void *arg) {
  mock_legacy_peer_run((mock_legacy_peer_t *)arg);
  return 0u;
}
#else
static void *mock_legacy_peer_thread(void *arg) {
  mock_legacy_peer_run((mock_legacy_peer_t *)arg);
  return NULL;
}
#endif

static void run_mock_legacy_probe_test(int mode, int rogue_group20, uint16_t cipher, int include_bits, uint16_t bits,
                                       uint16_t hash, uint16_t group, int expect_parse_rc) {
  struct sockaddr_storage peer_ss;
  socklen_t peer_sl = 0;
  mock_udp_sock_t peer_fd = mock_udp_open_loopback(&peer_ss, &peer_sl);
  uint16_t peer_port = ntohs(((const struct sockaddr_in *)&peer_ss)->sin_port);

  mock_legacy_peer_t mock;
  memset(&mock, 0, sizeof(mock));
  mock.fd = peer_fd;
  mock.mode = mode;
  mock.rogue_group20 = rogue_group20;
  mock.reply_cipher = cipher;
  mock.reply_include_bits = include_bits;
  mock.reply_bits = bits;
  mock.reply_hash = hash;
  mock.reply_group = group;

#ifdef _WIN32
  uintptr_t th = _beginthreadex(NULL, 0u, mock_legacy_peer_thread, &mock, 0u, NULL);
  assert(th != 0u);
#else
  pthread_t th;
  assert(pthread_create(&th, NULL, mock_legacy_peer_thread, &mock) == 0);
#endif

  ike_session_t ike;
  esp_keys_t esp;
  memset(&ike, 0, sizeof(ike));
  memset(&esp, 0, sizeof(esp));
  ike_neg_state_t neg;
  init_test_neg_rng(&neg);
  neg.ike = &ike;
  neg.esp = &esp;
  neg.auth_method = IKE_AUTH_PSK;
  neg.in = (uint8_t *)malloc(IKE_MAX_MSG_BYTES);
  assert(neg.in != NULL);

  const ike_mm1_stage_t test_stages[2] = {
      {"loopback-primary", peer_port, 0u, 0, IKE_MM1_PRIMARY, 0, 250},
      {"loopback-primary-legacy", peer_port, 0u, 0, IKE_MM1_PRIMARY, 1, 500},
  };
  int mm2_len = ike_neg_probe_mm1_stages(&neg, &peer_ss, &peer_sl, 1u, test_stages, 2u);

#ifdef _WIN32
  assert(WaitForSingleObject((HANDLE)th, 5000) == WAIT_OBJECT_0);
  CloseHandle((HANDLE)th);
#else
  assert(pthread_join(th, NULL) == 0);
#endif
  mock_udp_close(peer_fd);

  assert(mm2_len >= 28);
  assert(neg.p1_offered_offset == IKE_P1_LEGACY_OFFSET);
  assert(neg.p1_offered_count == IKE_P1_LEGACY_COUNT);
  assert(mock.recv_count == 2u);
  assert(mock.recv_tcount[0] == 13u && mock.recv_lens[0] == 448u);
  assert(mock.recv_tcount[1] == 7u && mock.recv_lens[1] == 280u);
  assert(ike_neg_parse_mm2(&neg, mm2_len) == expect_parse_rc);
  if (expect_parse_rc == 0)
    assert(neg.dh_group == group);
  free_test_neg_rng(&neg);
}

int main(void) {
  uint8_t sa[1024];
  size_t n = build_p1_sa_for_auth_ex(sa, sizeof(sa), 0, IKE_AUTH_PSK, 0);
  assert(n == 372u && sa[15] == 13);
  size_t off = 16;
  for (unsigned i = 0; i < IKE_P1_TRANSFORM_COUNT; i++) {
    size_t len = util_read_be16(sa + off + 2);
    assert(len >= 8 && off + len <= n);
    assert(util_read_be16(sa + off + len - 2) == k_p1_transform_specs[i].dh_group);
    assert(sa[off] == (i == IKE_P1_TRANSFORM_COUNT - 1u ? IKE_PT_NONE : IKE_PT_T));
    off += len;
  }
  assert(off == n);

  uint8_t sa_rsa[1024];
  size_t n_rsa = build_p1_sa_for_auth_ex(sa_rsa, sizeof(sa_rsa), 0, IKE_AUTH_RSA_SIG, 0);
  assert(n_rsa == 372u && sa_rsa[15] == 13);
  off = 16u;
  for (unsigned i = 0; i < IKE_P1_TRANSFORM_COUNT; i++) {
    size_t len = util_read_be16(sa_rsa + off + 2);
    assert(util_read_be16(sa_rsa + off + len - 8) == 0x8003u);
    assert(util_read_be16(sa_rsa + off + len - 6) == IKE_AUTH_RSA_SIG);
    off += len;
  }
  assert(off == n_rsa);

  uint8_t sa_compat[1024];
  size_t n_compat = build_p1_sa_for_auth_ex(sa_compat, sizeof(sa_compat), 1, IKE_AUTH_PSK, 0);
  assert(n_compat == 528u && sa_compat[15] == 13);
  off = 16u;
  for (unsigned i = 0; i < IKE_P1_TRANSFORM_COUNT; i++) {
    size_t len = util_read_be16(sa_compat + off + 2);
    assert(len >= 20u && off + len <= n_compat);
    assert(sa_compat[off] == (i == IKE_P1_TRANSFORM_COUNT - 1u ? IKE_PT_NONE : IKE_PT_T));
    assert(util_read_be16(sa_compat + off + len - 12u) == 0x800bu);
    assert(util_read_be16(sa_compat + off + len - 10u) == 0x0001u);
    assert(util_read_be16(sa_compat + off + len - 8u) == 0x000cu);
    assert(util_read_be32(sa_compat + off + len - 4u) == 28800u);
    assert(util_read_be16(sa_compat + off + len - 14u) == k_p1_transform_specs[i].dh_group);
    off += len;
  }
  assert(off == n_compat);

  uint8_t icookie[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  uint8_t mm1_pkt[1024];
  size_t mm1_primary_len = ike_build_mm1_packet(mm1_pkt, sizeof(mm1_pkt), icookie, sa, n, IKE_MM1_PRIMARY);
  assert(mm1_primary_len == 448u);
  assert(util_read_be32(mm1_pkt + 24) == 448u);
  size_t mm1_compat_len = ike_build_mm1_packet(mm1_pkt, sizeof(mm1_pkt), icookie, sa_compat, n_compat, IKE_MM1_COMPAT);
  assert(mm1_compat_len == 684u);
  assert(util_read_be32(mm1_pkt + 24) == 684u);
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

  /* Legacy 7-transform SA wire layout preserves byte-exact compatibility sizes (204B/288B SA, 280B/444B MM1). */
  {
    uint8_t sa_leg[512], sa_leg_compat[512], mm1_leg[1024];
    const unsigned leg_groups[7] = {14, 14, 14, 14, 14, 2, 2};
    size_t n_leg = build_p1_sa_for_auth_ex(sa_leg, sizeof(sa_leg), 0, IKE_AUTH_PSK, 1);
    assert(n_leg == 204u && sa_leg[15] == 7);
    off = 16u;
    for (unsigned i = 0; i < 7u; i++) {
      size_t len = util_read_be16(sa_leg + off + 2u);
      assert(util_read_be16(sa_leg + off + len - 2u) == leg_groups[i]);
      assert(sa_leg[off] == (i == 6u ? IKE_PT_NONE : IKE_PT_T));
      off += len;
    }
    assert(off == n_leg);
    size_t n_leg_compat = build_p1_sa_for_auth_ex(sa_leg_compat, sizeof(sa_leg_compat), 1, IKE_AUTH_PSK, 1);
    assert(n_leg_compat == 288u && sa_leg_compat[15] == 7);
    assert(ike_build_mm1_packet(mm1_leg, sizeof(mm1_leg), icookie, sa_leg, n_leg, IKE_MM1_PRIMARY) == 280u);
    assert(ike_build_mm1_packet(mm1_leg, sizeof(mm1_leg), icookie, sa_leg_compat, n_leg_compat, IKE_MM1_COMPAT) ==
           444u);
  }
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
  assert(extract_mm2_p1_selection_slice(yamaha_mm2, sizeof(yamaha_mm2), IKE_AUTH_PSK, 0u, IKE_P1_TRANSFORM_COUNT, sa2,
                                        sizeof(sa2), &sa2_len, &p1_aes_bits, &p1_sha256, &dh_group, NULL) == 0);
  assert(sa2_len == 44 && p1_aes_bits == 128 && p1_sha256 == 0 && dh_group == 14);

  uint8_t std_mm2[72] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                         0x18, 0x01, 0x10, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0x00, 0x00,
                         0x00, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x20, 0x01,
                         0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x18, 0x04, 0x01, 0x00, 0x00, 0x80, 0x01, 0x00, 0x05,
                         0x80, 0x02, 0x00, 0x02, 0x80, 0x03, 0x00, 0x01, 0x80, 0x04, 0x00, 0x02};
  assert(extract_mm2_p1_selection_slice(std_mm2, sizeof(std_mm2), IKE_AUTH_PSK, 0u, IKE_P1_TRANSFORM_COUNT, sa2,
                                        sizeof(sa2), &sa2_len, &p1_aes_bits, &p1_sha256, &dh_group, NULL) == 0);
  assert(sa2_len == 40 && p1_aes_bits == 0 && p1_sha256 == 0 && dh_group == 2);

  std_mm2[48] = 0x99;
  assert(extract_mm2_p1_selection_slice(std_mm2, sizeof(std_mm2), IKE_AUTH_PSK, 0u, IKE_P1_TRANSFORM_COUNT, sa2,
                                        sizeof(sa2), &sa2_len, &p1_aes_bits, &p1_sha256, &dh_group, NULL) == -1);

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
    assert(extract_mm2_p1_selection_slice(rsa_mm2, sizeof(rsa_mm2), IKE_AUTH_RSA_SIG, 0u, IKE_P1_TRANSFORM_COUNT, sa2,
                                          sizeof(sa2), &sa2_len, &aes_bits, &sha256, &dh_group, &frag) == 0);
    assert(aes_bits == 256 && sha256 == 1 && dh_group == 14 && frag == 1);
    /* Must reject when PSK auth was expected. */
    assert(extract_mm2_p1_selection_slice(rsa_mm2, sizeof(rsa_mm2), IKE_AUTH_PSK, 0u, IKE_P1_TRANSFORM_COUNT, sa2,
                                          sizeof(sa2), &sa2_len, &aes_bits, &sha256, &dh_group, &frag) == -1);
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

  /* RFC 2408 §4.2 MM2 validation across all 13 offered tuples, legacy slice, and negative cases. */
  {
    const uint8_t rc[8] = {0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18};
    uint8_t mm2[128], sa_out[256];
    size_t sa_out_len = 0u;
    int aes_b = 0, s256 = 0;
    unsigned grp = 0u;
    for (size_t i = 0u; i < IKE_P1_TRANSFORM_COUNT; i++) {
      const p1_transform_spec_t *sp = &k_p1_transform_specs[i];
      size_t ml = build_test_mm2_packet(mm2, sizeof(mm2), icookie, rc, sp->cipher, sp->key_bits != 0u, sp->key_bits,
                                        sp->hash, IKE_AUTH_PSK, sp->dh_group, 0u, 0u);
      assert(extract_mm2_p1_selection_slice(mm2, ml, IKE_AUTH_PSK, 0u, IKE_P1_TRANSFORM_COUNT, sa_out, sizeof(sa_out),
                                            &sa_out_len, &aes_b, &s256, &grp, NULL) == 0);
      assert(aes_b == (int)sp->key_bits && s256 == (sp->hash == IKE_HASH_SHA2_256 ? 1 : 0) && grp == sp->dh_group);
      /* Legacy 7-transform slice accepts indices [6..12] and rejects groups 20/16/15 ([0..5]). */
      int leg_rc = extract_mm2_p1_selection_slice(mm2, ml, IKE_AUTH_PSK, IKE_P1_LEGACY_OFFSET, IKE_P1_LEGACY_COUNT,
                                                  sa_out, sizeof(sa_out), &sa_out_len, &aes_b, &s256, &grp, NULL);
      assert(leg_rc == (i >= IKE_P1_LEGACY_OFFSET ? 0 : -1));
    }
    /* Unoffered cross-products. */
    size_t ml = build_test_mm2_packet(mm2, sizeof(mm2), icookie, rc, 5u, 0, 0u, IKE_HASH_SHA2_256, IKE_AUTH_PSK, 20u,
                                      0u, 0u);
    assert(extract_mm2_p1_selection_slice(mm2, ml, IKE_AUTH_PSK, 0u, IKE_P1_TRANSFORM_COUNT, sa_out, sizeof(sa_out),
                                          &sa_out_len, &aes_b, &s256, &grp, NULL) == -1);
    ml = build_test_mm2_packet(mm2, sizeof(mm2), icookie, rc, 7u, 1, 256u, IKE_HASH_SHA1, IKE_AUTH_PSK, 20u, 0u, 0u);
    assert(extract_mm2_p1_selection_slice(mm2, ml, IKE_AUTH_PSK, 0u, IKE_P1_TRANSFORM_COUNT, sa_out, sizeof(sa_out),
                                          &sa_out_len, &aes_b, &s256, &grp, NULL) == -1);
    ml = build_test_mm2_packet(mm2, sizeof(mm2), icookie, rc, 7u, 1, 256u, IKE_HASH_SHA2_256, IKE_AUTH_PSK, 2u, 0u,
                               0u);
    assert(extract_mm2_p1_selection_slice(mm2, ml, IKE_AUTH_PSK, 0u, IKE_P1_TRANSFORM_COUNT, sa_out, sizeof(sa_out),
                                          &sa_out_len, &aes_b, &s256, &grp, NULL) == -1);
    /* 3DES with KEY_LENGTH=128 and AES without KEY_LENGTH. */
    ml = build_test_mm2_packet(mm2, sizeof(mm2), icookie, rc, 5u, 1, 128u, IKE_HASH_SHA1, IKE_AUTH_PSK, 14u, 0u, 0u);
    assert(extract_mm2_p1_selection_slice(mm2, ml, IKE_AUTH_PSK, 0u, IKE_P1_TRANSFORM_COUNT, sa_out, sizeof(sa_out),
                                          &sa_out_len, &aes_b, &s256, &grp, NULL) == -1);
    ml = build_test_mm2_packet(mm2, sizeof(mm2), icookie, rc, 7u, 0, 0u, IKE_HASH_SHA2_256, IKE_AUTH_PSK, 20u, 0u, 0u);
    assert(extract_mm2_p1_selection_slice(mm2, ml, IKE_AUTH_PSK, 0u, IKE_P1_TRANSFORM_COUNT, sa_out, sizeof(sa_out),
                                          &sa_out_len, &aes_b, &s256, &grp, NULL) == -1);
    /* Duplicate attributes (group, key length, cipher). */
    ml = build_test_mm2_packet(mm2, sizeof(mm2), icookie, rc, 7u, 1, 256u, IKE_HASH_SHA2_256, IKE_AUTH_PSK, 20u, 4u,
                               20u);
    assert(extract_mm2_p1_selection_slice(mm2, ml, IKE_AUTH_PSK, 0u, IKE_P1_TRANSFORM_COUNT, sa_out, sizeof(sa_out),
                                          &sa_out_len, &aes_b, &s256, &grp, NULL) == -1);
    ml = build_test_mm2_packet(mm2, sizeof(mm2), icookie, rc, 7u, 1, 256u, IKE_HASH_SHA2_256, IKE_AUTH_PSK, 20u, 14u,
                               128u);
    assert(extract_mm2_p1_selection_slice(mm2, ml, IKE_AUTH_PSK, 0u, IKE_P1_TRANSFORM_COUNT, sa_out, sizeof(sa_out),
                                          &sa_out_len, &aes_b, &s256, &grp, NULL) == -1);
    ml = build_test_mm2_packet(mm2, sizeof(mm2), icookie, rc, 7u, 1, 256u, IKE_HASH_SHA2_256, IKE_AUTH_PSK, 20u, 1u,
                               7u);
    assert(extract_mm2_p1_selection_slice(mm2, ml, IKE_AUTH_PSK, 0u, IKE_P1_TRANSFORM_COUNT, sa_out, sizeof(sa_out),
                                          &sa_out_len, &aes_b, &s256, &grp, NULL) == -1);
    /* Unsupported DH groups 1, 5, 19. */
    const uint16_t bad_groups[3] = {1u, 5u, 19u};
    for (size_t i = 0u; i < 3u; i++) {
      ml = build_test_mm2_packet(mm2, sizeof(mm2), icookie, rc, 7u, 1, 256u, IKE_HASH_SHA2_256, IKE_AUTH_PSK,
                                 bad_groups[i], 0u, 0u);
      assert(extract_mm2_p1_selection_slice(mm2, ml, IKE_AUTH_PSK, 0u, IKE_P1_TRANSFORM_COUNT, sa_out, sizeof(sa_out),
                                            &sa_out_len, &aes_b, &s256, &grp, NULL) == -1);
    }
  }

  /* Mock legacy responders: NO_PROPOSAL_CHOSEN inline retry, rogue group-20 rejection, and oversized MM1 drop fallback. */
  run_mock_legacy_probe_test(0, 0, 7u, 1, 128u, IKE_HASH_SHA1, 14u, 0);
  run_mock_legacy_probe_test(0, 1, 7u, 1, 256u, IKE_HASH_SHA2_256, 20u, -1);
  run_mock_legacy_probe_test(1, 0, 5u, 0, 0u, IKE_HASH_SHA1, 2u, 0);

  /* RFC 3526 prime framing/length checks. */
  {
    const uint8_t ff8[8] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    assert(sizeof(rfc3526_modp2048_p) == 256u && sizeof(rfc3526_modp3072_p) == 384u &&
           sizeof(rfc3526_modp4096_p) == 512u);
    assert(memcmp(rfc3526_modp2048_p, ff8, 8u) == 0 && memcmp(rfc3526_modp2048_p + 248u, ff8, 8u) == 0);
    assert(memcmp(rfc3526_modp3072_p, ff8, 8u) == 0 && memcmp(rfc3526_modp3072_p + 376u, ff8, 8u) == 0);
    assert(memcmp(rfc3526_modp4096_p, ff8, 8u) == 0 && memcmp(rfc3526_modp4096_p + 504u, ff8, 8u) == 0);
  }

  /* RFC 5903 §8.2 Group 20 (ECP-384) KAT vectors and negative KE checks. */
  {
    static const uint8_t d_i[48] = {0x09, 0x9f, 0x3c, 0x70, 0x34, 0xd4, 0xa2, 0xc6, 0x99, 0x88, 0x4d, 0x73,
                                    0xa3, 0x75, 0xa6, 0x7f, 0x76, 0x24, 0xef, 0x7c, 0x6b, 0x3c, 0x0f, 0x16,
                                    0x06, 0x47, 0xb6, 0x74, 0x14, 0xdc, 0xe6, 0x55, 0xe3, 0x5b, 0x53, 0x80,
                                    0x41, 0xe6, 0x49, 0xee, 0x3f, 0xae, 0xf8, 0x96, 0x78, 0x3a, 0xb1, 0x94};
    static const uint8_t g_i[96] = {
        0x66, 0x78, 0x42, 0xd7, 0xd1, 0x80, 0xac, 0x2c, 0xde, 0x6f, 0x74, 0xf3, 0x75, 0x51, 0xf5, 0x57,
        0x55, 0xc7, 0x64, 0x5c, 0x20, 0xef, 0x73, 0xe3, 0x16, 0x34, 0xfe, 0x72, 0xb4, 0xc5, 0x5e, 0xe6,
        0xde, 0x3a, 0xc8, 0x08, 0xac, 0xb4, 0xbd, 0xb4, 0xc8, 0x87, 0x32, 0xae, 0xe9, 0x5f, 0x41, 0xaa,
        0x94, 0x82, 0xed, 0x1f, 0xc0, 0xee, 0xb9, 0xca, 0xfc, 0x49, 0x84, 0x62, 0x5c, 0xcf, 0xc2, 0x3f,
        0x65, 0x03, 0x21, 0x49, 0xe0, 0xe1, 0x44, 0xad, 0xa0, 0x24, 0x18, 0x15, 0x35, 0xa0, 0xf3, 0x8e,
        0xeb, 0x9f, 0xcf, 0xf3, 0xc2, 0xc9, 0x47, 0xda, 0xe6, 0x9b, 0x4c, 0x63, 0x45, 0x73, 0xa8, 0x1c};
    static const uint8_t d_r[48] = {0x41, 0xcb, 0x07, 0x79, 0xb4, 0xbd, 0xb8, 0x5d, 0x47, 0x84, 0x67, 0x25,
                                    0xfb, 0xec, 0x3c, 0x94, 0x30, 0xfa, 0xb4, 0x6c, 0xc8, 0xdc, 0x50, 0x60,
                                    0x85, 0x5c, 0xc9, 0xbd, 0xa0, 0xaa, 0x29, 0x42, 0xe0, 0x30, 0x83, 0x12,
                                    0x91, 0x6b, 0x8e, 0xd2, 0x96, 0x0e, 0x4b, 0xd5, 0x5a, 0x74, 0x48, 0xfc};
    static const uint8_t g_r[96] = {
        0xe5, 0x58, 0xdb, 0xef, 0x53, 0xee, 0xcd, 0xe3, 0xd3, 0xfc, 0xcf, 0xc1, 0xae, 0xa0, 0x8a, 0x89,
        0xa9, 0x87, 0x47, 0x5d, 0x12, 0xfd, 0x95, 0x0d, 0x83, 0xcf, 0xa4, 0x17, 0x32, 0xbc, 0x50, 0x9d,
        0x0d, 0x1a, 0xc4, 0x3a, 0x03, 0x36, 0xde, 0xf9, 0x6f, 0xda, 0x41, 0xd0, 0x77, 0x4a, 0x35, 0x71,
        0xdc, 0xfb, 0xec, 0x7a, 0xac, 0xf3, 0x19, 0x64, 0x72, 0x16, 0x9e, 0x83, 0x84, 0x30, 0x36, 0x7f,
        0x66, 0xee, 0xbe, 0x3c, 0x6e, 0x70, 0xc4, 0x16, 0xdd, 0x5f, 0x0c, 0x68, 0x75, 0x9d, 0xd1, 0xff,
        0xf8, 0x3f, 0xa4, 0x01, 0x42, 0x20, 0x9d, 0xff, 0x5e, 0xaa, 0xd9, 0x6d, 0xb9, 0xe6, 0x38, 0x6c};
    static const uint8_t g_ir_x[48] = {0x11, 0x18, 0x73, 0x31, 0xc2, 0x79, 0x96, 0x2d, 0x93, 0xd6, 0x04, 0x24,
                                       0x3f, 0xd5, 0x92, 0xcb, 0x9d, 0x0a, 0x92, 0x6f, 0x42, 0x2e, 0x47, 0x18,
                                       0x75, 0x21, 0x28, 0x7e, 0x71, 0x56, 0xc5, 0xc4, 0xd6, 0x03, 0x13, 0x55,
                                       0x69, 0xb9, 0xe9, 0xd0, 0x9c, 0xf5, 0xd4, 0xa2, 0x70, 0xf5, 0x97, 0x46};

    ike_neg_state_t cli, srv;
    init_test_neg_rng(&cli);
    init_test_neg_rng(&srv);
    cli.dh_group = srv.dh_group = 20u;
    cli.pubkey_len = srv.pubkey_len = 96u;
    cli.shared_secret_len = srv.shared_secret_len = 48u;
    assert(mbedtls_ecp_group_load(&cli.ecp_grp, MBEDTLS_ECP_DP_SECP384R1) == 0);
    assert(mbedtls_ecp_group_load(&srv.ecp_grp, MBEDTLS_ECP_DP_SECP384R1) == 0);
    assert(mbedtls_mpi_read_binary(&cli.ecdh_d, d_i, sizeof(d_i)) == 0);
    assert(mbedtls_mpi_read_binary(&srv.ecdh_d, d_r, sizeof(d_r)) == 0);
    assert(mbedtls_ecp_mul(&cli.ecp_grp, &cli.ecdh_Q, &cli.ecdh_d, &cli.ecp_grp.G, mbedtls_ctr_drbg_random,
                           &cli.ctr) == 0);
    assert(mbedtls_ecp_mul(&srv.ecp_grp, &srv.ecdh_Q, &srv.ecdh_d, &srv.ecp_grp.G, mbedtls_ctr_drbg_random,
                           &srv.ctr) == 0);
    assert(mbedtls_mpi_write_binary(&cli.ecdh_Q.X, cli.pubkey, 48u) == 0 &&
           mbedtls_mpi_write_binary(&cli.ecdh_Q.Y, cli.pubkey + 48u, 48u) == 0);
    assert(mbedtls_mpi_write_binary(&srv.ecdh_Q.X, srv.pubkey, 48u) == 0 &&
           mbedtls_mpi_write_binary(&srv.ecdh_Q.Y, srv.pubkey + 48u, 48u) == 0);
    assert(memcmp(cli.pubkey, g_i, 96u) == 0 && memcmp(srv.pubkey, g_r, 96u) == 0);
    assert(ike_neg_compute_shared_secret(&cli, g_r, 96u) == 0);
    assert(ike_neg_compute_shared_secret(&srv, g_i, 96u) == 0);
    assert(cli.gxy_len == 48u && srv.gxy_len == 48u);
    assert(memcmp(cli.gxy, g_ir_x, 48u) == 0 && memcmp(srv.gxy, g_ir_x, 48u) == 0);
    assert(cli.ecdh_init == 0 && srv.ecdh_init == 0);
    free_test_neg_rng(&cli);
    free_test_neg_rng(&srv);

    /* Negative KE checks: 95B short, 97B with 0x04 prefix, all-zero/infinity, off-curve. */
    ike_neg_state_t bad;
    init_test_neg_rng(&bad);
    bad.dh_group = 20u;
    assert(ike_neg_setup_dh(&bad) == 0 && bad.pubkey_len == 96u && bad.shared_secret_len == 48u);
    assert(ike_neg_compute_shared_secret(&bad, g_r, 95u) == -1);
    uint8_t ke97[97];
    ke97[0] = 0x04u;
    memcpy(ke97 + 1u, g_r, 96u);
    assert(ike_neg_compute_shared_secret(&bad, ke97, sizeof(ke97)) == -1);
    uint8_t ke_zero[96];
    memset(ke_zero, 0, sizeof(ke_zero));
    assert(ike_neg_compute_shared_secret(&bad, ke_zero, sizeof(ke_zero)) == -1);
    uint8_t ke_off[96];
    memcpy(ke_off, g_r, 96u);
    ke_off[95] ^= 0x01u;
    assert(ike_neg_compute_shared_secret(&bad, ke_off, sizeof(ke_off)) == -1);
    free_test_neg_rng(&bad);
  }

  /* Client-to-peer DH round-trips verifying matching shared secrets for groups 20, 16, 15, 14, and 2. */
  {
    const unsigned groups[5] = {20u, 16u, 15u, 14u, 2u};
    const size_t pub_lens[5] = {96u, 512u, 384u, 256u, 128u};
    const size_t sec_lens[5] = {48u, 512u, 384u, 256u, 128u};
    for (size_t i = 0u; i < 5u; i++) {
      ike_neg_state_t a, b;
      init_test_neg_rng(&a);
      init_test_neg_rng(&b);
      a.dh_group = b.dh_group = groups[i];
      assert(ike_neg_setup_dh(&a) == 0 && ike_neg_setup_dh(&b) == 0);
      assert(a.pubkey_len == pub_lens[i] && b.pubkey_len == pub_lens[i]);
      assert(a.shared_secret_len == sec_lens[i] && b.shared_secret_len == sec_lens[i]);
      assert(ike_neg_compute_shared_secret(&a, b.pubkey, b.pubkey_len) == 0);
      assert(ike_neg_compute_shared_secret(&b, a.pubkey, a.pubkey_len) == 0);
      assert(a.gxy_len == sec_lens[i] && b.gxy_len == sec_lens[i]);
      assert(memcmp(a.gxy, b.gxy, sec_lens[i]) == 0);
      free_test_neg_rng(&a);
      free_test_neg_rng(&b);
    }
  }
  return 0;
}
