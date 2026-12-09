#ifndef TUNNEL_FORGE_ESP_UDP_H
#define TUNNEL_FORGE_ESP_UDP_H

/*
 * ESP transport-mode keys and helpers: AES-CBC or 3DES-CBC + HMAC-SHA1-96 over UDP (RFC 3948)
 * or cleartext. enc_key/auth_key layout: first enc_key_len / auth_key_len bytes are encrypt/sign
 * material when split keys are used; see esp_udp.c.
 */

#include <mbedtls/cipher.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/md.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

enum {
  ESP_CIPHER_3DES_CBC = 3,
  ESP_CIPHER_AES_CBC = 12,
};

typedef struct {
  int rx_md_ready;
  int rx_cipher_ready;
  int tx_cipher_ready;
  int tx_md_ready;
  int drbg_ready;
  uint8_t rx_cipher_id;
  size_t rx_enc_len;
  uint8_t rx_enc_key[32];
  size_t rx_auth_len;
  uint8_t rx_auth_key[32];
  uint8_t tx_cipher_id;
  size_t tx_enc_len;
  uint8_t tx_enc_key[32];
  size_t tx_auth_len;
  uint8_t tx_auth_key[32];
  mbedtls_md_context_t rx_md;
  mbedtls_cipher_context_t rx_cipher;
  mbedtls_cipher_context_t tx_cipher;
  mbedtls_md_context_t tx_md;
  mbedtls_entropy_context entropy;
  mbedtls_ctr_drbg_context drbg;
} esp_crypto_cache_t;

typedef struct {
  // Outbound and inbound keys are stored back-to-back: 16+16 for AES or
  // 24+24 for 3DES.
  uint8_t enc_key[48];
  uint8_t auth_key[64];
  size_t enc_key_len;
  size_t auth_key_len;
  /** Negotiated IPsec ESP transform identifier (ESP_CIPHER_*). */
  uint8_t cipher;
  uint32_t spi_i;
  uint32_t spi_r;
  uint32_t seq_i;
  /** RFC4303-style sliding window (32 seqs); replay_top is highest seen. */
  uint32_t replay_bitmap;
  uint32_t replay_top;
  /**
   * Outbound SPI/key mapping: 0 = as negotiated (spi_i encrypt), 1 = swapped fallback when the
   * peer's Quick Mode direction does not match our first assumption.
   */
  uint8_t outbound_profile;
  /** Nonzero: ESP in UDP (RFC 3948), e.g. port 4500 with optional non-ESP marker prefix. */
  int udp_encap;
  /** Transport-mode inner IP protocol: 0 or 17 = UDP (L2TP); 115 = L2TPv3 over IP (RFC 3931). */
  uint8_t inner_proto;
  /** Outer peer address family (AF_INET or AF_INET6) and tunnel endpoint bytes for inner UDP checksums. */
  uint8_t ip_af;
  uint8_t ip_src[16];
  uint8_t ip_dst[16];
  /** Lazily initialized per-direction cipher/HMAC contexts; reset on struct copy, freed on close. */
  esp_crypto_cache_t cache;
  /** Optional framed transport hooks for Tier 2 root ESP-over-helper-pipe fallback (NULL on direct sockets). */
  void *io_ctx;
  int (*io_send)(void *ctx, const uint8_t *data, size_t len);
  int (*io_recv)(void *ctx, uint8_t *buf, size_t cap, int timeout_ms);
} esp_keys_t;

/** Reset cached crypto metadata after shallow struct copy without freeing the source contexts. */
void esp_keys_reset_cache(esp_keys_t *k);

/** Free cached mbedTLS contexts and zeroize all ESP keys in @p k. */
void esp_keys_cleanup(esp_keys_t *k);

/**
 * Decrypt/validate inbound ESP (or pass-through when enc_key_len == 0).
 * @param out_len in: capacity of @p out; out: plaintext length on success.
 */
int esp_try_decrypt(esp_keys_t *k, const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len);

/** After esp_try_decrypt returns -1, format the last failure reason for logs (single-threaded tunnel use). */
void esp_decrypt_last_fail_snprint(char *buf, size_t buflen);

/** Build ESP packet from plaintext L2TP payload and sendto @p peer. @return sendto byte count or -1. */
int esp_encrypt_send(int fd, esp_keys_t *k, const struct sockaddr *peer, socklen_t peer_len, const uint8_t *plain,
                     size_t plain_len);

void esp_reset_drop_counters(void);

void esp_log_drop_counters(const char *ctx, int reset_after_log);

/** True if datagram is single-byte 0xff NAT-T keepalive (not ESP). */
int esp_is_nat_keepalive_probe(const uint8_t *in, size_t in_len);

#endif
