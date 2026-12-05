#include "esp_udp.h"
#include "ipv6_dataplane.h"
#include "util_endian.h"

#include <assert.h>
#include <mbedtls/aes.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

void tunnel_engine_log(int priority, const char *tag, const char *format, ...) {
  (void)priority;
  (void)tag;
  (void)format;
}

static void test_esp_round_trip(uint8_t cipher, size_t key_len) {
  esp_keys_t sender = {
      .cipher = cipher,
      .enc_key_len = key_len,
      .auth_key_len = 20,
      .spi_i = 123,
      .seq_i = 1,
      .udp_encap = 1,
      .ip_af = AF_INET,
      .ip_src = {192, 0, 2, 1},
      .ip_dst = {192, 0, 2, 2},
  };
  esp_keys_t receiver = {
      .cipher = cipher,
      .enc_key_len = key_len,
      .auth_key_len = 20,
      .spi_r = sender.spi_i,
      .udp_encap = 1,
  };
  memset(sender.enc_key, 0x31, key_len);
  memset(sender.auth_key, 0x42, sender.auth_key_len);
  memcpy(receiver.enc_key + key_len, sender.enc_key, key_len);
  memcpy(receiver.auth_key + receiver.auth_key_len, sender.auth_key, receiver.auth_key_len);

  int sockets[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets) == 0);
  const uint8_t payload[] = {0x40, 0x02, 0, 10, 0, 1, 0, 1, 0xff, 0x03};
  int sent = esp_encrypt_send(sockets[0], &sender, NULL, 0, payload, sizeof(payload));
  assert(sent > 0);
  uint8_t datagram[128];
  assert(recv(sockets[1], datagram, sizeof(datagram), MSG_DONTWAIT) == sent);
  close(sockets[0]);
  close(sockets[1]);

  uint8_t plaintext[128];
  size_t plaintext_len = sizeof(plaintext);
  assert(esp_try_decrypt(&receiver, datagram, (size_t)sent, plaintext, &plaintext_len) == 0);
  assert(plaintext_len == sizeof(payload) && memcmp(plaintext, payload, plaintext_len) == 0);
  plaintext_len = sizeof(plaintext);
  assert(esp_try_decrypt(&receiver, datagram, (size_t)sent, plaintext, &plaintext_len) == -1);
  assert(sender.cache.tx_cipher_ready && sender.cache.tx_md_ready);
  assert(receiver.cache.rx_cipher_ready && receiver.cache.rx_md_ready);
  esp_keys_cleanup(&sender);
  esp_keys_cleanup(&receiver);
  assert(!sender.cache.tx_cipher_ready && !sender.cache.tx_md_ready);
  assert(!receiver.cache.rx_cipher_ready && !receiver.cache.rx_md_ready);
  assert(sender.enc_key[0] == 0 && receiver.enc_key[key_len] == 0);
}

static void test_esp_ipv6_forces_inner_udp_checksum(void) {
  esp_keys_t sender = {
      .cipher = ESP_CIPHER_AES_CBC,
      .enc_key_len = 16,
      .auth_key_len = 20,
      .spi_i = 0x22334455u,
      .seq_i = 1,
      .udp_encap = 1,
      .ip_af = AF_INET6,
      .ip_src = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2},
      .ip_dst = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1},
  };
  esp_keys_t receiver = {
      .cipher = ESP_CIPHER_AES_CBC,
      .enc_key_len = 16,
      .auth_key_len = 20,
      .spi_r = sender.spi_i,
      .udp_encap = 1,
  };
  memset(sender.enc_key, 0x51, 16);
  memset(sender.auth_key, 0x62, 20);
  memcpy(receiver.enc_key + 16, sender.enc_key, 16);
  memcpy(receiver.auth_key + 20, sender.auth_key, 20);

  int sockets[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets) == 0);
  const uint8_t payload[] = {0x40, 0x02, 0, 10, 0, 1, 0, 1, 0xff, 0x03};
  int sent = esp_encrypt_send(sockets[0], &sender, NULL, 0, payload, sizeof(payload));
  assert(sent > 8 + 16 + 12);
  uint8_t datagram[128];
  assert(recv(sockets[1], datagram, sizeof(datagram), MSG_DONTWAIT) == sent);
  close(sockets[0]);
  close(sockets[1]);

  /* Decrypt raw ESP ciphertext to verify inner UDP header has mandatory RFC 8200 IPv6 checksum != 0. */
  const size_t ct_len = (size_t)sent - 8u - 16u - 12u;
  uint8_t iv[16];
  uint8_t plain_inner[128];
  memcpy(iv, datagram + 8u, 16u);
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  assert(mbedtls_aes_setkey_dec(&aes, sender.enc_key, 128) == 0);
  assert(mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, ct_len, iv, datagram + 24u, plain_inner) == 0);
  mbedtls_aes_free(&aes);

  uint16_t udp_len = util_read_be16(plain_inner + 4u);
  uint16_t udp_csum = util_read_be16(plain_inner + 6u);
  assert(udp_len == (uint16_t)(8u + sizeof(payload)));
  assert(udp_csum != 0u);
  assert(tf_ipv6_l4_checksum(sender.ip_src, sender.ip_dst, 17u, plain_inner, udp_len) == 0xffffu);

  uint8_t decoded[128];
  size_t decoded_len = sizeof(decoded);
  assert(esp_try_decrypt(&receiver, datagram, (size_t)sent, decoded, &decoded_len) == 0);
  assert(decoded_len == sizeof(payload) && memcmp(decoded, payload, decoded_len) == 0);
  esp_keys_cleanup(&sender);
  esp_keys_cleanup(&receiver);
}

int main(void) {
  test_esp_round_trip(ESP_CIPHER_AES_CBC, 16);
  test_esp_round_trip(ESP_CIPHER_3DES_CBC, 24);
  test_esp_ipv6_forces_inner_udp_checksum();
  return 0;
}
