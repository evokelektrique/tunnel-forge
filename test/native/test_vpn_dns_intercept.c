#include "vpn_dns_intercept.h"

#include "engine.h"
#include "packet_endpoint.h"
#include "util_endian.h"

#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>

void tunnel_engine_log(int prio, const char *tag, const char *fmt, ...) {
  (void)prio;
  (void)tag;
  (void)fmt;
}

static size_t build_ipv4_udp_packet(uint8_t *out, const uint8_t src[4], const uint8_t dst[4], uint16_t sport,
                                    uint16_t dport, const uint8_t *payload, size_t payload_len) {
  size_t total = 20u + 8u + payload_len;
  memset(out, 0, total);
  out[0] = 0x45u;
  util_write_be16(out + 2, (uint16_t)total);
  out[8] = 64u;
  out[9] = 17u;
  memcpy(out + 12, src, 4u);
  memcpy(out + 16, dst, 4u);
  util_write_be16(out + 20, sport);
  util_write_be16(out + 22, dport);
  util_write_be16(out + 24, (uint16_t)(8u + payload_len));
  if (payload_len > 0u)
    memcpy(out + 28, payload, payload_len);
  return total;
}

static size_t build_ipv4_tcp_syn(uint8_t *out, const uint8_t src[4], const uint8_t dst[4], uint16_t sport,
                                 uint16_t dport, uint32_t seq) {
  memset(out, 0, 40u);
  out[0] = 0x45u;
  util_write_be16(out + 2, 40u);
  out[8] = 64u;
  out[9] = 6u;
  memcpy(out + 12, src, 4u);
  memcpy(out + 16, dst, 4u);
  util_write_be16(out + 20, sport);
  util_write_be16(out + 22, dport);
  util_write_be32(out + 24, seq);
  out[32] = 0x50u;
  out[33] = 0x02u; /* SYN */
  return 40u;
}

static size_t build_ipv6_udp_packet(uint8_t *out, const uint8_t src[16], const uint8_t dst[16], uint16_t sport,
                                    uint16_t dport, const uint8_t *payload, size_t payload_len) {
  size_t l4_len = 8u + payload_len;
  size_t total = 40u + l4_len;
  memset(out, 0, total);
  out[0] = 0x60u;
  util_write_be16(out + 4, (uint16_t)l4_len);
  out[6] = 17u;
  out[7] = 64u;
  memcpy(out + 8, src, 16u);
  memcpy(out + 24, dst, 16u);
  util_write_be16(out + 40, sport);
  util_write_be16(out + 42, dport);
  util_write_be16(out + 44, (uint16_t)l4_len);
  if (payload_len > 0u)
    memcpy(out + 48, payload, payload_len);
  return total;
}

typedef struct {
  int fail_eagain;
  size_t writes;
} eagain_ep_ctx_t;

static int eagain_write_cb(void *ctx, const uint8_t *buf, size_t wlen) {
  (void)buf;
  (void)wlen;
  eagain_ep_ctx_t *ec = (eagain_ep_ctx_t *)ctx;
  ec->writes++;
  if (ec->fail_eagain) {
    errno = EAGAIN;
    return -1;
  }
  return 0;
}

int main(void) {
  vpn_dns_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));

  /* Reject malformed IPv4/IPv6 literals; accept valid ones and disable on empty/NULL. */
  assert(vpn_dns_config_set_ipv4(&cfg, "999.1.1.1") == -1);
  assert(vpn_dns_config_set_ipv4(&cfg, "1.2.3.4extra") == -1);
  assert(cfg.intercept_v4_enabled == 0);
  assert(vpn_dns_config_set_ipv4(&cfg, "10.0.0.53") == 0);
  assert(cfg.intercept_v4_enabled == 1);

  assert(vpn_dns_config_set_ipv6(&cfg, "not-an-ipv6") == -1);
  assert(cfg.intercept_v6_enabled == 0);
  assert(vpn_dns_config_set_ipv6(&cfg, "2001:db8::53") == 0);
  assert(cfg.intercept_v6_enabled == 1);

  const uint8_t src4[4] = {10, 0, 0, 2};
  const uint8_t dns4[4] = {10, 0, 0, 53};
  const uint8_t other4[4] = {8, 8, 8, 8};
  const uint8_t query[4] = {0x12, 0x34, 0x01, 0x00};

  uint8_t pkt[128];
  size_t len = build_ipv4_udp_packet(pkt, src4, dns4, 54321u, 53u, query, sizeof(query));
  assert(vpn_dns_classify_packet(&cfg, pkt, len) == VPN_DNS_PACKET_UDP);

  /* Non-matching destination or port is ignored. */
  size_t non_dns = build_ipv4_udp_packet(pkt, src4, other4, 54321u, 53u, query, sizeof(query));
  assert(vpn_dns_classify_packet(&cfg, pkt, non_dns) == VPN_DNS_PACKET_NONE);
  size_t non_port = build_ipv4_udp_packet(pkt, src4, dns4, 54321u, 443u, query, sizeof(query));
  assert(vpn_dns_classify_packet(&cfg, pkt, non_port) == VPN_DNS_PACKET_NONE);

  /* TCP SYN to intercept IPv4:53 classifies as TCP and synthesizes valid RST+ACK. */
  uint8_t syn[64];
  size_t syn_len = build_ipv4_tcp_syn(syn, src4, dns4, 41234u, 53u, 0x10203040u);
  assert(vpn_dns_classify_packet(&cfg, syn, syn_len) == VPN_DNS_PACKET_TCP);

  uint8_t rst[VPN_DNS_TCP_RST_LEN];
  assert(vpn_dns_build_tcp_rst(&cfg, syn, syn_len, rst) == 0);
  assert(memcmp(rst + 12, dns4, 4u) == 0);
  assert(memcmp(rst + 16, src4, 4u) == 0);
  assert(util_read_be16(rst + 20) == 53u);
  assert(util_read_be16(rst + 22) == 41234u);
  assert(util_read_be32(rst + 28) == 0x10203041u);
  assert(rst[33] == 0x14u); /* RST | ACK */

  /* IPv4 fragments (MF bit or non-zero offset) must not classify or synthesize TCP RST. */
  uint8_t frag_mf[64];
  memcpy(frag_mf, pkt, len);
  util_write_be16(frag_mf + 6, 0x2000u);
  assert(vpn_dns_classify_packet(&cfg, frag_mf, len) == VPN_DNS_PACKET_NONE);

  uint8_t frag_off[64];
  memcpy(frag_off, syn, syn_len);
  util_write_be16(frag_off + 6, 0x0001u);
  assert(vpn_dns_classify_packet(&cfg, frag_off, syn_len) == VPN_DNS_PACKET_NONE);
  assert(vpn_dns_build_tcp_rst(&cfg, frag_off, syn_len, rst) == -1);
  util_write_be16(frag_off + 6, 0x2000u);
  assert(vpn_dns_build_tcp_rst(&cfg, frag_off, syn_len, rst) == -1);

  /* IPv6 UDP port-53 query matches configured intercept IPv6. */
  const uint8_t src6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  const uint8_t dns6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53};
  uint8_t pkt6[128];
  size_t len6 = build_ipv6_udp_packet(pkt6, src6, dns6, 51515u, 53u, query, sizeof(query));
  assert(vpn_dns_classify_packet(&cfg, pkt6, len6) == VPN_DNS_PACKET_UDP);

  /* IPv6 TCP SYN to intercept IPv6:53 queues an IPv6 TCP RST+ACK outbound. */
  uint8_t syn6[60];
  memset(syn6, 0, sizeof(syn6));
  syn6[0] = 0x60u;
  util_write_be16(syn6 + 4, 20u);
  syn6[6] = 6u;
  syn6[7] = 64u;
  memcpy(syn6 + 8, src6, 16u);
  memcpy(syn6 + 24, dns6, 16u);
  util_write_be16(syn6 + 40, 42424u);
  util_write_be16(syn6 + 42, 53u);
  util_write_be32(syn6 + 44, 0x01020304u);
  syn6[52] = 0x50u;
  syn6[53] = 0x02u;
  assert(vpn_dns_classify_packet(&cfg, syn6, sizeof(syn6)) == VPN_DNS_PACKET_TCP);

  /* Queue integration: UDP query goes inbound to Kotlin; TCP SYN queues RST outbound toward TUN. */
  proxy_packet_queue_ctx_t queue;
  packet_endpoint_t ep;
  assert(packet_endpoint_init_proxy_queue(&ep, &queue) == 0);

  len = build_ipv4_udp_packet(pkt, src4, dns4, 54321u, 53u, query, sizeof(query));
  assert(vpn_dns_intercept_packet(&cfg, 1, &queue, pkt, len) == 1);
  uint8_t out_buf[128];
  ssize_t got = packet_endpoint_proxy_dequeue_inbound_wait(&queue, out_buf, sizeof(out_buf), 100);
  assert(got == (ssize_t)len);
  assert(memcmp(out_buf, pkt, len) == 0);

  assert(vpn_dns_intercept_packet(&cfg, 1, &queue, syn, syn_len) == 1);
  ssize_t got_rst = packet_endpoint_read(&ep, out_buf, sizeof(out_buf));
  assert(got_rst == (ssize_t)VPN_DNS_TCP_RST_LEN);
  assert(out_buf[33] == 0x14u);

  assert(vpn_dns_intercept_packet(&cfg, 1, &queue, syn6, sizeof(syn6)) == 1);
  ssize_t got_rst6 = packet_endpoint_read(&ep, out_buf, sizeof(out_buf));
  assert(got_rst6 == 60);
  assert((out_buf[0] >> 4) == 6u && out_buf[6] == 6u && out_buf[53] == 0x14u);
  assert(memcmp(out_buf + 8, dns6, 16u) == 0);
  assert(memcmp(out_buf + 24, src6, 16u) == 0);

  /* EAGAIN backpressure keeps pending DNS response intact until the next write succeeds. */
  {
    eagain_ep_ctx_t ec = {.fail_eagain = 1, .writes = 0u};
    packet_endpoint_t backpressure_ep = {.ctx = &ec, .write_packet = eagain_write_cb, .name = "bp"};
    uint8_t pending_resp[64];
    memcpy(pending_resp, pkt, len);
    size_t pending_len = len;
    vpn_dns_try_write_pending_response(&backpressure_ep, pending_resp, &pending_len);
    assert(pending_len == len && ec.writes == 1u);
    ec.fail_eagain = 0;
    vpn_dns_try_write_pending_response(&backpressure_ep, pending_resp, &pending_len);
    assert(pending_len == 0u && ec.writes == 2u);
  }

  packet_endpoint_close_proxy_queue(&queue);
  packet_endpoint_destroy_proxy_queue(&queue);

  /* Disabling clears classification. */
  assert(vpn_dns_config_set_ipv4(&cfg, NULL) == 0);
  assert(vpn_dns_config_set_ipv6(&cfg, "") == 0);
  assert(vpn_dns_classify_packet(&cfg, pkt, len) == VPN_DNS_PACKET_NONE);
  assert(vpn_dns_classify_packet(&cfg, pkt6, len6) == VPN_DNS_PACKET_NONE);
  return 0;
}
