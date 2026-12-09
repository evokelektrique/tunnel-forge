/*
 * VPN-mode DNS interception: matches outbound IPv4/IPv6 UDP/TCP port-53 packets destined
 * for configured local intercept addresses, enqueues UDP queries for Kotlin resolution,
 * synthesizes TCP RST responses to force UDP fallback, and drains resolved DNS replies back to TUN.
 */
#include "vpn_dns_intercept.h"

#include "engine.h"
#include "ipv6_dataplane.h"
#include "util_endian.h"

#include <android/log.h>
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#define LOG_TAG "tunnel_engine"
#define VPN_DNS_PORT 53u
#define VPN_DNS_IPPROTO_TCP 6u
#define VPN_DNS_IPPROTO_UDP 17u

static uint16_t read_be16_u8(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]); }

static uint32_t vpn_dns_csum_acc_bytes(uint32_t sum, const uint8_t *p, size_t n) {
  for (size_t i = 0; i < n; i += 2) {
    uint32_t w = (uint32_t)p[i] << 8;
    if (i + 1 < n)
      w |= p[i + 1];
    sum += w;
  }
  return sum;
}

static uint16_t vpn_dns_inet_checksum_fold(uint32_t sum) {
  while (sum >> 16) {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  return (uint16_t)~sum;
}

int vpn_dns_parse_ipv4_literal(const char *ipv4, uint8_t out[4]) {
  if (ipv4 == NULL || out == NULL)
    return -1;
  unsigned int a, b, c, d;
  char tail;
  if (sscanf(ipv4, "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) != 4)
    return -1;
  if (a > 255u || b > 255u || c > 255u || d > 255u)
    return -1;
  out[0] = (uint8_t)a;
  out[1] = (uint8_t)b;
  out[2] = (uint8_t)c;
  out[3] = (uint8_t)d;
  return 0;
}

int vpn_dns_config_set_ipv4(vpn_dns_config_t *cfg, const char *ipv4) {
  if (cfg == NULL) {
    errno = EINVAL;
    return -1;
  }
  if (ipv4 == NULL || ipv4[0] == '\0') {
    cfg->intercept_v4_enabled = 0;
    return 0;
  }
  uint8_t parsed[4];
  if (vpn_dns_parse_ipv4_literal(ipv4, parsed) != 0) {
    errno = EINVAL;
    return -1;
  }
  memcpy(cfg->intercept_ipv4, parsed, sizeof(cfg->intercept_ipv4));
  cfg->intercept_v4_enabled = 1;
  return 0;
}

int vpn_dns_config_set_ipv6(vpn_dns_config_t *cfg, const char *ipv6) {
  if (cfg == NULL) {
    errno = EINVAL;
    return -1;
  }
  if (ipv6 == NULL || ipv6[0] == '\0') {
    cfg->intercept_v6_enabled = 0;
    return 0;
  }
  uint8_t parsed[16];
  if (inet_pton(AF_INET6, ipv6, parsed) != 1) {
    errno = EINVAL;
    return -1;
  }
  memcpy(cfg->intercept_ipv6, parsed, sizeof(cfg->intercept_ipv6));
  cfg->intercept_v6_enabled = 1;
  return 0;
}

vpn_dns_packet_kind_t vpn_dns_classify_packet(const vpn_dns_config_t *cfg, const uint8_t *packet, size_t len) {
  if (cfg == NULL || packet == NULL || len < 28u)
    return VPN_DNS_PACKET_NONE;
  const uint8_t version = packet[0] >> 4;
  if (version == 4u) {
    if (!cfg->intercept_v4_enabled)
      return VPN_DNS_PACKET_NONE;
    const size_t ihl = (size_t)(packet[0] & 0x0fu) * 4u;
    if (ihl < 20u || len < ihl + 8u)
      return VPN_DNS_PACKET_NONE;
    const uint16_t total_len = read_be16_u8(packet + 2);
    if (total_len < ihl + 8u || total_len > len)
      return VPN_DNS_PACKET_NONE;
    if ((read_be16_u8(packet + 6) & 0x3fffu) != 0u)
      return VPN_DNS_PACKET_NONE;
    if (memcmp(packet + 16, cfg->intercept_ipv4, 4u) != 0)
      return VPN_DNS_PACKET_NONE;
    if (packet[9] == VPN_DNS_IPPROTO_UDP) {
      const uint8_t *udp = packet + ihl;
      const uint16_t udp_len = read_be16_u8(udp + 4);
      if (udp_len < 8u || ihl + (size_t)udp_len > (size_t)total_len)
        return VPN_DNS_PACKET_NONE;
      return read_be16_u8(udp + 2) == VPN_DNS_PORT ? VPN_DNS_PACKET_UDP : VPN_DNS_PACKET_NONE;
    }
    if (packet[9] == VPN_DNS_IPPROTO_TCP) {
      if ((size_t)total_len < ihl + 20u)
        return VPN_DNS_PACKET_NONE;
      const uint8_t *tcp = packet + ihl;
      const size_t tcp_len = (size_t)total_len - ihl;
      const size_t tcp_hlen = (size_t)(tcp[12] >> 4) * 4u;
      if (tcp_hlen < 20u || tcp_hlen > tcp_len)
        return VPN_DNS_PACKET_NONE;
      return read_be16_u8(tcp + 2) == VPN_DNS_PORT ? VPN_DNS_PACKET_TCP : VPN_DNS_PACKET_NONE;
    }
    return VPN_DNS_PACKET_NONE;
  }
  if (version == 6u) {
    if (!cfg->intercept_v6_enabled)
      return VPN_DNS_PACKET_NONE;
    tf_ipv6_info_t v6;
    if (tf_ipv6_parse(packet, len, &v6) != 0 || v6.is_fragmented || v6.non_first_fragment)
      return VPN_DNS_PACKET_NONE;
    if (memcmp(packet + 24u, cfg->intercept_ipv6, 16u) != 0)
      return VPN_DNS_PACKET_NONE;
    if (v6.protocol == VPN_DNS_IPPROTO_UDP && v6.l4_len >= 8u) {
      const uint8_t *udp = packet + v6.l4_offset;
      const uint16_t udp_len = read_be16_u8(udp + 4);
      if (udp_len < 8u || (size_t)udp_len > v6.l4_len)
        return VPN_DNS_PACKET_NONE;
      return read_be16_u8(udp + 2) == VPN_DNS_PORT ? VPN_DNS_PACKET_UDP : VPN_DNS_PACKET_NONE;
    }
    if (v6.protocol == VPN_DNS_IPPROTO_TCP && v6.l4_len >= 20u) {
      const uint8_t *tcp = packet + v6.l4_offset;
      const size_t tcp_hlen = (size_t)(tcp[12] >> 4) * 4u;
      if (tcp_hlen < 20u || tcp_hlen > v6.l4_len)
        return VPN_DNS_PACKET_NONE;
      return read_be16_u8(tcp + 2) == VPN_DNS_PORT ? VPN_DNS_PACKET_TCP : VPN_DNS_PACKET_NONE;
    }
  }
  return VPN_DNS_PACKET_NONE;
}

int vpn_dns_build_tcp_rst(const vpn_dns_config_t *cfg, const uint8_t *packet, size_t len,
                          uint8_t out[VPN_DNS_TCP_RST_LEN]) {
  if (cfg == NULL || packet == NULL || out == NULL || len < 40u)
    return -1;
  const size_t ihl = (size_t)(packet[0] & 0x0fu) * 4u;
  const uint16_t total_len = read_be16_u8(packet + 2);
  if ((packet[0] >> 4) != 4u || ihl < 20u || total_len < ihl + 20u || total_len > len)
    return -1;
  if ((read_be16_u8(packet + 6) & 0x3fffu) != 0u)
    return -1;
  if (packet[9] != VPN_DNS_IPPROTO_TCP || memcmp(packet + 16, cfg->intercept_ipv4, 4u) != 0)
    return -1;
  const uint8_t *tcp = packet + ihl;
  const size_t tcp_len = (size_t)total_len - ihl;
  const size_t tcp_hlen = (size_t)(tcp[12] >> 4) * 4u;
  if (tcp_hlen < 20u || tcp_hlen > tcp_len || read_be16_u8(tcp + 2) != VPN_DNS_PORT)
    return -1;
  const uint8_t flags = tcp[13];
  if ((flags & 0x02u) == 0u)
    return -1;

  memset(out, 0, VPN_DNS_TCP_RST_LEN);
  out[0] = 0x45u;
  util_write_be16(out + 2, VPN_DNS_TCP_RST_LEN);
  util_write_be16(out + 6, 0x4000u);
  out[8] = 64u;
  out[9] = VPN_DNS_IPPROTO_TCP;
  memcpy(out + 12, packet + 16, 4u);
  memcpy(out + 16, packet + 12, 4u);
  util_write_be16(out + 10, vpn_dns_inet_checksum_fold(vpn_dns_csum_acc_bytes(0, out, 20u)));

  uint8_t *rst_tcp = out + 20u;
  util_write_be16(rst_tcp + 0, VPN_DNS_PORT);
  util_write_be16(rst_tcp + 2, read_be16_u8(tcp + 0));
  util_write_be32(rst_tcp + 4, 0u);
  uint32_t ack = util_read_be32(tcp + 4);
  ack += 1u;
  util_write_be32(rst_tcp + 8, ack);
  rst_tcp[12] = 0x50u;
  rst_tcp[13] = 0x14u;

  uint32_t sum = 0;
  sum = vpn_dns_csum_acc_bytes(sum, out + 12, 4u);
  sum = vpn_dns_csum_acc_bytes(sum, out + 16, 4u);
  sum += VPN_DNS_IPPROTO_TCP;
  sum += 20u;
  sum = vpn_dns_csum_acc_bytes(sum, rst_tcp, 20u);
  util_write_be16(rst_tcp + 16, vpn_dns_inet_checksum_fold(sum));
  return 0;
}

int vpn_dns_intercept_packet(const vpn_dns_config_t *cfg, int bridge_active, proxy_packet_queue_ctx_t *dns_queue,
                             const uint8_t *packet, size_t len) {
  vpn_dns_packet_kind_t kind = vpn_dns_classify_packet(cfg, packet, len);
  if (kind == VPN_DNS_PACKET_NONE)
    return 0;
  if (!bridge_active || dns_queue == NULL) {
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "vpn dns query dropped: bridge inactive");
    return 1;
  }
  if (kind == VPN_DNS_PACKET_UDP) {
    if (packet_endpoint_proxy_enqueue_inbound(dns_queue, packet, len) != 0) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "vpn dns query dropped: enqueue errno=%d", errno);
    }
    return 1;
  }
  if ((packet[0] >> 4) == 6u) {
    uint8_t rst6[60];
    size_t rst6_len = 0u;
    if (tf_ipv6_build_tcp_rst(packet, len, rst6, sizeof(rst6), &rst6_len) == 0 &&
        packet_endpoint_proxy_enqueue_outbound(dns_queue, rst6, rst6_len) != 0) {
      tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "vpn dns tcp6 reset dropped: enqueue errno=%d", errno);
    }
    return 1;
  }
  uint8_t rst[VPN_DNS_TCP_RST_LEN];
  if (vpn_dns_build_tcp_rst(cfg, packet, len, rst) == 0 &&
      packet_endpoint_proxy_enqueue_outbound(dns_queue, rst, sizeof(rst)) != 0) {
    tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "vpn dns tcp reset dropped: enqueue errno=%d", errno);
  }
  return 1;
}

void vpn_dns_try_write_pending_response(packet_endpoint_t *endpoint, uint8_t *pending, size_t *pending_len) {
  if (endpoint == NULL || pending == NULL || pending_len == NULL || *pending_len == 0u)
    return;
  if (packet_endpoint_write(endpoint, pending, *pending_len) == 0) {
    *pending_len = 0u;
    return;
  }
  if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
    return;
  tunnel_engine_log(ANDROID_LOG_WARN, LOG_TAG, "vpn dns response dropped: tun write errno=%d", errno);
  *pending_len = 0u;
}

void vpn_dns_drain_responses(packet_endpoint_t *endpoint, packet_endpoint_t *dns_endpoint, uint8_t *pending,
                             size_t *pending_len, uint8_t *scratch, size_t scratch_len) {
  vpn_dns_try_write_pending_response(endpoint, pending, pending_len);
  while (*pending_len == 0u) {
    ssize_t n = packet_endpoint_read(dns_endpoint, scratch, scratch_len);
    if (n <= 0)
      return;
    memcpy(pending, scratch, (size_t)n);
    *pending_len = (size_t)n;
    vpn_dns_try_write_pending_response(endpoint, pending, pending_len);
  }
}
