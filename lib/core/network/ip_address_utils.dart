import 'dart:io';

/// Classification for SSRF validation on outbound HTTP/subscription targets.
enum SsrfAddressClass {
  /// Publicly routable unicast address.
  publicUnicast,

  /// Loopback address (`127.0.0.0/8`, `::1`, or embedded loopback).
  loopback,

  /// Private/shared local network (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7`).
  privateNetwork,

  /// Always-blocked non-routable/special/link-local/multicast/reserved address.
  alwaysBlocked,
}

/// Unwraps optional `[` ... `]` around an IPv6 literal if valid; rejects `%zone` IDs.
InternetAddress? parseIpv6Literal(String raw) {
  final trimmed = raw.trim();
  if (trimmed.isEmpty) return null;
  final unwrapped =
      trimmed.startsWith('[') && trimmed.endsWith(']') && trimmed.length > 2
      ? trimmed.substring(1, trimmed.length - 1)
      : trimmed;
  if (!unwrapped.contains(':')) return null;
  if (unwrapped.contains('%') ||
      unwrapped.contains('/') ||
      unwrapped.contains('?') ||
      unwrapped.contains('#') ||
      unwrapped.contains(RegExp(r'\s'))) {
    return null;
  }
  final parsed = InternetAddress.tryParse(unwrapped);
  if (parsed == null || parsed.type != InternetAddressType.IPv6) return null;
  return parsed;
}

/// Parses an IPv4 literal strictly (4 dotted decimal octets 0..255, no leading zeros).
InternetAddress? parseIpv4Literal(String raw) {
  final trimmed = raw.trim();
  if (trimmed.isEmpty || trimmed.contains(':')) return null;
  final parts = trimmed.split('.');
  if (parts.length != 4) return null;
  final bytes = <int>[];
  for (final part in parts) {
    if (part.isEmpty || !RegExp(r'^\d{1,3}$').hasMatch(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    final v = int.tryParse(part);
    if (v == null || v < 0 || v > 255) return null;
    bytes.add(v);
  }
  return InternetAddress.tryParse(bytes.join('.'));
}

/// Formats 16 IPv6 bytes per RFC 5952 (lowercase, longest >=2 zero-hextet run compressed, leftmost tie-break).
String formatRfc5952Ipv6Bytes(List<int> bytes) {
  if (bytes.length != 16) {
    throw ArgumentError.value(
      bytes.length,
      'bytes.length',
      'Expected 16 bytes',
    );
  }
  final hextets = List<int>.generate(
    8,
    (i) => ((bytes[i * 2] & 0xff) << 8) | (bytes[i * 2 + 1] & 0xff),
    growable: false,
  );
  var bestStart = -1;
  var bestLen = 0;
  var curStart = -1;
  for (var i = 0; i < 8; i++) {
    if (hextets[i] == 0) {
      if (curStart < 0) curStart = i;
      final curLen = i - curStart + 1;
      if (curLen > bestLen) {
        bestLen = curLen;
        bestStart = curStart;
      }
    } else {
      curStart = -1;
    }
  }
  if (bestLen < 2) {
    bestStart = -1;
    bestLen = 0;
  }
  final sb = StringBuffer();
  var i = 0;
  while (i < 8) {
    if (i == bestStart) {
      sb.write('::');
      i += bestLen;
      continue;
    }
    if (i > 0 && i != bestStart + bestLen) {
      sb.write(':');
    }
    sb.write(hextets[i].toRadixString(16));
    i++;
  }
  return sb.toString();
}

/// Returns RFC 5952 canonical IPv6 literal (without brackets) or null.
String? normalizeIpv6Literal(String raw) {
  final parsed = parseIpv6Literal(raw);
  if (parsed == null) return null;
  return formatRfc5952Ipv6Bytes(parsed.rawAddress);
}

/// Returns canonical IPv4 or RFC 5952 lowercase compressed IPv6 literal (without brackets), or null.
String? canonicalizeIpLiteral(String input) {
  final v4 = parseIpv4Literal(input);
  if (v4 != null) return v4.address;
  return normalizeIpv6Literal(input);
}

bool isIpv6Literal(String input) => parseIpv6Literal(input) != null;

bool isIpv4Literal(String input) => parseIpv4Literal(input) != null;

String unwrapBracketedHost(String host) {
  final trimmed = host.trim();
  if (trimmed.startsWith('[') && trimmed.endsWith(']') && trimmed.length > 2) {
    final inner = trimmed.substring(1, trimmed.length - 1);
    final normalized = normalizeIpv6Literal(inner);
    if (normalized != null) return normalized;
  }
  return normalizeIpv6Literal(trimmed) ?? trimmed;
}

String formatHostForUri(String host) {
  final normalizedV6 = normalizeIpv6Literal(host);
  if (normalizedV6 != null) return '[$normalizedV6]';
  return parseIpv4Literal(host)?.address ?? host.trim();
}

String formatHostForAuthority(String host) => formatHostForUri(host);

String formatHostPort(String host, int port) =>
    '${formatHostForUri(host)}:$port';

/// Classifies an [InternetAddress] against complete IPv4 and IPv6 SSRF ranges.
SsrfAddressClass classifySsrfAddress(InternetAddress address) {
  if (address.type == InternetAddressType.IPv4) {
    return _classifyIpv4Bytes(address.rawAddress);
  }
  if (address.type == InternetAddressType.IPv6) {
    final bytes = address.rawAddress;
    if (bytes.length != 16) return SsrfAddressClass.alwaysBlocked;

    // Unspecified :: and loopback ::1
    var top120Zero = true;
    for (var i = 0; i < 15; i++) {
      if (bytes[i] != 0) {
        top120Zero = false;
        break;
      }
    }
    if (top120Zero) {
      if (bytes[15] == 0) return SsrfAddressClass.alwaysBlocked;
      if (bytes[15] == 1) return SsrfAddressClass.loopback;
    }

    // Link-local fe80::/10 and deprecated site-local fec0::/10
    if (bytes[0] == 0xfe && (bytes[1] & 0x80) == 0x80) {
      return SsrfAddressClass.alwaysBlocked;
    }
    // Multicast ff00::/8
    if (bytes[0] == 0xff) return SsrfAddressClass.alwaysBlocked;
    // Unique local fc00::/7
    if ((bytes[0] & 0xfe) == 0xfc) return SsrfAddressClass.privateNetwork;

    // Embedded IPv4 extractions:
    // 1) IPv4-mapped ::ffff:0:0/96 & IPv4-compatible ::0.0.0.0/96
    var top80Zero = true;
    for (var i = 0; i < 10; i++) {
      if (bytes[i] != 0) {
        top80Zero = false;
        break;
      }
    }
    if (top80Zero &&
        ((bytes[10] == 0xff && bytes[11] == 0xff) ||
            (bytes[10] == 0 && bytes[11] == 0))) {
      return _classifyIpv4Bytes(bytes.sublist(12, 16));
    }
    // 2) IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
    var top64Zero = true;
    for (var i = 0; i < 8; i++) {
      if (bytes[i] != 0) {
        top64Zero = false;
        break;
      }
    }
    if (top64Zero &&
        bytes[8] == 0xff &&
        bytes[9] == 0xff &&
        bytes[10] == 0 &&
        bytes[11] == 0) {
      return _classifyIpv4Bytes(bytes.sublist(12, 16));
    }
    // 3) Well-known NAT64 prefix 64:ff9b::/96 (RFC 6052) and local-use 64:ff9b:1::/48
    if (bytes[0] == 0x00 &&
        bytes[1] == 0x64 &&
        bytes[2] == 0xff &&
        bytes[3] == 0x9b) {
      final wellKnownZero =
          bytes[4] == 0 &&
          bytes[5] == 0 &&
          bytes[6] == 0 &&
          bytes[7] == 0 &&
          bytes[8] == 0 &&
          bytes[9] == 0 &&
          bytes[10] == 0 &&
          bytes[11] == 0;
      if (wellKnownZero) {
        return _classifyIpv4Bytes(bytes.sublist(12, 16));
      }
      if (bytes[4] == 0x00 && bytes[5] == 0x01) {
        return SsrfAddressClass.privateNetwork;
      }
    }
    // 4) 6to4 2002::/16 (RFC 3056) embeds IPv4 in bytes[2..5]
    if (bytes[0] == 0x20 && bytes[1] == 0x02) {
      return _classifyIpv4Bytes(bytes.sublist(2, 6));
    }
    // 5) Documentation 2001:db8::/32
    if (bytes[0] == 0x20 &&
        bytes[1] == 0x01 &&
        bytes[2] == 0x0d &&
        bytes[3] == 0xb8) {
      return SsrfAddressClass.alwaysBlocked;
    }
    return SsrfAddressClass.publicUnicast;
  }
  return SsrfAddressClass.alwaysBlocked;
}

SsrfAddressClass _classifyIpv4Bytes(List<int> raw) {
  if (raw.length != 4) return SsrfAddressClass.alwaysBlocked;
  final a = raw[0];
  final b = raw[1];
  final c = raw[2];
  if (a == 127) return SsrfAddressClass.loopback;
  if (a == 0 ||
      (a == 169 && b == 254) ||
      (a == 192 && b == 0 && c == 0) ||
      (a == 192 && b == 0 && c == 2) ||
      (a == 198 && b == 51 && c == 100) ||
      (a == 203 && b == 0 && c == 113) ||
      a >= 224) {
    return SsrfAddressClass.alwaysBlocked;
  }
  if (a == 10 ||
      (a == 100 && b >= 64 && b <= 127) ||
      (a == 172 && b >= 16 && b <= 31) ||
      (a == 192 && b == 168) ||
      (a == 198 && (b == 18 || b == 19))) {
    return SsrfAddressClass.privateNetwork;
  }
  return SsrfAddressClass.publicUnicast;
}

bool isDisallowedPublicFetchAddress(InternetAddress address) =>
    classifySsrfAddress(address) != SsrfAddressClass.publicUnicast;

/// Returns true if [address] is a usable DNS server IP (allows public and private VPN ranges,
/// while rejecting unspecified, loopback, link-local, multicast, reserved, and IPv4-embedded IPv6).
bool isUsableDnsIpAddress(InternetAddress address) {
  final bytes = address.rawAddress;
  if (address.type == InternetAddressType.IPv4) {
    if (bytes.length != 4) return false;
    final a = bytes[0];
    final b = bytes[1];
    return !(a == 0 || a == 127 || (a == 169 && b == 254) || a >= 224);
  }
  if (address.type == InternetAddressType.IPv6) {
    if (bytes.length != 16) return false;
    var top80Zero = true;
    for (var i = 0; i < 10; i++) {
      if (bytes[i] != 0) {
        top80Zero = false;
        break;
      }
    }
    // Reject ::, ::1, ::0.0.0.0/96 (IPv4-compatible), and ::ffff:0:0/96 (IPv4-mapped).
    if (top80Zero &&
        ((bytes[10] == 0 && bytes[11] == 0) ||
            (bytes[10] == 0xff && bytes[11] == 0xff))) {
      return false;
    }
    // Reject link-local fe80::/10 and multicast ff00::/8.
    if (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80) return false;
    if (bytes[0] == 0xff) return false;
    return true;
  }
  return false;
}
