import 'dart:convert';

import 'package:tunnel_forge/core/network/ip_address_utils.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';
import 'package:tunnel_forge/l10n/generated/app_localizations_en.dart';

/// VPN tunneling protocol selected per saved profile.
enum TunnelProtocol {
  l2tp('l2tp', 'L2TP'),
  l2tpv3('l2tpv3', 'L2TPv3'),
  pptp('pptp', 'PPTP');

  const TunnelProtocol(this.jsonValue, this.shortLabel);

  final String jsonValue;
  final String shortLabel;

  bool get isPptp => this == TunnelProtocol.pptp;

  static const List<TunnelProtocol> orderedValues = <TunnelProtocol>[
    TunnelProtocol.l2tp,
    TunnelProtocol.l2tpv3,
    TunnelProtocol.pptp,
  ];

  String localizedDropdownLabel(AppLocalizations t) {
    return switch (this) {
      TunnelProtocol.l2tp => t.protocolL2tp,
      TunnelProtocol.l2tpv3 => t.protocolL2tpv3,
      TunnelProtocol.pptp => t.protocolPptpRoot,
    };
  }

  static TunnelProtocol fromJson(Object? raw) {
    return tryParseWire(raw) ?? TunnelProtocol.l2tp;
  }

  static TunnelProtocol? tryParseWire(Object? raw) {
    if (raw is! String) return null;
    return switch (raw.trim().toLowerCase()) {
      'l2tp' => TunnelProtocol.l2tp,
      'l2tpv3' => TunnelProtocol.l2tpv3,
      'pptp' => TunnelProtocol.pptp,
      _ => null,
    };
  }
}

/// L2TPv3 transport encapsulation mode (IP protocol 115 requires root).
enum L2tpv3Mode {
  udp1701('udp1701', 'UDP 1701'),
  ip115('ip115', 'IP protocol 115');

  const L2tpv3Mode(this.jsonValue, this.shortLabel);

  final String jsonValue;
  final String shortLabel;

  static const List<L2tpv3Mode> orderedValues = <L2tpv3Mode>[
    L2tpv3Mode.udp1701,
    L2tpv3Mode.ip115,
  ];

  String localizedDropdownLabel(AppLocalizations t) {
    return switch (this) {
      L2tpv3Mode.udp1701 => t.l2tpv3ModeUdp1701,
      L2tpv3Mode.ip115 => t.l2tpv3ModeIp115,
    };
  }

  static L2tpv3Mode fromJson(Object? raw) {
    return tryParseWire(raw) ?? L2tpv3Mode.udp1701;
  }

  static L2tpv3Mode? tryParseWire(Object? raw) {
    if (raw is! String) return null;
    return switch (raw.trim().toLowerCase()) {
      'udp1701' || 'udp' => L2tpv3Mode.udp1701,
      'ip115' || 'ip' => L2tpv3Mode.ip115,
      _ => null,
    };
  }
}

/// IPsec authentication method selected for L2TP and L2TPv3 profiles.
enum IpsecAuthMethod {
  none('none', 'None'),
  psk('psk', 'PSK'),
  certificate('cert', 'Certificate');

  const IpsecAuthMethod(this.jsonValue, this.shortLabel);

  final String jsonValue;
  final String shortLabel;

  static const List<IpsecAuthMethod> orderedValues = <IpsecAuthMethod>[
    IpsecAuthMethod.none,
    IpsecAuthMethod.psk,
    IpsecAuthMethod.certificate,
  ];

  String localizedDropdownLabel(AppLocalizations t) {
    return switch (this) {
      IpsecAuthMethod.none => t.ipsecAuthNone,
      IpsecAuthMethod.psk => t.ipsecAuthPsk,
      IpsecAuthMethod.certificate => t.ipsecAuthCertificate,
    };
  }

  String localizedHelperText(AppLocalizations t) {
    return switch (this) {
      IpsecAuthMethod.none => t.ipsecAuthNoneHelp,
      IpsecAuthMethod.psk => t.ipsecAuthPskHelp,
      IpsecAuthMethod.certificate => t.ipsecAuthCertificateHelp,
    };
  }

  static IpsecAuthMethod fromJson(Object? raw) {
    return tryParseWire(raw) ?? IpsecAuthMethod.none;
  }

  static IpsecAuthMethod? tryParseWire(Object? raw) {
    if (raw is! String) return null;
    return switch (raw.trim().toLowerCase()) {
      'none' || 'off' => IpsecAuthMethod.none,
      'psk' => IpsecAuthMethod.psk,
      'cert' || 'certificate' || 'rsa' => IpsecAuthMethod.certificate,
      _ => null,
    };
  }
}

/// PPP authentication policy selected per saved profile.
enum PppAuthMethod {
  auto('auto', 'Auto'),
  mschapV2('mschapv2', 'MS-CHAPv2'),
  chapMd5('chap-md5', 'CHAP-MD5'),
  pap('pap', 'PAP');

  const PppAuthMethod(this.jsonValue, this.shortLabel);

  final String jsonValue;
  final String shortLabel;

  static const List<PppAuthMethod> orderedValues = <PppAuthMethod>[
    PppAuthMethod.auto,
    PppAuthMethod.mschapV2,
    PppAuthMethod.chapMd5,
    PppAuthMethod.pap,
  ];

  String localizedDropdownLabel(AppLocalizations t) {
    return switch (this) {
      PppAuthMethod.auto => t.pppAuthAuto,
      PppAuthMethod.mschapV2 => t.pppAuthMschapV2,
      PppAuthMethod.chapMd5 => t.pppAuthChapMd5,
      PppAuthMethod.pap => t.pppAuthPap,
    };
  }

  String localizedHelperText(AppLocalizations t) {
    return switch (this) {
      PppAuthMethod.auto => t.pppAuthAutoHelp,
      PppAuthMethod.mschapV2 => t.pppAuthMschapV2Help,
      PppAuthMethod.chapMd5 => t.pppAuthChapMd5Help,
      PppAuthMethod.pap => t.pppAuthPapHelp,
    };
  }

  static PppAuthMethod fromJson(Object? raw) {
    return tryParseWire(raw) ?? PppAuthMethod.auto;
  }

  static PppAuthMethod? tryParseWire(Object? raw) {
    if (raw is! String) return null;
    return switch (raw.trim().toLowerCase()) {
      'auto' => PppAuthMethod.auto,
      'mschapv2' || 'mschap-v2' || 'ms-chapv2' => PppAuthMethod.mschapV2,
      'chap-md5' || 'chap_md5' || 'chapmd5' => PppAuthMethod.chapMd5,
      'pap' => PppAuthMethod.pap,
      _ => null,
    };
  }
}

/// PPTP MPPE encryption policy selected per saved profile.
enum MppeMode {
  auto('auto', 'Auto'),
  on('on', 'On'),
  off('off', 'Off');

  const MppeMode(this.jsonValue, this.shortLabel);

  final String jsonValue;
  final String shortLabel;

  static const List<MppeMode> orderedValues = <MppeMode>[
    MppeMode.auto,
    MppeMode.on,
    MppeMode.off,
  ];

  String localizedDropdownLabel(AppLocalizations t) {
    return switch (this) {
      MppeMode.auto => t.mppeAuto,
      MppeMode.on => t.mppeOn,
      MppeMode.off => t.mppeOff,
    };
  }

  String localizedHelperText(AppLocalizations t) {
    return switch (this) {
      MppeMode.auto => t.mppeAutoHelp,
      MppeMode.on => t.mppeOnHelp,
      MppeMode.off => t.mppeOffHelp,
    };
  }

  static MppeMode fromJson(Object? raw) {
    return tryParseWire(raw) ?? MppeMode.auto;
  }

  static MppeMode? tryParseWire(Object? raw) {
    if (raw is! String) return null;
    return switch (raw.trim().toLowerCase()) {
      'auto' => MppeMode.auto,
      'on' => MppeMode.on,
      'off' => MppeMode.off,
      _ => null,
    };
  }
}

/// Enable LCP extensions (Magic-Number, PFC, ACFC, RFC 1570 codes).
enum LcpExtensionsMode {
  auto('auto'),
  off('off');

  const LcpExtensionsMode(this.jsonValue);

  final String jsonValue;

  static const List<LcpExtensionsMode> orderedValues = <LcpExtensionsMode>[
    LcpExtensionsMode.auto,
    LcpExtensionsMode.off,
  ];

  String localizedDropdownLabel(AppLocalizations t) {
    return switch (this) {
      LcpExtensionsMode.auto => t.pppSettingAuto,
      LcpExtensionsMode.off => t.pppSettingOff,
    };
  }

  String localizedHelperText(AppLocalizations t) {
    return switch (this) {
      LcpExtensionsMode.auto => t.lcpExtensionsAutoHelp,
      LcpExtensionsMode.off => t.lcpExtensionsOffHelp,
    };
  }

  static LcpExtensionsMode fromJson(Object? raw) {
    return tryParseWire(raw) ?? LcpExtensionsMode.auto;
  }

  static LcpExtensionsMode? tryParseWire(Object? raw) {
    if (raw is! String) return null;
    return switch (raw.trim().toLowerCase()) {
      'auto' => LcpExtensionsMode.auto,
      'off' => LcpExtensionsMode.off,
      _ => null,
    };
  }
}

/// Three-state policy shared by PPP software compression and multi-link options.
enum PppSettingMode {
  auto('auto'),
  on('on'),
  off('off');

  const PppSettingMode(this.jsonValue);

  final String jsonValue;

  static const List<PppSettingMode> orderedValues = <PppSettingMode>[
    PppSettingMode.auto,
    PppSettingMode.on,
    PppSettingMode.off,
  ];

  String localizedDropdownLabel(AppLocalizations t) {
    return switch (this) {
      PppSettingMode.auto => t.pppSettingAuto,
      PppSettingMode.on => t.pppSettingOn,
      PppSettingMode.off => t.pppSettingOff,
    };
  }

  String localizedSwCompressionHelperText(AppLocalizations t) {
    return switch (this) {
      PppSettingMode.auto => t.swCompressionAutoHelp,
      PppSettingMode.on => t.swCompressionOnHelp,
      PppSettingMode.off => t.swCompressionOffHelp,
    };
  }

  String localizedMultilinkHelperText(AppLocalizations t) {
    return switch (this) {
      PppSettingMode.auto => t.multilinkAutoHelp,
      PppSettingMode.on => t.multilinkOnHelp,
      PppSettingMode.off => t.multilinkOffHelp,
    };
  }

  static PppSettingMode fromJson(Object? raw) {
    return tryParseWire(raw) ?? PppSettingMode.auto;
  }

  static PppSettingMode? tryParseWire(Object? raw) {
    if (raw is! String) return null;
    return switch (raw.trim().toLowerCase()) {
      'auto' => PppSettingMode.auto,
      'on' => PppSettingMode.on,
      'off' => PppSettingMode.off,
      _ => null,
    };
  }
}

/// Connection surface: Android VPN/TUN vs. local proxy listeners only.
enum ConnectionMode {
  vpnTunnel('vpnTunnel'),
  proxyOnly('proxyOnly');

  const ConnectionMode(this.jsonValue);
  final String jsonValue;

  static ConnectionMode fromJson(Object? raw) {
    if (raw is! String) return ConnectionMode.vpnTunnel;
    return switch (raw) {
      'proxyOnly' => ConnectionMode.proxyOnly,
      _ => ConnectionMode.vpnTunnel,
    };
  }
}

/// Split-tunneling behavior when it is enabled.
enum SplitTunnelMode {
  inclusive('inclusive'),
  exclusive('exclusive');

  const SplitTunnelMode(this.jsonValue);
  final String jsonValue;

  static SplitTunnelMode fromJson(Object? raw) {
    if (raw is! String) return SplitTunnelMode.inclusive;
    return switch (raw) {
      'exclusive' => SplitTunnelMode.exclusive,
      _ => SplitTunnelMode.inclusive,
    };
  }
}

/// Global split-tunneling settings shared across profiles.
class SplitTunnelSettings {
  const SplitTunnelSettings({
    this.enabled = false,
    this.mode = SplitTunnelMode.inclusive,
    this.inclusivePackages = const <String>[],
    this.exclusivePackages = const <String>[],
  });

  final bool enabled;
  final SplitTunnelMode mode;
  final List<String> inclusivePackages;
  final List<String> exclusivePackages;

  List<String> get activePackages =>
      mode == SplitTunnelMode.inclusive ? inclusivePackages : exclusivePackages;

  SplitTunnelSettings copyWith({
    bool? enabled,
    SplitTunnelMode? mode,
    List<String>? inclusivePackages,
    List<String>? exclusivePackages,
  }) {
    return SplitTunnelSettings(
      enabled: enabled ?? this.enabled,
      mode: mode ?? this.mode,
      inclusivePackages: normalizePackages(
        inclusivePackages ?? this.inclusivePackages,
      ),
      exclusivePackages: normalizePackages(
        exclusivePackages ?? this.exclusivePackages,
      ),
    );
  }

  static List<String> normalizePackages(Iterable<String> packages) {
    final next =
        packages
            .map((value) => value.trim())
            .where((value) => value.isNotEmpty)
            .toSet()
            .toList()
          ..sort();
    return List<String>.unmodifiable(next);
  }

  @override
  bool operator ==(Object other) {
    return other is SplitTunnelSettings &&
        enabled == other.enabled &&
        mode == other.mode &&
        _sameStringList(inclusivePackages, other.inclusivePackages) &&
        _sameStringList(exclusivePackages, other.exclusivePackages);
  }

  @override
  int get hashCode => Object.hash(
    enabled,
    mode,
    Object.hashAll(inclusivePackages),
    Object.hashAll(exclusivePackages),
  );

  static bool _sameStringList(List<String> a, List<String> b) {
    if (identical(a, b)) return true;
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }
}

/// Ordered by UI display and by the contract sent to Android.
enum DnsProtocol {
  dnsOverTcp('dnsOverTcp', 'TCP', 'DNS-over-TCP'),
  dnsOverUdp('dnsOverUdp', 'UDP', 'DNS-over-UDP'),
  dnsOverTls('dnsOverTls', 'TLS', 'DNS-over-TLS'),
  dnsOverHttps('dnsOverHttps', 'HTTPS', 'DNS-over-HTTPS');

  const DnsProtocol(this.jsonValue, this.shortLabel, this.displayLabel);

  final String jsonValue;
  final String shortLabel;
  final String displayLabel;

  bool get requiresHostname => false;

  static const List<DnsProtocol> orderedValues = <DnsProtocol>[
    DnsProtocol.dnsOverTcp,
    DnsProtocol.dnsOverUdp,
    DnsProtocol.dnsOverTls,
    DnsProtocol.dnsOverHttps,
  ];

  static DnsProtocol fromJson(Object? raw) {
    if (raw is! String) return DnsProtocol.dnsOverUdp;
    return switch (raw) {
      'dnsOverTcp' => DnsProtocol.dnsOverTcp,
      'dnsOverTls' => DnsProtocol.dnsOverTls,
      'dnsOverHttps' => DnsProtocol.dnsOverHttps,
      _ => DnsProtocol.dnsOverUdp,
    };
  }
}

class DnsServerConfig {
  const DnsServerConfig({required this.host, required this.protocol});

  final String host;
  final DnsProtocol protocol;

  DnsServerConfig copyWith({String? host, DnsProtocol? protocol}) {
    return DnsServerConfig(
      host: host ?? this.host,
      protocol: protocol ?? this.protocol,
    );
  }

  Map<String, Object?> toJson() => {
    'host': host,
    'protocol': protocol.jsonValue,
  };

  @override
  bool operator ==(Object other) =>
      other is DnsServerConfig &&
      host == other.host &&
      protocol == other.protocol;

  @override
  int get hashCode => Object.hash(host, protocol);
}

/// Global local-proxy settings shared across VPN and local-proxy modes.
class ProxySettings {
  const ProxySettings({
    this.httpPort = defaultHttpPort,
    this.socksPort = defaultSocksPort,
    this.allowLanConnections = false,
    this.authEnabled = false,
    this.authUsername = '',
    this.authPassword = '',
  });

  static const int defaultHttpPort = 8080;
  static const int defaultSocksPort = 1080;
  static const int minPort = 1024;
  static const int maxPort = 65535;
  static const Map<int, String> reservedPorts = <int, String>{
    1701: 'L2TP',
    1723: 'PPTP',
    4500: 'IPsec NAT-T',
    5037: 'ADB',
    5353: 'mDNS',
    5554: 'Android Emulator',
    5555: 'ADB over TCP',
  };

  final int httpPort;
  final int socksPort;
  final bool allowLanConnections;
  final bool authEnabled;
  final String authUsername;
  final String authPassword;

  bool get hasCompleteAuthCredentials =>
      authUsername.trim().isNotEmpty && authPassword.isNotEmpty;

  bool get requiresAuthCredentials =>
      authEnabled && !hasCompleteAuthCredentials;

  static bool isAllowedPort(int port) {
    return port >= minPort &&
        port <= maxPort &&
        !reservedPorts.containsKey(port);
  }

  static int normalizePort(int value, {required int fallback}) {
    if (!isAllowedPort(value)) return fallback;
    return value;
  }

  static int? parseValidPort(String text) {
    final parsed = int.tryParse(text.trim());
    if (parsed == null || !isAllowedPort(parsed)) return null;
    return parsed;
  }

  static String? validatePortText(String text, {AppLocalizations? l10n}) {
    final t = l10n ?? AppL10n.current;
    final trimmed = text.trim();
    if (trimmed.isEmpty) {
      return t.proxyPortInvalidFormat;
    }
    final parsed = int.tryParse(trimmed);
    if (parsed == null || parsed < 1 || parsed > maxPort) {
      return t.proxyPortInvalidFormat;
    }
    if (parsed < minPort) {
      return t.proxyPortPrivileged;
    }
    final reservedService = reservedPorts[parsed];
    if (reservedService != null) {
      return t.proxyPortReserved(parsed, reservedService);
    }
    return null;
  }

  static int portFromText(String text, {required int fallback}) {
    final parsed = parseValidPort(text);
    return parsed ?? fallback;
  }

  ProxySettings copyWith({
    int? httpPort,
    int? socksPort,
    bool? allowLanConnections,
    bool? authEnabled,
    String? authUsername,
    String? authPassword,
  }) {
    return ProxySettings(
      httpPort: httpPort ?? this.httpPort,
      socksPort: socksPort ?? this.socksPort,
      allowLanConnections: allowLanConnections ?? this.allowLanConnections,
      authEnabled: authEnabled ?? this.authEnabled,
      authUsername: authUsername ?? this.authUsername,
      authPassword: authPassword ?? this.authPassword,
    );
  }
}

/// Runtime proxy listener exposure reported by Android after the listeners start.
class ProxyExposure {
  const ProxyExposure({
    required this.active,
    required this.bindAddress,
    required this.displayAddress,
    this.lanIpv6Address,
    required this.httpPort,
    required this.socksPort,
    required this.lanRequested,
    required this.lanActive,
    this.warning,
  });

  static const String loopbackAddress = '127.0.0.1';
  static const String loopbackIpv6Address = '::1';

  final bool active;
  final String bindAddress;
  final String displayAddress;
  final String? lanIpv6Address;
  final int httpPort;
  final int socksPort;
  final bool lanRequested;
  final bool lanActive;
  final String? warning;

  List<String> get displayAddresses {
    final out = <String>[];
    void addUnique(String? value) {
      final trimmed = value?.trim() ?? '';
      if (trimmed.isNotEmpty && !out.contains(trimmed)) {
        out.add(trimmed);
      }
    }

    if (lanActive) {
      addUnique(loopbackAddress);
      addUnique(displayAddress);
      addUnique(lanIpv6Address);
    } else {
      addUnique(displayAddress);
    }
    return out;
  }

  bool get hasWarning => warning != null && warning!.trim().isNotEmpty;

  static ProxyExposure? tryFromMap(
    Object? raw, {
    required String activeKey,
    required String bindAddressKey,
    required String displayAddressKey,
    String? lanIpv6AddressKey,
    required String httpPortKey,
    required String socksPortKey,
    required String lanRequestedKey,
    required String lanActiveKey,
    required String warningKey,
  }) {
    if (raw is! Map) return null;
    final bindAddress = raw[bindAddressKey]?.toString() ?? '';
    final displayAddress = raw[displayAddressKey]?.toString() ?? '';
    final rawLanIpv6 = lanIpv6AddressKey == null
        ? null
        : raw[lanIpv6AddressKey]?.toString().trim();
    final lanIpv6Address = (rawLanIpv6 == null || rawLanIpv6.isEmpty)
        ? null
        : rawLanIpv6;
    final httpPort = _parsePort(raw[httpPortKey]);
    final socksPort = _parsePort(raw[socksPortKey]);
    if (bindAddress.isEmpty ||
        displayAddress.isEmpty ||
        httpPort == null ||
        socksPort == null) {
      return null;
    }
    return ProxyExposure(
      active: _parseBool(raw[activeKey]),
      bindAddress: bindAddress,
      displayAddress: displayAddress,
      lanIpv6Address: lanIpv6Address,
      httpPort: httpPort,
      socksPort: socksPort,
      lanRequested: _parseBool(raw[lanRequestedKey]),
      lanActive: _parseBool(raw[lanActiveKey]),
      warning: raw[warningKey]?.toString(),
    );
  }

  static int? _parsePort(Object? raw) {
    return switch (raw) {
      int value => value,
      _ => int.tryParse(raw?.toString() ?? ''),
    };
  }

  static bool _parseBool(Object? raw) {
    return switch (raw) {
      bool value => value,
      String value => value.toLowerCase() == 'true',
      _ => false,
    };
  }

  @override
  bool operator ==(Object other) {
    return other is ProxyExposure &&
        active == other.active &&
        bindAddress == other.bindAddress &&
        displayAddress == other.displayAddress &&
        lanIpv6Address == other.lanIpv6Address &&
        httpPort == other.httpPort &&
        socksPort == other.socksPort &&
        lanRequested == other.lanRequested &&
        lanActive == other.lanActive &&
        warning == other.warning;
  }

  @override
  int get hashCode => Object.hash(
    active,
    bindAddress,
    displayAddress,
    lanIpv6Address,
    httpPort,
    socksPort,
    lanRequested,
    lanActive,
    warning,
  );
}

/// Global endpoint used by the connectivity badge for direct reachability checks.
class ConnectivityCheckSettings {
  const ConnectivityCheckSettings({
    this.enabled = defaultEnabled,
    this.url = defaultUrl,
    this.timeoutMs = defaultTimeoutMs,
  });

  static const bool defaultEnabled = true;
  static const String defaultUrl = 'https://www.gstatic.com/generate_204';
  static const int defaultTimeoutMs = 5000;

  static final RegExp _controlOrWhitespacePattern = RegExp(
    r'[\x00-\x1f\x7f\s]',
  );
  static final RegExp _dnsLabelPattern = RegExp(
    r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$',
  );
  static final RegExp _tldPattern = RegExp(r'^[A-Za-z]{2,63}$');
  static final RegExp _punycodeTldPattern = RegExp(
    r'^xn--[A-Za-z0-9-]{2,59}$',
    caseSensitive: false,
  );

  final bool enabled;
  final String url;
  final int timeoutMs;

  static String normalizeUrl(String text) {
    final trimmed = text.trim();
    return trimmed.isEmpty ? defaultUrl : trimmed;
  }

  static int normalizeTimeoutMs(int value) {
    return value > 0 ? value : defaultTimeoutMs;
  }

  static int? parseTimeoutMs(String text) {
    final trimmed = text.trim();
    if (trimmed.isEmpty) return null;
    final value = int.tryParse(trimmed);
    if (value == null || value <= 0) return null;
    return value;
  }

  static String? validateUrl(String text, {AppLocalizations? l10n}) {
    final t = l10n ?? AppL10n.current;
    final trimmed = text.trim();
    if (trimmed.isEmpty || _controlOrWhitespacePattern.hasMatch(trimmed)) {
      return t.connectivityUrlInvalid;
    }
    final schemeSep = trimmed.indexOf('://');
    if (schemeSep <= 0) {
      return t.connectivityUrlInvalid;
    }
    final uri = Uri.tryParse(trimmed);
    if (uri == null ||
        !uri.hasScheme ||
        !uri.hasAuthority ||
        uri.host.isEmpty) {
      return t.connectivityUrlInvalid;
    }
    final scheme = uri.scheme.toLowerCase();
    if (scheme != 'http' && scheme != 'https') {
      return t.connectivityUrlUnsupportedScheme;
    }

    final afterScheme = trimmed.substring(schemeSep + 3);
    final authorityEnd = afterScheme.indexOf(RegExp(r'[/?#]'));
    final rawAuthority = authorityEnd >= 0
        ? afterScheme.substring(0, authorityEnd)
        : afterScheme;
    if (rawAuthority.isEmpty || rawAuthority.contains('@')) {
      return t.connectivityUrlInvalid;
    }

    final String rawHost;
    final String? rawPort;
    if (rawAuthority.startsWith('[')) {
      final closeIdx = rawAuthority.indexOf(']');
      if (closeIdx <= 1) {
        return t.connectivityUrlInvalid;
      }
      rawHost = rawAuthority.substring(0, closeIdx + 1);
      final rest = rawAuthority.substring(closeIdx + 1);
      if (rest.isEmpty) {
        rawPort = null;
      } else if (rest.startsWith(':')) {
        rawPort = rest.substring(1);
      } else {
        return t.connectivityUrlInvalid;
      }
    } else {
      if (rawAuthority.contains('[') || rawAuthority.contains(']')) {
        return t.connectivityUrlInvalid;
      }
      final colonIdx = rawAuthority.indexOf(':');
      if (colonIdx >= 0) {
        if (rawAuthority.indexOf(':', colonIdx + 1) >= 0) {
          return t.connectivityUrlInvalid;
        }
        rawHost = rawAuthority.substring(0, colonIdx);
        rawPort = rawAuthority.substring(colonIdx + 1);
      } else {
        rawHost = rawAuthority;
        rawPort = null;
      }
    }

    if (rawPort != null) {
      if (!RegExp(r'^\d+$').hasMatch(rawPort)) {
        return t.connectivityUrlInvalid;
      }
      final port = int.tryParse(rawPort);
      if (port == null || port < 1 || port > 65535) {
        return t.connectivityUrlInvalid;
      }
    }

    if (!_isValidConnectivityHost(rawHost, uri.host)) {
      return t.connectivityUrlInvalid;
    }
    return null;
  }

  static bool _isValidConnectivityHost(
    String rawAuthorityHost,
    String parsedHost,
  ) {
    if (rawAuthorityHost.isEmpty || parsedHost.isEmpty) {
      return false;
    }
    if (rawAuthorityHost.startsWith('[')) {
      return parseIpv6Literal(rawAuthorityHost) != null &&
          parseIpv6Literal(parsedHost) != null;
    }
    if (parseIpv4Literal(rawAuthorityHost) != null) {
      return true;
    }
    if (rawAuthorityHost.length > 253) {
      return false;
    }
    final labels = rawAuthorityHost.split('.');
    if (labels.length < 2) {
      return false;
    }
    for (final label in labels) {
      if (!_dnsLabelPattern.hasMatch(label)) {
        return false;
      }
    }
    final tld = labels.last;
    return _tldPattern.hasMatch(tld) || _punycodeTldPattern.hasMatch(tld);
  }

  static String? validateTimeoutMs(String text, {AppLocalizations? l10n}) {
    final t = l10n ?? AppL10n.current;
    final trimmed = text.trim();
    if (trimmed.isEmpty) {
      return t.connectivityTimeoutPositive;
    }
    final value = int.tryParse(trimmed);
    if (value == null) {
      return t.connectivityTimeoutWholeNumber;
    }
    if (value <= 0) {
      return t.connectivityTimeoutPositive;
    }
    return null;
  }

  ConnectivityCheckSettings copyWith({
    bool? enabled,
    String? url,
    int? timeoutMs,
  }) {
    return ConnectivityCheckSettings(
      enabled: enabled ?? this.enabled,
      url: url ?? this.url,
      timeoutMs: timeoutMs ?? this.timeoutMs,
    );
  }

  @override
  bool operator ==(Object other) {
    return other is ConnectivityCheckSettings &&
        enabled == other.enabled &&
        url == other.url &&
        timeoutMs == other.timeoutMs;
  }

  @override
  int get hashCode => Object.hash(enabled, url, timeoutMs);
}

/// Global endpoint used to fetch external IPv4 and IPv6 addresses when connected.
class IpCheckSettings {
  const IpCheckSettings({
    this.enabled = defaultEnabled,
    this.url = defaultUrl,
    this.timeoutMs = defaultTimeoutMs,
  });

  static const bool defaultEnabled = true;
  static const String defaultUrl = 'https://api64.ipify.org';
  static const int defaultTimeoutMs =
      ConnectivityCheckSettings.defaultTimeoutMs;

  final bool enabled;
  final String url;
  final int timeoutMs;

  static String normalizeUrl(String text) {
    final trimmed = text.trim();
    return trimmed.isEmpty ? defaultUrl : trimmed;
  }

  static int normalizeTimeoutMs(int value) =>
      ConnectivityCheckSettings.normalizeTimeoutMs(value);

  static int? parseTimeoutMs(String text) =>
      ConnectivityCheckSettings.parseTimeoutMs(text);

  static String? validateUrl(String text, {AppLocalizations? l10n}) =>
      ConnectivityCheckSettings.validateUrl(text, l10n: l10n);

  static String? validateTimeoutMs(String text, {AppLocalizations? l10n}) =>
      ConnectivityCheckSettings.validateTimeoutMs(text, l10n: l10n);

  IpCheckSettings copyWith({bool? enabled, String? url, int? timeoutMs}) {
    return IpCheckSettings(
      enabled: enabled ?? this.enabled,
      url: url ?? this.url,
      timeoutMs: timeoutMs ?? this.timeoutMs,
    );
  }

  @override
  bool operator ==(Object other) {
    return other is IpCheckSettings &&
        enabled == other.enabled &&
        url == other.url &&
        timeoutMs == other.timeoutMs;
  }

  @override
  int get hashCode => Object.hash(enabled, url, timeoutMs);
}

/// One launchable app row from [VpnClient.listVpnCandidateApps].
class CandidateApp {
  const CandidateApp({required this.packageName, required this.label});

  final String packageName;
  final String label;

  static CandidateApp? tryFromMap(Object? raw) {
    if (raw is! Map) return null;
    final m = Map<String, dynamic>.from(raw);
    final pkg = m['packageName'];
    final label = m['label'];
    if (pkg is! String || label is! String) return null;
    if (pkg.isEmpty) return null;
    return CandidateApp(packageName: pkg, label: label);
  }
}

/// Saved VPN identity: public fields only; password, PSK, and certs live in [ProfileStore] secrets.
class Profile {
  const Profile({
    required this.id,
    required this.displayName,
    required this.server,
    required this.user,
    this.protocol = TunnelProtocol.l2tp,
    this.ipsecAuth = IpsecAuthMethod.psk,
    this.verifyServerCert = true,
    this.clientCertSummary = '',
    this.caCertSummary = '',
    this.legacyIpsecAuthUnset = false,
    this.pppAuth = PppAuthMethod.auto,
    this.mppeMode = MppeMode.auto,
    this.lcpExtensions = LcpExtensionsMode.auto,
    this.swCompression = PppSettingMode.auto,
    this.multilink = PppSettingMode.auto,
    this.dnsAutomatic = true,
    this.dns1Host = '',
    this.dns1Protocol = DnsProtocol.dnsOverUdp,
    this.dns2Host = '',
    this.dns2Protocol = DnsProtocol.dnsOverUdp,
    this.mtu,
    this.favorite = false,
    this.subscriptionId,
    this.forceUserspaceVpn = false,
    this.l2tpv3Mode = L2tpv3Mode.udp1701,
    this.disableIpv6 = false,
  });

  /// Maximum number of profiles a user can mark as favorites.
  static const int maxFavorites = 5;

  /// Default MTU ceiling (bytes) used by native PPP LCP negotiation when profile MTU is unset.
  static const int defaultVpnMtu = 1450;

  static const int minVpnMtu = 576;
  static const int maxVpnMtu = 1450;

  /// RFC 1334 (PAP) Peer-ID / Passwd length octets max out at 255 bytes.
  static const int maxPppUsernameUtf8Bytes = 255;
  static const int maxPppPapPasswordUtf8Bytes = 255;

  /// RFC 2759 section 8.1 bounds MS-CHAPv2 passwords to 256 UTF-16LE chars.
  static const int maxPppMschapV2PasswordUtf16CodeUnits = 256;

  static int utf8ByteLength(String value) => utf8.encode(value).length;

  final String id;
  final String displayName;
  final String server;
  final String user;
  final TunnelProtocol protocol;
  final IpsecAuthMethod ipsecAuth;
  final bool verifyServerCert;
  final String clientCertSummary;
  final String caCertSummary;

  /// Transient marker set only when loading legacy JSON missing `ipsecAuth`.
  final bool legacyIpsecAuthUnset;
  final PppAuthMethod pppAuth;

  IpsecAuthMethod get effectiveIpsecAuth =>
      protocol.isPptp ? IpsecAuthMethod.none : ipsecAuth;

  bool get effectiveVerifyServerCert => protocol.isPptp || verifyServerCert;

  String get effectiveClientCertSummary =>
      effectiveIpsecAuth == IpsecAuthMethod.certificate
      ? clientCertSummary
      : '';

  String get effectiveCaCertSummary =>
      effectiveIpsecAuth == IpsecAuthMethod.certificate ? caCertSummary : '';
  final MppeMode mppeMode;
  final LcpExtensionsMode lcpExtensions;
  final PppSettingMode swCompression;
  final PppSettingMode multilink;
  final bool dnsAutomatic;
  final String dns1Host;
  final DnsProtocol dns1Protocol;
  final String dns2Host;
  final DnsProtocol dns2Protocol;

  /// Optional Android VpnService [Builder.setMtu]; null negotiates MTU via PPP LCP, else clamped [minVpnMtu]–[maxVpnMtu].
  final int? mtu;
  final bool favorite;

  /// Null for local profiles; otherwise the owning [Subscription.id].
  final String? subscriptionId;

  /// When true on rooted devices, L2TP uses the userspace IPsec backend instead of root.
  final bool forceUserspaceVpn;

  /// L2TPv3 transport encapsulation mode (IP protocol 115 requires root).
  final L2tpv3Mode l2tpv3Mode;

  /// When true, skips IPV6CP negotiation (forces IPv4-only tunnel).
  final bool disableIpv6;

  static String normalizeServer(String value) => unwrapBracketedHost(value);

  static bool isIpv6ServerUnsupportedForPptp(
    TunnelProtocol protocol,
    String server,
  ) => protocol.isPptp && isIpv6Literal(server);

  static bool isIpv6ServerDisabledConflict(bool disableIpv6, String server) =>
      disableIpv6 && isIpv6Literal(server);

  static String? dnsEndpointHost(String text, DnsProtocol protocol) {
    final token = normalizeDnsServer(text);
    if (token.isEmpty) return null;
    if (protocol == DnsProtocol.dnsOverHttps) {
      return _parseDoHEndpointHost(token);
    }
    return unwrapBracketedHost(token);
  }

  static bool isIpv6DnsDisabledConflict(
    bool disableIpv6,
    String dnsHost,
    DnsProtocol dnsProtocol,
  ) {
    if (!disableIpv6) return false;
    final host = dnsEndpointHost(dnsHost, dnsProtocol);
    return host != null && isIpv6Literal(host);
  }

  static bool isIncompatiblePppAuthAndMppe(
    TunnelProtocol protocol,
    PppAuthMethod pppAuth,
    MppeMode mppeMode,
  ) {
    return protocol.isPptp &&
        mppeMode == MppeMode.on &&
        (pppAuth == PppAuthMethod.pap || pppAuth == PppAuthMethod.chapMd5);
  }

  /// Returns ordered field names whose values differ between [previous] and [next].
  static List<String> changedFieldNames(Profile previous, Profile next) {
    return <String>[
      if (previous.displayName != next.displayName) 'displayName',
      if (previous.server != next.server) 'server',
      if (previous.user != next.user) 'user',
      if (previous.protocol != next.protocol) 'protocol',
      if (previous.effectiveIpsecAuth != next.effectiveIpsecAuth) 'ipsecAuth',
      if (previous.effectiveVerifyServerCert != next.effectiveVerifyServerCert)
        'verifyServerCert',
      if (previous.effectiveClientCertSummary !=
          next.effectiveClientCertSummary)
        'clientCertSummary',
      if (previous.effectiveCaCertSummary != next.effectiveCaCertSummary)
        'caCertSummary',
      if (previous.pppAuth != next.pppAuth) 'pppAuth',
      if (previous.mppeMode != next.mppeMode) 'mppe',
      if (previous.lcpExtensions != next.lcpExtensions) 'lcpExt',
      if (previous.swCompression != next.swCompression) 'swComp',
      if (previous.multilink != next.multilink) 'multilink',
      if (previous.dnsAutomatic != next.dnsAutomatic) 'dnsAuto',
      if (previous.dns1Host != next.dns1Host ||
          previous.dns1Protocol != next.dns1Protocol)
        'dns1',
      if (previous.dns2Host != next.dns2Host ||
          previous.dns2Protocol != next.dns2Protocol)
        'dns2',
      if (previous.mtu != next.mtu) 'mtu',
      if (previous.favorite != next.favorite) 'favorite',
      if (previous.subscriptionId != next.subscriptionId) 'subscriptionId',
      if (previous.forceUserspaceVpn != next.forceUserspaceVpn)
        'forceUserspace',
      if (previous.l2tpv3Mode != next.l2tpv3Mode) 'l2tpv3Mode',
      if (previous.disableIpv6 != next.disableIpv6) 'disableIpv6',
    ];
  }

  Profile copyWith({
    bool? favorite,
    TunnelProtocol? protocol,
    IpsecAuthMethod? ipsecAuth,
    bool? verifyServerCert,
    String? clientCertSummary,
    String? caCertSummary,
    bool? legacyIpsecAuthUnset,
    PppAuthMethod? pppAuth,
    MppeMode? mppeMode,
    LcpExtensionsMode? lcpExtensions,
    PppSettingMode? swCompression,
    PppSettingMode? multilink,
    String? subscriptionId,
    bool clearSubscriptionId = false,
    bool? forceUserspaceVpn,
    L2tpv3Mode? l2tpv3Mode,
    bool? disableIpv6,
  }) {
    final nextProtocol = protocol ?? this.protocol;
    final nextIpsecAuth = nextProtocol.isPptp
        ? IpsecAuthMethod.none
        : (ipsecAuth ?? this.ipsecAuth);
    return Profile(
      id: id,
      displayName: displayName,
      server: server,
      user: user,
      protocol: nextProtocol,
      ipsecAuth: nextIpsecAuth,
      verifyServerCert: nextProtocol.isPptp
          ? true
          : (verifyServerCert ?? this.verifyServerCert),
      clientCertSummary: nextIpsecAuth == IpsecAuthMethod.certificate
          ? (clientCertSummary ?? this.clientCertSummary)
          : '',
      caCertSummary: nextIpsecAuth == IpsecAuthMethod.certificate
          ? (caCertSummary ?? this.caCertSummary)
          : '',
      legacyIpsecAuthUnset:
          legacyIpsecAuthUnset ??
          (ipsecAuth != null ? false : this.legacyIpsecAuthUnset),
      pppAuth: pppAuth ?? this.pppAuth,
      mppeMode: nextProtocol.isPptp
          ? (mppeMode ?? this.mppeMode)
          : MppeMode.auto,
      lcpExtensions: lcpExtensions ?? this.lcpExtensions,
      swCompression: swCompression ?? this.swCompression,
      multilink: multilink ?? this.multilink,
      dnsAutomatic: dnsAutomatic,
      dns1Host: dns1Host,
      dns1Protocol: dns1Protocol,
      dns2Host: dns2Host,
      dns2Protocol: dns2Protocol,
      mtu: mtu,
      favorite: favorite ?? this.favorite,
      subscriptionId: clearSubscriptionId
          ? null
          : (subscriptionId ?? this.subscriptionId),
      forceUserspaceVpn: nextProtocol.isPptp
          ? false
          : (forceUserspaceVpn ?? this.forceUserspaceVpn),
      l2tpv3Mode: nextProtocol == TunnelProtocol.l2tpv3
          ? (l2tpv3Mode ?? this.l2tpv3Mode)
          : L2tpv3Mode.udp1701,
      disableIpv6: disableIpv6 ?? this.disableIpv6,
    );
  }

  List<DnsServerConfig> get manualDnsServers => orderedDnsServers(
    dns1Host: dns1Host,
    dns1Protocol: dns1Protocol,
    dns2Host: dns2Host,
    dns2Protocol: dns2Protocol,
  );
  String? get invalidDns1 => invalidDnsServer(dns1Host, dns1Protocol);
  String? get invalidDns2 => invalidDnsServer(dns2Host, dns2Protocol);

  static int normalizeMtu(int value) => value.clamp(minVpnMtu, maxVpnMtu);

  static int? normalizeOptionalMtu(int? value) =>
      value == null ? null : normalizeMtu(value);

  /// Parses editor / free-form input; invalid or empty [text] returns `null`.
  static int? mtuFromText(String text) {
    final trimmed = text.trim();
    if (trimmed.isEmpty) return null;
    final v = int.tryParse(trimmed);
    if (v == null) return null;
    return normalizeMtu(v);
  }

  static bool isValidIpv4DnsServer(String value) {
    final parts = value.trim().split('.');
    if (parts.length != 4) return false;
    for (final part in parts) {
      if (part.isEmpty || !RegExp(r'^\d+$').hasMatch(part)) return false;
      final octet = int.tryParse(part);
      if (octet == null || octet < 0 || octet > 255) return false;
    }
    return true;
  }

  static bool isValidIpv6DnsServer(String value) =>
      normalizeIpv6Literal(value) != null;

  static bool isValidIpDnsServer(String value) =>
      isValidIpv4DnsServer(value) || isValidIpv6DnsServer(value);

  static String normalizeDnsServer(String text) => text.trim();

  static const String _dohPath = '/dns-query';

  static bool isValidDnsHostname(String value) {
    final token = value.trim();
    if (token.isEmpty || token.length > 253) return false;
    if (token.contains('://') ||
        token.contains('/') ||
        token.contains('?') ||
        token.contains('#') ||
        token.contains(':') ||
        token.startsWith('.') ||
        token.endsWith('.')) {
      return false;
    }
    final labels = token.split('.');
    if (labels.any((label) => label.isEmpty || label.length > 63)) {
      return false;
    }
    final labelPattern = RegExp(
      r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$',
    );
    return labels.every(labelPattern.hasMatch);
  }

  static String? _parseDoHEndpointHost(String token) {
    final hasScheme = token.contains('://');
    final bareIpv6 =
        !hasScheme &&
            !token.startsWith('[') &&
            !token.contains('/') &&
            !token.contains('?')
        ? normalizeIpv6Literal(token)
        : null;
    final parseTarget = hasScheme
        ? token
        : (bareIpv6 != null ? 'https://[$bareIpv6]' : 'https://$token');
    final uri = Uri.tryParse(parseTarget);
    if (uri == null ||
        uri.host.isEmpty ||
        uri.fragment.isNotEmpty ||
        uri.userInfo.isNotEmpty) {
      return null;
    }
    if (uri.scheme.toLowerCase() != 'https') return null;
    final rawHost = uri.host;
    final unwrappedHost =
        rawHost.startsWith('[') && rawHost.endsWith(']') && rawHost.length > 2
        ? rawHost.substring(1, rawHost.length - 1)
        : rawHost;
    final canonicalV6 = normalizeIpv6Literal(unwrappedHost);
    if (canonicalV6 != null) return canonicalV6;
    final canonicalV4 = parseIpv4Literal(unwrappedHost)?.address;
    if (canonicalV4 != null) return canonicalV4;
    return isValidDnsHostname(unwrappedHost) ? unwrappedHost : null;
  }

  static String? _normalizedDoHEndpoint(String text) {
    final token = normalizeDnsServer(text);
    if (token.isEmpty) return null;
    final hasScheme = token.contains('://');
    final bareIpv6 =
        !hasScheme &&
            !token.startsWith('[') &&
            !token.contains('/') &&
            !token.contains('?')
        ? normalizeIpv6Literal(token)
        : null;
    final parseTarget = hasScheme
        ? token
        : (bareIpv6 != null ? 'https://[$bareIpv6]' : 'https://$token');
    final uri = Uri.tryParse(parseTarget);
    if (uri == null ||
        uri.host.isEmpty ||
        uri.fragment.isNotEmpty ||
        uri.userInfo.isNotEmpty) {
      return null;
    }
    if (uri.scheme.toLowerCase() != 'https') return null;
    final rawHost = uri.host;
    final unwrappedHost =
        rawHost.startsWith('[') && rawHost.endsWith(']') && rawHost.length > 2
        ? rawHost.substring(1, rawHost.length - 1)
        : rawHost;
    final canonicalV6 = normalizeIpv6Literal(unwrappedHost);
    final canonicalV4 = canonicalV6 == null
        ? parseIpv4Literal(unwrappedHost)?.address
        : null;
    final String normalizedHost;
    if (canonicalV6 != null) {
      normalizedHost = canonicalV6;
    } else if (canonicalV4 != null) {
      normalizedHost = canonicalV4;
    } else if (isValidDnsHostname(unwrappedHost)) {
      normalizedHost = unwrappedHost;
    } else {
      return null;
    }
    final authorityHost = canonicalV6 != null
        ? '[$normalizedHost]'
        : normalizedHost;
    final hasExplicitTarget =
        hasScheme || token.contains('/') || token.contains('?') || uri.hasPort;
    final authority = uri.hasPort
        ? '$authorityHost:${uri.port}'
        : authorityHost;
    final path = uri.path.isEmpty
        ? (hasExplicitTarget ? '/' : _dohPath)
        : uri.path;
    final query = uri.hasQuery ? '?${uri.query}' : '';
    if (hasScheme) return 'https://$authority$path$query';
    if (hasExplicitTarget) return '$authority$path$query';
    return normalizedHost;
  }

  static String normalizeDnsServerForProtocol(
    String text,
    DnsProtocol protocol,
  ) {
    final token = normalizeDnsServer(text);
    if (token.isEmpty) return '';
    if (protocol == DnsProtocol.dnsOverHttps) {
      return _normalizedDoHEndpoint(token) ?? token;
    }
    return canonicalizeIpLiteral(token) ?? token;
  }

  static String? invalidDnsServer(String text, DnsProtocol protocol) {
    final token = normalizeDnsServer(text);
    if (token.isEmpty) return null;
    if (protocol == DnsProtocol.dnsOverHttps) {
      return _normalizedDoHEndpoint(token) == null ? token : null;
    }
    return isValidIpDnsServer(token) || isValidDnsHostname(token)
        ? null
        : token;
  }

  static String validationMessageForDnsServer(
    String label,
    String text,
    DnsProtocol protocol, {
    AppLocalizations? l10n,
  }) {
    if (invalidDnsServer(text, protocol) == null) return '';
    final t = l10n ?? AppL10n.current;
    final requirement = switch (protocol) {
      DnsProtocol.dnsOverTcp ||
      DnsProtocol.dnsOverUdp ||
      DnsProtocol.dnsOverTls => t.dnsRequirementHostnameOrIp,
      DnsProtocol.dnsOverHttps => t.dnsRequirementHostnameOrHttpsUrl,
    };
    return t.dnsValidationError(label, requirement);
  }

  static String englishValidationMessageForDnsServer(
    String label,
    String text,
    DnsProtocol protocol,
  ) => validationMessageForDnsServer(
    label,
    text,
    protocol,
    l10n: AppLocalizationsEn(),
  );

  static List<DnsServerConfig> orderedDnsServers({
    required String dns1Host,
    required DnsProtocol dns1Protocol,
    required String dns2Host,
    required DnsProtocol dns2Protocol,
  }) {
    final out = <String>[];
    final configs = <DnsServerConfig>[];
    // Preserve slot priority while dropping empty and duplicate entries.
    for (final entry in <DnsServerConfig>[
      DnsServerConfig(
        host: normalizeDnsServerForProtocol(dns1Host, dns1Protocol),
        protocol: dns1Protocol,
      ),
      DnsServerConfig(
        host: normalizeDnsServerForProtocol(dns2Host, dns2Protocol),
        protocol: dns2Protocol,
      ),
    ]) {
      if (entry.host.isEmpty) continue;
      final fingerprint = '${entry.protocol.jsonValue}:${entry.host}';
      if (out.contains(fingerprint)) continue;
      out.add(fingerprint);
      configs.add(entry);
    }
    return configs;
  }

  Map<String, dynamic> toJson() => {
    'id': id,
    'displayName': displayName,
    'server': server,
    'user': user,
    'protocol': protocol.jsonValue,
    if (!protocol.isPptp) 'ipsecAuth': effectiveIpsecAuth.jsonValue,
    if (!protocol.isPptp &&
        (!effectiveVerifyServerCert ||
            effectiveIpsecAuth == IpsecAuthMethod.certificate))
      'verifyServerCert': effectiveVerifyServerCert,
    if (effectiveClientCertSummary.isNotEmpty)
      'clientCertSummary': effectiveClientCertSummary,
    if (effectiveCaCertSummary.isNotEmpty)
      'caCertSummary': effectiveCaCertSummary,
    'pppAuth': pppAuth.jsonValue,
    if (protocol.isPptp) 'mppe': mppeMode.jsonValue,
    'lcpExtensions': lcpExtensions.jsonValue,
    'swCompression': swCompression.jsonValue,
    'multilink': multilink.jsonValue,
    'dnsAutomatic': dnsAutomatic,
    'dns1Host': normalizeDnsServerForProtocol(dns1Host, dns1Protocol),
    'dns1Protocol': dns1Protocol.jsonValue,
    'dns2Host': normalizeDnsServerForProtocol(dns2Host, dns2Protocol),
    'dns2Protocol': dns2Protocol.jsonValue,
    if (mtu != null) 'mtu': normalizeMtu(mtu!),
    'favorite': favorite,
    if (subscriptionId != null && subscriptionId!.isNotEmpty)
      'subscriptionId': subscriptionId,
    if (!protocol.isPptp && forceUserspaceVpn) 'forceUserspaceVpn': true,
    if (protocol == TunnelProtocol.l2tpv3 && l2tpv3Mode != L2tpv3Mode.udp1701)
      'l2tpv3Mode': l2tpv3Mode.jsonValue,
    if (disableIpv6) 'disableIpv6': true,
  };

  static Profile? tryFromJson(Object? raw) {
    if (raw is! Map) return null;
    final m = Map<String, dynamic>.from(raw);
    final id = m['id'];
    final displayName = m['displayName'];
    final server = m['server'];
    final user = m['user'];
    final dnsAutomatic = m['dnsAutomatic'];
    final dns1Host = m['dns1Host'];
    final dns1Protocol = m['dns1Protocol'];
    final dns2Host = m['dns2Host'];
    final dns2Protocol = m['dns2Protocol'];
    if (id is! String ||
        displayName is! String ||
        server is! String ||
        user is! String ||
        dnsAutomatic is! bool ||
        dns1Host is! String ||
        dns2Host is! String ||
        dns1Protocol is! String ||
        dns2Protocol is! String) {
      return null;
    }
    final normalizedServer = normalizeServer(server);
    if (id.isEmpty || normalizedServer.isEmpty) return null;
    int? mtu;
    final mtuRaw = m['mtu'];
    final parsedDns1Protocol = DnsProtocol.fromJson(dns1Protocol);
    final parsedDns2Protocol = DnsProtocol.fromJson(dns2Protocol);
    if (mtuRaw is int) {
      mtu = normalizeMtu(mtuRaw);
    } else if (mtuRaw is num) {
      mtu = normalizeMtu(mtuRaw.toInt());
    } else if (mtuRaw is String) {
      mtu = mtuFromText(mtuRaw);
    }
    final favorite = m['favorite'] is bool ? m['favorite'] as bool : false;
    final protocol = TunnelProtocol.fromJson(m['protocol']);
    final hasExplicitIpsecAuth = !protocol.isPptp && m.containsKey('ipsecAuth');
    final ipsecAuth = protocol.isPptp
        ? IpsecAuthMethod.none
        : (hasExplicitIpsecAuth
              ? IpsecAuthMethod.fromJson(m['ipsecAuth'])
              : IpsecAuthMethod.none);
    final legacyIpsecAuthUnset = !protocol.isPptp && !hasExplicitIpsecAuth;
    final verifyServerCert = protocol.isPptp
        ? true
        : (m['verifyServerCert'] is bool
              ? m['verifyServerCert'] as bool
              : true);
    final clientCertSummary =
        ipsecAuth == IpsecAuthMethod.certificate &&
            m['clientCertSummary'] is String
        ? (m['clientCertSummary'] as String).trim()
        : '';
    final caCertSummary =
        ipsecAuth == IpsecAuthMethod.certificate && m['caCertSummary'] is String
        ? (m['caCertSummary'] as String).trim()
        : '';
    final pppAuth = PppAuthMethod.fromJson(m['pppAuth']);
    final mppeMode = protocol.isPptp
        ? MppeMode.fromJson(m['mppe'])
        : MppeMode.auto;
    final lcpExtensions = LcpExtensionsMode.fromJson(m['lcpExtensions']);
    final swCompression = PppSettingMode.fromJson(m['swCompression']);
    final multilink = PppSettingMode.fromJson(m['multilink']);
    final rawSubId = m['subscriptionId'];
    final subscriptionId = rawSubId is String && rawSubId.trim().isNotEmpty
        ? rawSubId.trim()
        : null;
    final forceUserspaceVpn =
        !protocol.isPptp &&
        m['forceUserspaceVpn'] is bool &&
        (m['forceUserspaceVpn'] as bool);
    final l2tpv3Mode = protocol == TunnelProtocol.l2tpv3
        ? L2tpv3Mode.fromJson(m['l2tpv3Mode'])
        : L2tpv3Mode.udp1701;
    final disableIpv6 = m['disableIpv6'] is bool && (m['disableIpv6'] as bool);
    return Profile(
      id: id,
      displayName: displayName,
      server: normalizedServer,
      user: user,
      protocol: protocol,
      ipsecAuth: ipsecAuth,
      verifyServerCert: verifyServerCert,
      clientCertSummary: clientCertSummary,
      caCertSummary: caCertSummary,
      legacyIpsecAuthUnset: legacyIpsecAuthUnset,
      pppAuth: pppAuth,
      mppeMode: mppeMode,
      lcpExtensions: lcpExtensions,
      swCompression: swCompression,
      multilink: multilink,
      dnsAutomatic: dnsAutomatic,
      dns1Host: normalizeDnsServerForProtocol(dns1Host, parsedDns1Protocol),
      dns1Protocol: parsedDns1Protocol,
      dns2Host: normalizeDnsServerForProtocol(dns2Host, parsedDns2Protocol),
      dns2Protocol: parsedDns2Protocol,
      mtu: mtu,
      favorite: favorite,
      subscriptionId: subscriptionId,
      forceUserspaceVpn: forceUserspaceVpn,
      l2tpv3Mode: l2tpv3Mode,
      disableIpv6: disableIpv6,
    );
  }

  @override
  bool operator ==(Object other) {
    return other is Profile &&
        id == other.id &&
        displayName == other.displayName &&
        server == other.server &&
        user == other.user &&
        protocol == other.protocol &&
        effectiveIpsecAuth == other.effectiveIpsecAuth &&
        effectiveVerifyServerCert == other.effectiveVerifyServerCert &&
        effectiveClientCertSummary == other.effectiveClientCertSummary &&
        effectiveCaCertSummary == other.effectiveCaCertSummary &&
        pppAuth == other.pppAuth &&
        mppeMode == other.mppeMode &&
        lcpExtensions == other.lcpExtensions &&
        swCompression == other.swCompression &&
        multilink == other.multilink &&
        dnsAutomatic == other.dnsAutomatic &&
        dns1Host == other.dns1Host &&
        dns1Protocol == other.dns1Protocol &&
        dns2Host == other.dns2Host &&
        dns2Protocol == other.dns2Protocol &&
        mtu == other.mtu &&
        favorite == other.favorite &&
        subscriptionId == other.subscriptionId &&
        forceUserspaceVpn == other.forceUserspaceVpn &&
        l2tpv3Mode == other.l2tpv3Mode &&
        disableIpv6 == other.disableIpv6;
  }

  @override
  int get hashCode => Object.hashAll(<Object?>[
    id,
    displayName,
    server,
    user,
    protocol,
    effectiveIpsecAuth,
    effectiveVerifyServerCert,
    effectiveClientCertSummary,
    effectiveCaCertSummary,
    pppAuth,
    mppeMode,
    lcpExtensions,
    swCompression,
    multilink,
    dnsAutomatic,
    dns1Host,
    dns1Protocol,
    dns2Host,
    dns2Protocol,
    mtu,
    favorite,
    subscriptionId,
    forceUserspaceVpn,
    l2tpv3Mode,
    disableIpv6,
  ]);
}
