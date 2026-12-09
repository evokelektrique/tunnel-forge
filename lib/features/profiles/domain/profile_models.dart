import 'dart:convert';

import 'package:tunnel_forge/core/network/ip_address_utils.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';
import 'package:tunnel_forge/l10n/generated/app_localizations_en.dart';

export 'package:tunnel_forge/core/storage/app_settings_models.dart';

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
  static List<String> changedFieldNames(
    Profile previous,
    Profile next, {
    bool caseInsensitiveServer = false,
  }) {
    final serverChanged = caseInsensitiveServer
        ? normalizeServer(previous.server).toLowerCase() !=
              normalizeServer(next.server).toLowerCase()
        : previous.server != next.server;
    return <String>[
      if (previous.displayName != next.displayName) 'displayName',
      if (serverChanged) 'server',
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
    final addr = parseIpv4Literal(value);
    return addr != null && isUsableDnsIpAddress(addr);
  }

  static bool isValidIpv6DnsServer(String value) {
    final addr = parseIpv6Literal(value);
    return addr != null && isUsableDnsIpAddress(addr);
  }

  static bool isValidIpDnsServer(String value) =>
      isValidIpv4DnsServer(value) || isValidIpv6DnsServer(value);

  static String normalizeDnsServer(String text) => text.trim();

  static const String _dohPath = '/dns-query';

  static final RegExp _controlOrWhitespacePattern = RegExp(
    r'[\x00-\x1f\x7f\s]',
  );
  static final RegExp _dnsLabelPattern = RegExp(
    r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$',
  );
  static final RegExp _alphaTldPattern = RegExp(r'^[A-Za-z]{2,63}$');
  static final RegExp _punycodeTldPattern = RegExp(
    r'^xn--[A-Za-z0-9](?:[A-Za-z0-9-]{0,57}[A-Za-z0-9])?$',
    caseSensitive: false,
  );
  static final RegExp _digitsOnlyPattern = RegExp(r'^[0-9]+$');

  static bool isValidDnsHostname(String value) {
    final token = value.trim();
    if (token.isEmpty ||
        token.length > 253 ||
        _controlOrWhitespacePattern.hasMatch(token)) {
      return false;
    }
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
    if (labels.length < 2) return false;
    if (labels.any((label) => label.isEmpty || label.length > 63)) {
      return false;
    }
    if (!labels.every(_dnsLabelPattern.hasMatch)) return false;
    final tld = labels.last;
    return _alphaTldPattern.hasMatch(tld) || _punycodeTldPattern.hasMatch(tld);
  }

  static ({String normalized, String host})? _parseDoHEndpoint(String text) {
    final token = normalizeDnsServer(text);
    if (token.isEmpty || _controlOrWhitespacePattern.hasMatch(token)) {
      return null;
    }
    if (token.contains('#')) return null;
    final hasScheme = token.contains('://');
    if (hasScheme && !token.toLowerCase().startsWith('https://')) {
      return null;
    }
    if (!hasScheme &&
        !token.startsWith('[') &&
        !token.contains('/') &&
        !token.contains('?')) {
      final bareIpv6 = normalizeIpv6Literal(token);
      if (bareIpv6 != null) {
        return isValidIpv6DnsServer(bareIpv6)
            ? (normalized: bareIpv6, host: bareIpv6)
            : null;
      }
    }

    final afterScheme = hasScheme ? token.substring('https://'.length) : token;
    final pathSep = afterScheme.indexOf('/');
    final querySep = afterScheme.indexOf('?');
    var authorityEnd = afterScheme.length;
    if (pathSep >= 0 && pathSep < authorityEnd) authorityEnd = pathSep;
    if (querySep >= 0 && querySep < authorityEnd) authorityEnd = querySep;
    final rawAuthority = afterScheme.substring(0, authorityEnd);
    if (rawAuthority.isEmpty || rawAuthority.contains('@')) return null;

    final String rawHost;
    final bool isBracketed;
    int? explicitPort;
    if (rawAuthority.startsWith('[')) {
      final closeIdx = rawAuthority.indexOf(']');
      if (closeIdx < 0) return null;
      rawHost = rawAuthority.substring(1, closeIdx);
      isBracketed = true;
      final rest = rawAuthority.substring(closeIdx + 1);
      if (rest.isNotEmpty) {
        if (!rest.startsWith(':')) return null;
        final portStr = rest.substring(1);
        if (!_digitsOnlyPattern.hasMatch(portStr)) return null;
        final parsedPort = int.tryParse(portStr);
        if (parsedPort == null || parsedPort < 1 || parsedPort > 65535) {
          return null;
        }
        explicitPort = parsedPort;
      }
    } else {
      isBracketed = false;
      final colonIdx = rawAuthority.indexOf(':');
      if (colonIdx >= 0) {
        if (rawAuthority.indexOf(':', colonIdx + 1) >= 0) return null;
        rawHost = rawAuthority.substring(0, colonIdx);
        final portStr = rawAuthority.substring(colonIdx + 1);
        if (rawHost.isEmpty || !_digitsOnlyPattern.hasMatch(portStr)) {
          return null;
        }
        final parsedPort = int.tryParse(portStr);
        if (parsedPort == null || parsedPort < 1 || parsedPort > 65535) {
          return null;
        }
        explicitPort = parsedPort;
      } else {
        rawHost = rawAuthority;
      }
    }

    final String normalizedHost;
    final bool hostIsIpv6;
    if (isBracketed) {
      if (!isValidIpv6DnsServer(rawHost)) return null;
      normalizedHost = normalizeIpv6Literal(rawHost)!;
      hostIsIpv6 = true;
    } else if (isValidIpv4DnsServer(rawHost)) {
      normalizedHost = parseIpv4Literal(rawHost)!.address;
      hostIsIpv6 = false;
    } else if (isValidDnsHostname(rawHost)) {
      normalizedHost = rawHost;
      hostIsIpv6 = false;
    } else {
      return null;
    }

    final parseTarget = hasScheme ? token : 'https://$token';
    final uri = Uri.tryParse(parseTarget);
    if (uri == null ||
        uri.host.isEmpty ||
        uri.hasFragment ||
        uri.userInfo.isNotEmpty ||
        uri.scheme.toLowerCase() != 'https') {
      return null;
    }

    final authorityHost = hostIsIpv6 ? '[$normalizedHost]' : normalizedHost;
    final hasExplicitTarget =
        hasScheme ||
        token.contains('/') ||
        token.contains('?') ||
        explicitPort != null;
    final authority = explicitPort != null
        ? '$authorityHost:$explicitPort'
        : authorityHost;
    final path = uri.path.isEmpty
        ? (hasExplicitTarget ? '/' : _dohPath)
        : uri.path;
    final query = uri.hasQuery ? '?${uri.query}' : '';
    final normalized = hasScheme
        ? 'https://$authority$path$query'
        : (hasExplicitTarget ? '$authority$path$query' : normalizedHost);
    return (normalized: normalized, host: normalizedHost);
  }

  static String? _parseDoHEndpointHost(String token) =>
      _parseDoHEndpoint(token)?.host;

  static String? _normalizedDoHEndpoint(String text) =>
      _parseDoHEndpoint(text)?.normalized;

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
    return switch (protocol) {
      DnsProtocol.dnsOverUdp ||
      DnsProtocol.dnsOverTcp => isValidIpDnsServer(token) ? null : token,
      DnsProtocol.dnsOverTls =>
        (isValidIpDnsServer(token) || isValidDnsHostname(token)) ? null : token,
      DnsProtocol.dnsOverHttps =>
        _parseDoHEndpoint(token) == null ? token : null,
    };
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
      DnsProtocol.dnsOverTcp || DnsProtocol.dnsOverUdp => t.dnsRequirementIp,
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
