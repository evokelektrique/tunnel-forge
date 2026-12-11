import 'package:equatable/equatable.dart';

import 'package:tunnel_forge/core/network/ip_address_utils.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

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

  @override
  bool operator ==(Object other) {
    return other is ProxySettings &&
        httpPort == other.httpPort &&
        socksPort == other.socksPort &&
        allowLanConnections == other.allowLanConnections &&
        authEnabled == other.authEnabled &&
        authUsername == other.authUsername &&
        authPassword == other.authPassword;
  }

  @override
  int get hashCode => Object.hash(
    httpPort,
    socksPort,
    allowLanConnections,
    authEnabled,
    authUsername,
    authPassword,
  );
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

/// Shared URL/timeout validation and settings base for network probes.
class ProbeEndpointSettings {
  const ProbeEndpointSettings({
    required this.enabled,
    required this.url,
    required this.timeoutMs,
  });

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

  static String normalizeUrl(String text, {required String fallback}) {
    final trimmed = text.trim();
    return trimmed.isEmpty ? fallback : trimmed;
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

    if (!_isValidProbeHost(rawHost, uri.host)) {
      return t.connectivityUrlInvalid;
    }
    return null;
  }

  static bool _isValidProbeHost(String rawAuthorityHost, String parsedHost) {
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
}

/// Global endpoint used by the connectivity badge for direct reachability checks.
class ConnectivityCheckSettings extends ProbeEndpointSettings {
  const ConnectivityCheckSettings({
    super.enabled = defaultEnabled,
    super.url = defaultUrl,
    super.timeoutMs = defaultTimeoutMs,
  });

  static const bool defaultEnabled = true;
  static const String defaultUrl = 'https://www.gstatic.com/generate_204';
  static const int defaultTimeoutMs = ProbeEndpointSettings.defaultTimeoutMs;

  static String normalizeUrl(String text) =>
      ProbeEndpointSettings.normalizeUrl(text, fallback: defaultUrl);

  static int normalizeTimeoutMs(int value) =>
      ProbeEndpointSettings.normalizeTimeoutMs(value);

  static int? parseTimeoutMs(String text) =>
      ProbeEndpointSettings.parseTimeoutMs(text);

  static String? validateUrl(String text, {AppLocalizations? l10n}) =>
      ProbeEndpointSettings.validateUrl(text, l10n: l10n);

  static String? validateTimeoutMs(String text, {AppLocalizations? l10n}) =>
      ProbeEndpointSettings.validateTimeoutMs(text, l10n: l10n);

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
class IpCheckSettings extends ProbeEndpointSettings {
  const IpCheckSettings({
    super.enabled = defaultEnabled,
    super.url = defaultUrl,
    super.timeoutMs = defaultTimeoutMs,
  });

  static const bool defaultEnabled = true;
  static const String defaultUrl = 'https://api64.ipify.org';
  static const int defaultTimeoutMs = ProbeEndpointSettings.defaultTimeoutMs;

  static String normalizeUrl(String text) =>
      ProbeEndpointSettings.normalizeUrl(text, fallback: defaultUrl);

  static int normalizeTimeoutMs(int value) =>
      ProbeEndpointSettings.normalizeTimeoutMs(value);

  static int? parseTimeoutMs(String text) =>
      ProbeEndpointSettings.parseTimeoutMs(text);

  static String? validateUrl(String text, {AppLocalizations? l10n}) =>
      ProbeEndpointSettings.validateUrl(text, l10n: l10n);

  static String? validateTimeoutMs(String text, {AppLocalizations? l10n}) =>
      ProbeEndpointSettings.validateTimeoutMs(text, l10n: l10n);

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

enum BatteryOptimizationState { unknown, unsupported, allowed, restricted }

class BatteryOptimizationStatus extends Equatable {
  const BatteryOptimizationStatus({
    required this.state,
    this.powerSaveMode = false,
    this.manufacturer,
    this.androidSdkInt,
  });

  const BatteryOptimizationStatus.unknown()
    : this(state: BatteryOptimizationState.unknown);

  final BatteryOptimizationState state;
  final bool powerSaveMode;
  final String? manufacturer;
  final int? androidSdkInt;

  bool get canRequestExemption => state == BatteryOptimizationState.restricted;

  static BatteryOptimizationStatus fromMap(Object? raw) {
    if (raw is! Map) return const BatteryOptimizationStatus.unknown();
    return BatteryOptimizationStatus(
      state: switch (raw['state']?.toString()) {
        'unsupported' => BatteryOptimizationState.unsupported,
        'allowed' => BatteryOptimizationState.allowed,
        'restricted' => BatteryOptimizationState.restricted,
        _ => BatteryOptimizationState.unknown,
      },
      powerSaveMode: raw['powerSaveMode'] == true,
      manufacturer: raw['manufacturer']?.toString(),
      androidSdkInt: switch (raw['androidSdkInt']) {
        int v => v,
        num v => v.toInt(),
        final v => int.tryParse(v?.toString() ?? ''),
      },
    );
  }

  @override
  List<Object?> get props => [
    state,
    powerSaveMode,
    manufacturer,
    androidSdkInt,
  ];
}

enum BatteryOptimizationRequestOutcome {
  unsupported,
  alreadyAllowed,
  granted,
  requested,
  settingsOpened,
  failed,
}

class BatteryOptimizationRequestResult extends Equatable {
  const BatteryOptimizationRequestResult({required this.outcome, this.message});

  const BatteryOptimizationRequestResult.failed([String? message])
    : this(outcome: BatteryOptimizationRequestOutcome.failed, message: message);

  final BatteryOptimizationRequestOutcome outcome;
  final String? message;

  static BatteryOptimizationRequestResult fromMap(Object? raw) {
    if (raw is! Map) return const BatteryOptimizationRequestResult.failed();
    return BatteryOptimizationRequestResult(
      outcome: switch (raw['outcome']?.toString()) {
        'unsupported' => BatteryOptimizationRequestOutcome.unsupported,
        'alreadyAllowed' => BatteryOptimizationRequestOutcome.alreadyAllowed,
        'granted' => BatteryOptimizationRequestOutcome.granted,
        'requested' => BatteryOptimizationRequestOutcome.requested,
        'settingsOpened' => BatteryOptimizationRequestOutcome.settingsOpened,
        _ => BatteryOptimizationRequestOutcome.failed,
      },
      message: raw['message']?.toString(),
    );
  }

  @override
  List<Object?> get props => [outcome, message];
}

class SemanticVersion extends Equatable implements Comparable<SemanticVersion> {
  const SemanticVersion({
    required this.major,
    required this.minor,
    required this.patch,
  });

  final int major;
  final int minor;
  final int patch;

  static final RegExp _pattern = RegExp(r'^v?(\d+)\.(\d+)\.(\d+)');

  static SemanticVersion? tryParse(String value) {
    final match = _pattern.firstMatch(value.trim());
    if (match == null) return null;
    return SemanticVersion(
      major: int.parse(match.group(1)!),
      minor: int.parse(match.group(2)!),
      patch: int.parse(match.group(3)!),
    );
  }

  @override
  int compareTo(SemanticVersion other) {
    final majorCompare = major.compareTo(other.major);
    if (majorCompare != 0) return majorCompare;
    final minorCompare = minor.compareTo(other.minor);
    if (minorCompare != 0) return minorCompare;
    return patch.compareTo(other.patch);
  }

  @override
  List<Object?> get props => [major, minor, patch];

  @override
  String toString() => '$major.$minor.$patch';
}

class AppVersionInfo extends Equatable {
  const AppVersionInfo({
    this.displayVersion,
    required this.semanticVersion,
    this.errorReason,
  });

  final String? displayVersion;
  final SemanticVersion? semanticVersion;
  final String? errorReason;

  bool get hasDisplayVersion =>
      displayVersion != null && displayVersion!.trim().isNotEmpty;

  @override
  List<Object?> get props => [displayVersion, semanticVersion, errorReason];
}
