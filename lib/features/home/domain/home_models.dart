import 'package:equatable/equatable.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_failure.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';

import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_transfer.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';

class HomeMessage extends Equatable {
  const HomeMessage({
    required this.id,
    required this.text,
    this.error = false,
    this.failure,
  });

  final int id;
  final String text;
  final bool error;
  final TunnelFailure? failure;

  @override
  List<Object?> get props => [id, text, error, failure];
}

class ProfileSecretRow extends Equatable {
  const ProfileSecretRow({
    required this.profile,
    required this.password,
    required this.psk,
    this.secretsMissing = false,
  });

  final Profile profile;
  final String password;
  final String psk;
  final bool secretsMissing;

  @override
  List<Object?> get props => [profile, password, psk, secretsMissing];
}

class TunnelHostUpdate extends Equatable {
  const TunnelHostUpdate({
    required this.state,
    required this.detail,
    this.attemptId = '',
    this.failure,
    this.tunnelIpStack = TunnelIpStack.unknown,
  });

  final String state;
  final String detail;
  final String attemptId;
  final TunnelFailure? failure;
  final TunnelIpStack tunnelIpStack;

  @override
  List<Object?> get props => [state, detail, attemptId, failure, tunnelIpStack];
}

class EngineLogMessage extends Equatable {
  const EngineLogMessage({
    required this.timestamp,
    required this.level,
    required this.source,
    required this.tag,
    required this.message,
  });

  final DateTime timestamp;
  final LogLevel level;
  final LogSource source;
  final String tag;
  final String message;

  LogEntry toLogEntry() {
    return LogEntry(
      timestamp: timestamp,
      level: level,
      source: source,
      tag: tag,
      message: message,
    );
  }

  @override
  List<Object?> get props => [timestamp, level, source, tag, message];
}

class TunnelConnectRequest extends Equatable {
  const TunnelConnectRequest({
    this.attemptId = '',
    required this.activeProfileId,
    required this.profileName,
    required this.server,
    required this.user,
    required this.password,
    required this.psk,
    this.protocol = TunnelProtocol.l2tp,
    this.pppAuth = PppAuthMethod.auto,
    this.mppeMode = MppeMode.auto,
    this.lcpExtensions = LcpExtensionsMode.auto,
    this.swCompression = PppSettingMode.auto,
    this.multilink = PppSettingMode.auto,
    this.forceUserspaceVpn = false,
    this.l2tpv3Mode = L2tpv3Mode.udp1701,
    this.disableIpv6 = false,
    required this.dnsAutomatic,
    required this.dnsServers,
    this.mtu,
    required this.connectionMode,
    required this.splitTunnelSettings,
    required this.proxySettings,
  });

  final String attemptId;
  final String? activeProfileId;
  final String? profileName;
  final String server;
  final String user;
  final String password;
  final String psk;
  final TunnelProtocol protocol;
  final PppAuthMethod pppAuth;
  final MppeMode mppeMode;
  final LcpExtensionsMode lcpExtensions;
  final PppSettingMode swCompression;
  final PppSettingMode multilink;
  final bool forceUserspaceVpn;
  final L2tpv3Mode l2tpv3Mode;
  final bool disableIpv6;
  final bool dnsAutomatic;
  final List<DnsServerConfig> dnsServers;
  final int? mtu;
  final ConnectionMode connectionMode;
  final SplitTunnelSettings splitTunnelSettings;
  final ProxySettings proxySettings;

  @override
  List<Object?> get props => [
    attemptId,
    activeProfileId,
    profileName,
    server,
    user,
    password,
    psk,
    protocol,
    pppAuth,
    mppeMode,
    lcpExtensions,
    swCompression,
    multilink,
    forceUserspaceVpn,
    l2tpv3Mode,
    disableIpv6,
    dnsAutomatic,
    dnsServers,
    mtu,
    connectionMode,
    splitTunnelSettings,
    proxySettings,
  ];
}

class QuickSettingsProfileConfig extends Equatable {
  const QuickSettingsProfileConfig({
    required this.profileId,
    required this.profileName,
    required this.server,
    required this.user,
    required this.password,
    required this.psk,
    this.protocol = TunnelProtocol.l2tp,
    this.pppAuth = PppAuthMethod.auto,
    this.mppeMode = MppeMode.auto,
    this.lcpExtensions = LcpExtensionsMode.auto,
    this.swCompression = PppSettingMode.auto,
    this.multilink = PppSettingMode.auto,
    this.forceUserspaceVpn = false,
    this.l2tpv3Mode = L2tpv3Mode.udp1701,
    this.disableIpv6 = false,
    required this.secretsMissing,
    required this.dnsAutomatic,
    required this.dnsServers,
    this.mtu,
    required this.connectionMode,
    required this.splitTunnelSettings,
    required this.proxySettings,
  });

  final String profileId;
  final String profileName;
  final String server;
  final String user;
  final String password;
  final String psk;
  final TunnelProtocol protocol;
  final PppAuthMethod pppAuth;
  final MppeMode mppeMode;
  final LcpExtensionsMode lcpExtensions;
  final PppSettingMode swCompression;
  final PppSettingMode multilink;
  final bool forceUserspaceVpn;
  final L2tpv3Mode l2tpv3Mode;
  final bool disableIpv6;
  final bool secretsMissing;
  final bool dnsAutomatic;
  final List<DnsServerConfig> dnsServers;
  final int? mtu;
  final ConnectionMode connectionMode;
  final SplitTunnelSettings splitTunnelSettings;
  final ProxySettings proxySettings;

  @override
  List<Object?> get props => [
    profileId,
    profileName,
    server,
    user,
    password,
    psk,
    protocol,
    pppAuth,
    mppeMode,
    lcpExtensions,
    swCompression,
    multilink,
    forceUserspaceVpn,
    l2tpv3Mode,
    disableIpv6,
    secretsMissing,
    dnsAutomatic,
    dnsServers,
    mtu,
    connectionMode,
    splitTunnelSettings,
    proxySettings,
  ];
}

class ImportTransferRequest extends Equatable {
  const ImportTransferRequest({
    required this.transfer,
    this.selectAsLastProfile = false,
  });

  final IncomingProfileTransfer transfer;
  final bool selectAsLastProfile;

  @override
  List<Object?> get props => [transfer, selectAsLastProfile];
}

enum AppUpdateStatus {
  idle,
  loading,
  upToDate,
  updateAvailable,
  aheadOfRelease,
  comparisonUnavailable,
  error,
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

enum AppUpdateErrorKind {
  http,
  timeout,
  network,
  tls,
  response,
  noReleases,
  unknown,
}

class AppUpdateException with Equatable implements Exception {
  const AppUpdateException({
    required this.kind,
    required this.userMessage,
    this.statusCode,
    this.details,
  });

  final AppUpdateErrorKind kind;
  final String userMessage;
  final int? statusCode;
  final String? details;

  @override
  List<Object?> get props => [kind, userMessage, statusCode, details];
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

class AppReleaseInfo extends Equatable {
  const AppReleaseInfo({
    required this.version,
    required this.htmlUrl,
    required this.publishedAt,
    required this.prerelease,
  });

  final SemanticVersion version;
  final String htmlUrl;
  final DateTime publishedAt;
  final bool prerelease;

  String get versionLabel => version.toString();

  @override
  List<Object?> get props => [version, htmlUrl, publishedAt, prerelease];
}
