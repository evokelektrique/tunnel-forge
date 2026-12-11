import 'package:equatable/equatable.dart';

import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_contract.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

/// Sensitive credentials associated with a saved [Profile].
class ProfileSecrets extends Equatable {
  const ProfileSecrets({
    this.password = '',
    this.psk = '',
    this.clientCert = '',
    this.clientKey = '',
    this.caCert = '',
    this.secretsMissing = false,
  });

  final String password;
  final String psk;
  final String clientCert;
  final String clientKey;
  final String caCert;
  final bool secretsMissing;

  ProfileSecrets copyWith({
    String? password,
    String? psk,
    String? clientCert,
    String? clientKey,
    String? caCert,
    bool? secretsMissing,
  }) {
    return ProfileSecrets(
      password: password ?? this.password,
      psk: psk ?? this.psk,
      clientCert: clientCert ?? this.clientCert,
      clientKey: clientKey ?? this.clientKey,
      caCert: caCert ?? this.caCert,
      secretsMissing: secretsMissing ?? this.secretsMissing,
    );
  }

  @override
  List<Object?> get props => [
    password,
    psk,
    clientCert,
    clientKey,
    caCert,
    secretsMissing,
  ];
}

/// Saved [Profile] paired with its [ProfileSecrets].
class ProfileWithSecrets extends Equatable {
  const ProfileWithSecrets({required this.profile, required this.secrets});

  ProfileWithSecrets.fields({
    required this.profile,
    String password = '',
    String psk = '',
    String clientCert = '',
    String clientKey = '',
    String caCert = '',
    bool secretsMissing = false,
  }) : secrets = ProfileSecrets(
         password: password,
         psk: psk,
         clientCert: clientCert,
         clientKey: clientKey,
         caCert: caCert,
         secretsMissing: secretsMissing,
       );

  final Profile profile;
  final ProfileSecrets secrets;

  String get password => secrets.password;
  String get psk => secrets.psk;
  String get clientCert => secrets.clientCert;
  String get clientKey => secrets.clientKey;
  String get caCert => secrets.caCert;
  bool get secretsMissing => secrets.secretsMissing;

  @override
  List<Object?> get props => [profile, secrets];
}

/// Global connection settings applied whenever a tunnel session starts or syncs.
class TunnelRuntimeSettings extends Equatable {
  const TunnelRuntimeSettings({
    this.connectionMode = ConnectionMode.vpnTunnel,
    this.splitTunnelSettings = const SplitTunnelSettings(),
    this.proxySettings = const ProxySettings(),
    this.allowDirectLan = false,
  });

  final ConnectionMode connectionMode;
  final SplitTunnelSettings splitTunnelSettings;
  final ProxySettings proxySettings;
  final bool allowDirectLan;

  @override
  List<Object?> get props => [
    connectionMode,
    splitTunnelSettings,
    proxySettings,
    allowDirectLan,
  ];
}

class TunnelValidationFailure {
  const TunnelValidationFailure({
    required this.userMessage,
    required this.logReason,
  });

  final String userMessage;
  final String logReason;
}

/// Canonical Flutter-side tunnel launch & Quick Settings config.
///
/// Single authoritative source for `effectiveIpsecAuth`, pre-connect validation,
/// and Android MethodChannel payload serialization.
class TunnelSessionConfig extends Equatable {
  const TunnelSessionConfig({
    this.profileId,
    this.profileName,
    required this.server,
    this.user = '',
    this.protocol = TunnelProtocol.l2tp,
    this.ipsecAuth,
    this.verifyServerCert = true,
    this.pppAuth = PppAuthMethod.auto,
    this.mppeMode = MppeMode.auto,
    this.lcpExtensions = LcpExtensionsMode.auto,
    this.swCompression = PppSettingMode.auto,
    this.multilink = PppSettingMode.auto,
    this.forceUserspaceVpn = false,
    this.l2tpv3Mode = L2tpv3Mode.udp1701,
    this.disableIpv6 = false,
    this.dnsAutomatic = true,
    this.dnsServers = const <DnsServerConfig>[],
    this.mtu,
    this.secrets = const ProfileSecrets(),
    this.runtime = const TunnelRuntimeSettings(),
  });

  factory TunnelSessionConfig.fromProfile(
    ProfileWithSecrets row,
    TunnelRuntimeSettings runtime,
  ) {
    final profile = row.profile;
    final trimmedName = profile.displayName.trim();
    return TunnelSessionConfig(
      profileId: profile.id,
      profileName: trimmedName.isEmpty ? null : trimmedName,
      server: profile.server,
      user: profile.user,
      protocol: profile.protocol,
      ipsecAuth: profile.effectiveIpsecAuth,
      verifyServerCert: profile.effectiveVerifyServerCert,
      pppAuth: profile.pppAuth,
      mppeMode: profile.protocol.isPptp ? profile.mppeMode : MppeMode.auto,
      lcpExtensions: profile.lcpExtensions,
      swCompression: profile.swCompression,
      multilink: profile.multilink,
      forceUserspaceVpn: !profile.protocol.isPptp && profile.forceUserspaceVpn,
      l2tpv3Mode: profile.protocol == TunnelProtocol.l2tpv3
          ? profile.l2tpv3Mode
          : L2tpv3Mode.udp1701,
      disableIpv6: profile.disableIpv6,
      dnsAutomatic: profile.dnsAutomatic,
      dnsServers: profile.dnsAutomatic
          ? const <DnsServerConfig>[]
          : profile.manualDnsServers,
      mtu: profile.mtu,
      secrets: row.secrets,
      runtime: runtime,
    );
  }

  final String? profileId;
  final String? profileName;
  final String server;
  final String user;
  final TunnelProtocol protocol;
  final IpsecAuthMethod? ipsecAuth;
  final bool verifyServerCert;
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
  final ProfileSecrets secrets;
  final TunnelRuntimeSettings runtime;

  ConnectionMode get connectionMode => runtime.connectionMode;
  SplitTunnelSettings get splitTunnelSettings => runtime.splitTunnelSettings;
  ProxySettings get proxySettings => runtime.proxySettings;
  bool get allowDirectLan => runtime.allowDirectLan;
  String get password => secrets.password;
  String get psk => secrets.psk;
  String get clientCert => secrets.clientCert;
  String get clientKey => secrets.clientKey;
  String get caCert => secrets.caCert;
  bool get secretsMissing => secrets.secretsMissing;

  /// Single authoritative IPsec auth derivation (includes X.509 cert/key fallback).
  IpsecAuthMethod get effectiveIpsecAuth {
    if (protocol.isPptp) return IpsecAuthMethod.none;
    if (ipsecAuth != null) return ipsecAuth!;
    if (secrets.clientCert.isNotEmpty || secrets.clientKey.isNotEmpty) {
      return IpsecAuthMethod.certificate;
    }
    return secrets.psk.isNotEmpty ? IpsecAuthMethod.psk : IpsecAuthMethod.none;
  }

  TunnelValidationFailure? validateForConnect(AppLocalizations t) {
    final proxyMode = connectionMode == ConnectionMode.proxyOnly;
    final host = server.trim();
    if (!proxyMode && host.isEmpty) {
      return TunnelValidationFailure(
        userMessage: t.enterServerHostname,
        logReason: 'Connect blocked: empty server',
      );
    }
    if (proxyMode && (profileId == null || profileId!.isEmpty)) {
      return TunnelValidationFailure(
        userMessage: t.selectSavedProfileForProxy,
        logReason: 'Connect blocked: proxy mode requires a saved profile',
      );
    }
    if (!ProxySettings.isAllowedPort(proxySettings.httpPort) ||
        !ProxySettings.isAllowedPort(proxySettings.socksPort)) {
      return TunnelValidationFailure(
        userMessage: t.proxyPortsInvalidRange,
        logReason:
            'Connect blocked: invalid proxy ports http=${proxySettings.httpPort} socks=${proxySettings.socksPort}',
      );
    }
    if (proxySettings.httpPort == proxySettings.socksPort) {
      return TunnelValidationFailure(
        userMessage: t.proxyPortsDifferentShort,
        logReason:
            'Connect blocked: proxy ports collide http=${proxySettings.httpPort} socks=${proxySettings.socksPort}',
      );
    }
    if (proxySettings.requiresAuthCredentials) {
      return TunnelValidationFailure(
        userMessage: t.proxyAuthCredentialsRequired,
        logReason:
            'Connect blocked: proxy authentication enabled without credentials',
      );
    }
    final auth = effectiveIpsecAuth;
    if (!protocol.isPptp && auth == IpsecAuthMethod.psk && psk.isEmpty) {
      return TunnelValidationFailure(
        userMessage: t.connectBlockedMissingPsk,
        logReason:
            'Connect blocked: IPsec PSK auth selected without a pre-shared key',
      );
    }
    if (!protocol.isPptp &&
        auth == IpsecAuthMethod.certificate &&
        (clientCert.trim().isEmpty || clientKey.trim().isEmpty)) {
      return TunnelValidationFailure(
        userMessage: t.connectBlockedMissingCert,
        logReason:
            'Connect blocked: IPsec certificate auth selected without client certificate or key',
      );
    }
    if (!proxyMode &&
        splitTunnelSettings.enabled &&
        splitTunnelSettings.mode == SplitTunnelMode.inclusive &&
        splitTunnelSettings.inclusivePackages.isEmpty) {
      return TunnelValidationFailure(
        userMessage: t.selectAppsForInclusiveSplitTunnel,
        logReason:
            'Connect blocked: inclusive split tunneling is enabled with an empty app list',
      );
    }
    return null;
  }

  /// Serializes this config into the Android MethodChannel map shared by
  /// `connect` and `syncQuickSettingsProfile`.
  Map<String, Object?> toPlatformPayload({
    String attemptId = '',
    bool includeQuickSettingsMetadata = false,
  }) {
    final mtuClamped = Profile.normalizeOptionalMtu(mtu);
    final auth = effectiveIpsecAuth;
    final normalizedDnsServers = dnsServers
        .map(
          (entry) => <String, Object?>{
            VpnContract.argDnsServerHost: Profile.normalizeDnsServer(
              entry.host,
            ),
            VpnContract.argDnsServerProtocol: entry.protocol.jsonValue,
          },
        )
        .toList(growable: false);
    return <String, Object?>{
      if (attemptId.isNotEmpty) VpnContract.argAttemptId: attemptId,
      if (includeQuickSettingsMetadata) ...<String, Object?>{
        VpnContract.argProfileId: profileId ?? '',
        VpnContract.argSecretsMissing: secretsMissing,
      },
      VpnContract.argServer: server,
      if (profileName != null && profileName!.isNotEmpty)
        VpnContract.argProfileName: profileName,
      VpnContract.argProtocol: protocol.jsonValue,
      VpnContract.argIpsecAuth: auth.jsonValue,
      VpnContract.argVerifyServerCert: protocol.isPptp || verifyServerCert,
      if (auth == IpsecAuthMethod.certificate) ...<String, Object?>{
        VpnContract.argClientCertPem: clientCert,
        VpnContract.argClientKeyPem: clientKey,
        if (caCert.isNotEmpty) VpnContract.argCaCertPem: caCert,
      },
      VpnContract.argPppAuth: pppAuth.jsonValue,
      VpnContract.argMppe: protocol.isPptp
          ? mppeMode.jsonValue
          : MppeMode.auto.jsonValue,
      VpnContract.argLcpExtensions: lcpExtensions.jsonValue,
      VpnContract.argSwCompression: swCompression.jsonValue,
      VpnContract.argMultilink: multilink.jsonValue,
      VpnContract.argForceUserspaceVpn: !protocol.isPptp && forceUserspaceVpn,
      VpnContract.argL2tpv3Mode: protocol == TunnelProtocol.l2tpv3
          ? l2tpv3Mode.jsonValue
          : L2tpv3Mode.udp1701.jsonValue,
      VpnContract.argDisableIpv6: disableIpv6,
      VpnContract.argUser: user,
      VpnContract.argPassword: password,
      VpnContract.argPsk: auth == IpsecAuthMethod.psk ? psk : '',
      VpnContract.argDnsAutomatic: dnsAutomatic,
      VpnContract.argDnsServers: normalizedDnsServers,
      VpnContract.argMtu: ?mtuClamped,
      VpnContract.argConnectionMode: connectionMode.jsonValue,
      VpnContract.argSplitTunnelEnabled: splitTunnelSettings.enabled,
      VpnContract.argSplitTunnelMode: splitTunnelSettings.mode.jsonValue,
      VpnContract.argSplitTunnelInclusivePackages: List<String>.from(
        splitTunnelSettings.inclusivePackages,
      ),
      VpnContract.argSplitTunnelExclusivePackages: List<String>.from(
        splitTunnelSettings.exclusivePackages,
      ),
      VpnContract.argProxyHttpPort: ProxySettings.normalizePort(
        proxySettings.httpPort,
        fallback: ProxySettings.defaultHttpPort,
      ),
      VpnContract.argProxySocksPort: ProxySettings.normalizePort(
        proxySettings.socksPort,
        fallback: ProxySettings.defaultSocksPort,
      ),
      VpnContract.argProxyAllowLan: proxySettings.allowLanConnections,
      VpnContract.argAllowDirectLan: allowDirectLan,
      VpnContract.argProxyAuthEnabled: proxySettings.authEnabled,
      VpnContract.argProxyAuthUsername: proxySettings.authUsername.trim(),
      VpnContract.argProxyAuthPassword: proxySettings.authPassword,
    };
  }

  @override
  List<Object?> get props => [
    profileId,
    profileName,
    server,
    user,
    protocol,
    effectiveIpsecAuth,
    verifyServerCert,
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
    secrets,
    runtime,
  ];
}
