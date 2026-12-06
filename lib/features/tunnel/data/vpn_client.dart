// VPN [MethodChannel] client: Flutter invokes prepare/connect/disconnect; Android pushes state and engine logs.
import 'package:flutter/services.dart';
import 'package:tunnel_forge/features/home/domain/log_redaction.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_failure.dart';

import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/features/home/domain/home_models.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_contract.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';

/// Host -> Dart: [VpnTunnelState] value, a human-readable [detail], originating [attemptId], [failure], and [tunnelIpStack].
typedef VpnTunnelHostCallback =
    void Function(
      String state,
      String detail,
      String attemptId,
      TunnelFailure? failure,
      TunnelIpStack tunnelIpStack,
    );

/// Host -> Dart: one engine log line ([VpnContract.argEngineLogLevel] is an Android log priority).
typedef VpnEngineLogCallback =
    void Function(LogLevel level, LogSource source, String tag, String message);

/// Host -> Dart: current proxy listener exposure after startup or shutdown.
typedef VpnProxyExposureCallback = void Function(ProxyExposure exposure);

/// Host -> Dart: battery optimization status pushed when returning to the app.
typedef VpnBatteryOptimizationStatusCallback =
    void Function(BatteryOptimizationStatus status);

/// Result of parsing a PKCS#12 (.p12/.pfx) certificate bundle on Android.
class ParsedPkcs12Result {
  const ParsedPkcs12Result({
    required this.clientCertPem,
    required this.clientKeyPem,
    required this.caCertPem,
    required this.clientCertSummary,
    required this.caCertSummary,
  });

  final String clientCertPem;
  final String clientKeyPem;
  final String caCertPem;
  final String clientCertSummary;
  final String caCertSummary;
}

/// Result of parsing an X.509 PEM/DER certificate file on Android.
class ParsedX509CertResult {
  const ParsedX509CertResult({required this.certPem, required this.summary});

  final String certPem;
  final String summary;
}

/// Structured error returned by native certificate/key parsers.
class CertificateParseException implements Exception {
  const CertificateParseException(this.code, [this.message]);

  static const String wrongPassword = 'wrong_password';
  static const String noRsaKey = 'no_rsa_key';
  static const String keyMismatch = 'key_mismatch';
  static const String invalidFormat = 'invalid_format';

  final String code;
  final String? message;
}

class VpnClient {
  VpnClient({
    MethodChannel? channel,
    MethodChannel? quickSettingsChannel,
    VpnTunnelHostCallback? onTunnelState,
    VpnEngineLogCallback? onEngineLog,
    VpnProxyExposureCallback? onProxyExposureChanged,
    VpnBatteryOptimizationStatusCallback? onBatteryOptimizationStatusChanged,
    VoidCallback? onQuickSettingsConnect,
  }) : _channel = channel ?? MethodChannel(VpnContract.channel),
       _quickSettingsChannel =
           quickSettingsChannel ??
           const MethodChannel(QuickSettingsContract.channel),
       _onTunnelState = onTunnelState,
       _onEngineLog = onEngineLog,
       _onProxyExposureChanged = onProxyExposureChanged,
       _onBatteryOptimizationStatusChanged = onBatteryOptimizationStatusChanged,
       _onQuickSettingsConnect = onQuickSettingsConnect {
    _channel.setMethodCallHandler(_handleHostCall);
    _quickSettingsChannel.setMethodCallHandler(_handleQuickSettingsCall);
  }

  final MethodChannel _channel;
  final MethodChannel _quickSettingsChannel;
  final VpnTunnelHostCallback? _onTunnelState;
  final VpnEngineLogCallback? _onEngineLog;
  final VpnProxyExposureCallback? _onProxyExposureChanged;
  final VpnBatteryOptimizationStatusCallback?
  _onBatteryOptimizationStatusChanged;
  final VoidCallback? _onQuickSettingsConnect;

  Future<dynamic> _handleHostCall(MethodCall call) async {
    if (call.method == VpnContract.onTunnelState) {
      final update = _parseTunnelHostUpdate(call.arguments);
      if (update != null) {
        _onTunnelState?.call(
          update.state,
          update.detail,
          update.attemptId,
          update.failure,
          update.tunnelIpStack,
        );
      }
      return;
    }
    if (call.method == VpnContract.onEngineLogBatch) {
      final raw = call.arguments;
      if (raw is Map) {
        final entries = raw[VpnContract.argEngineLogEntries];
        if (entries is List) {
          for (final entry in entries) {
            _dispatchEngineLog(entry);
          }
        }
      }
      return;
    }
    if (call.method == VpnContract.onProxyExposureChanged) {
      final exposure = ProxyExposure.tryFromMap(
        call.arguments,
        activeKey: VpnContract.argProxyExposureActive,
        bindAddressKey: VpnContract.argProxyExposureBindAddress,
        displayAddressKey: VpnContract.argProxyExposureDisplayAddress,
        lanIpv6AddressKey: VpnContract.argProxyExposureLanIpv6,
        httpPortKey: VpnContract.argProxyExposureHttpPort,
        socksPortKey: VpnContract.argProxyExposureSocksPort,
        lanRequestedKey: VpnContract.argProxyExposureLanRequested,
        lanActiveKey: VpnContract.argProxyExposureLanActive,
        warningKey: VpnContract.argProxyExposureWarning,
      );
      if (exposure != null) {
        _onProxyExposureChanged?.call(exposure);
      }
      return;
    }
    if (call.method == VpnContract.onBatteryOptimizationStatusChanged) {
      _onBatteryOptimizationStatusChanged?.call(
        BatteryOptimizationStatus.fromMap(call.arguments),
      );
    }
  }

  Future<dynamic> _handleQuickSettingsCall(MethodCall call) async {
    if (call.method == QuickSettingsContract.onConnect) {
      _onQuickSettingsConnect?.call();
    }
  }

  TunnelHostUpdate? _parseTunnelHostUpdate(Object? raw) {
    if (raw is! Map) return null;
    final state = raw[VpnContract.argTunnelState]?.toString() ?? '';
    final detail = raw[VpnContract.argTunnelDetail]?.toString() ?? '';
    final attemptId = raw[VpnContract.argAttemptId]?.toString() ?? '';
    final failure = raw[VpnContract.argTunnelFailure] == null
        ? null
        : TunnelFailure.fromMap(
            raw[VpnContract.argTunnelFailure],
            detail: redactLogMessage(detail),
          );
    final tunnelIpStack = TunnelIpStack.fromWire(
      raw[VpnContract.argTunnelIpStack],
    );
    return TunnelHostUpdate(
      state: state,
      detail: detail,
      attemptId: attemptId,
      failure: failure,
      tunnelIpStack: tunnelIpStack,
    );
  }

  void _dispatchEngineLog(Object? raw) {
    if (raw is! Map) return;
    final levelRaw = raw[VpnContract.argEngineLogLevel];
    final level = switch (levelRaw) {
      int v => v,
      _ => int.tryParse(levelRaw?.toString() ?? '') ?? 4,
    };
    final source = LogSource.parse(
      raw[VpnContract.argEngineLogSource]?.toString(),
    );
    final tag = raw[VpnContract.argEngineLogTag]?.toString() ?? 'tunnel_engine';
    final message = raw[VpnContract.argEngineLogMessage]?.toString() ?? '';
    _onEngineLog?.call(
      LogLevel.fromAndroidPriority(level),
      source,
      tag,
      message,
    );
  }

  /// Clears the inbound method handler; call when the owning widget is disposed.
  void dispose() {
    _channel.setMethodCallHandler(null);
    _quickSettingsChannel.setMethodCallHandler(null);
  }

  Future<bool> prepareVpn() async {
    final v = await _channel.invokeMethod<Object>(VpnContract.prepareVpn);
    if (v is bool) return v;
    return false;
  }

  Future<TunnelRuntimeState> getRuntimeState() async {
    try {
      final raw = await _channel.invokeMethod<Object>(
        VpnContract.getRuntimeState,
      );
      if (raw is! Map) return const TunnelRuntimeState.idle();
      final state =
          raw[VpnContract.argTunnelState]?.toString() ?? VpnTunnelState.stopped;
      final detail = raw[VpnContract.argTunnelDetail]?.toString() ?? 'Idle';
      final attemptId = raw[VpnContract.argAttemptId]?.toString() ?? '';
      final mode = ConnectionMode.fromJson(raw[VpnContract.argConnectionMode]);
      final exposure = ProxyExposure.tryFromMap(
        raw,
        activeKey: VpnContract.argProxyExposureActive,
        bindAddressKey: VpnContract.argProxyExposureBindAddress,
        displayAddressKey: VpnContract.argProxyExposureDisplayAddress,
        lanIpv6AddressKey: VpnContract.argProxyExposureLanIpv6,
        httpPortKey: VpnContract.argProxyExposureHttpPort,
        socksPortKey: VpnContract.argProxyExposureSocksPort,
        lanRequestedKey: VpnContract.argProxyExposureLanRequested,
        lanActiveKey: VpnContract.argProxyExposureLanActive,
        warningKey: VpnContract.argProxyExposureWarning,
      );
      final tunnelIpStack = TunnelIpStack.fromWire(
        raw[VpnContract.argTunnelIpStack],
      );
      return TunnelRuntimeState(
        state: state,
        detail: detail,
        connectionMode: mode,
        attemptId: attemptId,
        proxyExposure: exposure,
        tunnelIpStack: tunnelIpStack,
        lastTerminal: _parseTunnelHostUpdate(raw[VpnContract.argLastTerminal]),
      );
    } on PlatformException {
      return const TunnelRuntimeState.idle();
    } on MissingPluginException {
      return const TunnelRuntimeState.idle();
    }
  }

  Future<BatteryOptimizationStatus> getBatteryOptimizationStatus() async {
    try {
      final raw = await _channel.invokeMethod<Object>(
        VpnContract.getBatteryOptimizationStatus,
      );
      return BatteryOptimizationStatus.fromMap(raw);
    } on PlatformException {
      return const BatteryOptimizationStatus.unknown();
    } on MissingPluginException {
      return const BatteryOptimizationStatus.unknown();
    }
  }

  Future<BatteryOptimizationRequestResult>
  requestIgnoreBatteryOptimizations() async {
    try {
      final raw = await _channel.invokeMethod<Object>(
        VpnContract.requestIgnoreBatteryOptimizations,
      );
      return BatteryOptimizationRequestResult.fromMap(raw);
    } on PlatformException catch (error) {
      return BatteryOptimizationRequestResult.failed(error.message);
    } on MissingPluginException {
      return const BatteryOptimizationRequestResult(
        outcome: BatteryOptimizationRequestOutcome.unsupported,
      );
    }
  }

  Future<BatteryOptimizationRequestResult>
  openBatteryOptimizationSettings() async {
    try {
      final raw = await _channel.invokeMethod<Object>(
        VpnContract.openBatteryOptimizationSettings,
      );
      return BatteryOptimizationRequestResult.fromMap(raw);
    } on PlatformException catch (error) {
      return BatteryOptimizationRequestResult.failed(error.message);
    } on MissingPluginException {
      return const BatteryOptimizationRequestResult(
        outcome: BatteryOptimizationRequestOutcome.unsupported,
      );
    }
  }

  Future<BatteryOptimizationRequestResult>
  openManufacturerBackgroundSettings() async {
    try {
      final raw = await _channel.invokeMethod<Object>(
        VpnContract.openManufacturerBackgroundSettings,
      );
      return BatteryOptimizationRequestResult.fromMap(raw);
    } on PlatformException catch (error) {
      return BatteryOptimizationRequestResult.failed(error.message);
    } on MissingPluginException {
      return const BatteryOptimizationRequestResult(
        outcome: BatteryOptimizationRequestOutcome.unsupported,
      );
    }
  }

  static const MethodChannel _defaultChannel = MethodChannel(
    VpnContract.channel,
  );

  /// Parses a PKCS#12 bundle without registering a method-call handler on [VpnContract.channel].
  static Future<ParsedPkcs12Result> parsePkcs12(
    Uint8List bytes, {
    String? password,
    MethodChannel? channel,
  }) async {
    try {
      final raw = await (channel ?? _defaultChannel).invokeMethod<Object>(
        VpnContract.parsePkcs12,
        <String, Object?>{
          VpnContract.argCertBytes: bytes,
          VpnContract.argCertPassword: ?password,
        },
      );
      if (raw is! Map) {
        throw const CertificateParseException(
          CertificateParseException.invalidFormat,
        );
      }
      return ParsedPkcs12Result(
        clientCertPem: raw[VpnContract.argClientCertPem]?.toString() ?? '',
        clientKeyPem: raw[VpnContract.argClientKeyPem]?.toString() ?? '',
        caCertPem: raw[VpnContract.argCaCertPem]?.toString() ?? '',
        clientCertSummary:
            raw[VpnContract.argClientCertSummary]?.toString() ?? '',
        caCertSummary: raw[VpnContract.argCaCertSummary]?.toString() ?? '',
      );
    } on PlatformException catch (error) {
      throw CertificateParseException(error.code, error.message);
    } on MissingPluginException {
      throw const CertificateParseException(
        CertificateParseException.invalidFormat,
      );
    }
  }

  /// Parses a PEM or DER X.509 certificate file on Android.
  static Future<ParsedX509CertResult> parseX509Cert(
    Uint8List bytes, {
    MethodChannel? channel,
  }) async {
    try {
      final raw = await (channel ?? _defaultChannel).invokeMethod<Object>(
        VpnContract.parseX509Cert,
        <String, Object?>{VpnContract.argCertBytes: bytes},
      );
      if (raw is! Map) {
        throw const CertificateParseException(
          CertificateParseException.invalidFormat,
        );
      }
      return ParsedX509CertResult(
        certPem: raw[VpnContract.argCertPem]?.toString() ?? '',
        summary: raw[VpnContract.argCertSummary]?.toString() ?? '',
      );
    } on PlatformException catch (error) {
      throw CertificateParseException(error.code, error.message);
    } on MissingPluginException {
      throw const CertificateParseException(
        CertificateParseException.invalidFormat,
      );
    }
  }

  /// Decrypts/normalizes an RSA private key and optionally checks it against [expectedCertPem].
  static Future<String> parsePrivateKey(
    Uint8List bytes, {
    String? password,
    String? expectedCertPem,
    MethodChannel? channel,
  }) async {
    try {
      final raw = await (channel ?? _defaultChannel)
          .invokeMethod<Object>(VpnContract.parsePrivateKey, <String, Object?>{
            VpnContract.argCertBytes: bytes,
            VpnContract.argCertPassword: ?password,
            if (expectedCertPem != null && expectedCertPem.isNotEmpty)
              VpnContract.argClientCertPem: expectedCertPem,
          });
      if (raw is! Map) {
        throw const CertificateParseException(
          CertificateParseException.invalidFormat,
        );
      }
      final keyPem = raw[VpnContract.argKeyPem]?.toString() ?? '';
      if (keyPem.isEmpty) {
        throw const CertificateParseException(
          CertificateParseException.invalidFormat,
        );
      }
      return keyPem;
    } on PlatformException catch (error) {
      throw CertificateParseException(error.code, error.message);
    } on MissingPluginException {
      throw const CertificateParseException(
        CertificateParseException.invalidFormat,
      );
    }
  }

  Map<String, Object?> _buildTunnelConfigPayload({
    required String server,
    String? profileName,
    required TunnelProtocol protocol,
    required IpsecAuthMethod ipsecAuth,
    required bool verifyServerCert,
    required String clientCertPem,
    required String clientKeyPem,
    required String caCertPem,
    required PppAuthMethod pppAuth,
    required MppeMode mppeMode,
    required LcpExtensionsMode lcpExtensions,
    required PppSettingMode swCompression,
    required PppSettingMode multilink,
    required bool forceUserspaceVpn,
    required L2tpv3Mode l2tpv3Mode,
    required bool disableIpv6,
    required ConnectionMode connectionMode,
    required String user,
    required String password,
    required String psk,
    required bool dnsAutomatic,
    required List<DnsServerConfig> dnsServers,
    required int? mtu,
    required SplitTunnelSettings splitTunnelSettings,
    required ProxySettings proxySettings,
  }) {
    final mtuClamped = Profile.normalizeOptionalMtu(mtu);
    final effectiveIpsecAuth = protocol.isPptp
        ? IpsecAuthMethod.none
        : ipsecAuth;
    // Flutter keeps DNS slot ordering explicit so Android can preserve DNS 1
    // as primary and DNS 2 as fallback without reparsing free-form text.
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
      VpnContract.argServer: server,
      if (profileName != null && profileName.isNotEmpty)
        VpnContract.argProfileName: profileName,
      VpnContract.argProtocol: protocol.jsonValue,
      VpnContract.argIpsecAuth: effectiveIpsecAuth.jsonValue,
      VpnContract.argVerifyServerCert: protocol.isPptp || verifyServerCert,
      if (effectiveIpsecAuth ==
          IpsecAuthMethod.certificate) ...<String, Object?>{
        VpnContract.argClientCertPem: clientCertPem,
        VpnContract.argClientKeyPem: clientKeyPem,
        if (caCertPem.isNotEmpty) VpnContract.argCaCertPem: caCertPem,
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
      VpnContract.argPsk: effectiveIpsecAuth == IpsecAuthMethod.psk ? psk : '',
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
      VpnContract.argProxyAuthEnabled: proxySettings.authEnabled,
      VpnContract.argProxyAuthUsername: proxySettings.authUsername.trim(),
      VpnContract.argProxyAuthPassword: proxySettings.authPassword,
    };
  }

  Future<void> connect({
    String attemptId = '',
    required String server,
    String? profileName,
    TunnelProtocol protocol = TunnelProtocol.l2tp,
    IpsecAuthMethod? ipsecAuth,
    bool verifyServerCert = true,
    String clientCertPem = '',
    String clientKeyPem = '',
    String caCertPem = '',
    PppAuthMethod pppAuth = PppAuthMethod.auto,
    MppeMode mppeMode = MppeMode.auto,
    LcpExtensionsMode lcpExtensions = LcpExtensionsMode.auto,
    PppSettingMode swCompression = PppSettingMode.auto,
    PppSettingMode multilink = PppSettingMode.auto,
    bool forceUserspaceVpn = false,
    L2tpv3Mode l2tpv3Mode = L2tpv3Mode.udp1701,
    bool disableIpv6 = false,
    ConnectionMode connectionMode = ConnectionMode.vpnTunnel,
    String user = '',
    String password = '',
    String psk = '',
    bool dnsAutomatic = true,
    List<DnsServerConfig> dnsServers = const [],
    int? mtu,
    SplitTunnelSettings splitTunnelSettings = const SplitTunnelSettings(),
    ProxySettings proxySettings = const ProxySettings(),
  }) {
    return _channel.invokeMethod<void>(VpnContract.connect, <String, Object?>{
      if (attemptId.isNotEmpty) VpnContract.argAttemptId: attemptId,
      ..._buildTunnelConfigPayload(
        server: server,
        profileName: profileName,
        protocol: protocol,
        ipsecAuth:
            ipsecAuth ??
            (protocol.isPptp
                ? IpsecAuthMethod.none
                : (psk.isNotEmpty
                      ? IpsecAuthMethod.psk
                      : IpsecAuthMethod.none)),
        verifyServerCert: verifyServerCert,
        clientCertPem: clientCertPem,
        clientKeyPem: clientKeyPem,
        caCertPem: caCertPem,
        pppAuth: pppAuth,
        mppeMode: mppeMode,
        lcpExtensions: lcpExtensions,
        swCompression: swCompression,
        multilink: multilink,
        forceUserspaceVpn: forceUserspaceVpn,
        l2tpv3Mode: l2tpv3Mode,
        disableIpv6: disableIpv6,
        connectionMode: connectionMode,
        user: user,
        password: password,
        psk: psk,
        dnsAutomatic: dnsAutomatic,
        dnsServers: dnsServers,
        mtu: mtu,
        splitTunnelSettings: splitTunnelSettings,
        proxySettings: proxySettings,
      ),
    });
  }

  /// Syncs the current profile and global settings to Android's Quick Settings store.
  Future<void> syncQuickSettingsProfile(
    QuickSettingsProfileConfig? config,
  ) async {
    try {
      final payload = config == null
          ? null
          : <String, Object?>{
              VpnContract.argProfileId: config.profileId,
              VpnContract.argSecretsMissing: config.secretsMissing,
              ..._buildTunnelConfigPayload(
                server: config.server,
                profileName: config.profileName,
                protocol: config.protocol,
                ipsecAuth: config.effectiveIpsecAuth,
                verifyServerCert: config.verifyServerCert,
                clientCertPem: config.clientCert,
                clientKeyPem: config.clientKey,
                caCertPem: config.caCert,
                pppAuth: config.pppAuth,
                mppeMode: config.mppeMode,
                lcpExtensions: config.lcpExtensions,
                swCompression: config.swCompression,
                multilink: config.multilink,
                forceUserspaceVpn: config.forceUserspaceVpn,
                l2tpv3Mode: config.l2tpv3Mode,
                disableIpv6: config.disableIpv6,
                connectionMode: config.connectionMode,
                user: config.user,
                password: config.password,
                psk: config.psk,
                dnsAutomatic: config.dnsAutomatic,
                dnsServers: config.dnsServers,
                mtu: config.mtu,
                splitTunnelSettings: config.splitTunnelSettings,
                proxySettings: config.proxySettings,
              ),
            };
      await _quickSettingsChannel.invokeMethod<void>(
        QuickSettingsContract.syncProfile,
        payload,
      );
    } on PlatformException {
      // Best-effort native mirror; in-app ProfileStore remains authoritative.
    } on MissingPluginException {
      // Unsupported in widget tests / non-Android hosts.
    }
  }

  Future<bool> consumePendingQuickSettingsConnect() async {
    try {
      final raw = await _quickSettingsChannel.invokeMethod<Object>(
        QuickSettingsContract.consumePendingConnect,
      );
      return raw == true;
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
  }

  /// Launcher icon as PNG bytes, or null (Android; missing plugin returns null).
  Future<Uint8List?> getAppIcon(String packageName) async {
    if (packageName.isEmpty) return null;
    try {
      final raw = await _channel.invokeMethod<Object>(
        VpnContract.getAppIcon,
        packageName,
      );
      if (raw is Uint8List) return raw;
      if (raw is List<int>) return Uint8List.fromList(raw);
      return null;
    } on PlatformException {
      return null;
    } on MissingPluginException {
      return null;
    }
  }

  /// Launcher-visible apps (Android). Empty when unsupported or the platform errors.
  Future<List<CandidateApp>> listVpnCandidateApps() async {
    try {
      final raw = await _channel.invokeMethod<Object>(
        VpnContract.listVpnCandidateApps,
      );
      if (raw is! List) return [];
      final out = <CandidateApp>[];
      for (final e in raw) {
        final row = CandidateApp.tryFromMap(e);
        if (row != null) out.add(row);
      }
      out.sort(
        (a, b) => a.label.toLowerCase().compareTo(b.label.toLowerCase()),
      );
      return out;
    } on PlatformException {
      return [];
    } on MissingPluginException {
      return [];
    }
  }

  Future<void> disconnect({
    required ConnectionMode connectionMode,
    String attemptId = '',
  }) {
    return _channel
        .invokeMethod<void>(VpnContract.disconnect, <String, Object?>{
          VpnContract.argConnectionMode: connectionMode.jsonValue,
          if (attemptId.isNotEmpty) VpnContract.argAttemptId: attemptId,
        });
  }

  Future<void> setLogLevel(LogDisplayLevel level) {
    return _channel.invokeMethod<void>(
      VpnContract.setLogLevel,
      <String, Object?>{VpnContract.argLogLevel: level.storageValue},
    );
  }

  /// Checks whether [port] can bind on Android; null if unsupported or check fails.
  Future<bool?> checkProxyPortAvailable(
    int port, {
    required bool allowLanConnections,
  }) async {
    try {
      return await _channel.invokeMethod<bool>(
        VpnContract.checkProxyPortAvailable,
        <String, Object?>{
          VpnContract.argPort: port,
          VpnContract.argProxyAllowLan: allowLanConnections,
        },
      );
    } on PlatformException {
      return null;
    } on MissingPluginException {
      return null;
    }
  }
}
