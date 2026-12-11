// VPN [MethodChannel] client: Flutter invokes prepare/connect/disconnect; Android pushes state and engine logs.
import 'dart:async';

import 'package:flutter/services.dart';

import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/storage/app_settings_models.dart';
import 'package:tunnel_forge/features/home/domain/home_models.dart';
import 'package:tunnel_forge/features/home/domain/log_redaction.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_contract.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_failure.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_session_config.dart';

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

/// Deep platform client for VPN tunnel control, Quick Settings sync, app-picker queries,
/// and broadcast host event streams.
class VpnClient {
  VpnClient({
    MethodChannel? channel,
    MethodChannel? quickSettingsChannel,
    VpnTunnelHostCallback? onTunnelState,
    VpnEngineLogCallback? onEngineLog,
    VpnProxyExposureCallback? onProxyExposureChanged,
    VoidCallback? onQuickSettingsConnect,
    bool bindChannels = true,
  }) : _channel = channel ?? const MethodChannel(VpnContract.channel),
       _quickSettingsChannel =
           quickSettingsChannel ??
           const MethodChannel(QuickSettingsContract.channel),
       _onTunnelState = onTunnelState,
       _onEngineLog = onEngineLog,
       _onProxyExposureChanged = onProxyExposureChanged,
       _onQuickSettingsConnect = onQuickSettingsConnect,
       _bindChannels = bindChannels {
    if (_bindChannels) {
      _channel.setMethodCallHandler(_handleHostCall);
      _quickSettingsChannel.setMethodCallHandler(_handleQuickSettingsCall);
    }
  }

  final MethodChannel _channel;
  final MethodChannel _quickSettingsChannel;
  final VpnTunnelHostCallback? _onTunnelState;
  final VpnEngineLogCallback? _onEngineLog;
  final VpnProxyExposureCallback? _onProxyExposureChanged;
  final VoidCallback? _onQuickSettingsConnect;
  final bool _bindChannels;

  final StreamController<TunnelHostUpdate> _tunnelStateController =
      StreamController<TunnelHostUpdate>.broadcast();
  final StreamController<EngineLogMessage> _engineLogController =
      StreamController<EngineLogMessage>.broadcast();
  final StreamController<ProxyExposure> _proxyExposureController =
      StreamController<ProxyExposure>.broadcast();
  final StreamController<void> _quickSettingsConnectController =
      StreamController<void>.broadcast();

  Stream<TunnelHostUpdate> get tunnelStates => _tunnelStateController.stream;
  Stream<EngineLogMessage> get engineLogs => _engineLogController.stream;
  Stream<ProxyExposure> get proxyExposures => _proxyExposureController.stream;
  Stream<void> get quickSettingsConnectRequests =>
      _quickSettingsConnectController.stream;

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
        if (!_tunnelStateController.isClosed) {
          _tunnelStateController.add(update);
        }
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
        if (!_proxyExposureController.isClosed) {
          _proxyExposureController.add(exposure);
        }
      }
    }
  }

  Future<dynamic> _handleQuickSettingsCall(MethodCall call) async {
    if (call.method == QuickSettingsContract.onConnect) {
      _onQuickSettingsConnect?.call();
      if (!_quickSettingsConnectController.isClosed) {
        _quickSettingsConnectController.add(null);
      }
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
    final logLevel = LogLevel.fromAndroidPriority(level);
    final source = LogSource.parse(
      raw[VpnContract.argEngineLogSource]?.toString(),
    );
    final tag = raw[VpnContract.argEngineLogTag]?.toString() ?? 'tunnel_engine';
    final message = raw[VpnContract.argEngineLogMessage]?.toString() ?? '';
    _onEngineLog?.call(logLevel, source, tag, message);
    if (!_engineLogController.isClosed) {
      _engineLogController.add(
        EngineLogMessage(
          timestamp: DateTime.now(),
          level: logLevel,
          source: source,
          tag: tag,
          message: message,
        ),
      );
    }
  }

  /// Clears inbound method handlers and closes broadcast streams.
  void dispose() {
    if (_bindChannels) {
      _channel.setMethodCallHandler(null);
      _quickSettingsChannel.setMethodCallHandler(null);
    }
    unawaited(_tunnelStateController.close());
    unawaited(_engineLogController.close());
    unawaited(_proxyExposureController.close());
    unawaited(_quickSettingsConnectController.close());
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

  Future<void> connect(TunnelSessionConfig config, {String attemptId = ''}) {
    return _channel.invokeMethod<void>(
      VpnContract.connect,
      config.toPlatformPayload(attemptId: attemptId),
    );
  }

  /// Syncs the current profile and global settings to Android's Quick Settings store.
  Future<void> syncQuickSettingsProfile(TunnelSessionConfig? config) async {
    try {
      final payload = config?.toPlatformPayload(
        includeQuickSettingsMetadata: true,
      );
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

  Future<void> setLogLevel(LogDisplayLevel level) async {
    try {
      await _channel.invokeMethod<void>(
        VpnContract.setLogLevel,
        <String, Object?>{VpnContract.argLogLevel: level.storageValue},
      );
    } on MissingPluginException {
      // Ignored in tests or headless environments without a native channel.
    } on PlatformException {
      // Do not block startup log loading if the native level setter fails.
    }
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
