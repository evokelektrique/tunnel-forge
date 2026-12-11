import 'dart:async';
import 'dart:typed_data';

import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/storage/app_settings_models.dart';
import 'package:tunnel_forge/features/home/domain/home_models.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_client.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_session_config.dart';

class FakeVpnClient extends VpnClient {
  FakeVpnClient({
    this.prepareResult = true,
    this.runtimeState = const TunnelRuntimeState.idle(),
    this.pendingQuickSettingsConnect = false,
    this.portAvailable = true,
    this.candidateApps = const <CandidateApp>[],
    this.appIcons = const <String, Uint8List>{},
    this.connectError,
    this.disconnectError,
    this.prepareError,
    this.onConnect,
    this.onDisconnect,
  }) : super(bindChannels: false);

  final StreamController<TunnelHostUpdate> _states =
      StreamController<TunnelHostUpdate>.broadcast();
  final StreamController<EngineLogMessage> _logs =
      StreamController<EngineLogMessage>.broadcast();
  final StreamController<ProxyExposure> _exposures =
      StreamController<ProxyExposure>.broadcast();
  final StreamController<void> _qsConnects = StreamController<void>.broadcast();

  bool prepareResult;
  TunnelRuntimeState runtimeState;
  bool pendingQuickSettingsConnect;
  bool? portAvailable;
  List<CandidateApp> candidateApps;
  Map<String, Uint8List> appIcons;
  Object? connectError;
  Object? disconnectError;
  Object? prepareError;
  Future<void> Function(TunnelSessionConfig config, String? attemptId)?
  onConnect;
  Future<void> Function({
    required ConnectionMode connectionMode,
    String attemptId,
  })?
  onDisconnect;
  Future<TunnelRuntimeState> Function()? onGetRuntimeState;
  Future<bool> Function()? onPrepareVpn;

  int prepareCalls = 0;
  int disconnectCalls = 0;
  int runtimeStateCalls = 0;
  int consumePendingQsCalls = 0;
  final List<LogDisplayLevel> logLevelCalls = <LogDisplayLevel>[];
  final List<({ConnectionMode connectionMode, String attemptId})>
  disconnectArgs = <({ConnectionMode connectionMode, String attemptId})>[];
  final List<({TunnelSessionConfig config, String? attemptId})> connectCalls =
      <({TunnelSessionConfig config, String? attemptId})>[];
  final List<TunnelSessionConfig?> syncedQuickSettings =
      <TunnelSessionConfig?>[];
  final List<({int port, bool allowLan})> portChecks =
      <({int port, bool allowLan})>[];

  @override
  Stream<TunnelHostUpdate> get tunnelStates => _states.stream;

  @override
  Stream<EngineLogMessage> get engineLogs => _logs.stream;

  @override
  Stream<ProxyExposure> get proxyExposures => _exposures.stream;

  @override
  Stream<void> get quickSettingsConnectRequests => _qsConnects.stream;

  void emitTunnelState(TunnelHostUpdate update) {
    if (!_states.isClosed) _states.add(update);
  }

  void emitEngineLog(EngineLogMessage entry) {
    if (!_logs.isClosed) _logs.add(entry);
  }

  void emitProxyExposure(ProxyExposure exposure) {
    if (!_exposures.isClosed) _exposures.add(exposure);
  }

  void emitQuickSettingsConnect() {
    if (!_qsConnects.isClosed) _qsConnects.add(null);
  }

  @override
  Future<bool> prepareVpn() async {
    prepareCalls += 1;
    if (onPrepareVpn != null) return onPrepareVpn!();
    if (prepareError != null) throw prepareError!;
    return prepareResult;
  }

  @override
  Future<TunnelRuntimeState> getRuntimeState() async {
    runtimeStateCalls += 1;
    if (onGetRuntimeState != null) return onGetRuntimeState!();
    return runtimeState;
  }

  @override
  Future<void> connect(TunnelSessionConfig config, {String? attemptId}) async {
    connectCalls.add((config: config, attemptId: attemptId));
    if (onConnect != null) {
      await onConnect!(config, attemptId);
      return;
    }
    if (connectError != null) throw connectError!;
  }

  @override
  Future<void> disconnect({
    required ConnectionMode connectionMode,
    String attemptId = '',
  }) async {
    disconnectCalls += 1;
    disconnectArgs.add((connectionMode: connectionMode, attemptId: attemptId));
    if (onDisconnect != null) {
      await onDisconnect!(connectionMode: connectionMode, attemptId: attemptId);
      return;
    }
    if (disconnectError != null) throw disconnectError!;
  }

  @override
  Future<void> setLogLevel(LogDisplayLevel level) async {
    logLevelCalls.add(level);
  }

  @override
  Future<void> syncQuickSettingsProfile(TunnelSessionConfig? config) async {
    syncedQuickSettings.add(config);
  }

  @override
  Future<bool> consumePendingQuickSettingsConnect() async {
    consumePendingQsCalls += 1;
    final pending = pendingQuickSettingsConnect;
    pendingQuickSettingsConnect = false;
    return pending;
  }

  @override
  Future<bool?> checkProxyPortAvailable(
    int port, {
    required bool allowLanConnections,
  }) async {
    portChecks.add((port: port, allowLan: allowLanConnections));
    return portAvailable;
  }

  @override
  Future<List<CandidateApp>> listVpnCandidateApps() async => candidateApps;

  @override
  Future<Uint8List?> getAppIcon(String packageName) async =>
      appIcons[packageName];

  @override
  void dispose() {
    unawaited(_states.close());
    unawaited(_logs.close());
    unawaited(_exposures.close());
    unawaited(_qsConnects.close());
    super.dispose();
  }
}
