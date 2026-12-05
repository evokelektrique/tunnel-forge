import 'dart:typed_data';

import 'package:bloc_test/bloc_test.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/features/home/domain/home_models.dart';
import 'package:tunnel_forge/features/home/domain/home_repositories.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/logs_bloc.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';

void main() {
  late _FakeSettingsRepository settingsRepository;
  late _RecordingTunnelRepository tunnelRepository;

  setUp(() {
    settingsRepository = _FakeSettingsRepository(
      initialLevel: LogDisplayLevel.info,
    );
    tunnelRepository = _RecordingTunnelRepository();
  });

  blocTest<LogsBloc, LogsState>(
    'startup keeps persisted display level and initializes tunnel capture to debug',
    build: () =>
        LogsBloc(_FakeLogsRepository(), settingsRepository, tunnelRepository),
    act: (bloc) => bloc.add(const LogsStarted()),
    verify: (bloc) {
      expect(tunnelRepository.levelCalls, [LogDisplayLevel.debug]);
      expect(settingsRepository.savedLevels, isEmpty);
      expect(bloc.state.level, LogDisplayLevel.info);
    },
  );

  blocTest<LogsBloc, LogsState>(
    'display level changes do not reconfigure tunnel log capture level',
    build: () =>
        LogsBloc(_FakeLogsRepository(), settingsRepository, tunnelRepository),
    seed: () => const LogsState(level: LogDisplayLevel.info),
    act: (bloc) =>
        bloc.add(const LogsLevelChangeRequested(LogDisplayLevel.error)),
    expect: () => const [LogsState(level: LogDisplayLevel.error)],
    verify: (bloc) {
      expect(settingsRepository.savedLevels, [LogDisplayLevel.error]);
      expect(tunnelRepository.levelCalls, isEmpty);
    },
  );

  test('clear removes entries from logs repository', () async {
    final logs = _RecordingLogsRepository()
      ..append(
        LogEntry(
          timestamp: DateTime.utc(2026, 1, 1),
          level: LogLevel.info,
          source: LogSource.dart,
          tag: 't',
          message: 'entry',
        ),
      );
    final bloc = LogsBloc(logs, settingsRepository, tunnelRepository);
    addTearDown(bloc.close);

    bloc.add(const LogsStarted());
    await Future<void>.delayed(Duration.zero);
    bloc.add(const LogsCleared());
    await Future<void>.delayed(Duration.zero);

    expect(logs.clearCalls, 1);
    expect(logs.entries, isEmpty);
  });

  test(
    'revision increments on entry emissions and caches visibleLogs',
    () async {
      final bloc = LogsBloc(
        _FakeLogsRepository(),
        settingsRepository,
        tunnelRepository,
      );
      addTearDown(bloc.close);

      final e1 = LogEntry(
        timestamp: DateTime.utc(2026, 1, 1),
        level: LogLevel.info,
        source: LogSource.dart,
        tag: 't',
        message: 'one',
      );
      final e2 = LogEntry(
        timestamp: DateTime.utc(2026, 1, 1, 0, 0, 1),
        level: LogLevel.info,
        source: LogSource.dart,
        tag: 't',
        message: 'two',
      );

      bloc.add(LogsEntriesChanged([e1]));
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.revision, 1);
      final cachedVisible = bloc.state.visibleLogs;
      expect(identical(cachedVisible, bloc.state.visibleLogs), isTrue);

      bloc.add(LogsEntriesChanged([e2]));
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.revision, 2);
    },
  );

  test(
    'visibleLogs filters strictly for info, warning, and error while debug shows all',
    () {
      LogEntry entry(LogLevel level) => LogEntry(
        timestamp: DateTime.utc(2026, 1, 1),
        level: level,
        source: LogSource.dart,
        tag: 't',
        message: level.label,
      );
      final entries = [
        entry(LogLevel.debug),
        entry(LogLevel.info),
        entry(LogLevel.warning),
        entry(LogLevel.error),
      ];

      expect(
        LogsState(
          entries: entries,
          level: LogDisplayLevel.info,
        ).visibleLogs.map((e) => e.level),
        [LogLevel.info],
      );
      expect(
        LogsState(
          entries: entries,
          level: LogDisplayLevel.warning,
        ).visibleLogs.map((e) => e.level),
        [LogLevel.warning],
      );
      expect(
        LogsState(
          entries: entries,
          level: LogDisplayLevel.error,
        ).visibleLogs.map((e) => e.level),
        [LogLevel.error],
      );
      expect(
        LogsState(
          entries: entries,
          level: LogDisplayLevel.debug,
        ).visibleLogs.map((e) => e.level),
        [LogLevel.debug, LogLevel.info, LogLevel.warning, LogLevel.error],
      );
    },
  );
}

class _RecordingLogsRepository implements LogsRepository {
  final List<LogEntry> _entries = <LogEntry>[];
  int clearCalls = 0;

  @override
  List<LogEntry> get entries => List<LogEntry>.unmodifiable(_entries);

  @override
  Stream<List<LogEntry>> get entriesStream => const Stream.empty();

  @override
  Future<void> loadPersisted() async {}

  @override
  void append(LogEntry entry) => _entries.add(entry);

  @override
  void clear() {
    clearCalls += 1;
    _entries.clear();
  }
}

class _FakeLogsRepository implements LogsRepository {
  @override
  List<LogEntry> get entries => const <LogEntry>[];

  @override
  Stream<List<LogEntry>> get entriesStream => const Stream.empty();

  @override
  Future<void> loadPersisted() async {}

  @override
  void append(LogEntry entry) {}

  @override
  void clear() {}
}

class _FakeSettingsRepository implements SettingsRepository {
  _FakeSettingsRepository({required this.initialLevel});

  final LogDisplayLevel initialLevel;
  final List<LogDisplayLevel> savedLevels = <LogDisplayLevel>[];

  @override
  Future<LogDisplayLevel> loadLogDisplayLevel() async => initialLevel;

  @override
  Future<bool> loadBatteryOptimizationConnectPromptShown() async => false;

  @override
  Future<bool> loadUpdateCheckConsentGranted() async => false;

  @override
  Future<bool> loadAutoUpdateCheckEnabled() async => false;

  @override
  Future<void> saveLogDisplayLevel(LogDisplayLevel level) async {
    savedLevels.add(level);
  }

  @override
  Future<void> saveBatteryOptimizationConnectPromptShown(bool shown) async {}

  @override
  Future<void> saveUpdateCheckConsentGranted(bool granted) async {}

  @override
  Future<void> saveAutoUpdateCheckEnabled(bool enabled) async {}

  @override
  Future<ConnectionMode> loadConnectionMode() async => ConnectionMode.vpnTunnel;

  @override
  Future<ConnectivityCheckSettings> loadConnectivityCheckSettings() async =>
      const ConnectivityCheckSettings();

  @override
  Future<IpCheckSettings> loadIpCheckSettings() async =>
      const IpCheckSettings();

  @override
  Future<bool> loadConnectionHapticsEnabled() async => true;

  @override
  Future<ProxySettings> loadProxySettings() async => const ProxySettings();

  @override
  Future<SplitTunnelSettings> loadSplitTunnelSettings() async =>
      const SplitTunnelSettings();

  @override
  Future<void> saveConnectionMode(ConnectionMode mode) async {}

  @override
  Future<void> saveConnectivityCheckSettings(
    ConnectivityCheckSettings settings,
  ) async {}

  @override
  Future<void> saveIpCheckSettings(IpCheckSettings settings) async {}

  @override
  Future<void> saveConnectionHapticsEnabled(bool enabled) async {}

  @override
  Future<void> saveProxySettings(ProxySettings settings) async {}

  @override
  Future<void> saveSplitTunnelSettings(SplitTunnelSettings settings) async {}
}

class _RecordingTunnelRepository implements TunnelRepository {
  final List<LogDisplayLevel> levelCalls = <LogDisplayLevel>[];

  @override
  Future<void> setLogLevel(LogDisplayLevel level) async {
    levelCalls.add(level);
  }

  @override
  Stream<TunnelHostUpdate> get tunnelStates => const Stream.empty();

  @override
  Stream<EngineLogMessage> get engineLogs => const Stream.empty();

  @override
  Stream<ProxyExposure> get proxyExposures => const Stream.empty();

  @override
  Stream<BatteryOptimizationStatus> get batteryOptimizationStatuses =>
      const Stream.empty();

  @override
  Stream<void> get quickSettingsConnectRequests => const Stream.empty();

  @override
  Future<bool> prepareVpn() async => true;

  @override
  Future<void> syncQuickSettingsProfile(
    QuickSettingsProfileConfig? config,
  ) async {}

  @override
  Future<bool> consumePendingQuickSettingsConnect() async => false;

  @override
  Future<bool?> checkProxyPortAvailable(
    int port, {
    required bool allowLanConnections,
  }) async => true;

  @override
  Future<TunnelRuntimeState> getRuntimeState() async =>
      const TunnelRuntimeState.idle();

  @override
  Future<BatteryOptimizationStatus> getBatteryOptimizationStatus() async {
    return const BatteryOptimizationStatus.unknown();
  }

  @override
  Future<BatteryOptimizationRequestResult> openBatteryOptimizationSettings() {
    return Future.value(
      const BatteryOptimizationRequestResult(
        outcome: BatteryOptimizationRequestOutcome.settingsOpened,
      ),
    );
  }

  @override
  Future<BatteryOptimizationRequestResult>
  openManufacturerBackgroundSettings() {
    return Future.value(
      const BatteryOptimizationRequestResult(
        outcome: BatteryOptimizationRequestOutcome.settingsOpened,
      ),
    );
  }

  @override
  Future<BatteryOptimizationRequestResult> requestIgnoreBatteryOptimizations() {
    return Future.value(
      const BatteryOptimizationRequestResult(
        outcome: BatteryOptimizationRequestOutcome.requested,
      ),
    );
  }

  @override
  Future<void> connect(TunnelConnectRequest request) async {}

  @override
  Future<void> disconnect({
    required ConnectionMode connectionMode,
    String attemptId = '',
  }) async {}

  @override
  Future<List<CandidateApp>> listVpnCandidateApps() async => const [];

  @override
  Future<Uint8List?> getAppIcon(String packageName) async => null;

  @override
  void dispose() {}
}
