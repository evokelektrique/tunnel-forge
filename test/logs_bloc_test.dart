import 'package:bloc_test/bloc_test.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/storage/app_settings_store.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/logs_bloc.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';

import 'support/fake_diagnostics_bridge.dart';
import 'support/fake_vpn_client.dart';

void main() {
  late AppSettingsStore settingsStore;
  late FakeVpnClient vpnClient;

  setUp(() {
    SharedPreferences.setMockInitialValues({
      AppSettingsStore.prefsKeyLogDisplayLevel:
          LogDisplayLevel.info.storageValue,
    });
    settingsStore = AppSettingsStore(secretsOverride: MemorySecretStore());
    vpnClient = FakeVpnClient();
  });

  tearDown(() {
    vpnClient.dispose();
  });

  DiagnosticsLogStore makeLogStore([FakeDiagnosticsBridge? bridge]) {
    final store = DiagnosticsLogStore(
      bridgeOverride: bridge ?? FakeDiagnosticsBridge(),
    );
    addTearDown(store.dispose);
    return store;
  }

  blocTest<LogsBloc, LogsState>(
    'startup keeps persisted display level and initializes tunnel capture to debug',
    build: () => LogsBloc(makeLogStore(), settingsStore, vpnClient),
    act: (bloc) => bloc.add(const LogsStarted()),
    verify: (bloc) async {
      expect(vpnClient.logLevelCalls, [LogDisplayLevel.debug]);
      expect(await settingsStore.loadLogDisplayLevel(), LogDisplayLevel.info);
      expect(bloc.state.level, LogDisplayLevel.info);
    },
  );

  blocTest<LogsBloc, LogsState>(
    'display level changes do not reconfigure tunnel log capture level',
    build: () => LogsBloc(makeLogStore(), settingsStore, vpnClient),
    seed: () => const LogsState(level: LogDisplayLevel.info),
    act: (bloc) =>
        bloc.add(const LogsLevelChangeRequested(LogDisplayLevel.error)),
    expect: () => const [LogsState(level: LogDisplayLevel.error)],
    verify: (bloc) async {
      expect(await settingsStore.loadLogDisplayLevel(), LogDisplayLevel.error);
      expect(vpnClient.logLevelCalls, isEmpty);
    },
  );

  test('clear removes entries from diagnostics log store', () async {
    final bridge = FakeDiagnosticsBridge();
    final logs = makeLogStore(bridge)
      ..append(
        LogEntry(
          timestamp: DateTime.utc(2026, 1, 1),
          level: LogLevel.info,
          source: LogSource.dart,
          tag: 't',
          message: 'entry',
        ),
      );
    final bloc = LogsBloc(logs, settingsStore, vpnClient);
    addTearDown(bloc.close);

    bloc.add(const LogsStarted());
    await Future<void>.delayed(Duration.zero);
    bloc.add(const LogsCleared());
    await Future<void>.delayed(Duration.zero);

    expect(bridge.clearCalls, 1);
    expect(logs.entries, isEmpty);
  });

  test(
    'revision increments on entry emissions and caches visibleLogs',
    () async {
      final bloc = LogsBloc(makeLogStore(), settingsStore, vpnClient);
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
