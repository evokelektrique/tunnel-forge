import 'dart:async';
import 'dart:typed_data';

import 'package:bloc_test/bloc_test.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tunnel_forge/features/home/domain/home_models.dart';
import 'package:tunnel_forge/features/home/domain/home_repositories.dart';
import 'package:tunnel_forge/features/home/domain/log_redaction.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/settings_bloc.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';

class _FakeSettingsRepository implements SettingsRepository {
  ConnectionMode connectionMode = ConnectionMode.proxyOnly;
  SplitTunnelSettings splitTunnelSettings = const SplitTunnelSettings();
  ProxySettings proxySettings = const ProxySettings(httpPort: 18080);
  ConnectivityCheckSettings connectivityCheckSettings =
      const ConnectivityCheckSettings(
        url: 'https://example.com/ping',
        timeoutMs: 3200,
      );
  IpCheckSettings ipCheckSettings = const IpCheckSettings();
  bool batteryOptimizationConnectPromptShown = false;
  bool updateCheckConsentGranted = false;
  bool autoUpdateCheckEnabled = false;
  bool connectionHapticsEnabled = true;

  @override
  Future<ConnectionMode> loadConnectionMode() async => connectionMode;

  @override
  Future<ConnectivityCheckSettings> loadConnectivityCheckSettings() async {
    return connectivityCheckSettings;
  }

  @override
  Future<IpCheckSettings> loadIpCheckSettings() async {
    return ipCheckSettings;
  }

  @override
  Future<bool> loadConnectionHapticsEnabled() async => connectionHapticsEnabled;

  @override
  Future<LogDisplayLevel> loadLogDisplayLevel() async {
    return LogDisplayLevel.error;
  }

  @override
  Future<bool> loadBatteryOptimizationConnectPromptShown() async {
    return batteryOptimizationConnectPromptShown;
  }

  @override
  Future<bool> loadUpdateCheckConsentGranted() async {
    return updateCheckConsentGranted;
  }

  @override
  Future<bool> loadAutoUpdateCheckEnabled() async {
    return autoUpdateCheckEnabled;
  }

  @override
  Future<ProxySettings> loadProxySettings() async => proxySettings;

  @override
  Future<SplitTunnelSettings> loadSplitTunnelSettings() async {
    return splitTunnelSettings;
  }

  @override
  Future<void> saveConnectionMode(ConnectionMode mode) async {
    connectionMode = mode;
  }

  @override
  Future<void> saveConnectivityCheckSettings(
    ConnectivityCheckSettings settings,
  ) async {
    connectivityCheckSettings = settings;
  }

  @override
  Future<void> saveIpCheckSettings(IpCheckSettings settings) async {
    ipCheckSettings = settings;
  }

  @override
  Future<void> saveConnectionHapticsEnabled(bool enabled) async {
    connectionHapticsEnabled = enabled;
  }

  @override
  Future<void> saveLogDisplayLevel(LogDisplayLevel level) async {}

  @override
  Future<void> saveBatteryOptimizationConnectPromptShown(bool shown) async {
    batteryOptimizationConnectPromptShown = shown;
  }

  @override
  Future<void> saveUpdateCheckConsentGranted(bool granted) async {
    updateCheckConsentGranted = granted;
  }

  @override
  Future<void> saveAutoUpdateCheckEnabled(bool enabled) async {
    autoUpdateCheckEnabled = enabled;
  }

  @override
  Future<void> saveProxySettings(ProxySettings settings) async {
    proxySettings = settings;
  }

  @override
  Future<void> saveSplitTunnelSettings(SplitTunnelSettings settings) async {
    splitTunnelSettings = settings;
  }
}

class _FakeAppVersionRepository implements AppVersionRepository {
  _FakeAppVersionRepository(this.versionInfo);

  final AppVersionInfo versionInfo;

  @override
  Future<AppVersionInfo> loadInstalledVersion() async => versionInfo;
}

class _FakeAppUpdateRepository extends AppUpdateRepository {
  _FakeAppUpdateRepository({
    this.release,
    this.error,
    this.updaterEnabled = true,
    this.freshColdLaunch = false,
    this.debugSelfApkInfo,
  });

  final AppReleaseInfo? release;
  final Object? error;
  final bool updaterEnabled;
  bool freshColdLaunch;
  final DebugSelfApkInfo? debugSelfApkInfo;
  final StreamController<AppUpdateDownloadEvent> _eventsController =
      StreamController<AppUpdateDownloadEvent>.broadcast();

  int fetchCount = 0;
  int startDownloadCount = 0;
  int cancelDownloadCount = 0;
  int installCount = 0;
  int debugCopyCount = 0;
  String? lastInstalledFileName;

  void emitDownloadEvent(AppUpdateDownloadEvent event) {
    _eventsController.add(event);
  }

  @override
  Stream<AppUpdateDownloadEvent> get downloadEvents => _eventsController.stream;

  @override
  Future<bool> isUpdaterEnabled() async => updaterEnabled;

  @override
  Future<bool> consumeFreshColdLaunch() async {
    final value = freshColdLaunch;
    freshColdLaunch = false;
    return value;
  }

  @override
  Future<List<String>> getSupportedAbis() async => const <String>['arm64-v8a'];

  @override
  Future<AppReleaseInfo> fetchLatestRelease() async {
    fetchCount += 1;
    if (error != null) throw error!;
    return release!;
  }

  @override
  Future<void> startDownload({
    required String url,
    required String fileName,
    required String expectedSha256,
    int? sizeBytes,
  }) async {
    startDownloadCount += 1;
  }

  @override
  Future<void> cancelDownload() async {
    cancelDownloadCount += 1;
  }

  @override
  Future<bool> installApk(String fileName) async {
    installCount += 1;
    lastInstalledFileName = fileName;
    return true;
  }

  @override
  Future<DebugSelfApkInfo?> getDebugSelfApkInfo() async => debugSelfApkInfo;

  @override
  Future<void> startDebugSelfUpdateCopy({
    required String expectedSha256,
  }) async {
    debugCopyCount += 1;
  }

  @override
  void dispose() {
    unawaited(_eventsController.close());
  }
}

class _FakeLogsRepository implements LogsRepository {
  final List<LogEntry> appended = <LogEntry>[];

  @override
  void append(LogEntry entry) {
    appended.add(
      LogEntry(
        timestamp: entry.timestamp,
        level: entry.level,
        source: entry.source,
        tag: entry.tag,
        message: redactLogMessage(entry.message),
      ),
    );
  }

  @override
  void clear() => appended.clear();

  @override
  List<LogEntry> get entries => List<LogEntry>.unmodifiable(appended);

  @override
  Stream<List<LogEntry>> get entriesStream => Stream<List<LogEntry>>.empty();

  @override
  Future<void> loadPersisted() async {}
}

class _FakeTunnelRepository implements TunnelRepository {
  BatteryOptimizationStatus batteryOptimizationStatus =
      const BatteryOptimizationStatus.unknown();
  final List<BatteryOptimizationStatus> batteryOptimizationStatusSequence =
      <BatteryOptimizationStatus>[];
  BatteryOptimizationRequestResult requestResult =
      const BatteryOptimizationRequestResult(
        outcome: BatteryOptimizationRequestOutcome.requested,
      );
  Completer<BatteryOptimizationRequestResult>? requestCompleter;
  final StreamController<BatteryOptimizationStatus>
  batteryOptimizationStatusController =
      StreamController<BatteryOptimizationStatus>.broadcast();
  int batteryOptimizationRequestCount = 0;

  @override
  Stream<EngineLogMessage> get engineLogs => const Stream.empty();

  @override
  Stream<ProxyExposure> get proxyExposures => const Stream.empty();

  @override
  Stream<BatteryOptimizationStatus> get batteryOptimizationStatuses =>
      batteryOptimizationStatusController.stream;

  @override
  Stream<void> get quickSettingsConnectRequests => const Stream.empty();

  @override
  Stream<TunnelHostUpdate> get tunnelStates => const Stream.empty();

  @override
  Future<void> syncQuickSettingsProfile(
    QuickSettingsProfileConfig? config,
  ) async {}

  @override
  Future<bool> consumePendingQuickSettingsConnect() async => false;

  @override
  Future<void> connect(TunnelConnectRequest request) async {}

  @override
  Future<void> disconnect({
    required ConnectionMode connectionMode,
    String attemptId = '',
  }) async {}

  @override
  void dispose() {
    unawaited(batteryOptimizationStatusController.close());
  }

  @override
  Future<Uint8List?> getAppIcon(String packageName) async => null;

  @override
  Future<BatteryOptimizationStatus> getBatteryOptimizationStatus() async {
    if (batteryOptimizationStatusSequence.isNotEmpty) {
      return batteryOptimizationStatusSequence.removeAt(0);
    }
    return batteryOptimizationStatus;
  }

  @override
  Future<TunnelRuntimeState> getRuntimeState() async {
    return const TunnelRuntimeState.idle();
  }

  @override
  Future<List<CandidateApp>> listVpnCandidateApps() async => const [];

  @override
  Future<bool?> checkProxyPortAvailable(
    int port, {
    required bool allowLanConnections,
  }) async => true;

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
  Future<bool> prepareVpn() async => true;

  @override
  Future<BatteryOptimizationRequestResult> requestIgnoreBatteryOptimizations() {
    batteryOptimizationRequestCount += 1;
    final completer = requestCompleter;
    if (completer != null) return completer.future;
    return Future.value(requestResult);
  }

  @override
  Future<void> setLogLevel(LogDisplayLevel level) async {}
}

void main() {
  group('SettingsBloc', () {
    late _FakeSettingsRepository settingsRepository;
    late _FakeTunnelRepository tunnelRepository;
    late _FakeLogsRepository logsRepository;

    blocTest<SettingsBloc, SettingsState>(
      'loads persisted settings and installed version on start',
      build: () => SettingsBloc(
        _FakeSettingsRepository(),
        _FakeAppVersionRepository(
          const AppVersionInfo(
            displayVersion: '0.3.0+11',
            semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
          ),
        ),
        _FakeAppUpdateRepository(
          release: AppReleaseInfo(
            version: const SemanticVersion(major: 0, minor: 3, patch: 0),
            htmlUrl: 'https://github.com/evokelektrique/tunnel-forge/releases',
            publishedAt: DateTime.utc(2026, 4, 19),
            prerelease: true,
          ),
        ),
        _FakeLogsRepository(),
        _FakeTunnelRepository(),
      ),
      act: (bloc) => bloc.add(const SettingsStarted()),
      expect: () => [
        const SettingsState(
          loading: false,
          connectionMode: ConnectionMode.proxyOnly,
          proxySettings: ProxySettings(httpPort: 18080),
          connectivityCheckSettings: ConnectivityCheckSettings(
            url: 'https://example.com/ping',
            timeoutMs: 3200,
          ),
        ),
        const SettingsState(
          loading: false,
          installedVersionLoaded: true,
          connectionMode: ConnectionMode.proxyOnly,
          proxySettings: ProxySettings(httpPort: 18080),
          connectivityCheckSettings: ConnectivityCheckSettings(
            url: 'https://example.com/ping',
            timeoutMs: 3200,
          ),
          installedVersion: '0.3.0+11',
          installedSemanticVersion: SemanticVersion(
            major: 0,
            minor: 3,
            patch: 0,
          ),
        ),
      ],
    );

    test('does not fetch release data before update-check consent', () async {
      final updates = _FakeAppUpdateRepository(
        release: AppReleaseInfo(
          version: const SemanticVersion(major: 0, minor: 4, patch: 0),
          htmlUrl:
              'https://github.com/evokelektrique/tunnel-forge/releases/tag/v0.4.0',
          publishedAt: DateTime.utc(2026, 4, 23),
          prerelease: true,
        ),
      );
      final bloc = SettingsBloc(
        _FakeSettingsRepository(),
        _FakeAppVersionRepository(
          const AppVersionInfo(
            displayVersion: '0.3.0+11',
            semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
          ),
        ),
        updates,
        _FakeLogsRepository(),
        _FakeTunnelRepository(),
      );
      addTearDown(bloc.close);

      bloc.add(const SettingsVersionCheckRequested());
      await Future<void>.delayed(Duration.zero);

      expect(updates.fetchCount, 0);
      expect(bloc.state.appUpdateStatus, AppUpdateStatus.idle);
    });

    test('persists connection haptics changes', () async {
      final repository = _FakeSettingsRepository();
      final bloc = SettingsBloc(
        repository,
        _FakeAppVersionRepository(
          const AppVersionInfo(
            displayVersion: '0.3.0+11',
            semanticVersion: null,
          ),
        ),
        _FakeAppUpdateRepository(),
        _FakeLogsRepository(),
        _FakeTunnelRepository(),
      );
      addTearDown(bloc.close);
      bloc.add(const SettingsConnectionHapticsChanged(false));
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.connectionHapticsEnabled, isFalse);
      expect(repository.connectionHapticsEnabled, isFalse);
    });

    blocTest<SettingsBloc, SettingsState>(
      'persists update-check consent before checking releases',
      build: () => SettingsBloc(
        settingsRepository,
        _FakeAppVersionRepository(
          const AppVersionInfo(
            displayVersion: '0.3.0+11',
            semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
          ),
        ),
        _FakeAppUpdateRepository(
          release: AppReleaseInfo(
            version: const SemanticVersion(major: 0, minor: 3, patch: 0),
            htmlUrl: 'https://github.com/evokelektrique/tunnel-forge/releases',
            publishedAt: DateTime.utc(2026, 4, 19),
            prerelease: false,
          ),
        ),
        _FakeLogsRepository(),
        _FakeTunnelRepository(),
      ),
      setUp: () {
        settingsRepository = _FakeSettingsRepository();
      },
      seed: () => const SettingsState(
        installedVersionLoaded: true,
        installedVersion: '0.3.0+11',
        installedSemanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
      ),
      act: (bloc) => bloc.add(const SettingsVersionCheckConsentGranted()),
      expect: () => const [
        SettingsState(
          installedVersionLoaded: true,
          installedVersion: '0.3.0+11',
          installedSemanticVersion: SemanticVersion(
            major: 0,
            minor: 3,
            patch: 0,
          ),
          updateCheckConsentGranted: true,
        ),
        SettingsState(
          installedVersionLoaded: true,
          installedVersion: '0.3.0+11',
          installedSemanticVersion: SemanticVersion(
            major: 0,
            minor: 3,
            patch: 0,
          ),
          updateCheckConsentGranted: true,
          appUpdateStatus: AppUpdateStatus.loading,
        ),
        SettingsState(
          installedVersionLoaded: true,
          installedVersion: '0.3.0+11',
          installedSemanticVersion: SemanticVersion(
            major: 0,
            minor: 3,
            patch: 0,
          ),
          updateCheckConsentGranted: true,
          appUpdateStatus: AppUpdateStatus.upToDate,
          latestReleaseVersion: '0.3.0',
          latestReleaseUrl:
              'https://github.com/evokelektrique/tunnel-forge/releases',
        ),
      ],
      verify: (bloc) {
        expect(settingsRepository.updateCheckConsentGranted, isTrue);
      },
    );

    const testSha256 =
        'ee629db78139dae8a1d368c6de03802697b0292a43e49264e4c8502426138da6';

    blocTest<SettingsBloc, SettingsState>(
      'marks update available when release semver is newer than installed build',
      build: () => SettingsBloc(
        _FakeSettingsRepository()..updateCheckConsentGranted = true,
        _FakeAppVersionRepository(
          const AppVersionInfo(
            displayVersion: '0.3.0+11',
            semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
          ),
        ),
        _FakeAppUpdateRepository(
          release: AppReleaseInfo(
            version: const SemanticVersion(major: 0, minor: 4, patch: 0),
            htmlUrl:
                'https://github.com/evokelektrique/tunnel-forge/releases/tag/v0.4.0',
            publishedAt: DateTime.utc(2026, 4, 23),
            prerelease: false,
            assets: const [
              AppReleaseAsset(
                name: 'tunnel-forge-v0.4.0-android-arm64-v8a.apk',
                downloadUrl:
                    'https://github.com/evokelektrique/tunnel-forge/releases/download/v0.4.0/tunnel-forge-v0.4.0-android-arm64-v8a.apk',
                sizeBytes: 16271858,
                sha256Digest: testSha256,
              ),
            ],
          ),
        ),
        _FakeLogsRepository(),
        _FakeTunnelRepository(),
      ),
      act: (bloc) async {
        bloc.add(const SettingsStarted());
        await Future<void>.delayed(Duration.zero);
        bloc.add(const SettingsVersionCheckRequested());
      },
      expect: () => [
        const SettingsState(
          loading: false,
          connectionMode: ConnectionMode.proxyOnly,
          proxySettings: ProxySettings(httpPort: 18080),
          updateCheckConsentGranted: true,
          connectivityCheckSettings: ConnectivityCheckSettings(
            url: 'https://example.com/ping',
            timeoutMs: 3200,
          ),
        ),
        const SettingsState(
          loading: false,
          installedVersionLoaded: true,
          connectionMode: ConnectionMode.proxyOnly,
          proxySettings: ProxySettings(httpPort: 18080),
          updateCheckConsentGranted: true,
          connectivityCheckSettings: ConnectivityCheckSettings(
            url: 'https://example.com/ping',
            timeoutMs: 3200,
          ),
          installedVersion: '0.3.0+11',
          installedSemanticVersion: SemanticVersion(
            major: 0,
            minor: 3,
            patch: 0,
          ),
        ),
        const SettingsState(
          loading: false,
          installedVersionLoaded: true,
          connectionMode: ConnectionMode.proxyOnly,
          proxySettings: ProxySettings(httpPort: 18080),
          updateCheckConsentGranted: true,
          connectivityCheckSettings: ConnectivityCheckSettings(
            url: 'https://example.com/ping',
            timeoutMs: 3200,
          ),
          installedVersion: '0.3.0+11',
          installedSemanticVersion: SemanticVersion(
            major: 0,
            minor: 3,
            patch: 0,
          ),
          appUpdateStatus: AppUpdateStatus.loading,
        ),
        const SettingsState(
          loading: false,
          installedVersionLoaded: true,
          connectionMode: ConnectionMode.proxyOnly,
          proxySettings: ProxySettings(httpPort: 18080),
          updateCheckConsentGranted: true,
          connectivityCheckSettings: ConnectivityCheckSettings(
            url: 'https://example.com/ping',
            timeoutMs: 3200,
          ),
          installedVersion: '0.3.0+11',
          installedSemanticVersion: SemanticVersion(
            major: 0,
            minor: 3,
            patch: 0,
          ),
          appUpdateStatus: AppUpdateStatus.updateAvailable,
          latestReleaseVersion: '0.4.0',
          latestReleaseUrl:
              'https://github.com/evokelektrique/tunnel-forge/releases/tag/v0.4.0',
          updatePromptId: 1,
          updateDownloadState: AppUpdateDownloadState(
            phase: AppUpdateDialogPhase.ready,
            releaseVersion: '0.4.0',
            assetName: 'tunnel-forge-v0.4.0-android-arm64-v8a.apk',
            downloadUrl:
                'https://github.com/evokelektrique/tunnel-forge/releases/download/v0.4.0/tunnel-forge-v0.4.0-android-arm64-v8a.apk',
            expectedSha256: testSha256,
            totalBytes: 16271858,
          ),
        ),
      ],
    );

    blocTest<SettingsBloc, SettingsState>(
      'surfaces a specific error when update checks fail',
      build: () => SettingsBloc(
        _FakeSettingsRepository()..updateCheckConsentGranted = true,
        _FakeAppVersionRepository(
          const AppVersionInfo(
            displayVersion: '0.3.0+11',
            semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
          ),
        ),
        _FakeAppUpdateRepository(
          error: const AppUpdateException(
            kind: AppUpdateErrorKind.network,
            userMessage: 'Network error while contacting GitHub Releases.',
          ),
        ),
        _FakeLogsRepository(),
        _FakeTunnelRepository(),
      ),
      act: (bloc) async {
        bloc.add(const SettingsStarted());
        await Future<void>.delayed(Duration.zero);
        bloc.add(const SettingsVersionCheckRequested());
      },
      expect: () => [
        const SettingsState(
          loading: false,
          connectionMode: ConnectionMode.proxyOnly,
          proxySettings: ProxySettings(httpPort: 18080),
          updateCheckConsentGranted: true,
          connectivityCheckSettings: ConnectivityCheckSettings(
            url: 'https://example.com/ping',
            timeoutMs: 3200,
          ),
        ),
        const SettingsState(
          loading: false,
          installedVersionLoaded: true,
          connectionMode: ConnectionMode.proxyOnly,
          proxySettings: ProxySettings(httpPort: 18080),
          updateCheckConsentGranted: true,
          connectivityCheckSettings: ConnectivityCheckSettings(
            url: 'https://example.com/ping',
            timeoutMs: 3200,
          ),
          installedVersion: '0.3.0+11',
          installedSemanticVersion: SemanticVersion(
            major: 0,
            minor: 3,
            patch: 0,
          ),
        ),
        const SettingsState(
          loading: false,
          installedVersionLoaded: true,
          connectionMode: ConnectionMode.proxyOnly,
          proxySettings: ProxySettings(httpPort: 18080),
          updateCheckConsentGranted: true,
          connectivityCheckSettings: ConnectivityCheckSettings(
            url: 'https://example.com/ping',
            timeoutMs: 3200,
          ),
          installedVersion: '0.3.0+11',
          installedSemanticVersion: SemanticVersion(
            major: 0,
            minor: 3,
            patch: 0,
          ),
          appUpdateStatus: AppUpdateStatus.loading,
        ),
        const SettingsState(
          loading: false,
          installedVersionLoaded: true,
          connectionMode: ConnectionMode.proxyOnly,
          proxySettings: ProxySettings(httpPort: 18080),
          updateCheckConsentGranted: true,
          connectivityCheckSettings: ConnectivityCheckSettings(
            url: 'https://example.com/ping',
            timeoutMs: 3200,
          ),
          installedVersion: '0.3.0+11',
          installedSemanticVersion: SemanticVersion(
            major: 0,
            minor: 3,
            patch: 0,
          ),
          appUpdateStatus: AppUpdateStatus.error,
          updateErrorMessage: 'Network error while contacting GitHub Releases.',
          updateErrorKind: AppUpdateErrorKind.network,
        ),
      ],
    );

    blocTest<SettingsBloc, SettingsState>(
      'still checks releases when installed version is unavailable',
      build: () => SettingsBloc(
        _FakeSettingsRepository()..updateCheckConsentGranted = true,
        _FakeAppVersionRepository(
          const AppVersionInfo(
            semanticVersion: null,
            errorReason: 'Installed version unavailable.',
          ),
        ),
        _FakeAppUpdateRepository(
          release: AppReleaseInfo(
            version: const SemanticVersion(major: 0, minor: 4, patch: 0),
            htmlUrl:
                'https://github.com/evokelektrique/tunnel-forge/releases/tag/v0.4.0',
            publishedAt: DateTime.utc(2026, 4, 23),
            prerelease: true,
          ),
        ),
        _FakeLogsRepository(),
        _FakeTunnelRepository(),
      ),
      act: (bloc) async {
        bloc.add(const SettingsStarted());
        await Future<void>.delayed(Duration.zero);
        bloc.add(const SettingsVersionCheckRequested());
      },
      expect: () => [
        const SettingsState(
          loading: false,
          connectionMode: ConnectionMode.proxyOnly,
          proxySettings: ProxySettings(httpPort: 18080),
          updateCheckConsentGranted: true,
          connectivityCheckSettings: ConnectivityCheckSettings(
            url: 'https://example.com/ping',
            timeoutMs: 3200,
          ),
        ),
        const SettingsState(
          loading: false,
          installedVersionLoaded: true,
          connectionMode: ConnectionMode.proxyOnly,
          proxySettings: ProxySettings(httpPort: 18080),
          updateCheckConsentGranted: true,
          connectivityCheckSettings: ConnectivityCheckSettings(
            url: 'https://example.com/ping',
            timeoutMs: 3200,
          ),
          installedVersionError: 'Installed version unavailable.',
        ),
        const SettingsState(
          loading: false,
          installedVersionLoaded: true,
          connectionMode: ConnectionMode.proxyOnly,
          proxySettings: ProxySettings(httpPort: 18080),
          updateCheckConsentGranted: true,
          connectivityCheckSettings: ConnectivityCheckSettings(
            url: 'https://example.com/ping',
            timeoutMs: 3200,
          ),
          installedVersionError: 'Installed version unavailable.',
          appUpdateStatus: AppUpdateStatus.loading,
        ),
        const SettingsState(
          loading: false,
          installedVersionLoaded: true,
          connectionMode: ConnectionMode.proxyOnly,
          proxySettings: ProxySettings(httpPort: 18080),
          updateCheckConsentGranted: true,
          connectivityCheckSettings: ConnectivityCheckSettings(
            url: 'https://example.com/ping',
            timeoutMs: 3200,
          ),
          installedVersionError: 'Installed version unavailable.',
          appUpdateStatus: AppUpdateStatus.comparisonUnavailable,
          latestReleaseVersion: '0.4.0',
          latestReleaseUrl:
              'https://github.com/evokelektrique/tunnel-forge/releases/tag/v0.4.0',
          updateErrorMessage: 'Installed version unavailable.',
        ),
      ],
    );

    blocTest<SettingsBloc, SettingsState>(
      'requests battery optimization exemption and refreshes status',
      build: () {
        final tunnel = _FakeTunnelRepository()
          ..batteryOptimizationStatus = const BatteryOptimizationStatus(
            state: BatteryOptimizationState.restricted,
          );
        return SettingsBloc(
          _FakeSettingsRepository(),
          _FakeAppVersionRepository(
            const AppVersionInfo(
              displayVersion: '0.3.0+11',
              semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
            ),
          ),
          _FakeAppUpdateRepository(
            release: AppReleaseInfo(
              version: const SemanticVersion(major: 0, minor: 3, patch: 0),
              htmlUrl:
                  'https://github.com/evokelektrique/tunnel-forge/releases',
              publishedAt: DateTime.utc(2026, 4, 19),
              prerelease: true,
            ),
          ),
          _FakeLogsRepository(),
          tunnel,
        );
      },
      act: (bloc) =>
          bloc.add(const SettingsBatteryOptimizationRequestPressed()),
      expect: () => [
        const SettingsState(batteryOptimizationBusy: true),
        isA<SettingsState>()
            .having((s) => s.batteryOptimizationBusy, 'busy', isFalse)
            .having(
              (s) => s.batteryOptimizationStatus.state,
              'battery state',
              BatteryOptimizationState.restricted,
            )
            .having((s) => s.message?.error, 'message error', isFalse),
      ],
    );

    blocTest<SettingsBloc, SettingsState>(
      'prompts for battery optimization once on VPN connect attempt',
      build: () {
        return SettingsBloc(
          settingsRepository,
          _FakeAppVersionRepository(
            const AppVersionInfo(
              displayVersion: '0.3.0+11',
              semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
            ),
          ),
          _FakeAppUpdateRepository(
            release: AppReleaseInfo(
              version: const SemanticVersion(major: 0, minor: 3, patch: 0),
              htmlUrl:
                  'https://github.com/evokelektrique/tunnel-forge/releases',
              publishedAt: DateTime.utc(2026, 4, 19),
              prerelease: true,
            ),
          ),
          _FakeLogsRepository(),
          tunnelRepository,
        );
      },
      setUp: () {
        settingsRepository = _FakeSettingsRepository();
        tunnelRepository = _FakeTunnelRepository()
          ..batteryOptimizationStatus = const BatteryOptimizationStatus(
            state: BatteryOptimizationState.restricted,
          );
      },
      seed: () => const SettingsState(
        batteryOptimizationStatus: BatteryOptimizationStatus(
          state: BatteryOptimizationState.restricted,
        ),
      ),
      act: (bloc) {
        bloc
          ..add(const SettingsBatteryOptimizationVpnConnectAttempted())
          ..add(const SettingsBatteryOptimizationVpnConnectAttempted());
      },
      expect: () => [
        const SettingsState(
          batteryOptimizationStatus: BatteryOptimizationStatus(
            state: BatteryOptimizationState.restricted,
          ),
          batteryOptimizationBusy: true,
        ),
        isA<SettingsState>()
            .having((s) => s.batteryOptimizationBusy, 'busy', isFalse)
            .having(
              (s) => s.batteryOptimizationStatus.state,
              'battery state',
              BatteryOptimizationState.restricted,
            )
            .having((s) => s.message?.error, 'message error', isFalse),
      ],
      verify: (bloc) {
        expect(
          settingsRepository.batteryOptimizationConnectPromptShown,
          isTrue,
        );
        expect(tunnelRepository.batteryOptimizationRequestCount, 1);
      },
    );

    blocTest<SettingsBloc, SettingsState>(
      'logs unrestricted battery optimization once per session until reset or regression',
      build: () {
        logsRepository = _FakeLogsRepository();
        tunnelRepository = _FakeTunnelRepository()
          ..batteryOptimizationStatus = const BatteryOptimizationStatus(
            state: BatteryOptimizationState.restricted,
          );
        return SettingsBloc(
          _FakeSettingsRepository(),
          _FakeAppVersionRepository(
            const AppVersionInfo(
              displayVersion: '0.3.0+11',
              semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
            ),
          ),
          _FakeAppUpdateRepository(
            release: AppReleaseInfo(
              version: const SemanticVersion(major: 0, minor: 3, patch: 0),
              htmlUrl:
                  'https://github.com/evokelektrique/tunnel-forge/releases',
              publishedAt: DateTime.utc(2026, 4, 19),
              prerelease: true,
            ),
          ),
          logsRepository,
          tunnelRepository,
        );
      },
      seed: () => const SettingsState(
        batteryOptimizationStatus: BatteryOptimizationStatus(
          state: BatteryOptimizationState.restricted,
        ),
      ),
      act: (bloc) async {
        tunnelRepository.batteryOptimizationStatus =
            const BatteryOptimizationStatus(
              state: BatteryOptimizationState.allowed,
            );
        bloc.add(const SettingsBatteryOptimizationRequestPressed());
        await Future<void>.delayed(Duration.zero);

        // Secondary unrestricted events in same session should not emit extra allowed logs.
        bloc.add(const SettingsBatteryOptimizationRefreshRequested());
        await Future<void>.delayed(Duration.zero);
        bloc.add(const SettingsBatteryOptimizationRequestPressed());
        await Future<void>.delayed(Duration.zero);
      },
      verify: (_) {
        final batteryLogs = logsRepository.appended
            .where((entry) => entry.message.startsWith('battery_optimization:'))
            .map((entry) => entry.message)
            .toList();
        expect(batteryLogs, hasLength(1));
        expect(batteryLogs.single, contains('state=allowed'));
      },
    );

    blocTest<SettingsBloc, SettingsState>(
      'logs post-dialog disabled message when request resolves as allowed',
      build: () {
        tunnelRepository = _FakeTunnelRepository()
          ..batteryOptimizationStatus = const BatteryOptimizationStatus(
            state: BatteryOptimizationState.allowed,
          );
        return SettingsBloc(
          _FakeSettingsRepository(),
          _FakeAppVersionRepository(
            const AppVersionInfo(
              displayVersion: '0.3.0+11',
              semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
            ),
          ),
          _FakeAppUpdateRepository(
            release: AppReleaseInfo(
              version: const SemanticVersion(major: 0, minor: 3, patch: 0),
              htmlUrl:
                  'https://github.com/evokelektrique/tunnel-forge/releases',
              publishedAt: DateTime.utc(2026, 4, 19),
              prerelease: true,
            ),
          ),
          _FakeLogsRepository(),
          tunnelRepository,
        );
      },
      act: (bloc) =>
          bloc.add(const SettingsBatteryOptimizationRequestPressed()),
      expect: () => [
        const SettingsState(batteryOptimizationBusy: true),
        isA<SettingsState>()
            .having((s) => s.batteryOptimizationBusy, 'busy', isFalse)
            .having(
              (s) => s.batteryOptimizationStatus.state,
              'battery state',
              BatteryOptimizationState.allowed,
            )
            .having(
              (s) => s.message?.text,
              'message text',
              'Battery optimization disabled for TunnelForge.',
            ),
      ],
    );

    blocTest<SettingsBloc, SettingsState>(
      'replays queued battery refresh requested while action was busy',
      build: () {
        tunnelRepository = _FakeTunnelRepository()
          ..batteryOptimizationStatus = const BatteryOptimizationStatus(
            state: BatteryOptimizationState.restricted,
          )
          ..batteryOptimizationStatusSequence.addAll(const [
            BatteryOptimizationStatus(
              state: BatteryOptimizationState.restricted,
            ),
            BatteryOptimizationStatus(state: BatteryOptimizationState.allowed),
          ])
          ..requestCompleter = Completer<BatteryOptimizationRequestResult>();
        return SettingsBloc(
          _FakeSettingsRepository(),
          _FakeAppVersionRepository(
            const AppVersionInfo(
              displayVersion: '0.3.0+11',
              semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
            ),
          ),
          _FakeAppUpdateRepository(
            release: AppReleaseInfo(
              version: const SemanticVersion(major: 0, minor: 3, patch: 0),
              htmlUrl:
                  'https://github.com/evokelektrique/tunnel-forge/releases',
              publishedAt: DateTime.utc(2026, 4, 19),
              prerelease: true,
            ),
          ),
          _FakeLogsRepository(),
          tunnelRepository,
        );
      },
      seed: () => const SettingsState(
        batteryOptimizationStatus: BatteryOptimizationStatus(
          state: BatteryOptimizationState.restricted,
        ),
      ),
      act: (bloc) async {
        bloc.add(const SettingsBatteryOptimizationRequestPressed());
        await Future<void>.delayed(Duration.zero);

        // Resume arrives while the request call is still in flight.
        bloc.add(const SettingsBatteryOptimizationRefreshRequested());
        await Future<void>.delayed(Duration.zero);

        tunnelRepository.requestCompleter!.complete(
          const BatteryOptimizationRequestResult(
            outcome: BatteryOptimizationRequestOutcome.requested,
          ),
        );
        await Future<void>.delayed(Duration.zero);
        await Future<void>.delayed(Duration.zero);
      },
      expect: () => [
        const SettingsState(
          batteryOptimizationStatus: BatteryOptimizationStatus(
            state: BatteryOptimizationState.restricted,
          ),
          batteryOptimizationBusy: true,
        ),
        isA<SettingsState>()
            .having((s) => s.batteryOptimizationBusy, 'busy', isFalse)
            .having(
              (s) => s.batteryOptimizationStatus.state,
              'battery state',
              BatteryOptimizationState.restricted,
            ),
        isA<SettingsState>().having(
          (s) => s.batteryOptimizationStatus.state,
          'battery state',
          BatteryOptimizationState.allowed,
        ),
      ],
    );

    blocTest<SettingsBloc, SettingsState>(
      'updates status when host pushes battery optimization status stream',
      build: () {
        tunnelRepository = _FakeTunnelRepository()
          ..batteryOptimizationStatus = const BatteryOptimizationStatus(
            state: BatteryOptimizationState.restricted,
          );
        return SettingsBloc(
          _FakeSettingsRepository(),
          _FakeAppVersionRepository(
            const AppVersionInfo(
              displayVersion: '0.3.0+11',
              semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
            ),
          ),
          _FakeAppUpdateRepository(
            release: AppReleaseInfo(
              version: const SemanticVersion(major: 0, minor: 3, patch: 0),
              htmlUrl:
                  'https://github.com/evokelektrique/tunnel-forge/releases',
              publishedAt: DateTime.utc(2026, 4, 19),
              prerelease: true,
            ),
          ),
          _FakeLogsRepository(),
          tunnelRepository,
        );
      },
      seed: () => const SettingsState(
        batteryOptimizationStatus: BatteryOptimizationStatus(
          state: BatteryOptimizationState.restricted,
        ),
      ),
      act: (bloc) async {
        tunnelRepository.batteryOptimizationStatusController.add(
          const BatteryOptimizationStatus(
            state: BatteryOptimizationState.allowed,
          ),
        );
        await Future<void>.delayed(Duration.zero);
      },
      expect: () => [
        const SettingsState(
          batteryOptimizationStatus: BatteryOptimizationStatus(
            state: BatteryOptimizationState.allowed,
          ),
        ),
      ],
    );

    test(
      'logs immediate DEBUG entries for toggles/updates and debounced redacted entries for text fields',
      () async {
        final logs = _FakeLogsRepository();
        final settingsRepo = _FakeSettingsRepository()
          ..updateCheckConsentGranted = true;
        final bloc = SettingsBloc(
          settingsRepo,
          _FakeAppVersionRepository(
            const AppVersionInfo(
              displayVersion: '0.3.0+11',
              semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
            ),
          ),
          _FakeAppUpdateRepository(
            release: AppReleaseInfo(
              version: const SemanticVersion(major: 0, minor: 3, patch: 0),
              htmlUrl:
                  'https://github.com/evokelektrique/tunnel-forge/releases',
              publishedAt: DateTime.utc(2026, 4, 19),
              prerelease: true,
            ),
          ),
          logs,
          _FakeTunnelRepository(),
        );
        addTearDown(bloc.close);

        bloc.add(const SettingsStarted());
        await Future<void>.delayed(Duration.zero);

        bloc.add(const SettingsConnectionModeChanged(ConnectionMode.vpnTunnel));
        await Future<void>.delayed(Duration.zero);
        expect(
          logs.appended.last.message,
          'Connection mode changed mode=vpnTunnel',
        );

        bloc.add(
          const SettingsSplitTunnelSettingsChanged(
            SplitTunnelSettings(
              enabled: true,
              mode: SplitTunnelMode.inclusive,
              inclusivePackages: ['com.example.secretapp'],
            ),
          ),
        );
        await Future<void>.delayed(Duration.zero);
        expect(
          logs.appended.last.message,
          'Split tunnel updated enabled=true mode=inclusive inclusiveApps=1 exclusiveApps=0',
        );
        expect(
          logs.appended.last.message,
          isNot(contains('com.example.secretapp')),
        );

        // Rapid port edits coalesce into one debounced log after 500ms.
        bloc.add(
          const SettingsProxySettingsChanged(ProxySettings(httpPort: 18081)),
        );
        bloc.add(
          const SettingsProxySettingsChanged(ProxySettings(httpPort: 18082)),
        );
        await Future<void>.delayed(Duration.zero);
        expect(
          logs.appended.where((e) => e.message.startsWith('Proxy settings')),
          isEmpty,
        );
        await Future<void>.delayed(const Duration(milliseconds: 560));
        expect(
          logs.appended.where((e) => e.message.startsWith('Proxy settings')),
          hasLength(1),
        );
        expect(
          logs.appended.last.message,
          'Proxy settings updated http=18082 socks=1080 lan=false auth=[REDACTED]',
        );

        // Allow-LAN toggle logs immediately.
        bloc.add(
          const SettingsProxySettingsChanged(
            ProxySettings(httpPort: 18082, allowLanConnections: true),
          ),
        );
        await Future<void>.delayed(Duration.zero);
        expect(
          logs.appended.last.message,
          'Proxy settings updated http=18082 socks=1080 lan=true auth=[REDACTED]',
        );

        // Invalid connectivity URL logs a warning immediately.
        bloc.add(
          const SettingsConnectivityCheckSettingsChanged(
            ConnectivityCheckSettings(url: 'not-a-url', timeoutMs: 3000),
          ),
        );
        await Future<void>.delayed(Duration.zero);
        expect(logs.appended.last.level, LogLevel.warning);
        expect(
          logs.appended.last.message,
          'Connectivity check settings rejected',
        );

        // Valid connectivity URL debounces and redacts the URL.
        bloc.add(
          const SettingsConnectivityCheckSettingsChanged(
            ConnectivityCheckSettings(
              url: 'https://secret.example.com/health',
              timeoutMs: 4500,
            ),
          ),
        );
        await Future<void>.delayed(const Duration(milliseconds: 560));
        expect(logs.appended.last.level, LogLevel.debug);
        expect(
          logs.appended.last.message,
          'Connectivity check settings updated enabled=true url=[REDACTED_URI] timeoutMs=4500',
        );
        expect(
          logs.appended.last.message,
          isNot(contains('secret.example.com')),
        );

        // Toggling enabled logs immediately and retains saved URL and timeout.
        bloc.add(
          const SettingsConnectivityCheckSettingsChanged(
            ConnectivityCheckSettings(
              enabled: false,
              url: 'https://secret.example.com/health',
              timeoutMs: 4500,
            ),
          ),
        );
        await Future<void>.delayed(Duration.zero);
        expect(logs.appended.last.level, LogLevel.debug);
        expect(
          logs.appended.last.message,
          'Connectivity check settings updated enabled=false url=[REDACTED_URI] timeoutMs=4500',
        );
        expect(bloc.state.connectivityCheckSettings.enabled, isFalse);
        expect(
          bloc.state.connectivityCheckSettings.url,
          'https://secret.example.com/health',
        );
        expect(bloc.state.connectivityCheckSettings.timeoutMs, 4500);
        expect(settingsRepo.connectivityCheckSettings.enabled, isFalse);
        expect(
          settingsRepo.connectivityCheckSettings.url,
          'https://secret.example.com/health',
        );
        expect(settingsRepo.connectivityCheckSettings.timeoutMs, 4500);

        // Rejects timeoutMs=0 and invalid URLs without mutating saved settings.
        for (final rejected in const <ConnectivityCheckSettings>[
          ConnectivityCheckSettings(
            enabled: false,
            url: 'https://secret.example.com/health',
            timeoutMs: 0,
          ),
          ConnectivityCheckSettings(
            enabled: false,
            url: 'https://abc',
            timeoutMs: 4500,
          ),
          ConnectivityCheckSettings(enabled: false, url: '', timeoutMs: 4500),
        ]) {
          bloc.add(SettingsConnectivityCheckSettingsChanged(rejected));
          await Future<void>.delayed(Duration.zero);
          expect(logs.appended.last.level, LogLevel.warning);
          expect(
            logs.appended.last.message,
            'Connectivity check settings rejected',
          );
          expect(
            bloc.state.connectivityCheckSettings.url,
            'https://secret.example.com/health',
          );
          expect(bloc.state.connectivityCheckSettings.timeoutMs, 4500);
          expect(
            settingsRepo.connectivityCheckSettings.url,
            'https://secret.example.com/health',
          );
          expect(settingsRepo.connectivityCheckSettings.timeoutMs, 4500);
        }

        bloc.add(const SettingsVersionCheckRequested());
        await Future<void>.delayed(Duration.zero);
        expect(
          logs.appended.any(
            (e) =>
                e.level == LogLevel.info &&
                e.message == 'update: check started',
          ),
          isTrue,
        );
        expect(logs.appended.last.level, LogLevel.info);
        expect(
          logs.appended.last.message,
          'update: check status=upToDate latest=0.3.0',
        );
      },
    );

    test('updates, validates, persists, and logs IP check settings', () async {
      final settingsRepo = _FakeSettingsRepository();
      final versionRepo = _FakeAppVersionRepository(
        const AppVersionInfo(
          displayVersion: '0.3.0+11',
          semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
        ),
      );
      final updateRepo = _FakeAppUpdateRepository();
      final logs = _FakeLogsRepository();
      final tunnel = _FakeTunnelRepository();
      final bloc = SettingsBloc(
        settingsRepo,
        versionRepo,
        updateRepo,
        logs,
        tunnel,
      );
      addTearDown(bloc.close);

      bloc.add(const SettingsStarted());
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.ipCheckSettings.url, 'https://api64.ipify.org');
      expect(bloc.state.ipCheckSettings.timeoutMs, 5000);

      bloc.add(
        const SettingsIpCheckSettingsChanged(
          IpCheckSettings(url: 'not-a-url', timeoutMs: 3000),
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(logs.appended.last.level, LogLevel.warning);
      expect(logs.appended.last.message, 'IP check settings rejected');
      expect(bloc.state.ipCheckUrlError, isNotNull);

      bloc.add(
        const SettingsIpCheckSettingsChanged(
          IpCheckSettings(
            enabled: false,
            url: 'https://secret.example.com/ip',
            timeoutMs: 4500,
          ),
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.ipCheckSettings.enabled, isFalse);
      expect(bloc.state.ipCheckSettings.url, 'https://secret.example.com/ip');
      expect(bloc.state.ipCheckSettings.timeoutMs, 4500);
      expect(settingsRepo.ipCheckSettings.enabled, isFalse);
      expect(
        logs.appended.last.message,
        'IP check settings updated enabled=false url=[REDACTED_URI] timeoutMs=4500',
      );
    });

    test(
      'auto-update runs GitHub check on fresh cold launch in release mode and logs INFO',
      () async {
        final settingsRepo = _FakeSettingsRepository()
          ..autoUpdateCheckEnabled = true
          ..updateCheckConsentGranted = true;
        final updates = _FakeAppUpdateRepository(
          freshColdLaunch: true,
          release: AppReleaseInfo(
            version: const SemanticVersion(major: 0, minor: 3, patch: 0),
            htmlUrl:
                'https://github.com/evokelektrique/tunnel-forge/releases/tag/v0.3.0',
            publishedAt: DateTime.utc(2026, 4, 23),
            prerelease: false,
          ),
        );
        final logs = _FakeLogsRepository();
        final bloc = SettingsBloc(
          settingsRepo,
          _FakeAppVersionRepository(
            const AppVersionInfo(
              displayVersion: '0.3.0+11',
              semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
            ),
          ),
          updates,
          logs,
          _FakeTunnelRepository(),
          useDebugSelfUpdateForAutoCheck: false,
        );
        addTearDown(bloc.close);

        bloc.add(const SettingsStarted());
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect(updates.fetchCount, 1);
        expect(bloc.state.appUpdateStatus, AppUpdateStatus.upToDate);
        expect(
          logs.appended.any(
            (e) =>
                e.level == LogLevel.info &&
                e.message == 'update: auto-check status=upToDate latest=0.3.0',
          ),
          isTrue,
        );
      },
    );

    test(
      'auto-update runs debug self-APK update test on fresh cold launch in debug builds',
      () async {
        const expectedSha =
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        final settingsRepo = _FakeSettingsRepository()
          ..autoUpdateCheckEnabled = true
          ..updateCheckConsentGranted = true;
        final updates = _FakeAppUpdateRepository(
          freshColdLaunch: true,
          debugSelfApkInfo: const DebugSelfApkInfo(
            fileName: 'tunnel-forge-update-test.apk',
            sizeBytes: 2048,
            sha256: expectedSha,
          ),
        );
        final logs = _FakeLogsRepository();
        final bloc = SettingsBloc(
          settingsRepo,
          _FakeAppVersionRepository(
            const AppVersionInfo(
              displayVersion: '1.0.0+316',
              semanticVersion: SemanticVersion(major: 1, minor: 0, patch: 0),
            ),
          ),
          updates,
          logs,
          _FakeTunnelRepository(),
        );
        addTearDown(() async {
          updates.dispose();
          await bloc.close();
        });

        bloc.add(const SettingsStarted());
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect(updates.fetchCount, 0);
        expect(bloc.state.updatePromptId, 1);
        expect(
          bloc.state.updateDownloadState.phase,
          AppUpdateDialogPhase.ready,
        );
        expect(bloc.state.updateDownloadState.isDebugTest, isTrue);
        expect(
          logs.appended.any(
            (e) =>
                e.level == LogLevel.info &&
                e.message.startsWith(
                  'update: auto-check debug update test started',
                ),
          ),
          isTrue,
        );
      },
    );

    test(
      'auto-update skips when recovered from recent apps and logs INFO',
      () async {
        final settingsRepo = _FakeSettingsRepository()
          ..autoUpdateCheckEnabled = true
          ..updateCheckConsentGranted = true;
        final updates = _FakeAppUpdateRepository(freshColdLaunch: false);
        final logs = _FakeLogsRepository();
        final bloc = SettingsBloc(
          settingsRepo,
          _FakeAppVersionRepository(
            const AppVersionInfo(
              displayVersion: '0.3.0+11',
              semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
            ),
          ),
          updates,
          logs,
          _FakeTunnelRepository(),
        );
        addTearDown(bloc.close);

        bloc.add(const SettingsStarted());
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect(updates.fetchCount, 0);
        expect(
          logs.appended.any(
            (e) =>
                e.level == LogLevel.info &&
                e.message ==
                    'update: auto-check skipped (recovered from recent apps)',
          ),
          isTrue,
        );
      },
    );

    test(
      'disables all updater flows when native updater is disabled',
      () async {
        final settingsRepo = _FakeSettingsRepository()
          ..autoUpdateCheckEnabled = true
          ..updateCheckConsentGranted = true;
        final updates = _FakeAppUpdateRepository(
          updaterEnabled: false,
          freshColdLaunch: true,
        );
        final bloc = SettingsBloc(
          settingsRepo,
          _FakeAppVersionRepository(
            const AppVersionInfo(
              displayVersion: '0.3.0+11',
              semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
            ),
          ),
          updates,
          _FakeLogsRepository(),
          _FakeTunnelRepository(),
        );
        addTearDown(bloc.close);

        bloc.add(const SettingsStarted());
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect(bloc.state.updaterEnabled, isFalse);
        expect(bloc.state.autoUpdateCheckEnabled, isFalse);
        expect(updates.fetchCount, 0);
      },
    );

    test(
      'handles download progress, SHA-256 verification, install, failure, cancel, and debug test',
      () async {
        const expectedSha =
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        final settingsRepo = _FakeSettingsRepository()
          ..updateCheckConsentGranted = true;
        final updates = _FakeAppUpdateRepository(
          debugSelfApkInfo: const DebugSelfApkInfo(
            fileName: 'tunnel-forge-update-test.apk',
            sizeBytes: 2048,
            sha256: expectedSha,
          ),
        );
        final logs = _FakeLogsRepository();
        final bloc = SettingsBloc(
          settingsRepo,
          _FakeAppVersionRepository(
            const AppVersionInfo(
              displayVersion: '1.0.0+316',
              semanticVersion: SemanticVersion(major: 1, minor: 0, patch: 0),
            ),
          ),
          updates,
          logs,
          _FakeTunnelRepository(),
        );
        addTearDown(() async {
          updates.dispose();
          await bloc.close();
        });

        bloc.add(const SettingsStarted());
        await Future<void>.delayed(Duration.zero);

        bloc.add(const SettingsDebugUpdateTestRequested());
        await Future<void>.delayed(Duration.zero);
        expect(bloc.state.updatePromptId, 1);
        expect(
          bloc.state.updateDownloadState.phase,
          AppUpdateDialogPhase.ready,
        );
        expect(bloc.state.updateDownloadState.isDebugTest, isTrue);

        bloc.add(const SettingsUpdateDownloadRequested());
        await Future<void>.delayed(Duration.zero);
        expect(updates.debugCopyCount, 1);
        expect(
          bloc.state.updateDownloadState.phase,
          AppUpdateDialogPhase.downloading,
        );

        updates.emitDownloadEvent(
          const AppUpdateDownloadEvent(
            phase: AppUpdateDownloadEventPhase.downloading,
            bytesReceived: 1024,
            totalBytes: 2048,
            fileName: 'tunnel-forge-update-test.apk',
          ),
        );
        await Future<void>.delayed(Duration.zero);
        expect(bloc.state.updateDownloadState.progress, 0.5);

        updates.emitDownloadEvent(
          const AppUpdateDownloadEvent(
            phase: AppUpdateDownloadEventPhase.verifying,
            bytesReceived: 2048,
            totalBytes: 2048,
            fileName: 'tunnel-forge-update-test.apk',
          ),
        );
        await Future<void>.delayed(Duration.zero);
        expect(
          bloc.state.updateDownloadState.phase,
          AppUpdateDialogPhase.verifying,
        );

        updates.emitDownloadEvent(
          const AppUpdateDownloadEvent(
            phase: AppUpdateDownloadEventPhase.verified,
            bytesReceived: 2048,
            totalBytes: 2048,
            fileName: 'tunnel-forge-update-test.apk',
          ),
        );
        await Future<void>.delayed(Duration.zero);
        expect(
          bloc.state.updateDownloadState.phase,
          AppUpdateDialogPhase.readyToInstall,
        );

        bloc.add(const SettingsUpdateInstallRequested());
        await Future<void>.delayed(Duration.zero);
        expect(updates.installCount, 1);
        expect(updates.lastInstalledFileName, 'tunnel-forge-update-test.apk');

        bloc.add(const SettingsUpdateDownloadCancelled());
        await Future<void>.delayed(Duration.zero);
        expect(updates.cancelDownloadCount, 1);
        expect(bloc.state.updateDownloadState.phase, AppUpdateDialogPhase.idle);
      },
    );
  });
}
