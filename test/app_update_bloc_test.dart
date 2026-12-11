import 'package:bloc_test/bloc_test.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:package_info_plus/package_info_plus.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/platform/app_info_bridge.dart';
import 'package:tunnel_forge/core/platform/app_info_contract.dart';
import 'package:tunnel_forge/core/storage/app_settings_models.dart';
import 'package:tunnel_forge/core/storage/app_settings_store.dart';
import 'package:tunnel_forge/features/app_update/data/app_update_service.dart';
import 'package:tunnel_forge/features/app_update/domain/app_update_models.dart';
import 'package:tunnel_forge/features/app_update/presentation/bloc/app_update_bloc.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';

import 'support/fake_app_info_bridge.dart';
import 'support/fake_app_update_service.dart';
import 'support/fake_diagnostics_bridge.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const testSha256 =
      'ee629db78139dae8a1d368c6de03802697b0292a43e49264e4c8502426138da6';

  group('AppInfoBridge.loadInstalledVersionInfo', () {
    test('combines app version and build number for display', () async {
      final bridge = AppInfoBridge(
        packageInfoLoader: () async => PackageInfo(
          appName: 'TunnelForge',
          packageName: 'io.github.evokelektrique.tunnelforge',
          version: '0.3.0',
          buildNumber: '11',
          buildSignature: '',
          installerStore: null,
        ),
      );
      addTearDown(bridge.dispose);

      final version = await bridge.loadInstalledVersionInfo();

      expect(version.displayVersion, '0.3.0+11');
      expect(version.semanticVersion?.toString(), '0.3.0');
    });

    test(
      'falls back to the native app info channel when package_info_plus fails',
      () async {
        const channel = MethodChannel(AppInfoContract.channel);
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, (call) async {
              if (call.method == AppInfoContract.getInstalledVersion) {
                return <String, Object?>{
                  AppInfoContract.argVersionName: '0.3.0',
                  AppInfoContract.argBuildNumber: '11',
                };
              }
              return null;
            });
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(channel, null);
        });

        final bridge = AppInfoBridge(
          packageInfoLoader: () async =>
              throw PlatformException(code: 'missing'),
        );
        addTearDown(bridge.dispose);

        final version = await bridge.loadInstalledVersionInfo();

        expect(version.displayVersion, '0.3.0+11');
        expect(version.semanticVersion?.toString(), '0.3.0');
        expect(version.errorReason, isNull);
      },
    );

    test(
      'returns an actionable reason when both version sources fail',
      () async {
        const channel = MethodChannel(AppInfoContract.channel);
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              channel,
              (_) async => throw PlatformException(code: 'native'),
            );
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(channel, null);
        });

        final bridge = AppInfoBridge(
          packageInfoLoader: () async =>
              throw PlatformException(code: 'missing'),
        );
        addTearDown(bridge.dispose);

        final version = await bridge.loadInstalledVersionInfo();

        expect(version.displayVersion, isNull);
        expect(version.semanticVersion, isNull);
        expect(version.errorReason, contains('Installed version unavailable.'));
      },
    );
  });

  group('AppUpdateService', () {
    test(
      'selects the newest published stable release, skips prereleases, and parses asset digests',
      () async {
        final service = AppUpdateService(
          fetcher: (_) async =>
              '''
[
  {
    "tag_name": "v0.1.7-rc1",
    "html_url": "https://github.com/evokelektrique/tunnel-forge/releases/tag/v0.1.7-rc1",
    "published_at": "2026-04-21T12:00:00Z",
    "draft": false,
    "prerelease": true
  },
  {
    "tag_name": "v0.1.6",
    "html_url": "https://github.com/evokelektrique/tunnel-forge/releases/tag/v0.1.6",
    "published_at": "2026-04-19T22:08:40Z",
    "draft": false,
    "prerelease": false,
    "assets": [
      {
        "name": "tunnel-forge-v0.1.6-android-arm64-v8a.apk",
        "size": 16271858,
        "digest": "sha256:$testSha256",
        "browser_download_url": "https://github.com/evokelektrique/tunnel-forge/releases/download/v0.1.6/tunnel-forge-v0.1.6-android-arm64-v8a.apk"
      },
      {
        "name": "tunnel-forge-v0.1.6-android-universal.apk",
        "size": 38062562,
        "digest": "sha256:1e48574f6090870b03231c72837d9fb0c8ec899c342ee68021acc8409b375d0b",
        "browser_download_url": "https://github.com/evokelektrique/tunnel-forge/releases/download/v0.1.6/tunnel-forge-v0.1.6-android-universal.apk"
      }
    ]
  },
  {
    "tag_name": "v0.1.5",
    "html_url": "https://github.com/evokelektrique/tunnel-forge/releases/tag/v0.1.5",
    "published_at": "2026-04-01T12:00:00Z",
    "draft": false,
    "prerelease": false
  },
  {
    "tag_name": "not-a-version",
    "html_url": "https://github.com/evokelektrique/tunnel-forge/releases/tag/bad",
    "published_at": "2026-04-22T12:00:00Z",
    "draft": false,
    "prerelease": false
  }
]
''',
        );
        addTearDown(service.dispose);

        final release = await service.fetchLatestRelease();

        expect(release.versionLabel, '0.1.6');
        expect(release.prerelease, isFalse);
        expect(release.assets, hasLength(2));
        final arm64Asset = release.selectApkAsset(['arm64-v8a', 'armeabi-v7a']);
        expect(arm64Asset?.name, 'tunnel-forge-v0.1.6-android-arm64-v8a.apk');
        expect(
          await service.resolveAssetSha256(release, arm64Asset!),
          testSha256,
        );
        final fallbackAsset = release.selectApkAsset(['x86_64']);
        expect(
          fallbackAsset?.name,
          'tunnel-forge-v0.1.6-android-universal.apk',
        );
      },
    );

    test('falls back to .sha256 and SHA256SUMS assets when digest is absent', () async {
      const expectedHash =
          'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
      final service = AppUpdateService(
        fetcher: (uri) async {
          if (uri.path.endsWith('SHA256SUMS')) {
            return 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  other.apk\n'
                '$expectedHash  tunnel-forge-v1.1.0-android-arm64-v8a.apk\n';
          }
          return '';
        },
      );
      addTearDown(service.dispose);
      const asset = AppReleaseAsset(
        name: 'tunnel-forge-v1.1.0-android-arm64-v8a.apk',
        downloadUrl:
            'https://github.com/evokelektrique/tunnel-forge/releases/download/v1.1.0/tunnel-forge-v1.1.0-android-arm64-v8a.apk',
        sizeBytes: 1234,
      );
      const sumsAsset = AppReleaseAsset(
        name: 'SHA256SUMS',
        downloadUrl:
            'https://github.com/evokelektrique/tunnel-forge/releases/download/v1.1.0/SHA256SUMS',
        sizeBytes: 150,
      );
      final release = AppReleaseInfo(
        version: const SemanticVersion(major: 1, minor: 1, patch: 0),
        htmlUrl:
            'https://github.com/evokelektrique/tunnel-forge/releases/tag/v1.1.0',
        publishedAt: DateTime.utc(2026, 5, 1),
        prerelease: false,
        assets: const [asset, sumsAsset],
      );

      expect(await service.resolveAssetSha256(release, asset), expectedHash);
    });

    test('maps malformed responses to actionable update errors', () async {
      final service = AppUpdateService(fetcher: (_) async => '{');
      addTearDown(service.dispose);

      expect(
        service.fetchLatestRelease(),
        throwsA(
          isA<AppUpdateException>().having(
            (error) => error.userMessage,
            'userMessage',
            'GitHub Releases returned malformed data.',
          ),
        ),
      );
    });
  });

  group('AppUpdateBloc', () {
    late AppSettingsStore settingsStore;
    late FakeAppInfoBridge appInfoBridge;
    late DiagnosticsLogStore logStore;

    setUp(() {
      SharedPreferences.setMockInitialValues({});
      appInfoBridge = FakeAppInfoBridge(
        versionInfo: const AppVersionInfo(
          displayVersion: '0.3.0+11',
          semanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
        ),
      );
      settingsStore = AppSettingsStore(
        secretsOverride: MemorySecretStore(),
        appInfoBridge: appInfoBridge,
      );
      logStore = DiagnosticsLogStore(bridgeOverride: FakeDiagnosticsBridge());
    });

    tearDown(() {
      appInfoBridge.dispose();
      logStore.dispose();
    });

    test('does not fetch release data before update-check consent', () async {
      final updates = FakeAppUpdateService(
        latestRelease: AppReleaseInfo(
          version: const SemanticVersion(major: 0, minor: 4, patch: 0),
          htmlUrl:
              'https://github.com/evokelektrique/tunnel-forge/releases/tag/v0.4.0',
          publishedAt: DateTime.utc(2026, 4, 23),
          prerelease: false,
        ),
      );
      addTearDown(updates.dispose);
      final bloc = AppUpdateBloc(
        settingsStore: settingsStore,
        appInfoBridge: appInfoBridge,
        updateService: updates,
        logStore: logStore,
      );
      addTearDown(bloc.close);

      bloc.add(const AppUpdateCheckRequested());
      await Future<void>.delayed(Duration.zero);

      expect(updates.fetchLatestReleaseCalls, 0);
      expect(bloc.state.status, AppUpdateStatus.idle);
    });

    blocTest<AppUpdateBloc, AppUpdateState>(
      'persists update-check consent before checking releases',
      build: () {
        final updates = FakeAppUpdateService(
          latestRelease: AppReleaseInfo(
            version: const SemanticVersion(major: 0, minor: 3, patch: 0),
            htmlUrl: 'https://github.com/evokelektrique/tunnel-forge/releases',
            publishedAt: DateTime.utc(2026, 4, 19),
            prerelease: false,
          ),
        );
        addTearDown(updates.dispose);
        return AppUpdateBloc(
          settingsStore: settingsStore,
          appInfoBridge: appInfoBridge,
          updateService: updates,
          logStore: logStore,
        );
      },
      seed: () => const AppUpdateState(
        installedVersionLoaded: true,
        installedVersion: '0.3.0+11',
        installedSemanticVersion: SemanticVersion(major: 0, minor: 3, patch: 0),
      ),
      act: (bloc) => bloc.add(const AppUpdateConsentGranted()),
      expect: () => const [
        AppUpdateState(
          installedVersionLoaded: true,
          installedVersion: '0.3.0+11',
          installedSemanticVersion: SemanticVersion(
            major: 0,
            minor: 3,
            patch: 0,
          ),
          updateCheckConsentGranted: true,
        ),
        AppUpdateState(
          installedVersionLoaded: true,
          installedVersion: '0.3.0+11',
          installedSemanticVersion: SemanticVersion(
            major: 0,
            minor: 3,
            patch: 0,
          ),
          updateCheckConsentGranted: true,
          status: AppUpdateStatus.loading,
        ),
        AppUpdateState(
          installedVersionLoaded: true,
          installedVersion: '0.3.0+11',
          installedSemanticVersion: SemanticVersion(
            major: 0,
            minor: 3,
            patch: 0,
          ),
          updateCheckConsentGranted: true,
          status: AppUpdateStatus.upToDate,
          latestReleaseVersion: '0.3.0',
          latestReleaseUrl:
              'https://github.com/evokelektrique/tunnel-forge/releases',
        ),
      ],
      verify: (_) async {
        expect(await settingsStore.loadUpdateCheckConsentGranted(), isTrue);
      },
    );

    test(
      'marks update available when release semver is newer than installed build',
      () async {
        SharedPreferences.setMockInitialValues({
          AppSettingsStore.prefsKeyUpdateCheckConsentGranted: true,
        });
        final updates = FakeAppUpdateService(
          latestRelease: AppReleaseInfo(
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
        );
        addTearDown(updates.dispose);
        final bloc = AppUpdateBloc(
          settingsStore: settingsStore,
          appInfoBridge: appInfoBridge,
          updateService: updates,
          logStore: logStore,
        );
        addTearDown(bloc.close);

        bloc.add(const AppUpdateStarted());
        await Future<void>.delayed(Duration.zero);
        bloc.add(const AppUpdateCheckRequested());
        await Future<void>.delayed(Duration.zero);

        expect(bloc.state.status, AppUpdateStatus.updateAvailable);
        expect(bloc.state.latestReleaseVersion, '0.4.0');
        expect(bloc.state.promptId, 1);
        expect(bloc.state.downloadState.phase, AppUpdateDialogPhase.ready);
        expect(bloc.state.downloadState.expectedSha256, testSha256);
      },
    );

    test('surfaces a specific error when update checks fail', () async {
      SharedPreferences.setMockInitialValues({
        AppSettingsStore.prefsKeyUpdateCheckConsentGranted: true,
      });
      final updates = FakeAppUpdateService(
        latestReleaseError: const AppUpdateException(
          kind: AppUpdateErrorKind.network,
          userMessage: 'Network error while contacting GitHub Releases.',
        ),
      );
      addTearDown(updates.dispose);
      final bloc = AppUpdateBloc(
        settingsStore: settingsStore,
        appInfoBridge: appInfoBridge,
        updateService: updates,
        logStore: logStore,
      );
      addTearDown(bloc.close);

      bloc.add(const AppUpdateStarted());
      await Future<void>.delayed(Duration.zero);
      bloc.add(const AppUpdateCheckRequested());
      await Future<void>.delayed(Duration.zero);

      expect(bloc.state.status, AppUpdateStatus.error);
      expect(bloc.state.errorKind, AppUpdateErrorKind.network);
      expect(
        bloc.state.errorMessage,
        'Network error while contacting GitHub Releases.',
      );
    });

    test('still checks releases when installed version is unavailable', () async {
      SharedPreferences.setMockInitialValues({
        AppSettingsStore.prefsKeyUpdateCheckConsentGranted: true,
      });
      appInfoBridge.versionInfo = const AppVersionInfo(
        semanticVersion: null,
        errorReason: 'Installed version unavailable.',
      );
      final updates = FakeAppUpdateService(
        latestRelease: AppReleaseInfo(
          version: const SemanticVersion(major: 0, minor: 4, patch: 0),
          htmlUrl:
              'https://github.com/evokelektrique/tunnel-forge/releases/tag/v0.4.0',
          publishedAt: DateTime.utc(2026, 4, 23),
          prerelease: false,
        ),
      );
      addTearDown(updates.dispose);
      final bloc = AppUpdateBloc(
        settingsStore: settingsStore,
        appInfoBridge: appInfoBridge,
        updateService: updates,
        logStore: logStore,
      );
      addTearDown(bloc.close);

      bloc.add(const AppUpdateStarted());
      await Future<void>.delayed(Duration.zero);
      bloc.add(const AppUpdateCheckRequested());
      await Future<void>.delayed(Duration.zero);

      expect(bloc.state.status, AppUpdateStatus.comparisonUnavailable);
      expect(bloc.state.latestReleaseVersion, '0.4.0');
    });

    test(
      'auto-update runs GitHub check on fresh cold launch in release mode and logs INFO',
      () async {
        SharedPreferences.setMockInitialValues({
          AppSettingsStore.prefsKeyAutoUpdateCheckEnabled: true,
          AppSettingsStore.prefsKeyUpdateCheckConsentGranted: true,
        });
        final updates = FakeAppUpdateService(
          freshColdLaunch: true,
          latestRelease: AppReleaseInfo(
            version: const SemanticVersion(major: 0, minor: 3, patch: 0),
            htmlUrl:
                'https://github.com/evokelektrique/tunnel-forge/releases/tag/v0.3.0',
            publishedAt: DateTime.utc(2026, 4, 23),
            prerelease: false,
          ),
        );
        addTearDown(updates.dispose);
        final bloc = AppUpdateBloc(
          settingsStore: settingsStore,
          appInfoBridge: appInfoBridge,
          updateService: updates,
          logStore: logStore,
          useDebugSelfUpdateForAutoCheck: false,
        );
        addTearDown(bloc.close);

        bloc.add(const AppUpdateStarted());
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect(updates.fetchLatestReleaseCalls, 1);
        expect(bloc.state.status, AppUpdateStatus.upToDate);
        expect(
          logStore.entries.any(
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
        SharedPreferences.setMockInitialValues({
          AppSettingsStore.prefsKeyAutoUpdateCheckEnabled: true,
          AppSettingsStore.prefsKeyUpdateCheckConsentGranted: true,
        });
        final updates = FakeAppUpdateService(
          freshColdLaunch: true,
          debugSelfApkInfo: const DebugSelfApkInfo(
            fileName: 'tunnel-forge-update-test.apk',
            sizeBytes: 2048,
            sha256: expectedSha,
          ),
        );
        addTearDown(updates.dispose);
        final bloc = AppUpdateBloc(
          settingsStore: settingsStore,
          appInfoBridge: appInfoBridge,
          updateService: updates,
          logStore: logStore,
        );
        addTearDown(bloc.close);

        bloc.add(const AppUpdateStarted());
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect(updates.fetchLatestReleaseCalls, 0);
        expect(bloc.state.promptId, 1);
        expect(bloc.state.downloadState.phase, AppUpdateDialogPhase.ready);
        expect(bloc.state.downloadState.isDebugTest, isTrue);
        expect(
          logStore.entries.any(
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
        SharedPreferences.setMockInitialValues({
          AppSettingsStore.prefsKeyAutoUpdateCheckEnabled: true,
          AppSettingsStore.prefsKeyUpdateCheckConsentGranted: true,
        });
        final updates = FakeAppUpdateService(freshColdLaunch: false);
        addTearDown(updates.dispose);
        final bloc = AppUpdateBloc(
          settingsStore: settingsStore,
          appInfoBridge: appInfoBridge,
          updateService: updates,
          logStore: logStore,
        );
        addTearDown(bloc.close);

        bloc.add(const AppUpdateStarted());
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect(updates.fetchLatestReleaseCalls, 0);
        expect(
          logStore.entries.any(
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
        SharedPreferences.setMockInitialValues({
          AppSettingsStore.prefsKeyAutoUpdateCheckEnabled: true,
          AppSettingsStore.prefsKeyUpdateCheckConsentGranted: true,
        });
        final updates = FakeAppUpdateService(
          updaterEnabled: false,
          freshColdLaunch: true,
        );
        addTearDown(updates.dispose);
        final bloc = AppUpdateBloc(
          settingsStore: settingsStore,
          appInfoBridge: appInfoBridge,
          updateService: updates,
          logStore: logStore,
        );
        addTearDown(bloc.close);

        bloc.add(const AppUpdateStarted());
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect(bloc.state.updaterEnabled, isFalse);
        expect(bloc.state.autoUpdateCheckEnabled, isFalse);
        expect(updates.fetchLatestReleaseCalls, 0);
      },
    );

    test(
      'handles download progress, SHA-256 verification, install, failure, cancel, and debug test',
      () async {
        const expectedSha =
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        SharedPreferences.setMockInitialValues({
          AppSettingsStore.prefsKeyUpdateCheckConsentGranted: true,
        });
        final updates = FakeAppUpdateService(
          debugSelfApkInfo: const DebugSelfApkInfo(
            fileName: 'tunnel-forge-update-test.apk',
            sizeBytes: 2048,
            sha256: expectedSha,
          ),
        );
        addTearDown(updates.dispose);
        final bloc = AppUpdateBloc(
          settingsStore: settingsStore,
          appInfoBridge: appInfoBridge,
          updateService: updates,
          logStore: logStore,
        );
        addTearDown(bloc.close);

        bloc.add(const AppUpdateStarted());
        await Future<void>.delayed(Duration.zero);

        bloc.add(const AppUpdateDebugTestRequested());
        await Future<void>.delayed(Duration.zero);
        expect(bloc.state.promptId, 1);
        expect(bloc.state.downloadState.phase, AppUpdateDialogPhase.ready);
        expect(bloc.state.downloadState.isDebugTest, isTrue);

        bloc.add(const AppUpdateDownloadRequested());
        await Future<void>.delayed(Duration.zero);
        expect(updates.debugSelfCopySha256Calls, [expectedSha]);
        expect(
          bloc.state.downloadState.phase,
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
        expect(bloc.state.downloadState.progress, 0.5);

        updates.emitDownloadEvent(
          const AppUpdateDownloadEvent(
            phase: AppUpdateDownloadEventPhase.verifying,
            bytesReceived: 2048,
            totalBytes: 2048,
            fileName: 'tunnel-forge-update-test.apk',
          ),
        );
        await Future<void>.delayed(Duration.zero);
        expect(bloc.state.downloadState.phase, AppUpdateDialogPhase.verifying);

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
          bloc.state.downloadState.phase,
          AppUpdateDialogPhase.readyToInstall,
        );

        bloc.add(const AppUpdateInstallRequested());
        await Future<void>.delayed(Duration.zero);
        expect(updates.installCalls, 1);
        expect(updates.installedFiles, ['tunnel-forge-update-test.apk']);

        bloc.add(const AppUpdateDownloadCancelled());
        await Future<void>.delayed(Duration.zero);
        expect(updates.cancelDownloadCalls, 1);
        expect(bloc.state.downloadState.phase, AppUpdateDialogPhase.idle);
      },
    );

    test(
      'AppUpdateService validates redirect/fetch hosts and enforces response size cap',
      () async {
        expect(
          AppUpdateService.isAllowedFetchUri(
            Uri.parse('https://api.github.com/repos/a/b/releases'),
          ),
          isTrue,
        );
        expect(
          AppUpdateService.isAllowedFetchUri(
            Uri.parse('https://github.com:8443/a/b'),
          ),
          isFalse,
        );
        expect(
          AppUpdateService.isAllowedFetchUri(
            Uri.parse('https://evil.example.com/a/b'),
          ),
          isFalse,
        );
        await expectLater(
          AppUpdateService.readResponseTextBounded(
            Stream<List<int>>.value(List<int>.filled(32, 65)),
            maxBytes: 16,
            remaining: () => const Duration(seconds: 1),
          ),
          throwsA(isA<AppUpdateException>()),
        );
      },
    );
  });
}
