import 'dart:async';

import 'package:bloc_test/bloc_test.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/storage/app_settings_store.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/settings_bloc.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';

import 'support/fake_app_info_bridge.dart';
import 'support/fake_diagnostics_bridge.dart';

void main() {
  group('SettingsBloc', () {
    late AppSettingsStore settingsStore;
    late FakeAppInfoBridge appInfoBridge;
    late DiagnosticsLogStore logStore;

    setUp(() {
      SharedPreferences.setMockInitialValues({
        AppSettingsStore.prefsKeyConnectionMode:
            ConnectionMode.proxyOnly.jsonValue,
        AppSettingsStore.prefsKeyProxyHttpPort: 18080,
        AppSettingsStore.prefsKeyConnectivityCheckUrl:
            'https://example.com/ping',
        AppSettingsStore.prefsKeyConnectivityCheckTimeoutMs: 3200,
      });
      appInfoBridge = FakeAppInfoBridge(
        batteryStatus: const BatteryOptimizationStatus.unknown(),
        requestIgnoreResult: const BatteryOptimizationRequestResult(
          outcome: BatteryOptimizationRequestOutcome.requested,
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

    blocTest<SettingsBloc, SettingsState>(
      'loads persisted settings on start',
      build: () => SettingsBloc(settingsStore, appInfoBridge, logStore),
      act: (bloc) => bloc.add(const SettingsStarted()),
      expect: () => const [
        SettingsState(
          loading: false,
          connectionMode: ConnectionMode.proxyOnly,
          proxySettings: ProxySettings(httpPort: 18080),
          connectivityCheckSettings: ConnectivityCheckSettings(
            url: 'https://example.com/ping',
            timeoutMs: 3200,
          ),
        ),
      ],
    );

    test('persists connection haptics changes', () async {
      final bloc = SettingsBloc(settingsStore, appInfoBridge, logStore);
      addTearDown(bloc.close);
      bloc.add(const SettingsConnectionHapticsChanged(false));
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.connectionHapticsEnabled, isFalse);
      expect(await settingsStore.loadConnectionHapticsEnabled(), isFalse);
    });

    blocTest<SettingsBloc, SettingsState>(
      'requests battery optimization exemption and refreshes status',
      build: () {
        appInfoBridge.batteryStatus = const BatteryOptimizationStatus(
          state: BatteryOptimizationState.restricted,
        );
        return SettingsBloc(settingsStore, appInfoBridge, logStore);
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
        appInfoBridge.batteryStatus = const BatteryOptimizationStatus(
          state: BatteryOptimizationState.restricted,
        );
        return SettingsBloc(settingsStore, appInfoBridge, logStore);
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
      verify: (_) async {
        expect(
          await settingsStore.loadBatteryOptimizationConnectPromptShown(),
          isTrue,
        );
        expect(appInfoBridge.requestIgnoreCalls, 1);
      },
    );

    blocTest<SettingsBloc, SettingsState>(
      'logs unrestricted battery optimization once per session until reset or regression',
      build: () {
        appInfoBridge.batteryStatus = const BatteryOptimizationStatus(
          state: BatteryOptimizationState.restricted,
        );
        return SettingsBloc(settingsStore, appInfoBridge, logStore);
      },
      seed: () => const SettingsState(
        batteryOptimizationStatus: BatteryOptimizationStatus(
          state: BatteryOptimizationState.restricted,
        ),
      ),
      act: (bloc) async {
        appInfoBridge.batteryStatus = const BatteryOptimizationStatus(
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
        final batteryLogs = logStore.entries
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
        appInfoBridge.batteryStatus = const BatteryOptimizationStatus(
          state: BatteryOptimizationState.allowed,
        );
        return SettingsBloc(settingsStore, appInfoBridge, logStore);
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
        final sequence = <BatteryOptimizationStatus>[
          const BatteryOptimizationStatus(
            state: BatteryOptimizationState.restricted,
          ),
          const BatteryOptimizationStatus(
            state: BatteryOptimizationState.allowed,
          ),
        ];
        final requestCompleter = Completer<BatteryOptimizationRequestResult>();
        appInfoBridge.batteryStatus = const BatteryOptimizationStatus(
          state: BatteryOptimizationState.restricted,
        );
        appInfoBridge.onGetBatteryStatus = () async => sequence.isNotEmpty
            ? sequence.removeAt(0)
            : appInfoBridge.batteryStatus;
        appInfoBridge.onRequestIgnore = () => requestCompleter.future;
        final bloc = SettingsBloc(settingsStore, appInfoBridge, logStore);
        // Complete the in-flight request after refresh is queued below.
        Future<void>.delayed(const Duration(milliseconds: 5)).then((_) {
          if (!requestCompleter.isCompleted) {
            requestCompleter.complete(
              const BatteryOptimizationRequestResult(
                outcome: BatteryOptimizationRequestOutcome.requested,
              ),
            );
          }
        });
        return bloc;
      },
      seed: () => const SettingsState(
        batteryOptimizationStatus: BatteryOptimizationStatus(
          state: BatteryOptimizationState.restricted,
        ),
      ),
      act: (bloc) async {
        bloc.add(const SettingsBatteryOptimizationRequestPressed());
        await Future<void>.delayed(Duration.zero);
        bloc.add(const SettingsBatteryOptimizationRefreshRequested());
        await Future<void>.delayed(const Duration(milliseconds: 25));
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
        appInfoBridge.batteryStatus = const BatteryOptimizationStatus(
          state: BatteryOptimizationState.restricted,
        );
        return SettingsBloc(settingsStore, appInfoBridge, logStore);
      },
      seed: () => const SettingsState(
        batteryOptimizationStatus: BatteryOptimizationStatus(
          state: BatteryOptimizationState.restricted,
        ),
      ),
      act: (bloc) async {
        appInfoBridge.emitBatteryStatus(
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
      'logs immediate DEBUG entries for toggles and debounced redacted entries for text fields',
      () async {
        final bloc = SettingsBloc(settingsStore, appInfoBridge, logStore);
        addTearDown(bloc.close);

        bloc.add(const SettingsStarted());
        await Future<void>.delayed(Duration.zero);

        bloc.add(const SettingsConnectionModeChanged(ConnectionMode.vpnTunnel));
        await Future<void>.delayed(Duration.zero);
        expect(
          logStore.entries.last.message,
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
          logStore.entries.last.message,
          'Split tunnel updated enabled=true mode=inclusive inclusiveApps=1 exclusiveApps=0',
        );
        expect(
          logStore.entries.last.message,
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
          logStore.entries.where((e) => e.message.startsWith('Proxy settings')),
          isEmpty,
        );
        await Future<void>.delayed(const Duration(milliseconds: 560));
        expect(
          logStore.entries.where((e) => e.message.startsWith('Proxy settings')),
          hasLength(1),
        );
        expect(
          logStore.entries.last.message,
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
          logStore.entries.last.message,
          'Proxy settings updated http=18082 socks=1080 lan=true auth=[REDACTED]',
        );

        // Invalid connectivity URL logs a warning immediately.
        bloc.add(
          const SettingsConnectivityCheckSettingsChanged(
            ConnectivityCheckSettings(url: 'not-a-url', timeoutMs: 3000),
          ),
        );
        await Future<void>.delayed(Duration.zero);
        expect(logStore.entries.last.level, LogLevel.warning);
        expect(
          logStore.entries.last.message,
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
        expect(logStore.entries.last.level, LogLevel.debug);
        expect(
          logStore.entries.last.message,
          'Connectivity check settings updated enabled=true url=[REDACTED_URI] timeoutMs=4500',
        );
        expect(
          logStore.entries.last.message,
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
        expect(logStore.entries.last.level, LogLevel.debug);
        expect(
          logStore.entries.last.message,
          'Connectivity check settings updated enabled=false url=[REDACTED_URI] timeoutMs=4500',
        );
        expect(bloc.state.connectivityCheckSettings.enabled, isFalse);
        final saved = await settingsStore.loadConnectivityCheckSettings();
        expect(saved.enabled, isFalse);
        expect(saved.url, 'https://secret.example.com/health');
        expect(saved.timeoutMs, 4500);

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
          expect(logStore.entries.last.level, LogLevel.warning);
          expect(
            logStore.entries.last.message,
            'Connectivity check settings rejected',
          );
          expect(
            bloc.state.connectivityCheckSettings.url,
            'https://secret.example.com/health',
          );
          expect(bloc.state.connectivityCheckSettings.timeoutMs, 4500);
        }
      },
    );

    test('updates, validates, persists, and logs IP check settings', () async {
      final bloc = SettingsBloc(settingsStore, appInfoBridge, logStore);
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
      expect(logStore.entries.last.level, LogLevel.warning);
      expect(logStore.entries.last.message, 'IP check settings rejected');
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
      expect((await settingsStore.loadIpCheckSettings()).enabled, isFalse);
      expect(
        logStore.entries.last.message,
        'IP check settings updated enabled=false url=[REDACTED_URI] timeoutMs=4500',
      );
    });
  });
}
