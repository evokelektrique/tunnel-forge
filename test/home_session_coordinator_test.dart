import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/network/dual_stack_http_probe.dart';
import 'package:tunnel_forge/core/storage/app_settings_store.dart';
import 'package:tunnel_forge/features/home/domain/home_models.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/network_probe_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/settings_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/tunnel_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/home_session_coordinator.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/presentation/bloc/profiles_bloc.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_contract.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';

import 'support/fake_app_info_bridge.dart';
import 'support/fake_diagnostics_bridge.dart';
import 'support/fake_network_probe.dart';
import 'support/fake_profile_transfer_bridge.dart';
import 'support/fake_vpn_client.dart';

void main() {
  setUp(() {
    SharedPreferences.setMockInitialValues({});
  });

  Future<
    ({
      ProfileStore profileStore,
      AppSettingsStore settingsStore,
      FakeVpnClient vpnClient,
      FakeAppInfoBridge appInfoBridge,
      FakeNetworkProbe probe,
      ProfilesBloc profilesBloc,
      SettingsBloc settingsBloc,
      TunnelBloc tunnelBloc,
      NetworkProbeBloc probeBloc,
      HomeSessionCoordinator coordinator,
      List<bool> haptics,
      List<Profile> missingSecrets,
      List<ProfilesState> missingProfiles,
    })
  >
  createHarness({
    bool pendingQuickSettingsConnect = false,
    bool seedProfile = true,
    Future<bool?> Function()? onBatteryOptimizationPrompt,
  }) async {
    final secrets = MemorySecretStore();
    final profileStore = ProfileStore(secretsOverride: secrets);
    if (seedProfile) {
      await profileStore.upsertProfile(
        const Profile(
          id: 'p1',
          displayName: 'Office',
          server: 'vpn.example.com',
          user: 'alice',
        ),
        password: 'pw',
        psk: 'psk',
      );
    }
    final appInfoBridge = FakeAppInfoBridge();
    final settingsStore = AppSettingsStore(
      secretsOverride: secrets,
      appInfoBridge: appInfoBridge,
    );
    final logStore = DiagnosticsLogStore(
      bridgeOverride: FakeDiagnosticsBridge(),
    );
    final vpnClient = FakeVpnClient(
      pendingQuickSettingsConnect: pendingQuickSettingsConnect,
    );
    final transferBridge = FakeProfileTransferBridge();
    final probe = FakeNetworkProbe();

    final profilesBloc = ProfilesBloc(
      profileStore,
      transferBridge,
      logStore: logStore,
      isRootDetected: () async => false,
    );
    final settingsBloc = SettingsBloc(settingsStore, appInfoBridge, logStore);
    final tunnelBloc = TunnelBloc(vpnClient, logStore);
    final probeBloc = NetworkProbeBloc(
      probe,
      logStore,
      retryDelay: Duration.zero,
    );
    final haptics = <bool>[];
    final missingSecrets = <Profile>[];
    final missingProfiles = <ProfilesState>[];

    final coordinator = HomeSessionCoordinator(
      vpnClient: vpnClient,
      profilesBloc: profilesBloc,
      settingsBloc: settingsBloc,
      tunnelBloc: tunnelBloc,
      networkProbeBloc: probeBloc,
      onMissingProfile: missingProfiles.add,
      onMissingSecrets: (p) async => missingSecrets.add(p),
      onConnectionHaptic: ({required failure}) async => haptics.add(failure),
      onBatteryOptimizationPrompt: onBatteryOptimizationPrompt,
      dueSubscriptionsInterval: Duration.zero,
    );

    addTearDown(() async {
      coordinator.dispose();
      await profilesBloc.close();
      await settingsBloc.close();
      await tunnelBloc.close();
      await probeBloc.close();
      await transferBridge.dispose();
      vpnClient.dispose();
      appInfoBridge.dispose();
      logStore.dispose();
    });

    return (
      profileStore: profileStore,
      settingsStore: settingsStore,
      vpnClient: vpnClient,
      appInfoBridge: appInfoBridge,
      probe: probe,
      profilesBloc: profilesBloc,
      settingsBloc: settingsBloc,
      tunnelBloc: tunnelBloc,
      probeBloc: probeBloc,
      coordinator: coordinator,
      haptics: haptics,
      missingSecrets: missingSecrets,
      missingProfiles: missingProfiles,
    );
  }

  test(
    'syncs Quick Settings deduplicated and honors cold-start pending connect',
    () async {
      final h = await createHarness(pendingQuickSettingsConnect: true);
      h.coordinator.start();
      h.profilesBloc.add(const ProfilesStarted());
      h.settingsBloc.add(const SettingsStarted());
      h.tunnelBloc.add(const TunnelStarted());
      await Future<void>.delayed(const Duration(milliseconds: 30));

      expect(h.vpnClient.syncedQuickSettings, hasLength(1));
      expect(h.vpnClient.syncedQuickSettings.single?.profileId, 'p1');
      expect(h.vpnClient.connectCalls, hasLength(1));
      expect(h.vpnClient.connectCalls.single.config.server, 'vpn.example.com');
    },
  );

  test(
    'triggers enabled probes on tunnel up, resets on tunnel down, and updates import policy',
    () async {
      final h = await createHarness();
      h.coordinator.start();
      h.profilesBloc.add(const ProfilesStarted());
      h.settingsBloc.add(const SettingsStarted());
      h.tunnelBloc.add(const TunnelStarted());
      await Future<void>.delayed(const Duration(milliseconds: 30));

      h.settingsBloc.add(
        const SettingsIpCheckSettingsChanged(IpCheckSettings(enabled: true)),
      );
      await Future<void>.delayed(const Duration(milliseconds: 10));

      h.coordinator.primaryAction();
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(h.profilesBloc.state.selectImportedProfileWhenIdle, isFalse);

      h.vpnClient.emitTunnelState(
        const TunnelHostUpdate(
          state: VpnTunnelState.connected,
          detail: 'Connected',
          tunnelIpStack: TunnelIpStack.dualStack,
        ),
      );
      await Future<void>.delayed(const Duration(milliseconds: 30));

      expect(h.probe.pingCalls, hasLength(1));
      expect(h.probe.ipCalls, hasLength(1));
      expect(h.probe.pingCalls.single.request.route, NetworkProbeRoute.direct);
      expect(h.haptics, [false]);

      h.vpnClient.emitTunnelState(
        const TunnelHostUpdate(state: VpnTunnelState.stopped, detail: 'Idle'),
      );
      await Future<void>.delayed(const Duration(milliseconds: 20));

      expect(h.probeBloc.state, const NetworkProbeState());
      expect(h.profilesBloc.state.selectImportedProfileWhenIdle, isTrue);
    },
  );

  test(
    'reconnects active tunnel when active profile is edited and disconnects when deleted',
    () async {
      final h = await createHarness();
      h.coordinator.start();
      h.profilesBloc.add(const ProfilesStarted());
      h.settingsBloc.add(const SettingsStarted());
      h.tunnelBloc.add(const TunnelStarted());
      await Future<void>.delayed(const Duration(milliseconds: 30));

      h.vpnClient.emitTunnelState(
        const TunnelHostUpdate(
          state: VpnTunnelState.connected,
          detail: 'Connected',
        ),
      );
      await Future<void>.delayed(const Duration(milliseconds: 20));

      await h.profileStore.upsertProfile(
        const Profile(
          id: 'p1',
          displayName: 'Office Updated',
          server: 'vpn2.example.com',
          user: 'alice',
        ),
        password: 'pw',
        psk: 'psk',
      );
      h.profilesBloc.add(
        const ProfilesRefreshRequested(
          preferredActiveId: 'p1',
          editedProfileId: 'p1',
        ),
      );
      await Future<void>.delayed(const Duration(milliseconds: 30));

      expect(h.vpnClient.disconnectCalls, 0);
      expect(h.vpnClient.connectCalls, hasLength(1));
      expect(h.vpnClient.connectCalls.single.config.server, 'vpn2.example.com');

      h.vpnClient.emitTunnelState(
        TunnelHostUpdate(
          state: VpnTunnelState.connected,
          detail: 'Connected',
          attemptId: h.vpnClient.connectCalls.single.attemptId ?? '',
        ),
      );
      await Future<void>.delayed(const Duration(milliseconds: 20));

      h.profilesBloc.add(const ProfilesDeleteRequested('p1'));
      await Future<void>.delayed(const Duration(milliseconds: 30));
      expect(h.vpnClient.disconnectCalls, 1);
    },
  );

  test(
    'already-connected tunnel defers auto-probes until settings and profiles load and uses tunnel mode',
    () async {
      final h = await createHarness();
      h.vpnClient.runtimeState = const TunnelRuntimeState(
        state: VpnTunnelState.connected,
        detail: 'Proxy ready',
        connectionMode: ConnectionMode.proxyOnly,
        attemptId: 'qs-1',
        tunnelIpStack: TunnelIpStack.dualStack,
        proxyExposure: ProxyExposure(
          active: true,
          bindAddress: '127.0.0.1',
          displayAddress: '127.0.0.1',
          httpPort: 18080,
          socksPort: 11080,
          lanRequested: false,
          lanActive: false,
        ),
      );
      h.tunnelBloc.add(const TunnelStarted());
      await Future<void>.delayed(const Duration(milliseconds: 20));

      // Before settings/profiles finish loading, primaryAction does not launch and probes wait.
      h.coordinator.start();
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(h.probe.pingCalls, isEmpty);
      expect(h.probe.ipCalls, isEmpty);

      // Build probe request directly: must follow active tunnel mode (proxyOnly), not default settings mode.
      final activeReq = HomeSessionCoordinator.buildProbeRequest(
        endpoint: const ConnectivityCheckSettings(),
        settingsState: h.settingsBloc.state,
        tunnelState: h.tunnelBloc.state,
        disableIpv6: false,
      );
      expect(activeReq.route, NetworkProbeRoute.localHttpProxy);
      expect(activeReq.proxyPort, 18080);

      h.profilesBloc.add(const ProfilesStarted());
      h.settingsBloc.add(const SettingsStarted());
      await Future<void>.delayed(const Duration(milliseconds: 30));

      expect(h.probe.pingCalls, hasLength(1));
      expect(h.probe.ipCalls, hasLength(1));
      expect(
        h.probe.pingCalls.single.request.route,
        NetworkProbeRoute.localHttpProxy,
      );
    },
  );

  test(
    'shows pre-connect battery prompt before connecting for VPN and Proxy-only modes and continues on Not now',
    () async {
      for (final mode in [ConnectionMode.vpnTunnel, ConnectionMode.proxyOnly]) {
        SharedPreferences.setMockInitialValues({
          AppSettingsStore.prefsKeyConnectionMode: mode.jsonValue,
        });
        var promptCount = 0;
        final h = await createHarness(
          onBatteryOptimizationPrompt: () async {
            promptCount += 1;
            return false;
          },
        );
        h.appInfoBridge.batteryStatus = const BatteryOptimizationStatus(
          state: BatteryOptimizationState.restricted,
        );
        h.coordinator.start();
        h.profilesBloc.add(const ProfilesStarted());
        h.settingsBloc.add(const SettingsStarted());
        h.tunnelBloc.add(const TunnelStarted());
        await Future<void>.delayed(const Duration(milliseconds: 30));

        h.coordinator.primaryAction();
        await Future<void>.delayed(const Duration(milliseconds: 30));

        expect(promptCount, 1);
        expect(h.appInfoBridge.requestIgnoreCalls, 0);
        expect(h.vpnClient.connectCalls, hasLength(1));
        expect(h.vpnClient.connectCalls.single.config.connectionMode, mode);
        expect(
          await h.settingsStore.loadBatteryOptimizationConnectPromptShown(),
          isTrue,
        );

        // Subsequent connects do not show the one-time prompt again.
        h.vpnClient.emitTunnelState(
          TunnelHostUpdate(
            state: VpnTunnelState.stopped,
            detail: 'Idle',
            attemptId: h.vpnClient.connectCalls.single.attemptId ?? '',
          ),
        );
        await Future<void>.delayed(const Duration(milliseconds: 20));
        h.coordinator.primaryAction();
        await Future<void>.delayed(const Duration(milliseconds: 30));
        expect(promptCount, 1);
        expect(h.vpnClient.connectCalls, hasLength(2));
      }
    },
  );

  test(
    'awaits Android battery optimization request while disconnected before connecting',
    () async {
      final requestCompleter = Completer<BatteryOptimizationRequestResult>();
      var promptCount = 0;
      final h = await createHarness(
        onBatteryOptimizationPrompt: () async {
          promptCount += 1;
          return true;
        },
      );
      h.appInfoBridge.batteryStatus = const BatteryOptimizationStatus(
        state: BatteryOptimizationState.restricted,
      );
      h.appInfoBridge.onRequestIgnore = () => requestCompleter.future;
      h.coordinator.start();
      h.profilesBloc.add(const ProfilesStarted());
      h.settingsBloc.add(const SettingsStarted());
      h.tunnelBloc.add(const TunnelStarted());
      await Future<void>.delayed(const Duration(milliseconds: 30));

      h.coordinator.primaryAction();
      await Future<void>.delayed(const Duration(milliseconds: 30));

      expect(promptCount, 1);
      expect(h.appInfoBridge.requestIgnoreCalls, 1);
      expect(h.vpnClient.connectCalls, isEmpty);

      h.appInfoBridge.batteryStatus = const BatteryOptimizationStatus(
        state: BatteryOptimizationState.allowed,
      );
      requestCompleter.complete(
        const BatteryOptimizationRequestResult(
          outcome: BatteryOptimizationRequestOutcome.granted,
        ),
      );
      await Future<void>.delayed(const Duration(milliseconds: 30));

      expect(h.vpnClient.connectCalls, hasLength(1));
      expect(
        h.settingsBloc.state.batteryOptimizationStatus.state,
        BatteryOptimizationState.allowed,
      );
    },
  );

  test(
    'does not connect behind external settings when battery request falls back to settingsOpened',
    () async {
      final h = await createHarness(
        onBatteryOptimizationPrompt: () async => true,
      );
      h.appInfoBridge.batteryStatus = const BatteryOptimizationStatus(
        state: BatteryOptimizationState.restricted,
      );
      h.appInfoBridge.requestIgnoreResult =
          const BatteryOptimizationRequestResult(
            outcome: BatteryOptimizationRequestOutcome.settingsOpened,
          );
      h.coordinator.start();
      h.profilesBloc.add(const ProfilesStarted());
      h.settingsBloc.add(const SettingsStarted());
      h.tunnelBloc.add(const TunnelStarted());
      await Future<void>.delayed(const Duration(milliseconds: 30));

      h.coordinator.primaryAction();
      await Future<void>.delayed(const Duration(milliseconds: 30));

      expect(h.appInfoBridge.requestIgnoreCalls, 1);
      expect(h.vpnClient.connectCalls, isEmpty);
    },
  );

  test(
    'ignores double-tap primaryAction while pre-connect prompt is open and skips prompt when already allowed',
    () async {
      final promptCompleter = Completer<bool?>();
      var promptCount = 0;
      final h = await createHarness(
        onBatteryOptimizationPrompt: () {
          promptCount += 1;
          return promptCompleter.future;
        },
      );
      h.appInfoBridge.batteryStatus = const BatteryOptimizationStatus(
        state: BatteryOptimizationState.restricted,
      );
      h.coordinator.start();
      h.profilesBloc.add(const ProfilesStarted());
      h.settingsBloc.add(const SettingsStarted());
      h.tunnelBloc.add(const TunnelStarted());
      await Future<void>.delayed(const Duration(milliseconds: 30));

      h.coordinator.primaryAction();
      h.coordinator.primaryAction();
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(promptCount, 1);
      expect(h.vpnClient.connectCalls, isEmpty);

      promptCompleter.complete(false);
      await Future<void>.delayed(const Duration(milliseconds: 30));
      expect(h.vpnClient.connectCalls, hasLength(1));

      // Already-allowed status skips the prompt and does not persist shown flag.
      var allowedPromptCount = 0;
      SharedPreferences.setMockInitialValues({});
      final h2 = await createHarness(
        onBatteryOptimizationPrompt: () async {
          allowedPromptCount += 1;
          return true;
        },
      );
      h2.appInfoBridge.batteryStatus = const BatteryOptimizationStatus(
        state: BatteryOptimizationState.allowed,
      );
      h2.coordinator.start();
      h2.profilesBloc.add(const ProfilesStarted());
      h2.settingsBloc.add(const SettingsStarted());
      h2.tunnelBloc.add(const TunnelStarted());
      await Future<void>.delayed(const Duration(milliseconds: 30));

      h2.coordinator.primaryAction();
      await Future<void>.delayed(const Duration(milliseconds: 30));
      expect(allowedPromptCount, 0);
      expect(h2.vpnClient.connectCalls, hasLength(1));
      expect(
        await h2.settingsStore.loadBatteryOptimizationConnectPromptShown(),
        isFalse,
      );
    },
  );

  test(
    'syncs tunnel activity to SettingsBloc so allowed status stays preserved while active',
    () async {
      final h = await createHarness();
      h.appInfoBridge.batteryStatus = const BatteryOptimizationStatus(
        state: BatteryOptimizationState.allowed,
      );
      h.coordinator.start();
      h.profilesBloc.add(const ProfilesStarted());
      h.settingsBloc.add(const SettingsStarted());
      h.tunnelBloc.add(const TunnelStarted());
      await Future<void>.delayed(const Duration(milliseconds: 30));
      expect(
        h.settingsBloc.state.batteryOptimizationStatus.state,
        BatteryOptimizationState.allowed,
      );

      h.vpnClient.emitTunnelState(
        const TunnelHostUpdate(
          state: VpnTunnelState.connected,
          detail: 'Connected',
        ),
      );
      await Future<void>.delayed(const Duration(milliseconds: 20));

      // OEM false-negative restricted push while tunnel is active stays allowed.
      h.appInfoBridge.emitBatteryStatus(
        const BatteryOptimizationStatus(
          state: BatteryOptimizationState.restricted,
        ),
      );
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(
        h.settingsBloc.state.batteryOptimizationStatus.state,
        BatteryOptimizationState.allowed,
      );
    },
  );
}
