import 'dart:convert';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'package:tunnel_forge/core/logging/diagnostics_bridge.dart';
import 'package:tunnel_forge/core/storage/app_settings_store.dart';
import 'package:tunnel_forge/features/app_update/domain/app_update_models.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_contract.dart';
import 'package:tunnel_forge/main.dart';

import 'support/fake_app_info_bridge.dart';
import 'support/fake_app_update_service.dart';
import 'support/fake_diagnostics_bridge.dart';
import 'support/fake_network_probe.dart';
import 'support/host_to_dart_channel.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const vpnChannel = MethodChannel(VpnContract.channel);
  const qsChannel = MethodChannel(QuickSettingsContract.channel);
  late List<MethodCall> vpnCalls;
  late List<MethodCall> qsCalls;
  late bool pendingQuickSettingsConnect;

  Future<ProfileStore> createTwoProfileStore() async {
    final profiles = [
      const Profile(
        id: 'p1',
        displayName: 'Alpha',
        server: 'alpha.example',
        user: 'alice',
      ),
      const Profile(
        id: 'p2',
        displayName: 'Beta',
        server: 'beta.example',
        user: 'bob',
        protocol: TunnelProtocol.pptp,
      ),
    ];
    SharedPreferences.setMockInitialValues({
      kL2tpDisclosureAcknowledgedVersionPrefsKey: kCurrentL2tpDisclosureVersion,
      ProfileStore.prefsKeyProfilesJson: jsonEncode(
        profiles.map((p) => p.toJson()).toList(),
      ),
      ProfileStore.prefsKeyLastProfileId: 'p1',
    });
    final prefs = await SharedPreferences.getInstance();
    final secrets = MemorySecretStore({
      ProfileStore.passwordKey('p1'): 'pw1',
      ProfileStore.pskKey('p1'): 'psk1',
      ProfileStore.passwordKey('p2'): 'pw2',
      ProfileStore.pskKey('p2'): 'psk2',
    });
    return ProfileStore(prefsOverride: prefs, secretsOverride: secrets);
  }

  Future<void> pumpStartup(WidgetTester tester) async {
    await tester.pump();
    for (var i = 0; i < 20; i++) {
      await tester.pump(const Duration(milliseconds: 50));
    }
  }

  setUp(() {
    DiagnosticsBridge.instance = FakeDiagnosticsBridge();
    vpnCalls = <MethodCall>[];
    qsCalls = <MethodCall>[];
    pendingQuickSettingsConnect = false;
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(vpnChannel, (call) async {
      vpnCalls.add(call);
      if (call.method == VpnContract.prepareVpn) {
        return true;
      }
      return null;
    });
    messenger.setMockMethodCallHandler(qsChannel, (call) async {
      qsCalls.add(call);
      if (call.method == QuickSettingsContract.consumePendingConnect) {
        final next = pendingQuickSettingsConnect;
        pendingQuickSettingsConnect = false;
        return next;
      }
      return null;
    });
  });

  tearDown(() {
    DiagnosticsBridge.instance = MethodChannelDiagnosticsBridge();
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(vpnChannel, null);
    messenger.setMockMethodCallHandler(qsChannel, null);
  });

  testWidgets(
    'clicking a profile updates current profile in store, syncs Quick Settings, and reconnects when active',
    (tester) async {
      addTearDown(() async {
        await tester.binding.setSurfaceSize(null);
      });
      await tester.binding.setSurfaceSize(const Size(480, 1200));
      final store = await createTwoProfileStore();

      await tester.pumpWidget(
        TunnelForgeApp(
          profileStore: store,
          networkProbe: FakeNetworkProbe(),
          appInfoBridge: FakeAppInfoBridge(
            versionInfo: const AppVersionInfo(
              displayVersion: '0.8.0+213',
              semanticVersion: SemanticVersion(major: 0, minor: 8, patch: 0),
            ),
          ),
          appUpdateService: FakeAppUpdateService(
            latestRelease: AppReleaseInfo(
              version: const SemanticVersion(major: 0, minor: 8, patch: 0),
              htmlUrl:
                  'https://github.com/evokelektrique/tunnel-forge/releases',
              publishedAt: DateTime.utc(2026, 4, 19),
              prerelease: false,
            ),
          ),
          skipOnboardingDisclosure: true,
        ),
      );
      await pumpStartup(tester);

      final initialSyncs = qsCalls
          .where((c) => c.method == QuickSettingsContract.syncProfile)
          .toList();
      expect(initialSyncs, isNotEmpty);
      expect(
        (initialSyncs.last.arguments as Map)[VpnContract.argProfileId],
        'p1',
      );

      // Start tunnel on Alpha (p1).
      await tester.tap(find.byKey(const Key('vpn_connect')));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));

      final firstConnect = vpnCalls
          .where((c) => c.method == VpnContract.connect)
          .single;
      final firstArgs = firstConnect.arguments as Map;
      expect(firstArgs[VpnContract.argServer], 'alpha.example');
      final firstAttemptId = firstArgs[VpnContract.argAttemptId] as String;

      await simulateHostTunnelState(
        tester,
        VpnTunnelState.connected,
        'VPN connected',
      );
      await tester.pump(const Duration(milliseconds: 500));

      // Open profile picker and tap Beta (p2).
      await tester.tap(find.byKey(const Key('profile_picker_tile')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Beta'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));

      // Persisted as current profile in ProfileStore and synced to Quick Settings.
      expect(await store.loadLastProfileId(), 'p2');
      final syncCalls = qsCalls
          .where((c) => c.method == QuickSettingsContract.syncProfile)
          .toList();
      expect((syncCalls.last.arguments as Map)[VpnContract.argProfileId], 'p2');
      expect(
        (syncCalls.last.arguments as Map)[VpnContract.argServer],
        'beta.example',
      );
      expect(
        (syncCalls.last.arguments as Map)[VpnContract.argProtocol],
        VpnContract.protocolPptp,
      );

      // Active profile card shows PPTP protocol badge.
      expect(
        find.descendant(
          of: find.byKey(const Key('active_profile_protocol_badge')),
          matching: find.text('PPTP'),
        ),
        findsOneWidget,
      );

      // Immediately triggered reconnect with Beta (p2).
      final connectCalls = vpnCalls
          .where((c) => c.method == VpnContract.connect)
          .toList();
      expect(connectCalls.length, 2);
      final secondArgs = connectCalls.last.arguments as Map;
      expect(secondArgs[VpnContract.argServer], 'beta.example');
      expect(secondArgs[VpnContract.argProfileName], 'Beta');
      expect(secondArgs[VpnContract.argProtocol], VpnContract.protocolPptp);
      expect(secondArgs[VpnContract.argPsk], isEmpty);
      expect(secondArgs[VpnContract.argAttemptId], isNot(firstAttemptId));
    },
  );

  testWidgets(
    'pending Quick Settings connect triggers connect for current profile on startup',
    (tester) async {
      addTearDown(() async {
        await tester.binding.setSurfaceSize(null);
      });
      await tester.binding.setSurfaceSize(const Size(480, 1200));
      pendingQuickSettingsConnect = true;
      final store = await createTwoProfileStore();

      await tester.pumpWidget(
        TunnelForgeApp(
          profileStore: store,
          networkProbe: FakeNetworkProbe(),
          appInfoBridge: FakeAppInfoBridge(
            versionInfo: const AppVersionInfo(
              displayVersion: '0.8.0+213',
              semanticVersion: SemanticVersion(major: 0, minor: 8, patch: 0),
            ),
          ),
          appUpdateService: FakeAppUpdateService(
            latestRelease: AppReleaseInfo(
              version: const SemanticVersion(major: 0, minor: 8, patch: 0),
              htmlUrl:
                  'https://github.com/evokelektrique/tunnel-forge/releases',
              publishedAt: DateTime.utc(2026, 4, 19),
              prerelease: false,
            ),
          ),
          skipOnboardingDisclosure: true,
        ),
      );
      await pumpStartup(tester);

      final connectCalls = vpnCalls
          .where((c) => c.method == VpnContract.connect)
          .toList();
      expect(connectCalls.length, 1);
      final args = connectCalls.single.arguments as Map;
      expect(args[VpnContract.argServer], 'alpha.example');
      expect(args[VpnContract.argProfileName], 'Alpha');
    },
  );

  testWidgets(
    'editing active profile protocol while connected closes picker, updates badge, and reconnects',
    (tester) async {
      addTearDown(() async {
        await tester.binding.setSurfaceSize(null);
      });
      await tester.binding.setSurfaceSize(const Size(480, 1200));
      final store = await createTwoProfileStore();

      await tester.pumpWidget(
        TunnelForgeApp(
          profileStore: store,
          networkProbe: FakeNetworkProbe(),
          appInfoBridge: FakeAppInfoBridge(
            versionInfo: const AppVersionInfo(
              displayVersion: '0.8.0+213',
              semanticVersion: SemanticVersion(major: 0, minor: 8, patch: 0),
            ),
          ),
          appUpdateService: FakeAppUpdateService(
            latestRelease: AppReleaseInfo(
              version: const SemanticVersion(major: 0, minor: 8, patch: 0),
              htmlUrl:
                  'https://github.com/evokelektrique/tunnel-forge/releases',
              publishedAt: DateTime.utc(2026, 4, 19),
              prerelease: false,
            ),
          ),
          skipOnboardingDisclosure: true,
        ),
      );
      await pumpStartup(tester);

      await tester.tap(find.byKey(const Key('vpn_connect')));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));

      final firstConnect = vpnCalls
          .where((c) => c.method == VpnContract.connect)
          .single;
      final firstAttemptId =
          (firstConnect.arguments as Map)[VpnContract.argAttemptId] as String;

      await simulateHostTunnelState(
        tester,
        VpnTunnelState.connected,
        'VPN connected',
      );
      await tester.pump(const Duration(milliseconds: 500));

      // Open profile picker and edit the active profile (Alpha, L2TP -> PPTP).
      await tester.tap(find.byKey(const Key('profile_picker_tile')));
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Profile actions').first);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Edit profile'));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('protocol_dropdown')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('PPTP (root)').last);
      await tester.pumpAndSettle();

      await tester.tap(find.text('Save'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));

      // Picker closed and home badge updated to PPTP.
      expect(find.text('Profiles'), findsNothing);
      expect(
        find.descendant(
          of: find.byKey(const Key('active_profile_protocol_badge')),
          matching: find.text('PPTP'),
        ),
        findsOneWidget,
      );

      // Reconnect triggered with PPTP and a new attemptId.
      final connectCalls = vpnCalls
          .where((c) => c.method == VpnContract.connect)
          .toList();
      expect(connectCalls.length, 2);
      final secondArgs = connectCalls.last.arguments as Map;
      expect(secondArgs[VpnContract.argServer], 'alpha.example');
      expect(secondArgs[VpnContract.argProtocol], VpnContract.protocolPptp);
      expect(secondArgs[VpnContract.argPsk], isEmpty);
      expect(secondArgs[VpnContract.argAttemptId], isNot(firstAttemptId));
    },
  );

  testWidgets(
    'creating or editing a non-active profile while connected leaves active profile and tunnel untouched',
    (tester) async {
      addTearDown(() async {
        await tester.binding.setSurfaceSize(null);
      });
      await tester.binding.setSurfaceSize(const Size(480, 1200));
      final store = await createTwoProfileStore();

      await tester.pumpWidget(
        TunnelForgeApp(
          profileStore: store,
          networkProbe: FakeNetworkProbe(),
          appInfoBridge: FakeAppInfoBridge(
            versionInfo: const AppVersionInfo(
              displayVersion: '0.8.0+213',
              semanticVersion: SemanticVersion(major: 0, minor: 8, patch: 0),
            ),
          ),
          appUpdateService: FakeAppUpdateService(
            latestRelease: AppReleaseInfo(
              version: const SemanticVersion(major: 0, minor: 8, patch: 0),
              htmlUrl:
                  'https://github.com/evokelektrique/tunnel-forge/releases',
              publishedAt: DateTime.utc(2026, 4, 19),
              prerelease: false,
            ),
          ),
          skipOnboardingDisclosure: true,
        ),
      );
      await pumpStartup(tester);

      await tester.tap(find.byKey(const Key('vpn_connect')));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));
      await simulateHostTunnelState(
        tester,
        VpnTunnelState.connected,
        'VPN connected',
      );
      await tester.pump(const Duration(milliseconds: 500));

      // Edit non-active profile Beta (p2).
      await tester.tap(find.byKey(const Key('profile_picker_tile')));
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Profile actions').at(1));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Edit profile'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Save'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));

      // Sheet remains open on list and Alpha (p1) stays active without reconnecting.
      expect(find.text('Profiles'), findsOneWidget);
      expect(await store.loadLastProfileId(), 'p1');
      expect(vpnCalls.where((c) => c.method == VpnContract.connect).length, 1);

      // Create a new profile while still connected.
      await tester.tap(find.byTooltip('Add profile'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Create new profile'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byWidgetPredicate(
          (w) => w is TextField && w.decoration?.labelText == 'Server',
        ),
        'gamma.example',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('profile_editor_tab_security')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('ipsec_psk_field')),
        'gamma-psk',
      );
      await tester.pump();
      await tester.tap(find.text('Save'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));

      expect(find.text('Profiles'), findsOneWidget);
      expect(await store.loadLastProfileId(), 'p1');
      expect(vpnCalls.where((c) => c.method == VpnContract.connect).length, 1);
      expect(
        vpnCalls.where((c) => c.method == VpnContract.disconnect),
        isEmpty,
      );
    },
  );

  testWidgets('deleting active profile while connected disconnects tunnel', (
    tester,
  ) async {
    addTearDown(() async {
      await tester.binding.setSurfaceSize(null);
    });
    await tester.binding.setSurfaceSize(const Size(480, 1200));
    final store = await createTwoProfileStore();

    await tester.pumpWidget(
      TunnelForgeApp(
        profileStore: store,
        networkProbe: FakeNetworkProbe(),
        appInfoBridge: FakeAppInfoBridge(
          versionInfo: const AppVersionInfo(
            displayVersion: '0.8.0+213',
            semanticVersion: SemanticVersion(major: 0, minor: 8, patch: 0),
          ),
        ),
        appUpdateService: FakeAppUpdateService(
          latestRelease: AppReleaseInfo(
            version: const SemanticVersion(major: 0, minor: 8, patch: 0),
            htmlUrl: 'https://github.com/evokelektrique/tunnel-forge/releases',
            publishedAt: DateTime.utc(2026, 4, 19),
            prerelease: false,
          ),
        ),
        skipOnboardingDisclosure: true,
      ),
    );
    await pumpStartup(tester);

    await tester.tap(find.byKey(const Key('vpn_connect')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
    await simulateHostTunnelState(
      tester,
      VpnTunnelState.connected,
      'VPN connected',
    );
    await tester.pump(const Duration(milliseconds: 500));

    // Delete active profile Alpha (p1).
    await tester.tap(find.byKey(const Key('profile_picker_tile')));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Profile actions').first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Delete profile'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Delete'));
    await tester.pumpAndSettle();

    expect(
      vpnCalls.where((c) => c.method == VpnContract.disconnect),
      hasLength(1),
    );
    expect(
      vpnCalls.where((c) => c.method == VpnContract.connect),
      hasLength(1),
    );
  });
}
