import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/presentation/profile_editor_sheet.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

class _FailOnceWriteSecretStore extends MemorySecretStore {
  bool failWrite = true;
  bool deleteAllCalled = false;

  @override
  Future<void> write(String key, String value) async {
    if (failWrite) {
      throw PlatformException(code: 'keystore_error', message: 'write failed');
    }
    await super.write(key, value);
  }

  @override
  Future<void> deleteAll() async {
    deleteAllCalled = true;
    failWrite = false;
    await super.deleteAll();
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  Future<ProfileStore> buildStore() async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    await prefs.clear();
    return ProfileStore(
      prefsOverride: prefs,
      secretsOverride: MemorySecretStore(),
    );
  }

  Future<void> pumpHost(
    WidgetTester tester, {
    required ProfileStore store,
    required String profileId,
  }) async {
    AppL10n.syncLocale(const Locale('en'));
    await tester.pumpWidget(
      MaterialApp(
        locale: const Locale('en'),
        localizationsDelegates: AppL10n.localizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        home: Builder(
          builder: (context) => Scaffold(
            body: Center(
              child: FilledButton(
                onPressed: () {
                  ProfileEditorSheet.show(
                    context,
                    profileId: profileId,
                    store: store,
                  );
                },
                child: const Text('Open'),
              ),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('Open'));
    await tester.pumpAndSettle();
  }

  Future<void> openTab(WidgetTester tester, Key tabKey) async {
    await tester.tap(find.byKey(tabKey));
    await tester.pumpAndSettle();
  }

  testWidgets('invalid mtu blocks save with a clear toast and auto-jumps', (
    tester,
  ) async {
    final store = await buildStore();
    const profile = Profile(
      id: 'profile-invalid-mtu-save',
      displayName: 'Office',
      server: 'vpn.example.com',
      user: 'alice',
      dnsAutomatic: true,
      dns1Host: '',
      dns1Protocol: DnsProtocol.dnsOverUdp,
      dns2Host: '',
      dns2Protocol: DnsProtocol.dnsOverUdp,
    );
    await store.upsertProfile(profile, password: 'pw', psk: '');

    await pumpHost(tester, store: store, profileId: profile.id);

    await openTab(tester, const Key('profile_editor_tab_network'));
    await tester.enterText(
      find.byKey(const Key('mtu_field')),
      '${Profile.minVpnMtu - 1}',
    );
    await tester.pump();

    // Switch back to General; Network tab keeps an error badge and Save jumps back.
    await openTab(tester, const Key('profile_editor_tab_general'));
    final networkBadge = tester.widget<Badge>(
      find.descendant(
        of: find.byKey(const Key('profile_editor_tab_network')),
        matching: find.byType(Badge),
      ),
    );
    expect(networkBadge.isLabelVisible, isTrue);

    await tester.tap(find.text('Save'));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('app_toast')), findsOneWidget);
    expect(
      find.text(
        'MTU must be between ${Profile.minVpnMtu} and ${Profile.maxVpnMtu}',
      ),
      findsWidgets,
    );
    expect(find.byKey(const Key('mtu_field')), findsOneWidget);
  });

  testWidgets(
    'secret write failure prompts reset and retries save on confirm',
    (tester) async {
      SharedPreferences.setMockInitialValues({});
      final prefs = await SharedPreferences.getInstance();
      await prefs.clear();
      final secrets = _FailOnceWriteSecretStore()..failWrite = false;
      final store = ProfileStore(
        prefsOverride: prefs,
        secretsOverride: secrets,
      );
      const profile = Profile(
        id: 'profile-reset-test',
        displayName: 'Office',
        server: 'vpn.example.com',
        user: 'alice',
        dnsAutomatic: true,
        dns1Host: '',
        dns1Protocol: DnsProtocol.dnsOverUdp,
        dns2Host: '',
        dns2Protocol: DnsProtocol.dnsOverUdp,
      );
      await store.upsertProfile(profile, password: 'pw', psk: 'psk');
      secrets.failWrite = true;

      await pumpHost(tester, store: store, profileId: profile.id);

      await tester.tap(find.text('Save'));
      await tester.pumpAndSettle();

      expect(find.text('Reset secure storage?'), findsOneWidget);
      expect(
        find.textContaining(
          'deletes the saved passwords and PSKs for all profiles',
        ),
        findsOneWidget,
      );

      await tester.tap(find.text('Reset and save'));
      await tester.pumpAndSettle();

      expect(secrets.deleteAllCalled, isTrue);
      expect(find.text('Reset secure storage?'), findsNothing);
      expect(find.text('Open'), findsOneWidget);
    },
  );

  testWidgets('protocol dropdown switches L2TP and PPTP (root) and hides PSK', (
    tester,
  ) async {
    final store = await buildStore();
    const profile = Profile(
      id: 'profile-protocol-toggle',
      displayName: 'Branch',
      server: 'vpn.example.com',
      user: 'alice',
      protocol: TunnelProtocol.l2tp,
    );
    await store.upsertProfile(profile, password: 'pw', psk: 'keep-me');

    await pumpHost(tester, store: store, profileId: profile.id);

    expect(find.byKey(const Key('protocol_dropdown')), findsOneWidget);
    expect(find.text('L2TP'), findsOneWidget);

    await openTab(tester, const Key('profile_editor_tab_security'));
    expect(find.text('IPsec PSK'), findsOneWidget);
    expect(find.byKey(const Key('mppe_dropdown')), findsNothing);

    await openTab(tester, const Key('profile_editor_tab_general'));
    await tester.tap(find.byKey(const Key('protocol_dropdown')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('PPTP (root)').last);
    await tester.pumpAndSettle();

    await openTab(tester, const Key('profile_editor_tab_security'));
    expect(find.text('IPsec PSK'), findsNothing);
    expect(find.byKey(const Key('mppe_dropdown')), findsOneWidget);

    // Toggling back to L2TP before saving restores the in-memory PSK value.
    await openTab(tester, const Key('profile_editor_tab_general'));
    await tester.tap(find.byKey(const Key('protocol_dropdown')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('L2TP').last);
    await tester.pumpAndSettle();

    await openTab(tester, const Key('profile_editor_tab_security'));
    expect(find.text('IPsec PSK'), findsOneWidget);
    final pskField = tester.widget<TextField>(
      find.byWidgetPredicate(
        (w) => w is TextField && w.decoration?.labelText == 'IPsec PSK',
      ),
    );
    expect(pskField.controller?.text, 'keep-me');

    // Switch back to PPTP (root) and save: protocol persists as PPTP with empty PSK.
    await openTab(tester, const Key('profile_editor_tab_general'));
    await tester.tap(find.byKey(const Key('protocol_dropdown')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('PPTP (root)').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save'));
    await tester.pumpAndSettle();

    final savedRow = await store.loadProfileWithSecrets(profile.id);
    expect(savedRow, isNotNull);
    expect(savedRow!.profile.protocol, TunnelProtocol.pptp);
    expect(savedRow.psk, isEmpty);
    expect(savedRow.secretsMissing, isFalse);
  });

  testWidgets('editor selects L2TPv3 with IPsec PSK and saves protocol', (
    tester,
  ) async {
    final store = await buildStore();
    const profile = Profile(
      id: 'profile-l2tpv3',
      displayName: 'Core v3',
      server: 'v3.example.com',
      user: 'alice',
      protocol: TunnelProtocol.l2tp,
    );
    await store.upsertProfile(profile, password: 'pw', psk: 'v3-psk');

    await pumpHost(tester, store: store, profileId: profile.id);

    await tester.tap(find.byKey(const Key('protocol_dropdown')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('L2TPv3').last);
    await tester.pumpAndSettle();

    await openTab(tester, const Key('profile_editor_tab_security'));
    expect(find.text('IPsec PSK'), findsOneWidget);
    await tester.tap(find.text('Save'));
    await tester.pumpAndSettle();

    final savedRow = await store.loadProfileWithSecrets(profile.id);
    expect(savedRow, isNotNull);
    expect(savedRow!.profile.protocol, TunnelProtocol.l2tpv3);
    expect(savedRow.psk, 'v3-psk');
  });

  testWidgets('editor swipes between tabs and locks swipe while editing text', (
    tester,
  ) async {
    final store = await buildStore();
    const profile = Profile(
      id: 'profile-tab-swipe',
      displayName: 'Office',
      server: 'vpn.example.com',
      user: 'alice',
    );
    await store.upsertProfile(profile, password: 'pw', psk: 'psk');

    await pumpHost(tester, store: store, profileId: profile.id);

    expect(find.byKey(const Key('protocol_dropdown')), findsOneWidget);

    // Dragging horizontally on an unfocused text field stays on General.
    await tester.fling(
      find.byWidgetPredicate(
        (w) => w is TextField && w.decoration?.labelText == 'Server',
      ),
      const Offset(-300, 0),
      1000,
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('protocol_dropdown')), findsOneWidget);

    // Swiping on non-input content switches General -> Security.
    await tester.fling(
      find.byKey(const Key('protocol_dropdown')),
      const Offset(-300, 0),
      1000,
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('username_field')), findsOneWidget);

    // Focusing a text field locks tab swipes across the whole content area.
    await tester.tap(find.byKey(const Key('username_field')));
    await tester.pump();
    await tester.fling(
      find.byKey(const Key('ppp_auth_dropdown')),
      const Offset(-300, 0),
      1000,
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('username_field')), findsOneWidget);
    expect(find.byKey(const Key('mtu_field')), findsNothing);
  });

  testWidgets(
    'network tab renders DNS, Tunnel, and PPP dropdowns and saves changes',
    (tester) async {
      final store = await buildStore();
      const profile = Profile(
        id: 'profile-network-ppp',
        displayName: 'Branch',
        server: 'vpn.example.com',
        user: 'alice',
      );
      await store.upsertProfile(profile, password: 'pw', psk: 'psk');

      await pumpHost(tester, store: store, profileId: profile.id);
      await openTab(tester, const Key('profile_editor_tab_network'));

      expect(find.text('Automatic DNS'), findsOneWidget);
      expect(find.text('Tunnel'), findsOneWidget);
      expect(find.byKey(const Key('disable_ipv6_switch')), findsOneWidget);
      expect(find.byKey(const Key('mtu_field')), findsOneWidget);

      final networkScrollable = find.descendant(
        of: find.byKey(const Key('profile_editor_tab_view')),
        matching: find.byWidgetPredicate(
          (w) => w is Scrollable && w.axisDirection == AxisDirection.down,
        ),
      );

      final lcpTile = find.byKey(const Key('lcp_extensions_dropdown'));
      await tester.scrollUntilVisible(
        lcpTile,
        200,
        scrollable: networkScrollable,
      );
      await tester.tap(lcpTile);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Off').last);
      await tester.pumpAndSettle();

      final swCompTile = find.byKey(const Key('sw_compression_dropdown'));
      await tester.scrollUntilVisible(
        swCompTile,
        200,
        scrollable: networkScrollable,
      );
      await tester.tap(swCompTile);
      await tester.pumpAndSettle();
      await tester.tap(find.text('On').last);
      await tester.pumpAndSettle();

      final multilinkTile = find.byKey(const Key('multilink_dropdown'));
      await tester.scrollUntilVisible(
        multilinkTile,
        200,
        scrollable: networkScrollable,
      );
      await tester.tap(multilinkTile);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Off').last);
      await tester.pumpAndSettle();

      await tester.tap(find.text('Save'));
      await tester.pumpAndSettle();

      final savedRow = await store.loadProfileWithSecrets(profile.id);
      expect(savedRow, isNotNull);
      expect(savedRow!.profile.lcpExtensions, LcpExtensionsMode.off);
      expect(savedRow.profile.swCompression, PppSettingMode.on);
      expect(savedRow.profile.multilink, PppSettingMode.off);
    },
  );

  testWidgets('DNS 1 keeps focus when error toggles on and off while typing', (
    tester,
  ) async {
    final store = await buildStore();
    const profile = Profile(
      id: 'profile-dns-focus',
      displayName: 'DNS Focus',
      server: 'vpn.example.com',
      user: 'alice',
      dnsAutomatic: false,
      dns1Host: '',
      dns1Protocol: DnsProtocol.dnsOverUdp,
    );
    await store.upsertProfile(profile, password: 'pw', psk: 'psk');

    await pumpHost(tester, store: store, profileId: profile.id);
    await openTab(tester, const Key('profile_editor_tab_network'));

    final dns1Finder = find.byKey(const ValueKey('dns_input_DNS 1'));
    await tester.tap(dns1Finder);
    await tester.pump();
    expect(tester.widget<TextField>(dns1Finder).focusNode?.hasFocus, isTrue);

    // Invalid partial input shows an error without dropping focus.
    tester.testTextInput.enterText('1.');
    await tester.pump();
    expect(find.text('DNS 1: use IPv4 or IPv6 address'), findsOneWidget);
    expect(tester.widget<TextField>(dns1Finder).focusNode?.hasFocus, isTrue);

    // Completing a valid IP clears the error and still retains focus.
    tester.testTextInput.enterText('1.1.1.1');
    await tester.pump();
    expect(find.text('DNS 1: use IPv4 or IPv6 address'), findsNothing);
    expect(tester.widget<TextField>(dns1Finder).focusNode?.hasFocus, isTrue);
  });
}
