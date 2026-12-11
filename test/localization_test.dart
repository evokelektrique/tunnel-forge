import 'dart:convert';
import 'dart:io';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/storage/app_settings_store.dart';
import 'package:tunnel_forge/features/app_update/domain/app_update_models.dart';
import 'package:tunnel_forge/features/app_update/presentation/bloc/app_update_bloc.dart';
import 'package:tunnel_forge/features/home/domain/home_models.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/settings_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/tunnel_bloc.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/data/profile_transfer_contract.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_transfer.dart';
import 'package:tunnel_forge/features/profiles/presentation/bloc/profile_form_bloc.dart';
import 'package:tunnel_forge/features/profiles/presentation/bloc/profiles_bloc.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_contract.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_failure.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_session_config.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

import 'support/fake_app_info_bridge.dart';
import 'support/fake_app_update_service.dart';
import 'support/fake_diagnostics_bridge.dart';
import 'support/fake_profile_transfer_bridge.dart';
import 'support/fake_vpn_client.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  tearDown(() {
    AppL10n.syncLocale(const Locale('en'));
  });

  test('ARB files have matching keys and placeholders across locales', () {
    final enRaw =
        jsonDecode(File('lib/l10n/app_en.arb').readAsStringSync())
            as Map<String, dynamic>;
    final faRaw =
        jsonDecode(File('lib/l10n/app_fa.arb').readAsStringSync())
            as Map<String, dynamic>;

    final enKeys = enRaw.keys.where((key) => !key.startsWith('@')).toSet();
    final faKeys = faRaw.keys.where((key) => !key.startsWith('@')).toSet();

    expect(faKeys, enKeys);

    final placeholderPattern = RegExp(r'\{([a-zA-Z0-9_]+)(?:,|\})');
    for (final key in enKeys) {
      final enVal = enRaw[key] as String;
      final faVal = faRaw[key] as String;
      final enPlaceholders = placeholderPattern
          .allMatches(enVal)
          .map((m) => m.group(1)!)
          .toSet();
      final faPlaceholders = placeholderPattern
          .allMatches(faVal)
          .map((m) => m.group(1)!)
          .toSet();
      expect(
        faPlaceholders,
        enPlaceholders,
        reason: 'Placeholder mismatch for key "$key"',
      );
    }

    for (final locale in AppLocalizations.supportedLocales) {
      final l10n = lookupAppLocalizations(locale);
      expect(l10n.languageNativeName.trim(), isNotEmpty);
    }
  });

  test(
    'AppLanguageController resolves system default, migrates legacy prefs, and falls back safely',
    () async {
      SharedPreferences.setMockInitialValues({});
      final prefs = await SharedPreferences.getInstance();

      final freshController = AppLanguageController(prefsOverride: prefs);
      await Future<void>.delayed(Duration.zero);
      expect(freshController.locale, isNull);
      expect(
        AppLanguageController.resolveLocale(null, const [Locale('de', 'DE')]),
        const Locale('en'),
      );
      expect(
        AppLanguageController.resolveLocale(null, const [Locale('fa', 'IR')]),
        const Locale('fa'),
      );

      await freshController.setLocale(const Locale('fa'));
      expect(prefs.getString('app_language_v1'), 'fa');
      expect(AppL10n.current.localeName, 'fa');
      expect(
        AppLanguageController.textDirectionFor(const Locale('fa')),
        TextDirection.rtl,
      );
      expect(
        AppLanguageController.textDirectionFor(const Locale('en')),
        TextDirection.ltr,
      );

      await freshController.setLocale(null);
      expect(prefs.containsKey('app_language_v1'), isFalse);

      await prefs.setString('app_language_v1', 'en');
      final legacyEnController = AppLanguageController(prefsOverride: prefs);
      await Future<void>.delayed(Duration.zero);
      expect(legacyEnController.locale, const Locale('en'));

      await prefs.setString('app_language_v1', 'xx_INVALID');
      final invalidController = AppLanguageController(prefsOverride: prefs);
      await Future<void>.delayed(Duration.zero);
      expect(invalidController.locale, isNull);
    },
  );

  test('logs remain strictly English when active UI locale is Persian', () async {
    SharedPreferences.setMockInitialValues({'app_language_v1': 'fa'});
    final prefs = await SharedPreferences.getInstance();
    final controller = AppLanguageController(prefsOverride: prefs);
    await Future<void>.delayed(Duration.zero);
    expect(AppL10n.current.localeName, 'fa');

    final logs = DiagnosticsLogStore(
      prefsOverride: prefs,
      bridgeOverride: FakeDiagnosticsBridge(),
    );
    final secrets = MemorySecretStore();
    final store = ProfileStore(prefsOverride: prefs, secretsOverride: secrets);
    final appInfoBridge = FakeAppInfoBridge();
    final settingsStore = AppSettingsStore(
      prefsOverride: prefs,
      secretsOverride: secrets,
      appInfoBridge: appInfoBridge,
    );
    final vpnClient = FakeVpnClient();
    final transferBridge = FakeProfileTransferBridge();
    final failingUpdates = FakeAppUpdateService(
      latestReleaseError: const AppUpdateException(
        kind: AppUpdateErrorKind.http,
        statusCode: 503,
        userMessage: 'GitHub Releases returned HTTP 503.',
      ),
    );

    final profilesBloc = ProfilesBloc(
      store,
      transferBridge,
      logStore: logs,
      isRootDetected: () async => false,
    );
    final tunnelBloc = TunnelBloc(vpnClient, logs);
    final settingsBloc = SettingsBloc(settingsStore, appInfoBridge, logs);
    final updateBloc = AppUpdateBloc(
      settingsStore: settingsStore,
      appInfoBridge: appInfoBridge,
      updateService: failingUpdates,
      logStore: logs,
    );
    final formBloc = ProfileFormBloc(store, logStore: logs);

    profilesBloc.add(const ProfilesStarted());
    tunnelBloc.add(const TunnelStarted());
    settingsBloc.add(const SettingsStarted());
    updateBloc.add(const AppUpdateStarted());
    formBloc.add(const ProfileFormStarted(null));
    await Future<void>.delayed(const Duration(milliseconds: 20));

    profilesBloc.add(const ProfilesSelectionChanged('missing-id'));
    profilesBloc.add(
      const ProfilesImportRequested(
        ImportTransferRequest(
          transfer: IncomingProfileTransfer(
            type: ProfileTransferContract.typeTfpJson,
            data: '{"v":999}',
            source: 'bad.tfp',
          ),
        ),
      ),
    );
    tunnelBloc.add(
      const TunnelConnectRequested(
        TunnelSessionConfig(
          profileId: 'p1',
          profileName: 'Work',
          server: '',
          user: 'u',
          dnsAutomatic: true,
          dnsServers: [],
          mtu: 1400,
          secrets: ProfileSecrets(password: 'p', psk: 'k'),
          runtime: TunnelRuntimeSettings(
            connectionMode: ConnectionMode.vpnTunnel,
            splitTunnelSettings: SplitTunnelSettings(),
            proxySettings: ProxySettings(),
          ),
        ),
      ),
    );
    tunnelBloc.add(
      const TunnelHostStateReceived(
        TunnelHostUpdate(
          state: VpnTunnelState.failed,
          detail: 'Authentication failed',
          failure: TunnelFailure(
            namespace: 'mschap',
            code: '691',
            detail: 'PPP failed',
          ),
        ),
      ),
    );
    updateBloc.add(const AppUpdateConsentGranted());
    settingsBloc.add(
      const SettingsConnectivityCheckSettingsChanged(
        ConnectivityCheckSettings(url: 'ftp://invalid.local', timeoutMs: 1000),
      ),
    );
    formBloc.add(const ProfileFormDraftUpdated(server: ''));
    formBloc.add(const ProfileFormSaveRequested());

    // Import L2TPv3 ip115 while unrooted and Persian locale active: localized toast, English logs.
    const v3Ip115 = ProfileTransferEnvelope(
      protocol: TunnelProtocol.l2tpv3,
      l2tpv3Mode: L2tpv3Mode.ip115,
      displayName: 'V3',
      server: 'v3.example.com',
      user: 'u',
      password: 'p',
      psk: 'k',
      dnsAutomatic: true,
      dns1Host: '',
      dns1Protocol: DnsProtocol.dnsOverUdp,
      dns2Host: '',
      dns2Protocol: DnsProtocol.dnsOverUdp,
    );
    profilesBloc.add(
      ProfilesImportRequested(
        ImportTransferRequest(
          transfer: IncomingProfileTransfer(
            type: ProfileTransferContract.typeTfUri,
            data: v3Ip115.toTfUri(),
            source: 'link',
          ),
        ),
      ),
    );

    await Future<void>.delayed(const Duration(milliseconds: 40));

    expect(logs.entries, isNotEmpty);
    final persianChars = RegExp(r'[\u0600-\u06FF]');
    for (final entry in logs.entries) {
      expect(
        persianChars.hasMatch(entry.message),
        isFalse,
        reason: 'Non-English text leaked into log entry: ${entry.message}',
      );
    }

    // UI messages emitted while Persian is active ARE localized (including L2TPv3 UDP fallback toast).
    expect(profilesBloc.state.message?.text, matches(persianChars));
    expect(profilesBloc.state.message?.text, contains('L2TPv3 روی UDP'));
    expect(formBloc.state.message, matches(persianChars));

    await profilesBloc.close();
    await tunnelBloc.close();
    await settingsBloc.close();
    await updateBloc.close();
    await formBloc.close();
    await transferBridge.dispose();
    vpnClient.dispose();
    appInfoBridge.dispose();
    failingUpdates.dispose();
    await logs.dispose();
    controller.dispose();
  });

  test(
    'TunnelFailure provides Persian UI text while keeping copyText strictly English',
    () {
      final fa = lookupAppLocalizations(const Locale('fa'));
      final persianChars = RegExp(r'[\u0600-\u06FF]');

      const samples = <TunnelFailure>[
        TunnelFailure(namespace: 'mschap', code: '691', detail: 'PPP failed'),
        TunnelFailure(namespace: 'mschap', code: '646'),
        TunnelFailure(namespace: 'chap', code: '4'),
        TunnelFailure(namespace: 'pap', code: '3'),
        TunnelFailure(namespace: 'l2tp-stopccn', code: '2', generalError: 8),
        TunnelFailure(namespace: 'l2tp-cdn', code: '1'),
        TunnelFailure(namespace: 'pptp-ctrl', code: '4'),
        TunnelFailure(namespace: 'pptp-call', code: '7'),
        TunnelFailure(namespace: 'pptp-cdn', code: '1'),
        TunnelFailure(namespace: 'engine', code: '1'),
        TunnelFailure(namespace: 'engine', code: '5'),
        TunnelFailure(namespace: 'engine', code: '6'),
        TunnelFailure(namespace: 'engine', code: '7'),
        TunnelFailure(namespace: 'engine', code: '8'),
        TunnelFailure(namespace: 'engine', code: '9'),
        TunnelFailure(namespace: 'engine', code: '16'),
        TunnelFailure(namespace: 'engine', code: '17'),
        TunnelFailure(namespace: 'engine', code: '18'),
        TunnelFailure(namespace: 'engine', code: '19'),
        TunnelFailure(namespace: 'android', code: '2'),
        TunnelFailure(namespace: 'app', code: 'UNKNOWN', detail: 'raw detail'),
      ];

      for (final failure in samples) {
        expect(failure.localizedLabel(fa), matches(persianChars));
        expect(failure.localizedExplanation(fa), matches(persianChars));
        expect(failure.copyText, isNot(matches(persianChars)));
        expect(failure.label, isNot(matches(persianChars)));
        expect(failure.explanation, isNot(matches(persianChars)));
      }
    },
  );
}
