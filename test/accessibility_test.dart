import 'package:flutter/foundation.dart';
import 'package:flutter/gestures.dart' show kLongPressTimeout;
import 'package:flutter/services.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'package:tunnel_forge/app/theme/app_theme.dart';
import 'package:tunnel_forge/app/ui/app_scaffold_messenger.dart';
import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/platform/app_info_bridge.dart';
import 'package:tunnel_forge/core/platform/app_info_contract.dart';
import 'package:tunnel_forge/core/storage/app_settings_store.dart';
import 'package:tunnel_forge/features/app_selector/presentation/pages/app_selector_page.dart';
import 'package:tunnel_forge/features/app_theme/presentation/widgets/appearance_picker_sheet.dart';
import 'package:tunnel_forge/features/app_update/domain/app_update_models.dart';
import 'package:tunnel_forge/features/app_update/presentation/bloc/app_update_bloc.dart';
import 'package:tunnel_forge/features/app_update/presentation/widgets/app_update_dialog.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/network_probe_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/tunnel_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/widgets/battery_optimization_prompt_dialog.dart';
import 'package:tunnel_forge/features/home/presentation/widgets/connection_panel.dart';
import 'package:tunnel_forge/features/home/presentation/widgets/logs_panel.dart';
import 'package:tunnel_forge/features/home/presentation/widgets/settings_panel.dart';
import 'package:tunnel_forge/features/home/presentation/widgets/tunnel_error_dialog.dart';
import 'package:tunnel_forge/features/onboarding/presentation/bloc/onboarding_bloc.dart';
import 'package:tunnel_forge/features/onboarding/presentation/pages/onboarding_page.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/presentation/bloc/profiles_bloc.dart';
import 'package:tunnel_forge/features/profiles/presentation/profile_editor_sheet.dart';
import 'package:tunnel_forge/features/profiles/presentation/profile_picker_sheet.dart';
import 'package:tunnel_forge/features/subscriptions/domain/subscription_models.dart';
import 'package:tunnel_forge/features/subscriptions/presentation/subscription_editor_view.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_failure.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';
import 'package:tunnel_forge/l10n/language_picker_sheet.dart';

import 'support/fake_app_info_bridge.dart';
import 'support/fake_app_update_service.dart';
import 'support/fake_diagnostics_bridge.dart';
import 'support/fake_profile_transfer_bridge.dart';

Widget _wrapScreen({
  required Widget child,
  ThemeData? theme,
  double textScale = 1.0,
  bool disableAnimations = false,
  bool accessibleNavigation = false,
  Locale locale = const Locale('en'),
}) {
  final languageController = AppLanguageController();
  return AppLanguageScope(
    controller: languageController,
    child: MaterialApp(
      locale: locale,
      supportedLocales: AppLocalizations.supportedLocales,
      localizationsDelegates: AppL10n.localizationsDelegates,
      theme: theme ?? appTheme(Brightness.light),
      builder: (context, widget) {
        final media = MediaQuery.of(context);
        return MediaQuery(
          data: media.copyWith(
            textScaler: TextScaler.linear(textScale),
            disableAnimations: disableAnimations,
            accessibleNavigation: accessibleNavigation,
          ),
          child: widget!,
        );
      },
      home: child,
    ),
  );
}

Future<void> _withSemantics(
  WidgetTester tester,
  Future<void> Function() body,
) async {
  final handle = tester.ensureSemantics();
  try {
    await body();
  } finally {
    handle.dispose();
  }
}

Future<void> _expectGuidelines(WidgetTester tester) async {
  await expectLater(tester, meetsGuideline(androidTapTargetGuideline));
  await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
  await expectLater(tester, meetsGuideline(textContrastGuideline));
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    SharedPreferences.setMockInitialValues({});
  });

  group('Accessibility timeout bridge and toast semantics', () {
    test(
      'AppInfoBridge.getRecommendedTimeoutMillis invokes Android channel',
      () async {
        debugDefaultTargetPlatformOverride = TargetPlatform.android;
        addTearDown(() => debugDefaultTargetPlatformOverride = null);

        MethodCall? captured;
        const channel = MethodChannel(AppInfoContract.channel);
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, (call) async {
              captured = call;
              return 10000;
            });
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(channel, null);
        });

        final result = await AppInfoBridge().getRecommendedTimeoutMillis(
          3000,
          hasControls: true,
        );
        expect(result, 10000);
        expect(captured?.method, AppInfoContract.getRecommendedTimeoutMillis);
        expect(captured?.arguments, {
          AppInfoContract.argOriginalTimeoutMs: 3000,
          AppInfoContract.argHasControls: true,
        });
      },
    );

    test(
      'resolveToastAutoDismissDuration honors system timeout and fallback',
      () async {
        expect(
          await resolveToastAutoDismissDuration(
            accessibleNavigation: false,
            bridge: FakeAppInfoBridge(recommendedTimeoutMs: 30000),
          ),
          const Duration(seconds: 30),
        );
        expect(
          await resolveToastAutoDismissDuration(
            accessibleNavigation: false,
            bridge: FakeAppInfoBridge(recommendedTimeoutMs: 1000),
            baseTimeoutMs: 3000,
          ),
          const Duration(seconds: 3),
        );
        expect(
          await resolveToastAutoDismissDuration(
            accessibleNavigation: true,
            bridge: FakeAppInfoBridge(recommendedTimeoutMs: null),
          ),
          const Duration(seconds: 8),
        );
        expect(
          await resolveToastAutoDismissDuration(
            accessibleNavigation: false,
            bridge: FakeAppInfoBridge(recommendedTimeoutMs: null),
          ),
          const Duration(seconds: 3),
        );
      },
    );

    testWidgets('showAppSnackBar exposes liveRegion and 48dp target', (
      tester,
    ) async {
      await _withSemantics(tester, () async {
        await tester.pumpWidget(
          _wrapScreen(
            child: Scaffold(
              body: Builder(
                builder: (context) => Center(
                  child: FilledButton(
                    onPressed: () =>
                        showAppSnackBar(context, 'Profile saved', error: true),
                    child: const Text('Show'),
                  ),
                ),
              ),
            ),
          ),
        );
        await tester.tap(find.text('Show'));
        await tester.pump();

        final toastNode = tester.getSemantics(
          find.byKey(const Key('app_toast')),
        );
        expect(toastNode.flagsCollection.isLiveRegion, isTrue);
        expect(toastNode.label, contains('Profile saved'));
        expect(
          tester.getSize(find.byKey(const Key('app_toast'))).height,
          greaterThanOrEqualTo(48),
        );
        await _expectGuidelines(tester);
      });
    });
  });

  group('Core screen accessibility guidelines (tap targets, labels, contrast)', () {
    testWidgets('ConnectionPanel meets guidelines in light, dark, and HC', (
      tester,
    ) async {
      await _withSemantics(tester, () async {
        for (final theme in [
          appTheme(Brightness.light),
          appTheme(Brightness.dark),
          appTheme(Brightness.light, highContrast: true),
          appTheme(Brightness.dark, highContrast: true),
        ]) {
          await tester.pumpWidget(
            _wrapScreen(
              theme: theme,
              child: Scaffold(
                body: Builder(
                  builder: (context) {
                    final t = Theme.of(context);
                    return ConnectionPanel(
                      profile: const ConnectionProfileView(
                        loading: false,
                        summaryTitle: 'Office VPN',
                        summarySubtitle: 'vpn.example.com',
                        protocol: TunnelProtocol.l2tp,
                        canStartConnection: true,
                      ),
                      tunnel: const ConnectionTunnelView(
                        busy: false,
                        tunnelUp: true,
                        awaitingTunnel: false,
                        stopRequested: false,
                        statusLabel: 'Connected',
                      ),
                      probes: const ConnectionProbesView(
                        connectivityEnabled: true,
                        connectivityBadgeState: ProbeBadgeState.success,
                        connectivityBadgeLabel: '42 ms · IPv4',
                        ipCheckEnabled: true,
                        ipBadgeState: ProbeBadgeState.success,
                        ipv4Address: '203.0.113.10',
                        ipv6Address: '2001:db8::1',
                        ipv4Probed: true,
                        ipv6Probed: true,
                      ),
                      actions: ConnectionPanelActions(
                        onOpenProfilePicker: () {},
                        onPrimary: () {},
                        onUnavailablePrimaryTap: () {},
                        onConnectivityTap: () {},
                        onIpCheckTap: () {},
                        onCopyIp: (_) {},
                      ),
                      colorScheme: t.colorScheme,
                      textTheme: t.textTheme,
                    );
                  },
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();

          final connectSemantics = tester.getSemantics(
            find.byKey(const Key('vpn_connect')),
          );
          expect(connectSemantics.label, contains('Disconnect VPN'));
          expect(
            tester.getSize(find.byKey(const Key('vpn_status_badge'))).height,
            lessThan(40),
          );
          expect(find.byKey(const Key('network_check_card')), findsOneWidget);
          expect(
            find.byKey(const Key('connectivity_check_row')),
            findsOneWidget,
          );
          expect(find.byKey(const Key('ip_check_copy_button')), findsOneWidget);
          await _expectGuidelines(tester);
        }
      });
    });

    testWidgets(
      'ConnectionPanel passes guidelines at 2.0x scale and RTL with check card',
      (tester) async {
        await _withSemantics(tester, () async {
          var connectivityTapped = 0;
          var ipTapped = 0;
          String? copiedIp;
          await tester.pumpWidget(
            _wrapScreen(
              locale: const Locale('fa'),
              textScale: 2.0,
              disableAnimations: true,
              child: Scaffold(
                body: Builder(
                  builder: (context) {
                    final t = Theme.of(context);
                    return ConnectionPanel(
                      profile: const ConnectionProfileView(
                        loading: false,
                        summaryTitle: 'Office VPN',
                        summarySubtitle: 'vpn.example.com',
                        protocol: TunnelProtocol.l2tp,
                        canStartConnection: true,
                      ),
                      tunnel: const ConnectionTunnelView(
                        busy: false,
                        tunnelUp: true,
                        awaitingTunnel: false,
                        stopRequested: false,
                        statusLabel: 'Connected',
                      ),
                      probes: const ConnectionProbesView(
                        connectivityEnabled: true,
                        connectivityBadgeState: ProbeBadgeState.success,
                        connectivityBadgeLabel: '1582 ms · v4',
                        ipCheckEnabled: true,
                        ipBadgeState: ProbeBadgeState.success,
                        ipv4Address: '185.193.209.3',
                        ipv6Address: '2001:db8::42',
                        ipv4Probed: true,
                        ipv6Probed: true,
                      ),
                      actions: ConnectionPanelActions(
                        onOpenProfilePicker: () {},
                        onPrimary: () {},
                        onUnavailablePrimaryTap: () {},
                        onConnectivityTap: () => connectivityTapped++,
                        onIpCheckTap: () => ipTapped++,
                        onCopyIp: (ip) => copiedIp = ip,
                      ),
                      colorScheme: t.colorScheme,
                      textTheme: t.textTheme,
                    );
                  },
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(tester.takeException(), isNull);
          await _expectGuidelines(tester);

          await tester.ensureVisible(
            find.byKey(const Key('connectivity_check_row')),
          );
          await tester.tap(find.byKey(const Key('connectivity_check_row')));
          await tester.tap(find.byKey(const Key('ip_check_card')));
          await tester.tap(find.byKey(const Key('ip_check_copy_button')));
          expect(connectivityTapped, 1);
          expect(ipTapped, 1);
          expect(copiedIp, '185.193.209.3, 2001:db8::42');
        });
      },
    );

    testWidgets('ConnectionPanel missing-profile state has labeled target', (
      tester,
    ) async {
      await _withSemantics(tester, () async {
        await tester.pumpWidget(
          _wrapScreen(
            child: Scaffold(
              body: Builder(
                builder: (context) {
                  final t = Theme.of(context);
                  return ConnectionPanel(
                    profile: const ConnectionProfileView(
                      loading: false,
                      summaryTitle: 'No saved profile',
                      summarySubtitle: 'Create your first profile',
                      canStartConnection: false,
                    ),
                    tunnel: const ConnectionTunnelView(
                      busy: false,
                      tunnelUp: false,
                      awaitingTunnel: false,
                      stopRequested: false,
                      statusLabel: 'Select profile',
                    ),
                    probes: const ConnectionProbesView(
                      connectivityBadgeState: ProbeBadgeState.idle,
                      connectivityBadgeLabel: 'Tap to check',
                    ),
                    actions: ConnectionPanelActions(
                      onOpenProfilePicker: () {},
                      onPrimary: () {},
                      onUnavailablePrimaryTap: () {},
                      onConnectivityTap: () {},
                    ),
                    colorScheme: t.colorScheme,
                    textTheme: t.textTheme,
                  );
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final missingTargetSemantics = tester.getSemantics(
          find.byKey(const Key('vpn_connect_disabled_tap_target')),
        );
        expect(missingTargetSemantics.label, contains('Select profile'));
        await _expectGuidelines(tester);
      });
    });

    testWidgets(
      'ConnectionPanel waitingForNetwork shows dots and meets guidelines',
      (tester) async {
        await _withSemantics(tester, () async {
          for (final theme in [
            appTheme(Brightness.light),
            appTheme(Brightness.dark),
            appTheme(Brightness.light, highContrast: true),
            appTheme(Brightness.dark, highContrast: true),
          ]) {
            await tester.pumpWidget(
              _wrapScreen(
                theme: theme,
                textScale: 2.0,
                disableAnimations: true,
                child: Scaffold(
                  body: Builder(
                    builder: (context) {
                      final t = Theme.of(context);
                      return ConnectionPanel(
                        profile: const ConnectionProfileView(
                          loading: false,
                          summaryTitle: 'Office VPN',
                          summarySubtitle: 'vpn.example.com',
                          protocol: TunnelProtocol.l2tp,
                          canStartConnection: true,
                        ),
                        tunnel: const ConnectionTunnelView(
                          busy: false,
                          tunnelUp: false,
                          awaitingTunnel: true,
                          stopRequested: false,
                          recoveryPhase: TunnelRecoveryPhase.waitingForNetwork,
                          statusLabel: 'Waiting for network',
                        ),
                        actions: ConnectionPanelActions(
                          onOpenProfilePicker: () {},
                          onPrimary: () {},
                          onUnavailablePrimaryTap: () {},
                          onConnectivityTap: () {},
                        ),
                        colorScheme: t.colorScheme,
                        textTheme: t.textTheme,
                      );
                    },
                  ),
                ),
              ),
            );
            await tester.pumpAndSettle();

            expect(
              find.byKey(const ValueKey('vpn_waiting_dots')),
              findsOneWidget,
            );
            expect(find.byKey(const ValueKey('vpn_progress')), findsNothing);
            await _expectGuidelines(tester);
          }
        });
      },
    );

    testWidgets(
      'BatteryOptimizationPromptDialog meets guidelines across themes, RTL, and 2.0x scale',
      (tester) async {
        await _withSemantics(tester, () async {
          for (final config in [
            (theme: appTheme(Brightness.light), locale: const Locale('en')),
            (theme: appTheme(Brightness.dark), locale: const Locale('en')),
            (
              theme: appTheme(Brightness.light, highContrast: true),
              locale: const Locale('en'),
            ),
            (
              theme: appTheme(Brightness.dark, highContrast: true),
              locale: const Locale('fa'),
            ),
          ]) {
            await tester.pumpWidget(
              _wrapScreen(
                locale: config.locale,
                theme: config.theme,
                textScale: 2.0,
                disableAnimations: true,
                child: const Scaffold(body: BatteryOptimizationPromptDialog()),
              ),
            );
            await tester.pumpAndSettle();

            final confirmButton = find.byKey(
              const Key('battery_optimization_prompt_confirm_button'),
            );
            final dismissButton = find.byKey(
              const Key('battery_optimization_prompt_dismiss_button'),
            );
            expect(confirmButton, findsOneWidget);
            expect(dismissButton, findsOneWidget);
            expect(
              tester.getSize(confirmButton).height,
              greaterThanOrEqualTo(50),
            );
            expect(
              tester.getSize(dismissButton).height,
              greaterThanOrEqualTo(48),
            );
            expect(tester.takeException(), isNull);
            await _expectGuidelines(tester);
          }
        });
      },
    );

    testWidgets(
      'TunnelErrorDialog pill Close button meets guidelines across themes and 2.0x scale',
      (tester) async {
        await _withSemantics(tester, () async {
          for (final theme in [
            appTheme(Brightness.light),
            appTheme(Brightness.dark),
            appTheme(Brightness.light, highContrast: true),
            appTheme(Brightness.dark, highContrast: true),
          ]) {
            await tester.pumpWidget(
              _wrapScreen(
                theme: theme,
                textScale: 2.0,
                disableAnimations: true,
                child: const Scaffold(
                  body: TunnelErrorDialog(
                    failure: TunnelFailure(
                      namespace: 'engine',
                      code: '1',
                      detail: 'Negotiation timed out',
                    ),
                  ),
                ),
              ),
            );
            await tester.pumpAndSettle();

            expect(find.byIcon(Icons.ios_share_rounded), findsNothing);
            final closeButton = find.byKey(
              const Key('tunnel_error_close_button'),
            );
            expect(closeButton, findsOneWidget);
            expect(
              tester.getSize(closeButton).height,
              greaterThanOrEqualTo(50),
            );
            await _expectGuidelines(tester);
          }
        });
      },
    );

    testWidgets('OnboardingPage meets guidelines across steps and 2.0x scale', (
      tester,
    ) async {
      await _withSemantics(tester, () async {
        final bloc = OnboardingBloc(
          AppSettingsStore(secretsOverride: MemorySecretStore()),
          skipDisclosureSteps: false,
        )..add(const OnboardingStarted());
        addTearDown(bloc.close);

        await tester.pumpWidget(
          _wrapScreen(
            textScale: 2.0,
            disableAnimations: true,
            child: BlocProvider<OnboardingBloc>.value(
              value: bloc,
              child: const OnboardingPage(),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        await _expectGuidelines(tester);

        // Scroll to the continue button at 2.0x font scale and advance to step 3.
        await tester.ensureVisible(
          find.byKey(const Key('onboarding_continue_button')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('onboarding_continue_button')));
        await tester.pumpAndSettle();

        await tester.ensureVisible(
          find.byKey(const Key('onboarding_continue_button')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('onboarding_continue_button')));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);

        final stepSemantics = tester.getSemantics(
          find.byKey(const Key('onboarding_step_indicator')),
        );
        expect(stepSemantics.label, 'Step 3 of 3');
        await _expectGuidelines(tester);
      });
    });

    testWidgets('LogsPanel meets contrast and 48dp target guidelines', (
      tester,
    ) async {
      await _withSemantics(tester, () async {
        final controller = ScrollController();
        addTearDown(controller.dispose);

        final logs = [
          LogEntry(
            timestamp: DateTime(2026, 1, 1, 12, 0, 0),
            level: LogLevel.info,
            source: LogSource.dart,
            tag: 'vpn',
            message: 'Tunnel connected',
          ),
          LogEntry(
            timestamp: DateTime(2026, 1, 1, 12, 0, 1),
            level: LogLevel.warning,
            source: LogSource.native,
            tag: 'l2tp',
            message: 'Keepalive delayed',
          ),
          LogEntry(
            timestamp: DateTime(2026, 1, 1, 12, 0, 2),
            level: LogLevel.error,
            source: LogSource.native,
            tag: 'ppp',
            message: 'Authentication failed',
          ),
        ];

        for (final variant in [
          (theme: appTheme(Brightness.light), scale: 1.0),
          (theme: appTheme(Brightness.dark), scale: 1.0),
          (theme: appTheme(Brightness.light, highContrast: true), scale: 2.0),
          (theme: appTheme(Brightness.dark, highContrast: true), scale: 2.0),
        ]) {
          await tester.pumpWidget(
            _wrapScreen(
              theme: variant.theme,
              textScale: variant.scale,
              child: Scaffold(
                body: Builder(
                  builder: (context) {
                    final t = Theme.of(context);
                    return LogsPanel(
                      logs: logs,
                      scrollController: controller,
                      colorScheme: t.colorScheme,
                      textTheme: t.textTheme,
                      stickToBottom: false,
                      onJumpToLatest: () {},
                      wordWrap: true,
                      hasAnyLogs: true,
                      selectedLevel: LogDisplayLevel.info,
                      onLevelChanged: (_) {},
                    );
                  },
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          await _expectGuidelines(tester);
        }
      });
    });

    testWidgets('SettingsPanel meets guidelines including 2.0x text scaling', (
      tester,
    ) async {
      await _withSemantics(tester, () async {
        await tester.pumpWidget(
          _wrapScreen(
            textScale: 2.0,
            disableAnimations: true,
            child: Scaffold(
              body: Builder(
                builder: (context) {
                  final t = Theme.of(context);
                  return SettingsPanel(
                    general: const SettingsGeneralView(
                      selectedLocale: null,
                      themeMode: ThemeMode.system,
                      batteryOptimizationStatus: BatteryOptimizationStatus(
                        state: BatteryOptimizationState.restricted,
                      ),
                      batteryOptimizationBusy: false,
                    ),
                    connection: const SettingsConnectionView(
                      connectionMode: ConnectionMode.vpnTunnel,
                      splitTunnelSettings: SplitTunnelSettings(enabled: true),
                      proxySettings: ProxySettings(authEnabled: true),
                      connectivityCheckSettings: ConnectivityCheckSettings(
                        enabled: true,
                      ),
                      ipCheckSettings: IpCheckSettings(enabled: true),
                      routingLocked: false,
                    ),
                    about: const SettingsAboutView(
                      installedVersion: '1.0.0+1',
                      updateCheckConsentGranted: true,
                      appUpdateStatus: AppUpdateStatus.idle,
                    ),
                    actions: SettingsPanelActions(
                      onLocaleChanged: (_) {},
                      onThemeModeChanged: (_) {},
                      onConnectionModeChanged: (_) {},
                      onSplitTunnelSettingsChanged: (_) {},
                      onProxySettingsChanged: (_) {},
                      onAllowDirectLanChanged: (_) {},
                      onConnectivityCheckSettingsChanged: (_) {},
                      onIpCheckSettingsChanged: (_) {},
                      onRequestBatteryOptimization: () {},
                      onChooseApps: () {},
                      onOpenL2tpSecurityNotice: () {},
                      onRefreshVersionCheck: () {},
                      onOpenTelegram: () {},
                      onOpenGithub: () {},
                    ),
                    colorScheme: t.colorScheme,
                    textTheme: t.textTheme,
                  );
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        await _expectGuidelines(tester);

        await tester.tap(find.byKey(const Key('settings_tab_connection')));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        await _expectGuidelines(tester);
      });
    });

    testWidgets('AppSelectorPage meets guidelines at 2.0x scale', (
      tester,
    ) async {
      await _withSemantics(tester, () async {
        await tester.pumpWidget(
          _wrapScreen(
            textScale: 2.0,
            child: AppSelectorPage(
              title: 'Apps using VPN',
              description: 'Only the selected apps will use the VPN.',
              initialSelection: const {'com.example.browser'},
              loadApps: () async => const [
                CandidateApp(
                  packageName: 'com.example.browser',
                  label: 'Browser',
                ),
              ],
              loadIcon: (_) async => null,
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        await _expectGuidelines(tester);
      });
    });

    testWidgets('AppearancePickerSheet meets guidelines at 2.0x scale', (
      tester,
    ) async {
      await _withSemantics(tester, () async {
        await tester.pumpWidget(
          _wrapScreen(
            textScale: 2.0,
            disableAnimations: true,
            child: Scaffold(
              body: Builder(
                builder: (context) => Center(
                  child: FilledButton(
                    onPressed: () => showAppearancePickerSheet(
                      context,
                      selectedMode: ThemeMode.light,
                      onSelected: (_) {},
                    ),
                    child: const Text('Appearance'),
                  ),
                ),
              ),
            ),
          ),
        );
        await tester.tap(find.text('Appearance'));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        expect(find.byIcon(Icons.check_rounded), findsOneWidget);
        await _expectGuidelines(tester);
      });
    });

    testWidgets('LanguagePickerSheet meets guidelines at 2.0x scale', (
      tester,
    ) async {
      await _withSemantics(tester, () async {
        await tester.pumpWidget(
          _wrapScreen(
            textScale: 2.0,
            disableAnimations: true,
            child: Scaffold(
              body: Builder(
                builder: (context) => Center(
                  child: FilledButton(
                    onPressed: () => showLanguagePickerSheet(
                      context,
                      selectedLocale: const Locale('en'),
                      onSelected: (_) {},
                      showSearchOverride: true,
                    ),
                    child: const Text('Language'),
                  ),
                ),
              ),
            ),
          ),
        );
        await tester.tap(find.text('Language'));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('language_picker_search_field')),
          'en',
        );
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        await _expectGuidelines(tester);
      });
    });

    testWidgets(
      'ProfilePickerSheet list and multi-select header meet guidelines',
      (tester) async {
        await _withSemantics(tester, () async {
          final store = ProfileStore(secretsOverride: MemorySecretStore());
          await store.upsertProfile(
            const Profile(
              id: 'p1',
              displayName: 'Primary VPN',
              server: 'vpn.example.com',
              user: 'alice',
              favorite: true,
            ),
            password: 'pw',
            psk: 'psk',
          );
          final profilesBloc = ProfilesBloc(
            store,
            FakeProfileTransferBridge(),
            isRootDetected: () async => false,
          )..add(const ProfilesStarted());
          addTearDown(profilesBloc.close);

          await tester.pumpWidget(
            _wrapScreen(
              disableAnimations: true,
              child: Scaffold(
                body: BlocProvider<ProfilesBloc>.value(
                  value: profilesBloc,
                  child: ProfilePickerSheet(
                    profilesBloc: profilesBloc,
                    store: store,
                  ),
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(tester.takeException(), isNull);
          await _expectGuidelines(tester);

          // Multi-select header meets 48dp and hides '+' button.
          final gesture = await tester.startGesture(
            tester.getCenter(find.text('Primary VPN')),
          );
          await tester.pump(kLongPressTimeout);
          await gesture.up();
          await tester.pumpAndSettle();
          expect(find.byTooltip('Add profile'), findsNothing);
          expect(find.byKey(const Key('multi_select_more')), findsOneWidget);
          await _expectGuidelines(tester);
        });
      },
    );

    testWidgets('ProfileEditorSheet meets guidelines at 2.0x text scale', (
      tester,
    ) async {
      await _withSemantics(tester, () async {
        final store = ProfileStore(secretsOverride: MemorySecretStore());
        await store.upsertProfile(
          const Profile(
            id: 'p1',
            displayName: 'Primary VPN',
            server: 'vpn.example.com',
            user: 'alice',
          ),
          password: 'pw',
          psk: 'psk',
        );
        await tester.pumpWidget(
          _wrapScreen(
            textScale: 2.0,
            disableAnimations: true,
            child: Scaffold(
              body: ProfileEditorSheet(profileId: 'p1', store: store),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        await _expectGuidelines(tester);

        await tester.tap(find.byKey(const Key('protocol_dropdown')));
        await tester.pumpAndSettle();
        expect(find.byIcon(Icons.check_rounded), findsOneWidget);
        expect(tester.takeException(), isNull);
        await _expectGuidelines(tester);
      });
    });

    testWidgets(
      'ProfileEditorSheet certificate auth UI meets guidelines at 2.0x scale and RTL',
      (tester) async {
        await _withSemantics(tester, () async {
          final store = ProfileStore(secretsOverride: MemorySecretStore());
          await store.upsertProfile(
            const Profile(
              id: 'p-cert',
              displayName: 'Cert VPN',
              server: 'vpn.cert.example',
              user: 'alice',
              ipsecAuth: IpsecAuthMethod.certificate,
              verifyServerCert: true,
              clientCertSummary: 'alice • 2030-01-01',
              caCertSummary: 'Private Root CA • 2035-01-01',
            ),
            password: 'pw',
            psk: '',
            clientCert:
                '-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----',
            clientKey:
                '-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----',
            caCert:
                '-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----',
          );
          for (final config in [
            (locale: const Locale('en'), theme: appTheme(Brightness.light)),
            (locale: const Locale('fa'), theme: appTheme(Brightness.dark)),
            (
              locale: const Locale('en'),
              theme: appTheme(Brightness.dark, highContrast: true),
            ),
          ]) {
            await tester.pumpWidget(
              _wrapScreen(
                locale: config.locale,
                theme: config.theme,
                textScale: 2.0,
                disableAnimations: true,
                child: Scaffold(
                  body: ProfileEditorSheet(profileId: 'p-cert', store: store),
                ),
              ),
            );
            await tester.pumpAndSettle();
            await tester.tap(
              find.byKey(const Key('profile_editor_tab_security')),
            );
            await tester.pumpAndSettle();
            expect(tester.takeException(), isNull);
            final securityScrollable = find.descendant(
              of: find.byKey(const Key('profile_editor_tab_view')),
              matching: find.byWidgetPredicate(
                (w) => w is Scrollable && w.axisDirection == AxisDirection.down,
              ),
            );
            await tester.scrollUntilVisible(
              find.byKey(const Key('import_pkcs12_button')),
              200,
              scrollable: securityScrollable,
            );
            expect(
              find.byKey(const Key('import_pkcs12_button')),
              findsOneWidget,
            );
            expect(find.byKey(const Key('client_cert_card')), findsOneWidget);
            expect(find.byKey(const Key('ca_cert_card')), findsOneWidget);
            await tester.scrollUntilVisible(
              find.byKey(const Key('verify_server_cert_switch')),
              200,
              scrollable: securityScrollable,
            );
            expect(
              find.byKey(const Key('verify_server_cert_switch')),
              findsOneWidget,
            );
            await _expectGuidelines(tester);
          }
        });
      },
    );

    testWidgets(
      'SubscriptionEditorView and AppUpdateDialog meet guidelines at 2.0x text scale',
      (tester) async {
        await _withSemantics(tester, () async {
          await tester.pumpWidget(
            _wrapScreen(
              textScale: 2.0,
              disableAnimations: true,
              child: Scaffold(
                body: SubscriptionEditorView(
                  initialSubscription: const Subscription(
                    id: 's1',
                    name: 'Test Sub',
                    url: 'http://example.com/sub.txt',
                    autoUpdate: true,
                    updateIntervalMinutes: 30,
                    intervalUnit: SubscriptionIntervalUnit.minutes,
                  ),
                  submitting: false,
                  onClose: () {},
                  onSubmit:
                      ({
                        required name,
                        required url,
                        required autoUpdate,
                        required updateIntervalMinutes,
                        required intervalUnit,
                        required urlChanged,
                        required autoUpdateNewlyEnabled,
                      }) {},
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(tester.takeException(), isNull);
          await _expectGuidelines(tester);

          final settingsStore = AppSettingsStore(
            secretsOverride: MemorySecretStore(),
          );
          final appInfoBridge = FakeAppInfoBridge();
          final updateService = FakeAppUpdateService();
          final logStore = DiagnosticsLogStore(
            bridgeOverride: FakeDiagnosticsBridge(),
          );
          addTearDown(() {
            appInfoBridge.dispose();
            updateService.dispose();
            logStore.dispose();
          });
          final appUpdateBloc = AppUpdateBloc(
            settingsStore: settingsStore,
            appInfoBridge: appInfoBridge,
            updateService: updateService,
            logStore: logStore,
          );
          addTearDown(appUpdateBloc.close);
          await tester.pumpWidget(
            _wrapScreen(
              textScale: 2.0,
              child: BlocProvider<AppUpdateBloc>.value(
                value: appUpdateBloc,
                child: const Scaffold(body: AppUpdateDialog()),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(tester.takeException(), isNull);
          await _expectGuidelines(tester);
        });
      },
    );

    testWidgets(
      'Home NavigationBar meets guidelines across themes, RTL, and 2.0x scale',
      (tester) async {
        await _withSemantics(tester, () async {
          for (final config in [
            (theme: appTheme(Brightness.light), locale: const Locale('en')),
            (theme: appTheme(Brightness.dark), locale: const Locale('en')),
            (
              theme: appTheme(Brightness.light, highContrast: true),
              locale: const Locale('en'),
            ),
            (
              theme: appTheme(Brightness.dark, highContrast: true),
              locale: const Locale('fa'),
            ),
          ]) {
            var selectedIndex = 0;
            await tester.pumpWidget(
              _wrapScreen(
                locale: config.locale,
                theme: config.theme,
                textScale: 2.0,
                disableAnimations: true,
                child: StatefulBuilder(
                  builder: (context, setState) {
                    final t = AppL10n.of(context);
                    final navBarScale = MediaQuery.textScalerOf(
                      context,
                    ).scale(1.0).clamp(1.0, 1.3);
                    final navBarHeight = (80 * navBarScale).roundToDouble();
                    return Scaffold(
                      body: const SizedBox.expand(),
                      bottomNavigationBar: NavigationBar(
                        selectedIndex: selectedIndex,
                        onDestinationSelected: (index) =>
                            setState(() => selectedIndex = index),
                        height: navBarHeight,
                        animationDuration: Duration.zero,
                        destinations: [
                          NavigationDestination(
                            icon: const Icon(Icons.vpn_key_outlined),
                            selectedIcon: const Icon(Icons.vpn_key),
                            label: t.vpn,
                            tooltip: '',
                          ),
                          NavigationDestination(
                            icon: const Icon(Icons.article_outlined),
                            selectedIcon: const Icon(Icons.article),
                            label: t.logs,
                            tooltip: '',
                          ),
                          NavigationDestination(
                            icon: const Icon(Icons.settings_outlined),
                            selectedIcon: const Icon(Icons.settings),
                            label: t.settings,
                            tooltip: '',
                          ),
                        ],
                      ),
                    );
                  },
                ),
              ),
            );
            await tester.pumpAndSettle();
            expect(tester.takeException(), isNull);
            await _expectGuidelines(tester);

            await tester.longPress(find.byIcon(Icons.article_outlined));
            await tester.pump();
            final logsLabel = AppL10n.of(
              tester.element(find.byType(NavigationBar)),
            ).logs;
            expect(find.text(logsLabel), findsOneWidget);
            expect(
              find.byWidgetPredicate(
                (w) => w is Tooltip && (w.message?.isNotEmpty ?? false),
              ),
              findsNothing,
            );

            await tester.tap(find.byIcon(Icons.settings_outlined));
            await tester.pumpAndSettle();
            expect(tester.takeException(), isNull);
            await _expectGuidelines(tester);
          }
        });
      },
    );

    testWidgets(
      'compact 360dp confirmation dialog and scaled Logs actions fit without overflow at 2.0x text scale',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(360, 640));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await _withSemantics(tester, () async {
          await tester.pumpWidget(
            _wrapScreen(
              locale: const Locale('fa'),
              textScale: 2.0,
              disableAnimations: true,
              child: Builder(
                builder: (context) {
                  final t = AppL10n.of(context);
                  return Scaffold(
                    appBar: AppBar(
                      title: Text(t.logs),
                      actions: [
                        PopupMenuButton<String>(
                          tooltip: MaterialLocalizations.of(
                            context,
                          ).moreButtonTooltip,
                          itemBuilder: (ctx) => [
                            PopupMenuItem(
                              value: 'wrap',
                              child: Text(t.wordWrapOn),
                            ),
                            PopupMenuItem(
                              value: 'share',
                              child: Text(t.shareDebugLogs),
                            ),
                          ],
                          icon: const Icon(Icons.more_vert),
                        ),
                      ],
                    ),
                    body: AlertDialog(
                      scrollable: true,
                      title: Text(t.includeNativeCrashDumpTitle),
                      content: Text(t.includeNativeCrashDumpBody),
                      actions: [
                        TextButton(onPressed: () {}, child: Text(t.noLabel)),
                        FilledButton(onPressed: () {}, child: Text(t.yesLabel)),
                      ],
                    ),
                  );
                },
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(tester.takeException(), isNull);
          await _expectGuidelines(tester);
        });
      },
    );
  });
}
