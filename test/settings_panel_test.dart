import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/features/home/domain/home_models.dart';
import 'package:tunnel_forge/features/home/domain/home_repositories.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/settings_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/widgets/app_update_dialog.dart';
import 'package:tunnel_forge/features/home/presentation/widgets/settings_panel.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_contract.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

void main() {
  Finder settingsScrollView() => find.byWidgetPredicate(
    (widget) =>
        widget is Scrollable && widget.axisDirection == AxisDirection.down,
  );

  Future<void> openTab(WidgetTester tester, Key tabKey) async {
    await tester.tap(find.byKey(tabKey));
    await tester.pumpAndSettle();
  }

  Widget buildPanel({
    required ProxySettings proxySettings,
    ConnectivityCheckSettings connectivityCheckSettings =
        const ConnectivityCheckSettings(),
    Locale locale = const Locale('en'),
    bool disableAnimations = false,
    bool updaterEnabled = true,
    bool autoUpdateCheckEnabled = false,
    bool updateCheckConsentGranted = true,
    ValueChanged<ProxySettings>? onProxySettingsChanged,
    ValueChanged<ConnectivityCheckSettings>? onConnectivityCheckSettingsChanged,
    ProxyPortAvailabilityChecker? onCheckProxyPortAvailable,
    VoidCallback? onRefreshVersionCheck,
    void Function(bool enabled, {bool grantConsent})? onAutoUpdateCheckChanged,
  }) {
    final theme = ThemeData.light();
    return MaterialApp(
      locale: locale,
      supportedLocales: AppLocalizations.supportedLocales,
      localizationsDelegates: AppL10n.localizationsDelegates,
      builder: (context, child) {
        final media = MediaQuery.of(context);
        return MediaQuery(
          data: media.copyWith(disableAnimations: disableAnimations),
          child: child!,
        );
      },
      home: Scaffold(
        body: SettingsPanel(
          selectedLocale: locale,
          onLocaleChanged: (_) {},
          themeMode: ThemeMode.light,
          onThemeModeChanged: (_) {},
          connectionMode: ConnectionMode.proxyOnly,
          splitTunnelSettings: const SplitTunnelSettings(),
          proxySettings: proxySettings,
          connectivityCheckSettings: connectivityCheckSettings,
          batteryOptimizationStatus: const BatteryOptimizationStatus(
            state: BatteryOptimizationState.restricted,
          ),
          batteryOptimizationBusy: false,
          onConnectionModeChanged: (_) {},
          onSplitTunnelSettingsChanged: (_) {},
          onProxySettingsChanged: onProxySettingsChanged ?? (_) {},
          onCheckProxyPortAvailable: onCheckProxyPortAvailable,
          onConnectivityCheckSettingsChanged:
              onConnectivityCheckSettingsChanged ?? (_) {},
          onRequestBatteryOptimization: () {},
          onChooseApps: () {},
          installedVersion: '0.3.0+11',
          updaterEnabled: updaterEnabled,
          autoUpdateCheckEnabled: autoUpdateCheckEnabled,
          onAutoUpdateCheckChanged: onAutoUpdateCheckChanged,
          updateCheckConsentGranted: updateCheckConsentGranted,
          appUpdateStatus: AppUpdateStatus.idle,
          onRefreshVersionCheck: onRefreshVersionCheck ?? () {},
          onOpenTelegram: () {},
          onOpenGithub: () {},
          routingLocked: false,
          colorScheme: theme.colorScheme,
          textTheme: theme.textTheme,
        ),
      ),
    );
  }

  testWidgets('invalid and reserved proxy ports show error and clear on fix', (
    tester,
  ) async {
    ProxySettings? changed;

    await tester.pumpWidget(
      buildPanel(
        proxySettings: const ProxySettings(),
        onProxySettingsChanged: (value) {
          changed = value;
        },
      ),
    );
    await openTab(tester, const Key('settings_tab_connection'));

    final httpField = find.byKey(const Key('proxy_http_port_field'));
    await tester.enterText(httpField, '80');
    await tester.pump();

    const privilegedMessage =
        'Ports 1–1023 are reserved by Android and require system privileges. Use 1024–65535.';
    expect(find.text(privilegedMessage), findsOneWidget);
    expect(changed, isNull);

    await tester.enterText(httpField, '1723');
    await tester.pump();
    expect(
      find.text('Port 1723 is reserved on Android (PPTP) and cannot be used.'),
      findsOneWidget,
    );
    expect(changed, isNull);

    await tester.enterText(httpField, '5353');
    await tester.pump();
    expect(
      find.text('Port 5353 is reserved on Android (mDNS) and cannot be used.'),
      findsOneWidget,
    );
    expect(changed, isNull);

    await tester.enterText(httpField, '5555');
    await tester.pump();
    expect(
      find.text(
        'Port 5555 is reserved on Android (ADB over TCP) and cannot be used.',
      ),
      findsOneWidget,
    );
    expect(changed, isNull);

    await tester.enterText(httpField, '');
    await tester.pump();
    expect(
      find.text('Enter a port number between 1024 and 65535.'),
      findsOneWidget,
    );
    expect(changed, isNull);

    await tester.enterText(httpField, '18080');
    await tester.pump();
    expect(find.text(privilegedMessage), findsNothing);
    expect(
      find.text('Enter a port number between 1024 and 65535.'),
      findsNothing,
    );
    expect(changed?.httpPort, 18080);
  });

  testWidgets('duplicate HTTP and SOCKS5 ports show error on both fields', (
    tester,
  ) async {
    ProxySettings? changed;

    await tester.pumpWidget(
      buildPanel(
        proxySettings: const ProxySettings(),
        onProxySettingsChanged: (value) {
          changed = value;
        },
      ),
    );
    await openTab(tester, const Key('settings_tab_connection'));

    await tester.enterText(
      find.byKey(const Key('proxy_http_port_field')),
      '1080',
    );
    await tester.pump();

    expect(
      find.text('HTTP and SOCKS5 ports must be different before connecting.'),
      findsNWidgets(2),
    );
    expect(changed, isNull);

    await tester.enterText(
      find.byKey(const Key('proxy_socks_port_field')),
      '8080',
    );
    await tester.pump();

    expect(
      find.text('HTTP and SOCKS5 ports must be different before connecting.'),
      findsNothing,
    );
    expect(changed?.httpPort, 1080);
    expect(changed?.socksPort, 8080);
  });

  testWidgets(
    'free port checker flags busy ports after typing and clears when free',
    (tester) async {
      ProxySettings? changed;
      final checkedPorts = <int>[];

      await tester.pumpWidget(
        buildPanel(
          proxySettings: const ProxySettings(),
          onProxySettingsChanged: (value) {
            changed = value;
          },
          onCheckProxyPortAvailable: (port, {required allowLan}) async {
            checkedPorts.add(port);
            return port != 19090;
          },
        ),
      );
      await openTab(tester, const Key('settings_tab_connection'));

      final httpField = find.byKey(const Key('proxy_http_port_field'));
      await tester.enterText(httpField, '19090');
      await tester.pump(const Duration(milliseconds: 200));
      expect(checkedPorts, isEmpty);

      await tester.pump(const Duration(milliseconds: 350));
      await tester.pump();
      expect(checkedPorts, [19090]);
      expect(
        find.text('Port 19090 is currently in use by another app or service.'),
        findsOneWidget,
      );
      expect(changed, isNull);

      await tester.enterText(httpField, '19091');
      await tester.pump();
      expect(
        find.text('Port 19090 is currently in use by another app or service.'),
        findsNothing,
      );
      await tester.pump(const Duration(milliseconds: 550));
      await tester.pump();
      expect(checkedPorts, [19090, 19091]);
      expect(changed?.httpPort, 19091);
    },
  );

  testWidgets('free port checker runs immediately when field loses focus', (
    tester,
  ) async {
    ProxySettings? changed;
    final checkedPorts = <int>[];

    await tester.pumpWidget(
      buildPanel(
        proxySettings: const ProxySettings(),
        onProxySettingsChanged: (value) {
          changed = value;
        },
        onCheckProxyPortAvailable: (port, {required allowLan}) async {
          checkedPorts.add(port);
          return true;
        },
      ),
    );
    await openTab(tester, const Key('settings_tab_connection'));

    await tester.enterText(
      find.byKey(const Key('proxy_http_port_field')),
      '18081',
    );
    await tester.pump();
    expect(checkedPorts, isEmpty);

    await tester.drag(settingsScrollView(), const Offset(0, -240));
    await tester.pump();
    await tester.tap(find.byKey(const Key('proxy_socks_port_field')));
    await tester.pump();
    expect(checkedPorts, [18081]);
    expect(changed?.httpPort, 18081);
  });

  testWidgets('free port checker recovers when check throws or times out', (
    tester,
  ) async {
    ProxySettings? changed;
    var throwOnCheck = true;

    await tester.pumpWidget(
      buildPanel(
        proxySettings: const ProxySettings(),
        onProxySettingsChanged: (value) {
          changed = value;
        },
        onCheckProxyPortAvailable: (port, {required allowLan}) async {
          if (throwOnCheck) {
            throw StateError('boom');
          }
          return Completer<bool?>().future;
        },
      ),
    );
    await openTab(tester, const Key('settings_tab_connection'));

    final httpField = find.byKey(const Key('proxy_http_port_field'));
    await tester.enterText(httpField, '18082');
    await tester.pump(const Duration(milliseconds: 550));
    await tester.pump();

    expect(find.byType(CircularProgressIndicator), findsNothing);
    expect(changed?.httpPort, 18082);

    throwOnCheck = false;
    await tester.enterText(httpField, '18083');
    await tester.pump(const Duration(milliseconds: 550));
    await tester.pump();
    expect(find.byType(CircularProgressIndicator), findsOneWidget);

    await tester.pump(const Duration(seconds: 3));
    await tester.pump();
    expect(find.byType(CircularProgressIndicator), findsNothing);
    expect(changed?.httpPort, 18083);
  });

  testWidgets('update check asks for consent before refreshing', (
    tester,
  ) async {
    var refreshCount = 0;
    await tester.pumpWidget(
      buildPanel(
        proxySettings: const ProxySettings(),
        updateCheckConsentGranted: false,
        onRefreshVersionCheck: () {
          refreshCount += 1;
        },
      ),
    );
    await openTab(tester, const Key('settings_tab_about'));

    await tester.scrollUntilVisible(
      find.byKey(const Key('settings_update_check_button')),
      250,
      scrollable: settingsScrollView(),
    );
    await tester.ensureVisible(
      find.byKey(const Key('settings_update_check_button')),
    );
    await tester.pump();
    await tester.tap(find.byKey(const Key('settings_update_check_button')));
    await tester.pumpAndSettle();

    expect(refreshCount, 0);
    expect(find.text('Check GitHub releases?'), findsOneWidget);

    await tester.tap(find.text('Check releases'));
    await tester.pumpAndSettle();

    expect(refreshCount, 1);
  });

  testWidgets(
    'connectivity URL and timeout validate live and commit only on blur, Done, or dispose',
    (tester) async {
      final emitted = <ConnectivityCheckSettings>[];
      var current = const ConnectivityCheckSettings();
      var unmounting = false;

      await tester.pumpWidget(
        StatefulBuilder(
          builder: (context, setState) {
            return buildPanel(
              proxySettings: const ProxySettings(),
              connectivityCheckSettings: current,
              onConnectivityCheckSettingsChanged: (next) {
                emitted.add(next);
                current = next;
                if (!unmounting) setState(() {});
              },
            );
          },
        ),
      );
      await openTab(tester, const Key('settings_tab_connection'));

      final timeoutField = find.byKey(const Key('connectivity_timeout_field'));
      final urlField = find.byKey(const Key('connectivity_url_field'));
      await tester.scrollUntilVisible(
        timeoutField,
        250,
        scrollable: settingsScrollView(),
      );
      await tester.ensureVisible(timeoutField);
      await tester.pump();

      // Simulate backspacing "5000" down to "" then entering "0":
      // intermediate valid keystrokes ("500", "50", "5") must not commit.
      for (final step in const ['500', '50', '5', '', '0']) {
        await tester.enterText(timeoutField, step);
        await tester.pump();
        expect(emitted, isEmpty);
      }
      expect(find.text('Enter a timeout greater than 0 ms'), findsOneWidget);

      // Pressing Done or tapping away while invalid keeps 5000 active.
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.pump();
      expect(emitted, isEmpty);

      // Valid timeout commits on Done without committing during typing.
      await tester.enterText(timeoutField, '3200');
      await tester.pump();
      expect(emitted, isEmpty);
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.pump();
      expect(emitted, hasLength(1));
      expect(emitted.last.timeoutMs, 3200);

      // Valid URL commits on blur (moving focus to timeout field).
      await tester.ensureVisible(urlField);
      await tester.pump();
      await tester.enterText(urlField, 'https://example.com/health');
      await tester.pump();
      expect(emitted, hasLength(1));
      await tester.ensureVisible(timeoutField);
      await tester.pump();
      await tester.tap(timeoutField);
      await tester.pump();
      expect(emitted, hasLength(2));
      expect(emitted.last.url, 'https://example.com/health');
      expect(emitted.last.timeoutMs, 3200);

      // Valid timeout edit commits on tab leave (dispose).
      await tester.enterText(timeoutField, '4500');
      await tester.pump();
      expect(emitted, hasLength(2));
      unmounting = true;
      await tester.pumpWidget(const SizedBox.shrink());
      expect(emitted, hasLength(3));
      expect(emitted.last.timeoutMs, 4500);
    },
  );

  testWidgets(
    'defaults to General tab, renders flat options without group cards, and switches tabs by tap, TabBar slide, or content swipe',
    (tester) async {
      await tester.pumpWidget(buildPanel(proxySettings: const ProxySettings()));

      // Default tab is General; options from other tabs are not shown.
      expect(find.byType(Card), findsNothing);
      expect(find.byKey(const Key('settings_language_tile')), findsOneWidget);
      expect(find.byKey(const Key('proxy_http_port_field')), findsNothing);
      expect(
        find.byKey(const Key('settings_update_check_button')),
        findsNothing,
      );

      // Swiping horizontally on the content area switches General -> Connection -> About.
      await tester.fling(
        find.byKey(const Key('settings_tab_view')),
        const Offset(-300, 0),
        1000,
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('proxy_http_port_field')), findsOneWidget);
      expect(find.byKey(const Key('settings_language_tile')), findsNothing);

      await tester.fling(
        find.byKey(const Key('connection_mode_selector')),
        const Offset(-300, 0),
        1000,
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('settings_about_telegram_tile')),
        findsOneWidget,
      );
      expect(find.byKey(const Key('proxy_http_port_field')), findsNothing);

      // Swiping right returns to Connection, and tapping General switches back.
      await tester.fling(
        find.byKey(const Key('settings_tab_view')),
        const Offset(300, 0),
        1000,
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('proxy_http_port_field')), findsOneWidget);

      await openTab(tester, const Key('settings_tab_general'));
      expect(find.byKey(const Key('settings_language_tile')), findsOneWidget);
    },
  );

  testWidgets(
    'holding and sliding across top TabBar reveals intermediate tabs in real time and lands cleanly on release',
    (tester) async {
      await tester.pumpWidget(buildPanel(proxySettings: const ProxySettings()));

      final generalTab = find.byKey(const Key('settings_tab_general'));
      final connectionTab = find.byKey(const Key('settings_tab_connection'));
      final aboutTab = find.byKey(const Key('settings_tab_about'));
      final tabBar = tester.widget<TabBar>(
        find.byKey(const Key('settings_tab_bar')),
      );
      final controller = tabBar.controller!;

      final generalCenter = tester.getCenter(generalTab);
      final connectionCenter = tester.getCenter(connectionTab);
      final aboutCenter = tester.getCenter(aboutTab);

      final gesture = await tester.startGesture(generalCenter);
      await tester.pump();

      // Halfway between General and Connection: both pages visible in real time.
      final midGeneralConnection = Offset.lerp(
        generalCenter,
        connectionCenter,
        0.5,
      )!;
      await gesture.moveTo(midGeneralConnection);
      await tester.pump();
      expect(find.byKey(const Key('settings_language_tile')), findsOneWidget);
      expect(find.byKey(const Key('proxy_http_port_field')), findsOneWidget);
      expect(controller.animation!.value, closeTo(0.5, 0.05));

      // Slide onto Connection, then continue to About without lifting.
      await gesture.moveTo(connectionCenter);
      await tester.pump();
      expect(controller.animation!.value, closeTo(1.0, 0.05));

      final midConnectionAbout = Offset.lerp(
        connectionCenter,
        aboutCenter,
        0.5,
      )!;
      await gesture.moveTo(midConnectionAbout);
      await tester.pump();
      expect(find.byKey(const Key('proxy_http_port_field')), findsOneWidget);
      expect(
        find.byKey(const Key('settings_about_telegram_tile')),
        findsOneWidget,
      );
      expect(controller.animation!.value, closeTo(1.5, 0.05));

      await gesture.moveTo(aboutCenter);
      await tester.pump();
      await gesture.up();
      await tester.pumpAndSettle();

      expect(controller.index, 2);
      expect(controller.offset, 0.0);
      expect(
        find.byKey(const Key('settings_about_telegram_tile')),
        findsOneWidget,
      );
      expect(find.byKey(const Key('proxy_http_port_field')), findsNothing);

      // Slide back from About to General in one continuous drag.
      final backGesture = await tester.startGesture(aboutCenter);
      await tester.pump();
      await backGesture.moveTo(connectionCenter);
      await tester.pump();
      expect(find.byKey(const Key('proxy_http_port_field')), findsOneWidget);
      await backGesture.moveTo(generalCenter);
      await tester.pump();
      await backGesture.up();
      await tester.pumpAndSettle();

      expect(controller.index, 0);
      expect(controller.offset, 0.0);
      expect(find.byKey(const Key('settings_language_tile')), findsOneWidget);
    },
  );

  testWidgets(
    'TabBar slide supports starting on an unselected tab and snaps back cleanly on same-tab release',
    (tester) async {
      await tester.pumpWidget(buildPanel(proxySettings: const ProxySettings()));

      final generalCenter = tester.getCenter(
        find.byKey(const Key('settings_tab_general')),
      );
      final connectionCenter = tester.getCenter(
        find.byKey(const Key('settings_tab_connection')),
      );
      final aboutCenter = tester.getCenter(
        find.byKey(const Key('settings_tab_about')),
      );
      final controller = tester
          .widget<TabBar>(find.byKey(const Key('settings_tab_bar')))
          .controller!;

      // While on General, start dragging on About and slide left to Connection.
      final dragFromUnselected = await tester.startGesture(aboutCenter);
      await tester.pump();
      await dragFromUnselected.moveTo(connectionCenter);
      await tester.pump();
      await dragFromUnselected.up();
      await tester.pumpAndSettle();

      expect(controller.index, 1);
      expect(controller.offset, 0.0);
      expect(find.byKey(const Key('proxy_http_port_field')), findsOneWidget);

      // Drag partially toward General (not past midpoint), then release over Connection.
      final partialDrag = await tester.startGesture(connectionCenter);
      await tester.pump();
      await partialDrag.moveTo(
        Offset.lerp(connectionCenter, generalCenter, 0.3)!,
      );
      await tester.pump();
      expect(controller.offset, closeTo(-0.3, 0.05));
      await partialDrag.up();
      await tester.pumpAndSettle();

      expect(controller.index, 1);
      expect(controller.offset, 0.0);
      expect(find.byKey(const Key('proxy_http_port_field')), findsOneWidget);
    },
  );

  testWidgets(
    'TabBar slide respects RTL directionality and reduced-motion jump',
    (tester) async {
      await tester.pumpWidget(
        buildPanel(
          proxySettings: const ProxySettings(),
          locale: const Locale('fa'),
          disableAnimations: true,
        ),
      );

      final generalCenter = tester.getCenter(
        find.byKey(const Key('settings_tab_general')),
      );
      final aboutCenter = tester.getCenter(
        find.byKey(const Key('settings_tab_about')),
      );
      // In RTL, General sits on the right and About sits on the left.
      expect(generalCenter.dx, greaterThan(aboutCenter.dx));

      final controller = tester
          .widget<TabBar>(find.byKey(const Key('settings_tab_bar')))
          .controller!;

      final gesture = await tester.startGesture(generalCenter);
      await tester.pump();
      await gesture.moveTo(Offset.lerp(generalCenter, aboutCenter, 0.92)!);
      await tester.pump();
      await gesture.up();
      await tester.pump();

      expect(controller.index, 2);
      expect(controller.offset, 0.0);
      expect(
        find.byKey(const Key('settings_about_telegram_tile')),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'text field focus and horizontal drags suppress tab swiping while tab tap unfocuses and commits',
    (tester) async {
      final emitted = <ConnectivityCheckSettings>[];
      var current = const ConnectivityCheckSettings();

      await tester.pumpWidget(
        StatefulBuilder(
          builder: (context, setState) {
            return buildPanel(
              proxySettings: const ProxySettings(),
              connectivityCheckSettings: current,
              onConnectivityCheckSettingsChanged: (next) {
                emitted.add(next);
                current = next;
                setState(() {});
              },
            );
          },
        ),
      );
      await openTab(tester, const Key('settings_tab_connection'));

      final urlField = find.byKey(const Key('connectivity_url_field'));
      await tester.scrollUntilVisible(
        urlField,
        250,
        scrollable: settingsScrollView(),
      );
      await tester.ensureVisible(urlField);
      await tester.pump();

      // Horizontal drag starting on unfocused text field must not switch tabs.
      await tester.fling(urlField, const Offset(-300, 0), 1000);
      await tester.pumpAndSettle();
      expect(urlField, findsOneWidget);

      // Focusing and editing text suppresses content-area tab swipes.
      await tester.tap(urlField);
      await tester.pump();
      await tester.enterText(urlField, 'https://example.com/probe');
      await tester.pump();

      await tester.fling(
        find.byKey(const Key('settings_tab_view')),
        const Offset(-300, 0),
        1000,
      );
      await tester.pumpAndSettle();
      expect(urlField, findsOneWidget);
      expect(emitted, isEmpty);

      // Tapping a top tab button switches tabs and commits valid pending edits.
      await openTab(tester, const Key('settings_tab_about'));
      expect(
        find.byKey(const Key('settings_about_telegram_tile')),
        findsOneWidget,
      );
      expect(emitted, hasLength(1));
      expect(emitted.last.url, 'https://example.com/probe');

      // Sliding on the top TabBar while a text field is focused also unfocuses and commits.
      await openTab(tester, const Key('settings_tab_connection'));
      await tester.tap(urlField);
      await tester.pump();
      await tester.enterText(urlField, 'https://example.com/slide');
      await tester.pump();

      final connectionCenter = tester.getCenter(
        find.byKey(const Key('settings_tab_connection')),
      );
      final aboutCenter = tester.getCenter(
        find.byKey(const Key('settings_tab_about')),
      );
      final gesture = await tester.startGesture(connectionCenter);
      await tester.pump();
      await gesture.moveTo(aboutCenter);
      await tester.pump();
      await gesture.up();
      await tester.pumpAndSettle();

      expect(
        find.byKey(const Key('settings_about_telegram_tile')),
        findsOneWidget,
      );
      expect(emitted, hasLength(2));
      expect(emitted.last.url, 'https://example.com/slide');
    },
  );

  testWidgets(
    'scrolled Connection tab keeps vertical scroll position and zero field horizontal offset when swiping back from About',
    (tester) async {
      await tester.pumpWidget(buildPanel(proxySettings: const ProxySettings()));
      await openTab(tester, const Key('settings_tab_connection'));

      final urlField = find.byKey(const Key('connectivity_url_field'));
      await tester.scrollUntilVisible(
        urlField,
        250,
        scrollable: settingsScrollView(),
      );
      await tester.ensureVisible(urlField);
      await tester.pumpAndSettle();

      final listScrollable = tester.state<ScrollableState>(
        settingsScrollView(),
      );
      final scrolledPixels = listScrollable.position.pixels;
      expect(scrolledPixels, greaterThan(0));

      await openTab(tester, const Key('settings_tab_about'));

      await tester.fling(
        find.byKey(const Key('settings_tab_view')),
        const Offset(300, 0),
        1000,
      );
      await tester.pumpAndSettle();

      expect(urlField, findsOneWidget);
      expect(
        tester.state<ScrollableState>(settingsScrollView()).position.pixels,
        scrolledPixels,
      );
      final editableScrollable = tester.state<ScrollableState>(
        find.descendant(of: urlField, matching: find.byType(Scrollable)),
      );
      expect(editableScrollable.position.pixels, 0.0);
    },
  );

  testWidgets(
    'auto update checker sits below connection haptics, gates on consent, and hides when disabled for F-Droid',
    (tester) async {
      bool? enabledResult;
      bool? consentResult;
      await tester.pumpWidget(
        buildPanel(
          proxySettings: const ProxySettings(),
          updateCheckConsentGranted: false,
          autoUpdateCheckEnabled: false,
          onAutoUpdateCheckChanged: (enabled, {grantConsent = false}) {
            enabledResult = enabled;
            consentResult = grantConsent;
          },
        ),
      );

      final hapticsFinder = find.byKey(const Key('connection_haptics_switch'));
      final autoUpdateFinder = find.byKey(
        const Key('auto_update_check_switch'),
      );
      expect(hapticsFinder, findsOneWidget);
      expect(autoUpdateFinder, findsOneWidget);
      expect(
        tester.getTopLeft(autoUpdateFinder).dy,
        greaterThan(tester.getTopLeft(hapticsFinder).dy),
      );

      await tester.tap(autoUpdateFinder);
      await tester.pumpAndSettle();
      expect(find.text('Check GitHub releases?'), findsOneWidget);
      expect(enabledResult, isNull);

      await tester.tap(find.text('Check releases'));
      await tester.pumpAndSettle();
      expect(enabledResult, isTrue);
      expect(consentResult, isTrue);

      await tester.pumpWidget(
        buildPanel(proxySettings: const ProxySettings(), updaterEnabled: false),
      );
      expect(find.byKey(const Key('auto_update_check_switch')), findsNothing);
      await openTab(tester, const Key('settings_tab_about'));
      expect(
        find.byKey(const Key('settings_update_check_button')),
        findsNothing,
      );
    },
  );

  testWidgets(
    'AppUpdateDialog is un-dismissible and transitions Download -> progress -> Install',
    (tester) async {
      final controller = StreamController<AppUpdateDownloadEvent>.broadcast();
      addTearDown(controller.close);

      final bloc = SettingsBloc(
        _PanelFakeSettingsRepo()..updateCheckConsentGranted = true,
        _PanelFakeVersionRepo(),
        _PanelFakeUpdateRepo(controller.stream),
        _PanelFakeLogsRepo(),
        _PanelFakeTunnelRepo(),
      );
      addTearDown(bloc.close);

      bloc.add(const SettingsStarted());
      await tester.pump();
      bloc.add(const SettingsVersionCheckRequested());
      await tester.pump();

      await tester.pumpWidget(
        MaterialApp(
          home: Builder(
            builder: (context) => Scaffold(
              body: TextButton(
                onPressed: () =>
                    AppUpdateDialog.show(context, settingsBloc: bloc),
                child: const Text('Open'),
              ),
            ),
          ),
        ),
      );

      await tester.tap(find.text('Open'));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('app_update_dialog')), findsOneWidget);
      expect(find.text('Download'), findsOneWidget);
      expect(find.text('Ignore'), findsOneWidget);

      // Tapping background scrim has no effect.
      await tester.tapAt(const Offset(5, 5));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('app_update_dialog')), findsOneWidget);

      await tester.tap(find.byKey(const Key('app_update_primary_button')));
      await tester.pump();
      expect(find.byKey(const Key('app_update_progress_bar')), findsOneWidget);
      expect(find.text('Cancel'), findsOneWidget);

      controller.add(
        const AppUpdateDownloadEvent(
          phase: AppUpdateDownloadEventPhase.downloading,
          bytesReceived: 500,
          totalBytes: 1000,
          fileName: 'tunnel-forge-v1.1.0-android-arm64-v8a.apk',
        ),
      );
      await tester.pump();
      expect(find.textContaining('50%'), findsOneWidget);

      controller.add(
        const AppUpdateDownloadEvent(
          phase: AppUpdateDownloadEventPhase.verified,
          bytesReceived: 1000,
          totalBytes: 1000,
          fileName: 'tunnel-forge-v1.1.0-android-arm64-v8a.apk',
        ),
      );
      await tester.pump();
      expect(find.text('Install'), findsOneWidget);
      expect(find.text('Ignore'), findsOneWidget);
    },
  );
}

class _PanelFakeSettingsRepo implements SettingsRepository {
  bool updateCheckConsentGranted = false;

  @override
  Future<ConnectionMode> loadConnectionMode() async => ConnectionMode.vpnTunnel;

  @override
  Future<ProxySettings> loadProxySettings() async => const ProxySettings();

  @override
  Future<SplitTunnelSettings> loadSplitTunnelSettings() async =>
      const SplitTunnelSettings();

  @override
  Future<ConnectivityCheckSettings> loadConnectivityCheckSettings() async =>
      const ConnectivityCheckSettings();

  @override
  Future<IpCheckSettings> loadIpCheckSettings() async =>
      const IpCheckSettings();

  @override
  Future<bool> loadConnectionHapticsEnabled() async => true;

  @override
  Future<LogDisplayLevel> loadLogDisplayLevel() async => LogDisplayLevel.info;

  @override
  Future<bool> loadBatteryOptimizationConnectPromptShown() async => false;

  @override
  Future<bool> loadUpdateCheckConsentGranted() async =>
      updateCheckConsentGranted;

  @override
  Future<bool> loadAutoUpdateCheckEnabled() async => false;

  @override
  Future<void> saveConnectionMode(ConnectionMode mode) async {}

  @override
  Future<void> saveProxySettings(ProxySettings settings) async {}

  @override
  Future<void> saveSplitTunnelSettings(SplitTunnelSettings settings) async {}

  @override
  Future<void> saveConnectivityCheckSettings(
    ConnectivityCheckSettings settings,
  ) async {}

  @override
  Future<void> saveIpCheckSettings(IpCheckSettings settings) async {}

  @override
  Future<void> saveConnectionHapticsEnabled(bool enabled) async {}

  @override
  Future<void> saveLogDisplayLevel(LogDisplayLevel level) async {}

  @override
  Future<void> saveBatteryOptimizationConnectPromptShown(bool shown) async {}

  @override
  Future<void> saveUpdateCheckConsentGranted(bool granted) async {
    updateCheckConsentGranted = granted;
  }

  @override
  Future<void> saveAutoUpdateCheckEnabled(bool enabled) async {}
}

class _PanelFakeVersionRepo implements AppVersionRepository {
  @override
  Future<AppVersionInfo> loadInstalledVersion() async => const AppVersionInfo(
    displayVersion: '1.0.0+316',
    semanticVersion: SemanticVersion(major: 1, minor: 0, patch: 0),
  );
}

class _PanelFakeUpdateRepo extends AppUpdateRepository {
  _PanelFakeUpdateRepo(this._stream);

  final Stream<AppUpdateDownloadEvent> _stream;

  @override
  Stream<AppUpdateDownloadEvent> get downloadEvents => _stream;

  @override
  Future<AppReleaseInfo> fetchLatestRelease() async => AppReleaseInfo(
    version: const SemanticVersion(major: 1, minor: 1, patch: 0),
    htmlUrl:
        'https://github.com/evokelektrique/tunnel-forge/releases/tag/v1.1.0',
    publishedAt: DateTime.utc(2026, 6, 1),
    prerelease: false,
    assets: const [
      AppReleaseAsset(
        name: 'tunnel-forge-v1.1.0-android-arm64-v8a.apk',
        downloadUrl:
            'https://github.com/evokelektrique/tunnel-forge/releases/download/v1.1.0/tunnel-forge-v1.1.0-android-arm64-v8a.apk',
        sizeBytes: 1000,
        sha256Digest:
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      ),
    ],
  );
}

class _PanelFakeLogsRepo implements LogsRepository {
  @override
  List<LogEntry> get entries => const [];

  @override
  Stream<List<LogEntry>> get entriesStream => const Stream.empty();

  @override
  void append(LogEntry entry) {}

  @override
  void clear() {}

  @override
  Future<void> loadPersisted() async {}
}

class _PanelFakeTunnelRepo implements TunnelRepository {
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
  Future<TunnelRuntimeState> getRuntimeState() async =>
      const TunnelRuntimeState(
        state: VpnTunnelState.stopped,
        connectionMode: ConnectionMode.vpnTunnel,
        detail: '',
        attemptId: '',
      );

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
  Future<void> setLogLevel(LogDisplayLevel level) async {}

  @override
  Future<BatteryOptimizationStatus> getBatteryOptimizationStatus() async =>
      const BatteryOptimizationStatus(state: BatteryOptimizationState.allowed);

  @override
  Future<BatteryOptimizationRequestResult>
  requestIgnoreBatteryOptimizations() async =>
      const BatteryOptimizationRequestResult(
        outcome: BatteryOptimizationRequestOutcome.alreadyAllowed,
      );

  @override
  Future<BatteryOptimizationRequestResult>
  openBatteryOptimizationSettings() async =>
      const BatteryOptimizationRequestResult(
        outcome: BatteryOptimizationRequestOutcome.settingsOpened,
      );

  @override
  Future<BatteryOptimizationRequestResult>
  openManufacturerBackgroundSettings() async =>
      const BatteryOptimizationRequestResult(
        outcome: BatteryOptimizationRequestOutcome.settingsOpened,
      );

  @override
  Future<List<CandidateApp>> listVpnCandidateApps() async => const [];

  @override
  Future<Uint8List?> getAppIcon(String packageName) async => null;

  @override
  Future<bool?> checkProxyPortAvailable(
    int port, {
    required bool allowLanConnections,
  }) async => true;

  @override
  void dispose() {}
}
