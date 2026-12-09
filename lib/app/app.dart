import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:get_it/get_it.dart';
import 'package:material_ui/material_ui.dart';

import 'package:tunnel_forge/app/theme/app_theme.dart';
import 'package:tunnel_forge/core/logging/diagnostics_bridge.dart';
import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/network/dual_stack_http_probe.dart';
import 'package:tunnel_forge/core/platform/app_info_bridge.dart';
import 'package:tunnel_forge/core/platform/app_update_bridge.dart';
import 'package:tunnel_forge/core/storage/app_settings_store.dart';
import 'package:tunnel_forge/features/app_theme/presentation/bloc/app_theme_bloc.dart';
import 'package:tunnel_forge/features/app_update/data/app_update_service.dart';
import 'package:tunnel_forge/features/home/domain/log_redaction.dart';
import 'package:tunnel_forge/features/home/presentation/pages/home_page.dart';
import 'package:tunnel_forge/features/onboarding/presentation/bloc/onboarding_bloc.dart';
import 'package:tunnel_forge/features/onboarding/presentation/pages/onboarding_page.dart';
import 'package:tunnel_forge/features/profiles/data/certificate_parser.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/data/profile_transfer_bridge.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_bridge.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_http_client.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_store.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_client.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';
import 'di/injection.dart';

class TunnelForgeApp extends StatefulWidget {
  const TunnelForgeApp({
    super.key,
    this.logStore,
    this.profileStore,
    this.settingsStore,
    this.subscriptionStore,
    this.appInfoBridge,
    this.appUpdateBridge,
    this.appUpdateService,
    this.networkProbe,
    this.vpnClient,
    this.certificateParser,
    this.profileTransferBridge,
    this.subscriptionBridge,
    this.subscriptionHttpClient,
    this.skipOnboardingDisclosure,
  });

  final DiagnosticsLogStore? logStore;
  final ProfileStore? profileStore;
  final AppSettingsStore? settingsStore;
  final SubscriptionStore? subscriptionStore;
  final AppInfoBridge? appInfoBridge;
  final AppUpdateBridge? appUpdateBridge;
  final AppUpdateService? appUpdateService;
  final NetworkProbe? networkProbe;
  final VpnClient? vpnClient;
  final CertificateParser? certificateParser;
  final ProfileTransferBridge? profileTransferBridge;
  final SubscriptionBridge? subscriptionBridge;
  final SubscriptionHttpClient? subscriptionHttpClient;
  final bool? skipOnboardingDisclosure;

  @override
  State<TunnelForgeApp> createState() => _TunnelForgeAppState();
}

class _TunnelForgeAppState extends State<TunnelForgeApp>
    with WidgetsBindingObserver {
  late final GetIt _locator;
  late final AppLanguageController _languageController;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _locator = createAppLocator(
      logStore: widget.logStore,
      profileStore: widget.profileStore,
      settingsStore: widget.settingsStore,
      subscriptionStore: widget.subscriptionStore,
      appInfoBridge: widget.appInfoBridge,
      appUpdateBridge: widget.appUpdateBridge,
      appUpdateService: widget.appUpdateService,
      networkProbe: widget.networkProbe,
      vpnClient: widget.vpnClient,
      certificateParser: widget.certificateParser,
      profileTransferBridge: widget.profileTransferBridge,
      subscriptionBridge: widget.subscriptionBridge,
      subscriptionHttpClient: widget.subscriptionHttpClient,
      skipOnboardingDisclosure: widget.skipOnboardingDisclosure,
    );
    _languageController = AppLanguageController(
      onLocaleLoaded: (loaded) {
        if (!mounted) return;
        unawaited(
          _locator<AppInfoBridge>().setAppLocale(
            loaded == null ? null : AppLanguageController.localeTag(loaded),
          ),
        );
      },
      onLocaleChanged: (previous, next) {
        final prevTag = previous == null
            ? 'system'
            : AppLanguageController.localeTag(previous);
        final nextTag = next == null
            ? 'system'
            : AppLanguageController.localeTag(next);
        _locator<DiagnosticsLogStore>().logDart(
          LogLevel.debug,
          'language',
          'Language changed previous=$prevTag to=$nextTag',
        );
        unawaited(
          _locator<AppInfoBridge>().setAppLocale(
            next == null ? null : AppLanguageController.localeTag(next),
          ),
        );
      },
    );
  }

  @override
  void didChangeLocales(List<Locale>? locales) {
    _languageController.handleSystemLocalesChanged();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    disposeLocator(_locator);
    _languageController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AppLanguageScope(
      controller: _languageController,
      child: BlocProvider<AppThemeBloc>(
        create: (_) => _locator<AppThemeBloc>()..add(const AppThemeStarted()),
        child: BlocBuilder<AppThemeBloc, AppThemeState>(
          builder: (context, state) {
            return AnimatedBuilder(
              animation: _languageController,
              builder: (context, _) {
                return MaterialApp(
                  title: 'TunnelForge',
                  locale: _languageController.locale,
                  supportedLocales: AppLocalizations.supportedLocales,
                  localizationsDelegates: AppL10n.localizationsDelegates,
                  localeListResolutionCallback: (locales, supported) {
                    final resolved = AppLanguageController.resolveLocale(
                      _languageController.locale,
                      locales ?? const <Locale>[],
                    );
                    AppL10n.syncLocale(resolved);
                    return resolved;
                  },
                  theme: appTheme(Brightness.light),
                  darkTheme: appTheme(Brightness.dark),
                  highContrastTheme: appTheme(
                    Brightness.light,
                    highContrast: true,
                  ),
                  highContrastDarkTheme: appTheme(
                    Brightness.dark,
                    highContrast: true,
                  ),
                  themeMode: state.themeMode,
                  home: BlocProvider<OnboardingBloc>(
                    create: (_) =>
                        _locator<OnboardingBloc>()
                          ..add(const OnboardingStarted()),
                    child: _AppBootstrap(locator: _locator),
                  ),
                );
              },
            );
          },
        ),
      ),
    );
  }
}

class _AppBootstrap extends StatelessWidget {
  const _AppBootstrap({required this.locator});

  final GetIt locator;

  @override
  Widget build(BuildContext context) {
    final disableAnimations = MediaQuery.disableAnimationsOf(context);
    return BlocBuilder<OnboardingBloc, OnboardingState>(
      builder: (context, state) {
        return AnimatedSwitcher(
          duration: disableAnimations
              ? Duration.zero
              : const Duration(milliseconds: 360),
          switchInCurve: Curves.easeOutCubic,
          switchOutCurve: Curves.easeInCubic,
          child: switch (state.status) {
            OnboardingFlowStatus.accepted => VpnHomePage(
              key: const ValueKey<String>('vpn_home'),
              locator: locator,
            ),
            _ => KeyedSubtree(
              key: ValueKey<String>('onboarding_${state.status.name}'),
              child: state.status == OnboardingFlowStatus.loading
                  ? const _AppLoadingView()
                  : const OnboardingPage(),
            ),
          },
        );
      },
    );
  }
}

class _AppLoadingView extends StatelessWidget {
  const _AppLoadingView();

  @override
  Widget build(BuildContext context) {
    final colorScheme = Theme.of(context).colorScheme;
    return Scaffold(
      body: DecoratedBox(
        decoration: BoxDecoration(
          gradient: LinearGradient(
            begin: Alignment.topLeft,
            end: Alignment.bottomRight,
            colors: [
              colorScheme.surface,
              colorScheme.surfaceContainerLow,
              colorScheme.surface,
            ],
          ),
        ),
        child: Center(
          child: Semantics(
            label: AppL10n.of(context).loading,
            child: const CircularProgressIndicator(),
          ),
        ),
      ),
    );
  }
}

void _appendGlobalError(String tag, Object error, StackTrace? stack) {
  final message = stack == null ? '$error' : '$error\n$stack';
  unawaited(
    DiagnosticsBridge.instance
        .appendLogs(<Map<String, Object?>>[
          <String, Object?>{
            DiagnosticsContract.argTs: DateTime.now().millisecondsSinceEpoch,
            DiagnosticsContract.argLevel: 'error',
            DiagnosticsContract.argSource: 'dart',
            DiagnosticsContract.argTag: tag,
            DiagnosticsContract.argMessage: redactLogMessage(message),
          },
        ])
        .catchError((_) {}),
  );
}

void installGlobalErrorHooks() {
  FlutterError.onError = (FlutterErrorDetails details) {
    if (!kReleaseMode) {
      FlutterError.presentError(details);
    }
    debugPrint(
      'FlutterError: ${redactLogMessage(details.exceptionAsString())}',
    );
    if (details.stack != null) {
      debugPrint(redactLogMessage('${details.stack}'));
    }
    _appendGlobalError(
      'FlutterError',
      details.exceptionAsString(),
      details.stack,
    );
  };

  PlatformDispatcher.instance.onError = (Object error, StackTrace stack) {
    debugPrint('PlatformDispatcher.onError: ${redactLogMessage('$error')}');
    debugPrint(redactLogMessage('$stack'));
    _appendGlobalError('PlatformDispatcher', error, stack);
    return true;
  };
}
