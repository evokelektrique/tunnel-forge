import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:get_it/get_it.dart';
import 'package:material_ui/material_ui.dart';

import 'package:tunnel_forge/core/logging/diagnostics_bridge.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/network/connectivity_checker.dart';
import 'package:tunnel_forge/core/network/ip_checker.dart';
import 'package:tunnel_forge/core/platform/app_info_bridge.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/data/profile_transfer_bridge.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_bridge.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_http_client.dart';
import 'package:tunnel_forge/app/theme/app_theme.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_client.dart';
import 'package:tunnel_forge/features/home/domain/home_repositories.dart';
import 'package:tunnel_forge/features/home/domain/log_redaction.dart';
import 'package:tunnel_forge/features/app_theme/presentation/bloc/app_theme_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/pages/home_page.dart';
import 'package:tunnel_forge/features/onboarding/domain/onboarding_repository.dart';
import 'package:tunnel_forge/features/onboarding/presentation/bloc/onboarding_bloc.dart';
import 'package:tunnel_forge/features/onboarding/presentation/pages/onboarding_page.dart';
import 'di/injection.dart';

class TunnelForgeApp extends StatefulWidget {
  const TunnelForgeApp({
    super.key,
    this.profileStore,
    this.connectivityChecker,
    this.ipChecker,
    this.vpnClient,
    this.profileTransferBridge,
    this.subscriptionBridge,
    this.subscriptionHttpClient,
    this.appVersionRepository,
    this.appUpdateRepository,
    this.onboardingRepository,
    this.skipOnboardingDisclosure,
  });

  final ProfileStore? profileStore;
  final ConnectivityChecker? connectivityChecker;
  final IpChecker? ipChecker;
  final VpnClient? vpnClient;
  final ProfileTransferBridge? profileTransferBridge;
  final SubscriptionBridge? subscriptionBridge;
  final SubscriptionHttpClient? subscriptionHttpClient;
  final AppVersionRepository? appVersionRepository;
  final AppUpdateRepository? appUpdateRepository;
  final OnboardingRepository? onboardingRepository;
  final bool? skipOnboardingDisclosure;

  @override
  State<TunnelForgeApp> createState() => _TunnelForgeAppState();
}

class _TunnelForgeAppState extends State<TunnelForgeApp>
    with WidgetsBindingObserver {
  late final GetIt _locator;
  late final AppLanguageController _languageController;
  final AppInfoBridge _appInfoBridge = AppInfoBridge();

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _languageController = AppLanguageController(
      onLocaleLoaded: (loaded) {
        unawaited(
          _appInfoBridge.setAppLocale(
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
        _locator<LogsRepository>().logDart(
          LogLevel.debug,
          'language',
          'Language changed previous=$prevTag to=$nextTag',
        );
        unawaited(
          _appInfoBridge.setAppLocale(
            next == null ? null : AppLanguageController.localeTag(next),
          ),
        );
      },
    );
    _locator = createAppLocator(
      profileStore: widget.profileStore,
      connectivityChecker: widget.connectivityChecker,
      ipChecker: widget.ipChecker,
      vpnClient: widget.vpnClient,
      profileTransferBridge: widget.profileTransferBridge,
      subscriptionBridge: widget.subscriptionBridge,
      subscriptionHttpClient: widget.subscriptionHttpClient,
      appVersionRepository: widget.appVersionRepository,
      appUpdateRepository: widget.appUpdateRepository,
      onboardingRepository: widget.onboardingRepository,
      skipOnboardingDisclosure: widget.skipOnboardingDisclosure,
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
    FlutterError.presentError(details);
    debugPrint('FlutterError: ${details.exceptionAsString()}');
    if (details.stack != null) {
      debugPrintStack(stackTrace: details.stack);
    }
    _appendGlobalError(
      'FlutterError',
      details.exceptionAsString(),
      details.stack,
    );
  };

  PlatformDispatcher.instance.onError = (Object error, StackTrace stack) {
    debugPrint('PlatformDispatcher.onError: $error');
    debugPrintStack(stackTrace: stack);
    _appendGlobalError('PlatformDispatcher', error, stack);
    return true;
  };
}
