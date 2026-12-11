import 'dart:async';

import 'package:get_it/get_it.dart';

import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/network/dual_stack_http_probe.dart';
import 'package:tunnel_forge/core/platform/app_info_bridge.dart';
import 'package:tunnel_forge/core/platform/app_update_bridge.dart';
import 'package:tunnel_forge/core/storage/app_settings_store.dart';
import 'package:tunnel_forge/features/app_theme/presentation/bloc/app_theme_bloc.dart';
import 'package:tunnel_forge/features/app_update/data/app_update_service.dart';
import 'package:tunnel_forge/features/app_update/presentation/bloc/app_update_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/logs_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/network_probe_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/settings_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/tunnel_bloc.dart';
import 'package:tunnel_forge/features/onboarding/presentation/bloc/onboarding_bloc.dart';
import 'package:tunnel_forge/features/profiles/data/certificate_parser.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/data/profile_transfer_bridge.dart';
import 'package:tunnel_forge/features/profiles/presentation/bloc/profiles_bloc.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_bridge.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_http_client.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_store.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_sync_service.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_client.dart';

GetIt createAppLocator({
  DiagnosticsLogStore? logStore,
  ProfileStore? profileStore,
  AppSettingsStore? settingsStore,
  SubscriptionStore? subscriptionStore,
  AppInfoBridge? appInfoBridge,
  AppUpdateBridge? appUpdateBridge,
  AppUpdateService? appUpdateService,
  NetworkProbe? networkProbe,
  VpnClient? vpnClient,
  CertificateParser? certificateParser,
  ProfileTransferBridge? profileTransferBridge,
  SubscriptionBridge? subscriptionBridge,
  SubscriptionHttpClient? subscriptionHttpClient,
  bool? skipOnboardingDisclosure,
}) {
  final locator = GetIt.asNewInstance();

  locator.registerSingleton<DiagnosticsLogStore>(
    logStore ?? DiagnosticsLogStore(),
    dispose: (store) => store.dispose(),
  );
  locator.registerLazySingleton<AppInfoBridge>(
    () => appInfoBridge ?? AppInfoBridge(listenForHostUpdates: true),
    dispose: (bridge) => bridge.dispose(),
  );
  locator.registerLazySingleton<ProfileStore>(
    () =>
        profileStore ??
        ProfileStore(
          onLog: (level, message) => locator<DiagnosticsLogStore>().logDart(
            level,
            'ProfileStore',
            message,
          ),
        ),
  );
  locator.registerLazySingleton<AppSettingsStore>(
    () =>
        settingsStore ??
        AppSettingsStore(
          prefsOverride: locator<ProfileStore>().prefsOverride,
          secretsOverride: locator<ProfileStore>().secrets,
          appInfoBridge: locator<AppInfoBridge>(),
        ),
  );
  locator.registerLazySingleton<SubscriptionStore>(
    () =>
        subscriptionStore ??
        SubscriptionStore(
          profileStore: locator<ProfileStore>(),
          onLog: (level, message) => locator<DiagnosticsLogStore>().logDart(
            level,
            'SubscriptionStore',
            message,
          ),
        ),
  );
  locator.registerLazySingleton<NetworkProbe>(
    () => networkProbe ?? DualStackHttpProbe(),
  );
  locator.registerLazySingleton<CertificateParser>(
    () => certificateParser ?? const MethodChannelCertificateParser(),
  );
  locator.registerLazySingleton<AppUpdateBridge>(
    () => appUpdateBridge ?? AppUpdateBridge(),
    dispose: (bridge) => bridge.dispose(),
  );
  locator.registerLazySingleton<AppUpdateService>(
    () =>
        appUpdateService ??
        AppUpdateService(bridge: locator<AppUpdateBridge>()),
    dispose: (service) => service.dispose(),
  );
  locator.registerLazySingleton<VpnClient>(
    () => vpnClient ?? VpnClient(),
    dispose: (client) => client.dispose(),
  );
  locator.registerLazySingleton<ProfileTransferBridge>(
    () => profileTransferBridge ?? ProfileTransferBridge(),
    dispose: (bridge) => bridge.dispose(),
  );
  locator.registerLazySingleton<SubscriptionBridge>(
    () => subscriptionBridge ?? SubscriptionBridge(),
    dispose: (bridge) => bridge.dispose(),
  );
  locator.registerLazySingleton<SubscriptionHttpClient>(
    () => subscriptionHttpClient ?? DartSubscriptionHttpClient(),
  );
  locator.registerLazySingleton<SubscriptionSyncService>(
    () => SubscriptionSyncService(
      subscriptionStore: locator<SubscriptionStore>(),
      settingsStore: locator<AppSettingsStore>(),
      bridge: locator<SubscriptionBridge>(),
      httpClient: locator<SubscriptionHttpClient>(),
      onLog: (level, message) => locator<DiagnosticsLogStore>().logDart(
        level,
        'subscriptions',
        message,
      ),
    ),
  );

  locator.registerFactory<AppThemeBloc>(
    () => AppThemeBloc(
      locator<AppSettingsStore>(),
      logStore: locator<DiagnosticsLogStore>(),
    ),
  );
  locator.registerFactory<OnboardingBloc>(
    () => OnboardingBloc(
      locator<AppSettingsStore>(),
      skipDisclosureSteps: skipOnboardingDisclosure,
      logStore: locator<DiagnosticsLogStore>(),
    ),
  );
  locator.registerFactory<ProfilesBloc>(
    () => ProfilesBloc(
      locator<ProfileStore>(),
      locator<ProfileTransferBridge>(),
      subscriptionStore: locator<SubscriptionStore>(),
      subscriptionSyncService: locator<SubscriptionSyncService>(),
      subscriptionBridge: locator<SubscriptionBridge>(),
      logStore: locator<DiagnosticsLogStore>(),
    ),
  );
  locator.registerFactory<SettingsBloc>(
    () => SettingsBloc(
      locator<AppSettingsStore>(),
      locator<AppInfoBridge>(),
      locator<DiagnosticsLogStore>(),
    ),
  );
  locator.registerFactory<AppUpdateBloc>(
    () => AppUpdateBloc(
      settingsStore: locator<AppSettingsStore>(),
      appInfoBridge: locator<AppInfoBridge>(),
      updateService: locator<AppUpdateService>(),
      logStore: locator<DiagnosticsLogStore>(),
    ),
  );
  locator.registerFactory<LogsBloc>(
    () => LogsBloc(
      locator<DiagnosticsLogStore>(),
      locator<AppSettingsStore>(),
      locator<VpnClient>(),
    ),
  );
  locator.registerFactory<TunnelBloc>(
    () => TunnelBloc(locator<VpnClient>(), locator<DiagnosticsLogStore>()),
  );
  locator.registerFactory<NetworkProbeBloc>(
    () => NetworkProbeBloc(
      locator<NetworkProbe>(),
      locator<DiagnosticsLogStore>(),
    ),
  );

  return locator;
}

void disposeLocator(GetIt locator) {
  unawaited(locator.reset(dispose: true));
}
