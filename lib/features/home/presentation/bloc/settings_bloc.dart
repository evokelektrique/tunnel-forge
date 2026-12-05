import 'dart:async';

import 'package:bloc/bloc.dart';
import 'package:equatable/equatable.dart';
import 'package:flutter/foundation.dart';

import 'package:tunnel_forge/core/platform/app_update_bridge.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import '../../domain/home_models.dart';
import '../../../home/domain/home_repositories.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

sealed class SettingsEvent extends Equatable {
  const SettingsEvent();

  @override
  List<Object?> get props => const [];
}

final class SettingsStarted extends SettingsEvent {
  const SettingsStarted();
}

final class SettingsConnectionModeChanged extends SettingsEvent {
  const SettingsConnectionModeChanged(this.mode);

  final ConnectionMode mode;

  @override
  List<Object?> get props => [mode];
}

final class SettingsSplitTunnelSettingsChanged extends SettingsEvent {
  const SettingsSplitTunnelSettingsChanged(this.settings);

  final SplitTunnelSettings settings;

  @override
  List<Object?> get props => [settings];
}

final class SettingsVersionCheckRequested extends SettingsEvent {
  const SettingsVersionCheckRequested({this.automatic = false});

  final bool automatic;

  @override
  List<Object?> get props => [automatic];
}

final class SettingsVersionCheckConsentGranted extends SettingsEvent {
  const SettingsVersionCheckConsentGranted();
}

final class SettingsAutoUpdateCheckChanged extends SettingsEvent {
  const SettingsAutoUpdateCheckChanged(
    this.enabled, {
    this.grantConsent = false,
  });

  final bool enabled;
  final bool grantConsent;

  @override
  List<Object?> get props => [enabled, grantConsent];
}

final class SettingsUpdateDownloadRequested extends SettingsEvent {
  const SettingsUpdateDownloadRequested();
}

final class SettingsUpdateDownloadCancelled extends SettingsEvent {
  const SettingsUpdateDownloadCancelled();
}

final class SettingsUpdateIgnored extends SettingsEvent {
  const SettingsUpdateIgnored();
}

final class SettingsUpdateInstallRequested extends SettingsEvent {
  const SettingsUpdateInstallRequested();
}

final class SettingsDebugUpdateTestRequested extends SettingsEvent {
  const SettingsDebugUpdateTestRequested({this.automatic = false});

  final bool automatic;

  @override
  List<Object?> get props => [automatic];
}

final class _SettingsUpdateDownloadEventReceived extends SettingsEvent {
  const _SettingsUpdateDownloadEventReceived(this.event);

  final AppUpdateDownloadEvent event;

  @override
  List<Object?> get props => [event];
}

final class SettingsBatteryOptimizationRefreshRequested extends SettingsEvent {
  const SettingsBatteryOptimizationRefreshRequested();
}

final class SettingsBatteryOptimizationStatusChanged extends SettingsEvent {
  const SettingsBatteryOptimizationStatusChanged(this.status);

  final BatteryOptimizationStatus status;

  @override
  List<Object?> get props => [status];
}

final class SettingsBatteryOptimizationRequestPressed extends SettingsEvent {
  const SettingsBatteryOptimizationRequestPressed();
}

final class SettingsBatteryOptimizationVpnConnectAttempted
    extends SettingsEvent {
  const SettingsBatteryOptimizationVpnConnectAttempted();
}

final class SettingsBatteryOptimizationSettingsPressed extends SettingsEvent {
  const SettingsBatteryOptimizationSettingsPressed();
}

final class SettingsManufacturerBackgroundSettingsPressed
    extends SettingsEvent {
  const SettingsManufacturerBackgroundSettingsPressed();
}

final class SettingsProxySettingsChanged extends SettingsEvent {
  const SettingsProxySettingsChanged(this.settings);

  final ProxySettings settings;

  @override
  List<Object?> get props => [settings];
}

final class SettingsConnectivityCheckSettingsChanged extends SettingsEvent {
  const SettingsConnectivityCheckSettingsChanged(this.settings);

  final ConnectivityCheckSettings settings;

  @override
  List<Object?> get props => [settings];
}

final class SettingsIpCheckSettingsChanged extends SettingsEvent {
  const SettingsIpCheckSettingsChanged(this.settings);

  final IpCheckSettings settings;

  @override
  List<Object?> get props => [settings];
}

final class SettingsConnectionHapticsChanged extends SettingsEvent {
  const SettingsConnectionHapticsChanged(this.enabled);

  final bool enabled;

  @override
  List<Object?> get props => [enabled];
}

const bool _kDefaultUpdaterEnabled =
    !AppUpdateBridge.compileTimeUpdaterDisabled;

class SettingsState extends Equatable {
  const SettingsState({
    this.loading = true,
    this.installedVersionLoaded = false,
    this.connectionMode = ConnectionMode.vpnTunnel,
    this.splitTunnelSettings = const SplitTunnelSettings(),
    this.proxySettings = const ProxySettings(),
    this.connectivityCheckSettings = const ConnectivityCheckSettings(),
    this.ipCheckSettings = const IpCheckSettings(),
    this.connectionHapticsEnabled = true,
    this.connectivityUrlError,
    this.ipCheckUrlError,
    this.installedVersion,
    this.installedVersionError,
    this.installedSemanticVersion,
    this.updaterEnabled = _kDefaultUpdaterEnabled,
    this.autoUpdateCheckEnabled = false,
    this.updateCheckConsentGranted = false,
    this.appUpdateStatus = AppUpdateStatus.idle,
    this.latestReleaseVersion,
    this.latestReleaseUrl,
    this.updateErrorMessage,
    this.updateErrorKind,
    this.updateErrorStatusCode,
    this.updatePromptId = 0,
    this.updateDownloadState = const AppUpdateDownloadState(),
    this.batteryOptimizationStatus = const BatteryOptimizationStatus.unknown(),
    this.batteryOptimizationBusy = false,
    this.message,
  });

  final bool loading;
  final bool installedVersionLoaded;
  final ConnectionMode connectionMode;
  final SplitTunnelSettings splitTunnelSettings;
  final ProxySettings proxySettings;
  final ConnectivityCheckSettings connectivityCheckSettings;
  final IpCheckSettings ipCheckSettings;
  final bool connectionHapticsEnabled;
  final String? connectivityUrlError;
  final String? ipCheckUrlError;
  final String? installedVersion;
  final String? installedVersionError;
  final SemanticVersion? installedSemanticVersion;
  final bool updaterEnabled;
  final bool autoUpdateCheckEnabled;
  final bool updateCheckConsentGranted;
  final AppUpdateStatus appUpdateStatus;
  final String? latestReleaseVersion;
  final String? latestReleaseUrl;
  final String? updateErrorMessage;
  final AppUpdateErrorKind? updateErrorKind;
  final int? updateErrorStatusCode;
  final int updatePromptId;
  final AppUpdateDownloadState updateDownloadState;
  final BatteryOptimizationStatus batteryOptimizationStatus;
  final bool batteryOptimizationBusy;
  final HomeMessage? message;

  SettingsState copyWith({
    bool? loading,
    bool? installedVersionLoaded,
    ConnectionMode? connectionMode,
    SplitTunnelSettings? splitTunnelSettings,
    ProxySettings? proxySettings,
    ConnectivityCheckSettings? connectivityCheckSettings,
    IpCheckSettings? ipCheckSettings,
    bool? connectionHapticsEnabled,
    String? connectivityUrlError,
    bool clearConnectivityUrlError = false,
    String? ipCheckUrlError,
    bool clearIpCheckUrlError = false,
    String? installedVersion,
    String? installedVersionError,
    bool clearInstalledVersionError = false,
    SemanticVersion? installedSemanticVersion,
    bool preserveInstalledSemanticVersion = true,
    bool? updaterEnabled,
    bool? autoUpdateCheckEnabled,
    bool? updateCheckConsentGranted,
    AppUpdateStatus? appUpdateStatus,
    String? latestReleaseVersion,
    String? latestReleaseUrl,
    String? updateErrorMessage,
    AppUpdateErrorKind? updateErrorKind,
    int? updateErrorStatusCode,
    bool clearUpdateErrorMessage = false,
    int? updatePromptId,
    AppUpdateDownloadState? updateDownloadState,
    BatteryOptimizationStatus? batteryOptimizationStatus,
    bool? batteryOptimizationBusy,
    HomeMessage? message,
    bool clearMessage = false,
  }) {
    return SettingsState(
      loading: loading ?? this.loading,
      installedVersionLoaded:
          installedVersionLoaded ?? this.installedVersionLoaded,
      connectionMode: connectionMode ?? this.connectionMode,
      splitTunnelSettings: splitTunnelSettings ?? this.splitTunnelSettings,
      proxySettings: proxySettings ?? this.proxySettings,
      connectivityCheckSettings:
          connectivityCheckSettings ?? this.connectivityCheckSettings,
      ipCheckSettings: ipCheckSettings ?? this.ipCheckSettings,
      connectionHapticsEnabled:
          connectionHapticsEnabled ?? this.connectionHapticsEnabled,
      connectivityUrlError: clearConnectivityUrlError
          ? null
          : (connectivityUrlError ?? this.connectivityUrlError),
      ipCheckUrlError: clearIpCheckUrlError
          ? null
          : (ipCheckUrlError ?? this.ipCheckUrlError),
      installedVersion: installedVersion ?? this.installedVersion,
      installedVersionError: clearInstalledVersionError
          ? null
          : (installedVersionError ?? this.installedVersionError),
      installedSemanticVersion: preserveInstalledSemanticVersion
          ? (installedSemanticVersion ?? this.installedSemanticVersion)
          : installedSemanticVersion,
      updaterEnabled: updaterEnabled ?? this.updaterEnabled,
      autoUpdateCheckEnabled:
          autoUpdateCheckEnabled ?? this.autoUpdateCheckEnabled,
      updateCheckConsentGranted:
          updateCheckConsentGranted ?? this.updateCheckConsentGranted,
      appUpdateStatus: appUpdateStatus ?? this.appUpdateStatus,
      latestReleaseVersion: latestReleaseVersion ?? this.latestReleaseVersion,
      latestReleaseUrl: latestReleaseUrl ?? this.latestReleaseUrl,
      updateErrorMessage: clearUpdateErrorMessage
          ? null
          : (updateErrorMessage ?? this.updateErrorMessage),
      updateErrorKind: clearUpdateErrorMessage
          ? null
          : (updateErrorKind ?? this.updateErrorKind),
      updateErrorStatusCode: clearUpdateErrorMessage
          ? null
          : (updateErrorStatusCode ?? this.updateErrorStatusCode),
      updatePromptId: updatePromptId ?? this.updatePromptId,
      updateDownloadState: updateDownloadState ?? this.updateDownloadState,
      batteryOptimizationStatus:
          batteryOptimizationStatus ?? this.batteryOptimizationStatus,
      batteryOptimizationBusy:
          batteryOptimizationBusy ?? this.batteryOptimizationBusy,
      message: clearMessage ? null : (message ?? this.message),
    );
  }

  @override
  List<Object?> get props => [
    loading,
    installedVersionLoaded,
    connectionMode,
    splitTunnelSettings,
    proxySettings,
    connectivityCheckSettings,
    ipCheckSettings,
    connectionHapticsEnabled,
    connectivityUrlError,
    ipCheckUrlError,
    installedVersion,
    installedVersionError,
    installedSemanticVersion,
    updaterEnabled,
    autoUpdateCheckEnabled,
    updateCheckConsentGranted,
    appUpdateStatus,
    latestReleaseVersion,
    latestReleaseUrl,
    updateErrorMessage,
    updateErrorKind,
    updateErrorStatusCode,
    updatePromptId,
    updateDownloadState,
    batteryOptimizationStatus,
    batteryOptimizationBusy,
    message,
  ];
}

class SettingsBloc extends Bloc<SettingsEvent, SettingsState> {
  SettingsBloc(
    this._settingsRepository,
    this._appVersionRepository,
    this._appUpdateRepository,
    this._logsRepository,
    this._tunnelRepository, {
    bool? useDebugSelfUpdateForAutoCheck,
  }) : _useDebugSelfUpdateForAutoCheck =
           useDebugSelfUpdateForAutoCheck ?? kDebugMode,
       super(const SettingsState()) {
    on<SettingsStarted>(_onStarted);
    on<SettingsConnectionModeChanged>(_onConnectionModeChanged);
    on<SettingsSplitTunnelSettingsChanged>(_onSplitTunnelSettingsChanged);
    on<SettingsProxySettingsChanged>(_onProxySettingsChanged);
    on<SettingsConnectivityCheckSettingsChanged>(
      _onConnectivityCheckSettingsChanged,
    );
    on<SettingsIpCheckSettingsChanged>(_onIpCheckSettingsChanged);
    on<SettingsConnectionHapticsChanged>(_onConnectionHapticsChanged);
    on<SettingsVersionCheckRequested>(_onVersionCheckRequested);
    on<SettingsVersionCheckConsentGranted>(_onVersionCheckConsentGranted);
    on<SettingsAutoUpdateCheckChanged>(_onAutoUpdateCheckChanged);
    on<SettingsUpdateDownloadRequested>(_onUpdateDownloadRequested);
    on<SettingsUpdateDownloadCancelled>(_onUpdateDownloadCancelled);
    on<SettingsUpdateIgnored>(_onUpdateIgnored);
    on<SettingsUpdateInstallRequested>(_onUpdateInstallRequested);
    on<SettingsDebugUpdateTestRequested>(_onDebugUpdateTestRequested);
    on<_SettingsUpdateDownloadEventReceived>(_onUpdateDownloadEventReceived);
    on<SettingsBatteryOptimizationRefreshRequested>(
      _onBatteryOptimizationRefreshRequested,
    );
    on<SettingsBatteryOptimizationStatusChanged>(
      _onBatteryOptimizationStatusChanged,
    );
    on<SettingsBatteryOptimizationRequestPressed>(
      _onBatteryOptimizationRequestPressed,
    );
    on<SettingsBatteryOptimizationVpnConnectAttempted>(
      _onBatteryOptimizationVpnConnectAttempted,
    );
    on<SettingsBatteryOptimizationSettingsPressed>(
      _onBatteryOptimizationSettingsPressed,
    );
    on<SettingsManufacturerBackgroundSettingsPressed>(
      _onManufacturerBackgroundSettingsPressed,
    );
    _batteryStatusSubscription = _tunnelRepository.batteryOptimizationStatuses
        .listen((status) {
          if (!isClosed) {
            add(SettingsBatteryOptimizationStatusChanged(status));
          }
        });
    _updateDownloadSubscription = _appUpdateRepository.downloadEvents.listen((
      event,
    ) {
      if (!isClosed) {
        add(_SettingsUpdateDownloadEventReceived(event));
      }
    });
  }

  final SettingsRepository _settingsRepository;
  final AppVersionRepository _appVersionRepository;
  final AppUpdateRepository _appUpdateRepository;
  final LogsRepository _logsRepository;
  final TunnelRepository _tunnelRepository;
  final bool _useDebugSelfUpdateForAutoCheck;
  StreamSubscription<BatteryOptimizationStatus>? _batteryStatusSubscription;
  StreamSubscription<AppUpdateDownloadEvent>? _updateDownloadSubscription;
  int _messageId = 0;
  bool _batteryOptimizationConnectPromptInFlight = false;
  bool _batteryRefreshInFlight = false;
  bool _batteryRefreshQueued = false;
  bool _batteryUnrestrictedLoggedThisSession = false;
  bool _pendingExternalBatterySettingsLog = false;
  final Map<String, Timer> _debouncedLogTimers = <String, Timer>{};

  @override
  Future<void> close() async {
    for (final timer in _debouncedLogTimers.values) {
      timer.cancel();
    }
    _debouncedLogTimers.clear();
    await _batteryStatusSubscription?.cancel();
    await _updateDownloadSubscription?.cancel();
    return super.close();
  }

  void _scheduleDebouncedDebugLog(String key, String tag, String message) {
    _debouncedLogTimers.remove(key)?.cancel();
    _debouncedLogTimers[key] = Timer(const Duration(milliseconds: 500), () {
      _debouncedLogTimers.remove(key);
      if (!isClosed) {
        _appendLog(LogLevel.debug, message, tag: tag);
      }
    });
  }

  Future<void> _onStarted(
    SettingsStarted event,
    Emitter<SettingsState> emit,
  ) async {
    final connectionModeFuture = _settingsRepository.loadConnectionMode();
    final splitTunnelSettingsFuture = _settingsRepository
        .loadSplitTunnelSettings();
    final proxySettingsFuture = _settingsRepository.loadProxySettings();
    final connectivityCheckSettingsFuture = _settingsRepository
        .loadConnectivityCheckSettings();
    final ipCheckSettingsFuture = _settingsRepository.loadIpCheckSettings();
    final connectionHapticsEnabledFuture = _settingsRepository
        .loadConnectionHapticsEnabled();
    final installedVersionFuture = _appVersionRepository.loadInstalledVersion();
    final batteryOptimizationStatusFuture = _tunnelRepository
        .getBatteryOptimizationStatus();
    final updateCheckConsentFuture = _settingsRepository
        .loadUpdateCheckConsentGranted();
    final autoUpdateCheckEnabledFuture = _settingsRepository
        .loadAutoUpdateCheckEnabled();
    final updaterEnabledFuture = _appUpdateRepository.isUpdaterEnabled();
    final freshColdLaunchFuture = _appUpdateRepository.consumeFreshColdLaunch();

    final connectionMode = await connectionModeFuture;
    final splitTunnelSettings = await splitTunnelSettingsFuture;
    final proxySettings = await proxySettingsFuture;
    final connectivityCheckSettings = await connectivityCheckSettingsFuture;
    final ipCheckSettings = await ipCheckSettingsFuture;
    final connectionHapticsEnabled = await connectionHapticsEnabledFuture;
    final batteryOptimizationStatus = await batteryOptimizationStatusFuture;
    final updateCheckConsentGranted = await updateCheckConsentFuture;
    final autoUpdateCheckEnabled = await autoUpdateCheckEnabledFuture;
    final updaterEnabled =
        !AppUpdateBridge.compileTimeUpdaterDisabled &&
        await updaterEnabledFuture;

    emit(
      state.copyWith(
        loading: false,
        connectionMode: connectionMode,
        splitTunnelSettings: splitTunnelSettings,
        proxySettings: proxySettings,
        connectivityCheckSettings: connectivityCheckSettings,
        ipCheckSettings: ipCheckSettings,
        connectionHapticsEnabled: connectionHapticsEnabled,
        batteryOptimizationStatus: batteryOptimizationStatus,
        updaterEnabled: updaterEnabled,
        autoUpdateCheckEnabled: updaterEnabled && autoUpdateCheckEnabled,
        updateCheckConsentGranted: updateCheckConsentGranted,
        clearConnectivityUrlError: true,
        clearIpCheckUrlError: true,
        clearUpdateErrorMessage: true,
      ),
    );

    final installedVersion = await installedVersionFuture;
    final isFreshColdLaunch = await freshColdLaunchFuture;
    if (installedVersion.errorReason != null) {
      _appendLog(LogLevel.warning, 'version: ${installedVersion.errorReason!}');
    }
    emit(
      state.copyWith(
        installedVersion: installedVersion.displayVersion,
        installedVersionError: installedVersion.errorReason,
        clearInstalledVersionError: installedVersion.errorReason == null,
        installedSemanticVersion: installedVersion.semanticVersion,
        preserveInstalledSemanticVersion: false,
        installedVersionLoaded: true,
      ),
    );

    if (updaterEnabled && autoUpdateCheckEnabled) {
      if (!updateCheckConsentGranted) {
        _appendLog(
          LogLevel.info,
          'update: auto-check skipped (consent not granted)',
        );
      } else if (!isFreshColdLaunch) {
        _appendLog(
          LogLevel.info,
          'update: auto-check skipped (recovered from recent apps)',
        );
      } else if (_useDebugSelfUpdateForAutoCheck) {
        add(const SettingsDebugUpdateTestRequested(automatic: true));
      } else {
        add(const SettingsVersionCheckRequested(automatic: true));
      }
    }
  }

  Future<void> _onBatteryOptimizationRefreshRequested(
    SettingsBatteryOptimizationRefreshRequested event,
    Emitter<SettingsState> emit,
  ) async {
    if (_batteryRefreshInFlight || state.batteryOptimizationBusy) {
      _batteryRefreshQueued = true;
      return;
    }
    _batteryRefreshInFlight = true;
    try {
      final status = await _tunnelRepository.getBatteryOptimizationStatus();
      _applyBatteryOptimizationStatus(status, emit: emit);
    } finally {
      _batteryRefreshInFlight = false;
      if (_batteryRefreshQueued && !isClosed) {
        _batteryRefreshQueued = false;
        add(const SettingsBatteryOptimizationRefreshRequested());
      }
    }
  }

  void _onBatteryOptimizationStatusChanged(
    SettingsBatteryOptimizationStatusChanged event,
    Emitter<SettingsState> emit,
  ) {
    if (state.batteryOptimizationBusy) {
      _batteryRefreshQueued = true;
      return;
    }
    _applyBatteryOptimizationStatus(event.status, emit: emit);
  }

  void _applyBatteryOptimizationStatus(
    BatteryOptimizationStatus status, {
    required Emitter<SettingsState> emit,
  }) {
    final changed = status != state.batteryOptimizationStatus;
    final shouldLog = changed || _pendingExternalBatterySettingsLog;
    _pendingExternalBatterySettingsLog = false;
    if (shouldLog && status.state != BatteryOptimizationState.unknown) {
      _logBatteryOptimization(action: 'refresh', status: status);
    }
    if (changed) {
      emit(state.copyWith(batteryOptimizationStatus: status));
    }
  }

  Future<void> _onBatteryOptimizationRequestPressed(
    SettingsBatteryOptimizationRequestPressed event,
    Emitter<SettingsState> emit,
  ) async {
    await _runBatteryOptimizationAction(
      emit,
      action: _tunnelRepository.requestIgnoreBatteryOptimizations,
      logAction: 'request',
    );
  }

  Future<void> _onBatteryOptimizationVpnConnectAttempted(
    SettingsBatteryOptimizationVpnConnectAttempted event,
    Emitter<SettingsState> emit,
  ) async {
    if (_batteryOptimizationConnectPromptInFlight) return;
    if (state.batteryOptimizationBusy) return;
    _batteryOptimizationConnectPromptInFlight = true;
    try {
      final alreadyShown = await _settingsRepository
          .loadBatteryOptimizationConnectPromptShown();
      if (alreadyShown) return;

      var status = state.batteryOptimizationStatus;
      if (status.state == BatteryOptimizationState.unknown) {
        status = await _tunnelRepository.getBatteryOptimizationStatus();
        emit(state.copyWith(batteryOptimizationStatus: status));
      }
      if (!status.canRequestExemption) return;

      await _settingsRepository.saveBatteryOptimizationConnectPromptShown(true);
      await _runBatteryOptimizationAction(
        emit,
        action: _tunnelRepository.requestIgnoreBatteryOptimizations,
        logAction: 'connect-prompt',
      );
    } finally {
      _batteryOptimizationConnectPromptInFlight = false;
    }
  }

  Future<void> _onBatteryOptimizationSettingsPressed(
    SettingsBatteryOptimizationSettingsPressed event,
    Emitter<SettingsState> emit,
  ) async {
    await _runBatteryOptimizationAction(
      emit,
      action: _tunnelRepository.openBatteryOptimizationSettings,
      logAction: 'settings',
    );
  }

  Future<void> _onManufacturerBackgroundSettingsPressed(
    SettingsManufacturerBackgroundSettingsPressed event,
    Emitter<SettingsState> emit,
  ) async {
    await _runBatteryOptimizationAction(
      emit,
      action: _tunnelRepository.openManufacturerBackgroundSettings,
      logAction: 'manufacturer-settings',
    );
  }

  Future<void> _runBatteryOptimizationAction(
    Emitter<SettingsState> emit, {
    required Future<BatteryOptimizationRequestResult> Function() action,
    required String logAction,
  }) async {
    emit(state.copyWith(batteryOptimizationBusy: true, clearMessage: true));
    try {
      final result = await action();
      final status = await _tunnelRepository.getBatteryOptimizationStatus();
      final message = _batteryOptimizationMessage(result, status);
      if (result.outcome == BatteryOptimizationRequestOutcome.settingsOpened ||
          (result.outcome == BatteryOptimizationRequestOutcome.requested &&
              status.state != BatteryOptimizationState.allowed)) {
        _pendingExternalBatterySettingsLog = true;
      }
      _logBatteryOptimization(
        action: logAction,
        status: status,
        result: result,
      );
      emit(
        state.copyWith(
          batteryOptimizationBusy: false,
          batteryOptimizationStatus: status,
          message: _nextMessage(
            message,
            error: result.outcome == BatteryOptimizationRequestOutcome.failed,
          ),
        ),
      );
    } finally {
      if (state.batteryOptimizationBusy) {
        emit(state.copyWith(batteryOptimizationBusy: false));
      }
      if (_batteryRefreshQueued && !isClosed) {
        _batteryRefreshQueued = false;
        add(const SettingsBatteryOptimizationRefreshRequested());
      }
    }
  }

  void _logBatteryOptimization({
    required String action,
    required BatteryOptimizationStatus status,
    BatteryOptimizationRequestResult? result,
  }) {
    final isFailure =
        result?.outcome == BatteryOptimizationRequestOutcome.failed;
    if (!isFailure && status.state == BatteryOptimizationState.allowed) {
      if (_batteryUnrestrictedLoggedThisSession) return;
      _batteryUnrestrictedLoggedThisSession = true;
    } else if (!isFailure) {
      _batteryUnrestrictedLoggedThisSession = false;
    }
    final parts = <String>[
      'action=$action',
      if (result != null) 'outcome=${result.outcome.name}',
      'state=${status.state.name}',
      'powerSaveMode=${status.powerSaveMode}',
      if (result?.message != null) 'message=${result!.message}',
    ];
    _appendLog(
      isFailure ? LogLevel.warning : LogLevel.info,
      'battery_optimization: ${parts.join(' ')}',
    );
  }

  HomeMessage _nextMessage(String text, {bool error = false}) {
    _messageId += 1;
    return HomeMessage(id: _messageId, text: text, error: error);
  }

  String _batteryOptimizationMessage(
    BatteryOptimizationRequestResult result,
    BatteryOptimizationStatus status,
  ) {
    final t = AppL10n.current;
    if (result.outcome == BatteryOptimizationRequestOutcome.requested &&
        status.state == BatteryOptimizationState.allowed) {
      return t.batteryOptimizationDisabled;
    }
    return switch (result.outcome) {
      BatteryOptimizationRequestOutcome.unsupported =>
        t.batteryOptimizationUnsupportedDevice,
      BatteryOptimizationRequestOutcome.alreadyAllowed =>
        t.batteryOptimizationAlreadyDisabled,
      BatteryOptimizationRequestOutcome.requested =>
        t.batteryOptimizationRequestOpened,
      BatteryOptimizationRequestOutcome.settingsOpened =>
        t.batterySettingsOpened,
      BatteryOptimizationRequestOutcome.failed =>
        result.message ?? t.batterySettingsOpenFailed,
    };
  }

  Future<void> _onConnectionModeChanged(
    SettingsConnectionModeChanged event,
    Emitter<SettingsState> emit,
  ) async {
    emit(state.copyWith(connectionMode: event.mode));
    await _settingsRepository.saveConnectionMode(event.mode);
    _appendLog(
      LogLevel.debug,
      'Connection mode changed mode=${event.mode.jsonValue}',
      tag: 'settings',
    );
  }

  Future<void> _onSplitTunnelSettingsChanged(
    SettingsSplitTunnelSettingsChanged event,
    Emitter<SettingsState> emit,
  ) async {
    final normalized = event.settings.copyWith();
    emit(state.copyWith(splitTunnelSettings: normalized));
    await _settingsRepository.saveSplitTunnelSettings(normalized);
    _appendLog(
      LogLevel.debug,
      'Split tunnel updated enabled=${normalized.enabled} '
      'mode=${normalized.mode.jsonValue} '
      'inclusiveApps=${normalized.inclusivePackages.length} '
      'exclusiveApps=${normalized.exclusivePackages.length}',
      tag: 'settings',
    );
  }

  Future<void> _onProxySettingsChanged(
    SettingsProxySettingsChanged event,
    Emitter<SettingsState> emit,
  ) async {
    final lanChanged =
        state.proxySettings.allowLanConnections !=
        event.settings.allowLanConnections;
    final authChanged =
        state.proxySettings.authEnabled != event.settings.authEnabled;
    emit(state.copyWith(proxySettings: event.settings));
    await _settingsRepository.saveProxySettings(event.settings);
    final message =
        'Proxy settings updated http=${event.settings.httpPort} '
        'socks=${event.settings.socksPort} '
        'lan=${event.settings.allowLanConnections} '
        'auth=${event.settings.authEnabled}';
    if (lanChanged || authChanged) {
      _debouncedLogTimers.remove('proxy')?.cancel();
      _appendLog(LogLevel.debug, message, tag: 'settings');
    } else {
      _scheduleDebouncedDebugLog('proxy', 'settings', message);
    }
  }

  Future<void> _onConnectivityCheckSettingsChanged(
    SettingsConnectivityCheckSettingsChanged event,
    Emitter<SettingsState> emit,
  ) async {
    final urlError = ConnectivityCheckSettings.validateUrl(event.settings.url);
    final timeoutError = ConnectivityCheckSettings.validateTimeoutMs(
      '${event.settings.timeoutMs}',
    );
    if (urlError != null || timeoutError != null) {
      _appendLog(
        LogLevel.warning,
        'Connectivity check settings rejected',
        tag: 'settings',
      );
      emit(state.copyWith(connectivityUrlError: urlError ?? timeoutError));
      return;
    }
    final enabledChanged =
        state.connectivityCheckSettings.enabled != event.settings.enabled;
    final settings = state.connectivityCheckSettings.copyWith(
      enabled: event.settings.enabled,
      url: event.settings.url.trim(),
      timeoutMs: event.settings.timeoutMs,
    );
    emit(
      state.copyWith(
        connectivityCheckSettings: settings,
        clearConnectivityUrlError: true,
      ),
    );
    await _settingsRepository.saveConnectivityCheckSettings(settings);
    final message =
        'Connectivity check settings updated enabled=${settings.enabled} '
        'url=${settings.url} timeoutMs=${settings.timeoutMs}';
    if (enabledChanged) {
      _debouncedLogTimers.remove('connectivity')?.cancel();
      _appendLog(LogLevel.debug, message, tag: 'settings');
    } else {
      _scheduleDebouncedDebugLog('connectivity', 'settings', message);
    }
  }

  Future<void> _onIpCheckSettingsChanged(
    SettingsIpCheckSettingsChanged event,
    Emitter<SettingsState> emit,
  ) async {
    final urlError = IpCheckSettings.validateUrl(event.settings.url);
    final timeoutError = IpCheckSettings.validateTimeoutMs(
      '${event.settings.timeoutMs}',
    );
    if (urlError != null || timeoutError != null) {
      _appendLog(
        LogLevel.warning,
        'IP check settings rejected',
        tag: 'settings',
      );
      emit(state.copyWith(ipCheckUrlError: urlError ?? timeoutError));
      return;
    }
    final enabledChanged =
        state.ipCheckSettings.enabled != event.settings.enabled;
    final settings = state.ipCheckSettings.copyWith(
      enabled: event.settings.enabled,
      url: event.settings.url.trim(),
      timeoutMs: event.settings.timeoutMs,
    );
    emit(state.copyWith(ipCheckSettings: settings, clearIpCheckUrlError: true));
    await _settingsRepository.saveIpCheckSettings(settings);
    final message =
        'IP check settings updated enabled=${settings.enabled} '
        'url=${settings.url} timeoutMs=${settings.timeoutMs}';
    if (enabledChanged) {
      _debouncedLogTimers.remove('ip_check')?.cancel();
      _appendLog(LogLevel.debug, message, tag: 'settings');
    } else {
      _scheduleDebouncedDebugLog('ip_check', 'settings', message);
    }
  }

  Future<void> _onConnectionHapticsChanged(
    SettingsConnectionHapticsChanged event,
    Emitter<SettingsState> emit,
  ) async {
    emit(state.copyWith(connectionHapticsEnabled: event.enabled));
    await _settingsRepository.saveConnectionHapticsEnabled(event.enabled);
  }

  Future<void> _onVersionCheckRequested(
    SettingsVersionCheckRequested event,
    Emitter<SettingsState> emit,
  ) async {
    if (!state.updaterEnabled) return;
    final phase = state.updateDownloadState.phase;
    if (phase == AppUpdateDialogPhase.downloading ||
        phase == AppUpdateDialogPhase.verifying) {
      return;
    }

    final checkKind = event.automatic ? 'auto-check' : 'check';
    if (!state.updateCheckConsentGranted) {
      emit(
        state.copyWith(
          appUpdateStatus: AppUpdateStatus.idle,
          updateErrorMessage: null,
          clearUpdateErrorMessage: true,
        ),
      );
      _appendLog(
        LogLevel.info,
        'update: GitHub release check skipped until consent is granted.',
      );
      return;
    }

    _appendLog(LogLevel.info, 'update: $checkKind started');
    emit(
      state.copyWith(
        appUpdateStatus: AppUpdateStatus.loading,
        clearUpdateErrorMessage: true,
      ),
    );

    try {
      final release = await _appUpdateRepository.fetchLatestRelease();
      final installedVersion = state.installedSemanticVersion;
      final status = switch (installedVersion?.compareTo(release.version)) {
        null => AppUpdateStatus.comparisonUnavailable,
        < 0 => AppUpdateStatus.updateAvailable,
        > 0 => AppUpdateStatus.aheadOfRelease,
        _ => AppUpdateStatus.upToDate,
      };
      final updateMessage = status == AppUpdateStatus.comparisonUnavailable
          ? (state.installedVersionError ??
                'Installed version unavailable, so this build cannot be compared.')
          : null;

      if (status == AppUpdateStatus.updateAvailable) {
        final supportedAbis = await _appUpdateRepository.getSupportedAbis();
        final asset = release.selectApkAsset(supportedAbis);
        if (asset == null) {
          _appendLog(
            LogLevel.info,
            'update: $checkKind found ${release.versionLabel} with no compatible APK asset',
          );
          emit(
            state.copyWith(
              appUpdateStatus: AppUpdateStatus.error,
              latestReleaseVersion: release.versionLabel,
              latestReleaseUrl: release.htmlUrl,
              updateErrorKind: AppUpdateErrorKind.noCompatibleApk,
              updateErrorMessage:
                  'No compatible APK asset was found for this device.',
            ),
          );
          return;
        }

        final sha256 = await _appUpdateRepository.resolveAssetSha256(
          release,
          asset,
        );
        if (sha256 == null) {
          _appendLog(
            LogLevel.info,
            'update: $checkKind found ${release.versionLabel} but SHA-256 is unavailable',
          );
          emit(
            state.copyWith(
              appUpdateStatus: AppUpdateStatus.error,
              latestReleaseVersion: release.versionLabel,
              latestReleaseUrl: release.htmlUrl,
              updateErrorKind: AppUpdateErrorKind.sha256Unavailable,
              updateErrorMessage:
                  'SHA-256 checksum is unavailable for this release.',
            ),
          );
          return;
        }

        _appendLog(
          LogLevel.info,
          'update: $checkKind update available installed=${state.installedVersion ?? 'unknown'} latest=${release.versionLabel} asset=${asset.name}',
        );
        emit(
          state.copyWith(
            appUpdateStatus: AppUpdateStatus.updateAvailable,
            latestReleaseVersion: release.versionLabel,
            latestReleaseUrl: release.htmlUrl,
            clearUpdateErrorMessage: true,
            updatePromptId: state.updatePromptId + 1,
            updateDownloadState: AppUpdateDownloadState(
              phase: AppUpdateDialogPhase.ready,
              releaseVersion: release.versionLabel,
              assetName: asset.name,
              downloadUrl: asset.downloadUrl,
              expectedSha256: sha256,
              totalBytes: asset.sizeBytes,
            ),
          ),
        );
        return;
      }

      emit(
        state.copyWith(
          appUpdateStatus: status,
          latestReleaseVersion: release.versionLabel,
          latestReleaseUrl: release.htmlUrl,
          updateErrorMessage: updateMessage,
          clearUpdateErrorMessage: updateMessage == null,
        ),
      );
      if (status == AppUpdateStatus.comparisonUnavailable) {
        _appendLog(
          LogLevel.info,
          'update: $checkKind fetched ${release.versionLabel} but could not compare installed build. ${updateMessage ?? ''}'
              .trim(),
        );
      } else {
        _appendLog(
          LogLevel.info,
          'update: $checkKind status=${status.name} latest=${release.versionLabel}',
        );
      }
    } on AppUpdateException catch (error) {
      _appendLog(
        LogLevel.info,
        'update: $checkKind failed (${error.userMessage})${error.details == null ? '' : ' ${error.details!}'}',
      );
      emit(
        state.copyWith(
          appUpdateStatus: AppUpdateStatus.error,
          updateErrorMessage: error.userMessage,
          updateErrorKind: error.kind,
          updateErrorStatusCode: error.statusCode,
        ),
      );
    } catch (error) {
      _appendLog(LogLevel.info, 'update: $checkKind unexpected failure $error');
      emit(
        state.copyWith(
          appUpdateStatus: AppUpdateStatus.error,
          updateErrorMessage:
              'Unexpected error while checking GitHub Releases.',
          updateErrorKind: AppUpdateErrorKind.unknown,
        ),
      );
    }
  }

  Future<void> _onVersionCheckConsentGranted(
    SettingsVersionCheckConsentGranted event,
    Emitter<SettingsState> emit,
  ) async {
    if (!state.updaterEnabled) return;
    await _settingsRepository.saveUpdateCheckConsentGranted(true);
    _appendLog(LogLevel.info, 'update: consent granted by user');
    emit(state.copyWith(updateCheckConsentGranted: true));
    add(const SettingsVersionCheckRequested());
  }

  Future<void> _onAutoUpdateCheckChanged(
    SettingsAutoUpdateCheckChanged event,
    Emitter<SettingsState> emit,
  ) async {
    if (!state.updaterEnabled) return;
    var consentGranted = state.updateCheckConsentGranted;
    if (event.enabled && event.grantConsent && !consentGranted) {
      await _settingsRepository.saveUpdateCheckConsentGranted(true);
      consentGranted = true;
    }
    await _settingsRepository.saveAutoUpdateCheckEnabled(event.enabled);
    _appendLog(
      LogLevel.info,
      'update: auto-check ${event.enabled ? 'enabled' : 'disabled'}',
    );
    emit(
      state.copyWith(
        autoUpdateCheckEnabled: event.enabled,
        updateCheckConsentGranted: consentGranted,
      ),
    );
  }

  Future<void> _onUpdateDownloadRequested(
    SettingsUpdateDownloadRequested event,
    Emitter<SettingsState> emit,
  ) async {
    if (!state.updaterEnabled) return;
    final current = state.updateDownloadState;
    if (current.phase != AppUpdateDialogPhase.ready &&
        current.phase != AppUpdateDialogPhase.failed) {
      return;
    }
    final expectedSha256 = current.expectedSha256;
    final assetName = current.assetName;
    if (expectedSha256 == null || assetName == null) return;

    emit(
      state.copyWith(
        updateDownloadState: current.copyWith(
          phase: AppUpdateDialogPhase.downloading,
          bytesReceived: 0,
          clearError: true,
        ),
      ),
    );

    try {
      if (current.isDebugTest) {
        _appendLog(
          LogLevel.info,
          'update: debug update test copy started asset=$assetName',
        );
        await _appUpdateRepository.startDebugSelfUpdateCopy(
          expectedSha256: expectedSha256,
        );
      } else {
        final downloadUrl = current.downloadUrl;
        if (downloadUrl == null) {
          emit(
            state.copyWith(
              updateDownloadState: current.copyWith(
                phase: AppUpdateDialogPhase.failed,
                errorCode: 'invalid_url',
                errorMessage: 'Download URL is missing.',
              ),
            ),
          );
          return;
        }
        _appendLog(LogLevel.info, 'update: download started asset=$assetName');
        await _appUpdateRepository.startDownload(
          url: downloadUrl,
          fileName: assetName,
          expectedSha256: expectedSha256,
          sizeBytes: current.totalBytes > 0 ? current.totalBytes : null,
        );
      }
    } catch (error) {
      _appendLog(LogLevel.info, 'update: download failed ($error)');
      emit(
        state.copyWith(
          updateDownloadState: state.updateDownloadState.copyWith(
            phase: AppUpdateDialogPhase.failed,
            errorCode: 'start_failed',
            errorMessage: error.toString(),
          ),
        ),
      );
    }
  }

  Future<void> _onUpdateDownloadCancelled(
    SettingsUpdateDownloadCancelled event,
    Emitter<SettingsState> emit,
  ) async {
    await _appUpdateRepository.cancelDownload();
    _appendLog(LogLevel.info, 'update: download cancelled');
    emit(state.copyWith(updateDownloadState: const AppUpdateDownloadState()));
  }

  void _onUpdateIgnored(
    SettingsUpdateIgnored event,
    Emitter<SettingsState> emit,
  ) {
    final version = state.updateDownloadState.releaseVersion;
    _appendLog(
      LogLevel.info,
      'update: prompt ignored${version == null ? '' : ' version=$version'}',
    );
    emit(state.copyWith(updateDownloadState: const AppUpdateDownloadState()));
  }

  Future<void> _onUpdateInstallRequested(
    SettingsUpdateInstallRequested event,
    Emitter<SettingsState> emit,
  ) async {
    if (!state.updaterEnabled) return;
    final current = state.updateDownloadState;
    if (current.phase != AppUpdateDialogPhase.readyToInstall) return;
    final fileName = current.downloadedFileName;
    if (fileName == null || fileName.isEmpty) return;

    try {
      final launched = await _appUpdateRepository.installApk(fileName);
      if (launched) {
        _appendLog(
          LogLevel.info,
          'update: launched Android installer asset=$fileName',
        );
      } else {
        _appendLog(
          LogLevel.info,
          'update: installer launch returned false asset=$fileName',
        );
        emit(
          state.copyWith(
            updateDownloadState: current.copyWith(
              phase: AppUpdateDialogPhase.failed,
              errorCode: 'install_failed',
              errorMessage: 'Could not launch Android installer.',
            ),
          ),
        );
      }
    } catch (error) {
      _appendLog(LogLevel.info, 'update: installer launch failed ($error)');
      emit(
        state.copyWith(
          updateDownloadState: current.copyWith(
            phase: AppUpdateDialogPhase.failed,
            errorCode: 'install_failed',
            errorMessage: error.toString(),
          ),
        ),
      );
    }
  }

  Future<void> _onDebugUpdateTestRequested(
    SettingsDebugUpdateTestRequested event,
    Emitter<SettingsState> emit,
  ) async {
    if (!kDebugMode || !state.updaterEnabled) return;
    final currentPhase = state.updateDownloadState.phase;
    if (currentPhase == AppUpdateDialogPhase.downloading ||
        currentPhase == AppUpdateDialogPhase.verifying) {
      return;
    }

    final prefix = event.automatic
        ? 'update: auto-check debug update test'
        : 'update: debug update test';
    try {
      final info = await _appUpdateRepository.getDebugSelfApkInfo();
      if (info == null) {
        _appendLog(LogLevel.info, '$prefix unavailable (no APK info)');
        if (!event.automatic) {
          emit(
            state.copyWith(
              message: _nextMessage(
                'Installed APK could not be read for update test.',
                error: true,
              ),
            ),
          );
        }
        return;
      }

      _appendLog(
        LogLevel.info,
        '$prefix started asset=${info.fileName} bytes=${info.sizeBytes}',
      );
      emit(
        state.copyWith(
          updatePromptId: state.updatePromptId + 1,
          updateDownloadState: AppUpdateDownloadState(
            phase: AppUpdateDialogPhase.ready,
            releaseVersion: '99.0.0-test',
            assetName: info.fileName,
            expectedSha256: info.sha256,
            totalBytes: info.sizeBytes,
            isDebugTest: true,
          ),
        ),
      );
    } catch (error) {
      _appendLog(LogLevel.info, '$prefix failed ($error)');
      if (!event.automatic) {
        emit(
          state.copyWith(
            message: _nextMessage('Update test failed: $error', error: true),
          ),
        );
      }
    }
  }

  void _onUpdateDownloadEventReceived(
    _SettingsUpdateDownloadEventReceived event,
    Emitter<SettingsState> emit,
  ) {
    final current = state.updateDownloadState;
    if (current.phase == AppUpdateDialogPhase.idle) return;
    final payload = event.event;
    switch (payload.phase) {
      case AppUpdateDownloadEventPhase.downloading:
        emit(
          state.copyWith(
            updateDownloadState: current.copyWith(
              phase: AppUpdateDialogPhase.downloading,
              bytesReceived: payload.bytesReceived,
              totalBytes: payload.totalBytes > 0
                  ? payload.totalBytes
                  : current.totalBytes,
              clearError: true,
            ),
          ),
        );
      case AppUpdateDownloadEventPhase.verifying:
        emit(
          state.copyWith(
            updateDownloadState: current.copyWith(
              phase: AppUpdateDialogPhase.verifying,
              bytesReceived: payload.bytesReceived > 0
                  ? payload.bytesReceived
                  : current.totalBytes,
              totalBytes: payload.totalBytes > 0
                  ? payload.totalBytes
                  : current.totalBytes,
              clearError: true,
            ),
          ),
        );
      case AppUpdateDownloadEventPhase.verified:
        final fileName = payload.fileName ?? current.assetName;
        _appendLog(
          LogLevel.info,
          'update: SHA-256 verified asset=${fileName ?? 'apk'}',
        );
        emit(
          state.copyWith(
            updateDownloadState: current.copyWith(
              phase: AppUpdateDialogPhase.readyToInstall,
              bytesReceived: payload.bytesReceived > 0
                  ? payload.bytesReceived
                  : current.totalBytes,
              totalBytes: payload.totalBytes > 0
                  ? payload.totalBytes
                  : current.totalBytes,
              downloadedFileName: fileName,
              clearError: true,
            ),
          ),
        );
      case AppUpdateDownloadEventPhase.cancelled:
        if (current.phase != AppUpdateDialogPhase.idle) {
          emit(
            state.copyWith(updateDownloadState: const AppUpdateDownloadState()),
          );
        }
      case AppUpdateDownloadEventPhase.failed:
        _appendLog(
          LogLevel.info,
          'update: download failed code=${payload.errorCode ?? 'unknown'}',
        );
        emit(
          state.copyWith(
            updateDownloadState: current.copyWith(
              phase: AppUpdateDialogPhase.failed,
              errorCode: payload.errorCode ?? 'unknown',
              errorMessage: payload.errorMessage,
            ),
          ),
        );
    }
  }

  void _appendLog(
    LogLevel level,
    String message, {
    String tag = 'settings_update',
  }) {
    _logsRepository.logDart(level, tag, message);
  }
}
