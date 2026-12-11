import 'dart:async';

import 'package:bloc/bloc.dart';
import 'package:equatable/equatable.dart';

import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/platform/app_info_bridge.dart';
import 'package:tunnel_forge/core/storage/app_settings_models.dart';
import 'package:tunnel_forge/core/storage/app_settings_store.dart';
import 'package:tunnel_forge/features/home/domain/home_models.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_session_config.dart';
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
  const SettingsBatteryOptimizationRequestPressed({this.completed});

  final Completer<BatteryOptimizationRequestOutcome>? completed;

  @override
  List<Object?> get props => [completed];
}

final class SettingsBatteryOptimizationPreConnectChecked extends SettingsEvent {
  const SettingsBatteryOptimizationPreConnectChecked(this.completer);

  final Completer<bool> completer;

  @override
  List<Object?> get props => [completer];
}

final class SettingsTunnelActivityChanged extends SettingsEvent {
  const SettingsTunnelActivityChanged(this.active);

  final bool active;

  @override
  List<Object?> get props => [active];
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

final class SettingsAllowDirectLanChanged extends SettingsEvent {
  const SettingsAllowDirectLanChanged(this.enabled);

  final bool enabled;

  @override
  List<Object?> get props => [enabled];
}

class SettingsState extends Equatable {
  const SettingsState({
    this.loading = true,
    this.connectionMode = ConnectionMode.vpnTunnel,
    this.splitTunnelSettings = const SplitTunnelSettings(),
    this.proxySettings = const ProxySettings(),
    this.connectivityCheckSettings = const ConnectivityCheckSettings(),
    this.ipCheckSettings = const IpCheckSettings(),
    this.connectionHapticsEnabled = true,
    this.allowDirectLan = false,
    this.connectivityUrlError,
    this.ipCheckUrlError,
    this.batteryOptimizationStatus = const BatteryOptimizationStatus.unknown(),
    this.batteryOptimizationBusy = false,
    this.message,
  });

  final bool loading;
  final ConnectionMode connectionMode;
  final SplitTunnelSettings splitTunnelSettings;
  final ProxySettings proxySettings;
  final ConnectivityCheckSettings connectivityCheckSettings;
  final IpCheckSettings ipCheckSettings;
  final bool connectionHapticsEnabled;
  final bool allowDirectLan;
  final String? connectivityUrlError;
  final String? ipCheckUrlError;
  final BatteryOptimizationStatus batteryOptimizationStatus;
  final bool batteryOptimizationBusy;
  final HomeMessage? message;

  TunnelRuntimeSettings get runtimeSettings => TunnelRuntimeSettings(
    connectionMode: connectionMode,
    splitTunnelSettings: splitTunnelSettings,
    proxySettings: proxySettings,
    allowDirectLan: allowDirectLan,
  );

  SettingsState copyWith({
    bool? loading,
    ConnectionMode? connectionMode,
    SplitTunnelSettings? splitTunnelSettings,
    ProxySettings? proxySettings,
    ConnectivityCheckSettings? connectivityCheckSettings,
    IpCheckSettings? ipCheckSettings,
    bool? connectionHapticsEnabled,
    bool? allowDirectLan,
    String? connectivityUrlError,
    bool clearConnectivityUrlError = false,
    String? ipCheckUrlError,
    bool clearIpCheckUrlError = false,
    BatteryOptimizationStatus? batteryOptimizationStatus,
    bool? batteryOptimizationBusy,
    HomeMessage? message,
    bool clearMessage = false,
  }) {
    return SettingsState(
      loading: loading ?? this.loading,
      connectionMode: connectionMode ?? this.connectionMode,
      splitTunnelSettings: splitTunnelSettings ?? this.splitTunnelSettings,
      proxySettings: proxySettings ?? this.proxySettings,
      connectivityCheckSettings:
          connectivityCheckSettings ?? this.connectivityCheckSettings,
      ipCheckSettings: ipCheckSettings ?? this.ipCheckSettings,
      connectionHapticsEnabled:
          connectionHapticsEnabled ?? this.connectionHapticsEnabled,
      allowDirectLan: allowDirectLan ?? this.allowDirectLan,
      connectivityUrlError: clearConnectivityUrlError
          ? null
          : (connectivityUrlError ?? this.connectivityUrlError),
      ipCheckUrlError: clearIpCheckUrlError
          ? null
          : (ipCheckUrlError ?? this.ipCheckUrlError),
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
    connectionMode,
    splitTunnelSettings,
    proxySettings,
    connectivityCheckSettings,
    ipCheckSettings,
    connectionHapticsEnabled,
    allowDirectLan,
    connectivityUrlError,
    ipCheckUrlError,
    batteryOptimizationStatus,
    batteryOptimizationBusy,
    message,
  ];
}

/// Manages global app preferences and Android battery-optimization state.
///
/// App update checks and downloads live in [AppUpdateBloc].
class SettingsBloc extends Bloc<SettingsEvent, SettingsState> {
  SettingsBloc(
    this._settingsStore,
    this._appInfoBridge,
    this._logStore, {
    Duration postDisconnectGuardDuration = const Duration(milliseconds: 2500),
  }) : _postDisconnectGuardDuration = postDisconnectGuardDuration,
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
    on<SettingsAllowDirectLanChanged>(_onAllowDirectLanChanged);
    on<SettingsBatteryOptimizationRefreshRequested>(
      _onBatteryOptimizationRefreshRequested,
    );
    on<SettingsBatteryOptimizationStatusChanged>(
      _onBatteryOptimizationStatusChanged,
    );
    on<SettingsBatteryOptimizationRequestPressed>(
      _onBatteryOptimizationRequestPressed,
    );
    on<SettingsBatteryOptimizationPreConnectChecked>(
      _onBatteryOptimizationPreConnectChecked,
    );
    on<SettingsTunnelActivityChanged>(_onTunnelActivityChanged);
    on<SettingsBatteryOptimizationSettingsPressed>(
      _onBatteryOptimizationSettingsPressed,
    );
    on<SettingsManufacturerBackgroundSettingsPressed>(
      _onManufacturerBackgroundSettingsPressed,
    );
    _batteryStatusSubscription = _appInfoBridge.batteryOptimizationStatuses
        .listen((status) {
          if (!isClosed) {
            add(SettingsBatteryOptimizationStatusChanged(status));
          }
        });
  }

  final AppSettingsStore _settingsStore;
  final AppInfoBridge _appInfoBridge;
  final DiagnosticsLogStore _logStore;
  final Duration _postDisconnectGuardDuration;
  StreamSubscription<BatteryOptimizationStatus>? _batteryStatusSubscription;
  int _messageId = 0;
  bool _tunnelActive = false;
  Timer? _postDisconnectGuardTimer;
  bool _batteryRefreshInFlight = false;
  bool _batteryRefreshQueued = false;
  bool _batteryUnrestrictedLoggedThisSession = false;
  bool _pendingExternalBatterySettingsLog = false;
  Future<void> _proxyWriteQueue = Future<void>.value();
  final Map<String, Timer> _debouncedLogTimers = <String, Timer>{};

  bool get _postDisconnectGuardActive =>
      _postDisconnectGuardTimer?.isActive ?? false;

  @override
  Future<void> close() async {
    _postDisconnectGuardTimer?.cancel();
    _postDisconnectGuardTimer = null;
    for (final timer in _debouncedLogTimers.values) {
      timer.cancel();
    }
    _debouncedLogTimers.clear();
    await _batteryStatusSubscription?.cancel();
    return super.close();
  }

  void _scheduleDebouncedDebugLog(String key, String tag, String message) {
    _debouncedLogTimers.remove(key)?.cancel();
    _debouncedLogTimers[key] = Timer(const Duration(milliseconds: 500), () {
      _debouncedLogTimers.remove(key);
      if (!isClosed) {
        _logStore.logDart(LogLevel.debug, tag, message);
      }
    });
  }

  Future<void> _onStarted(
    SettingsStarted event,
    Emitter<SettingsState> emit,
  ) async {
    final connectionModeFuture = _settingsStore.loadConnectionMode();
    final splitTunnelSettingsFuture = _settingsStore.loadSplitTunnelSettings();
    final proxySettingsFuture = _settingsStore.loadProxySettings();
    final connectivityCheckSettingsFuture = _settingsStore
        .loadConnectivityCheckSettings();
    final ipCheckSettingsFuture = _settingsStore.loadIpCheckSettings();
    final connectionHapticsEnabledFuture = _settingsStore
        .loadConnectionHapticsEnabled();
    final allowDirectLanFuture = _settingsStore.loadAllowDirectLan();
    final batteryOptimizationStatusFuture = _appInfoBridge
        .getBatteryOptimizationStatus();

    final connectionMode = await connectionModeFuture;
    final splitTunnelSettings = await splitTunnelSettingsFuture;
    final proxySettings = await proxySettingsFuture;
    final connectivityCheckSettings = await connectivityCheckSettingsFuture;
    final ipCheckSettings = await ipCheckSettingsFuture;
    final connectionHapticsEnabled = await connectionHapticsEnabledFuture;
    final allowDirectLan = await allowDirectLanFuture;

    emit(
      state.copyWith(
        loading: false,
        connectionMode: connectionMode,
        splitTunnelSettings: splitTunnelSettings,
        proxySettings: proxySettings,
        connectivityCheckSettings: connectivityCheckSettings,
        ipCheckSettings: ipCheckSettings,
        connectionHapticsEnabled: connectionHapticsEnabled,
        allowDirectLan: allowDirectLan,
        clearConnectivityUrlError: true,
        clearIpCheckUrlError: true,
      ),
    );
    final batteryOptimizationStatus = _effectiveBatteryOptimizationStatus(
      await batteryOptimizationStatusFuture,
    );
    if (!isClosed &&
        batteryOptimizationStatus != state.batteryOptimizationStatus) {
      emit(
        state.copyWith(batteryOptimizationStatus: batteryOptimizationStatus),
      );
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
      final status = await _appInfoBridge.getBatteryOptimizationStatus();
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

  BatteryOptimizationStatus _effectiveBatteryOptimizationStatus(
    BatteryOptimizationStatus status,
  ) {
    if (status.state == BatteryOptimizationState.allowed) {
      _postDisconnectGuardTimer?.cancel();
      _postDisconnectGuardTimer = null;
      return status;
    }
    // Preserve known allowed status while tunnel is active or settling so OEM
    // VPN-active false negatives never flicker Settings back to restricted.
    if ((_tunnelActive || _postDisconnectGuardActive) &&
        state.batteryOptimizationStatus.state ==
            BatteryOptimizationState.allowed &&
        status.state == BatteryOptimizationState.restricted) {
      return BatteryOptimizationStatus(
        state: BatteryOptimizationState.allowed,
        powerSaveMode: status.powerSaveMode,
        manufacturer: status.manufacturer,
        androidSdkInt: status.androidSdkInt,
      );
    }
    return status;
  }

  void _applyBatteryOptimizationStatus(
    BatteryOptimizationStatus rawStatus, {
    required Emitter<SettingsState> emit,
  }) {
    final status = _effectiveBatteryOptimizationStatus(rawStatus);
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
    var outcome = BatteryOptimizationRequestOutcome.failed;
    try {
      outcome = await _runBatteryOptimizationAction(
        emit,
        action: _appInfoBridge.requestIgnoreBatteryOptimizations,
        logAction: 'request',
      );
    } finally {
      if (event.completed != null && !event.completed!.isCompleted) {
        event.completed!.complete(outcome);
      }
    }
  }

  Future<void> _onBatteryOptimizationPreConnectChecked(
    SettingsBatteryOptimizationPreConnectChecked event,
    Emitter<SettingsState> emit,
  ) async {
    var shouldPrompt = false;
    try {
      final alreadyShown = await _settingsStore
          .loadBatteryOptimizationConnectPromptShown();
      if (alreadyShown) return;

      var status = state.batteryOptimizationStatus;
      if (status.state == BatteryOptimizationState.unknown) {
        status = _effectiveBatteryOptimizationStatus(
          await _appInfoBridge.getBatteryOptimizationStatus(),
        );
        if (isClosed) return;
        if (status != state.batteryOptimizationStatus) {
          emit(state.copyWith(batteryOptimizationStatus: status));
        }
      }
      if (!status.canRequestExemption) return;

      await _settingsStore.saveBatteryOptimizationConnectPromptShown(true);
      if (isClosed) return;
      shouldPrompt = true;
    } finally {
      if (!event.completer.isCompleted) {
        event.completer.complete(shouldPrompt);
      }
    }
  }

  void _onTunnelActivityChanged(
    SettingsTunnelActivityChanged event,
    Emitter<SettingsState> emit,
  ) {
    final wasActive = _tunnelActive;
    _tunnelActive = event.active;
    if (event.active) {
      _postDisconnectGuardTimer?.cancel();
      _postDisconnectGuardTimer = null;
      return;
    }
    if (wasActive &&
        state.batteryOptimizationStatus.state ==
            BatteryOptimizationState.allowed &&
        _postDisconnectGuardDuration > Duration.zero) {
      _postDisconnectGuardTimer?.cancel();
      _postDisconnectGuardTimer = Timer(_postDisconnectGuardDuration, () {
        _postDisconnectGuardTimer = null;
      });
    }
  }

  Future<void> _onBatteryOptimizationSettingsPressed(
    SettingsBatteryOptimizationSettingsPressed event,
    Emitter<SettingsState> emit,
  ) async {
    await _runBatteryOptimizationAction(
      emit,
      action: _appInfoBridge.openBatteryOptimizationSettings,
      logAction: 'settings',
    );
  }

  Future<void> _onManufacturerBackgroundSettingsPressed(
    SettingsManufacturerBackgroundSettingsPressed event,
    Emitter<SettingsState> emit,
  ) async {
    await _runBatteryOptimizationAction(
      emit,
      action: _appInfoBridge.openManufacturerBackgroundSettings,
      logAction: 'manufacturer-settings',
    );
  }

  Future<BatteryOptimizationRequestOutcome> _runBatteryOptimizationAction(
    Emitter<SettingsState> emit, {
    required Future<BatteryOptimizationRequestResult> Function() action,
    required String logAction,
  }) async {
    emit(state.copyWith(batteryOptimizationBusy: true, clearMessage: true));
    var outcome = BatteryOptimizationRequestOutcome.failed;
    try {
      final result = await action();
      outcome = result.outcome;
      final status = _effectiveBatteryOptimizationStatus(
        await _appInfoBridge.getBatteryOptimizationStatus(),
      );
      final message = _batteryOptimizationMessage(result, status);
      if ((result.outcome == BatteryOptimizationRequestOutcome.settingsOpened ||
              result.outcome == BatteryOptimizationRequestOutcome.requested ||
              result.outcome == BatteryOptimizationRequestOutcome.granted) &&
          status.state != BatteryOptimizationState.allowed) {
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
          message: message == null
              ? null
              : _nextMessage(
                  message,
                  error:
                      result.outcome ==
                      BatteryOptimizationRequestOutcome.failed,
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
    return outcome;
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
    _logStore.logDart(
      isFailure ? LogLevel.warning : LogLevel.info,
      'settings_update',
      'battery_optimization: ${parts.join(' ')}',
    );
  }

  HomeMessage _nextMessage(String text, {bool error = false}) {
    _messageId += 1;
    return HomeMessage(id: _messageId, text: text, error: error);
  }

  String? _batteryOptimizationMessage(
    BatteryOptimizationRequestResult result,
    BatteryOptimizationStatus status,
  ) {
    final t = AppL10n.current;
    if (result.outcome == BatteryOptimizationRequestOutcome.requested) {
      return status.state == BatteryOptimizationState.allowed
          ? t.batteryOptimizationDisabled
          : null;
    }
    return switch (result.outcome) {
      BatteryOptimizationRequestOutcome.unsupported =>
        t.batteryOptimizationUnsupportedDevice,
      BatteryOptimizationRequestOutcome.alreadyAllowed =>
        t.batteryOptimizationAlreadyDisabled,
      BatteryOptimizationRequestOutcome.granted =>
        t.batteryOptimizationDisabled,
      BatteryOptimizationRequestOutcome.requested => null,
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
    await _settingsStore.saveConnectionMode(event.mode);
    _logStore.logDart(
      LogLevel.debug,
      'settings',
      'Connection mode changed mode=${event.mode.jsonValue}',
    );
  }

  Future<void> _onSplitTunnelSettingsChanged(
    SettingsSplitTunnelSettingsChanged event,
    Emitter<SettingsState> emit,
  ) async {
    final normalized = event.settings.copyWith();
    emit(state.copyWith(splitTunnelSettings: normalized));
    await _settingsStore.saveSplitTunnelSettings(normalized);
    _logStore.logDart(
      LogLevel.debug,
      'settings',
      'Split tunnel updated enabled=${normalized.enabled} '
          'mode=${normalized.mode.jsonValue} '
          'inclusiveApps=${normalized.inclusivePackages.length} '
          'exclusiveApps=${normalized.exclusivePackages.length}',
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
    final writeFuture = _proxyWriteQueue.then(
      (_) => _settingsStore.saveProxySettings(event.settings),
    );
    _proxyWriteQueue = writeFuture.catchError((_) {});
    await writeFuture;
    final message =
        'Proxy settings updated http=${event.settings.httpPort} '
        'socks=${event.settings.socksPort} '
        'lan=${event.settings.allowLanConnections} '
        'auth=${event.settings.authEnabled}';
    if (lanChanged || authChanged) {
      _debouncedLogTimers.remove('proxy')?.cancel();
      _logStore.logDart(LogLevel.debug, 'settings', message);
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
      _logStore.logDart(
        LogLevel.warning,
        'settings',
        'Connectivity check settings rejected',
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
    await _settingsStore.saveConnectivityCheckSettings(settings);
    final message =
        'Connectivity check settings updated enabled=${settings.enabled} '
        'url=${settings.url} timeoutMs=${settings.timeoutMs}';
    if (enabledChanged) {
      _debouncedLogTimers.remove('connectivity')?.cancel();
      _logStore.logDart(LogLevel.debug, 'settings', message);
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
      _logStore.logDart(
        LogLevel.warning,
        'settings',
        'IP check settings rejected',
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
    await _settingsStore.saveIpCheckSettings(settings);
    final message =
        'IP check settings updated enabled=${settings.enabled} '
        'url=${settings.url} timeoutMs=${settings.timeoutMs}';
    if (enabledChanged) {
      _debouncedLogTimers.remove('ip_check')?.cancel();
      _logStore.logDart(LogLevel.debug, 'settings', message);
    } else {
      _scheduleDebouncedDebugLog('ip_check', 'settings', message);
    }
  }

  Future<void> _onConnectionHapticsChanged(
    SettingsConnectionHapticsChanged event,
    Emitter<SettingsState> emit,
  ) async {
    emit(state.copyWith(connectionHapticsEnabled: event.enabled));
    await _settingsStore.saveConnectionHapticsEnabled(event.enabled);
  }

  Future<void> _onAllowDirectLanChanged(
    SettingsAllowDirectLanChanged event,
    Emitter<SettingsState> emit,
  ) async {
    emit(state.copyWith(allowDirectLan: event.enabled));
    await _settingsStore.saveAllowDirectLan(event.enabled);
    _logStore.logDart(
      LogLevel.debug,
      'settings',
      'Direct LAN bypass updated enabled=${event.enabled}',
    );
  }
}
