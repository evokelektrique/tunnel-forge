import 'dart:async';

import 'package:tunnel_forge/core/network/dual_stack_http_probe.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/network_probe_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/settings_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/tunnel_bloc.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/presentation/bloc/profiles_bloc.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_client.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_session_config.dart';

/// Coordinates non-visual home session workflows across [ProfilesBloc],
/// [SettingsBloc], [TunnelBloc], [NetworkProbeBloc], and [VpnClient]:
/// Quick Settings sync & cold-start triggers, active-profile tunnel effects,
/// tunnel-up/down network probes, import-selection policy, haptics, and
/// periodic due-subscription checks.
class HomeSessionCoordinator {
  HomeSessionCoordinator({
    required VpnClient vpnClient,
    required ProfilesBloc profilesBloc,
    required SettingsBloc settingsBloc,
    required TunnelBloc tunnelBloc,
    required NetworkProbeBloc networkProbeBloc,
    required void Function(ProfilesState profilesState) onMissingProfile,
    required Future<void> Function(Profile profile) onMissingSecrets,
    required Future<void> Function({required bool failure}) onConnectionHaptic,
    Future<bool?> Function()? onBatteryOptimizationPrompt,
    Duration dueSubscriptionsInterval = const Duration(minutes: 1),
  }) : _vpnClient = vpnClient,
       _profilesBloc = profilesBloc,
       _settingsBloc = settingsBloc,
       _tunnelBloc = tunnelBloc,
       _networkProbeBloc = networkProbeBloc,
       _onMissingProfile = onMissingProfile,
       _onMissingSecrets = onMissingSecrets,
       _onConnectionHaptic = onConnectionHaptic,
       _onBatteryOptimizationPrompt = onBatteryOptimizationPrompt,
       _dueSubscriptionsInterval = dueSubscriptionsInterval;

  final VpnClient _vpnClient;
  final ProfilesBloc _profilesBloc;
  final SettingsBloc _settingsBloc;
  final TunnelBloc _tunnelBloc;
  final NetworkProbeBloc _networkProbeBloc;
  final void Function(ProfilesState profilesState) _onMissingProfile;
  final Future<void> Function(Profile profile) _onMissingSecrets;
  final Future<void> Function({required bool failure}) _onConnectionHaptic;
  final Future<bool?> Function()? _onBatteryOptimizationPrompt;
  final Duration _dueSubscriptionsInterval;

  bool _started = false;
  bool _disposed = false;
  bool _hasSyncedQuickSettings = false;
  TunnelSessionConfig? _lastSyncedQuickSettingsConfig;
  bool _pendingQuickSettingsConnect = false;
  int _lastProfilesTunnelEffectId = 0;
  int _lastTunnelMessageIdForHaptic = 0;
  bool _lastTunnelUp = false;
  bool _lastTunnelBusyOrActive = false;
  bool _connectionAttemptActive = false;
  bool _pendingAutoProbes = false;
  bool _connectPreparationInFlight = false;

  StreamSubscription<void>? _quickSettingsConnectSub;
  StreamSubscription<ProfilesState>? _profilesSub;
  StreamSubscription<SettingsState>? _settingsSub;
  StreamSubscription<TunnelState>? _tunnelSub;
  Timer? _dueSubscriptionsTimer;

  bool get isTunnelActiveForAction => _tunnelBloc.state.isActiveForAction;

  void start() {
    if (_started || _disposed) return;
    _started = true;
    final currentTunnel = _tunnelBloc.state;
    _lastTunnelUp = currentTunnel.tunnelUp;
    _lastTunnelBusyOrActive = currentTunnel.isBusyOrActive;
    _settingsBloc.add(SettingsTunnelActivityChanged(_lastTunnelBusyOrActive));

    _quickSettingsConnectSub = _vpnClient.quickSettingsConnectRequests.listen(
      (_) => _handleQuickSettingsConnectSignal(),
    );
    _profilesSub = _profilesBloc.stream.listen(_handleProfilesState);
    _settingsSub = _settingsBloc.stream.listen(_handleSettingsState);
    _tunnelSub = _tunnelBloc.stream.listen(_handleTunnelState);

    final selectWhenIdle = !currentTunnel.isBusyOrActive;
    if (_profilesBloc.state.selectImportedProfileWhenIdle != selectWhenIdle) {
      _profilesBloc.add(ProfilesImportSelectionPolicyChanged(selectWhenIdle));
    }
    if (currentTunnel.tunnelUp && !currentTunnel.stopRequested) {
      _pendingAutoProbes = true;
      _triggerPendingAutoProbesIfReady();
    }

    unawaited(_consumePendingQuickSettingsConnect());
    if (_dueSubscriptionsInterval > Duration.zero) {
      _dueSubscriptionsTimer = Timer.periodic(_dueSubscriptionsInterval, (_) {
        if (_disposed || _profilesBloc.isClosed) return;
        _profilesBloc.add(const ProfilesDueSubscriptionsCheckRequested());
      });
    }
    _syncQuickSettings(_profilesBloc.state, _settingsBloc.state);
  }

  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _dueSubscriptionsTimer?.cancel();
    _quickSettingsConnectSub?.cancel();
    _profilesSub?.cancel();
    _settingsSub?.cancel();
    _tunnelSub?.cancel();
  }

  void onAppResumed() {
    if (_disposed) return;
    _tunnelBloc.add(const TunnelRuntimeSyncRequested());
    _settingsBloc.add(const SettingsBatteryOptimizationRefreshRequested());
    _profilesBloc.add(const ProfilesDueSubscriptionsCheckRequested());
  }

  void onViewFocused() {
    if (_disposed) return;
    _tunnelBloc.add(const TunnelRuntimeSyncRequested());
    _settingsBloc.add(const SettingsBatteryOptimizationRefreshRequested());
  }

  static NetworkProbeRequest buildProbeRequest({
    required ProbeEndpointSettings endpoint,
    required SettingsState settingsState,
    required TunnelState tunnelState,
    required bool disableIpv6,
  }) {
    final effectiveMode = tunnelState.isActiveForAction
        ? tunnelState.connectionMode
        : settingsState.connectionMode;
    if (effectiveMode == ConnectionMode.proxyOnly) {
      final proxySettings = settingsState.proxySettings;
      final proxyPort = tunnelState.proxyExposure?.httpPort;
      final useProxyAuth =
          proxySettings.authEnabled && proxySettings.hasCompleteAuthCredentials;
      return NetworkProbeRequest.localHttpProxy(
        url: endpoint.url,
        timeoutMs: endpoint.timeoutMs,
        proxyPort: ProxySettings.normalizePort(
          proxyPort ?? proxySettings.httpPort,
          fallback: ProxySettings.defaultHttpPort,
        ),
        proxyUsername: useProxyAuth ? proxySettings.authUsername.trim() : null,
        proxyPassword: useProxyAuth ? proxySettings.authPassword : null,
        tunnelIpStack: tunnelState.tunnelIpStack,
        disableIpv6: disableIpv6,
      );
    }
    return NetworkProbeRequest.direct(
      url: endpoint.url,
      timeoutMs: endpoint.timeoutMs,
      tunnelIpStack: tunnelState.tunnelIpStack,
      disableIpv6: disableIpv6,
    );
  }

  void triggerConnectivityCheck({bool retryOnTransientFailure = false}) {
    final settingsState = _settingsBloc.state;
    if (!settingsState.connectivityCheckSettings.enabled) return;
    final disableIpv6 =
        _profilesBloc.state.activeProfileRow?.profile.disableIpv6 ?? false;
    _networkProbeBloc.add(
      NetworkProbeConnectivityRequested(
        buildProbeRequest(
          endpoint: settingsState.connectivityCheckSettings,
          settingsState: settingsState,
          tunnelState: _tunnelBloc.state,
          disableIpv6: disableIpv6,
        ),
        retryOnTransientFailure: retryOnTransientFailure,
      ),
    );
  }

  void triggerIpCheck({bool retryOnTransientFailure = false}) {
    final settingsState = _settingsBloc.state;
    if (!settingsState.ipCheckSettings.enabled) return;
    final disableIpv6 =
        _profilesBloc.state.activeProfileRow?.profile.disableIpv6 ?? false;
    _networkProbeBloc.add(
      NetworkProbeIpCheckRequested(
        buildProbeRequest(
          endpoint: settingsState.ipCheckSettings,
          settingsState: settingsState,
          tunnelState: _tunnelBloc.state,
          disableIpv6: disableIpv6,
        ),
        retryOnTransientFailure: retryOnTransientFailure,
      ),
    );
  }

  void primaryAction() {
    final profilesState = _profilesBloc.state;
    final settingsState = _settingsBloc.state;
    final tunnelState = _tunnelBloc.state;
    if (_connectPreparationInFlight ||
        tunnelState.busy ||
        tunnelState.stopRequested) {
      return;
    }
    if (tunnelState.tunnelUp ||
        (tunnelState.awaitingTunnel && !tunnelState.tunnelUp)) {
      _tunnelBloc.add(const TunnelDisconnectRequested());
      return;
    }
    if (settingsState.loading || profilesState.loading) {
      return;
    }
    final row = profilesState.activeProfileRow;
    if (row == null || !profilesState.hasActiveProfile) {
      _onMissingProfile(profilesState);
      return;
    }
    if (row.secretsMissing) {
      unawaited(_onMissingSecrets(row.profile));
      return;
    }
    unawaited(_prepareAndConnect(row));
  }

  Future<void> _prepareAndConnect(ProfileWithSecrets row) async {
    if (_connectPreparationInFlight || _disposed) return;
    _connectPreparationInFlight = true;
    try {
      if (_onBatteryOptimizationPrompt != null && !_settingsBloc.isClosed) {
        final promptCompleter = Completer<bool>();
        _settingsBloc.add(
          SettingsBatteryOptimizationPreConnectChecked(promptCompleter),
        );
        final shouldPrompt = await promptCompleter.future;
        if (_disposed) return;
        if (shouldPrompt) {
          final confirmed = await _onBatteryOptimizationPrompt();
          if (_disposed) return;
          if (confirmed == true && !_settingsBloc.isClosed) {
            final requestCompleter =
                Completer<BatteryOptimizationRequestOutcome>();
            _settingsBloc.add(
              SettingsBatteryOptimizationRequestPressed(
                completed: requestCompleter,
              ),
            );
            final outcome = await requestCompleter.future;
            if (_disposed ||
                outcome == BatteryOptimizationRequestOutcome.settingsOpened) {
              return;
            }
          }
        }
      }
      if (_disposed || _tunnelBloc.isClosed || _settingsBloc.isClosed) return;
      final tunnelState = _tunnelBloc.state;
      if (tunnelState.isBusyOrActive || tunnelState.stopRequested) return;
      final profilesState = _profilesBloc.state;
      final currentRow = profilesState.activeProfileRow;
      final targetRow =
          (currentRow != null && currentRow.profile.id == row.profile.id)
          ? currentRow
          : row;
      if (targetRow.secretsMissing) return;
      _tunnelBloc.add(
        TunnelConnectRequested(
          TunnelSessionConfig.fromProfile(
            targetRow,
            _settingsBloc.state.runtimeSettings,
          ),
        ),
      );
    } finally {
      _connectPreparationInFlight = false;
    }
  }

  void reconnectToRow(ProfileWithSecrets row) {
    if (row.secretsMissing) {
      unawaited(_onMissingSecrets(row.profile));
      return;
    }
    final settingsState = _settingsBloc.state;
    _tunnelBloc.add(
      TunnelReconnectRequested(
        TunnelSessionConfig.fromProfile(row, settingsState.runtimeSettings),
      ),
    );
  }

  Future<void> reconnectToProfile(String selectedId) async {
    var resolved = _profilesBloc.state;
    if (resolved.loading ||
        resolved.activeProfileId != selectedId ||
        resolved.activeProfileRow?.profile.id != selectedId) {
      try {
        resolved = await _profilesBloc.stream
            .firstWhere(
              (state) =>
                  !state.loading &&
                  state.activeProfileId == selectedId &&
                  state.activeProfileRow?.profile.id == selectedId,
            )
            .timeout(const Duration(seconds: 5));
      } on TimeoutException {
        return;
      }
    }
    if (_disposed) return;
    final row = resolved.activeProfileRow;
    if (row == null) return;
    reconnectToRow(row);
  }

  Future<void> _consumePendingQuickSettingsConnect() async {
    final pending = await _vpnClient.consumePendingQuickSettingsConnect();
    if (_disposed || !pending) return;
    _handleQuickSettingsConnectSignal();
  }

  void _handleQuickSettingsConnectSignal() {
    _pendingQuickSettingsConnect = true;
    _triggerPendingQuickSettingsConnectIfReady();
  }

  void _triggerPendingQuickSettingsConnectIfReady() {
    if (_disposed || !_pendingQuickSettingsConnect) return;
    final profilesState = _profilesBloc.state;
    final settingsState = _settingsBloc.state;
    if (profilesState.loading || settingsState.loading) return;
    _pendingQuickSettingsConnect = false;
    if (_tunnelBloc.state.isBusyOrActive) return;
    primaryAction();
  }

  void _syncQuickSettings(
    ProfilesState profilesState,
    SettingsState settingsState,
  ) {
    if (profilesState.loading || settingsState.loading) return;
    final row = profilesState.activeProfileRow;
    final TunnelSessionConfig? nextConfig =
        profilesState.hasActiveProfile && row != null
        ? TunnelSessionConfig.fromProfile(row, settingsState.runtimeSettings)
        : null;
    if (_hasSyncedQuickSettings &&
        _lastSyncedQuickSettingsConfig == nextConfig) {
      _triggerPendingQuickSettingsConnectIfReady();
      return;
    }
    _hasSyncedQuickSettings = true;
    _lastSyncedQuickSettingsConfig = nextConfig;
    unawaited(_vpnClient.syncQuickSettingsProfile(nextConfig));
    _triggerPendingQuickSettingsConnectIfReady();
  }

  void _handleProfilesState(ProfilesState state) {
    if (_disposed) return;
    final tunnelEffect = state.pendingTunnelEffect;
    if (tunnelEffect != null &&
        tunnelEffect.id != _lastProfilesTunnelEffectId) {
      _lastProfilesTunnelEffectId = tunnelEffect.id;
      if (_tunnelBloc.state.isActiveForAction) {
        switch (tunnelEffect.action) {
          case ActiveProfileTunnelAction.reconnect:
            final row = tunnelEffect.row;
            if (row != null) {
              reconnectToRow(row);
            }
          case ActiveProfileTunnelAction.disconnect:
            _tunnelBloc.add(const TunnelDisconnectRequested());
        }
      }
    }
    _syncQuickSettings(state, _settingsBloc.state);
    _triggerPendingAutoProbesIfReady();
  }

  void _handleSettingsState(SettingsState state) {
    if (_disposed) return;
    if (!state.connectivityCheckSettings.enabled) {
      _networkProbeBloc.add(const NetworkProbeConnectivityReset());
    }
    if (!state.ipCheckSettings.enabled) {
      _networkProbeBloc.add(const NetworkProbeIpCheckReset());
    }
    _syncQuickSettings(_profilesBloc.state, state);
    _triggerPendingAutoProbesIfReady();
  }

  void _triggerPendingAutoProbesIfReady() {
    if (_disposed || !_pendingAutoProbes) return;
    if (_settingsBloc.state.loading || _profilesBloc.state.loading) return;
    _pendingAutoProbes = false;
    final current = _tunnelBloc.state;
    if (!current.tunnelUp || current.stopRequested) return;
    triggerConnectivityCheck(retryOnTransientFailure: true);
    triggerIpCheck(retryOnTransientFailure: true);
  }

  void _handleTunnelState(TunnelState current) {
    if (_disposed) return;
    final busyOrActive = current.isBusyOrActive;
    if (busyOrActive != _lastTunnelBusyOrActive) {
      _lastTunnelBusyOrActive = busyOrActive;
      _settingsBloc.add(SettingsTunnelActivityChanged(busyOrActive));
    }
    if (current.busy && !_lastTunnelUp) {
      _connectionAttemptActive = true;
    }
    final message = current.message;
    if (message != null && message.id != _lastTunnelMessageIdForHaptic) {
      _lastTunnelMessageIdForHaptic = message.id;
      if (_connectionAttemptActive && message.error) {
        if (_settingsBloc.state.connectionHapticsEnabled) {
          unawaited(_onConnectionHaptic(failure: true));
        }
        _connectionAttemptActive = false;
      }
    }
    if (!_lastTunnelUp && current.tunnelUp && !current.stopRequested) {
      if (_connectionAttemptActive) {
        if (_settingsBloc.state.connectionHapticsEnabled) {
          unawaited(_onConnectionHaptic(failure: false));
        }
      }
      _connectionAttemptActive = false;
      _pendingAutoProbes = true;
      _triggerPendingAutoProbesIfReady();
    } else if (_lastTunnelUp && !current.tunnelUp) {
      _pendingAutoProbes = false;
      _networkProbeBloc.add(const NetworkProbeAllReset());
      _settingsBloc.add(const SettingsBatteryOptimizationRefreshRequested());
    }
    final selectWhenIdle = !current.isBusyOrActive;
    if (_profilesBloc.state.selectImportedProfileWhenIdle != selectWhenIdle) {
      _profilesBloc.add(ProfilesImportSelectionPolicyChanged(selectWhenIdle));
    }
    _lastTunnelUp = current.tunnelUp;
  }
}
