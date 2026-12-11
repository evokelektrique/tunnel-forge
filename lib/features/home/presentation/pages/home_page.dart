import 'dart:async';
import 'dart:ui' show ViewFocusEvent, ViewFocusState;

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:get_it/get_it.dart';
import 'package:share_plus/share_plus.dart';
import 'package:url_launcher/url_launcher.dart';

import 'package:tunnel_forge/app/ui/app_scaffold_messenger.dart';
import 'package:tunnel_forge/core/logging/diagnostics_bridge.dart';
import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/features/app_selector/presentation/pages/app_selector_page.dart';
import 'package:tunnel_forge/features/app_theme/presentation/bloc/app_theme_bloc.dart';
import 'package:tunnel_forge/features/app_update/domain/app_update_models.dart';
import 'package:tunnel_forge/features/app_update/presentation/bloc/app_update_bloc.dart';
import 'package:tunnel_forge/features/app_update/presentation/widgets/app_update_dialog.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/logs_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/network_probe_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/settings_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/tunnel_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/home_session_coordinator.dart';
import 'package:tunnel_forge/features/home/presentation/widgets/battery_optimization_prompt_dialog.dart';
import 'package:tunnel_forge/features/home/presentation/widgets/connection_panel.dart';
import 'package:tunnel_forge/features/home/presentation/widgets/logs_panel.dart';
import 'package:tunnel_forge/features/home/presentation/widgets/protocol_security_notice_dialog.dart';
import 'package:tunnel_forge/features/home/presentation/widgets/settings_panel.dart';
import 'package:tunnel_forge/features/home/presentation/widgets/tunnel_error_dialog.dart';
import 'package:tunnel_forge/features/profiles/data/certificate_parser.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/presentation/bloc/profiles_bloc.dart';
import 'package:tunnel_forge/features/profiles/presentation/profile_editor_sheet.dart';
import 'package:tunnel_forge/features/profiles/presentation/profile_picker_sheet.dart';
import 'package:tunnel_forge/features/subscriptions/presentation/subscription_update_dialog.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_client.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

class VpnHomePage extends StatelessWidget {
  const VpnHomePage({super.key, required this.locator});

  final GetIt locator;

  @override
  Widget build(BuildContext context) {
    return MultiBlocProvider(
      providers: [
        BlocProvider<ProfilesBloc>(
          create: (_) => locator<ProfilesBloc>()..add(const ProfilesStarted()),
        ),
        BlocProvider<SettingsBloc>(
          create: (_) => locator<SettingsBloc>()..add(const SettingsStarted()),
        ),
        BlocProvider<AppUpdateBloc>(
          create: (_) =>
              locator<AppUpdateBloc>()..add(const AppUpdateStarted()),
        ),
        BlocProvider<LogsBloc>(
          create: (_) => locator<LogsBloc>()..add(const LogsStarted()),
        ),
        BlocProvider<TunnelBloc>(
          create: (_) => locator<TunnelBloc>()..add(const TunnelStarted()),
        ),
        BlocProvider<NetworkProbeBloc>(
          create: (_) => locator<NetworkProbeBloc>(),
        ),
      ],
      child: _VpnHomePageView(locator: locator),
    );
  }
}

class _VpnHomePageView extends StatefulWidget {
  const _VpnHomePageView({required this.locator});

  final GetIt locator;

  @override
  State<_VpnHomePageView> createState() => _VpnHomePageViewState();
}

class _VpnHomePageViewState extends State<_VpnHomePageView>
    with WidgetsBindingObserver {
  static const String _kProjectGithubUrl =
      'https://github.com/evokelektrique/tunnel-forge';
  static const String _kTelegramUrl = 'https://t.me/TunnelForge';

  final ScrollController _logsScroll = ScrollController();
  late final HomeSessionCoordinator _coordinator;
  bool _logsStickToBottom = true;
  int _navIndex = 0;
  int _navSlideDirection = 1;
  int _lastProfilesMessageId = 0;
  int _lastSubscriptionSummaryEventId = 0;
  int _lastTunnelMessageId = 0;
  int _lastSettingsMessageId = 0;
  int _lastUpdateMessageId = 0;
  int _lastUpdatePromptId = 0;
  bool _updateDialogOpen = false;
  int _lastLogsRevision = 0;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _logsScroll.addListener(_syncLogsStickToBottom);
    _coordinator = HomeSessionCoordinator(
      vpnClient: widget.locator<VpnClient>(),
      profilesBloc: context.read<ProfilesBloc>(),
      settingsBloc: context.read<SettingsBloc>(),
      tunnelBloc: context.read<TunnelBloc>(),
      networkProbeBloc: context.read<NetworkProbeBloc>(),
      onMissingProfile: _handleMissingProfileTap,
      onMissingSecrets: _handleMissingSecrets,
      onConnectionHaptic: _playConnectionHaptic,
      onBatteryOptimizationPrompt: _showBatteryOptimizationPromptDialog,
    );
    _coordinator.start();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _coordinator.dispose();
    _logsScroll.removeListener(_syncLogsStickToBottom);
    _logsScroll.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed || !mounted) return;
    _coordinator.onAppResumed();
  }

  @override
  void didChangeViewFocus(ViewFocusEvent event) {
    if (event.state != ViewFocusState.focused || !mounted) return;
    _coordinator.onViewFocused();
  }

  void _setNavIndex(int nextIndex) {
    final clamped = nextIndex.clamp(0, 2);
    if (clamped == _navIndex) return;
    FocusManager.instance.primaryFocus?.unfocus();
    setState(() {
      _navSlideDirection = clamped > _navIndex ? 1 : -1;
      _navIndex = clamped;
      if (clamped == 1) {
        _logsStickToBottom = true;
      }
    });
  }

  void _syncLogsStickToBottom() {
    if (!_logsScroll.hasClients) return;
    final metrics = _logsScroll.positions.last;
    const edge = 88.0;
    final atBottom = metrics.pixels <= edge;
    if (atBottom == _logsStickToBottom) return;
    setState(() => _logsStickToBottom = atBottom);
  }

  void _scheduleScrollLogsToEnd() {
    if (!_logsStickToBottom) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || !_logsScroll.hasClients) return;
      final position = _logsScroll.positions.last;
      if (position.pixels > 0) {
        position.jumpTo(0.0);
      }
    });
  }

  void _jumpLogsToBottom() {
    setState(() => _logsStickToBottom = true);
    final disableAnimations = MediaQuery.disableAnimationsOf(context);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || !_logsScroll.hasClients) return;
      final position = _logsScroll.positions.last;
      if (disableAnimations) {
        position.jumpTo(0.0);
      } else {
        position.animateTo(
          0.0,
          duration: const Duration(milliseconds: 220),
          curve: Curves.easeOutCubic,
        );
      }
    });
  }

  void _toast(String text, {bool error = false}) {
    if (!mounted) return;
    showAppSnackBar(context, text, error: error);
  }

  Future<void> _playConnectionHaptic({required bool failure}) async {
    try {
      if (failure) {
        await HapticFeedback.mediumImpact();
      } else {
        await HapticFeedback.lightImpact();
      }
    } on MissingPluginException {
      // Haptic feedback is optional on platforms without the plugin.
    } on PlatformException {
      // Haptic feedback must not affect connection results.
    }
  }

  void _handleProfilesVisualEvents(ProfilesState state) {
    final message = state.message;
    if (message != null && message.id != _lastProfilesMessageId) {
      _lastProfilesMessageId = message.id;
      _toast(message.text, error: message.error);
    }
    final summaryEvent = state.pendingSummaryEvent;
    if (summaryEvent != null &&
        summaryEvent.id != _lastSubscriptionSummaryEventId) {
      _lastSubscriptionSummaryEventId = summaryEvent.id;
      unawaited(SubscriptionUpdateDialog.show(context, summaryEvent.summaries));
    }
  }

  void _handleTunnelVisualEvents(TunnelState current) {
    final message = current.message;
    if (message == null || message.id == _lastTunnelMessageId) return;
    _lastTunnelMessageId = message.id;
    final failure = message.failure;
    if (failure != null) {
      unawaited(
        showDialog<void>(
          context: context,
          barrierDismissible: true,
          builder: (_) => TunnelErrorDialog(failure: failure),
        ),
      );
    } else {
      _toast(message.text, error: message.error);
    }
  }

  void _handleLogsStateChange(LogsState current) {
    if (_lastLogsRevision != current.revision) {
      _lastLogsRevision = current.revision;
      _scheduleScrollLogsToEnd();
    }
  }

  Future<void> _openProfilePicker() async {
    final profilesBloc = context.read<ProfilesBloc>();
    final profilesState = profilesBloc.state;
    if (profilesState.loading || !mounted) return;
    final previousActiveId = profilesState.activeProfileId;
    final selectedId = await ProfilePickerSheet.show(
      context,
      profilesBloc: profilesBloc,
      store: widget.locator<ProfileStore>(),
      certificateParser: widget.locator<CertificateParser>(),
      logStore: widget.locator<DiagnosticsLogStore>(),
      isTunnelActive: () => _coordinator.isTunnelActiveForAction,
    );
    if (!mounted || selectedId == null || selectedId == previousActiveId) {
      return;
    }
    if (!_coordinator.isTunnelActiveForAction) {
      return;
    }
    await _coordinator.reconnectToProfile(selectedId);
  }

  Future<void> _pickAppsForVpn() async {
    final t = AppL10n.of(context);
    final splitTunnelSettings = context
        .read<SettingsBloc>()
        .state
        .splitTunnelSettings;
    final isInclusive = splitTunnelSettings.mode == SplitTunnelMode.inclusive;
    final current = splitTunnelSettings.activePackages;
    final vpnClient = widget.locator<VpnClient>();
    final picked = await Navigator.of(context, rootNavigator: true)
        .push<Set<String>>(
          MaterialPageRoute(
            fullscreenDialog: true,
            builder: (ctx) => AppSelectorPage(
              title: isInclusive ? t.appsUsingVpn : t.appsOutsideVpn,
              description: isInclusive
                  ? t.onlySelectedAppsVpn
                  : t.selectedAppsBypass,
              initialSelection: Set<String>.from(current),
              loadApps: vpnClient.listVpnCandidateApps,
              loadIcon: vpnClient.getAppIcon,
            ),
          ),
        );
    if (!mounted || picked == null) return;
    final nextSettings = isInclusive
        ? splitTunnelSettings.copyWith(inclusivePackages: picked.toList())
        : splitTunnelSettings.copyWith(exclusivePackages: picked.toList());
    context.read<SettingsBloc>().add(
      SettingsSplitTunnelSettingsChanged(nextSettings),
    );
  }

  Future<void> _openL2tpSecurityNotice() async {
    widget.locator<DiagnosticsLogStore>().logDart(
      LogLevel.debug,
      'onboarding',
      'Opened L2TP security notice (read-only)',
    );
    await ProtocolSecurityNoticeDialog.show(context);
  }

  Future<void> _openExternalUrl(
    String url, {
    required String invalidMessage,
    required String failureMessage,
  }) async {
    final uri = Uri.tryParse(url);
    if (uri == null) {
      _toast(invalidMessage, error: true);
      return;
    }
    final launched = await launchUrl(uri, mode: LaunchMode.externalApplication);
    if (!launched) {
      _toast(failureMessage, error: true);
    }
  }

  Future<void> _openAppUpdateDialog() async {
    if (_updateDialogOpen || !mounted) return;
    _updateDialogOpen = true;
    try {
      await AppUpdateDialog.show(
        context,
        appUpdateBloc: context.read<AppUpdateBloc>(),
      );
    } finally {
      _updateDialogOpen = false;
    }
  }

  Future<bool?> _showBatteryOptimizationPromptDialog() {
    if (!mounted) return Future<bool?>.value(false);
    return BatteryOptimizationPromptDialog.show(context);
  }

  void _handleMissingProfileTap(ProfilesState profilesState) {
    if (!mounted) return;
    final t = AppL10n.of(context);
    final message = profilesState.profiles.isEmpty
        ? t.createProfileBeforeConnecting
        : t.selectProfileBeforeConnecting;
    _toast(message, error: true);
    widget.locator<DiagnosticsLogStore>().logDart(
      LogLevel.warning,
      'tunnel',
      'Connect blocked: no active profile',
    );
  }

  Future<void> _handleMissingSecrets(Profile profile) async {
    if (!mounted) return;
    final t = AppL10n.of(context);
    _toast(
      t.savedSecretsUnreadableForProfile(profile.displayName),
      error: true,
    );
    widget.locator<DiagnosticsLogStore>().logDart(
      LogLevel.warning,
      'tunnel',
      'Connect blocked: secrets unreadable profile=${profile.id}',
    );
    final profilesBloc = context.read<ProfilesBloc>();
    final saved = await ProfileEditorSheet.show(
      context,
      profileId: profile.id,
      store: widget.locator<ProfileStore>(),
      certificateParser: widget.locator<CertificateParser>(),
      logStore: widget.locator<DiagnosticsLogStore>(),
    );
    if (!mounted || !saved) return;
    final refreshResult = profilesBloc.stream
        .firstWhere((state) {
          return !state.loading &&
              state.activeProfileId == profile.id &&
              state.profiles.any((p) => p.id == profile.id);
        })
        .timeout(const Duration(seconds: 5));
    profilesBloc.add(ProfilesRefreshRequested(preferredActiveId: profile.id));
    try {
      await refreshResult;
    } on TimeoutException {
      if (!mounted) return;
      _toast(AppL10n.of(context).profileRefreshTimedOut, error: true);
    }
  }

  Future<bool> _promptIncludeTombstone() async {
    final result = await showDialog<bool>(
      context: context,
      builder: (ctx) {
        final t = AppL10n.of(ctx);
        return AlertDialog(
          scrollable: true,
          title: Text(t.includeNativeCrashDumpTitle),
          content: Text(t.includeNativeCrashDumpBody),
          actions: [
            FilledButton(
              autofocus: true,
              onPressed: () => Navigator.pop(ctx, false),
              child: Text(t.noLabel),
            ),
            TextButton(
              onPressed: () => Navigator.pop(ctx, true),
              child: Text(t.yesLabel),
            ),
          ],
        );
      },
    );
    return result ?? false;
  }

  Future<void> _shareDebugLogs(LogsState logsState) async {
    final t = AppL10n.of(context);
    try {
      final bridge = DiagnosticsBridge.instance;
      var includeTombstone = false;
      if (await bridge.hasTombstone()) {
        if (!mounted) return;
        includeTombstone = await _promptIncludeTombstone();
        if (!mounted) return;
      }
      final paths = await bridge.exportLogs(includeTombstone: includeTombstone);
      if (paths.isEmpty) {
        _toast(t.noDebugLogsToShare);
        return;
      }
      await SharePlus.instance.share(
        ShareParams(
          files: paths.map((path) => XFile(path)).toList(growable: false),
          title: t.shareDebugLogsTitle,
        ),
      );
      widget.locator<DiagnosticsLogStore>().logDart(
        LogLevel.debug,
        'logs',
        'Shared debug logs files=${paths.length} includeTombstone=$includeTombstone',
      );
      _toast(t.preparedDebugLogArchive);
    } catch (error) {
      widget.locator<DiagnosticsLogStore>().logDart(
        LogLevel.warning,
        'logs',
        'Share debug logs failed error=${error.runtimeType}',
      );
      _toast(t.couldNotShareDebugLogs, error: true);
    }
  }

  void _clearLogs() {
    context.read<LogsBloc>().add(const LogsCleared());
    setState(() => _logsStickToBottom = true);
    _toast(AppL10n.of(context).logsCleared);
  }

  String _connectButtonLabel(
    AppLocalizations t,
    TunnelState tunnelState,
    bool hasActiveProfile,
    ConnectionMode connectionMode,
  ) {
    if (tunnelState.stopRequested && tunnelState.tunnelUp) {
      return t.disconnecting;
    }
    if (tunnelState.stopRequested) return t.canceling;
    if (tunnelState.busy && tunnelState.tunnelUp) return t.disconnecting;
    if (tunnelState.recoveryPhase == TunnelRecoveryPhase.waitingForNetwork) {
      return t.waitingForNetwork;
    }
    if (tunnelState.recoveryPhase == TunnelRecoveryPhase.reconnecting) {
      return t.reconnecting;
    }
    if (tunnelState.awaitingTunnel && !tunnelState.tunnelUp) {
      return t.connecting;
    }
    if (tunnelState.busy) return t.working;
    if (tunnelState.tunnelUp) {
      return connectionMode == ConnectionMode.proxyOnly
          ? t.proxyReady
          : t.connected;
    }
    if (!hasActiveProfile) return t.selectProfile;
    return t.ready;
  }

  String _connectivityBadgeLabel(
    AppLocalizations t,
    ConnectivityProbeState state,
  ) {
    return switch (state.badgeState) {
      ProbeBadgeState.idle => t.tapToCheck,
      ProbeBadgeState.checking => t.checking,
      ProbeBadgeState.success => () {
        final suffix = state.stackSuffix;
        return suffix == null
            ? '${state.latencyMs ?? 0} ms'
            : '${state.latencyMs ?? 0} ms · $suffix';
      }(),
      ProbeBadgeState.failure => t.unreachable,
    };
  }

  @override
  Widget build(BuildContext context) {
    final profilesState = context.watch<ProfilesBloc>().state;
    final settingsState = context.watch<SettingsBloc>().state;
    final updateState = context.watch<AppUpdateBloc>().state;
    final tunnelState = context.watch<TunnelBloc>().state;
    final probeState = context.watch<NetworkProbeBloc>().state;
    final appThemeState = context.watch<AppThemeBloc>().state;
    final t = AppL10n.of(context);
    final languageController = AppLanguageController.of(context);
    final disableAnimations = MediaQuery.disableAnimationsOf(context);
    final isRtl = Directionality.of(context) == TextDirection.rtl;
    final effectiveSlideDir = (_navSlideDirection * (isRtl ? -1 : 1))
        .toDouble();
    final navBarScale = MediaQuery.textScalerOf(
      context,
    ).scale(1.0).clamp(1.0, 1.3);
    final navBarHeight = (80 * navBarScale).roundToDouble();
    final highContrast = MediaQuery.highContrastOf(context);

    final effectiveProfileId = profilesState.hasActiveProfile
        ? profilesState.activeProfileId
        : null;
    Profile? activeProfile;
    if (effectiveProfileId != null) {
      for (final profile in profilesState.profiles) {
        if (profile.id == effectiveProfileId) {
          activeProfile = profile;
          break;
        }
      }
    }
    final profileSummaryTitle = activeProfile != null
        ? activeProfile.displayName
        : (profilesState.profiles.isEmpty ? t.noSavedProfile : t.quickConnect);
    final profileSummarySubtitle = activeProfile != null
        ? activeProfile.server
        : (profilesState.profiles.isEmpty
              ? t.createFirstProfile
              : t.selectSavedProfile);
    final appBarTitle = switch (_navIndex) {
      0 => t.appTitle,
      1 => t.logs,
      _ => t.settings,
    };

    return MultiBlocListener(
      listeners: [
        BlocListener<ProfilesBloc, ProfilesState>(
          listenWhen: (previous, current) =>
              previous.message != current.message ||
              previous.pendingSummaryEvent != current.pendingSummaryEvent,
          listener: (context, state) => _handleProfilesVisualEvents(state),
        ),
        BlocListener<TunnelBloc, TunnelState>(
          listenWhen: (previous, current) =>
              previous.message != current.message,
          listener: (context, state) => _handleTunnelVisualEvents(state),
        ),
        BlocListener<LogsBloc, LogsState>(
          listenWhen: (previous, current) =>
              previous.revision != current.revision,
          listener: (context, state) => _handleLogsStateChange(state),
        ),
        BlocListener<SettingsBloc, SettingsState>(
          listenWhen: (previous, current) =>
              previous.message != current.message,
          listener: (context, state) {
            final message = state.message;
            if (message != null && message.id != _lastSettingsMessageId) {
              _lastSettingsMessageId = message.id;
              _toast(message.text, error: message.error);
            }
          },
        ),
        BlocListener<AppUpdateBloc, AppUpdateState>(
          listenWhen: (previous, current) =>
              previous.message != current.message ||
              previous.promptId != current.promptId,
          listener: (context, state) {
            final message = state.message;
            if (message != null && message.id != _lastUpdateMessageId) {
              _lastUpdateMessageId = message.id;
              _toast(message.text, error: message.error);
            }
            if (state.updaterEnabled &&
                state.promptId != _lastUpdatePromptId &&
                state.downloadState.phase != AppUpdateDialogPhase.idle) {
              _lastUpdatePromptId = state.promptId;
              unawaited(_openAppUpdateDialog());
            }
          },
        ),
      ],
      child: PopScope<void>(
        canPop: _navIndex == 0,
        onPopInvokedWithResult: (didPop, result) {
          if (didPop || _navIndex == 0) return;
          _setNavIndex(0);
        },
        child: Scaffold(
          appBar: AppBar(
            title: AnimatedSwitcher(
              duration: disableAnimations
                  ? Duration.zero
                  : const Duration(milliseconds: 200),
              switchInCurve: Curves.easeOutCubic,
              switchOutCurve: Curves.easeInCubic,
              layoutBuilder: (currentChild, previousChildren) => Stack(
                alignment: AlignmentDirectional.centerStart,
                children: <Widget>[...previousChildren, ?currentChild],
              ),
              transitionBuilder: (child, animation) => disableAnimations
                  ? child
                  : FadeTransition(opacity: animation, child: child),
              child: Text(appBarTitle, key: ValueKey<String>(appBarTitle)),
            ),
            actions: [
              AnimatedSwitcher(
                duration: disableAnimations
                    ? Duration.zero
                    : const Duration(milliseconds: 200),
                switchInCurve: Curves.easeOutCubic,
                switchOutCurve: Curves.easeInCubic,
                transitionBuilder: (child, animation) {
                  if (disableAnimations) return child;
                  final isIncoming =
                      child.key == ValueKey<bool>(_navIndex == 1) &&
                      animation.status != AnimationStatus.reverse;
                  final fade = FadeTransition(opacity: animation, child: child);
                  if (isIncoming) return fade;
                  return IgnorePointer(child: ExcludeSemantics(child: fade));
                },
                child: _navIndex == 1
                    ? BlocBuilder<LogsBloc, LogsState>(
                        key: const ValueKey<bool>(true),
                        builder: (context, logsState) {
                          final hasDebugLogs = logsState.entries.isNotEmpty;
                          final compactActions =
                              MediaQuery.textScalerOf(context).scale(14) > 18;
                          return Padding(
                            padding: const EdgeInsetsDirectional.only(end: 4),
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                PopupMenuButton<LogDisplayLevel>(
                                  tooltip: t.logLevel,
                                  initialValue: logsState.level,
                                  onSelected: (level) => context
                                      .read<LogsBloc>()
                                      .add(LogsLevelChangeRequested(level)),
                                  itemBuilder: (context) => const [
                                    PopupMenuItem<LogDisplayLevel>(
                                      value: LogDisplayLevel.info,
                                      child: Text('INFO'),
                                    ),
                                    PopupMenuItem<LogDisplayLevel>(
                                      value: LogDisplayLevel.warning,
                                      child: Text('WARNING'),
                                    ),
                                    PopupMenuItem<LogDisplayLevel>(
                                      value: LogDisplayLevel.error,
                                      child: Text('ERROR'),
                                    ),
                                    PopupMenuItem<LogDisplayLevel>(
                                      value: LogDisplayLevel.debug,
                                      child: Text('DEBUG'),
                                    ),
                                  ],
                                  child: ConstrainedBox(
                                    constraints: const BoxConstraints(
                                      minWidth: 48,
                                      minHeight: 48,
                                    ),
                                    child: Padding(
                                      padding: const EdgeInsets.symmetric(
                                        horizontal: 8,
                                        vertical: 8,
                                      ),
                                      child: Row(
                                        mainAxisSize: MainAxisSize.min,
                                        children: [
                                          const Icon(
                                            Icons.filter_list_rounded,
                                            size: 20,
                                          ),
                                          if (!compactActions) ...[
                                            const SizedBox(width: 6),
                                            Text(
                                              logsState.levelLabel,
                                              style: Theme.of(context)
                                                  .textTheme
                                                  .labelMedium
                                                  ?.copyWith(
                                                    color: Theme.of(context)
                                                        .colorScheme
                                                        .onSurfaceVariant,
                                                  ),
                                            ),
                                          ],
                                        ],
                                      ),
                                    ),
                                  ),
                                ),
                                if (compactActions)
                                  PopupMenuButton<String>(
                                    tooltip: MaterialLocalizations.of(
                                      context,
                                    ).moreButtonTooltip,
                                    onSelected: (action) {
                                      switch (action) {
                                        case 'wrap':
                                          context.read<LogsBloc>().add(
                                            const LogsWordWrapToggled(),
                                          );
                                        case 'share':
                                          if (hasDebugLogs) {
                                            _shareDebugLogs(logsState);
                                          }
                                        case 'clear':
                                          if (hasDebugLogs) {
                                            _clearLogs();
                                          }
                                      }
                                    },
                                    itemBuilder: (context) => [
                                      PopupMenuItem<String>(
                                        value: 'wrap',
                                        child: Text(
                                          logsState.wordWrap
                                              ? t.wordWrapOff
                                              : t.wordWrapOn,
                                        ),
                                      ),
                                      PopupMenuItem<String>(
                                        value: 'share',
                                        enabled: hasDebugLogs,
                                        child: Text(t.shareDebugLogs),
                                      ),
                                      PopupMenuItem<String>(
                                        value: 'clear',
                                        enabled: hasDebugLogs,
                                        child: Text(t.clear),
                                      ),
                                    ],
                                    icon: const Icon(Icons.more_vert),
                                  )
                                else ...[
                                  IconButton(
                                    tooltip: logsState.wordWrap
                                        ? t.wordWrapOff
                                        : t.wordWrapOn,
                                    onPressed: () => context
                                        .read<LogsBloc>()
                                        .add(const LogsWordWrapToggled()),
                                    icon: Icon(
                                      logsState.wordWrap
                                          ? Icons.wrap_text
                                          : Icons.swap_horiz,
                                    ),
                                  ),
                                  IconButton(
                                    tooltip: t.shareDebugLogs,
                                    onPressed: hasDebugLogs
                                        ? () => _shareDebugLogs(logsState)
                                        : null,
                                    icon: const Icon(Icons.ios_share_rounded),
                                  ),
                                  IconButton(
                                    tooltip: t.clear,
                                    onPressed: logsState.entries.isEmpty
                                        ? null
                                        : _clearLogs,
                                    icon: const Icon(Icons.delete_outline),
                                  ),
                                ],
                              ],
                            ),
                          );
                        },
                      )
                    : const SizedBox.shrink(key: ValueKey<bool>(false)),
              ),
            ],
          ),
          body: Padding(
            padding: const EdgeInsets.only(top: 12),
            child: ClipRect(
              child: AnimatedSwitcher(
                duration: disableAnimations
                    ? Duration.zero
                    : const Duration(milliseconds: 280),
                switchInCurve: Curves.easeOutCubic,
                switchOutCurve: Curves.easeInCubic,
                layoutBuilder: (currentChild, previousChildren) => Stack(
                  fit: StackFit.expand,
                  alignment: Alignment.topCenter,
                  children: <Widget>[...previousChildren, ?currentChild],
                ),
                transitionBuilder: (child, animation) => buildHomeTabTransition(
                  child: child,
                  animation: animation,
                  activeIndex: _navIndex,
                  slideDirection: effectiveSlideDir,
                  disableAnimations: disableAnimations,
                ),
                child: SizedBox.expand(
                  key: ValueKey<int>(_navIndex),
                  child: Material(
                    color: Theme.of(context).colorScheme.surface,
                    child: switch (_navIndex) {
                      0 => Align(
                        alignment: Alignment.topCenter,
                        child: ConnectionPanel(
                          profile: ConnectionProfileView(
                            loading: profilesState.loading,
                            summaryTitle: profileSummaryTitle,
                            summarySubtitle: profileSummarySubtitle,
                            protocol: activeProfile?.protocol,
                            canStartConnection:
                                !settingsState.loading &&
                                profilesState.hasActiveProfile,
                          ),
                          tunnel: ConnectionTunnelView(
                            connectionMode: settingsState.connectionMode,
                            busy: tunnelState.busy,
                            tunnelUp: tunnelState.tunnelUp,
                            awaitingTunnel: tunnelState.awaitingTunnel,
                            stopRequested: tunnelState.stopRequested,
                            recoveryPhase: tunnelState.recoveryPhase,
                            statusLabel: _connectButtonLabel(
                              t,
                              tunnelState,
                              profilesState.hasActiveProfile,
                              settingsState.connectionMode,
                            ),
                          ),
                          probes: ConnectionProbesView(
                            connectivityEnabled:
                                settingsState.connectivityCheckSettings.enabled,
                            connectivityBadgeState:
                                probeState.connectivity.badgeState,
                            connectivityBadgeLabel: _connectivityBadgeLabel(
                              t,
                              probeState.connectivity,
                            ),
                            connectivityRunId: probeState.connectivity.runId,
                            ipCheckEnabled:
                                settingsState.ipCheckSettings.enabled,
                            ipBadgeState: probeState.ipCheck.badgeState,
                            ipv4Address: probeState.ipCheck.ipv4,
                            ipv6Address: probeState.ipCheck.ipv6,
                            ipv4Probed: probeState.ipCheck.ipv4Probed,
                            ipv6Probed: probeState.ipCheck.ipv6Probed,
                            ipRunId: probeState.ipCheck.runId,
                          ),
                          actions: ConnectionPanelActions(
                            onOpenProfilePicker: _openProfilePicker,
                            onPrimary: _coordinator.primaryAction,
                            onUnavailablePrimaryTap: () =>
                                _handleMissingProfileTap(profilesState),
                            onConnectivityTap:
                                _coordinator.triggerConnectivityCheck,
                            onIpCheckTap: _coordinator.triggerIpCheck,
                            onCopyIp: (ip) {
                              unawaited(
                                Clipboard.setData(ClipboardData(text: ip)),
                              );
                              _toast(t.ipCopied);
                            },
                          ),
                          colorScheme: Theme.of(context).colorScheme,
                          textTheme: Theme.of(context).textTheme,
                        ),
                      ),
                      1 => BlocBuilder<LogsBloc, LogsState>(
                        builder: (context, logsState) => LogsPanel(
                          logs: logsState.visibleLogs,
                          scrollController: _logsScroll,
                          colorScheme: Theme.of(context).colorScheme,
                          textTheme: Theme.of(context).textTheme,
                          stickToBottom: _logsStickToBottom,
                          onJumpToLatest: _jumpLogsToBottom,
                          wordWrap: logsState.wordWrap,
                          hasAnyLogs: logsState.entries.isNotEmpty,
                        ),
                      ),
                      _ => SettingsPanel(
                        general: SettingsGeneralView(
                          selectedLocale: languageController.locale,
                          themeMode: appThemeState.themeMode,
                          connectionHapticsEnabled:
                              settingsState.connectionHapticsEnabled,
                          batteryOptimizationStatus:
                              settingsState.batteryOptimizationStatus,
                          batteryOptimizationBusy:
                              settingsState.batteryOptimizationBusy,
                        ),
                        connection: SettingsConnectionView(
                          connectionMode: settingsState.connectionMode,
                          splitTunnelSettings:
                              settingsState.splitTunnelSettings,
                          proxySettings: settingsState.proxySettings,
                          allowDirectLan: settingsState.allowDirectLan,
                          proxyExposure: tunnelState.proxyExposure,
                          connectivityCheckSettings:
                              settingsState.connectivityCheckSettings,
                          ipCheckSettings: settingsState.ipCheckSettings,
                          routingLocked:
                              profilesState.loading ||
                              tunnelState.isBusyOrActive,
                        ),
                        about: SettingsAboutView(
                          installedVersion: updateState.installedVersion,
                          installedVersionError:
                              updateState.installedVersionError,
                          updaterEnabled: updateState.updaterEnabled,
                          autoUpdateCheckEnabled:
                              updateState.autoUpdateCheckEnabled,
                          updateCheckConsentGranted:
                              updateState.updateCheckConsentGranted,
                          appUpdateStatus: updateState.status,
                          latestReleaseVersion:
                              updateState.latestReleaseVersion,
                          updateErrorMessage: updateState.errorMessage,
                          updateErrorKind: updateState.errorKind,
                          updateErrorStatusCode: updateState.errorStatusCode,
                        ),
                        actions: SettingsPanelActions(
                          onLocaleChanged: languageController.setLocale,
                          onThemeModeChanged: (mode) => context
                              .read<AppThemeBloc>()
                              .add(AppThemeChanged(mode)),
                          onConnectionHapticsChanged: (enabled) => context
                              .read<SettingsBloc>()
                              .add(SettingsConnectionHapticsChanged(enabled)),
                          onAutoUpdateCheckChanged:
                              (enabled, {grantConsent = false}) =>
                                  context.read<AppUpdateBloc>().add(
                                    AppUpdateAutoCheckChanged(
                                      enabled,
                                      grantConsent: grantConsent,
                                    ),
                                  ),
                          onDebugUpdateTest: kDebugMode
                              ? () => context.read<AppUpdateBloc>().add(
                                  const AppUpdateDebugTestRequested(),
                                )
                              : null,
                          onConnectionModeChanged: (mode) => context
                              .read<SettingsBloc>()
                              .add(SettingsConnectionModeChanged(mode)),
                          onSplitTunnelSettingsChanged: (settings) =>
                              context.read<SettingsBloc>().add(
                                SettingsSplitTunnelSettingsChanged(settings),
                              ),
                          onProxySettingsChanged: (settings) => context
                              .read<SettingsBloc>()
                              .add(SettingsProxySettingsChanged(settings)),
                          onAllowDirectLanChanged: (enabled) => context
                              .read<SettingsBloc>()
                              .add(SettingsAllowDirectLanChanged(enabled)),
                          onCheckProxyPortAvailable:
                              (port, {required allowLan}) => widget
                                  .locator<VpnClient>()
                                  .checkProxyPortAvailable(
                                    port,
                                    allowLanConnections: allowLan,
                                  ),
                          onConnectivityCheckSettingsChanged: (settings) {
                            if (!mounted) return;
                            context.read<SettingsBloc>().add(
                              SettingsConnectivityCheckSettingsChanged(
                                settings,
                              ),
                            );
                          },
                          onIpCheckSettingsChanged: (settings) {
                            if (!mounted) return;
                            context.read<SettingsBloc>().add(
                              SettingsIpCheckSettingsChanged(settings),
                            );
                          },
                          onRequestBatteryOptimization: () =>
                              context.read<SettingsBloc>().add(
                                const SettingsBatteryOptimizationRequestPressed(),
                              ),
                          onChooseApps: _pickAppsForVpn,
                          onOpenL2tpSecurityNotice: _openL2tpSecurityNotice,
                          onRefreshVersionCheck: () =>
                              context.read<AppUpdateBloc>().add(
                                updateState.updateCheckConsentGranted
                                    ? const AppUpdateCheckRequested()
                                    : const AppUpdateConsentGranted(),
                              ),
                          onOpenTelegram: () => _openExternalUrl(
                            _kTelegramUrl,
                            invalidMessage: t.telegramLinkInvalid,
                            failureMessage: t.couldNotOpenTelegram,
                          ),
                          onOpenGithub: () => _openExternalUrl(
                            _kProjectGithubUrl,
                            invalidMessage: t.githubLinkInvalid,
                            failureMessage: t.couldNotOpenGithub,
                          ),
                        ),
                        colorScheme: Theme.of(context).colorScheme,
                        textTheme: Theme.of(context).textTheme,
                      ),
                    },
                  ),
                ),
              ),
            ),
          ),
          bottomNavigationBar: DecoratedBox(
            position: DecorationPosition.foreground,
            decoration: BoxDecoration(
              border: highContrast
                  ? Border(
                      top: BorderSide(
                        color: Theme.of(context).colorScheme.outline,
                        width: 1,
                      ),
                    )
                  : null,
            ),
            child: NavigationBar(
              selectedIndex: _navIndex,
              onDestinationSelected: _setNavIndex,
              height: navBarHeight,
              animationDuration: disableAnimations
                  ? Duration.zero
                  : const Duration(milliseconds: 300),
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
          ),
        ),
      ),
    );
  }
}

/// Horizontal slide transition for top-level home tabs that keeps exiting
/// tabs non-interactive while ensuring incoming tabs stay clickable from frame 0.
@visibleForTesting
Widget buildHomeTabTransition({
  required Widget child,
  required Animation<double> animation,
  required int activeIndex,
  required double slideDirection,
  required bool disableAnimations,
}) {
  if (disableAnimations) return child;
  final isIncoming =
      child.key == ValueKey<int>(activeIndex) &&
      animation.status != AnimationStatus.reverse;
  final beginOffset = Offset(isIncoming ? slideDirection : -slideDirection, 0);
  final slide = SlideTransition(
    position: Tween<Offset>(
      begin: beginOffset,
      end: Offset.zero,
    ).animate(animation),
    child: child,
  );
  if (isIncoming) return slide;
  return IgnorePointer(child: ExcludeSemantics(child: slide));
}
