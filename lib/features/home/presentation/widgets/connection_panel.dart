import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/rendering.dart';
import 'package:material_ui/material_ui.dart';

import 'package:tunnel_forge/app/theme/app_theme.dart';
import 'package:tunnel_forge/app/ui/m3_surface_group.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/network_probe_bloc.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/tunnel_bloc.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

enum _ConnectionVisualState {
  idle,
  unavailable,
  connecting,
  connected,
  disconnecting,
}

class ConnectionProfileView {
  const ConnectionProfileView({
    required this.loading,
    required this.summaryTitle,
    required this.summarySubtitle,
    this.protocol,
    required this.canStartConnection,
  });

  final bool loading;
  final String summaryTitle;
  final String summarySubtitle;
  final TunnelProtocol? protocol;
  final bool canStartConnection;
}

class ConnectionTunnelView {
  const ConnectionTunnelView({
    this.connectionMode = ConnectionMode.vpnTunnel,
    required this.busy,
    required this.tunnelUp,
    required this.awaitingTunnel,
    required this.stopRequested,
    this.recoveryPhase = TunnelRecoveryPhase.none,
    required this.statusLabel,
  });

  final ConnectionMode connectionMode;
  final bool busy;
  final bool tunnelUp;
  final bool awaitingTunnel;
  final bool stopRequested;
  final TunnelRecoveryPhase recoveryPhase;
  final String statusLabel;
}

class ConnectionProbesView {
  const ConnectionProbesView({
    this.connectivityEnabled = true,
    this.connectivityBadgeState = ProbeBadgeState.idle,
    this.connectivityBadgeLabel = '',
    this.connectivityRunId = 0,
    this.ipCheckEnabled = false,
    this.ipBadgeState = ProbeBadgeState.idle,
    this.ipv4Address,
    this.ipv6Address,
    this.ipv4Probed = false,
    this.ipv6Probed = false,
    this.ipRunId = 0,
  });

  final bool connectivityEnabled;
  final ProbeBadgeState connectivityBadgeState;
  final String connectivityBadgeLabel;
  final int connectivityRunId;
  final bool ipCheckEnabled;
  final ProbeBadgeState ipBadgeState;
  final String? ipv4Address;
  final String? ipv6Address;
  final bool ipv4Probed;
  final bool ipv6Probed;
  final int ipRunId;
}

class ConnectionPanelActions {
  const ConnectionPanelActions({
    required this.onOpenProfilePicker,
    required this.onPrimary,
    required this.onUnavailablePrimaryTap,
    required this.onConnectivityTap,
    this.onIpCheckTap,
    this.onCopyIp,
  });

  final FutureOr<void> Function() onOpenProfilePicker;
  final VoidCallback onPrimary;
  final VoidCallback onUnavailablePrimaryTap;
  final VoidCallback onConnectivityTap;
  final VoidCallback? onIpCheckTap;
  final ValueChanged<String>? onCopyIp;
}

const _kConnectionAnimationDuration = Duration(milliseconds: 520);
const _kConnectionAnimationCurve = Curves.easeInOutCubic;
const _kConnectRingSize = 172.0;
const _kPanelTopPadding = 12.0;
const _kPanelBottomPadding = 16.0;
const _kMinPickerToButtonGap = 20.0;
const _kCardResizeAnimationDuration = Duration(milliseconds: 240);

class _ProfilePickerTile extends StatefulWidget {
  const _ProfilePickerTile({
    required this.enabled,
    required this.title,
    required this.subtitle,
    this.protocol,
    required this.activeProfileLabel,
    required this.onTap,
    required this.colorScheme,
    required this.textTheme,
  });

  final bool enabled;
  final String title;
  final String subtitle;
  final TunnelProtocol? protocol;
  final String activeProfileLabel;
  final FutureOr<void> Function() onTap;
  final ColorScheme colorScheme;
  final TextTheme textTheme;

  @override
  State<_ProfilePickerTile> createState() => _ProfilePickerTileState();
}

class _ProfilePickerTileState extends State<_ProfilePickerTile> {
  bool _open = false;

  Future<void> _handleTap() async {
    if (!widget.enabled || _open) return;
    setState(() => _open = true);
    try {
      await widget.onTap();
    } finally {
      if (mounted) setState(() => _open = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final colorScheme = widget.colorScheme;
    final textTheme = widget.textTheme;
    final disableAnimations = MediaQuery.disableAnimationsOf(context);
    return MergeSemantics(
      child: Semantics(
        button: true,
        enabled: widget.enabled,
        child: Material(
          color: colorScheme.surfaceContainer,
          surfaceTintColor: Colors.transparent,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(24),
            side: m3GroupBorderSide(context),
          ),
          clipBehavior: Clip.antiAlias,
          child: InkWell(
            key: const Key('profile_picker_tile'),
            onTap: widget.enabled ? _handleTap : null,
            borderRadius: BorderRadius.circular(24),
            child: ConstrainedBox(
              constraints: const BoxConstraints(minHeight: 48),
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 14,
                  vertical: 12,
                ),
                child: Row(
                  children: [
                    ExcludeSemantics(
                      child: Container(
                        width: 40,
                        height: 40,
                        decoration: BoxDecoration(
                          color: colorScheme.surfaceContainerHigh,
                          borderRadius: BorderRadius.circular(14),
                        ),
                        alignment: Alignment.center,
                        child: Icon(
                          Icons.dns_rounded,
                          color: colorScheme.onSurfaceVariant,
                          size: 22,
                        ),
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            widget.activeProfileLabel,
                            style: textTheme.labelMedium?.copyWith(
                              color: colorScheme.onSurfaceVariant,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Wrap(
                            crossAxisAlignment: WrapCrossAlignment.center,
                            spacing: 8,
                            runSpacing: 4,
                            children: [
                              Text(
                                widget.title,
                                style: textTheme.titleSmall?.copyWith(
                                  fontWeight: FontWeight.w600,
                                ),
                                maxLines: 2,
                                overflow: TextOverflow.ellipsis,
                              ),
                              if (widget.protocol != null)
                                Container(
                                  key: const Key(
                                    'active_profile_protocol_badge',
                                  ),
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 8,
                                    vertical: 3,
                                  ),
                                  decoration: ShapeDecoration(
                                    color: colorScheme.surfaceContainerHighest,
                                    shape: const StadiumBorder(),
                                  ),
                                  child: Text(
                                    widget.protocol!.shortLabel,
                                    style: textTheme.labelSmall?.copyWith(
                                      color: colorScheme.onSurfaceVariant,
                                      fontWeight: FontWeight.w700,
                                    ),
                                  ),
                                ),
                            ],
                          ),
                          const SizedBox(height: 2),
                          Text(
                            widget.subtitle,
                            style: textTheme.bodySmall?.copyWith(
                              color: colorScheme.onSurfaceVariant,
                            ),
                            maxLines: 2,
                            overflow: TextOverflow.ellipsis,
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 8),
                    ExcludeSemantics(
                      child: Container(
                        width: 34,
                        height: 34,
                        decoration: BoxDecoration(
                          color: colorScheme.surfaceContainerHigh,
                          shape: BoxShape.circle,
                        ),
                        alignment: Alignment.center,
                        child: AnimatedSwitcher(
                          duration: disableAnimations
                              ? Duration.zero
                              : const Duration(milliseconds: 160),
                          switchInCurve: Curves.easeOutCubic,
                          switchOutCurve: Curves.easeInCubic,
                          child: Icon(
                            _open
                                ? Icons.keyboard_arrow_up
                                : Icons.keyboard_arrow_down,
                            key: ValueKey<bool>(_open),
                            size: 20,
                            color: widget.enabled
                                ? colorScheme.onSurfaceVariant
                                : colorScheme.outline,
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// VPN tab: active profile summary and the large connect / disconnect control.
class ConnectionPanel extends StatefulWidget {
  const ConnectionPanel({
    super.key,
    required this.profile,
    required this.tunnel,
    this.probes = const ConnectionProbesView(),
    required this.actions,
    required this.colorScheme,
    required this.textTheme,
  });

  final ConnectionProfileView profile;
  final ConnectionTunnelView tunnel;
  final ConnectionProbesView probes;
  final ConnectionPanelActions actions;
  final ColorScheme colorScheme;
  final TextTheme textTheme;

  @override
  State<ConnectionPanel> createState() => _ConnectionPanelState();
}

class _ConnectionPanelState extends State<ConnectionPanel>
    with TickerProviderStateMixin {
  late final AnimationController _cardController;
  late final CurvedAnimation _cardAnimation;
  late final AnimationController _pulseController;
  Widget? _cachedNetworkCard;
  bool _disableAnimations = false;

  bool get _showConnectivity =>
      widget.probes.connectivityEnabled &&
      widget.tunnel.tunnelUp &&
      !widget.tunnel.busy &&
      !widget.tunnel.stopRequested;

  bool get _showIpCheck =>
      widget.probes.ipCheckEnabled &&
      widget.tunnel.tunnelUp &&
      !widget.tunnel.busy &&
      !widget.tunnel.stopRequested;

  bool get _showNetworkCard => _showConnectivity || _showIpCheck;

  @override
  void initState() {
    super.initState();
    _cardController = AnimationController(
      vsync: this,
      duration: _kConnectionAnimationDuration,
      value: _showNetworkCard ? 1.0 : 0.0,
    );
    _cardAnimation = CurvedAnimation(
      parent: _cardController,
      curve: _kConnectionAnimationCurve,
      reverseCurve: _kConnectionAnimationCurve,
    );
    _cardController.addStatusListener((status) {
      if (status == AnimationStatus.dismissed &&
          !_showNetworkCard &&
          _cachedNetworkCard != null &&
          mounted) {
        setState(() => _cachedNetworkCard = null);
      }
    });
    _pulseController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1400),
    );
  }

  void _syncPulse(bool shouldPulse) {
    if (shouldPulse && !_disableAnimations) {
      if (!_pulseController.isAnimating) {
        unawaited(_pulseController.repeat(reverse: true));
      }
    } else if (_pulseController.isAnimating || _pulseController.value != 0.0) {
      _pulseController
        ..stop()
        ..value = 0.0;
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final disableAnimations = MediaQuery.disableAnimationsOf(context);
    if (disableAnimations != _disableAnimations) {
      _disableAnimations = disableAnimations;
      if (_disableAnimations) {
        _cardController.value = _showNetworkCard ? 1.0 : 0.0;
        if (!_showNetworkCard) {
          _cachedNetworkCard = null;
        }
      }
    }
  }

  @override
  void didUpdateWidget(covariant ConnectionPanel oldWidget) {
    super.didUpdateWidget(oldWidget);
    final showCard = _showNetworkCard;
    if (_disableAnimations) {
      _cardController.value = showCard ? 1.0 : 0.0;
      if (!showCard) {
        _cachedNetworkCard = null;
      }
      return;
    }
    if (showCard) {
      if (_cardController.status != AnimationStatus.forward &&
          _cardController.value < 1.0) {
        unawaited(_cardController.forward());
      }
    } else if (_cardController.status != AnimationStatus.reverse &&
        _cardController.value > 0.0) {
      unawaited(_cardController.reverse());
    }
  }

  @override
  void dispose() {
    _pulseController.dispose();
    _cardAnimation.dispose();
    _cardController.dispose();
    super.dispose();
  }

  Widget _buildNetworkCheckCard({
    required AppLocalizations t,
    required AppSemanticColors semanticColors,
  }) {
    final probes = widget.probes;
    return _NetworkCheckCard(
      showConnectivity: _showConnectivity,
      connectivityBadgeState: probes.connectivityBadgeState,
      connectivityBadgeLabel: probes.connectivityBadgeLabel,
      connectivityCheckRunId: probes.connectivityRunId,
      onConnectivityTap: widget.actions.onConnectivityTap,
      showIpCheck: _showIpCheck,
      ipCheckBadgeState: probes.ipBadgeState,
      ipv4Address: probes.ipv4Address,
      ipv6Address: probes.ipv6Address,
      ipv4Probed: probes.ipv4Probed,
      ipv6Probed: probes.ipv6Probed,
      ipCheckRunId: probes.ipRunId,
      onIpCheckTap: widget.actions.onIpCheckTap,
      onCopyIp: widget.actions.onCopyIp,
      colorScheme: widget.colorScheme,
      semanticColors: semanticColors,
      textTheme: widget.textTheme,
      l10n: t,
    );
  }

  @override
  Widget build(BuildContext context) {
    final profile = widget.profile;
    final tunnel = widget.tunnel;
    final actions = widget.actions;
    final pickerEnabled = !profile.loading;
    final profileMissing =
        !profile.canStartConnection &&
        !tunnel.tunnelUp &&
        !tunnel.awaitingTunnel;
    final waitingToConnect = tunnel.awaitingTunnel && !tunnel.tunnelUp;
    final waitingForNetwork =
        waitingToConnect &&
        !tunnel.stopRequested &&
        !tunnel.busy &&
        tunnel.recoveryPhase == TunnelRecoveryPhase.waitingForNetwork;
    final locked = tunnel.busy || tunnel.stopRequested;
    final showProgress =
        tunnel.busy || waitingToConnect || tunnel.stopRequested;
    final theme = Theme.of(context);
    final t = AppL10n.of(context);
    final disableAnimations = MediaQuery.disableAnimationsOf(context);
    final animDuration = disableAnimations
        ? Duration.zero
        : _kConnectionAnimationDuration;
    final semanticColors =
        theme.extension<AppSemanticColors>() ??
        AppSemanticColors.fallback(theme.brightness);
    final visualState = tunnel.stopRequested
        ? _ConnectionVisualState.disconnecting
        : tunnel.tunnelUp
        ? (tunnel.busy
              ? _ConnectionVisualState.disconnecting
              : _ConnectionVisualState.connected)
        : (waitingToConnect || tunnel.busy
              ? _ConnectionVisualState.connecting
              : (profileMissing
                    ? _ConnectionVisualState.unavailable
                    : _ConnectionVisualState.idle));
    final primaryActionLabel = switch (visualState) {
      _ConnectionVisualState.unavailable => t.selectProfile,
      _ConnectionVisualState.idle =>
        tunnel.connectionMode == ConnectionMode.proxyOnly
            ? t.startLocalProxy
            : t.connectVpn,
      _ConnectionVisualState.connected =>
        tunnel.connectionMode == ConnectionMode.proxyOnly
            ? t.stopLocalProxy
            : t.disconnectVpn,
      _ConnectionVisualState.connecting =>
        locked ? tunnel.statusLabel : t.cancelConnection,
      _ConnectionVisualState.disconnecting => tunnel.statusLabel,
    };

    final buttonBg = switch (visualState) {
      _ConnectionVisualState.idle => semanticColors.connectIdle,
      _ConnectionVisualState.unavailable =>
        widget.colorScheme.surfaceContainerHighest,
      _ConnectionVisualState.connecting =>
        widget.colorScheme.surfaceContainerHighest,
      _ConnectionVisualState.connected => semanticColors.connected,
      _ConnectionVisualState.disconnecting => semanticColors.disconnect,
    };
    final buttonFg = switch (visualState) {
      _ConnectionVisualState.idle => semanticColors.onConnectIdle,
      _ConnectionVisualState.unavailable => widget.colorScheme.onSurfaceVariant,
      _ConnectionVisualState.connecting => widget.colorScheme.onSurfaceVariant,
      _ConnectionVisualState.connected => semanticColors.onConnected,
      _ConnectionVisualState.disconnecting => semanticColors.onDisconnect,
    };
    final statusColor = switch (visualState) {
      _ConnectionVisualState.idle => widget.colorScheme.onSurfaceVariant,
      _ConnectionVisualState.unavailable => widget.colorScheme.onSurfaceVariant,
      _ConnectionVisualState.connecting => semanticColors.connecting,
      _ConnectionVisualState.connected => semanticColors.connected,
      _ConnectionVisualState.disconnecting => semanticColors.disconnect,
    };
    final ringColor = switch (visualState) {
      _ConnectionVisualState.idle => widget.colorScheme.outline.withValues(
        alpha: 0.28,
      ),
      _ConnectionVisualState.unavailable =>
        widget.colorScheme.outline.withValues(alpha: 0.28),
      _ConnectionVisualState.connecting => semanticColors.connecting.withValues(
        alpha: 0.30,
      ),
      _ConnectionVisualState.connected => semanticColors.connected.withValues(
        alpha: 0.32,
      ),
      _ConnectionVisualState.disconnecting =>
        semanticColors.disconnect.withValues(alpha: 0.32),
    };
    final ringFillColor = switch (visualState) {
      _ConnectionVisualState.idle => widget.colorScheme.surfaceContainerHigh,
      _ConnectionVisualState.unavailable =>
        widget.colorScheme.surfaceContainerHigh,
      _ConnectionVisualState.connecting => semanticColors.connecting.withValues(
        alpha: theme.brightness == Brightness.light ? 0.12 : 0.16,
      ),
      _ConnectionVisualState.connected => semanticColors.connected.withValues(
        alpha: theme.brightness == Brightness.light ? 0.14 : 0.18,
      ),
      _ConnectionVisualState.disconnecting =>
        semanticColors.disconnect.withValues(
          alpha: theme.brightness == Brightness.light ? 0.14 : 0.18,
        ),
    };
    final targetInnerRadius = switch (visualState) {
      _ConnectionVisualState.idle || _ConnectionVisualState.unavailable => 38.0,
      _ConnectionVisualState.connecting => 50.0,
      _ConnectionVisualState.connected ||
      _ConnectionVisualState.disconnecting => 68.0,
    };
    final highContrast = MediaQuery.highContrastOf(context);
    _syncPulse(visualState == _ConnectionVisualState.connecting);
    final badgeAlpha = theme.brightness == Brightness.light ? 0.12 : 0.16;
    final statusBadgeBackground = switch (visualState) {
      _ConnectionVisualState.idle => widget.colorScheme.surfaceContainerHighest,
      _ConnectionVisualState.unavailable =>
        widget.colorScheme.surfaceContainerHighest,
      _ConnectionVisualState.connecting => semanticColors.connecting.withValues(
        alpha: badgeAlpha,
      ),
      _ConnectionVisualState.connected => semanticColors.connected.withValues(
        alpha: badgeAlpha,
      ),
      _ConnectionVisualState.disconnecting =>
        semanticColors.disconnect.withValues(alpha: badgeAlpha),
    };
    final spinnerColor = switch (visualState) {
      _ConnectionVisualState.unavailable => buttonFg,
      _ConnectionVisualState.connecting => semanticColors.connecting,
      _ConnectionVisualState.disconnecting => semanticColors.onDisconnect,
      _ConnectionVisualState.idle => buttonFg,
      _ConnectionVisualState.connected => semanticColors.onConnected,
    };

    final pickerTile = _ProfilePickerTile(
      enabled: pickerEnabled,
      title: profile.summaryTitle,
      subtitle: profile.summarySubtitle,
      protocol: profile.protocol,
      activeProfileLabel: t.activeProfile,
      onTap: actions.onOpenProfilePicker,
      colorScheme: widget.colorScheme,
      textTheme: widget.textTheme,
    );

    Widget? cardWidget = _showNetworkCard
        ? (_cachedNetworkCard = _buildNetworkCheckCard(
            t: t,
            semanticColors: semanticColors,
          ))
        : _cachedNetworkCard;
    if (!disableAnimations && cardWidget != null) {
      cardWidget = AnimatedSize(
        duration: _kCardResizeAnimationDuration,
        curve: Curves.easeOutCubic,
        alignment: Alignment.topCenter,
        child: cardWidget,
      );
    }

    return LayoutBuilder(
      builder: (context, constraints) {
        final availableHeight =
            constraints.hasBoundedHeight && constraints.maxHeight.isFinite
            ? constraints.maxHeight
            : 0.0;
        return SingleChildScrollView(
          padding: const EdgeInsets.fromLTRB(
            16,
            _kPanelTopPadding,
            16,
            _kPanelBottomPadding,
          ),
          child: AnimatedBuilder(
            animation: _cardAnimation,
            child: pickerTile,
            builder: (context, pickerChild) {
              final progress = disableAnimations
                  ? (_showNetworkCard ? 1.0 : 0.0)
                  : _cardAnimation.value.clamp(0.0, 1.0);
              final renderCard =
                  cardWidget != null &&
                  (_showNetworkCard || (!disableAnimations && progress > 0.0));

              Widget? cardSlot;
              if (renderCard) {
                cardSlot = Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [const SizedBox(height: 12), cardWidget],
                );
                if (!_showNetworkCard) {
                  cardSlot = IgnorePointer(
                    child: ExcludeSemantics(child: cardSlot),
                  );
                }
                if (!disableAnimations) {
                  cardSlot = ClipRect(
                    child: Align(
                      alignment: Alignment.topCenter,
                      heightFactor: progress,
                      child: FadeTransition(
                        opacity: _cardAnimation,
                        child: cardSlot,
                      ),
                    ),
                  );
                }
              }

              final heroSection = Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Center(
                    child: TweenAnimationBuilder<double>(
                      tween: Tween<double>(end: targetInnerRadius),
                      duration: animDuration,
                      curve: _kConnectionAnimationCurve,
                      builder: (context, innerRadius, _) {
                        final outerRadius = innerRadius + 18.0;
                        final innerShape = RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(innerRadius),
                        );
                        return AnimatedBuilder(
                          animation: _pulseController,
                          builder: (context, child) {
                            final pulseAlpha =
                                visualState ==
                                        _ConnectionVisualState.connecting &&
                                    !disableAnimations
                                ? (0.08 + 0.10 * _pulseController.value)
                                : 0.0;
                            final effectiveRingFill = pulseAlpha > 0
                                ? Color.alphaBlend(
                                    semanticColors.connecting.withValues(
                                      alpha: pulseAlpha,
                                    ),
                                    ringFillColor,
                                  )
                                : ringFillColor;
                            return AnimatedContainer(
                              key: const Key('vpn_action_ring'),
                              duration: animDuration,
                              curve: _kConnectionAnimationCurve,
                              width: _kConnectRingSize,
                              height: _kConnectRingSize,
                              decoration: BoxDecoration(
                                color: effectiveRingFill,
                                borderRadius: BorderRadius.circular(
                                  outerRadius,
                                ),
                                border: Border.all(
                                  color: ringColor,
                                  width: highContrast ? 2.0 : 1.5,
                                ),
                              ),
                              alignment: Alignment.center,
                              child: child,
                            );
                          },
                          child: Stack(
                            alignment: Alignment.center,
                            children: [
                              TweenAnimationBuilder<Color?>(
                                tween: ColorTween(end: buttonFg),
                                duration: animDuration,
                                curve: _kConnectionAnimationCurve,
                                builder: (context, animatedFg, child) {
                                  final effectiveFg = animatedFg ?? buttonFg;
                                  final Widget primaryButton = FilledButton(
                                    key: const Key('vpn_connect'),
                                    onPressed: locked || profileMissing
                                        ? null
                                        : actions.onPrimary,
                                    style: ButtonStyle(
                                      fixedSize: const WidgetStatePropertyAll(
                                        Size.square(136),
                                      ),
                                      shape: WidgetStatePropertyAll(innerShape),
                                      elevation: const WidgetStatePropertyAll(
                                        0,
                                      ),
                                      backgroundColor:
                                          WidgetStateProperty.resolveWith(
                                            (_) => Colors.transparent,
                                          ),
                                      foregroundColor:
                                          WidgetStateProperty.resolveWith(
                                            (_) => effectiveFg,
                                          ),
                                      overlayColor: WidgetStatePropertyAll(
                                        effectiveFg.withValues(alpha: 0.10),
                                      ),
                                      shadowColor: const WidgetStatePropertyAll(
                                        Colors.transparent,
                                      ),
                                      surfaceTintColor:
                                          const WidgetStatePropertyAll(
                                            Colors.transparent,
                                          ),
                                    ),
                                    child: AnimatedSwitcher(
                                      duration: animDuration,
                                      switchInCurve: _kConnectionAnimationCurve,
                                      switchOutCurve: Curves.easeInCubic,
                                      transitionBuilder: (child, animation) {
                                        if (disableAnimations) return child;
                                        final curved = CurvedAnimation(
                                          parent: animation,
                                          curve: _kConnectionAnimationCurve,
                                        );
                                        return FadeTransition(
                                          opacity: curved,
                                          child: ScaleTransition(
                                            scale: Tween<double>(
                                              begin: 0.88,
                                              end: 1,
                                            ).animate(curved),
                                            child: child,
                                          ),
                                        );
                                      },
                                      child: waitingForNetwork
                                          ? _WaitingDotsIndicator(
                                              key: const ValueKey(
                                                'vpn_waiting_dots',
                                              ),
                                              color: spinnerColor,
                                              animate: !disableAnimations,
                                            )
                                          : showProgress
                                          ? SizedBox(
                                              key: const ValueKey(
                                                'vpn_progress',
                                              ),
                                              width: 32,
                                              height: 32,
                                              child: CircularProgressIndicator(
                                                strokeWidth: 2.6,
                                                color: spinnerColor,
                                              ),
                                            )
                                          : Icon(
                                              Icons.power_settings_new,
                                              key: const ValueKey(
                                                'vpn_power_icon',
                                              ),
                                              size: 44,
                                              color: effectiveFg,
                                            ),
                                    ),
                                  );
                                  return Stack(
                                    alignment: Alignment.center,
                                    children: [
                                      AnimatedContainer(
                                        key: const Key('vpn_connect_fill'),
                                        duration: animDuration,
                                        curve: _kConnectionAnimationCurve,
                                        width: 136,
                                        height: 136,
                                        decoration: BoxDecoration(
                                          color: buttonBg,
                                          borderRadius: BorderRadius.circular(
                                            innerRadius,
                                          ),
                                        ),
                                      ),
                                      if (profileMissing)
                                        ExcludeSemantics(child: primaryButton)
                                      else
                                        Semantics(
                                          button: true,
                                          enabled: !locked,
                                          label: primaryActionLabel,
                                          value: tunnel.statusLabel,
                                          excludeSemantics: true,
                                          child: primaryButton,
                                        ),
                                    ],
                                  );
                                },
                              ),
                              if (profileMissing)
                                SizedBox(
                                  width: 136,
                                  height: 136,
                                  child: Semantics(
                                    button: true,
                                    label: primaryActionLabel,
                                    value: tunnel.statusLabel,
                                    excludeSemantics: true,
                                    child: Material(
                                      color: Colors.transparent,
                                      shape: innerShape,
                                      clipBehavior: Clip.antiAlias,
                                      child: InkWell(
                                        key: const Key(
                                          'vpn_connect_disabled_tap_target',
                                        ),
                                        customBorder: innerShape,
                                        onTap: actions.onUnavailablePrimaryTap,
                                      ),
                                    ),
                                  ),
                                ),
                            ],
                          ),
                        );
                      },
                    ),
                  ),
                  const SizedBox(height: 14),
                  TweenAnimationBuilder<Color?>(
                    key: const Key('vpn_status_badge'),
                    tween: ColorTween(end: statusBadgeBackground),
                    duration: animDuration,
                    curve: _kConnectionAnimationCurve,
                    builder: (context, animatedBadgeBackground, child) {
                      final effectiveBadgeBackground =
                          animatedBadgeBackground ?? statusBadgeBackground;
                      return TweenAnimationBuilder<Color?>(
                        tween: ColorTween(end: statusColor),
                        duration: animDuration,
                        curve: _kConnectionAnimationCurve,
                        builder: (context, animatedStatusColor, child) {
                          final effectiveStatusColor =
                              animatedStatusColor ?? statusColor;
                          return Semantics(
                            liveRegion: true,
                            container: true,
                            child: Material(
                              color: effectiveBadgeBackground,
                              borderRadius: BorderRadius.circular(999),
                              child: Padding(
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 12,
                                  vertical: 6,
                                ),
                                child: Wrap(
                                  crossAxisAlignment: WrapCrossAlignment.center,
                                  alignment: WrapAlignment.center,
                                  runAlignment: WrapAlignment.center,
                                  spacing: 8,
                                  runSpacing: 4,
                                  children: [
                                    ExcludeSemantics(
                                      child: AnimatedContainer(
                                        duration: animDuration,
                                        curve: _kConnectionAnimationCurve,
                                        width: 8,
                                        height: 8,
                                        decoration: BoxDecoration(
                                          color: effectiveStatusColor,
                                          shape: BoxShape.circle,
                                        ),
                                      ),
                                    ),
                                    AnimatedDefaultTextStyle(
                                      duration: animDuration,
                                      curve: _kConnectionAnimationCurve,
                                      style:
                                          widget.textTheme.labelMedium
                                              ?.copyWith(
                                                color: effectiveStatusColor,
                                                fontWeight: FontWeight.w700,
                                              ) ??
                                          TextStyle(
                                            color: effectiveStatusColor,
                                            fontWeight: FontWeight.w700,
                                          ),
                                      child: Text(
                                        tunnel.statusLabel,
                                        key: const Key('vpn_status'),
                                        style: widget.textTheme.labelMedium
                                            ?.copyWith(
                                              color: effectiveStatusColor,
                                              fontWeight: FontWeight.w700,
                                            ),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ),
                          );
                        },
                      );
                    },
                  ),
                  ?cardSlot,
                ],
              );

              return _ConnectionPanelLayout(
                viewportHeight: availableHeight,
                topPadding: _kPanelTopPadding,
                bottomPadding: _kPanelBottomPadding,
                minGap: _kMinPickerToButtonGap,
                ringSize: _kConnectRingSize,
                groupCenterProgress: progress,
                children: [pickerChild!, heroSection],
              );
            },
          ),
        );
      },
    );
  }
}

/// Positions the profile picker at the top and vertically centers either the
/// connect ring (progress = 0) or the full hero group (progress = 1) inside
/// the tab viewport, clamping to a minimum gap on short or scaled screens.
class _ConnectionPanelLayout extends MultiChildRenderObjectWidget {
  const _ConnectionPanelLayout({
    required this.viewportHeight,
    required this.topPadding,
    required this.bottomPadding,
    required this.minGap,
    required this.ringSize,
    required this.groupCenterProgress,
    required super.children,
  });

  final double viewportHeight;
  final double topPadding;
  final double bottomPadding;
  final double minGap;
  final double ringSize;
  final double groupCenterProgress;

  @override
  RenderObject createRenderObject(BuildContext context) {
    return _RenderConnectionPanelLayout(
      viewportHeight: viewportHeight,
      topPadding: topPadding,
      bottomPadding: bottomPadding,
      minGap: minGap,
      ringSize: ringSize,
      groupCenterProgress: groupCenterProgress,
    );
  }

  @override
  void updateRenderObject(
    BuildContext context,
    covariant _RenderConnectionPanelLayout renderObject,
  ) {
    renderObject
      ..viewportHeight = viewportHeight
      ..topPadding = topPadding
      ..bottomPadding = bottomPadding
      ..minGap = minGap
      ..ringSize = ringSize
      ..groupCenterProgress = groupCenterProgress;
  }
}

class _ConnectionPanelParentData extends ContainerBoxParentData<RenderBox> {}

class _RenderConnectionPanelLayout extends RenderBox
    with
        ContainerRenderObjectMixin<RenderBox, _ConnectionPanelParentData>,
        RenderBoxContainerDefaultsMixin<RenderBox, _ConnectionPanelParentData> {
  _RenderConnectionPanelLayout({
    required double viewportHeight,
    required double topPadding,
    required double bottomPadding,
    required double minGap,
    required double ringSize,
    required double groupCenterProgress,
  }) : _viewportHeight = viewportHeight,
       _topPadding = topPadding,
       _bottomPadding = bottomPadding,
       _minGap = minGap,
       _ringSize = ringSize,
       _groupCenterProgress = groupCenterProgress;

  double _viewportHeight;
  set viewportHeight(double value) {
    if (_viewportHeight == value) return;
    _viewportHeight = value;
    markNeedsLayout();
  }

  double _topPadding;
  set topPadding(double value) {
    if (_topPadding == value) return;
    _topPadding = value;
    markNeedsLayout();
  }

  double _bottomPadding;
  set bottomPadding(double value) {
    if (_bottomPadding == value) return;
    _bottomPadding = value;
    markNeedsLayout();
  }

  double _minGap;
  set minGap(double value) {
    if (_minGap == value) return;
    _minGap = value;
    markNeedsLayout();
  }

  double _ringSize;
  set ringSize(double value) {
    if (_ringSize == value) return;
    _ringSize = value;
    markNeedsLayout();
  }

  double _groupCenterProgress;
  set groupCenterProgress(double value) {
    if (_groupCenterProgress == value) return;
    _groupCenterProgress = value;
    markNeedsLayout();
  }

  @override
  void setupParentData(RenderBox child) {
    if (child.parentData is! _ConnectionPanelParentData) {
      child.parentData = _ConnectionPanelParentData();
    }
  }

  @override
  void performLayout() {
    final picker = firstChild;
    final hero = picker != null ? childAfter(picker) : null;
    if (picker == null || hero == null) {
      size = constraints.smallest;
      return;
    }

    final maxWidth = constraints.maxWidth.isFinite
        ? constraints.maxWidth
        : constraints.minWidth;
    final childConstraints = BoxConstraints(
      minWidth: maxWidth,
      maxWidth: maxWidth,
    );

    picker.layout(childConstraints, parentUsesSize: true);
    hero.layout(childConstraints, parentUsesSize: true);

    final pickerHeight = picker.size.height;
    final heroHeight = hero.size.height;
    final ringCenterOffset = _ringSize / 2;
    final groupCenterOffset = heroHeight / 2;
    final anchorOffset =
        ringCenterOffset +
        (groupCenterOffset - ringCenterOffset) * _groupCenterProgress;

    final viewportCenterInLocal = (_viewportHeight / 2) - _topPadding;
    final heroTop = math.max(
      pickerHeight + _minGap,
      viewportCenterInLocal - anchorOffset,
    );

    (picker.parentData! as _ConnectionPanelParentData).offset = Offset.zero;
    (hero.parentData! as _ConnectionPanelParentData).offset = Offset(
      0,
      heroTop,
    );

    final minContentHeight = math.max(
      0.0,
      _viewportHeight - _topPadding - _bottomPadding,
    );
    final totalHeight = math.max(minContentHeight, heroTop + heroHeight);
    size = constraints.constrain(Size(maxWidth, totalHeight));
  }

  @override
  bool hitTestChildren(BoxHitTestResult result, {required Offset position}) {
    return defaultHitTestChildren(result, position: position);
  }

  @override
  void paint(PaintingContext context, Offset offset) {
    defaultPaint(context, offset);
  }
}

/// Material 3 card grouping independent connectivity and IP re-check rows.
class _NetworkCheckCard extends StatelessWidget {
  const _NetworkCheckCard({
    required this.showConnectivity,
    required this.connectivityBadgeState,
    required this.connectivityBadgeLabel,
    required this.connectivityCheckRunId,
    required this.onConnectivityTap,
    required this.showIpCheck,
    required this.ipCheckBadgeState,
    required this.ipv4Address,
    required this.ipv6Address,
    required this.ipv4Probed,
    required this.ipv6Probed,
    required this.ipCheckRunId,
    required this.onIpCheckTap,
    required this.onCopyIp,
    required this.colorScheme,
    required this.semanticColors,
    required this.textTheme,
    required this.l10n,
  });

  final bool showConnectivity;
  final ProbeBadgeState connectivityBadgeState;
  final String connectivityBadgeLabel;
  final int connectivityCheckRunId;
  final VoidCallback onConnectivityTap;
  final bool showIpCheck;
  final ProbeBadgeState ipCheckBadgeState;
  final String? ipv4Address;
  final String? ipv6Address;
  final bool ipv4Probed;
  final bool ipv6Probed;
  final int ipCheckRunId;
  final VoidCallback? onIpCheckTap;
  final ValueChanged<String>? onCopyIp;
  final ColorScheme colorScheme;
  final AppSemanticColors semanticColors;
  final TextTheme textTheme;
  final AppLocalizations l10n;

  Widget _buildStatusLine({
    required Widget leading,
    required String label,
    required Color color,
    Key? textKey,
  }) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        ExcludeSemantics(child: leading),
        const SizedBox(width: 8),
        Flexible(
          child: Text(
            label,
            key: textKey,
            style: textTheme.labelMedium?.copyWith(
              color: color,
              fontWeight: FontWeight.w600,
              fontFeatures: const [FontFeature.tabularFigures()],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildSpinner(Key key, int runId, Color color) {
    return SizedBox(
      key: key,
      width: 14,
      height: 14,
      child: CircularProgressIndicator(
        key: ValueKey<int>(runId),
        strokeWidth: 2,
        color: color,
      ),
    );
  }

  Widget _buildConnectivityRow() {
    final connectivityColor = switch (connectivityBadgeState) {
      ProbeBadgeState.idle => colorScheme.onSurfaceVariant,
      ProbeBadgeState.checking => semanticColors.connecting,
      ProbeBadgeState.success => semanticColors.connected,
      ProbeBadgeState.failure => semanticColors.disconnect,
    };
    final connectivityIcon = switch (connectivityBadgeState) {
      ProbeBadgeState.success => Icons.check_circle_outline_rounded,
      ProbeBadgeState.failure => Icons.error_outline_rounded,
      ProbeBadgeState.idle ||
      ProbeBadgeState.checking => Icons.network_check_rounded,
    };
    final leading = connectivityBadgeState == ProbeBadgeState.checking
        ? _buildSpinner(
            const Key('connectivity_status_spinner'),
            connectivityCheckRunId,
            connectivityColor,
          )
        : Icon(
            connectivityIcon,
            key: const Key('connectivity_status_dot'),
            size: 16,
            color: connectivityColor,
          );

    return MergeSemantics(
      child: Semantics(
        liveRegion: true,
        button: true,
        hint: l10n.checkConnectivityAction,
        child: InkWell(
          key: const Key('connectivity_check_row'),
          onTap: onConnectivityTap,
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 48),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
              child: Row(
                children: [
                  Expanded(
                    child: _buildStatusLine(
                      leading: leading,
                      label: connectivityBadgeLabel,
                      color: connectivityColor,
                      textKey: const Key('connectivity_status'),
                    ),
                  ),
                  const SizedBox(width: 8),
                  ExcludeSemantics(
                    child: Container(
                      width: 32,
                      height: 32,
                      decoration: BoxDecoration(
                        color: colorScheme.surfaceContainerHigh,
                        shape: BoxShape.circle,
                      ),
                      alignment: Alignment.center,
                      child: Icon(
                        Icons.refresh_rounded,
                        size: 18,
                        color: colorScheme.onSurfaceVariant,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildIpContent() {
    return switch (ipCheckBadgeState) {
      ProbeBadgeState.idle => _buildStatusLine(
        leading: Icon(
          Icons.public,
          size: 16,
          color: colorScheme.onSurfaceVariant,
        ),
        label: l10n.tapToCheckIp,
        color: colorScheme.onSurfaceVariant,
        textKey: const Key('ip_check_status'),
      ),
      ProbeBadgeState.checking => _buildStatusLine(
        leading: _buildSpinner(
          const Key('ip_check_spinner'),
          ipCheckRunId,
          semanticColors.connecting,
        ),
        label: l10n.checkingIp,
        color: semanticColors.connecting,
        textKey: const Key('ip_check_status'),
      ),
      ProbeBadgeState.success || ProbeBadgeState.failure => () {
        final showV4 = ipv4Probed;
        final showV6 = ipv6Probed;
        if (!showV4 && !showV6) {
          return _buildStatusLine(
            leading: Icon(
              Icons.public_off,
              size: 16,
              color: semanticColors.disconnect,
            ),
            label: l10n.ipUnavailable,
            color: semanticColors.disconnect,
            textKey: const Key('ip_check_status'),
          );
        }
        return Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (showV4)
              _IpFamilyRow(
                key: const Key('ip_check_ipv4_row'),
                label: 'IPv4',
                ip: ipv4Address,
                unavailableLabel: l10n.ipUnavailable,
                colorScheme: colorScheme,
                semanticColors: semanticColors,
                textTheme: textTheme,
              ),
            if (showV4 && showV6) const SizedBox(height: 4),
            if (showV6)
              _IpFamilyRow(
                key: const Key('ip_check_ipv6_row'),
                label: 'IPv6',
                ip: ipv6Address,
                unavailableLabel: l10n.ipUnavailable,
                colorScheme: colorScheme,
                semanticColors: semanticColors,
                textTheme: textTheme,
              ),
          ],
        );
      }(),
    };
  }

  Widget _buildIpRow() {
    final ipsToCopy = <String>[
      if (ipv4Address != null && ipv4Address!.isNotEmpty) ipv4Address!,
      if (ipv6Address != null && ipv6Address!.isNotEmpty) ipv6Address!,
    ].join(', ');
    final canCopy = ipsToCopy.isNotEmpty && onCopyIp != null;

    return Row(
      children: [
        Expanded(
          child: MergeSemantics(
            child: Semantics(
              liveRegion: true,
              button: onIpCheckTap != null,
              hint: onIpCheckTap != null ? l10n.checkIpAction : null,
              child: InkWell(
                key: const Key('ip_check_card'),
                onTap: onIpCheckTap,
                onLongPress: canCopy ? () => onCopyIp!(ipsToCopy) : null,
                child: ConstrainedBox(
                  constraints: const BoxConstraints(minHeight: 48),
                  child: Padding(
                    padding: EdgeInsetsDirectional.fromSTEB(
                      14,
                      10,
                      canCopy ? 8 : 14,
                      10,
                    ),
                    child: Row(
                      children: [
                        Expanded(
                          child: Align(
                            alignment: AlignmentDirectional.centerStart,
                            child: _buildIpContent(),
                          ),
                        ),
                        if (!canCopy && onIpCheckTap != null) ...[
                          const SizedBox(width: 8),
                          ExcludeSemantics(
                            child: Container(
                              width: 32,
                              height: 32,
                              decoration: BoxDecoration(
                                color: colorScheme.surfaceContainerHigh,
                                shape: BoxShape.circle,
                              ),
                              alignment: Alignment.center,
                              child: Icon(
                                Icons.refresh_rounded,
                                size: 18,
                                color: colorScheme.onSurfaceVariant,
                              ),
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
        if (canCopy) ...[
          Padding(
            padding: const EdgeInsetsDirectional.only(end: 6),
            child: IconButton.filledTonal(
              key: const Key('ip_check_copy_button'),
              onPressed: () => onCopyIp!(ipsToCopy),
              tooltip: l10n.copyIpAddress,
              style: IconButton.styleFrom(
                backgroundColor: colorScheme.surfaceContainerHigh,
                foregroundColor: colorScheme.onSurfaceVariant,
              ),
              icon: const Icon(Icons.copy_rounded, size: 18),
            ),
          ),
        ],
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final rows = <Widget>[
      if (showConnectivity) _buildConnectivityRow(),
      if (showIpCheck) _buildIpRow(),
    ];
    return ConstrainedBox(
      key: const Key('network_check_card'),
      constraints: const BoxConstraints(maxWidth: 336),
      child: M3SurfaceGroup(
        color: colorScheme.surfaceContainer,
        outerRadius: 22,
        innerRadius: 6,
        children: rows,
      ),
    );
  }
}

class _IpFamilyRow extends StatelessWidget {
  const _IpFamilyRow({
    super.key,
    required this.label,
    required this.ip,
    required this.unavailableLabel,
    required this.colorScheme,
    required this.semanticColors,
    required this.textTheme,
  });

  final String label;
  final String? ip;
  final String unavailableLabel;
  final ColorScheme colorScheme;
  final AppSemanticColors semanticColors;
  final TextTheme textTheme;

  @override
  Widget build(BuildContext context) {
    final resolved = ip != null;
    final valueColor = resolved
        ? colorScheme.onSurface
        : semanticColors.disconnect;
    return MergeSemantics(
      child: Row(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.baseline,
        textBaseline: TextBaseline.alphabetic,
        children: [
          ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 36),
            child: Text(
              label,
              style: textTheme.labelSmall?.copyWith(
                color: colorScheme.onSurfaceVariant,
                fontWeight: FontWeight.w600,
              ),
            ),
          ),
          const SizedBox(width: 8),
          Flexible(
            child: resolved
                ? Directionality(
                    textDirection: TextDirection.ltr,
                    child: Text(
                      ip!,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: textTheme.bodySmall?.copyWith(
                        color: valueColor,
                        fontWeight: FontWeight.w600,
                        fontFeatures: const [FontFeature.tabularFigures()],
                      ),
                    ),
                  )
                : Text(
                    unavailableLabel,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: textTheme.bodySmall?.copyWith(
                      color: valueColor,
                      fontWeight: FontWeight.w500,
                      fontFeatures: const [FontFeature.tabularFigures()],
                    ),
                  ),
          ),
        ],
      ),
    );
  }
}

class _WaitingDotsIndicator extends StatefulWidget {
  const _WaitingDotsIndicator({
    super.key,
    required this.color,
    required this.animate,
  });

  final Color color;
  final bool animate;

  @override
  State<_WaitingDotsIndicator> createState() => _WaitingDotsIndicatorState();
}

class _WaitingDotsIndicatorState extends State<_WaitingDotsIndicator>
    with SingleTickerProviderStateMixin {
  static const _cycleDuration = Duration(milliseconds: 1380);
  static const _dotCount = 3;
  static const _dotSize = 10.0;
  static const _dotGap = 8.0;
  static const _stagger = 0.14;
  static const _activeWindow = 0.66;
  static const _peakPhase = 0.28;

  late final AnimationController _controller;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(vsync: this, duration: _cycleDuration);
    if (widget.animate) {
      unawaited(_controller.repeat());
    }
  }

  @override
  void didUpdateWidget(covariant _WaitingDotsIndicator oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.animate == oldWidget.animate) return;
    if (widget.animate) {
      unawaited(_controller.repeat());
    } else {
      _controller
        ..stop()
        ..value = 0.0;
    }
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  Widget _buildDot({required double scale, required double opacity}) {
    return Transform.scale(
      scale: scale,
      child: Container(
        width: _dotSize,
        height: _dotSize,
        decoration: BoxDecoration(
          color: widget.color.withValues(alpha: opacity),
          shape: BoxShape.circle,
        ),
      ),
    );
  }

  double _pulseAmount(int index) {
    final phase = (_controller.value - index * _stagger + 1.0) % 1.0;
    if (phase >= _activeWindow) return 0.0;
    final raw = phase < _peakPhase
        ? Curves.easeInOutCubicEmphasized.transform(phase / _peakPhase)
        : 1.0 -
              Curves.easeInOutCubicEmphasized.transform(
                (phase - _peakPhase) / (_activeWindow - _peakPhase),
              );
    return raw.clamp(0.0, 1.0);
  }

  @override
  Widget build(BuildContext context) {
    if (!widget.animate) {
      return ExcludeSemantics(
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            for (var i = 0; i < _dotCount; i++) ...[
              if (i > 0) const SizedBox(width: _dotGap),
              _buildDot(scale: 1.0, opacity: 0.9),
            ],
          ],
        ),
      );
    }

    return ExcludeSemantics(
      child: AnimatedBuilder(
        animation: _controller,
        builder: (context, _) {
          return Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              for (var i = 0; i < _dotCount; i++) ...[
                if (i > 0) const SizedBox(width: _dotGap),
                () {
                  final pulse = _pulseAmount(i);
                  final scale = 0.72 + (1.14 - 0.72) * pulse;
                  final opacity = 0.36 + (1.0 - 0.36) * pulse;
                  return _buildDot(scale: scale, opacity: opacity);
                }(),
              ],
            ],
          );
        },
      ),
    );
  }
}
