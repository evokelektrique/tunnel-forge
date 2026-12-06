import 'dart:async';

import 'package:material_ui/material_ui.dart';

import 'package:tunnel_forge/features/home/presentation/bloc/ip_check_bloc.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';
import 'package:tunnel_forge/app/theme/app_theme.dart';

enum _ConnectionVisualState {
  idle,
  unavailable,
  connecting,
  connected,
  disconnecting,
}

enum ConnectivityBadgeState { idle, checking, success, failure }

const _kConnectionAnimationDuration = Duration(milliseconds: 520);
const _kConnectionAnimationCurve = Curves.easeInOutCubic;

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
          color: colorScheme.surfaceContainerHighest.withValues(alpha: 0.45),
          borderRadius: BorderRadius.circular(12),
          child: InkWell(
            key: const Key('profile_picker_tile'),
            onTap: widget.enabled ? _handleTap : null,
            borderRadius: BorderRadius.circular(12),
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
                      child: Icon(
                        Icons.folder_outlined,
                        color: colorScheme.onSurfaceVariant,
                        size: 26,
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
                                    horizontal: 6,
                                    vertical: 2,
                                  ),
                                  decoration: BoxDecoration(
                                    color: colorScheme.secondaryContainer,
                                    borderRadius: BorderRadius.circular(6),
                                  ),
                                  child: Text(
                                    widget.protocol!.shortLabel,
                                    style: textTheme.labelSmall?.copyWith(
                                      color: colorScheme.onSecondaryContainer,
                                      fontWeight: FontWeight.w600,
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
                    ExcludeSemantics(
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
                          color: widget.enabled
                              ? colorScheme.onSurfaceVariant
                              : colorScheme.outline,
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
class ConnectionPanel extends StatelessWidget {
  const ConnectionPanel({
    super.key,
    required this.profilesLoading,
    required this.profileSummaryTitle,
    required this.profileSummarySubtitle,
    this.activeProfileProtocol,
    required this.onOpenProfilePicker,
    this.connectionMode = ConnectionMode.vpnTunnel,
    required this.busy,
    required this.tunnelUp,
    required this.awaitingTunnel,
    required this.stopRequested,
    required this.canStartConnection,
    required this.connectButtonLabel,
    required this.onPrimary,
    required this.onUnavailablePrimaryTap,
    required this.connectivityBadgeState,
    required this.connectivityBadgeLabel,
    this.connectivityCheckEnabled = true,
    this.connectivityCheckRunId = 0,
    required this.onConnectivityTap,
    this.ipCheckEnabled = false,
    this.ipCheckBadgeState = IpCheckBadgeState.idle,
    this.ipv4Address,
    this.ipv6Address,
    this.ipv4Probed = false,
    this.ipv6Probed = false,
    this.ipCheckRunId = 0,
    this.onIpCheckTap,
    this.onCopyIp,
    required this.colorScheme,
    required this.textTheme,
  });

  final bool profilesLoading;
  final String profileSummaryTitle;
  final String profileSummarySubtitle;
  final TunnelProtocol? activeProfileProtocol;
  final FutureOr<void> Function() onOpenProfilePicker;
  final ConnectionMode connectionMode;
  final bool busy;
  final bool tunnelUp;
  final bool awaitingTunnel;
  final bool stopRequested;
  final bool canStartConnection;
  final String connectButtonLabel;
  final VoidCallback onPrimary;
  final VoidCallback onUnavailablePrimaryTap;
  final ConnectivityBadgeState connectivityBadgeState;
  final String connectivityBadgeLabel;
  final bool connectivityCheckEnabled;
  final int connectivityCheckRunId;
  final VoidCallback onConnectivityTap;
  final bool ipCheckEnabled;
  final IpCheckBadgeState ipCheckBadgeState;
  final String? ipv4Address;
  final String? ipv6Address;
  final bool ipv4Probed;
  final bool ipv6Probed;
  final int ipCheckRunId;
  final VoidCallback? onIpCheckTap;
  final ValueChanged<String>? onCopyIp;
  final ColorScheme colorScheme;
  final TextTheme textTheme;

  @override
  Widget build(BuildContext context) {
    final pickerEnabled = !profilesLoading;
    final profileMissing = !canStartConnection && !tunnelUp;
    final waitingToConnect = awaitingTunnel && !tunnelUp;
    final locked = busy || stopRequested;
    final showProgress = busy || waitingToConnect || stopRequested;
    final theme = Theme.of(context);
    final t = AppL10n.of(context);
    final disableAnimations = MediaQuery.disableAnimationsOf(context);
    final animDuration = disableAnimations
        ? Duration.zero
        : _kConnectionAnimationDuration;
    final semanticColors =
        theme.extension<AppSemanticColors>() ??
        AppSemanticColors.fallback(theme.brightness);
    final visualState = stopRequested
        ? _ConnectionVisualState.disconnecting
        : tunnelUp
        ? (busy
              ? _ConnectionVisualState.disconnecting
              : _ConnectionVisualState.connected)
        : (waitingToConnect || busy
              ? _ConnectionVisualState.connecting
              : (profileMissing
                    ? _ConnectionVisualState.unavailable
                    : _ConnectionVisualState.idle));
    final primaryActionLabel = switch (visualState) {
      _ConnectionVisualState.unavailable => t.selectProfile,
      _ConnectionVisualState.idle =>
        connectionMode == ConnectionMode.proxyOnly
            ? t.startLocalProxy
            : t.connectVpn,
      _ConnectionVisualState.connected =>
        connectionMode == ConnectionMode.proxyOnly
            ? t.stopLocalProxy
            : t.disconnectVpn,
      _ConnectionVisualState.connecting =>
        locked ? connectButtonLabel : t.cancelConnection,
      _ConnectionVisualState.disconnecting => connectButtonLabel,
    };

    return LayoutBuilder(
      builder: (context, constraints) {
        final availableHeight =
            constraints.hasBoundedHeight && constraints.maxHeight.isFinite
            ? constraints.maxHeight
            : 0.0;
        final centerGap = (availableHeight * 0.16).clamp(30.0, 110.0);
        final minHeight = (availableHeight - 28).clamp(0.0, double.infinity);
        return SingleChildScrollView(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 16),
          child: ConstrainedBox(
            constraints: BoxConstraints(minHeight: minHeight),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _ProfilePickerTile(
                  enabled: pickerEnabled,
                  title: profileSummaryTitle,
                  subtitle: profileSummarySubtitle,
                  protocol: activeProfileProtocol,
                  activeProfileLabel: t.activeProfile,
                  onTap: onOpenProfilePicker,
                  colorScheme: colorScheme,
                  textTheme: textTheme,
                ),
                SizedBox(height: centerGap),
                Builder(
                  builder: (context) {
                    final buttonBg = switch (visualState) {
                      _ConnectionVisualState.idle => semanticColors.connectIdle,
                      _ConnectionVisualState.unavailable =>
                        colorScheme.surfaceContainerHighest,
                      _ConnectionVisualState.connecting =>
                        colorScheme.surfaceContainerHighest,
                      _ConnectionVisualState.connected =>
                        semanticColors.connected,
                      _ConnectionVisualState.disconnecting =>
                        semanticColors.disconnect,
                    };
                    final buttonFg = switch (visualState) {
                      _ConnectionVisualState.idle =>
                        semanticColors.onConnectIdle,
                      _ConnectionVisualState.unavailable =>
                        colorScheme.onSurfaceVariant,
                      _ConnectionVisualState.connecting =>
                        colorScheme.onSurfaceVariant,
                      _ConnectionVisualState.connected =>
                        semanticColors.onConnected,
                      _ConnectionVisualState.disconnecting =>
                        semanticColors.onDisconnect,
                    };
                    final statusColor = switch (visualState) {
                      _ConnectionVisualState.idle =>
                        colorScheme.onSurfaceVariant,
                      _ConnectionVisualState.unavailable =>
                        colorScheme.onSurfaceVariant,
                      _ConnectionVisualState.connecting =>
                        semanticColors.connecting,
                      _ConnectionVisualState.connected =>
                        semanticColors.connected,
                      _ConnectionVisualState.disconnecting =>
                        semanticColors.disconnect,
                    };
                    final ringColor = switch (visualState) {
                      _ConnectionVisualState.idle =>
                        colorScheme.outline.withValues(alpha: 0.28),
                      _ConnectionVisualState.unavailable =>
                        colorScheme.outline.withValues(alpha: 0.28),
                      _ConnectionVisualState.connecting =>
                        semanticColors.connecting.withValues(alpha: 0.30),
                      _ConnectionVisualState.connected =>
                        semanticColors.connected.withValues(alpha: 0.32),
                      _ConnectionVisualState.disconnecting =>
                        semanticColors.disconnect.withValues(alpha: 0.32),
                    };
                    final badgeAlpha = theme.brightness == Brightness.light
                        ? 0.12
                        : 0.16;
                    final statusBadgeBackground = switch (visualState) {
                      _ConnectionVisualState.idle =>
                        colorScheme.surfaceContainerHighest,
                      _ConnectionVisualState.unavailable =>
                        colorScheme.surfaceContainerHighest,
                      _ConnectionVisualState.connecting =>
                        semanticColors.connecting.withValues(alpha: badgeAlpha),
                      _ConnectionVisualState.connected =>
                        semanticColors.connected.withValues(alpha: badgeAlpha),
                      _ConnectionVisualState.disconnecting =>
                        semanticColors.disconnect.withValues(alpha: badgeAlpha),
                    };
                    final spinnerColor = switch (visualState) {
                      _ConnectionVisualState.unavailable => buttonFg,
                      _ConnectionVisualState.connecting =>
                        semanticColors.connecting,
                      _ConnectionVisualState.disconnecting =>
                        semanticColors.onDisconnect,
                      _ConnectionVisualState.idle => buttonFg,
                      _ConnectionVisualState.connected =>
                        semanticColors.onConnected,
                    };
                    final connectivityColor = switch (connectivityBadgeState) {
                      ConnectivityBadgeState.idle =>
                        colorScheme.onSurfaceVariant,
                      ConnectivityBadgeState.checking =>
                        semanticColors.connecting,
                      ConnectivityBadgeState.success =>
                        semanticColors.connected,
                      ConnectivityBadgeState.failure =>
                        semanticColors.disconnect,
                    };
                    final showConnectivity =
                        connectivityCheckEnabled &&
                        tunnelUp &&
                        !busy &&
                        !stopRequested;
                    final showIpCheck =
                        ipCheckEnabled && tunnelUp && !busy && !stopRequested;

                    return Column(
                      children: [
                        Center(
                          child: AnimatedContainer(
                            key: const Key('vpn_action_ring'),
                            duration: animDuration,
                            curve: _kConnectionAnimationCurve,
                            width: 172,
                            height: 172,
                            decoration: BoxDecoration(
                              shape: BoxShape.circle,
                              border: Border.all(color: ringColor, width: 1.5),
                            ),
                            alignment: Alignment.center,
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
                                          : onPrimary,
                                      style: ButtonStyle(
                                        fixedSize: const WidgetStatePropertyAll(
                                          Size.square(136),
                                        ),
                                        shape: const WidgetStatePropertyAll(
                                          CircleBorder(),
                                        ),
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
                                        shadowColor:
                                            const WidgetStatePropertyAll(
                                              Colors.transparent,
                                            ),
                                        surfaceTintColor:
                                            const WidgetStatePropertyAll(
                                              Colors.transparent,
                                            ),
                                      ),
                                      child: AnimatedSwitcher(
                                        duration: animDuration,
                                        switchInCurve:
                                            _kConnectionAnimationCurve,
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
                                        child: showProgress
                                            ? SizedBox(
                                                key: const ValueKey(
                                                  'vpn_progress',
                                                ),
                                                width: 32,
                                                height: 32,
                                                child:
                                                    CircularProgressIndicator(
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
                                            shape: BoxShape.circle,
                                          ),
                                        ),
                                        if (profileMissing)
                                          ExcludeSemantics(child: primaryButton)
                                        else
                                          Semantics(
                                            button: true,
                                            enabled: !locked,
                                            label: primaryActionLabel,
                                            value: connectButtonLabel,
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
                                      value: connectButtonLabel,
                                      excludeSemantics: true,
                                      child: Material(
                                        color: Colors.transparent,
                                        shape: const CircleBorder(),
                                        child: InkWell(
                                          key: const Key(
                                            'vpn_connect_disabled_tap_target',
                                          ),
                                          customBorder: const CircleBorder(),
                                          onTap: onUnavailablePrimaryTap,
                                        ),
                                      ),
                                    ),
                                  ),
                              ],
                            ),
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
                                animatedBadgeBackground ??
                                statusBadgeBackground;
                            return TweenAnimationBuilder<Color?>(
                              tween: ColorTween(end: statusColor),
                              duration: animDuration,
                              curve: _kConnectionAnimationCurve,
                              builder: (context, animatedStatusColor, child) {
                                final effectiveStatusColor =
                                    animatedStatusColor ?? statusColor;
                                final connectivityIcon =
                                    switch (connectivityBadgeState) {
                                      ConnectivityBadgeState.success =>
                                        Icons.check_circle_outline_rounded,
                                      ConnectivityBadgeState.failure =>
                                        Icons.error_outline_rounded,
                                      ConnectivityBadgeState.idle ||
                                      ConnectivityBadgeState.checking =>
                                        Icons.network_check_rounded,
                                    };
                                return Semantics(
                                  liveRegion: true,
                                  button: showConnectivity,
                                  hint: showConnectivity
                                      ? t.checkConnectivityAction
                                      : null,
                                  child: Material(
                                    color: effectiveBadgeBackground,
                                    borderRadius: BorderRadius.circular(999),
                                    child: InkWell(
                                      onTap: showConnectivity
                                          ? onConnectivityTap
                                          : null,
                                      borderRadius: BorderRadius.circular(999),
                                      child: ConstrainedBox(
                                        constraints: BoxConstraints(
                                          minHeight: showConnectivity ? 48 : 0,
                                          minWidth: showConnectivity ? 48 : 0,
                                        ),
                                        child: Padding(
                                          padding: const EdgeInsets.symmetric(
                                            horizontal: 12,
                                            vertical: 8,
                                          ),
                                          child: Wrap(
                                            crossAxisAlignment:
                                                WrapCrossAlignment.center,
                                            alignment: WrapAlignment.center,
                                            spacing: 8,
                                            runSpacing: 4,
                                            children: [
                                              ExcludeSemantics(
                                                child: AnimatedContainer(
                                                  duration: animDuration,
                                                  curve:
                                                      _kConnectionAnimationCurve,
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
                                                curve:
                                                    _kConnectionAnimationCurve,
                                                style:
                                                    textTheme.labelMedium
                                                        ?.copyWith(
                                                          color:
                                                              effectiveStatusColor,
                                                          fontWeight:
                                                              FontWeight.w700,
                                                        ) ??
                                                    TextStyle(
                                                      color:
                                                          effectiveStatusColor,
                                                      fontWeight:
                                                          FontWeight.w700,
                                                    ),
                                                child: Text(
                                                  connectButtonLabel,
                                                  key: const Key('vpn_status'),
                                                  style: textTheme.labelMedium
                                                      ?.copyWith(
                                                        color:
                                                            effectiveStatusColor,
                                                        fontWeight:
                                                            FontWeight.w700,
                                                      ),
                                                ),
                                              ),
                                              if (showConnectivity) ...[
                                                ExcludeSemantics(
                                                  child: Container(
                                                    width: 1,
                                                    height: 12,
                                                    color: effectiveStatusColor
                                                        .withValues(
                                                          alpha: 0.28,
                                                        ),
                                                  ),
                                                ),
                                                if (connectivityBadgeState ==
                                                    ConnectivityBadgeState
                                                        .checking)
                                                  ExcludeSemantics(
                                                    child: SizedBox(
                                                      key: const Key(
                                                        'connectivity_status_spinner',
                                                      ),
                                                      width: 12,
                                                      height: 12,
                                                      child: CircularProgressIndicator(
                                                        key: ValueKey<int>(
                                                          connectivityCheckRunId,
                                                        ),
                                                        strokeWidth: 2,
                                                        color:
                                                            connectivityColor,
                                                      ),
                                                    ),
                                                  )
                                                else
                                                  ExcludeSemantics(
                                                    child: Icon(
                                                      connectivityIcon,
                                                      key: const Key(
                                                        'connectivity_status_dot',
                                                      ),
                                                      size: 14,
                                                      color: connectivityColor,
                                                    ),
                                                  ),
                                                Text(
                                                  connectivityBadgeLabel,
                                                  key: const Key(
                                                    'connectivity_status',
                                                  ),
                                                  style: textTheme.labelMedium
                                                      ?.copyWith(
                                                        color:
                                                            connectivityColor,
                                                        fontWeight:
                                                            FontWeight.w700,
                                                      ),
                                                ),
                                              ],
                                            ],
                                          ),
                                        ),
                                      ),
                                    ),
                                  ),
                                );
                              },
                            );
                          },
                        ),
                        if (showIpCheck) ...[
                          const SizedBox(height: 10),
                          _IpCheckCard(
                            badgeState: ipCheckBadgeState,
                            ipv4Address: ipv4Address,
                            ipv6Address: ipv6Address,
                            ipv4Probed: ipv4Probed,
                            ipv6Probed: ipv6Probed,
                            runId: ipCheckRunId,
                            onTap: onIpCheckTap,
                            onCopyIp: onCopyIp,
                            colorScheme: colorScheme,
                            semanticColors: semanticColors,
                            textTheme: textTheme,
                            l10n: t,
                          ),
                        ],
                      ],
                    );
                  },
                ),
                SizedBox(height: centerGap),
              ],
            ),
          ),
        );
      },
    );
  }
}

class _IpCheckCard extends StatelessWidget {
  const _IpCheckCard({
    required this.badgeState,
    required this.ipv4Address,
    required this.ipv6Address,
    required this.ipv4Probed,
    required this.ipv6Probed,
    required this.runId,
    required this.onTap,
    required this.onCopyIp,
    required this.colorScheme,
    required this.semanticColors,
    required this.textTheme,
    required this.l10n,
  });

  final IpCheckBadgeState badgeState;
  final String? ipv4Address;
  final String? ipv6Address;
  final bool ipv4Probed;
  final bool ipv6Probed;
  final int runId;
  final VoidCallback? onTap;
  final ValueChanged<String>? onCopyIp;
  final ColorScheme colorScheme;
  final AppSemanticColors semanticColors;
  final TextTheme textTheme;
  final AppLocalizations l10n;

  @override
  Widget build(BuildContext context) {
    final bgColor = colorScheme.surfaceContainerHighest.withValues(alpha: 0.55);
    final borderColor = colorScheme.outlineVariant.withValues(alpha: 0.45);
    final Widget content = switch (badgeState) {
      IpCheckBadgeState.idle => Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          ExcludeSemantics(
            child: Icon(
              Icons.public,
              size: 14,
              color: colorScheme.onSurfaceVariant,
            ),
          ),
          const SizedBox(width: 8),
          Flexible(
            child: Text(
              l10n.tapToCheckIp,
              key: const Key('ip_check_status'),
              style: textTheme.labelMedium?.copyWith(
                color: colorScheme.onSurfaceVariant,
                fontWeight: FontWeight.w600,
              ),
            ),
          ),
        ],
      ),
      IpCheckBadgeState.checking => Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          ExcludeSemantics(
            child: SizedBox(
              key: const Key('ip_check_spinner'),
              width: 12,
              height: 12,
              child: CircularProgressIndicator(
                key: ValueKey<int>(runId),
                strokeWidth: 2,
                color: semanticColors.connecting,
              ),
            ),
          ),
          const SizedBox(width: 8),
          Flexible(
            child: Text(
              l10n.checkingIp,
              key: const Key('ip_check_status'),
              style: textTheme.labelMedium?.copyWith(
                color: semanticColors.connecting,
                fontWeight: FontWeight.w600,
              ),
            ),
          ),
        ],
      ),
      IpCheckBadgeState.success || IpCheckBadgeState.failure => () {
        final showV4 = ipv4Probed;
        final showV6 = ipv6Probed;
        if (!showV4 && !showV6) {
          return Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              ExcludeSemantics(
                child: Icon(
                  Icons.public_off,
                  size: 14,
                  color: semanticColors.disconnect,
                ),
              ),
              const SizedBox(width: 8),
              Flexible(
                child: Text(
                  l10n.ipUnavailable,
                  key: const Key('ip_check_status'),
                  style: textTheme.labelMedium?.copyWith(
                    color: semanticColors.disconnect,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
            ],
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

    final ipsToCopy = <String>[
      if (ipv4Address != null && ipv4Address!.isNotEmpty) ipv4Address!,
      if (ipv6Address != null && ipv6Address!.isNotEmpty) ipv6Address!,
    ].join(', ');

    return MergeSemantics(
      child: Semantics(
        liveRegion: true,
        button: onTap != null,
        hint: onTap != null ? l10n.checkIpAction : null,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 320, minHeight: 48),
          child: Material(
            key: const Key('ip_check_card'),
            color: bgColor,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(14),
              side: BorderSide(color: borderColor),
            ),
            child: InkWell(
              onTap: onTap,
              onLongPress: ipsToCopy.isNotEmpty && onCopyIp != null
                  ? () => onCopyIp!(ipsToCopy)
                  : null,
              borderRadius: BorderRadius.circular(14),
              child: ConstrainedBox(
                constraints: const BoxConstraints(minHeight: 48),
                child: Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 10,
                  ),
                  child: Center(widthFactor: 1, child: content),
                ),
              ),
            ),
          ),
        ),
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
            child: Text(
              ip ?? unavailableLabel,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: textTheme.bodySmall?.copyWith(
                color: valueColor,
                fontWeight: resolved ? FontWeight.w600 : FontWeight.w500,
                fontFeatures: const [FontFeature.tabularFigures()],
              ),
            ),
          ),
        ],
      ),
    );
  }
}
