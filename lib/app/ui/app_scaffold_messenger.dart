import 'dart:async';

import 'package:material_ui/material_ui.dart';

import 'package:tunnel_forge/core/platform/app_info_bridge.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

const int _kDefaultToastTimeoutMs = 3000;
const int _kAccessibleToastFallbackTimeoutMs = 8000;

OverlayEntry? _activeToastEntry;
Timer? _activeToastTimer;

@visibleForTesting
Future<Duration> resolveToastAutoDismissDuration({
  required bool accessibleNavigation,
  AppInfoBridge? bridge,
  int baseTimeoutMs = _kDefaultToastTimeoutMs,
}) async {
  final recommendedMs = await (bridge ?? AppInfoBridge())
      .getRecommendedTimeoutMillis(baseTimeoutMs, hasControls: true);
  if (recommendedMs != null && recommendedMs > 0) {
    final effectiveMs = recommendedMs < baseTimeoutMs
        ? baseTimeoutMs
        : recommendedMs;
    return Duration(milliseconds: effectiveMs);
  }
  final fallbackMs = accessibleNavigation
      ? _kAccessibleToastFallbackTimeoutMs
      : baseTimeoutMs;
  return Duration(milliseconds: fallbackMs);
}

void showAppSnackBar(
  BuildContext context,
  String message, {
  bool error = false,
}) {
  final overlay = Navigator.of(context, rootNavigator: true).overlay;
  if (overlay == null) return;
  final theme = Theme.of(context);
  final cs = theme.colorScheme;
  final accessibleNavigation =
      MediaQuery.maybeAccessibleNavigationOf(context) ?? false;
  final dismissHint = AppL10n.of(context).dismissNotification;

  _dismissActiveToast();

  late final OverlayEntry entry;
  void dismiss() {
    if (identical(_activeToastEntry, entry)) _dismissActiveToast();
  }

  entry = OverlayEntry(
    builder: (overlayContext) => _AppToastOverlay(
      message: message,
      dismissHint: dismissHint,
      onDismiss: dismiss,
      backgroundColor: error ? cs.error : cs.inverseSurface,
      foregroundColor: error ? cs.onError : cs.onInverseSurface,
    ),
  );
  _activeToastEntry = entry;
  overlay.insert(entry);

  if (!_shouldAutoDismissToast()) return;

  unawaited(
    _scheduleAutoDismiss(
      entry,
      accessibleNavigation: accessibleNavigation,
      onDismiss: dismiss,
    ),
  );
}

Future<void> _scheduleAutoDismiss(
  OverlayEntry entry, {
  required bool accessibleNavigation,
  required VoidCallback onDismiss,
}) async {
  final duration = await resolveToastAutoDismissDuration(
    accessibleNavigation: accessibleNavigation,
  );
  if (!identical(_activeToastEntry, entry)) return;
  _activeToastTimer?.cancel();
  _activeToastTimer = Timer(duration, onDismiss);
}

void _dismissActiveToast() {
  _activeToastTimer?.cancel();
  _activeToastTimer = null;
  _activeToastEntry?.remove();
  _activeToastEntry = null;
}

class _AppToastOverlay extends StatelessWidget {
  static const double _kEdgePadding = 16;

  const _AppToastOverlay({
    required this.message,
    required this.dismissHint,
    required this.onDismiss,
    required this.backgroundColor,
    required this.foregroundColor,
  });

  final String message;
  final String dismissHint;
  final VoidCallback onDismiss;
  final Color backgroundColor;
  final Color foregroundColor;

  @override
  Widget build(BuildContext context) {
    final safeTop = MediaQuery.paddingOf(context).top;
    final highContrast = MediaQuery.highContrastOf(context);
    return Stack(
      children: [
        Positioned(
          left: _kEdgePadding,
          right: _kEdgePadding,
          top: safeTop + _kEdgePadding,
          child: Align(
            alignment: Alignment.topCenter,
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 560, minHeight: 48),
              child: Semantics(
                liveRegion: true,
                container: true,
                label: message,
                hint: dismissHint,
                onTap: onDismiss,
                onDismiss: onDismiss,
                excludeSemantics: true,
                child: Dismissible(
                  key: const Key('app_toast_dismissible'),
                  direction: DismissDirection.horizontal,
                  onDismissed: (_) => onDismiss(),
                  child: GestureDetector(
                    behavior: HitTestBehavior.opaque,
                    onTap: onDismiss,
                    child: Material(
                      key: const Key('app_toast'),
                      color: backgroundColor,
                      elevation: 4,
                      shape: StadiumBorder(
                        side: highContrast
                            ? BorderSide(color: foregroundColor, width: 1.2)
                            : BorderSide.none,
                      ),
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(minHeight: 48),
                        child: Center(
                          widthFactor: 1,
                          child: Padding(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 20,
                              vertical: 12,
                            ),
                            child: Text(
                              message,
                              textAlign: TextAlign.center,
                              style: TextStyle(
                                color: foregroundColor,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ],
    );
  }
}

bool _shouldAutoDismissToast() {
  final bindingName = WidgetsBinding.instance.runtimeType.toString();
  return !bindingName.contains('TestWidgetsFlutterBinding');
}
