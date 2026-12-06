import 'dart:async';

import 'package:material_ui/material_ui.dart';

const Color _kErrorToastLight = Color(0xFFC84B45);
const Color _kErrorToastDark = Color(0xFFB8443E);

OverlayEntry? _activeToastEntry;
Timer? _activeToastTimer;

void showAppSnackBar(
  BuildContext context,
  String message, {
  bool error = false,
}) {
  final overlay = Navigator.of(context, rootNavigator: true).overlay;
  if (overlay == null) return;
  final theme = Theme.of(context);
  final cs = theme.colorScheme;
  final errorBackground = theme.brightness == Brightness.light
      ? _kErrorToastLight
      : _kErrorToastDark;

  _dismissActiveToast();

  late final OverlayEntry entry;
  void dismiss() {
    if (identical(_activeToastEntry, entry)) _dismissActiveToast();
  }

  entry = OverlayEntry(
    builder: (overlayContext) => _AppToastOverlay(
      message: message,
      onDismiss: dismiss,
      backgroundColor: error ? errorBackground : cs.inverseSurface,
      foregroundColor: error ? Colors.white : cs.onInverseSurface,
    ),
  );
  _activeToastEntry = entry;
  overlay.insert(entry);

  if (!_shouldAutoDismissToast()) return;

  _activeToastTimer = Timer(const Duration(seconds: 3), dismiss);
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
    required this.onDismiss,
    required this.backgroundColor,
    required this.foregroundColor,
  });

  final String message;
  final VoidCallback onDismiss;
  final Color backgroundColor;
  final Color foregroundColor;

  @override
  Widget build(BuildContext context) {
    final safeTop = MediaQuery.paddingOf(context).top;
    return Stack(
      children: [
        Positioned(
          left: _kEdgePadding,
          right: _kEdgePadding,
          top: safeTop + _kEdgePadding,
          child: Align(
            alignment: Alignment.topCenter,
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 560),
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
                    elevation: 6,
                    borderRadius: BorderRadius.circular(14),
                    child: Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 16,
                        vertical: 14,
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
      ],
    );
  }
}

bool _shouldAutoDismissToast() {
  final bindingName = WidgetsBinding.instance.runtimeType.toString();
  return !bindingName.contains('TestWidgetsFlutterBinding');
}
