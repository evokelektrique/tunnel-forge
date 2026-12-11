import 'package:material_ui/material_ui.dart';

import 'package:tunnel_forge/app/ui/m3_surface_group.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

/// Returns the icon representing [mode].
IconData themeModeIcon(ThemeMode mode) {
  return switch (mode) {
    ThemeMode.system => Icons.brightness_auto_outlined,
    ThemeMode.light => Icons.light_mode_outlined,
    ThemeMode.dark => Icons.dark_mode_outlined,
  };
}

/// Returns the localized label for [mode].
String themeModeLabel(AppLocalizations t, ThemeMode mode) {
  return switch (mode) {
    ThemeMode.system => t.system,
    ThemeMode.light => t.light,
    ThemeMode.dark => t.dark,
  };
}

/// Opens a minimal bottom sheet to choose between System, Light, and Dark modes.
Future<void> showAppearancePickerSheet(
  BuildContext context, {
  required ThemeMode selectedMode,
  required ValueChanged<ThemeMode> onSelected,
}) {
  final theme = Theme.of(context);
  final sheetColor =
      theme.bottomSheetTheme.backgroundColor ??
      theme.colorScheme.surfaceContainerLow;
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    showDragHandle: true,
    useRootNavigator: true,
    useSafeArea: true,
    sheetAnimationStyle: MediaQuery.disableAnimationsOf(context)
        ? AnimationStyle.noAnimation
        : null,
    backgroundColor: sheetColor,
    builder: (_) => _AppearancePickerSheet(
      selectedMode: selectedMode,
      onSelected: onSelected,
    ),
  );
}

class _AppearancePickerSheet extends StatelessWidget {
  const _AppearancePickerSheet({
    required this.selectedMode,
    required this.onSelected,
  });

  final ThemeMode selectedMode;
  final ValueChanged<ThemeMode> onSelected;

  static const List<ThemeMode> _modes = [
    ThemeMode.system,
    ThemeMode.light,
    ThemeMode.dark,
  ];

  @override
  Widget build(BuildContext context) {
    final t = AppL10n.of(context);
    final textTheme = Theme.of(context).textTheme;
    final maxHeight = MediaQuery.sizeOf(context).height * 0.72;

    return SafeArea(
      child: ConstrainedBox(
        constraints: BoxConstraints(maxHeight: maxHeight),
        child: Padding(
          padding: EdgeInsets.fromLTRB(
            16,
            0,
            16,
            16 + MediaQuery.viewInsetsOf(context).bottom,
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Padding(
                padding: const EdgeInsets.only(bottom: 12),
                child: Semantics(
                  header: true,
                  child: Text(
                    t.appearance,
                    style: textTheme.titleLarge?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
              ),
              Flexible(
                child: SingleChildScrollView(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      for (var i = 0; i < _modes.length; i++) ...[
                        _AppearanceChoiceTile(
                          key: Key('appearance_option_${_modes[i].name}'),
                          icon: themeModeIcon(_modes[i]),
                          title: themeModeLabel(t, _modes[i]),
                          selected: selectedMode == _modes[i],
                          shape: m3GroupItemShape(
                            i,
                            _modes.length,
                            side: m3GroupBorderSide(context),
                          ),
                          onTap: () {
                            onSelected(_modes[i]);
                            Navigator.of(context).pop();
                          },
                        ),
                        if (i < _modes.length - 1)
                          const SizedBox(height: kM3GroupGap),
                      ],
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _AppearanceChoiceTile extends StatelessWidget {
  const _AppearanceChoiceTile({
    super.key,
    required this.icon,
    required this.title,
    required this.selected,
    required this.shape,
    required this.onTap,
  });

  final IconData icon;
  final String title;
  final bool selected;
  final ShapeBorder shape;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final colorScheme = Theme.of(context).colorScheme;
    final textTheme = Theme.of(context).textTheme;
    final backgroundColor = selected
        ? colorScheme.primaryContainer
        : colorScheme.surfaceContainer;
    final foregroundColor = selected
        ? colorScheme.onPrimaryContainer
        : colorScheme.onSurface;
    final titleStyle = textTheme.titleMedium?.copyWith(
      color: foregroundColor,
      fontWeight: selected ? FontWeight.w700 : FontWeight.w600,
    );

    return Semantics(
      button: true,
      selected: selected,
      inMutuallyExclusiveGroup: true,
      child: Material(
        color: backgroundColor,
        surfaceTintColor: Colors.transparent,
        shape: shape,
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onTap,
          customBorder: shape,
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 54),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 14),
              child: Row(
                children: [
                  Icon(icon, size: 20, color: foregroundColor),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Text(
                      title,
                      maxLines: 2,
                      softWrap: true,
                      overflow: TextOverflow.ellipsis,
                      style: titleStyle,
                    ),
                  ),
                  if (selected) ...[
                    const SizedBox(width: 12),
                    Icon(
                      Icons.check_rounded,
                      size: 20,
                      color: colorScheme.onPrimaryContainer,
                    ),
                  ],
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
