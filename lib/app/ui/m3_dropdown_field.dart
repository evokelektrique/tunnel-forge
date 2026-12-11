import 'package:material_ui/material_ui.dart';

import 'package:tunnel_forge/app/ui/m3_surface_group.dart';

/// Material 3 soft-filled dropdown trigger that opens a grouped bottom-sheet picker.
class M3DropdownField<T> extends StatefulWidget {
  const M3DropdownField({
    super.key,
    required this.value,
    required this.items,
    required this.labelOf,
    required this.onChanged,
    this.label,
    this.sheetTitle,
    this.semanticsLabel,
    this.helperText,
    this.errorText,
    this.subtitleOf,
    this.enabled = true,
    this.expands = false,
    this.contentPadding,
  });

  final T value;
  final List<T> items;
  final String Function(T) labelOf;
  final ValueChanged<T> onChanged;
  final String? label;
  final String? sheetTitle;
  final String? semanticsLabel;
  final String? helperText;
  final String? errorText;
  final String? Function(T)? subtitleOf;
  final bool enabled;
  final bool expands;
  final EdgeInsetsGeometry? contentPadding;

  @override
  State<M3DropdownField<T>> createState() => _M3DropdownFieldState<T>();
}

class _M3DropdownFieldState<T> extends State<M3DropdownField<T>> {
  bool _sheetOpen = false;

  Future<void> _openPicker() async {
    if (!widget.enabled || widget.items.isEmpty) return;
    FocusManager.instance.primaryFocus?.unfocus();
    setState(() => _sheetOpen = true);
    final theme = Theme.of(context);
    final cs = theme.colorScheme;
    final sheetColor = theme.bottomSheetTheme.backgroundColor ?? cs.surface;
    final disableAnimations = MediaQuery.disableAnimationsOf(context);
    final title = widget.sheetTitle ?? widget.label;

    T? selected;
    try {
      selected = await showModalBottomSheet<T>(
        context: context,
        isScrollControlled: true,
        showDragHandle: true,
        useRootNavigator: true,
        useSafeArea: true,
        sheetAnimationStyle: disableAnimations
            ? AnimationStyle.noAnimation
            : null,
        backgroundColor: sheetColor,
        builder: (sheetContext) => _M3DropdownPickerSheet<T>(
          title: title,
          selectedValue: widget.value,
          items: widget.items,
          labelOf: widget.labelOf,
          subtitleOf: widget.subtitleOf,
        ),
      );
    } finally {
      if (mounted) {
        setState(() => _sheetOpen = false);
      }
    }
    if (selected != null && mounted) {
      widget.onChanged(selected);
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final cs = theme.colorScheme;
    final tt = theme.textTheme;
    final highContrast = MediaQuery.highContrastOf(context);
    final disableAnimations = MediaQuery.disableAnimationsOf(context);
    final selectedLabel = widget.labelOf(widget.value);
    final effectiveLabel =
        widget.semanticsLabel ?? widget.label ?? selectedLabel;
    final hasError = widget.errorText != null && widget.errorText!.isNotEmpty;

    final BorderSide borderSide;
    if (hasError) {
      borderSide = BorderSide(color: cs.error, width: highContrast ? 1.5 : 1.2);
    } else if (_sheetOpen) {
      borderSide = BorderSide(
        color: cs.primary,
        width: highContrast ? 2.2 : 1.6,
      );
    } else if (highContrast) {
      borderSide = BorderSide(color: cs.outline, width: 1.5);
    } else {
      borderSide = BorderSide.none;
    }

    final textColor = widget.enabled
        ? cs.onSurface
        : cs.onSurface.withValues(alpha: 0.38);
    final iconColor = widget.enabled
        ? cs.onSurfaceVariant
        : cs.onSurface.withValues(alpha: 0.38);

    final chevron = AnimatedRotation(
      turns: _sheetOpen ? 0.5 : 0.0,
      duration: disableAnimations
          ? Duration.zero
          : const Duration(milliseconds: 180),
      curve: Curves.easeOutCubic,
      child: Icon(
        Icons.keyboard_arrow_down_rounded,
        size: 22,
        color: iconColor,
      ),
    );

    final valueRow = Row(
      children: [
        Expanded(
          child: Text(
            selectedLabel,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: tt.bodyLarge?.copyWith(color: textColor),
          ),
        ),
        const SizedBox(width: 8),
        chevron,
      ],
    );

    final Widget innerTrigger;
    if (widget.label != null) {
      innerTrigger = ConstrainedBox(
        constraints: const BoxConstraints(minHeight: 56),
        child: InputDecorator(
          isEmpty: false,
          isFocused: _sheetOpen,
          expands: widget.expands,
          decoration: InputDecoration(
            filled: false,
            isDense: false,
            enabled: widget.enabled,
            labelText: widget.label,
            contentPadding:
                widget.contentPadding ??
                const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
            border: InputBorder.none,
            enabledBorder: InputBorder.none,
            disabledBorder: InputBorder.none,
            focusedBorder: InputBorder.none,
            errorBorder: InputBorder.none,
            focusedErrorBorder: InputBorder.none,
          ),
          child: valueRow,
        ),
      );
    } else {
      innerTrigger = ConstrainedBox(
        constraints: const BoxConstraints(minHeight: 56),
        child: Padding(
          padding:
              widget.contentPadding ??
              const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
          child: Center(child: valueRow),
        ),
      );
    }

    final trigger = Semantics(
      button: true,
      enabled: widget.enabled,
      label: effectiveLabel,
      value: selectedLabel,
      excludeSemantics: true,
      child: Material(
        color: cs.surfaceContainerHigh,
        surfaceTintColor: Colors.transparent,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
          side: borderSide,
        ),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: widget.enabled ? _openPicker : null,
          borderRadius: BorderRadius.circular(16),
          child: innerTrigger,
        ),
      ),
    );

    if (!hasError &&
        (widget.helperText == null || widget.helperText!.isEmpty)) {
      return trigger;
    }

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        trigger,
        if (hasError)
          Padding(
            padding: const EdgeInsetsDirectional.fromSTEB(16, 6, 16, 0),
            child: Semantics(
              liveRegion: true,
              child: Text(
                widget.errorText!,
                maxLines: 2,
                style: tt.bodySmall?.copyWith(color: cs.error),
              ),
            ),
          )
        else if (widget.helperText != null && widget.helperText!.isNotEmpty)
          Padding(
            padding: const EdgeInsetsDirectional.fromSTEB(16, 6, 16, 0),
            child: Text(
              widget.helperText!,
              maxLines: 2,
              style: tt.bodySmall?.copyWith(color: cs.onSurfaceVariant),
            ),
          ),
      ],
    );
  }
}

class _M3DropdownPickerSheet<T> extends StatelessWidget {
  const _M3DropdownPickerSheet({
    required this.title,
    required this.selectedValue,
    required this.items,
    required this.labelOf,
    this.subtitleOf,
  });

  final String? title;
  final T selectedValue;
  final List<T> items;
  final String Function(T) labelOf;
  final String? Function(T)? subtitleOf;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final cs = theme.colorScheme;
    final tt = theme.textTheme;
    final highContrast = MediaQuery.highContrastOf(context);
    final maxHeight = MediaQuery.sizeOf(context).height * 0.72;
    final side = m3GroupBorderSide(context);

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
              if (title != null && title!.trim().isNotEmpty)
                Padding(
                  padding: const EdgeInsets.only(bottom: 12),
                  child: Semantics(
                    header: true,
                    child: Text(
                      title!,
                      style: tt.titleLarge?.copyWith(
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
                      for (var i = 0; i < items.length; i++) ...[
                        () {
                          final item = items[i];
                          final selected = item == selectedValue;
                          final subtitle = subtitleOf?.call(item);
                          final itemShape = m3GroupItemShape(
                            i,
                            items.length,
                            side: selected && highContrast
                                ? BorderSide(color: cs.primary, width: 1.5)
                                : side,
                          );
                          final bgColor = selected
                              ? cs.primaryContainer
                              : cs.surfaceContainer;
                          final fgColor = selected
                              ? cs.onPrimaryContainer
                              : cs.onSurface;
                          final subColor = selected
                              ? cs.onPrimaryContainer
                              : cs.onSurfaceVariant;
                          return Semantics(
                            button: true,
                            selected: selected,
                            inMutuallyExclusiveGroup: true,
                            child: Material(
                              color: bgColor,
                              surfaceTintColor: Colors.transparent,
                              shape: itemShape,
                              clipBehavior: Clip.antiAlias,
                              child: InkWell(
                                onTap: () => Navigator.of(context).pop(item),
                                customBorder: itemShape,
                                child: ConstrainedBox(
                                  constraints: const BoxConstraints(
                                    minHeight: 54,
                                  ),
                                  child: Padding(
                                    padding: const EdgeInsets.symmetric(
                                      horizontal: 18,
                                      vertical: 14,
                                    ),
                                    child: Row(
                                      children: [
                                        Expanded(
                                          child: Column(
                                            mainAxisSize: MainAxisSize.min,
                                            crossAxisAlignment:
                                                CrossAxisAlignment.start,
                                            children: [
                                              Text(
                                                labelOf(item),
                                                style: tt.titleMedium?.copyWith(
                                                  color: fgColor,
                                                  fontWeight: selected
                                                      ? FontWeight.w700
                                                      : FontWeight.w600,
                                                ),
                                              ),
                                              if (subtitle != null &&
                                                  subtitle.isNotEmpty) ...[
                                                const SizedBox(height: 2),
                                                Text(
                                                  subtitle,
                                                  style: tt.bodySmall?.copyWith(
                                                    color: subColor,
                                                  ),
                                                ),
                                              ],
                                            ],
                                          ),
                                        ),
                                        if (selected) ...[
                                          const SizedBox(width: 12),
                                          Icon(
                                            Icons.check_rounded,
                                            size: 20,
                                            color: cs.onPrimaryContainer,
                                          ),
                                        ],
                                      ],
                                    ),
                                  ),
                                ),
                              ),
                            ),
                          );
                        }(),
                        if (i < items.length - 1)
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
