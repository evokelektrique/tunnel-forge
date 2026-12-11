import 'package:material_ui/material_ui.dart';

import 'package:tunnel_forge/app/theme/app_theme.dart';
import 'package:tunnel_forge/app/ui/m3_surface_group.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';

/// Monospace log viewer with level FilterChips and optional horizontal scroll.
class LogsPanel extends StatefulWidget {
  const LogsPanel({
    super.key,
    required this.logs,
    required this.scrollController,
    required this.colorScheme,
    required this.textTheme,
    required this.stickToBottom,
    required this.onJumpToLatest,
    required this.wordWrap,
    required this.hasAnyLogs,
    this.selectedLevel,
    this.onLevelChanged,
  });

  final List<LogEntry> logs;
  final ScrollController scrollController;
  final ColorScheme colorScheme;
  final TextTheme textTheme;
  final bool stickToBottom;
  final VoidCallback onJumpToLatest;
  final bool wordWrap;
  final bool hasAnyLogs;
  final LogDisplayLevel? selectedLevel;
  final ValueChanged<LogDisplayLevel>? onLevelChanged;

  @override
  State<LogsPanel> createState() => _LogsPanelState();
}

class _LogsPanelState extends State<LogsPanel> {
  final ScrollController _horizontalScroll = ScrollController();

  @override
  void dispose() {
    _horizontalScroll.dispose();
    super.dispose();
  }

  Widget _buildLevelChips(BuildContext context) {
    final onLevelChanged = widget.onLevelChanged;
    if (onLevelChanged == null) return const SizedBox.shrink();
    final cs = widget.colorScheme;
    final tt = widget.textTheme;
    final highContrast = MediaQuery.highContrastOf(context);
    final activeLevel = widget.selectedLevel ?? LogDisplayLevel.info;
    return Semantics(
      label: AppL10n.of(context).logLevel,
      child: SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
        child: Row(
          children: [
            for (var i = 0; i < LogDisplayLevel.values.length; i++) ...[
              if (i > 0) const SizedBox(width: 8),
              () {
                final level = LogDisplayLevel.values[i];
                final selected = level == activeLevel;
                return FilterChip(
                  key: ValueKey<String>('logs_filter_${level.storageValue}'),
                  label: Text(level.label),
                  selected: selected,
                  showCheckmark: false,
                  onSelected: (_) => onLevelChanged(level),
                  backgroundColor: cs.surfaceContainerHigh,
                  selectedColor: cs.primary,
                  materialTapTargetSize: MaterialTapTargetSize.padded,
                  shape: const StadiumBorder(),
                  side: BorderSide(
                    color: selected
                        ? Colors.transparent
                        : (highContrast ? cs.outline : cs.outlineVariant),
                  ),
                  labelStyle: tt.labelLarge?.copyWith(
                    color: selected ? cs.onPrimary : cs.onSurface,
                    fontWeight: FontWeight.w600,
                  ),
                );
              }(),
            ],
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final logs = widget.logs;
    final t = AppL10n.of(context);
    final cs = widget.colorScheme;
    final tt = widget.textTheme;

    if (logs.isEmpty) {
      final title = widget.hasAnyLogs ? t.noLogsMatch : t.noActivityYet;
      final subtitle = widget.hasAnyLogs
          ? t.differentLogLevel
          : t.logsWillAppear;
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          _buildLevelChips(context),
          Expanded(
            child: Center(
              child: SingleChildScrollView(
                padding: const EdgeInsets.all(24),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    ExcludeSemantics(
                      child: Container(
                        width: 64,
                        height: 64,
                        decoration: BoxDecoration(
                          color: cs.surfaceContainerHigh,
                          borderRadius: BorderRadius.circular(20),
                        ),
                        alignment: Alignment.center,
                        child: Icon(
                          Icons.terminal_rounded,
                          size: 32,
                          color: cs.onSurfaceVariant,
                        ),
                      ),
                    ),
                    const SizedBox(height: 14),
                    Text(
                      title,
                      textAlign: TextAlign.center,
                      style: tt.bodyLarge?.copyWith(color: cs.onSurfaceVariant),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      subtitle,
                      textAlign: TextAlign.center,
                      style: tt.bodySmall?.copyWith(color: cs.onSurfaceVariant),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ],
      );
    }

    final theme = Theme.of(context);
    final semanticColors =
        theme.extension<AppSemanticColors>() ??
        AppSemanticColors.fallback(theme.brightness);
    final baseSize = (tt.bodySmall?.fontSize ?? 12) * 0.9;
    final mono = tt.bodySmall?.copyWith(
      fontFamily: 'monospace',
      fontFamilyFallback: const ['monospace'],
      fontSize: baseSize,
      height: 1.38,
      fontFeatures: const [FontFeature.tabularFigures()],
    );
    final timeStyle = mono?.copyWith(
      color: cs.onSurfaceVariant,
      fontWeight: FontWeight.w500,
    );
    final sourceStyle = mono?.copyWith(
      color: cs.primary,
      fontWeight: FontWeight.w600,
    );

    Widget logList({double? height, double? width}) {
      Widget list = ListView.builder(
        controller: widget.scrollController,
        reverse: true,
        padding: EdgeInsets.fromLTRB(8, 8, 8, widget.stickToBottom ? 10 : 68),
        itemCount: logs.length,
        addAutomaticKeepAlives: false,
        scrollCacheExtent: const ScrollCacheExtent.pixels(300),
        itemBuilder: (context, i) {
          final entryIndex = logs.length - 1 - i;
          final entry = logs[entryIndex];
          final stripe = entryIndex.isEven
              ? cs.surfaceContainerHighest.withValues(alpha: 0.35)
              : null;
          final levelStyle = mono?.copyWith(
            color: switch (entry.level) {
              LogLevel.debug => cs.tertiary,
              LogLevel.info => cs.primary,
              LogLevel.warning => semanticColors.connecting,
              LogLevel.error => cs.error,
            },
            fontWeight: FontWeight.w700,
          );
          final messageStyle = mono?.copyWith(
            color: entry.level == LogLevel.error ? cs.error : cs.onSurface,
          );
          return RepaintBoundary(
            child: DecoratedBox(
              decoration: BoxDecoration(
                color: stripe ?? Colors.transparent,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                child: Text.rich(
                  TextSpan(
                    style: mono,
                    children: [
                      TextSpan(text: entry.timeLabel, style: timeStyle),
                      TextSpan(text: '  '),
                      TextSpan(
                        text: '[${entry.level.label}]',
                        style: levelStyle,
                      ),
                      TextSpan(text: '  '),
                      TextSpan(text: entry.sourceTagLabel, style: sourceStyle),
                      TextSpan(text: '  '),
                      TextSpan(text: entry.message, style: messageStyle),
                    ],
                  ),
                  style: mono,
                  softWrap: widget.wordWrap,
                ),
              ),
            ),
          );
        },
      );
      if (width != null || height != null) {
        list = SizedBox(width: width, height: height, child: list);
      }
      return list;
    }

    final Widget body = widget.wordWrap
        ? logList()
        : LayoutBuilder(
            builder: (context, constraints) {
              final minW = constraints.maxWidth * 2 < 900
                  ? 900.0
                  : constraints.maxWidth * 2;
              return Scrollbar(
                controller: _horizontalScroll,
                thumbVisibility: false,
                child: SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  controller: _horizontalScroll,
                  primary: false,
                  child: ConstrainedBox(
                    constraints: BoxConstraints(minWidth: minW),
                    child: logList(height: constraints.maxHeight, width: minW),
                  ),
                ),
              );
            },
          );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _buildLevelChips(context),
        Expanded(
          child: Padding(
            padding: const EdgeInsets.fromLTRB(12, 0, 12, 12),
            child: Material(
              color: cs.surfaceContainer,
              surfaceTintColor: Colors.transparent,
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(22),
                side: m3GroupBorderSide(context),
              ),
              clipBehavior: Clip.antiAlias,
              child: Stack(
                children: [
                  SelectionArea(
                    child: Directionality(
                      textDirection: TextDirection.ltr,
                      child: body,
                    ),
                  ),
                  if (!widget.stickToBottom)
                    PositionedDirectional(
                      end: 12,
                      bottom: 12,
                      child: FilledButton.icon(
                        onPressed: widget.onJumpToLatest,
                        icon: const Icon(
                          Icons.vertical_align_bottom_rounded,
                          size: 18,
                        ),
                        label: Text(t.latest),
                        style: FilledButton.styleFrom(
                          backgroundColor: cs.primary,
                          foregroundColor: cs.onPrimary,
                          shape: const StadiumBorder(),
                          minimumSize: const Size(48, 48),
                          tapTargetSize: MaterialTapTargetSize.padded,
                          textStyle: tt.labelMedium,
                          padding: const EdgeInsets.symmetric(
                            horizontal: 16,
                            vertical: 12,
                          ),
                        ),
                      ),
                    ),
                ],
              ),
            ),
          ),
        ),
      ],
    );
  }
}
