import 'package:material_ui/material_ui.dart';

/// Outer and inner corner radii for Android 16 / M3 Expressive grouped rows.
const double kM3GroupOuterRadius = 20;
const double kM3GroupInnerRadius = 6;
const double kM3GroupGap = 2;

/// Shape for item [index] inside a [count]-item M3 Expressive surface group.
RoundedRectangleBorder m3GroupItemShape(
  int index,
  int count, {
  BorderSide side = BorderSide.none,
  double outerRadius = kM3GroupOuterRadius,
  double innerRadius = kM3GroupInnerRadius,
}) {
  final isFirst = index <= 0;
  final isLast = index >= count - 1;
  final top = Radius.circular(isFirst ? outerRadius : innerRadius);
  final bottom = Radius.circular(isLast ? outerRadius : innerRadius);
  return RoundedRectangleBorder(
    borderRadius: BorderRadius.vertical(top: top, bottom: bottom),
    side: side,
  );
}

/// Returns a crisp high-contrast outline when enabled, or [BorderSide.none].
BorderSide m3GroupBorderSide(
  BuildContext context, {
  Color? color,
  double width = 1.2,
}) {
  if (!MediaQuery.highContrastOf(context)) return BorderSide.none;
  return BorderSide(
    color: color ?? Theme.of(context).colorScheme.outline,
    width: width,
  );
}

/// Vertical stack of [children] rendered as a connected M3 Expressive group.
class M3SurfaceGroup extends StatelessWidget {
  const M3SurfaceGroup({
    super.key,
    required this.children,
    this.color,
    this.gap = kM3GroupGap,
    this.outerRadius = kM3GroupOuterRadius,
    this.innerRadius = kM3GroupInnerRadius,
  });

  final List<Widget> children;
  final Color? color;
  final double gap;
  final double outerRadius;
  final double innerRadius;

  @override
  Widget build(BuildContext context) {
    if (children.isEmpty) return const SizedBox.shrink();
    final surfaceColor =
        color ?? Theme.of(context).colorScheme.surfaceContainer;
    final side = m3GroupBorderSide(context);
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        for (var i = 0; i < children.length; i++) ...[
          if (i > 0) SizedBox(height: gap),
          Material(
            color: surfaceColor,
            surfaceTintColor: Colors.transparent,
            clipBehavior: Clip.antiAlias,
            shape: m3GroupItemShape(
              i,
              children.length,
              side: side,
              outerRadius: outerRadius,
              innerRadius: innerRadius,
            ),
            child: children[i],
          ),
        ],
      ],
    );
  }
}
