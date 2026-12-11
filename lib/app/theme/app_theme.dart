import 'package:material_ui/material_ui.dart';

/// Neutral structural palette plus semantic state colors.
abstract final class AppPalette {
  static const Color lightPrimary = Color(0xFF1B1F24);
  static const Color lightOnPrimary = Colors.white;
  static const Color lightPrimaryContainer = Color(0xFFE7EAEC);
  static const Color lightOnPrimaryContainer = Color(0xFF12161B);
  static const Color lightSecondary = Color(0xFF2D6A4F);
  static const Color lightOnSecondary = Colors.white;
  static const Color lightSecondaryContainer = Color(0xFFDDEEE4);
  static const Color lightOnSecondaryContainer = Color(0xFF163323);
  static const Color lightTertiary = Color(0xFF0E6F31);
  static const Color lightOnTertiary = Colors.white;
  static const Color lightTertiaryContainer = Color(0xFFD9F4E6);
  static const Color lightOnTertiaryContainer = Color(0xFF0E3525);
  static const Color lightError = Color(0xFFB71C1C);
  static const Color lightOnError = Colors.white;
  static const Color lightSurface = Color(0xFFF6F7F8);
  static const Color lightSurfaceDim = Color(0xFFEEF1F3);
  static const Color lightSurfaceBright = Colors.white;
  static const Color lightSurfaceContainerLowest = Colors.white;
  static const Color lightSurfaceContainerLow = Color(0xFFF8FAFB);
  static const Color lightSurfaceContainer = Color(0xFFFFFFFF);
  static const Color lightSurfaceContainerHigh = Color(0xFFEDF0F2);
  static const Color lightSurfaceContainerHighest = Color(0xFFE4E8EC);
  static const Color lightOnSurface = Color(0xFF12161B);
  static const Color lightOnSurfaceVariant = Color(0xFF535E6B);
  static const Color lightOutline = Color(0xFF707A86);
  static const Color lightOutlineVariant = Color(0xFFD3D9E0);
  static const Color darkPrimary = Color(0xFFECEFF2);
  static const Color darkOnPrimary = Color(0xFF12161B);
  static const Color darkPrimaryContainer = Color(0xFF222A32);
  static const Color darkOnPrimaryContainer = Color(0xFFF3F5F7);
  static const Color darkSecondary = Color(0xFFA6D8B8);
  static const Color darkOnSecondary = Color(0xFF102117);
  static const Color darkSecondaryContainer = Color(0xFF1A2B21);
  static const Color darkOnSecondaryContainer = Color(0xFFD7F0E0);
  static const Color darkTertiary = Color(0xFF6FD39A);
  static const Color darkOnTertiary = Color(0xFF0B2418);
  static const Color darkTertiaryContainer = Color(0xFF173225);
  static const Color darkOnTertiaryContainer = Color(0xFFC9F2DA);
  static const Color darkError = Color(0xFFFF7A73);
  static const Color darkOnError = Color(0xFF3D0705);
  static const Color darkSurface = Color(0xFF0E1114);
  static const Color darkSurfaceDim = Color(0xFF0A0D10);
  static const Color darkSurfaceBright = Color(0xFF191E24);
  static const Color darkSurfaceContainerLowest = Color(0xFF0A0D10);
  static const Color darkSurfaceContainerLow = Color(0xFF12161B);
  static const Color darkSurfaceContainer = Color(0xFF161B21);
  static const Color darkSurfaceContainerHigh = Color(0xFF1D242C);
  static const Color darkSurfaceContainerHighest = Color(0xFF252D37);
  static const Color darkOnSurface = Color(0xFFF3F5F7);
  static const Color darkOnSurfaceVariant = Color(0xFFB0BAC4);
  static const Color darkOutline = Color(0xFF7A8694);
  static const Color darkOutlineVariant = Color(0xFF2A323A);
}

@immutable
class AppSemanticColors extends ThemeExtension<AppSemanticColors> {
  const AppSemanticColors({
    required this.connectIdle,
    required this.onConnectIdle,
    required this.connected,
    required this.onConnected,
    required this.connecting,
    required this.onConnecting,
    required this.disconnect,
    required this.onDisconnect,
    required this.info,
    required this.onInfo,
  });

  final Color connectIdle;
  final Color onConnectIdle;
  final Color connected;
  final Color onConnected;
  final Color connecting;
  final Color onConnecting;
  final Color disconnect;
  final Color onDisconnect;
  final Color info;
  final Color onInfo;

  const AppSemanticColors.light()
    : this(
        connectIdle: AppPalette.lightPrimary,
        onConnectIdle: AppPalette.lightOnPrimary,
        connected: AppPalette.lightTertiary,
        onConnected: AppPalette.lightOnTertiary,
        connecting: const Color(0xFF854F00),
        onConnecting: Colors.white,
        disconnect: AppPalette.lightError,
        onDisconnect: AppPalette.lightOnError,
        info: AppPalette.lightSecondary,
        onInfo: AppPalette.lightOnSecondary,
      );

  const AppSemanticColors.dark()
    : this(
        connectIdle: AppPalette.darkPrimary,
        onConnectIdle: AppPalette.darkOnPrimary,
        connected: AppPalette.darkTertiary,
        onConnected: AppPalette.darkOnTertiary,
        connecting: const Color(0xFFF0BE62),
        onConnecting: const Color(0xFF1B1B1F),
        disconnect: AppPalette.darkError,
        onDisconnect: AppPalette.darkOnError,
        info: AppPalette.darkSecondary,
        onInfo: AppPalette.darkOnSecondary,
      );

  const AppSemanticColors.highContrastLight()
    : this(
        connectIdle: Colors.black,
        onConnectIdle: Colors.white,
        connected: const Color(0xFF0B5D27),
        onConnected: Colors.white,
        connecting: const Color(0xFF6E4100),
        onConnecting: Colors.white,
        disconnect: const Color(0xFF9E1616),
        onDisconnect: Colors.white,
        info: const Color(0xFF144D33),
        onInfo: Colors.white,
      );

  const AppSemanticColors.highContrastDark()
    : this(
        connectIdle: Colors.white,
        onConnectIdle: Colors.black,
        connected: const Color(0xFF7EE8A8),
        onConnected: Colors.black,
        connecting: const Color(0xFFFFD275),
        onConnecting: Colors.black,
        disconnect: const Color(0xFFFF8A80),
        onDisconnect: Colors.black,
        info: const Color(0xFFBDF2D0),
        onInfo: Colors.black,
      );

  static AppSemanticColors fallback(Brightness brightness) =>
      brightness == Brightness.light
      ? const AppSemanticColors.light()
      : const AppSemanticColors.dark();

  @override
  AppSemanticColors copyWith({
    Color? connectIdle,
    Color? onConnectIdle,
    Color? connected,
    Color? onConnected,
    Color? connecting,
    Color? onConnecting,
    Color? disconnect,
    Color? onDisconnect,
    Color? info,
    Color? onInfo,
  }) {
    return AppSemanticColors(
      connectIdle: connectIdle ?? this.connectIdle,
      onConnectIdle: onConnectIdle ?? this.onConnectIdle,
      connected: connected ?? this.connected,
      onConnected: onConnected ?? this.onConnected,
      connecting: connecting ?? this.connecting,
      onConnecting: onConnecting ?? this.onConnecting,
      disconnect: disconnect ?? this.disconnect,
      onDisconnect: onDisconnect ?? this.onDisconnect,
      info: info ?? this.info,
      onInfo: onInfo ?? this.onInfo,
    );
  }

  @override
  AppSemanticColors lerp(
    covariant ThemeExtension<AppSemanticColors>? other,
    double t,
  ) {
    if (other is! AppSemanticColors) return this;
    return AppSemanticColors(
      connectIdle: Color.lerp(connectIdle, other.connectIdle, t) ?? connectIdle,
      onConnectIdle:
          Color.lerp(onConnectIdle, other.onConnectIdle, t) ?? onConnectIdle,
      connected: Color.lerp(connected, other.connected, t) ?? connected,
      onConnected: Color.lerp(onConnected, other.onConnected, t) ?? onConnected,
      connecting: Color.lerp(connecting, other.connecting, t) ?? connecting,
      onConnecting:
          Color.lerp(onConnecting, other.onConnecting, t) ?? onConnecting,
      disconnect: Color.lerp(disconnect, other.disconnect, t) ?? disconnect,
      onDisconnect:
          Color.lerp(onDisconnect, other.onDisconnect, t) ?? onDisconnect,
      info: Color.lerp(info, other.info, t) ?? info,
      onInfo: Color.lerp(onInfo, other.onInfo, t) ?? onInfo,
    );
  }
}

const Color _kSeedColor = AppPalette.lightPrimary;

/// Shared light/dark [ThemeData] for [MaterialApp] (Material 3, neutral base).
ThemeData appTheme(
  Brightness brightness, {
  String fontFamily = 'Estedad',
  bool highContrast = false,
}) {
  final baseTheme = ThemeData(
    brightness: brightness,
    fontFamily: fontFamily,
    useMaterial3: true,
  );
  final baseText = baseTheme.textTheme;
  final seedScheme = ColorScheme.fromSeed(
    seedColor: _kSeedColor,
    brightness: brightness,
    dynamicSchemeVariant: DynamicSchemeVariant.neutral,
  );
  final baseScheme = brightness == Brightness.light
      ? seedScheme.copyWith(
          primary: AppPalette.lightPrimary,
          onPrimary: AppPalette.lightOnPrimary,
          primaryContainer: AppPalette.lightPrimaryContainer,
          onPrimaryContainer: AppPalette.lightOnPrimaryContainer,
          secondary: AppPalette.lightSecondary,
          onSecondary: AppPalette.lightOnSecondary,
          secondaryContainer: AppPalette.lightSecondaryContainer,
          onSecondaryContainer: AppPalette.lightOnSecondaryContainer,
          tertiary: AppPalette.lightTertiary,
          onTertiary: AppPalette.lightOnTertiary,
          tertiaryContainer: AppPalette.lightTertiaryContainer,
          onTertiaryContainer: AppPalette.lightOnTertiaryContainer,
          error: AppPalette.lightError,
          onError: AppPalette.lightOnError,
          surface: AppPalette.lightSurface,
          surfaceDim: AppPalette.lightSurfaceDim,
          surfaceBright: AppPalette.lightSurfaceBright,
          surfaceContainerLowest: AppPalette.lightSurfaceContainerLowest,
          surfaceContainerLow: AppPalette.lightSurfaceContainerLow,
          surfaceContainer: AppPalette.lightSurfaceContainer,
          surfaceContainerHigh: AppPalette.lightSurfaceContainerHigh,
          surfaceContainerHighest: AppPalette.lightSurfaceContainerHighest,
          onSurface: AppPalette.lightOnSurface,
          onSurfaceVariant: AppPalette.lightOnSurfaceVariant,
          outline: AppPalette.lightOutline,
          outlineVariant: AppPalette.lightOutlineVariant,
          shadow: Colors.black.withValues(alpha: 0.16),
        )
      : seedScheme.copyWith(
          primary: AppPalette.darkPrimary,
          onPrimary: AppPalette.darkOnPrimary,
          primaryContainer: AppPalette.darkPrimaryContainer,
          onPrimaryContainer: AppPalette.darkOnPrimaryContainer,
          secondary: AppPalette.darkSecondary,
          onSecondary: AppPalette.darkOnSecondary,
          secondaryContainer: AppPalette.darkSecondaryContainer,
          onSecondaryContainer: AppPalette.darkOnSecondaryContainer,
          tertiary: AppPalette.darkTertiary,
          onTertiary: AppPalette.darkOnTertiary,
          tertiaryContainer: AppPalette.darkTertiaryContainer,
          onTertiaryContainer: AppPalette.darkOnTertiaryContainer,
          error: AppPalette.darkError,
          onError: AppPalette.darkOnError,
          surface: AppPalette.darkSurface,
          surfaceDim: AppPalette.darkSurfaceDim,
          surfaceBright: AppPalette.darkSurfaceBright,
          surfaceContainerLowest: AppPalette.darkSurfaceContainerLowest,
          surfaceContainerLow: AppPalette.darkSurfaceContainerLow,
          surfaceContainer: AppPalette.darkSurfaceContainer,
          surfaceContainerHigh: AppPalette.darkSurfaceContainerHigh,
          surfaceContainerHighest: AppPalette.darkSurfaceContainerHighest,
          onSurface: AppPalette.darkOnSurface,
          onSurfaceVariant: AppPalette.darkOnSurfaceVariant,
          outline: AppPalette.darkOutline,
          outlineVariant: AppPalette.darkOutlineVariant,
          shadow: Colors.black.withValues(alpha: 0.34),
        );
  final scheme = !highContrast
      ? baseScheme
      : (brightness == Brightness.light
            ? baseScheme.copyWith(
                primary: Colors.black,
                onPrimary: Colors.white,
                primaryContainer: const Color(0xFFE3E7EC),
                onPrimaryContainer: Colors.black,
                secondary: const Color(0xFF144D33),
                onSecondary: Colors.white,
                secondaryContainer: const Color(0xFFCDEBD9),
                onSecondaryContainer: Colors.black,
                tertiary: const Color(0xFF0B5D27),
                onTertiary: Colors.white,
                tertiaryContainer: const Color(0xFFC9EED7),
                onTertiaryContainer: Colors.black,
                error: const Color(0xFF9E1616),
                onError: Colors.white,
                surface: Colors.white,
                surfaceDim: const Color(0xFFF3F5F7),
                surfaceBright: Colors.white,
                surfaceContainerLowest: Colors.white,
                surfaceContainerLow: const Color(0xFFFAFBFD),
                surfaceContainer: Colors.white,
                surfaceContainerHigh: const Color(0xFFF1F3F6),
                surfaceContainerHighest: const Color(0xFFE3E7EC),
                onSurface: Colors.black,
                onSurfaceVariant: const Color(0xFF2B333C),
                outline: const Color(0xFF1B1F24),
                outlineVariant: const Color(0xFF4A535E),
              )
            : baseScheme.copyWith(
                primary: Colors.white,
                onPrimary: Colors.black,
                primaryContainer: const Color(0xFF1F262E),
                onPrimaryContainer: Colors.white,
                secondary: const Color(0xFFBDF2D0),
                onSecondary: Colors.black,
                secondaryContainer: const Color(0xFF173828),
                onSecondaryContainer: Colors.white,
                tertiary: const Color(0xFF7EE8A8),
                onTertiary: Colors.black,
                tertiaryContainer: const Color(0xFF133824),
                onTertiaryContainer: Colors.white,
                error: const Color(0xFFFF8A80),
                onError: Colors.black,
                surface: Colors.black,
                surfaceDim: Colors.black,
                surfaceBright: const Color(0xFF191F26),
                surfaceContainerLowest: Colors.black,
                surfaceContainerLow: const Color(0xFF0A0D10),
                surfaceContainer: const Color(0xFF0E1216),
                surfaceContainerHigh: const Color(0xFF161C22),
                surfaceContainerHighest: const Color(0xFF1F2730),
                onSurface: Colors.white,
                onSurfaceVariant: const Color(0xFFD6DCE2),
                outline: const Color(0xFFC8D0D8),
                outlineVariant: const Color(0xFF7A8694),
              ));
  final semanticColors = highContrast
      ? (brightness == Brightness.light
            ? const AppSemanticColors.highContrastLight()
            : const AppSemanticColors.highContrastDark())
      : (brightness == Brightness.light
            ? const AppSemanticColors.light()
            : const AppSemanticColors.dark());
  final errorBorderWidth = highContrast ? 1.5 : 1.2;
  final focusedBorderWidth = highContrast ? 2.2 : 1.6;
  final inputBorder = _FilledRoundedInputBorder(
    borderSide: highContrast
        ? BorderSide(color: scheme.outline, width: 1.5)
        : BorderSide.none,
  );
  final groupBorder = highContrast
      ? BorderSide(color: scheme.outline, width: 1.2)
      : BorderSide.none;
  return ThemeData(
    colorScheme: scheme,
    fontFamily: fontFamily,
    useMaterial3: true,
    visualDensity: VisualDensity.standard,
    materialTapTargetSize: MaterialTapTargetSize.padded,
    extensions: <ThemeExtension<dynamic>>[semanticColors],
    scaffoldBackgroundColor: scheme.surface,
    canvasColor: scheme.surface,
    textTheme: baseText.copyWith(
      titleLarge: baseText.titleLarge?.copyWith(
        fontWeight: FontWeight.w700,
        letterSpacing: 0,
      ),
      titleMedium: baseText.titleMedium?.copyWith(
        fontWeight: FontWeight.w600,
        letterSpacing: 0,
      ),
      titleSmall: baseText.titleSmall?.copyWith(fontWeight: FontWeight.w600),
      bodyLarge: baseText.bodyLarge?.copyWith(height: 1.35),
      bodyMedium: baseText.bodyMedium?.copyWith(height: 1.4),
      bodySmall: baseText.bodySmall?.copyWith(height: 1.35),
      labelLarge: baseText.labelLarge?.copyWith(
        fontWeight: FontWeight.w600,
        letterSpacing: 0.1,
      ),
    ),
    appBarTheme: AppBarTheme(
      centerTitle: false,
      scrolledUnderElevation: 0,
      backgroundColor: scheme.surface,
      foregroundColor: scheme.onSurface,
    ),
    bottomSheetTheme: BottomSheetThemeData(
      backgroundColor: brightness == Brightness.light
          ? scheme.surfaceDim
          : scheme.surface,
      surfaceTintColor: Colors.transparent,
      dragHandleColor: scheme.onSurfaceVariant.withValues(alpha: 0.45),
      dragHandleSize: const Size(36, 4),
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(28)),
      ),
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: scheme.surfaceContainerHigh,
      surfaceTintColor: Colors.transparent,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(28),
        side: groupBorder,
      ),
    ),
    popupMenuTheme: PopupMenuThemeData(
      color: scheme.surfaceContainerHigh,
      surfaceTintColor: Colors.transparent,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(18),
        side: groupBorder,
      ),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: scheme.surfaceContainerHigh,
      isDense: false,
      contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
      constraints: const BoxConstraints(minHeight: 56),
      border: inputBorder,
      enabledBorder: inputBorder,
      disabledBorder: inputBorder,
      focusedBorder: inputBorder.copyWith(
        borderSide: BorderSide(
          color: scheme.primary,
          width: focusedBorderWidth,
        ),
      ),
      errorBorder: inputBorder.copyWith(
        borderSide: BorderSide(color: scheme.error, width: errorBorderWidth),
      ),
      focusedErrorBorder: inputBorder.copyWith(
        borderSide: BorderSide(color: scheme.error, width: focusedBorderWidth),
      ),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        minimumSize: const Size(48, 48),
        tapTargetSize: MaterialTapTargetSize.padded,
        shape: const StadiumBorder(),
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 12),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        minimumSize: const Size(48, 48),
        tapTargetSize: MaterialTapTargetSize.padded,
        shape: const StadiumBorder(),
        side: BorderSide(
          color: highContrast ? scheme.outline : scheme.outlineVariant,
        ),
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 12),
      ),
    ),
    textButtonTheme: TextButtonThemeData(
      style: TextButton.styleFrom(
        minimumSize: const Size(48, 48),
        tapTargetSize: MaterialTapTargetSize.padded,
        shape: const StadiumBorder(),
      ),
    ),
    iconButtonTheme: IconButtonThemeData(
      style: IconButton.styleFrom(
        minimumSize: const Size(48, 48),
        tapTargetSize: MaterialTapTargetSize.padded,
      ),
    ),
    switchTheme: SwitchThemeData(
      thumbIcon: WidgetStateProperty.resolveWith<Icon?>((states) {
        if (!states.contains(WidgetState.selected)) return null;
        return Icon(Icons.check, size: 16, color: scheme.primary);
      }),
      thumbColor: WidgetStateProperty.resolveWith<Color?>((states) {
        if (states.contains(WidgetState.disabled)) {
          return scheme.onSurface.withValues(alpha: 0.38);
        }
        return states.contains(WidgetState.selected)
            ? scheme.onPrimary
            : scheme.outline;
      }),
      trackColor: WidgetStateProperty.resolveWith<Color?>((states) {
        if (states.contains(WidgetState.disabled)) {
          return scheme.surfaceContainerHighest;
        }
        return states.contains(WidgetState.selected)
            ? scheme.primary
            : scheme.surfaceContainerHighest;
      }),
      trackOutlineColor: WidgetStateProperty.resolveWith<Color?>((states) {
        if (states.contains(WidgetState.selected)) return Colors.transparent;
        return highContrast ? scheme.outline : scheme.outlineVariant;
      }),
    ),
    chipTheme: ChipThemeData(
      shape: const StadiumBorder(),
      showCheckmark: false,
      backgroundColor: scheme.surfaceContainerHigh,
      selectedColor: scheme.primary,
      secondarySelectedColor: scheme.primary,
      side: BorderSide(
        color: highContrast ? scheme.outline : scheme.outlineVariant,
      ),
      labelStyle: baseText.labelLarge?.copyWith(color: scheme.onSurface),
      secondaryLabelStyle: baseText.labelLarge?.copyWith(
        color: scheme.onPrimary,
      ),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
    ),
    segmentedButtonTheme: SegmentedButtonThemeData(
      style: ButtonStyle(
        shape: const WidgetStatePropertyAll(StadiumBorder()),
        minimumSize: const WidgetStatePropertyAll(Size(48, 48)),
        tapTargetSize: MaterialTapTargetSize.padded,
        backgroundColor: WidgetStateProperty.resolveWith<Color?>((states) {
          return states.contains(WidgetState.selected)
              ? scheme.primaryContainer
              : scheme.surfaceContainer;
        }),
        foregroundColor: WidgetStateProperty.resolveWith<Color?>((states) {
          return states.contains(WidgetState.selected)
              ? scheme.onPrimaryContainer
              : scheme.onSurface;
        }),
        side: WidgetStatePropertyAll(
          BorderSide(
            color: highContrast ? scheme.outline : scheme.outlineVariant,
          ),
        ),
      ),
    ),
    tabBarTheme: TabBarThemeData(
      dividerColor: Colors.transparent,
      indicatorSize: TabBarIndicatorSize.tab,
      splashBorderRadius: BorderRadius.circular(999),
      indicator: BoxDecoration(
        color: scheme.primaryContainer,
        borderRadius: BorderRadius.circular(999),
        border: highContrast ? Border.all(color: scheme.outline) : null,
      ),
      labelColor: scheme.onPrimaryContainer,
      unselectedLabelColor: scheme.onSurfaceVariant,
    ),
    cardTheme: CardThemeData(
      color: scheme.surfaceContainer,
      surfaceTintColor: Colors.transparent,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(20),
        side: groupBorder,
      ),
      margin: EdgeInsets.zero,
    ),
    navigationBarTheme: NavigationBarThemeData(
      height: 80,
      elevation: 0,
      backgroundColor: scheme.surfaceContainerHigh,
      surfaceTintColor: Colors.transparent,
      indicatorColor: scheme.primaryContainer,
      indicatorShape: const StadiumBorder(),
      labelBehavior: NavigationDestinationLabelBehavior.alwaysShow,
      iconTheme: WidgetStateProperty.resolveWith<IconThemeData?>((states) {
        final selected = states.contains(WidgetState.selected);
        return IconThemeData(
          size: 24,
          color: selected ? scheme.onPrimaryContainer : scheme.onSurfaceVariant,
        );
      }),
      labelTextStyle: WidgetStateProperty.resolveWith<TextStyle?>((states) {
        final selected = states.contains(WidgetState.selected);
        return baseText.labelMedium?.copyWith(
          color: selected ? scheme.onSurface : scheme.onSurfaceVariant,
          fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
        );
      }),
    ),
    snackBarTheme: const SnackBarThemeData(behavior: SnackBarBehavior.floating),
  );
}

/// Soft-filled rounded input border that seats floating labels inside the container.
class _FilledRoundedInputBorder extends InputBorder {
  const _FilledRoundedInputBorder({
    super.borderSide = BorderSide.none,
    this.borderRadius = const BorderRadius.all(Radius.circular(16)),
  });

  final BorderRadius borderRadius;

  @override
  bool get isOutline => false;

  @override
  EdgeInsetsGeometry get dimensions => EdgeInsets.zero;

  @override
  _FilledRoundedInputBorder copyWith({
    BorderSide? borderSide,
    BorderRadius? borderRadius,
  }) {
    return _FilledRoundedInputBorder(
      borderSide: borderSide ?? this.borderSide,
      borderRadius: borderRadius ?? this.borderRadius,
    );
  }

  @override
  ShapeBorder scale(double t) {
    return _FilledRoundedInputBorder(
      borderSide: borderSide.scale(t),
      borderRadius: borderRadius * t,
    );
  }

  @override
  ShapeBorder? lerpFrom(ShapeBorder? a, double t) {
    if (a is _FilledRoundedInputBorder) {
      return _FilledRoundedInputBorder(
        borderSide: BorderSide.lerp(a.borderSide, borderSide, t),
        borderRadius: BorderRadius.lerp(a.borderRadius, borderRadius, t)!,
      );
    }
    return super.lerpFrom(a, t);
  }

  @override
  ShapeBorder? lerpTo(ShapeBorder? b, double t) {
    if (b is _FilledRoundedInputBorder) {
      return _FilledRoundedInputBorder(
        borderSide: BorderSide.lerp(borderSide, b.borderSide, t),
        borderRadius: BorderRadius.lerp(borderRadius, b.borderRadius, t)!,
      );
    }
    return super.lerpTo(b, t);
  }

  @override
  Path getInnerPath(Rect rect, {TextDirection? textDirection}) {
    final rrect = borderRadius
        .resolve(textDirection)
        .toRRect(rect)
        .deflate(borderSide.width);
    return Path()..addRRect(rrect);
  }

  @override
  Path getOuterPath(Rect rect, {TextDirection? textDirection}) {
    return Path()..addRRect(borderRadius.resolve(textDirection).toRRect(rect));
  }

  @override
  void paint(
    Canvas canvas,
    Rect rect, {
    double? gapStart,
    double gapExtent = 0.0,
    double gapPercentage = 0.0,
    TextDirection? textDirection,
  }) {
    if (borderSide.style == BorderStyle.none || borderSide.width == 0) return;
    final rrect = borderRadius
        .resolve(textDirection)
        .toRRect(rect)
        .deflate(borderSide.width / 2.0);
    canvas.drawRRect(rrect, borderSide.toPaint());
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is _FilledRoundedInputBorder &&
        other.borderSide == borderSide &&
        other.borderRadius == borderRadius;
  }

  @override
  int get hashCode => Object.hash(borderSide, borderRadius);
}
