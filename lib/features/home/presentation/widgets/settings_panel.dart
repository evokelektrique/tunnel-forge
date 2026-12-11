import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';

import 'package:tunnel_forge/core/network/ip_address_utils.dart';
import 'package:tunnel_forge/features/app_theme/presentation/widgets/appearance_picker_sheet.dart';
import 'package:tunnel_forge/features/app_update/domain/app_update_models.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';
import 'package:tunnel_forge/l10n/language_picker_sheet.dart';

typedef ProxyPortAvailabilityChecker =
    Future<bool?> Function(int port, {required bool allowLan});

class SettingsGeneralView {
  const SettingsGeneralView({
    this.selectedLocale,
    this.themeMode,
    this.connectionHapticsEnabled = true,
    required this.batteryOptimizationStatus,
    this.batteryOptimizationBusy = false,
  });

  final Locale? selectedLocale;
  final ThemeMode? themeMode;
  final bool connectionHapticsEnabled;
  final BatteryOptimizationStatus batteryOptimizationStatus;
  final bool batteryOptimizationBusy;
}

class SettingsConnectionView {
  const SettingsConnectionView({
    required this.connectionMode,
    required this.splitTunnelSettings,
    required this.proxySettings,
    this.allowDirectLan = false,
    this.proxyExposure,
    required this.connectivityCheckSettings,
    this.ipCheckSettings = const IpCheckSettings(),
    this.routingLocked = false,
  });

  final ConnectionMode connectionMode;
  final SplitTunnelSettings splitTunnelSettings;
  final ProxySettings proxySettings;
  final bool allowDirectLan;
  final ProxyExposure? proxyExposure;
  final ConnectivityCheckSettings connectivityCheckSettings;
  final IpCheckSettings ipCheckSettings;
  final bool routingLocked;
}

class SettingsAboutView {
  const SettingsAboutView({
    this.installedVersion,
    this.installedVersionError,
    this.updaterEnabled = true,
    this.autoUpdateCheckEnabled = false,
    this.updateCheckConsentGranted = false,
    this.appUpdateStatus = AppUpdateStatus.idle,
    this.latestReleaseVersion,
    this.updateErrorMessage,
    this.updateErrorKind,
    this.updateErrorStatusCode,
  });

  final String? installedVersion;
  final String? installedVersionError;
  final bool updaterEnabled;
  final bool autoUpdateCheckEnabled;
  final bool updateCheckConsentGranted;
  final AppUpdateStatus appUpdateStatus;
  final String? latestReleaseVersion;
  final String? updateErrorMessage;
  final AppUpdateErrorKind? updateErrorKind;
  final int? updateErrorStatusCode;
}

class SettingsPanelActions {
  const SettingsPanelActions({
    required this.onLocaleChanged,
    this.onThemeModeChanged,
    this.onConnectionHapticsChanged,
    this.onAutoUpdateCheckChanged,
    this.onDebugUpdateTest,
    required this.onConnectionModeChanged,
    required this.onSplitTunnelSettingsChanged,
    required this.onProxySettingsChanged,
    this.onAllowDirectLanChanged,
    this.onCheckProxyPortAvailable,
    required this.onConnectivityCheckSettingsChanged,
    this.onIpCheckSettingsChanged,
    required this.onRequestBatteryOptimization,
    required this.onChooseApps,
    this.onOpenL2tpSecurityNotice,
    required this.onRefreshVersionCheck,
    required this.onOpenTelegram,
    required this.onOpenGithub,
  });

  final ValueChanged<Locale?> onLocaleChanged;
  final ValueChanged<ThemeMode>? onThemeModeChanged;
  final ValueChanged<bool>? onConnectionHapticsChanged;
  final void Function(bool enabled, {bool grantConsent})?
  onAutoUpdateCheckChanged;
  final VoidCallback? onDebugUpdateTest;
  final ValueChanged<ConnectionMode> onConnectionModeChanged;
  final ValueChanged<SplitTunnelSettings> onSplitTunnelSettingsChanged;
  final ValueChanged<ProxySettings> onProxySettingsChanged;
  final ValueChanged<bool>? onAllowDirectLanChanged;
  final ProxyPortAvailabilityChecker? onCheckProxyPortAvailable;
  final ValueChanged<ConnectivityCheckSettings>
  onConnectivityCheckSettingsChanged;
  final ValueChanged<IpCheckSettings>? onIpCheckSettingsChanged;
  final VoidCallback onRequestBatteryOptimization;
  final VoidCallback onChooseApps;
  final VoidCallback? onOpenL2tpSecurityNotice;
  final VoidCallback onRefreshVersionCheck;
  final VoidCallback onOpenTelegram;
  final VoidCallback onOpenGithub;
}

/// Tabbed application settings (General, Connection, About).
class SettingsPanel extends StatefulWidget {
  const SettingsPanel({
    super.key,
    required this.general,
    required this.connection,
    required this.about,
    required this.actions,
    required this.colorScheme,
    required this.textTheme,
  });

  final SettingsGeneralView general;
  final SettingsConnectionView connection;
  final SettingsAboutView about;
  final SettingsPanelActions actions;
  final ColorScheme colorScheme;
  final TextTheme textTheme;

  @override
  State<SettingsPanel> createState() => _SettingsPanelState();
}

class _SettingsPanelState extends State<SettingsPanel>
    with SingleTickerProviderStateMixin {
  static const EdgeInsets _kCardTilePadding = EdgeInsets.fromLTRB(
    16,
    12,
    16,
    12,
  );
  static const EdgeInsets _kCardContentPadding = EdgeInsets.fromLTRB(
    16,
    16,
    16,
    20,
  );

  static const int _kTabCount = 3;
  static const Duration _kPortCheckDebounce = Duration(milliseconds: 500);
  static const Duration _kPortCheckTimeout = Duration(seconds: 3);
  static const Duration _kTabBarSettleDuration = Duration(milliseconds: 200);

  late final TabController _tabController;
  late final PageController _pageController;
  int _currentTabIndex = 0;
  bool _isTabBarDragging = false;
  double? _lastTabBarDragPage;
  int _tabBarSettleGeneration = 0;
  int _warpUnderwayCount = 0;
  int _scrollUnderwayCount = 0;
  late final _ProxyPortSlot _httpPortSlot;
  late final _ProxyPortSlot _socksPortSlot;
  late final TextEditingController _proxyAuthUsernameController;
  late final TextEditingController _proxyAuthPasswordController;
  late final FocusNode _proxyAuthUsernameFocusNode;
  late final FocusNode _proxyAuthPasswordFocusNode;
  late final TextEditingController _connectivityUrlController;
  late final TextEditingController _connectivityTimeoutController;
  late final FocusNode _connectivityUrlFocusNode;
  late final FocusNode _connectivityTimeoutFocusNode;
  late final TextEditingController _ipCheckUrlController;
  late final TextEditingController _ipCheckTimeoutController;
  late final FocusNode _ipCheckUrlFocusNode;
  late final FocusNode _ipCheckTimeoutFocusNode;
  late final List<FocusNode> _textInputFocusNodes;
  bool _anyTextInputFocused = false;
  bool _obscureProxyPassword = true;
  String? _connectivityUrlError;
  String? _connectivityTimeoutError;
  String? _ipCheckUrlError;
  String? _ipCheckTimeoutError;

  @override
  void initState() {
    super.initState();
    _tabController = TabController(length: _kTabCount, vsync: this);
    _tabController.animation!.addListener(_handleTabControllerAnimationTick);
    _pageController = PageController(initialPage: _tabController.index);
    _currentTabIndex = _tabController.index;
    _httpPortSlot = _ProxyPortSlot(
      initialPort: widget.connection.proxySettings.httpPort,
      onBlur: () => _handlePortFieldBlur(_httpPortSlot),
    );
    _socksPortSlot = _ProxyPortSlot(
      initialPort: widget.connection.proxySettings.socksPort,
      onBlur: () => _handlePortFieldBlur(_socksPortSlot),
    );
    _syncProxyFieldValidation(allowCheck: false);
    _proxyAuthUsernameController = TextEditingController(
      text: widget.connection.proxySettings.authUsername,
    );
    _proxyAuthPasswordController = TextEditingController(
      text: widget.connection.proxySettings.authPassword,
    );
    _proxyAuthUsernameFocusNode = FocusNode()
      ..addListener(_handleProxyAuthFocusChanged);
    _proxyAuthPasswordFocusNode = FocusNode()
      ..addListener(_handleProxyAuthFocusChanged);
    _connectivityUrlController = TextEditingController(
      text: widget.connection.connectivityCheckSettings.url,
    );
    _connectivityTimeoutController = TextEditingController(
      text: '${widget.connection.connectivityCheckSettings.timeoutMs}',
    );
    _connectivityUrlFocusNode = FocusNode()
      ..addListener(_handleConnectivityUrlFocusChanged);
    _connectivityTimeoutFocusNode = FocusNode()
      ..addListener(_handleConnectivityTimeoutFocusChanged);
    _ipCheckUrlController = TextEditingController(
      text: widget.connection.ipCheckSettings.url,
    );
    _ipCheckTimeoutController = TextEditingController(
      text: '${widget.connection.ipCheckSettings.timeoutMs}',
    );
    _ipCheckUrlFocusNode = FocusNode()
      ..addListener(_handleIpCheckUrlFocusChanged);
    _ipCheckTimeoutFocusNode = FocusNode()
      ..addListener(_handleIpCheckTimeoutFocusChanged);
    _textInputFocusNodes = [
      _httpPortSlot.focusNode,
      _socksPortSlot.focusNode,
      _proxyAuthUsernameFocusNode,
      _proxyAuthPasswordFocusNode,
      _connectivityUrlFocusNode,
      _connectivityTimeoutFocusNode,
      _ipCheckUrlFocusNode,
      _ipCheckTimeoutFocusNode,
    ];
    for (final node in _textInputFocusNodes) {
      node.addListener(_handleAnyTextInputFocusChanged);
    }
  }

  @override
  void didUpdateWidget(covariant SettingsPanel oldWidget) {
    super.didUpdateWidget(oldWidget);
    final oldConn = oldWidget.connection;
    final conn = widget.connection;
    final httpUpdated = _syncSlotWithExternalPort(
      _httpPortSlot,
      oldPort: oldConn.proxySettings.httpPort,
      newPort: conn.proxySettings.httpPort,
    );
    final socksUpdated = _syncSlotWithExternalPort(
      _socksPortSlot,
      oldPort: oldConn.proxySettings.socksPort,
      newPort: conn.proxySettings.socksPort,
    );
    final allowLanChanged =
        oldConn.proxySettings.allowLanConnections !=
        conn.proxySettings.allowLanConnections;
    if (allowLanChanged) {
      _httpPortSlot.resetAvailability();
      _socksPortSlot.resetAvailability();
    }
    if (httpUpdated || socksUpdated || allowLanChanged) {
      _syncProxyFieldValidation(
        allowCheck: allowLanChanged && !conn.routingLocked,
        immediateCheck: allowLanChanged,
      );
    }
    if (oldConn.proxySettings.authUsername != conn.proxySettings.authUsername &&
        !_proxyAuthUsernameFocusNode.hasFocus &&
        _proxyAuthUsernameController.text != conn.proxySettings.authUsername) {
      _proxyAuthUsernameController.text = conn.proxySettings.authUsername;
    }
    if (oldConn.proxySettings.authPassword != conn.proxySettings.authPassword &&
        !_proxyAuthPasswordFocusNode.hasFocus &&
        _proxyAuthPasswordController.text != conn.proxySettings.authPassword) {
      _proxyAuthPasswordController.text = conn.proxySettings.authPassword;
    }
    if (oldConn.connectivityCheckSettings.enabled !=
        conn.connectivityCheckSettings.enabled) {
      _connectivityUrlController.text = conn.connectivityCheckSettings.url;
      _connectivityTimeoutController.text =
          '${conn.connectivityCheckSettings.timeoutMs}';
      _connectivityUrlError = null;
      _connectivityTimeoutError = null;
    } else {
      if (oldConn.connectivityCheckSettings.url !=
              conn.connectivityCheckSettings.url &&
          !_connectivityUrlFocusNode.hasFocus) {
        final nextText = conn.connectivityCheckSettings.url;
        if (_connectivityUrlController.text != nextText) {
          _connectivityUrlController.text = nextText;
        }
        if (_connectivityUrlError != null) {
          _connectivityUrlError = null;
        }
      }
      if (oldConn.connectivityCheckSettings.timeoutMs !=
              conn.connectivityCheckSettings.timeoutMs &&
          !_connectivityTimeoutFocusNode.hasFocus) {
        final nextText = '${conn.connectivityCheckSettings.timeoutMs}';
        if (_connectivityTimeoutController.text != nextText) {
          _connectivityTimeoutController.text = nextText;
        }
        if (_connectivityTimeoutError != null) {
          _connectivityTimeoutError = null;
        }
      }
    }
    if (oldConn.ipCheckSettings.enabled != conn.ipCheckSettings.enabled) {
      _ipCheckUrlController.text = conn.ipCheckSettings.url;
      _ipCheckTimeoutController.text = '${conn.ipCheckSettings.timeoutMs}';
      _ipCheckUrlError = null;
      _ipCheckTimeoutError = null;
    } else {
      if (oldConn.ipCheckSettings.url != conn.ipCheckSettings.url &&
          !_ipCheckUrlFocusNode.hasFocus) {
        final nextText = conn.ipCheckSettings.url;
        if (_ipCheckUrlController.text != nextText) {
          _ipCheckUrlController.text = nextText;
        }
        if (_ipCheckUrlError != null) {
          _ipCheckUrlError = null;
        }
      }
      if (oldConn.ipCheckSettings.timeoutMs != conn.ipCheckSettings.timeoutMs &&
          !_ipCheckTimeoutFocusNode.hasFocus) {
        final nextText = '${conn.ipCheckSettings.timeoutMs}';
        if (_ipCheckTimeoutController.text != nextText) {
          _ipCheckTimeoutController.text = nextText;
        }
        if (_ipCheckTimeoutError != null) {
          _ipCheckTimeoutError = null;
        }
      }
    }
  }

  @override
  void dispose() {
    _commitProxyPortsOnDispose();
    _commitProxyAuth();
    _commitConnectivitySettingsIfValid();
    _commitIpCheckSettingsIfValid();
    for (final node in _textInputFocusNodes) {
      node.removeListener(_handleAnyTextInputFocusChanged);
    }
    _tabController.animation?.removeListener(_handleTabControllerAnimationTick);
    _tabController.dispose();
    _pageController.dispose();
    _proxyAuthUsernameFocusNode
      ..removeListener(_handleProxyAuthFocusChanged)
      ..dispose();
    _proxyAuthPasswordFocusNode
      ..removeListener(_handleProxyAuthFocusChanged)
      ..dispose();
    _connectivityUrlFocusNode
      ..removeListener(_handleConnectivityUrlFocusChanged)
      ..dispose();
    _connectivityTimeoutFocusNode
      ..removeListener(_handleConnectivityTimeoutFocusChanged)
      ..dispose();
    _ipCheckUrlFocusNode
      ..removeListener(_handleIpCheckUrlFocusChanged)
      ..dispose();
    _ipCheckTimeoutFocusNode
      ..removeListener(_handleIpCheckTimeoutFocusChanged)
      ..dispose();
    _httpPortSlot.dispose();
    _socksPortSlot.dispose();
    _proxyAuthUsernameController.dispose();
    _proxyAuthPasswordController.dispose();
    _connectivityUrlController.dispose();
    _connectivityTimeoutController.dispose();
    _ipCheckUrlController.dispose();
    _ipCheckTimeoutController.dispose();
    super.dispose();
  }

  void _handleAnyTextInputFocusChanged() {
    final focused = _textInputFocusNodes.any((node) => node.hasFocus);
    if (focused == _anyTextInputFocused || !mounted) return;
    setState(() => _anyTextInputFocused = focused);
  }

  double _tabBarDragPageForDx(
    double localDx, {
    required double barWidth,
    required bool isRtl,
  }) {
    if (barWidth <= 0) return _tabController.index.toDouble();
    final directedDx = isRtl ? (barWidth - localDx) : localDx;
    final tabWidth = barWidth / _kTabCount;
    return clampDouble((directedDx / tabWidth) - 0.5, 0.0, _kTabCount - 1.0);
  }

  void _handleTabBarDragStart(
    double localDx, {
    required double barWidth,
    required bool isRtl,
  }) {
    FocusManager.instance.primaryFocus?.unfocus();
    _tabBarSettleGeneration += 1;
    _isTabBarDragging = true;
    // Cancel any in-flight tap animation so direct drag takes over cleanly.
    if (_tabController.indexIsChanging) {
      final current = _tabController.index;
      _tabController.index = current == 0 ? 1 : 0;
      _tabController.index = current;
    }
    _applyTabBarDragPage(
      _tabBarDragPageForDx(localDx, barWidth: barWidth, isRtl: isRtl),
    );
  }

  void _handleTabBarDragUpdate(
    double localDx, {
    required double barWidth,
    required bool isRtl,
  }) {
    if (!_isTabBarDragging) return;
    _applyTabBarDragPage(
      _tabBarDragPageForDx(localDx, barWidth: barWidth, isRtl: isRtl),
    );
  }

  void _applyTabBarDragPage(double targetPage) {
    _lastTabBarDragPage = targetPage;
    if (_pageController.hasClients &&
        _pageController.position.hasViewportDimension) {
      final position = _pageController.position;
      final targetPixels = clampDouble(
        targetPage * position.viewportDimension,
        position.minScrollExtent,
        position.maxScrollExtent,
      );
      _warpUnderwayCount += 1;
      try {
        _pageController.jumpTo(targetPixels);
      } finally {
        _warpUnderwayCount -= 1;
      }
    }
    _syncControllerToPage(targetPage);
  }

  void _syncControllerToPage(double page) {
    if (_tabController.indexIsChanging) return;
    if ((page - _tabController.index).abs() > 1.0) {
      _tabController.index = page.round().clamp(0, _kTabCount - 1);
      _currentTabIndex = _tabController.index;
    }
    _tabController.offset = clampDouble(page - _tabController.index, -1.0, 1.0);
  }

  void _finishTabBarDrag() {
    if (!_isTabBarDragging) return;
    _isTabBarDragging = false;
    final currentPage =
        (_pageController.hasClients &&
            _pageController.position.hasViewportDimension &&
            _pageController.page != null)
        ? _pageController.page!
        : (_lastTabBarDragPage ?? _tabController.index.toDouble());
    _lastTabBarDragPage = null;

    final targetIndex = currentPage.round().clamp(0, _kTabCount - 1);
    final disableAnimations = MediaQuery.disableAnimationsOf(context);
    if (disableAnimations || (currentPage - targetIndex).abs() <= 0.001) {
      if (_pageController.hasClients) {
        _jumpToPage(targetIndex);
      }
      _syncSettledTabIndex(targetIndex);
      return;
    }

    final generation = ++_tabBarSettleGeneration;
    if (!_tabController.indexIsChanging &&
        (targetIndex - _tabController.index).abs() > 1) {
      _tabController.index = targetIndex;
      _currentTabIndex = targetIndex;
    }
    unawaited(
      _pageController
          .animateToPage(
            targetIndex,
            duration: _kTabBarSettleDuration,
            curve: Curves.easeOutCubic,
          )
          .whenComplete(() {
            if (!mounted ||
                _isTabBarDragging ||
                generation != _tabBarSettleGeneration) {
              return;
            }
            _syncSettledTabIndex(targetIndex);
          }),
    );
  }

  void _syncSettledTabIndex(int targetIndex) {
    if (!_tabController.indexIsChanging) {
      if (_tabController.index != targetIndex) {
        _tabController.index = targetIndex;
      } else if (_tabController.offset != 0.0) {
        _tabController.offset = 0.0;
      }
    }
    _currentTabIndex = targetIndex;
  }

  void _handleTabControllerAnimationTick() {
    if (_isTabBarDragging &&
        !_tabController.indexIsChanging &&
        _lastTabBarDragPage != null) {
      _syncControllerToPage(_lastTabBarDragPage!);
      return;
    }
    if (_isTabBarDragging ||
        _scrollUnderwayCount > 0 ||
        !_tabController.indexIsChanging) {
      return;
    }
    if (_tabController.index != _currentTabIndex) {
      _currentTabIndex = _tabController.index;
      _warpToCurrentIndex();
    }
  }

  void _jumpToPage(int page) {
    _warpUnderwayCount += 1;
    try {
      _pageController.jumpToPage(page);
    } finally {
      _warpUnderwayCount -= 1;
    }
  }

  Future<void> _animateToPage(
    int page, {
    required Duration duration,
    required Curve curve,
  }) async {
    _warpUnderwayCount += 1;
    try {
      await _pageController.animateToPage(
        page,
        duration: duration,
        curve: curve,
      );
    } finally {
      _warpUnderwayCount -= 1;
    }
  }

  void _warpToCurrentIndex() {
    if (!mounted ||
        !_pageController.hasClients ||
        _pageController.page == _currentTabIndex.toDouble()) {
      return;
    }
    final disableAnimations = MediaQuery.disableAnimationsOf(context);
    final duration = disableAnimations
        ? Duration.zero
        : _tabController.animationDuration;
    if (duration == Duration.zero) {
      _jumpToPage(_currentTabIndex);
    } else {
      unawaited(
        _animateToPage(
          _currentTabIndex,
          duration: duration,
          curve: Curves.ease,
        ),
      );
    }
  }

  bool _handlePageScrollNotification(ScrollNotification notification) {
    if (_isTabBarDragging ||
        _warpUnderwayCount > 0 ||
        _scrollUnderwayCount > 0) {
      return false;
    }
    if (notification.depth != 0 || !_pageController.hasClients) {
      return false;
    }
    final page = _pageController.page;
    if (page == null) return false;

    _scrollUnderwayCount += 1;
    try {
      if (notification is ScrollUpdateNotification &&
          !_tabController.indexIsChanging) {
        if ((page - _tabController.index).abs() > 1.0) {
          _tabController.index = page.round().clamp(0, _kTabCount - 1);
          _currentTabIndex = _tabController.index;
        }
        _tabController.offset = clampDouble(
          page - _tabController.index,
          -1.0,
          1.0,
        );
      } else if (notification is ScrollEndNotification) {
        final settledIndex = page.round().clamp(0, _kTabCount - 1);
        _tabController.index = settledIndex;
        _currentTabIndex = settledIndex;
        if (!_tabController.indexIsChanging) {
          _tabController.offset = clampDouble(
            page - _tabController.index,
            -1.0,
            1.0,
          );
        }
      }
    } finally {
      _scrollUnderwayCount -= 1;
    }
    return false;
  }

  @override
  Widget build(BuildContext context) {
    final conn = widget.connection;
    final splitTunnelSettings = conn.splitTunnelSettings;
    final t = AppL10n.of(context);
    final selectedLocale = widget.general.selectedLocale;
    final languageSummary = selectedLocale == null
        ? t.systemDefaultLanguageSummary(
            AppLanguageController.nativeNameFor(
              AppLanguageController.resolveLocale(
                null,
                PlatformDispatcher.instance.locales,
              ),
            ),
          )
        : AppLanguageController.nativeNameFor(selectedLocale);
    final isInclusive = splitTunnelSettings.mode == SplitTunnelMode.inclusive;
    final activePackages = splitTunnelSettings.activePackages;
    final activePackagesEmpty = activePackages.isEmpty;
    final splitTunnelSubtitle = switch (splitTunnelSettings.mode) {
      SplitTunnelMode.inclusive when activePackagesEmpty => t.noAppsUseVpn,
      SplitTunnelMode.inclusive => t.appsWillUseVpn(activePackages.length),
      SplitTunnelMode.exclusive when activePackagesEmpty => t.noAppsBypassVpn,
      SplitTunnelMode.exclusive => t.appsWillBypassVpn(activePackages.length),
    };
    final proxyMode = conn.connectionMode == ConnectionMode.proxyOnly;
    final activeProxyExposure = conn.proxyExposure?.active == true
        ? conn.proxyExposure
        : null;
    final proxyDisplayHosts =
        activeProxyExposure?.displayAddresses ??
        const [ProxyExposure.loopbackAddress];
    final proxyHttpPort =
        activeProxyExposure?.httpPort ?? conn.proxySettings.httpPort;
    final proxySocksPort =
        activeProxyExposure?.socksPort ?? conn.proxySettings.socksPort;
    final proxyEndpointStatus = switch (activeProxyExposure) {
      ProxyExposure exposure when exposure.hasWarning => exposure.warning!,
      ProxyExposure exposure when exposure.lanActive => t.lanClientsCanUse,
      ProxyExposure exposure when exposure.lanRequested => t.lanSharingEnabled,
      _ when conn.proxySettings.allowLanConnections => t.connectToDetectLan,
      _ => t.lanDisabled,
    };

    return Column(
      children: [
        LayoutBuilder(
          builder: (context, constraints) {
            final barWidth = constraints.maxWidth;
            final isRtl = Directionality.of(context) == TextDirection.rtl;
            return GestureDetector(
              behavior: HitTestBehavior.translucent,
              excludeFromSemantics: true,
              onHorizontalDragStart: (details) => _handleTabBarDragStart(
                details.localPosition.dx,
                barWidth: barWidth,
                isRtl: isRtl,
              ),
              onHorizontalDragUpdate: (details) => _handleTabBarDragUpdate(
                details.localPosition.dx,
                barWidth: barWidth,
                isRtl: isRtl,
              ),
              onHorizontalDragEnd: (_) => _finishTabBarDrag(),
              onHorizontalDragCancel: _finishTabBarDrag,
              child: TabBar(
                key: const Key('settings_tab_bar'),
                controller: _tabController,
                onTap: (_) => FocusManager.instance.primaryFocus?.unfocus(),
                tabs: [
                  Tab(
                    key: const Key('settings_tab_general'),
                    icon: const Icon(Icons.tune_outlined),
                    text: t.general,
                  ),
                  Tab(
                    key: const Key('settings_tab_connection'),
                    icon: const Icon(Icons.settings_ethernet_rounded),
                    text: t.connection,
                  ),
                  Tab(
                    key: const Key('settings_tab_about'),
                    icon: const Icon(Icons.info_outline),
                    text: t.about,
                  ),
                ],
              ),
            );
          },
        ),
        Expanded(
          child: NotificationListener<ScrollNotification>(
            onNotification: _handlePageScrollNotification,
            child: PageView(
              key: const Key('settings_tab_view'),
              controller: _pageController,
              // Lock horizontal tab swipes while any text field is focused or selecting text.
              physics: _anyTextInputFocused
                  ? const NeverScrollableScrollPhysics()
                  : const PageScrollPhysics().applyTo(
                      const ClampingScrollPhysics(),
                    ),
              children: [
                Semantics(
                  role: SemanticsRole.tabPanel,
                  child: _KeepAliveTabPage(
                    child: _buildGeneralTab(t, languageSummary),
                  ),
                ),
                Semantics(
                  role: SemanticsRole.tabPanel,
                  child: _KeepAliveTabPage(
                    child: _buildConnectionTab(
                      t,
                      proxyMode: proxyMode,
                      splitTunnelSettings: splitTunnelSettings,
                      isInclusive: isInclusive,
                      activePackagesEmpty: activePackagesEmpty,
                      splitTunnelSubtitle: splitTunnelSubtitle,
                      proxyDisplayHosts: proxyDisplayHosts,
                      proxyHttpPort: proxyHttpPort,
                      proxySocksPort: proxySocksPort,
                      proxyEndpointStatus: proxyEndpointStatus,
                    ),
                  ),
                ),
                Semantics(
                  role: SemanticsRole.tabPanel,
                  child: _KeepAliveTabPage(child: _buildAboutTab(t)),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  String _formatProxyHostPort(String host, int port) =>
      formatHostPort(host, port);

  Widget _buildGeneralTab(AppLocalizations t, String languageSummary) {
    final general = widget.general;
    final about = widget.about;
    final actions = widget.actions;
    final children = <Widget>[
      ListTile(
        key: const Key('settings_language_tile'),
        contentPadding: _kCardTilePadding,
        leading: Icon(
          Icons.translate_rounded,
          color: widget.colorScheme.onSurfaceVariant,
        ),
        title: _cardTitle(t.languageLabel),
        subtitle: _cardText(
          languageSummary,
          color: widget.colorScheme.onSurfaceVariant,
        ),
        trailing: Icon(
          Icons.chevron_right,
          color: widget.colorScheme.onSurfaceVariant,
        ),
        onTap: () => showLanguagePickerSheet(
          context,
          selectedLocale: general.selectedLocale,
          onSelected: actions.onLocaleChanged,
        ),
      ),
    ];

    if (general.themeMode != null && actions.onThemeModeChanged != null) {
      final activeThemeMode = general.themeMode!;
      children.add(
        ListTile(
          key: const Key('settings_appearance_tile'),
          contentPadding: _kCardTilePadding,
          leading: Icon(
            themeModeIcon(activeThemeMode),
            color: widget.colorScheme.onSurfaceVariant,
          ),
          title: _cardTitle(t.appearance),
          subtitle: _cardText(
            themeModeLabel(t, activeThemeMode),
            color: widget.colorScheme.onSurfaceVariant,
          ),
          trailing: Icon(
            Icons.chevron_right,
            color: widget.colorScheme.onSurfaceVariant,
          ),
          onTap: () => showAppearancePickerSheet(
            context,
            selectedMode: activeThemeMode,
            onSelected: actions.onThemeModeChanged!,
          ),
        ),
      );
    }

    children.add(
      SwitchListTile(
        key: const Key('connection_haptics_switch'),
        contentPadding: _kCardTilePadding,
        title: _cardTitle(t.connectionHaptics),
        subtitle: _cardText(
          t.connectionHapticsHelp,
          color: widget.colorScheme.onSurfaceVariant,
        ),
        value: general.connectionHapticsEnabled,
        onChanged: actions.onConnectionHapticsChanged,
      ),
    );
    if (about.updaterEnabled) {
      children.add(
        SwitchListTile(
          key: const Key('auto_update_check_switch'),
          contentPadding: _kCardTilePadding,
          title: _cardTitle(t.autoUpdateChecker),
          subtitle: _cardText(
            t.autoUpdateCheckerHelp,
            color: widget.colorScheme.onSurfaceVariant,
          ),
          value: about.autoUpdateCheckEnabled,
          onChanged: actions.onAutoUpdateCheckChanged == null
              ? null
              : _handleAutoUpdateCheckToggled,
        ),
      );
    }
    final useStackedBatteryAction =
        general.batteryOptimizationStatus.canRequestExemption &&
        MediaQuery.textScalerOf(context).scale(14) > 18;
    final batteryActionButton =
        general.batteryOptimizationStatus.canRequestExemption
        ? FilledButton.tonalIcon(
            key: const Key('battery_optimization_request_button'),
            onPressed: general.batteryOptimizationBusy
                ? null
                : actions.onRequestBatteryOptimization,
            icon: const Icon(Icons.shield_outlined),
            label: Text(t.allowBackgroundVpn),
          )
        : null;
    children.add(
      useStackedBatteryAction
          ? Padding(
              key: const Key('battery_optimization_card'),
              padding: _kCardTilePadding,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  _cardTitle(t.batteryOptimization),
                  _cardText(
                    _batteryOptimizationSubtitle(t),
                    color: _batteryOptimizationColor(),
                  ),
                  const SizedBox(height: 12),
                  Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: batteryActionButton!,
                  ),
                ],
              ),
            )
          : ListTile(
              key: const Key('battery_optimization_card'),
              contentPadding: _kCardTilePadding,
              title: _cardTitle(t.batteryOptimization),
              subtitle: _cardText(
                _batteryOptimizationSubtitle(t),
                color: _batteryOptimizationColor(),
              ),
              trailing: batteryActionButton,
            ),
    );
    return _buildTabList(items: children);
  }

  Widget _buildConnectionTab(
    AppLocalizations t, {
    required bool proxyMode,
    required SplitTunnelSettings splitTunnelSettings,
    required bool isInclusive,
    required bool activePackagesEmpty,
    required String splitTunnelSubtitle,
    required List<String> proxyDisplayHosts,
    required int proxyHttpPort,
    required int proxySocksPort,
    required String proxyEndpointStatus,
  }) {
    final conn = widget.connection;
    final actions = widget.actions;
    final children = <Widget>[
      Padding(
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 16),
        child: _SegmentedPill<ConnectionMode>(
          key: const Key('connection_mode_selector'),
          semanticLabel: t.connectionMode,
          first: _SegmentedPillOption<ConnectionMode>(
            key: const Key('connection_mode_vpn'),
            value: ConnectionMode.vpnTunnel,
            label: t.vpn,
            icon: Icons.vpn_key_outlined,
          ),
          second: _SegmentedPillOption<ConnectionMode>(
            key: const Key('connection_mode_proxy'),
            value: ConnectionMode.proxyOnly,
            label: t.localProxy,
            icon: Icons.lan_outlined,
          ),
          selected: conn.connectionMode,
          onChanged: conn.routingLocked
              ? null
              : actions.onConnectionModeChanged,
          colorScheme: widget.colorScheme,
          textTheme: widget.textTheme,
        ),
      ),
    ];

    if (!proxyMode) {
      children.add(
        Padding(
          padding: _kCardContentPadding,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              _sectionHeading(t.splitTunneling),
              const SizedBox(height: 8),
              SwitchListTile(
                key: const Key('split_tunnel_enabled_switch'),
                contentPadding: EdgeInsets.zero,
                title: _cardTitle(t.enableSplitTunneling),
                subtitle: _fixedHeightCardSubtitle(
                  activeText: splitTunnelSettings.enabled
                      ? t.splitTunnelApply(
                          isInclusive ? t.inclusive : t.exclusive,
                        )
                      : t.splitTunnelRouteAll,
                  alternateTexts: [
                    t.splitTunnelRouteAll,
                    t.splitTunnelApply(t.inclusive),
                    t.splitTunnelApply(t.exclusive),
                  ],
                ),
                value: splitTunnelSettings.enabled,
                onChanged: conn.routingLocked
                    ? null
                    : (value) => actions.onSplitTunnelSettingsChanged(
                        splitTunnelSettings.copyWith(enabled: value),
                      ),
              ),
              if (splitTunnelSettings.enabled) ...[
                const SizedBox(height: 8),
                _sectionHeading(t.mode),
                _cardText(
                  isInclusive ? t.inclusiveDescription : t.exclusiveDescription,
                  color: widget.colorScheme.onSurfaceVariant,
                ),
                const SizedBox(height: 14),
                _SegmentedPill<SplitTunnelMode>(
                  key: const Key('split_tunnel_mode_selector'),
                  semanticLabel: t.mode,
                  first: _SegmentedPillOption<SplitTunnelMode>(
                    key: const Key('split_tunnel_mode_inclusive'),
                    value: SplitTunnelMode.inclusive,
                    label: t.inclusive,
                  ),
                  second: _SegmentedPillOption<SplitTunnelMode>(
                    key: const Key('split_tunnel_mode_exclusive'),
                    value: SplitTunnelMode.exclusive,
                    label: t.exclusive,
                  ),
                  selected: splitTunnelSettings.mode,
                  onChanged: conn.routingLocked
                      ? null
                      : (mode) => actions.onSplitTunnelSettingsChanged(
                          splitTunnelSettings.copyWith(mode: mode),
                        ),
                  colorScheme: widget.colorScheme,
                  textTheme: widget.textTheme,
                ),
                const SizedBox(height: 16),
                ListTile(
                  enabled: !conn.routingLocked,
                  contentPadding: EdgeInsets.zero,
                  leading: Icon(
                    isInclusive
                        ? Icons.arrow_downward_rounded
                        : Icons.arrow_outward_rounded,
                    color: widget.colorScheme.onSurfaceVariant,
                  ),
                  title: _cardTitle(
                    isInclusive ? t.selectAppsUsingVpn : t.selectAppsOutsideVpn,
                  ),
                  subtitle: _cardText(
                    splitTunnelSubtitle,
                    color: isInclusive && activePackagesEmpty
                        ? widget.colorScheme.error
                        : widget.colorScheme.onSurfaceVariant,
                  ),
                  trailing: Icon(
                    Icons.chevron_right,
                    color: widget.colorScheme.onSurfaceVariant,
                  ),
                  onTap: actions.onChooseApps,
                ),
              ],
            ],
          ),
        ),
      );
    }

    children.add(
      Padding(
        padding: _kCardContentPadding,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            _sectionHeading(t.localProxy),
            const SizedBox(height: 12),
            _buildProxyPortField(
              key: const Key('proxy_http_port_field'),
              label: t.httpPort,
              slot: _httpPortSlot,
            ),
            const SizedBox(height: 16),
            _buildProxyPortField(
              key: const Key('proxy_socks_port_field'),
              label: t.socksPort,
              slot: _socksPortSlot,
            ),
            const SizedBox(height: 8),
            _cardText(
              t.proxyPortLimitsNote,
              color: widget.colorScheme.onSurfaceVariant,
            ),
            const SizedBox(height: 12),
            if (!proxyMode) ...[
              SwitchListTile(
                key: const Key('allow_direct_lan_switch'),
                contentPadding: EdgeInsets.zero,
                title: _cardTitle(t.allowDirectLan),
                subtitle: _cardText(
                  t.allowDirectLanHelp,
                  color: widget.colorScheme.onSurfaceVariant,
                ),
                value: conn.allowDirectLan,
                onChanged:
                    conn.routingLocked ||
                        actions.onAllowDirectLanChanged == null
                    ? null
                    : actions.onAllowDirectLanChanged,
              ),
              const SizedBox(height: 8),
            ],
            SwitchListTile(
              key: const Key('proxy_allow_lan_switch'),
              contentPadding: EdgeInsets.zero,
              title: _cardTitle(t.allowLan),
              subtitle: _fixedHeightCardSubtitle(
                activeText: conn.proxySettings.allowLanConnections
                    ? t.allowLanOn
                    : t.allowLanOff,
                alternateTexts: [t.allowLanOn, t.allowLanOff],
              ),
              value: conn.proxySettings.allowLanConnections,
              onChanged: conn.routingLocked
                  ? null
                  : (value) => actions.onProxySettingsChanged(
                      conn.proxySettings.copyWith(allowLanConnections: value),
                    ),
            ),
            const SizedBox(height: 8),
            SwitchListTile(
              key: const Key('proxy_auth_switch'),
              contentPadding: EdgeInsets.zero,
              title: _cardTitle(t.proxyAuthTitle),
              subtitle: _cardText(
                t.proxyAuthSubtitle,
                color: widget.colorScheme.onSurfaceVariant,
              ),
              value: conn.proxySettings.authEnabled,
              onChanged: conn.routingLocked
                  ? null
                  : (value) => actions.onProxySettingsChanged(
                      conn.proxySettings.copyWith(authEnabled: value),
                    ),
            ),
            if (conn.proxySettings.authEnabled) ...[
              const SizedBox(height: 12),
              _guardTextFieldFromTabSwipe(
                focusNode: _proxyAuthUsernameFocusNode,
                child: TextFormField(
                  key: const Key('proxy_auth_username_field'),
                  controller: _proxyAuthUsernameController,
                  focusNode: _proxyAuthUsernameFocusNode,
                  enabled: !conn.routingLocked,
                  decoration: InputDecoration(labelText: t.proxyAuthUsername),
                  onFieldSubmitted: (_) => _commitProxyAuth(),
                ),
              ),
              const SizedBox(height: 12),
              _guardTextFieldFromTabSwipe(
                focusNode: _proxyAuthPasswordFocusNode,
                child: TextFormField(
                  key: const Key('proxy_auth_password_field'),
                  controller: _proxyAuthPasswordController,
                  focusNode: _proxyAuthPasswordFocusNode,
                  enabled: !conn.routingLocked,
                  obscureText: _obscureProxyPassword,
                  decoration: InputDecoration(
                    labelText: t.proxyAuthPassword,
                    suffixIcon: IconButton(
                      tooltip: _obscureProxyPassword
                          ? t.showPassword
                          : t.hidePassword,
                      icon: Icon(
                        _obscureProxyPassword
                            ? Icons.visibility
                            : Icons.visibility_off,
                      ),
                      onPressed: () => setState(
                        () => _obscureProxyPassword = !_obscureProxyPassword,
                      ),
                    ),
                  ),
                  onFieldSubmitted: (_) => _commitProxyAuth(),
                ),
              ),
              if (!conn.proxySettings.hasCompleteAuthCredentials) ...[
                const SizedBox(height: 8),
                Semantics(
                  liveRegion: true,
                  child: _cardText(
                    t.proxyAuthCredentialsRequired,
                    color: widget.colorScheme.error,
                  ),
                ),
              ],
            ],
            const SizedBox(height: 12),
            _sectionHeading(t.proxyEndpoints),
            const SizedBox(height: 8),
            Directionality(
              textDirection: TextDirection.ltr,
              child: _cardText(
                [
                  'HTTP: ${proxyDisplayHosts.map((host) => _formatProxyHostPort(host, proxyHttpPort)).join(', ')}',
                  'SOCKS5: ${proxyDisplayHosts.map((host) => _formatProxyHostPort(host, proxySocksPort)).join(', ')}',
                  proxyEndpointStatus,
                ].join('\n'),
              ),
            ),
          ],
        ),
      ),
    );
    children.add(
      Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SwitchListTile(
            key: const Key('connectivity_check_enabled_switch'),
            contentPadding: _kCardTilePadding,
            title: _cardTitle(t.connectivityCheck),
            subtitle: _cardText(
              t.statusCheckHelp,
              color: widget.colorScheme.onSurfaceVariant,
            ),
            value: conn.connectivityCheckSettings.enabled,
            onChanged: (enabled) => actions.onConnectivityCheckSettingsChanged(
              _pendingValidConnectivitySettings(enabled: enabled),
            ),
          ),
          if (conn.connectivityCheckSettings.enabled)
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 4, 16, 20),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  _guardTextFieldFromTabSwipe(
                    focusNode: _connectivityUrlFocusNode,
                    child: TextFormField(
                      key: const Key('connectivity_url_field'),
                      controller: _connectivityUrlController,
                      focusNode: _connectivityUrlFocusNode,
                      keyboardType: TextInputType.url,
                      textInputAction: TextInputAction.done,
                      decoration: InputDecoration(
                        labelText: t.connectivityUrl,
                        hintText: ConnectivityCheckSettings.defaultUrl,
                        errorText: _connectivityUrlError,
                        errorMaxLines: 2,
                      ),
                      onChanged: (value) {
                        final error = ConnectivityCheckSettings.validateUrl(
                          value,
                          l10n: t,
                        );
                        if (_connectivityUrlError != error) {
                          setState(() => _connectivityUrlError = error);
                        }
                      },
                      onEditingComplete: () {
                        if (_connectivityUrlFocusNode.hasFocus) {
                          _connectivityUrlFocusNode.unfocus();
                        } else {
                          _commitConnectivitySettingsIfValid();
                        }
                      },
                    ),
                  ),
                  const SizedBox(height: 14),
                  _guardTextFieldFromTabSwipe(
                    focusNode: _connectivityTimeoutFocusNode,
                    child: TextFormField(
                      key: const Key('connectivity_timeout_field'),
                      controller: _connectivityTimeoutController,
                      focusNode: _connectivityTimeoutFocusNode,
                      keyboardType: TextInputType.number,
                      textInputAction: TextInputAction.done,
                      inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                      decoration: InputDecoration(
                        labelText: t.connectivityTimeout,
                        hintText:
                            '${ConnectivityCheckSettings.defaultTimeoutMs}',
                        errorText: _connectivityTimeoutError,
                        errorMaxLines: 2,
                      ),
                      onChanged: (value) {
                        final error =
                            ConnectivityCheckSettings.validateTimeoutMs(
                              value,
                              l10n: t,
                            );
                        if (_connectivityTimeoutError != error) {
                          setState(() => _connectivityTimeoutError = error);
                        }
                      },
                      onEditingComplete: () {
                        if (_connectivityTimeoutFocusNode.hasFocus) {
                          _connectivityTimeoutFocusNode.unfocus();
                        } else {
                          _commitConnectivitySettingsIfValid();
                        }
                      },
                    ),
                  ),
                  _cardText(
                    t.timeoutHelp,
                    color: widget.colorScheme.onSurfaceVariant,
                  ),
                ],
              ),
            ),
        ],
      ),
    );
    children.add(
      Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SwitchListTile(
            key: const Key('ip_check_enabled_switch'),
            contentPadding: _kCardTilePadding,
            title: _cardTitle(t.ipCheck),
            subtitle: _cardText(
              t.ipCheckHelp,
              color: widget.colorScheme.onSurfaceVariant,
            ),
            value: conn.ipCheckSettings.enabled,
            onChanged: actions.onIpCheckSettingsChanged == null
                ? null
                : (enabled) => actions.onIpCheckSettingsChanged!(
                    _pendingValidIpCheckSettings(enabled: enabled),
                  ),
          ),
          if (conn.ipCheckSettings.enabled)
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 4, 16, 20),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  _guardTextFieldFromTabSwipe(
                    focusNode: _ipCheckUrlFocusNode,
                    child: TextFormField(
                      key: const Key('ip_check_url_field'),
                      controller: _ipCheckUrlController,
                      focusNode: _ipCheckUrlFocusNode,
                      keyboardType: TextInputType.url,
                      textInputAction: TextInputAction.done,
                      decoration: InputDecoration(
                        labelText: t.ipCheckUrl,
                        hintText: IpCheckSettings.defaultUrl,
                        errorText: _ipCheckUrlError,
                        errorMaxLines: 2,
                      ),
                      onChanged: (value) {
                        final error = IpCheckSettings.validateUrl(
                          value,
                          l10n: t,
                        );
                        if (_ipCheckUrlError != error) {
                          setState(() => _ipCheckUrlError = error);
                        }
                      },
                      onEditingComplete: () {
                        if (_ipCheckUrlFocusNode.hasFocus) {
                          _ipCheckUrlFocusNode.unfocus();
                        } else {
                          _commitIpCheckSettingsIfValid();
                        }
                      },
                    ),
                  ),
                  const SizedBox(height: 14),
                  _guardTextFieldFromTabSwipe(
                    focusNode: _ipCheckTimeoutFocusNode,
                    child: TextFormField(
                      key: const Key('ip_check_timeout_field'),
                      controller: _ipCheckTimeoutController,
                      focusNode: _ipCheckTimeoutFocusNode,
                      keyboardType: TextInputType.number,
                      textInputAction: TextInputAction.done,
                      inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                      decoration: InputDecoration(
                        labelText: t.ipCheckTimeout,
                        hintText: '${IpCheckSettings.defaultTimeoutMs}',
                        errorText: _ipCheckTimeoutError,
                        errorMaxLines: 2,
                      ),
                      onChanged: (value) {
                        final error = IpCheckSettings.validateTimeoutMs(
                          value,
                          l10n: t,
                        );
                        if (_ipCheckTimeoutError != error) {
                          setState(() => _ipCheckTimeoutError = error);
                        }
                      },
                      onEditingComplete: () {
                        if (_ipCheckTimeoutFocusNode.hasFocus) {
                          _ipCheckTimeoutFocusNode.unfocus();
                        } else {
                          _commitIpCheckSettingsIfValid();
                        }
                      },
                    ),
                  ),
                  _cardText(
                    t.ipCheckTimeoutHelp,
                    color: widget.colorScheme.onSurfaceVariant,
                  ),
                ],
              ),
            ),
        ],
      ),
    );
    return _buildTabList(items: children);
  }

  Widget _buildAboutTab(AppLocalizations t) {
    final about = widget.about;
    final actions = widget.actions;
    final children = <Widget>[];
    if (actions.onOpenL2tpSecurityNotice != null) {
      children.add(
        ListTile(
          key: const Key('l2tp_security_notice_tile'),
          contentPadding: _kCardTilePadding,
          title: _cardTitle(t.l2tpSecurityNotice),
          subtitle: _cardText(
            t.reviewL2tpNotice,
            color: widget.colorScheme.onSurfaceVariant,
          ),
          trailing: Icon(
            Icons.chevron_right,
            color: widget.colorScheme.onSurfaceVariant,
          ),
          onTap: actions.onOpenL2tpSecurityNotice,
        ),
      );
    }
    children.add(
      ListTile(
        key: const Key('settings_about_telegram_tile'),
        contentPadding: _kCardTilePadding,
        title: _cardTitle(t.telegramTitle),
        subtitle: _cardText(
          'https://t.me/TunnelForge',
          color: widget.colorScheme.onSurfaceVariant,
        ),
        trailing: Icon(
          Icons.open_in_new,
          color: widget.colorScheme.onSurfaceVariant,
        ),
        onTap: actions.onOpenTelegram,
      ),
    );
    children.add(
      ListTile(
        key: const Key('settings_about_github_tile'),
        contentPadding: _kCardTilePadding,
        title: _cardTitle(t.githubTitle),
        subtitle: _cardText(
          'https://github.com/evokelektrique/tunnel-forge',
          color: widget.colorScheme.onSurfaceVariant,
        ),
        trailing: Icon(
          Icons.open_in_new,
          color: widget.colorScheme.onSurfaceVariant,
        ),
        onTap: actions.onOpenGithub,
      ),
    );
    if (about.updaterEnabled) {
      children.add(
        Padding(
          key: const Key('settings_update_card'),
          padding: _kCardContentPadding,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              FilledButton.icon(
                key: const Key('settings_update_check_button'),
                onPressed: about.appUpdateStatus == AppUpdateStatus.loading
                    ? null
                    : _handleVersionCheckPressed,
                style: FilledButton.styleFrom(
                  shape: const StadiumBorder(),
                  minimumSize: const Size.fromHeight(52),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 24,
                    vertical: 14,
                  ),
                ),
                icon: about.appUpdateStatus == AppUpdateStatus.loading
                    ? SizedBox(
                        width: 18,
                        height: 18,
                        child: CircularProgressIndicator(
                          strokeWidth: 2,
                          color: widget.colorScheme.onSurfaceVariant,
                        ),
                      )
                    : const Icon(Icons.system_update_rounded),
                label: Text(
                  about.appUpdateStatus == AppUpdateStatus.loading
                      ? t.checkingUpdates
                      : t.checkForUpdates,
                ),
              ),
              if (kDebugMode && actions.onDebugUpdateTest != null) ...[
                const SizedBox(height: 10),
                OutlinedButton.icon(
                  key: const Key('settings_update_debug_test_button'),
                  onPressed: actions.onDebugUpdateTest,
                  style: OutlinedButton.styleFrom(
                    shape: const StadiumBorder(),
                    minimumSize: const Size.fromHeight(48),
                  ),
                  icon: const Icon(Icons.bug_report_outlined),
                  label: const Text('UPDATE TEST'),
                ),
              ],
              const SizedBox(height: 10),
              Semantics(
                liveRegion: true,
                child: Text(
                  _updateStatusText(t),
                  key: const Key('settings_update_status_text'),
                  textAlign: TextAlign.center,
                  style: widget.textTheme.bodySmall?.copyWith(
                    color: about.appUpdateStatus == AppUpdateStatus.error
                        ? widget.colorScheme.error
                        : widget.colorScheme.onSurfaceVariant,
                  ),
                ),
              ),
            ],
          ),
        ),
      );
    }
    children.add(
      Padding(
        key: const Key('settings_version_footer'),
        padding: const EdgeInsets.all(16),
        child: Text(
          about.installedVersion == null
              ? t.versionUnavailable
              : t.version(about.installedVersion!),
          textAlign: TextAlign.center,
          style: widget.textTheme.bodySmall?.copyWith(
            color: widget.colorScheme.onSurfaceVariant,
          ),
        ),
      ),
    );
    return _buildTabList(items: children);
  }

  Widget _buildTabList({required List<Widget> items}) {
    final children = <Widget>[];
    for (var i = 0; i < items.length; i++) {
      if (i > 0) {
        children.add(const Divider(height: 1, indent: 16, endIndent: 16));
      }
      children.add(items[i]);
    }
    return GestureDetector(
      behavior: HitTestBehavior.translucent,
      excludeFromSemantics: true,
      onTap: () => FocusManager.instance.primaryFocus?.unfocus(),
      child: ListView(
        padding: const EdgeInsets.only(top: 4, bottom: 24),
        children: children,
      ),
    );
  }

  /// Absorbs horizontal drags that start on an unfocused text field so tab
  /// swipes never fire when selecting or scrolling text inside an input.
  Widget _guardTextFieldFromTabSwipe({
    required FocusNode focusNode,
    required Widget child,
  }) {
    return GestureDetector(
      behavior: HitTestBehavior.translucent,
      excludeFromSemantics: true,
      onHorizontalDragStart: focusNode.hasFocus ? null : (_) {},
      onHorizontalDragUpdate: focusNode.hasFocus ? null : (_) {},
      onHorizontalDragEnd: focusNode.hasFocus ? null : (_) {},
      child: child,
    );
  }

  Widget _sectionHeading(String text) {
    return Semantics(header: true, child: _cardTitle(text));
  }

  Widget _cardTitle(String text) {
    return Text(
      text,
      style: widget.textTheme.titleSmall?.copyWith(fontWeight: FontWeight.w600),
    );
  }

  Widget _cardText(String text, {Color? color}) {
    return Padding(
      padding: const EdgeInsets.only(top: 4),
      child: Text(
        text,
        style: widget.textTheme.bodySmall?.copyWith(color: color),
      ),
    );
  }

  /// Reserves the maximum height across [alternateTexts] so toggling does not shift layout.
  Widget _fixedHeightCardSubtitle({
    required String activeText,
    required List<String> alternateTexts,
  }) {
    final muted = widget.colorScheme.onSurfaceVariant;
    return Stack(
      alignment: AlignmentDirectional.topStart,
      children: [
        for (final text in alternateTexts)
          if (text != activeText)
            ExcludeSemantics(
              child: Visibility.maintain(
                visible: false,
                child: _cardText(text, color: muted),
              ),
            ),
        _cardText(activeText, color: muted),
      ],
    );
  }

  Future<bool> _showUpdateConsentDialog() async {
    final t = AppL10n.of(context);
    final granted = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        scrollable: true,
        title: Text(t.updateCheckConsentTitle),
        content: Text(t.updateCheckConsentMessage),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: Text(t.cancel),
          ),
          FilledButton(
            onPressed: () => Navigator.of(context).pop(true),
            child: Text(t.updateCheckConsentAllow),
          ),
        ],
      ),
    );
    return granted == true;
  }

  Future<void> _handleVersionCheckPressed() async {
    if (widget.about.updateCheckConsentGranted) {
      widget.actions.onRefreshVersionCheck();
      return;
    }
    final granted = await _showUpdateConsentDialog();
    if (!mounted || !granted) return;
    widget.actions.onRefreshVersionCheck();
  }

  Future<void> _handleAutoUpdateCheckToggled(bool enabled) async {
    final callback = widget.actions.onAutoUpdateCheckChanged;
    if (callback == null) return;
    if (!enabled || widget.about.updateCheckConsentGranted) {
      callback(enabled);
      return;
    }
    final granted = await _showUpdateConsentDialog();
    if (!mounted || !granted) return;
    callback(true, grantConsent: true);
  }

  String _batteryOptimizationSubtitle(AppLocalizations t) {
    return switch (widget.general.batteryOptimizationStatus.state) {
      BatteryOptimizationState.allowed => t.batteryOptimizationAllowed,
      BatteryOptimizationState.restricted => t.batteryOptimizationRestricted,
      BatteryOptimizationState.unsupported => t.batteryOptimizationUnsupported,
      BatteryOptimizationState.unknown => t.batteryOptimizationUnknown,
    };
  }

  Color _batteryOptimizationColor() {
    return switch (widget.general.batteryOptimizationStatus.state) {
      BatteryOptimizationState.allowed => widget.colorScheme.primary,
      BatteryOptimizationState.restricted => widget.colorScheme.error,
      BatteryOptimizationState.unsupported ||
      BatteryOptimizationState.unknown => widget.colorScheme.onSurfaceVariant,
    };
  }

  String _updateStatusText(AppLocalizations t) {
    final about = widget.about;
    final latestRelease = about.latestReleaseVersion;
    return switch (about.appUpdateStatus) {
      AppUpdateStatus.loading => t.lookingUpRelease,
      AppUpdateStatus.updateAvailable when latestRelease != null =>
        t.latestReleaseRunning(
          latestRelease,
          about.installedVersion ?? t.unknownBuild,
        ),
      AppUpdateStatus.upToDate when latestRelease != null => t.latestPublished(
        latestRelease,
      ),
      AppUpdateStatus.aheadOfRelease when latestRelease != null =>
        t.buildNewerThanLatest(latestRelease),
      AppUpdateStatus.comparisonUnavailable when latestRelease != null =>
        t.latestCannotCompare(
          latestRelease,
          t.installedVersionUnavailableCompare,
        ),
      AppUpdateStatus.error => _localizedUpdateError(t),
      _ => t.checkGithubReleases,
    };
  }

  String _localizedUpdateError(AppLocalizations t) {
    final about = widget.about;
    return switch (about.updateErrorKind) {
      AppUpdateErrorKind.http =>
        about.updateErrorStatusCode != null
            ? t.updateErrorHttp(about.updateErrorStatusCode!)
            : t.couldNotCheckUpdates,
      AppUpdateErrorKind.network => t.updateErrorNetwork,
      AppUpdateErrorKind.timeout => t.updateErrorTimeout,
      AppUpdateErrorKind.tls => t.updateErrorTls,
      AppUpdateErrorKind.response => t.updateErrorMalformed,
      AppUpdateErrorKind.noReleases => t.updateErrorNoReleases,
      AppUpdateErrorKind.noCompatibleApk => t.updateNoCompatibleApk,
      AppUpdateErrorKind.sha256Unavailable => t.updateSha256Unavailable,
      AppUpdateErrorKind.unknown => t.updateErrorUnexpected,
      null => about.updateErrorMessage ?? t.couldNotCheckUpdates,
    };
  }

  Widget _buildProxyPortField({
    required Key key,
    required String label,
    required _ProxyPortSlot slot,
  }) {
    return _guardTextFieldFromTabSwipe(
      focusNode: slot.focusNode,
      child: TextFormField(
        key: key,
        controller: slot.controller,
        focusNode: slot.focusNode,
        enabled: !widget.connection.routingLocked,
        keyboardType: TextInputType.number,
        inputFormatters: [
          FilteringTextInputFormatter.digitsOnly,
          LengthLimitingTextInputFormatter(5),
        ],
        decoration: InputDecoration(
          labelText: label,
          errorText: slot.errorText,
          errorMaxLines: 2,
          suffixIcon: slot.checking
              ? const Padding(
                  padding: EdgeInsets.all(12),
                  child: SizedBox(
                    width: 16,
                    height: 16,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  ),
                )
              : null,
          suffixIconConstraints: const BoxConstraints(
            minWidth: 40,
            minHeight: 40,
          ),
        ),
        onChanged: (_) => _handlePortFieldChanged(slot),
        onEditingComplete: () => _handlePortFieldBlur(slot),
      ),
    );
  }

  bool _syncSlotWithExternalPort(
    _ProxyPortSlot slot, {
    required int oldPort,
    required int newPort,
  }) {
    if (oldPort == newPort) return false;
    final nextText = '$newPort';
    if (!slot.focusNode.hasFocus &&
        slot.errorText == null &&
        slot.controller.text != nextText) {
      slot.controller.text = nextText;
      slot.resetAvailability(verifiedPort: newPort);
      return true;
    }
    return false;
  }

  void _handleProxyAuthFocusChanged() {
    if (!_proxyAuthUsernameFocusNode.hasFocus ||
        !_proxyAuthPasswordFocusNode.hasFocus) {
      _commitProxyAuth();
    }
  }

  void _commitProxyAuth() {
    if (widget.connection.routingLocked) return;
    final current = widget.connection.proxySettings;
    final nextUsername = _proxyAuthUsernameController.text;
    final nextPassword = _proxyAuthPasswordController.text;
    if (nextUsername == current.authUsername &&
        nextPassword == current.authPassword) {
      return;
    }
    widget.actions.onProxySettingsChanged(
      current.copyWith(authUsername: nextUsername, authPassword: nextPassword),
    );
  }

  void _commitProxyPortsOnDispose() {
    if (widget.connection.routingLocked) return;
    _httpPortSlot.cancelPendingCheck();
    _socksPortSlot.cancelPendingCheck();
    final httpPort = ProxySettings.parseValidPort(
      _httpPortSlot.controller.text,
    );
    final socksPort = ProxySettings.parseValidPort(
      _socksPortSlot.controller.text,
    );
    if (httpPort == null || socksPort == null || httpPort == socksPort) return;
    if (_httpPortSlot.inUsePort == httpPort ||
        _socksPortSlot.inUsePort == socksPort) {
      return;
    }
    final proxySettings = widget.connection.proxySettings;
    if (httpPort != proxySettings.httpPort ||
        socksPort != proxySettings.socksPort) {
      widget.actions.onProxySettingsChanged(
        proxySettings.copyWith(httpPort: httpPort, socksPort: socksPort),
      );
    }
  }

  void _handlePortFieldChanged(_ProxyPortSlot changedSlot) {
    changedSlot.cancelPendingCheck();
    final parsed = ProxySettings.parseValidPort(changedSlot.controller.text);
    if (changedSlot.inUsePort != parsed) {
      changedSlot.inUsePort = null;
    }
    _syncProxyFieldValidation(
      allowCheck: true,
      changedSlot: changedSlot,
      notifyWidget: true,
    );
  }

  void _handlePortFieldBlur(_ProxyPortSlot slot) {
    if (slot.debounceTimer != null || slot.pendingCheckPort != null) {
      slot.debounceTimer?.cancel();
      slot.debounceTimer = null;
      unawaited(_runPortCheck(slot));
    }
  }

  void _syncProxyFieldValidation({
    required bool allowCheck,
    _ProxyPortSlot? changedSlot,
    bool immediateCheck = false,
    bool notifyWidget = false,
  }) {
    final httpText = _httpPortSlot.controller.text;
    final socksText = _socksPortSlot.controller.text;
    final t = AppL10n.current;
    final httpSyntaxError = ProxySettings.validatePortText(httpText, l10n: t);
    final socksSyntaxError = ProxySettings.validatePortText(socksText, l10n: t);
    final httpPort = ProxySettings.parseValidPort(httpText);
    final socksPort = ProxySettings.parseValidPort(socksText);
    final colliding =
        httpPort != null && socksPort != null && httpPort == socksPort;

    void applySlot(_ProxyPortSlot slot, String? syntaxError, int? parsedPort) {
      if (colliding) {
        slot.cancelPendingCheck();
        slot.errorText = AppL10n.current.proxyPortsDifferent;
        return;
      }
      if (syntaxError != null) {
        slot.cancelPendingCheck();
        slot.inUsePort = null;
        slot.errorText = syntaxError;
        return;
      }
      if (parsedPort != null && slot.inUsePort == parsedPort) {
        slot.errorText = AppL10n.current.proxyPortInUse(parsedPort);
        return;
      }
      slot.inUsePort = null;
      slot.errorText = null;
    }

    applySlot(_httpPortSlot, httpSyntaxError, httpPort);
    applySlot(_socksPortSlot, socksSyntaxError, socksPort);

    if (notifyWidget && mounted) {
      setState(() {});
    }

    if (colliding || !allowCheck) return;

    if (widget.actions.onCheckProxyPortAvailable == null) {
      _emitProxyPortsIfReady();
      return;
    }

    var scheduledAny = false;
    for (final (slot, parsedPort) in [
      (_httpPortSlot, httpPort),
      (_socksPortSlot, socksPort),
    ]) {
      if (parsedPort == null || slot.errorText != null) continue;
      final needsCheck =
          slot == changedSlot ||
          immediateCheck ||
          slot.lastCheckedFreePort != parsedPort;
      if (!needsCheck) continue;
      scheduledAny = true;
      if (immediateCheck) {
        unawaited(_runPortCheck(slot));
      } else {
        _schedulePortCheck(slot, parsedPort);
      }
    }
    if (!scheduledAny) {
      _emitProxyPortsIfReady();
    }
  }

  void _schedulePortCheck(_ProxyPortSlot slot, int port) {
    slot.debounceTimer?.cancel();
    slot.pendingCheckPort = port;
    slot.debounceTimer = Timer(_kPortCheckDebounce, () {
      slot.debounceTimer = null;
      unawaited(_runPortCheck(slot));
    });
  }

  Future<void> _runPortCheck(_ProxyPortSlot slot) async {
    final checker = widget.actions.onCheckProxyPortAvailable;
    if (checker == null || widget.connection.routingLocked) return;
    final port = ProxySettings.parseValidPort(slot.controller.text);
    final httpPort = ProxySettings.parseValidPort(
      _httpPortSlot.controller.text,
    );
    final socksPort = ProxySettings.parseValidPort(
      _socksPortSlot.controller.text,
    );
    if (port == null || (httpPort != null && httpPort == socksPort)) {
      slot.pendingCheckPort = null;
      return;
    }
    final generation = ++slot.checkGeneration;
    final allowLan = widget.connection.proxySettings.allowLanConnections;
    slot.timeoutTimer?.cancel();
    slot.timeoutTimer = Timer(_kPortCheckTimeout, () {
      slot.timeoutTimer = null;
      if (!mounted || generation != slot.checkGeneration) return;
      slot.checkGeneration += 1;
      setState(() => slot.checking = false);
      _emitProxyPortsIfReady();
    });
    if (mounted) {
      setState(() {
        slot.checking = true;
        slot.pendingCheckPort = null;
      });
    }
    bool? available;
    try {
      available = await checker(port, allowLan: allowLan);
    } catch (_) {
      available = null;
    } finally {
      if (generation == slot.checkGeneration) {
        slot.timeoutTimer?.cancel();
        slot.timeoutTimer = null;
      }
    }
    if (!mounted || generation != slot.checkGeneration) return;
    final currentPort = ProxySettings.parseValidPort(slot.controller.text);
    final currentHttp = ProxySettings.parseValidPort(
      _httpPortSlot.controller.text,
    );
    final currentSocks = ProxySettings.parseValidPort(
      _socksPortSlot.controller.text,
    );
    final currentColliding =
        currentHttp != null &&
        currentSocks != null &&
        currentHttp == currentSocks;
    if (currentPort != port ||
        allowLan != widget.connection.proxySettings.allowLanConnections) {
      setState(() => slot.checking = false);
      return;
    }
    setState(() {
      slot.checking = false;
      if (available == false) {
        slot.inUsePort = port;
        slot.lastCheckedFreePort = null;
        if (!currentColliding) {
          slot.errorText = AppL10n.current.proxyPortInUse(port);
        }
      } else {
        slot.inUsePort = null;
        slot.lastCheckedFreePort = port;
        if (!currentColliding) {
          slot.errorText = null;
        }
      }
    });
    _emitProxyPortsIfReady();
  }

  void _emitProxyPortsIfReady() {
    final httpPort = ProxySettings.parseValidPort(
      _httpPortSlot.controller.text,
    );
    final socksPort = ProxySettings.parseValidPort(
      _socksPortSlot.controller.text,
    );
    if (httpPort == null || socksPort == null || httpPort == socksPort) return;
    if (_httpPortSlot.hasBlockingState || _socksPortSlot.hasBlockingState) {
      return;
    }
    final proxySettings = widget.connection.proxySettings;
    if (httpPort != proxySettings.httpPort ||
        socksPort != proxySettings.socksPort) {
      widget.actions.onProxySettingsChanged(
        proxySettings.copyWith(httpPort: httpPort, socksPort: socksPort),
      );
    }
  }

  void _handleConnectivityUrlFocusChanged() {
    if (!_connectivityUrlFocusNode.hasFocus) {
      _commitConnectivitySettingsIfValid();
    }
  }

  void _handleConnectivityTimeoutFocusChanged() {
    if (!_connectivityTimeoutFocusNode.hasFocus) {
      _commitConnectivitySettingsIfValid();
    }
  }

  ConnectivityCheckSettings _pendingValidConnectivitySettings({bool? enabled}) {
    final current = widget.connection.connectivityCheckSettings;
    var next = current;
    if (enabled != null) {
      next = next.copyWith(enabled: enabled);
    }
    if (!current.enabled) {
      return next;
    }
    final urlText = _connectivityUrlController.text.trim();
    if (ConnectivityCheckSettings.validateUrl(urlText, l10n: AppL10n.current) ==
        null) {
      next = next.copyWith(url: urlText);
    }
    final timeoutText = _connectivityTimeoutController.text;
    if (ConnectivityCheckSettings.validateTimeoutMs(
          timeoutText,
          l10n: AppL10n.current,
        ) ==
        null) {
      final parsed = ConnectivityCheckSettings.parseTimeoutMs(timeoutText);
      if (parsed != null) {
        next = next.copyWith(timeoutMs: parsed);
      }
    }
    return next;
  }

  void _commitConnectivitySettingsIfValid() {
    final current = widget.connection.connectivityCheckSettings;
    if (!current.enabled) return;
    final next = _pendingValidConnectivitySettings();
    if (next != current) {
      widget.actions.onConnectivityCheckSettingsChanged(next);
    }
  }

  void _handleIpCheckUrlFocusChanged() {
    if (!_ipCheckUrlFocusNode.hasFocus) {
      _commitIpCheckSettingsIfValid();
    }
  }

  void _handleIpCheckTimeoutFocusChanged() {
    if (!_ipCheckTimeoutFocusNode.hasFocus) {
      _commitIpCheckSettingsIfValid();
    }
  }

  IpCheckSettings _pendingValidIpCheckSettings({bool? enabled}) {
    final current = widget.connection.ipCheckSettings;
    var next = current;
    if (enabled != null) {
      next = next.copyWith(enabled: enabled);
    }
    if (!current.enabled) {
      return next;
    }
    final urlText = _ipCheckUrlController.text.trim();
    if (IpCheckSettings.validateUrl(urlText, l10n: AppL10n.current) == null) {
      next = next.copyWith(url: urlText);
    }
    final timeoutText = _ipCheckTimeoutController.text;
    if (IpCheckSettings.validateTimeoutMs(timeoutText, l10n: AppL10n.current) ==
        null) {
      final parsed = IpCheckSettings.parseTimeoutMs(timeoutText);
      if (parsed != null) {
        next = next.copyWith(timeoutMs: parsed);
      }
    }
    return next;
  }

  void _commitIpCheckSettingsIfValid() {
    final current = widget.connection.ipCheckSettings;
    if (!current.enabled) return;
    final onChanged = widget.actions.onIpCheckSettingsChanged;
    if (onChanged == null) return;
    final next = _pendingValidIpCheckSettings();
    if (next != current) {
      onChanged(next);
    }
  }
}

class _KeepAliveTabPage extends StatefulWidget {
  const _KeepAliveTabPage({required this.child});

  final Widget child;

  @override
  State<_KeepAliveTabPage> createState() => _KeepAliveTabPageState();
}

class _KeepAliveTabPageState extends State<_KeepAliveTabPage>
    with AutomaticKeepAliveClientMixin {
  @override
  bool get wantKeepAlive => true;

  @override
  Widget build(BuildContext context) {
    super.build(context);
    return widget.child;
  }
}

class _SegmentedPillOption<T> {
  const _SegmentedPillOption({
    this.key,
    required this.value,
    required this.label,
    this.icon,
  });

  final Key? key;
  final T value;
  final String label;
  final IconData? icon;
}

class _SegmentedPill<T> extends StatelessWidget {
  static const Duration _kTransitionDuration = Duration(milliseconds: 220);

  const _SegmentedPill({
    super.key,
    required this.semanticLabel,
    required this.first,
    required this.second,
    required this.selected,
    required this.onChanged,
    required this.colorScheme,
    required this.textTheme,
  });

  final String semanticLabel;
  final _SegmentedPillOption<T> first;
  final _SegmentedPillOption<T> second;
  final T selected;
  final ValueChanged<T>? onChanged;
  final ColorScheme colorScheme;
  final TextTheme textTheme;

  @override
  Widget build(BuildContext context) {
    final enabled = onChanged != null;
    final disableAnimations = MediaQuery.disableAnimationsOf(context);
    final duration = disableAnimations ? Duration.zero : _kTransitionDuration;
    final trackColor = enabled
        ? colorScheme.surfaceContainerHighest
        : colorScheme.surfaceContainerHighest.withValues(alpha: 0.55);
    final borderColor = enabled
        ? colorScheme.outline
        : colorScheme.outline.withValues(alpha: 0.55);
    final thumbColor = enabled
        ? colorScheme.primary
        : colorScheme.onSurface.withValues(alpha: 0.12);
    final alignment = selected == first.value
        ? AlignmentDirectional.centerStart
        : AlignmentDirectional.centerEnd;

    return Semantics(
      container: true,
      label: semanticLabel,
      child: Container(
        padding: const EdgeInsets.all(4),
        decoration: BoxDecoration(
          color: trackColor,
          borderRadius: BorderRadius.circular(999),
          border: Border.all(color: borderColor),
        ),
        child: Stack(
          children: [
            Positioned.fill(
              child: AnimatedAlign(
                alignment: alignment,
                duration: duration,
                curve: Curves.easeOutCubic,
                child: FractionallySizedBox(
                  widthFactor: 0.5,
                  heightFactor: 1,
                  child: AnimatedContainer(
                    duration: duration,
                    curve: Curves.easeOutCubic,
                    decoration: BoxDecoration(
                      color: thumbColor,
                      borderRadius: BorderRadius.circular(999),
                    ),
                  ),
                ),
              ),
            ),
            Row(
              children: [
                Expanded(
                  child: _buildHalf(
                    first,
                    enabled: enabled,
                    duration: duration,
                  ),
                ),
                Expanded(
                  child: _buildHalf(
                    second,
                    enabled: enabled,
                    duration: duration,
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildHalf(
    _SegmentedPillOption<T> option, {
    required bool enabled,
    required Duration duration,
  }) {
    final isSelected = selected == option.value;
    final foregroundColor = enabled
        ? (isSelected ? colorScheme.onPrimary : colorScheme.onSurfaceVariant)
        : (isSelected
              ? colorScheme.onSurface.withValues(alpha: 0.38)
              : colorScheme.onSurfaceVariant.withValues(alpha: 0.48));

    return Semantics(
      button: true,
      selected: isSelected,
      enabled: enabled,
      inMutuallyExclusiveGroup: true,
      child: Material(
        type: MaterialType.transparency,
        child: InkWell(
          key: option.key,
          onTap: enabled
              ? () {
                  if (!isSelected) {
                    onChanged!(option.value);
                  }
                }
              : null,
          borderRadius: BorderRadius.circular(999),
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 48),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              child: Center(
                child: TweenAnimationBuilder<Color?>(
                  tween: ColorTween(end: foregroundColor),
                  duration: duration,
                  curve: Curves.easeOutCubic,
                  builder: (context, animatedColor, _) {
                    final effectiveColor = animatedColor ?? foregroundColor;
                    return Row(
                      mainAxisSize: MainAxisSize.min,
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        if (option.icon != null) ...[
                          Icon(option.icon, size: 18, color: effectiveColor),
                          const SizedBox(width: 8),
                        ],
                        Flexible(
                          child: Text(
                            option.label,
                            maxLines: 2,
                            softWrap: true,
                            textAlign: TextAlign.center,
                            overflow: TextOverflow.ellipsis,
                            style: textTheme.labelLarge?.copyWith(
                              color: effectiveColor,
                              fontWeight: isSelected
                                  ? FontWeight.w700
                                  : FontWeight.w600,
                            ),
                          ),
                        ),
                      ],
                    );
                  },
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _ProxyPortSlot {
  _ProxyPortSlot({required int initialPort, required VoidCallback onBlur})
    : controller = TextEditingController(text: '$initialPort'),
      focusNode = FocusNode(),
      lastCheckedFreePort = initialPort {
    _focusListener = () {
      if (!focusNode.hasFocus) {
        onBlur();
      }
    };
    focusNode.addListener(_focusListener);
  }

  final TextEditingController controller;
  final FocusNode focusNode;
  late final VoidCallback _focusListener;
  Timer? debounceTimer;
  Timer? timeoutTimer;
  int checkGeneration = 0;
  int? pendingCheckPort;
  int? lastCheckedFreePort;
  int? inUsePort;
  bool checking = false;
  String? errorText;

  bool get hasBlockingState =>
      errorText != null ||
      checking ||
      debounceTimer != null ||
      pendingCheckPort != null ||
      inUsePort != null;

  void cancelPendingCheck() {
    debounceTimer?.cancel();
    debounceTimer = null;
    timeoutTimer?.cancel();
    timeoutTimer = null;
    pendingCheckPort = null;
    checkGeneration += 1;
    checking = false;
  }

  void resetAvailability({int? verifiedPort}) {
    cancelPendingCheck();
    inUsePort = null;
    lastCheckedFreePort = verifiedPort;
  }

  void dispose() {
    debounceTimer?.cancel();
    timeoutTimer?.cancel();
    focusNode.removeListener(_focusListener);
    focusNode.dispose();
    controller.dispose();
  }
}
