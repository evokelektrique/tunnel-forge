import 'package:material_ui/material_ui.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/platform/app_info_bridge.dart';
import 'package:tunnel_forge/core/storage/app_settings_models.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';

const int kCurrentL2tpDisclosureVersion = 1;
const String kL2tpDisclosureAcknowledgedVersionPrefsKey =
    'l2tp_disclosure_ack_version_v1';
const String kThemeModePrefsKey = 'app_theme_mode';

String themeModeToStorage(ThemeMode mode) {
  switch (mode) {
    case ThemeMode.light:
      return 'light';
    case ThemeMode.dark:
      return 'dark';
    case ThemeMode.system:
      return 'system';
  }
}

ThemeMode themeModeFromStorage(String? raw) {
  switch (raw) {
    case 'light':
      return ThemeMode.light;
    case 'dark':
      return ThemeMode.dark;
    default:
      return ThemeMode.system;
  }
}

/// Locally substitutable store for all global app preferences, theme mode, and onboarding state.
///
/// Preserves every historical [SharedPreferences] and [SecretStore] key verbatim.
class AppSettingsStore {
  AppSettingsStore({
    SharedPreferences? prefsOverride,
    SecretStore? secretsOverride,
    AppInfoBridge? appInfoBridge,
  }) : _prefsOverride = prefsOverride,
       _secrets = secretsOverride ?? FlutterSecureSecretStore(),
       _appInfoBridge = appInfoBridge ?? AppInfoBridge();

  static const prefsKeyConnectionMode = 'connection_mode_v1';
  static const prefsKeyProxyHttpPort = 'proxy_http_port_v1';
  static const prefsKeyProxySocksPort = 'proxy_socks_port_v1';
  static const prefsKeyProxyAllowLanConnections =
      'proxy_allow_lan_connections_v1';
  static const prefsKeyProxyAuthEnabled = 'proxy_auth_enabled_v1';
  static const prefsKeyProxyAuthUsername = 'proxy_auth_username_v1';
  static const secretKeyProxyAuthPassword = 'tunnel_forge/proxy/auth_password';
  static const prefsKeySplitTunnelEnabled = 'split_tunnel_enabled_v1';
  static const prefsKeySplitTunnelMode = 'split_tunnel_mode_v1';
  static const prefsKeySplitTunnelInclusivePackages =
      'split_tunnel_inclusive_packages_v1';
  static const prefsKeySplitTunnelExclusivePackages =
      'split_tunnel_exclusive_packages_v1';
  static const prefsKeyConnectivityCheckEnabled =
      'connectivity_check_enabled_v1';
  static const prefsKeyConnectivityCheckUrl = 'connectivity_check_url_v1';
  static const prefsKeyConnectivityCheckTimeoutMs =
      'connectivity_check_timeout_ms_v1';
  static const prefsKeyIpCheckEnabled = 'ip_check_enabled_v1';
  static const prefsKeyIpCheckUrl = 'ip_check_url_v1';
  static const prefsKeyIpCheckTimeoutMs = 'ip_check_timeout_ms_v1';
  static const prefsKeyConnectionHapticsEnabled =
      'connection_haptics_enabled_v1';
  static const prefsKeyLogDisplayLevel = 'log_display_level_v1';
  static const prefsKeyBatteryOptimizationConnectPromptShown =
      'battery_optimization_connect_prompt_shown_v1';
  static const prefsKeyUpdateCheckConsentGranted =
      'update_check_consent_granted_v1';
  static const prefsKeyAutoUpdateCheckEnabled = 'auto_update_check_enabled_v1';
  static const prefsKeyAllowDirectLan = 'allow_direct_lan_v1';

  final SharedPreferences? _prefsOverride;
  final SecretStore _secrets;
  final AppInfoBridge _appInfoBridge;

  Future<SharedPreferences> _prefs() async =>
      _prefsOverride ?? SharedPreferences.getInstance();

  Future<ThemeMode> loadThemeMode() async {
    final p = await _prefs();
    final mode = themeModeFromStorage(p.getString(kThemeModePrefsKey));
    await _appInfoBridge.setThemeMode(themeModeToStorage(mode));
    return mode;
  }

  Future<void> saveThemeMode(ThemeMode mode) async {
    final p = await _prefs();
    final encoded = themeModeToStorage(mode);
    await p.setString(kThemeModePrefsKey, encoded);
    await _appInfoBridge.setThemeMode(encoded);
  }

  Future<int?> loadAcknowledgedDisclosureVersion() async {
    final p = await _prefs();
    return p.getInt(kL2tpDisclosureAcknowledgedVersionPrefsKey);
  }

  Future<void> saveAcknowledgedDisclosureVersion(int version) async {
    final p = await _prefs();
    await p.setInt(kL2tpDisclosureAcknowledgedVersionPrefsKey, version);
  }

  Future<ConnectionMode> loadConnectionMode() async {
    final p = await _prefs();
    return ConnectionMode.fromJson(p.getString(prefsKeyConnectionMode));
  }

  Future<void> saveConnectionMode(ConnectionMode mode) async {
    final p = await _prefs();
    await p.setString(prefsKeyConnectionMode, mode.jsonValue);
  }

  Future<ProxySettings> loadProxySettings() async {
    final p = await _prefs();
    String authPassword = '';
    try {
      authPassword = (await _secrets.read(secretKeyProxyAuthPassword)) ?? '';
    } catch (_) {
      authPassword = '';
    }
    return ProxySettings(
      httpPort: ProxySettings.normalizePort(
        p.getInt(prefsKeyProxyHttpPort) ?? ProxySettings.defaultHttpPort,
        fallback: ProxySettings.defaultHttpPort,
      ),
      socksPort: ProxySettings.normalizePort(
        p.getInt(prefsKeyProxySocksPort) ?? ProxySettings.defaultSocksPort,
        fallback: ProxySettings.defaultSocksPort,
      ),
      allowLanConnections: p.getBool(prefsKeyProxyAllowLanConnections) ?? false,
      authEnabled: p.getBool(prefsKeyProxyAuthEnabled) ?? false,
      authUsername: p.getString(prefsKeyProxyAuthUsername) ?? '',
      authPassword: authPassword,
    );
  }

  Future<void> saveProxySettings(ProxySettings settings) async {
    final p = await _prefs();
    await p.setInt(
      prefsKeyProxyHttpPort,
      ProxySettings.normalizePort(
        settings.httpPort,
        fallback: ProxySettings.defaultHttpPort,
      ),
    );
    await p.setInt(
      prefsKeyProxySocksPort,
      ProxySettings.normalizePort(
        settings.socksPort,
        fallback: ProxySettings.defaultSocksPort,
      ),
    );
    await p.setBool(
      prefsKeyProxyAllowLanConnections,
      settings.allowLanConnections,
    );
    await p.setBool(prefsKeyProxyAuthEnabled, settings.authEnabled);
    final username = settings.authUsername.trim();
    if (username.isEmpty) {
      await p.remove(prefsKeyProxyAuthUsername);
    } else {
      await p.setString(prefsKeyProxyAuthUsername, username);
    }
    if (settings.authPassword.isEmpty) {
      await _secrets.delete(secretKeyProxyAuthPassword);
    } else {
      await _secrets.write(secretKeyProxyAuthPassword, settings.authPassword);
    }
  }

  Future<SplitTunnelSettings> loadSplitTunnelSettings() async {
    final p = await _prefs();
    return SplitTunnelSettings(
      enabled: p.getBool(prefsKeySplitTunnelEnabled) ?? false,
      mode: SplitTunnelMode.fromJson(p.getString(prefsKeySplitTunnelMode)),
      inclusivePackages: SplitTunnelSettings.normalizePackages(
        p.getStringList(prefsKeySplitTunnelInclusivePackages) ?? const [],
      ),
      exclusivePackages: SplitTunnelSettings.normalizePackages(
        p.getStringList(prefsKeySplitTunnelExclusivePackages) ?? const [],
      ),
    );
  }

  Future<void> saveSplitTunnelSettings(SplitTunnelSettings settings) async {
    final p = await _prefs();
    final normalized = settings.copyWith();
    await p.setBool(prefsKeySplitTunnelEnabled, normalized.enabled);
    await p.setString(prefsKeySplitTunnelMode, normalized.mode.jsonValue);
    await p.setStringList(
      prefsKeySplitTunnelInclusivePackages,
      normalized.inclusivePackages,
    );
    await p.setStringList(
      prefsKeySplitTunnelExclusivePackages,
      normalized.exclusivePackages,
    );
  }

  Future<ConnectivityCheckSettings> loadConnectivityCheckSettings() async {
    final p = await _prefs();
    return ConnectivityCheckSettings(
      enabled:
          p.getBool(prefsKeyConnectivityCheckEnabled) ??
          ConnectivityCheckSettings.defaultEnabled,
      url: ConnectivityCheckSettings.normalizeUrl(
        p.getString(prefsKeyConnectivityCheckUrl) ??
            ConnectivityCheckSettings.defaultUrl,
      ),
      timeoutMs: ConnectivityCheckSettings.normalizeTimeoutMs(
        p.getInt(prefsKeyConnectivityCheckTimeoutMs) ??
            ConnectivityCheckSettings.defaultTimeoutMs,
      ),
    );
  }

  Future<void> saveConnectivityCheckSettings(
    ConnectivityCheckSettings settings,
  ) async {
    final p = await _prefs();
    await p.setBool(prefsKeyConnectivityCheckEnabled, settings.enabled);
    await p.setString(
      prefsKeyConnectivityCheckUrl,
      ConnectivityCheckSettings.normalizeUrl(settings.url),
    );
    await p.setInt(
      prefsKeyConnectivityCheckTimeoutMs,
      ConnectivityCheckSettings.normalizeTimeoutMs(settings.timeoutMs),
    );
  }

  Future<IpCheckSettings> loadIpCheckSettings() async {
    final p = await _prefs();
    return IpCheckSettings(
      enabled:
          p.getBool(prefsKeyIpCheckEnabled) ?? IpCheckSettings.defaultEnabled,
      url: IpCheckSettings.normalizeUrl(
        p.getString(prefsKeyIpCheckUrl) ?? IpCheckSettings.defaultUrl,
      ),
      timeoutMs: IpCheckSettings.normalizeTimeoutMs(
        p.getInt(prefsKeyIpCheckTimeoutMs) ?? IpCheckSettings.defaultTimeoutMs,
      ),
    );
  }

  Future<void> saveIpCheckSettings(IpCheckSettings settings) async {
    final p = await _prefs();
    await p.setBool(prefsKeyIpCheckEnabled, settings.enabled);
    await p.setString(
      prefsKeyIpCheckUrl,
      IpCheckSettings.normalizeUrl(settings.url),
    );
    await p.setInt(
      prefsKeyIpCheckTimeoutMs,
      IpCheckSettings.normalizeTimeoutMs(settings.timeoutMs),
    );
  }

  Future<bool> loadConnectionHapticsEnabled() async {
    final p = await _prefs();
    return p.getBool(prefsKeyConnectionHapticsEnabled) ?? true;
  }

  Future<void> saveConnectionHapticsEnabled(bool enabled) async {
    final p = await _prefs();
    await p.setBool(prefsKeyConnectionHapticsEnabled, enabled);
  }

  Future<LogDisplayLevel> loadLogDisplayLevel() async {
    final p = await _prefs();
    return LogDisplayLevel.fromStorage(p.getString(prefsKeyLogDisplayLevel));
  }

  Future<void> saveLogDisplayLevel(LogDisplayLevel level) async {
    final p = await _prefs();
    await p.setString(prefsKeyLogDisplayLevel, level.storageValue);
  }

  Future<bool> loadBatteryOptimizationConnectPromptShown() async {
    final p = await _prefs();
    return p.getBool(prefsKeyBatteryOptimizationConnectPromptShown) ?? false;
  }

  Future<void> saveBatteryOptimizationConnectPromptShown(bool shown) async {
    final p = await _prefs();
    await p.setBool(prefsKeyBatteryOptimizationConnectPromptShown, shown);
  }

  Future<bool> loadUpdateCheckConsentGranted() async {
    final p = await _prefs();
    return p.getBool(prefsKeyUpdateCheckConsentGranted) ?? false;
  }

  Future<void> saveUpdateCheckConsentGranted(bool granted) async {
    final p = await _prefs();
    await p.setBool(prefsKeyUpdateCheckConsentGranted, granted);
  }

  Future<bool> loadAutoUpdateCheckEnabled() async {
    final p = await _prefs();
    return p.getBool(prefsKeyAutoUpdateCheckEnabled) ?? false;
  }

  Future<void> saveAutoUpdateCheckEnabled(bool enabled) async {
    final p = await _prefs();
    await p.setBool(prefsKeyAutoUpdateCheckEnabled, enabled);
  }

  Future<bool> loadAllowDirectLan() async {
    final p = await _prefs();
    return p.getBool(prefsKeyAllowDirectLan) ?? false;
  }

  Future<void> saveAllowDirectLan(bool enabled) async {
    final p = await _prefs();
    await p.setBool(prefsKeyAllowDirectLan, enabled);
  }
}
