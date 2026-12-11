/// Method-channel API contract: names and argument keys for the Android VPN bridge.
///
/// Dart calls [prepareVpn], [connect], and [disconnect]. The service may invoke
/// [onTunnelState] and [onEngineLogBatch] on the same channel. Native code must use these exact strings.
abstract final class VpnContract {
  static const String channel = 'io.github.evokelektrique.tunnelforge/vpn';

  static const String prepareVpn = 'prepareVpn';
  static const String connect = 'connect';
  static const String disconnect = 'disconnect';
  static const String setLogLevel = 'setLogLevel';
  static const String getRuntimeState = 'getRuntimeState';
  static const String getBatteryOptimizationStatus =
      'getBatteryOptimizationStatus';
  static const String requestIgnoreBatteryOptimizations =
      'requestIgnoreBatteryOptimizations';
  static const String openBatteryOptimizationSettings =
      'openBatteryOptimizationSettings';
  static const String openManufacturerBackgroundSettings =
      'openManufacturerBackgroundSettings';
  static const String checkProxyPortAvailable = 'checkProxyPortAvailable';
  static const String parsePkcs12 = 'parsePkcs12';
  static const String parseX509Cert = 'parseX509Cert';
  static const String parsePrivateKey = 'parsePrivateKey';

  /// Correlates one connect attempt across Dart UI, logs, and Android logcat.
  static const String argAttemptId = 'attemptId';
  static const String argPort = 'port';
  static const String argLogLevel = 'logLevel';
  static const String argBatteryOptimizationState = 'state';
  static const String argBatteryOptimizationOutcome = 'outcome';
  static const String argBatteryOptimizationMessage = 'message';
  static const String argBatteryOptimizationPowerSaveMode = 'powerSaveMode';
  static const String argBatteryOptimizationManufacturer = 'manufacturer';
  static const String argBatteryOptimizationAndroidSdkInt = 'androidSdkInt';

  static const String argServer = 'server';
  static const String argUser = 'user';
  static const String argPassword = 'password';
  static const String argPsk = 'psk';
  static const String argIpsecAuth = 'ipsecAuth';
  static const String argVerifyServerCert = 'verifyServerCert';
  static const String argClientCertPem = 'clientCertPem';
  static const String argClientKeyPem = 'clientKeyPem';
  static const String argCaCertPem = 'caCertPem';
  static const String argCertBytes = 'bytes';
  static const String argCertPassword = 'password';
  static const String argCertPem = 'certPem';
  static const String argKeyPem = 'keyPem';
  static const String argClientCertSummary = 'clientCertSummary';
  static const String argCaCertSummary = 'caCertSummary';
  static const String argCertSummary = 'summary';
  static const String argProtocol = 'protocol';
  static const String argPppAuth = 'pppAuth';
  static const String argMppe = 'mppe';
  static const String argLcpExtensions = 'lcpExtensions';
  static const String argSwCompression = 'swCompression';
  static const String argMultilink = 'multilink';
  static const String argForceUserspaceVpn = 'forceUserspaceVpn';
  static const String argL2tpv3Mode = 'l2tpv3Mode';
  static const String argDisableIpv6 = 'disableIpv6';
  static const String argDnsAutomatic = 'dnsAutomatic';
  static const String argDnsServers = 'dnsServers';
  static const String argDnsServerHost = 'host';
  static const String argDnsServerProtocol = 'protocol';
  static const String argMtu = 'mtu';
  static const String argProfileId = 'profileId';
  static const String argProfileName = 'profileName';
  static const String argSecretsMissing = 'secretsMissing';
  static const String argConnectionMode = 'connectionMode';
  static const String argProxyHttpPort = 'proxyHttpPort';
  static const String argProxySocksPort = 'proxySocksPort';
  static const String argProxyAllowLan = 'proxyAllowLan';
  static const String argAllowDirectLan = 'allowDirectLan';
  static const String argProxyAuthEnabled = 'proxyAuthEnabled';
  static const String argProxyAuthUsername = 'proxyAuthUsername';
  static const String argProxyAuthPassword = 'proxyAuthPassword';
  static const String argSplitTunnelEnabled = 'splitTunnelEnabled';
  static const String argSplitTunnelMode = 'splitTunnelMode';
  static const String argSplitTunnelInclusivePackages =
      'splitTunnelInclusivePackages';
  static const String argSplitTunnelExclusivePackages =
      'splitTunnelExclusivePackages';

  /// Android: launcher-visible apps as `{packageName, label}` maps.
  static const String listVpnCandidateApps = 'listVpnCandidateApps';

  /// Android: argument is package name; response is launcher icon PNG bytes or null.
  static const String getAppIcon = 'getAppIcon';

  static const String modeVpnTunnel = 'vpnTunnel';
  static const String modeProxyOnly = 'proxyOnly';
  static const String protocolL2tp = 'l2tp';
  static const String protocolL2tpv3 = 'l2tpv3';
  static const String protocolPptp = 'pptp';
  static const String l2tpv3ModeUdp1701 = 'udp1701';
  static const String l2tpv3ModeIp115 = 'ip115';
  static const String ipsecAuthNone = 'none';
  static const String ipsecAuthPsk = 'psk';
  static const String ipsecAuthCert = 'cert';
  static const String pppAuthAuto = 'auto';
  static const String pppAuthMschapV2 = 'mschapv2';
  static const String pppAuthChapMd5 = 'chap-md5';
  static const String pppAuthPap = 'pap';
  static const String mppeAuto = 'auto';
  static const String mppeOn = 'on';
  static const String mppeOff = 'off';
  static const String pppSettingAuto = 'auto';
  static const String pppSettingOn = 'on';
  static const String pppSettingOff = 'off';
  static const String splitTunnelModeInclusive = 'inclusive';
  static const String splitTunnelModeExclusive = 'exclusive';

  static const String onTunnelState = 'onTunnelState';

  static const String argTunnelState = 'tunnelState';
  static const String argTunnelDetail = 'tunnelDetail';
  static const String argTunnelFailure = 'failure';
  static const String argTunnelIpStack = 'tunnelIpStack';
  static const String argLastTerminal = 'lastTerminal';

  /// Android -> Dart: batched engine log lines; each entry uses [argEngineLogLevel] (`android.util.Log` priority).
  static const String onEngineLogBatch = 'onEngineLogBatch';

  static const String argEngineLogEntries = 'entries';
  static const String argEngineLogLevel = 'engineLogLevel';
  static const String argEngineLogSource = 'engineLogSource';
  static const String argEngineLogTag = 'engineLogTag';
  static const String argEngineLogMessage = 'engineLogMessage';

  /// Android -> Dart: active local-proxy listener address/port exposure.
  static const String onProxyExposureChanged = 'onProxyExposureChanged';

  /// Android -> Dart: updated battery optimization status on activity return.
  static const String onBatteryOptimizationStatusChanged =
      'onBatteryOptimizationStatusChanged';

  static const String argProxyExposureActive = 'proxyExposureActive';
  static const String argProxyExposureBindAddress = 'proxyExposureBindAddress';
  static const String argProxyExposureDisplayAddress =
      'proxyExposureDisplayAddress';
  static const String argProxyExposureHttpPort = 'proxyExposureHttpPort';
  static const String argProxyExposureSocksPort = 'proxyExposureSocksPort';
  static const String argProxyExposureLanRequested =
      'proxyExposureLanRequested';
  static const String argProxyExposureLanActive = 'proxyExposureLanActive';
  static const String argProxyExposureLanIpv6 = 'proxyExposureLanIpv6';
  static const String argProxyExposureWarning = 'proxyExposureWarning';
}

/// Method-channel API contract for Android Quick Settings tile sync and launch.
abstract final class QuickSettingsContract {
  static const String channel =
      'io.github.evokelektrique.tunnelforge/quickSettings';

  static const String syncProfile = 'syncQuickSettingsProfile';
  static const String consumePendingConnect =
      'consumePendingQuickSettingsConnect';
  static const String onConnect = 'onQuickSettingsConnect';
}

/// Tunnel lifecycle strings sent with [VpnContract.onTunnelState] / [VpnContract.argTunnelState].
abstract final class VpnTunnelState {
  static const String connecting = 'connecting';
  static const String connected = 'connected';
  static const String waitingForNetwork = 'waitingForNetwork';
  static const String reconnecting = 'reconnecting';
  static const String failed = 'failed';
  static const String stopped = 'stopped';
}
