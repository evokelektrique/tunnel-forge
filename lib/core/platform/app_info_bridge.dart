import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:package_info_plus/package_info_plus.dart';

import 'package:tunnel_forge/core/platform/app_info_contract.dart';
import 'package:tunnel_forge/core/storage/app_settings_models.dart';

class AppInfoBridge {
  AppInfoBridge({
    MethodChannel? channel,
    bool listenForHostUpdates = false,
    Future<PackageInfo> Function()? packageInfoLoader,
  }) : _channel = channel ?? const MethodChannel(AppInfoContract.channel),
       _listenForHostUpdates = listenForHostUpdates,
       _packageInfoLoader = packageInfoLoader ?? PackageInfo.fromPlatform {
    if (_listenForHostUpdates) {
      _channel.setMethodCallHandler(_handleHostCall);
    }
  }

  final MethodChannel _channel;
  final bool _listenForHostUpdates;
  final Future<PackageInfo> Function() _packageInfoLoader;
  final StreamController<BatteryOptimizationStatus>
  _batteryOptimizationController =
      StreamController<BatteryOptimizationStatus>.broadcast();

  Stream<BatteryOptimizationStatus> get batteryOptimizationStatuses =>
      _batteryOptimizationController.stream;

  Future<dynamic> _handleHostCall(MethodCall call) async {
    if (call.method == AppInfoContract.onBatteryOptimizationStatusChanged) {
      if (!_batteryOptimizationController.isClosed) {
        _batteryOptimizationController.add(
          BatteryOptimizationStatus.fromMap(call.arguments),
        );
      }
    }
  }

  void dispose() {
    if (_listenForHostUpdates) {
      _channel.setMethodCallHandler(null);
    }
    unawaited(_batteryOptimizationController.close());
  }

  Future<({String? versionName, String? buildNumber})>
  loadInstalledVersion() async {
    final raw = await _channel.invokeMapMethod<String, Object?>(
      AppInfoContract.getInstalledVersion,
    );
    return (
      versionName: raw?[AppInfoContract.argVersionName]?.toString(),
      buildNumber: raw?[AppInfoContract.argBuildNumber]?.toString(),
    );
  }

  /// Resolves the installed app version via `package_info_plus` with native fallback.
  Future<AppVersionInfo> loadInstalledVersionInfo() async {
    Object? packageInfoError;
    try {
      final info = await _packageInfoLoader();
      final displayVersion = _displayVersion(
        versionName: info.version,
        buildNumber: info.buildNumber,
      );
      if (displayVersion != null) {
        return AppVersionInfo(
          displayVersion: displayVersion,
          semanticVersion: SemanticVersion.tryParse(displayVersion),
        );
      }
      packageInfoError = const FormatException(
        'package_info_plus returned an empty version.',
      );
    } catch (error) {
      packageInfoError = error;
    }

    try {
      final native = await loadInstalledVersion();
      final displayVersion = _displayVersion(
        versionName: native.versionName,
        buildNumber: native.buildNumber,
      );
      if (displayVersion != null) {
        return AppVersionInfo(
          displayVersion: displayVersion,
          semanticVersion: SemanticVersion.tryParse(displayVersion),
        );
      }
      return const AppVersionInfo(
        semanticVersion: null,
        errorReason:
            'Installed version unavailable. Native version lookup returned empty values.',
      );
    } catch (nativeError) {
      return AppVersionInfo(
        semanticVersion: null,
        errorReason: _versionErrorReason(packageInfoError, nativeError),
      );
    }
  }

  Future<void> setThemeMode(String mode) async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) return;
    try {
      await _channel.invokeMethod<void>(AppInfoContract.setThemeMode, mode);
    } on MissingPluginException {
      // The native appearance channel is unavailable in widget tests.
    }
  }

  Future<void> setAppLocale(String? languageTag) async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) return;
    try {
      await _channel.invokeMethod<void>(
        AppInfoContract.setAppLocale,
        languageTag,
      );
    } on MissingPluginException {
      // The native app-info channel is unavailable in widget tests.
    }
  }

  Future<bool> isRootDetected() async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) {
      return false;
    }
    try {
      final result = await _channel.invokeMethod<Object?>(
        AppInfoContract.isRootDetected,
      );
      return result == true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  Future<int?> getRecommendedTimeoutMillis(
    int originalTimeoutMs, {
    bool hasControls = false,
  }) async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) {
      return null;
    }
    try {
      final result = await _channel.invokeMethod<Object?>(
        AppInfoContract.getRecommendedTimeoutMillis,
        <String, Object>{
          AppInfoContract.argOriginalTimeoutMs: originalTimeoutMs,
          AppInfoContract.argHasControls: hasControls,
        },
      );
      return result is num ? result.toInt() : null;
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  Future<BatteryOptimizationStatus> getBatteryOptimizationStatus() async {
    try {
      final raw = await _channel.invokeMethod<Object>(
        AppInfoContract.getBatteryOptimizationStatus,
      );
      return BatteryOptimizationStatus.fromMap(raw);
    } on PlatformException {
      return const BatteryOptimizationStatus.unknown();
    } on MissingPluginException {
      return const BatteryOptimizationStatus.unknown();
    }
  }

  Future<BatteryOptimizationRequestResult>
  requestIgnoreBatteryOptimizations() async {
    try {
      final raw = await _channel.invokeMethod<Object>(
        AppInfoContract.requestIgnoreBatteryOptimizations,
      );
      return BatteryOptimizationRequestResult.fromMap(raw);
    } on PlatformException catch (error) {
      return BatteryOptimizationRequestResult.failed(error.message);
    } on MissingPluginException {
      return const BatteryOptimizationRequestResult(
        outcome: BatteryOptimizationRequestOutcome.unsupported,
      );
    }
  }

  Future<BatteryOptimizationRequestResult>
  openBatteryOptimizationSettings() async {
    try {
      final raw = await _channel.invokeMethod<Object>(
        AppInfoContract.openBatteryOptimizationSettings,
      );
      return BatteryOptimizationRequestResult.fromMap(raw);
    } on PlatformException catch (error) {
      return BatteryOptimizationRequestResult.failed(error.message);
    } on MissingPluginException {
      return const BatteryOptimizationRequestResult(
        outcome: BatteryOptimizationRequestOutcome.unsupported,
      );
    }
  }

  Future<BatteryOptimizationRequestResult>
  openManufacturerBackgroundSettings() async {
    try {
      final raw = await _channel.invokeMethod<Object>(
        AppInfoContract.openManufacturerBackgroundSettings,
      );
      return BatteryOptimizationRequestResult.fromMap(raw);
    } on PlatformException catch (error) {
      return BatteryOptimizationRequestResult.failed(error.message);
    } on MissingPluginException {
      return const BatteryOptimizationRequestResult(
        outcome: BatteryOptimizationRequestOutcome.unsupported,
      );
    }
  }

  static String? _displayVersion({
    required String? versionName,
    required String? buildNumber,
  }) {
    final version = versionName?.trim() ?? '';
    final build = buildNumber?.trim() ?? '';
    return switch ((version.isEmpty, build.isEmpty)) {
      (false, false) => '$version+$build',
      (false, true) => version,
      (true, false) => build,
      _ => null,
    };
  }

  static String _versionErrorReason(
    Object? packageInfoError,
    Object nativeError,
  ) {
    final packageInfoMessage = packageInfoError == null
        ? 'package_info_plus reason unavailable'
        : packageInfoError.toString();
    return 'Installed version unavailable. package_info_plus failed: $packageInfoMessage. Native fallback failed: ${nativeError.toString()}.';
  }
}
