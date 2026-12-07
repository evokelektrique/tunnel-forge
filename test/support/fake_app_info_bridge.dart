import 'dart:async';

import 'package:tunnel_forge/core/platform/app_info_bridge.dart';
import 'package:tunnel_forge/core/storage/app_settings_models.dart';

class FakeAppInfoBridge extends AppInfoBridge {
  FakeAppInfoBridge({
    this.versionInfo = const AppVersionInfo(
      displayVersion: '1.0.0+1',
      semanticVersion: SemanticVersion(major: 1, minor: 0, patch: 0),
    ),
    this.batteryStatus = const BatteryOptimizationStatus(
      state: BatteryOptimizationState.restricted,
    ),
    this.requestIgnoreResult = const BatteryOptimizationRequestResult(
      outcome: BatteryOptimizationRequestOutcome.requested,
    ),
    this.openSettingsResult = const BatteryOptimizationRequestResult(
      outcome: BatteryOptimizationRequestOutcome.settingsOpened,
    ),
    this.openManufacturerResult = const BatteryOptimizationRequestResult(
      outcome: BatteryOptimizationRequestOutcome.settingsOpened,
    ),
    this.rootDetected = false,
    this.recommendedTimeoutMs,
  }) : super(listenForHostUpdates: false);

  final StreamController<BatteryOptimizationStatus> _batteryController =
      StreamController<BatteryOptimizationStatus>.broadcast();

  AppVersionInfo versionInfo;
  BatteryOptimizationStatus batteryStatus;
  BatteryOptimizationRequestResult requestIgnoreResult;
  BatteryOptimizationRequestResult openSettingsResult;
  BatteryOptimizationRequestResult openManufacturerResult;
  bool rootDetected;
  int? recommendedTimeoutMs;
  Future<BatteryOptimizationStatus> Function()? onGetBatteryStatus;
  Future<BatteryOptimizationRequestResult> Function()? onRequestIgnore;

  int getBatteryStatusCalls = 0;
  int requestIgnoreCalls = 0;
  int openSettingsCalls = 0;
  int openManufacturerCalls = 0;
  final List<String?> localeCalls = <String?>[];
  final List<String> themeModeCalls = <String>[];

  @override
  Stream<BatteryOptimizationStatus> get batteryOptimizationStatuses =>
      _batteryController.stream;

  void emitBatteryStatus(BatteryOptimizationStatus status) {
    batteryStatus = status;
    if (!_batteryController.isClosed) {
      _batteryController.add(status);
    }
  }

  @override
  Future<AppVersionInfo> loadInstalledVersionInfo() async => versionInfo;

  @override
  Future<BatteryOptimizationStatus> getBatteryOptimizationStatus() async {
    getBatteryStatusCalls += 1;
    if (onGetBatteryStatus != null) return onGetBatteryStatus!();
    return batteryStatus;
  }

  @override
  Future<BatteryOptimizationRequestResult>
  requestIgnoreBatteryOptimizations() async {
    requestIgnoreCalls += 1;
    if (onRequestIgnore != null) return onRequestIgnore!();
    return requestIgnoreResult;
  }

  @override
  Future<BatteryOptimizationRequestResult>
  openBatteryOptimizationSettings() async {
    openSettingsCalls += 1;
    return openSettingsResult;
  }

  @override
  Future<BatteryOptimizationRequestResult>
  openManufacturerBackgroundSettings() async {
    openManufacturerCalls += 1;
    return openManufacturerResult;
  }

  @override
  Future<bool> isRootDetected() async => rootDetected;

  @override
  Future<int?> getRecommendedTimeoutMillis(
    int originalTimeoutMs, {
    bool hasControls = false,
  }) async => recommendedTimeoutMs;

  @override
  Future<void> setAppLocale(String? languageTag) async {
    localeCalls.add(languageTag);
  }

  @override
  Future<void> setThemeMode(String mode) async {
    themeModeCalls.add(mode);
  }

  @override
  void dispose() {
    unawaited(_batteryController.close());
    super.dispose();
  }
}
