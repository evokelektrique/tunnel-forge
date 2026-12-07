import 'dart:async';

import 'package:tunnel_forge/core/platform/app_update_bridge.dart';
import 'package:tunnel_forge/features/app_update/data/app_update_service.dart';
import 'package:tunnel_forge/features/app_update/domain/app_update_models.dart';

class FakeAppUpdateService extends AppUpdateService {
  FakeAppUpdateService({
    this.updaterEnabled = true,
    this.freshColdLaunch = false,
    this.supportedAbis = const <String>['arm64-v8a'],
    this.latestRelease,
    this.latestReleaseError,
    this.sha256Result,
    this.sha256Error,
    this.installResult = true,
    this.debugSelfApkInfo,
    this.onFetchLatestRelease,
    this.onStartDownload,
  }) : super(bridge: AppUpdateBridge());

  final StreamController<AppUpdateDownloadEvent> _downloadEvents =
      StreamController<AppUpdateDownloadEvent>.broadcast();

  bool updaterEnabled;
  bool freshColdLaunch;
  List<String> supportedAbis;
  AppReleaseInfo? latestRelease;
  Object? latestReleaseError;
  String? sha256Result;
  Object? sha256Error;
  bool installResult;
  DebugSelfApkInfo? debugSelfApkInfo;
  Future<AppReleaseInfo> Function()? onFetchLatestRelease;
  Future<void> Function({
    required String url,
    required String fileName,
    required String expectedSha256,
    int? sizeBytes,
  })?
  onStartDownload;

  int fetchLatestReleaseCalls = 0;
  int cancelDownloadCalls = 0;
  int installCalls = 0;
  final List<String> installedFiles = <String>[];
  final List<({String url, String fileName, String sha256, int? sizeBytes})>
  downloadCalls =
      <({String url, String fileName, String sha256, int? sizeBytes})>[];
  final List<String> debugSelfCopySha256Calls = <String>[];

  @override
  Stream<AppUpdateDownloadEvent> get downloadEvents => _downloadEvents.stream;

  void emitDownloadEvent(AppUpdateDownloadEvent event) {
    if (!_downloadEvents.isClosed) _downloadEvents.add(event);
  }

  @override
  Future<bool> isUpdaterEnabled() async => updaterEnabled;

  @override
  Future<bool> consumeFreshColdLaunch() async {
    final result = freshColdLaunch;
    freshColdLaunch = false;
    return result;
  }

  @override
  Future<List<String>> getSupportedAbis() async => supportedAbis;

  @override
  Future<AppReleaseInfo> fetchLatestRelease() async {
    fetchLatestReleaseCalls += 1;
    if (onFetchLatestRelease != null) return onFetchLatestRelease!();
    if (latestReleaseError != null) throw latestReleaseError!;
    if (latestRelease != null) return latestRelease!;
    throw const AppUpdateException(
      kind: AppUpdateErrorKind.noReleases,
      userMessage: 'No releases found.',
    );
  }

  @override
  Future<String?> resolveAssetSha256(
    AppReleaseInfo release,
    AppReleaseAsset asset,
  ) async {
    if (sha256Error != null) throw sha256Error!;
    return sha256Result ?? asset.sha256Digest;
  }

  @override
  Future<void> startDownload({
    required String url,
    required String fileName,
    required String expectedSha256,
    int? sizeBytes,
  }) async {
    downloadCalls.add((
      url: url,
      fileName: fileName,
      sha256: expectedSha256,
      sizeBytes: sizeBytes,
    ));
    if (onStartDownload != null) {
      await onStartDownload!(
        url: url,
        fileName: fileName,
        expectedSha256: expectedSha256,
        sizeBytes: sizeBytes,
      );
    }
  }

  @override
  Future<void> cancelDownload() async {
    cancelDownloadCalls += 1;
  }

  @override
  Future<bool> installApk(String fileName) async {
    installCalls += 1;
    installedFiles.add(fileName);
    return installResult;
  }

  @override
  Future<DebugSelfApkInfo?> getDebugSelfApkInfo() async => debugSelfApkInfo;

  @override
  Future<void> startDebugSelfUpdateCopy({
    required String expectedSha256,
  }) async {
    debugSelfCopySha256Calls.add(expectedSha256);
  }

  @override
  void dispose() {
    unawaited(_downloadEvents.close());
    super.dispose();
  }
}
