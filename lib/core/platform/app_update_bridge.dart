import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'package:tunnel_forge/core/platform/app_update_contract.dart';
import 'package:tunnel_forge/features/app_update/domain/app_update_models.dart';

class AppUpdateBridge {
  AppUpdateBridge({MethodChannel? channel})
    : _channel = channel ?? const MethodChannel(AppUpdateContract.channel);

  /// Compile-time override for F-Droid builds (`--dart-define=TUNNEL_FORGE_DISABLE_UPDATER=true`).
  static const bool compileTimeUpdaterDisabled = bool.fromEnvironment(
    'TUNNEL_FORGE_DISABLE_UPDATER',
  );

  final MethodChannel _channel;
  bool _handlerRegistered = false;
  late final StreamController<AppUpdateDownloadEvent>
  _downloadEventsController =
      StreamController<AppUpdateDownloadEvent>.broadcast(
        onListen: _ensureHandlerRegistered,
      );

  Stream<AppUpdateDownloadEvent> get downloadEvents =>
      _downloadEventsController.stream;

  void _ensureHandlerRegistered() {
    if (_handlerRegistered) return;
    _handlerRegistered = true;
    _channel.setMethodCallHandler(_handleMethodCall);
  }

  Future<dynamic> _handleMethodCall(MethodCall call) async {
    if (call.method != AppUpdateContract.onDownloadEvent) return null;
    final raw = call.arguments;
    if (raw is! Map) return null;
    final phase = switch (raw[AppUpdateContract.argPhase]?.toString()) {
      AppUpdateContract.phaseDownloading =>
        AppUpdateDownloadEventPhase.downloading,
      AppUpdateContract.phaseVerifying => AppUpdateDownloadEventPhase.verifying,
      AppUpdateContract.phaseVerified => AppUpdateDownloadEventPhase.verified,
      AppUpdateContract.phaseCancelled => AppUpdateDownloadEventPhase.cancelled,
      _ => AppUpdateDownloadEventPhase.failed,
    };
    final bytesReceived =
        (raw[AppUpdateContract.argBytesReceived] as num?)?.toInt() ?? 0;
    final totalBytes =
        (raw[AppUpdateContract.argTotalBytes] as num?)?.toInt() ?? -1;
    final fileName = raw[AppUpdateContract.argFileName]?.toString();
    final errorCode = raw[AppUpdateContract.argErrorCode]?.toString();
    final errorMessage = raw[AppUpdateContract.argErrorMessage]?.toString();
    if (!_downloadEventsController.isClosed) {
      _downloadEventsController.add(
        AppUpdateDownloadEvent(
          phase: phase,
          bytesReceived: bytesReceived,
          totalBytes: totalBytes,
          fileName: fileName,
          errorCode: errorCode,
          errorMessage: errorMessage,
        ),
      );
    }
    return null;
  }

  Future<bool> isUpdaterEnabled() async {
    if (compileTimeUpdaterDisabled) return false;
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) {
      return false;
    }
    try {
      final result = await _channel.invokeMethod<bool>(
        AppUpdateContract.isUpdaterEnabled,
      );
      return result ?? false;
    } on MissingPluginException {
      return true;
    } on PlatformException {
      return false;
    }
  }

  Future<bool> consumeFreshColdLaunch() async {
    if (compileTimeUpdaterDisabled) return false;
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) {
      return false;
    }
    try {
      final result = await _channel.invokeMethod<bool>(
        AppUpdateContract.consumeFreshColdLaunch,
      );
      return result == true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  Future<List<String>> getSupportedAbis() async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) {
      return const <String>[];
    }
    try {
      final result = await _channel.invokeListMethod<String>(
        AppUpdateContract.getSupportedAbis,
      );
      return result ?? const <String>[];
    } on MissingPluginException {
      return const <String>['arm64-v8a'];
    } on PlatformException {
      return const <String>[];
    }
  }

  Future<void> startDownload({
    required String url,
    required String fileName,
    required String expectedSha256,
    int? sizeBytes,
  }) async {
    await _channel
        .invokeMethod<void>(AppUpdateContract.startDownload, <String, Object?>{
          AppUpdateContract.argUrl: url,
          AppUpdateContract.argFileName: fileName,
          AppUpdateContract.argExpectedSha256: expectedSha256,
          AppUpdateContract.argSizeBytes: sizeBytes,
        });
  }

  Future<void> cancelDownload() async {
    try {
      await _channel.invokeMethod<void>(AppUpdateContract.cancelDownload);
    } on MissingPluginException {
      // Ignored in tests without platform host.
    }
  }

  Future<bool> installApk(String fileName) async {
    final installed = await _channel.invokeMethod<bool>(
      AppUpdateContract.installApk,
      fileName,
    );
    return installed == true;
  }

  Future<DebugSelfApkInfo?> getDebugSelfApkInfo() async {
    if (!kDebugMode) return null;
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) {
      return null;
    }
    final raw = await _channel.invokeMapMethod<String, Object?>(
      AppUpdateContract.getDebugSelfApkInfo,
    );
    if (raw == null) return null;
    final fileName = raw[AppUpdateContract.argFileName]?.toString();
    final sizeBytes = (raw[AppUpdateContract.argSizeBytes] as num?)?.toInt();
    final sha256 = raw[AppUpdateContract.argSha256]?.toString();
    if (fileName == null ||
        fileName.isEmpty ||
        sizeBytes == null ||
        sizeBytes <= 0 ||
        sha256 == null ||
        sha256.isEmpty) {
      return null;
    }
    return DebugSelfApkInfo(
      fileName: fileName,
      sizeBytes: sizeBytes,
      sha256: sha256,
    );
  }

  Future<void> startDebugSelfUpdateCopy({
    required String expectedSha256,
  }) async {
    if (!kDebugMode) return;
    await _channel.invokeMethod<void>(
      AppUpdateContract.startDebugSelfUpdateCopy,
      <String, Object?>{AppUpdateContract.argExpectedSha256: expectedSha256},
    );
  }

  void dispose() {
    if (_handlerRegistered) {
      _handlerRegistered = false;
      _channel.setMethodCallHandler(null);
    }
    if (!_downloadEventsController.isClosed) {
      unawaited(_downloadEventsController.close());
    }
  }
}
