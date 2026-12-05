/// Host/channel contract for in-app release download, verification, and APK install.
abstract final class AppUpdateContract {
  static const String channel =
      'io.github.evokelektrique.tunnelforge/appUpdate';

  static const String isUpdaterEnabled = 'isUpdaterEnabled';
  static const String consumeFreshColdLaunch = 'consumeFreshColdLaunch';
  static const String getSupportedAbis = 'getSupportedAbis';
  static const String startDownload = 'startDownload';
  static const String cancelDownload = 'cancelDownload';
  static const String installApk = 'installApk';
  static const String getDebugSelfApkInfo = 'getDebugSelfApkInfo';
  static const String startDebugSelfUpdateCopy = 'startDebugSelfUpdateCopy';

  static const String onDownloadEvent = 'onDownloadEvent';

  static const String argUrl = 'url';
  static const String argFileName = 'fileName';
  static const String argExpectedSha256 = 'expectedSha256';
  static const String argSizeBytes = 'sizeBytes';
  static const String argPhase = 'phase';
  static const String argBytesReceived = 'bytesReceived';
  static const String argTotalBytes = 'totalBytes';
  static const String argErrorCode = 'errorCode';
  static const String argErrorMessage = 'errorMessage';
  static const String argSha256 = 'sha256';

  static const String phaseDownloading = 'downloading';
  static const String phaseVerifying = 'verifying';
  static const String phaseVerified = 'verified';
  static const String phaseFailed = 'failed';
  static const String phaseCancelled = 'cancelled';
}
