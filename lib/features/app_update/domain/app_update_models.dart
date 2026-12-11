import 'package:equatable/equatable.dart';

import 'package:tunnel_forge/core/storage/app_settings_models.dart';

enum AppUpdateStatus {
  idle,
  loading,
  upToDate,
  updateAvailable,
  aheadOfRelease,
  comparisonUnavailable,
  error,
}

enum AppUpdateErrorKind {
  http,
  timeout,
  network,
  tls,
  response,
  noReleases,
  noCompatibleApk,
  sha256Unavailable,
  unknown,
}

class AppUpdateException with Equatable implements Exception {
  const AppUpdateException({
    required this.kind,
    required this.userMessage,
    this.statusCode,
    this.details,
  });

  final AppUpdateErrorKind kind;
  final String userMessage;
  final int? statusCode;
  final String? details;

  @override
  List<Object?> get props => [kind, userMessage, statusCode, details];
}

class AppReleaseAsset extends Equatable {
  const AppReleaseAsset({
    required this.name,
    required this.downloadUrl,
    required this.sizeBytes,
    this.sha256Digest,
  });

  final String name;
  final String downloadUrl;
  final int sizeBytes;
  final String? sha256Digest;

  static final RegExp _sha256Pattern = RegExp(r'^[0-9a-fA-F]{64}$');

  static String? normalizeSha256Digest(String? raw) {
    if (raw == null) return null;
    var value = raw.trim();
    if (value.toLowerCase().startsWith('sha256:')) {
      value = value.substring('sha256:'.length).trim();
    }
    if (!_sha256Pattern.hasMatch(value)) return null;
    return value.toLowerCase();
  }

  @override
  List<Object?> get props => [name, downloadUrl, sizeBytes, sha256Digest];
}

class AppReleaseInfo extends Equatable {
  const AppReleaseInfo({
    required this.version,
    required this.htmlUrl,
    required this.publishedAt,
    required this.prerelease,
    this.assets = const <AppReleaseAsset>[],
  });

  final SemanticVersion version;
  final String htmlUrl;
  final DateTime publishedAt;
  final bool prerelease;
  final List<AppReleaseAsset> assets;

  String get versionLabel => version.toString();

  AppReleaseAsset? selectApkAsset(List<String> supportedAbis) {
    final apks = assets
        .where((asset) => asset.name.toLowerCase().endsWith('.apk'))
        .toList(growable: false);
    if (apks.isEmpty) return null;

    for (final rawAbi in supportedAbis) {
      final abi = rawAbi.trim().toLowerCase();
      if (abi.isEmpty) continue;
      for (final asset in apks) {
        final lowerName = asset.name.toLowerCase();
        if (lowerName.endsWith('-$abi.apk') || lowerName.contains('-$abi-')) {
          return asset;
        }
      }
    }

    for (final asset in apks) {
      final lowerName = asset.name.toLowerCase();
      if (lowerName.endsWith('-universal.apk') ||
          lowerName.contains('-universal-')) {
        return asset;
      }
    }

    return null;
  }

  AppReleaseAsset? sha256AssetFor(AppReleaseAsset apkAsset) {
    final expectedName = '${apkAsset.name}.sha256'.toLowerCase();
    for (final asset in assets) {
      if (asset.name.toLowerCase() == expectedName) {
        return asset;
      }
    }
    return null;
  }

  AppReleaseAsset? get sha256SumsAsset {
    for (final asset in assets) {
      if (asset.name.toUpperCase() == 'SHA256SUMS') {
        return asset;
      }
    }
    return null;
  }

  @override
  List<Object?> get props => [
    version,
    htmlUrl,
    publishedAt,
    prerelease,
    assets,
  ];
}

enum AppUpdateDialogPhase {
  idle,
  ready,
  downloading,
  verifying,
  readyToInstall,
  failed,
}

enum AppUpdateDownloadEventPhase {
  downloading,
  verifying,
  verified,
  failed,
  cancelled,
}

class AppUpdateDownloadEvent extends Equatable {
  const AppUpdateDownloadEvent({
    required this.phase,
    this.bytesReceived = 0,
    this.totalBytes = -1,
    this.fileName,
    this.errorCode,
    this.errorMessage,
  });

  final AppUpdateDownloadEventPhase phase;
  final int bytesReceived;
  final int totalBytes;
  final String? fileName;
  final String? errorCode;
  final String? errorMessage;

  @override
  List<Object?> get props => [
    phase,
    bytesReceived,
    totalBytes,
    fileName,
    errorCode,
    errorMessage,
  ];
}

class DebugSelfApkInfo extends Equatable {
  const DebugSelfApkInfo({
    required this.fileName,
    required this.sizeBytes,
    required this.sha256,
  });

  final String fileName;
  final int sizeBytes;
  final String sha256;

  @override
  List<Object?> get props => [fileName, sizeBytes, sha256];
}

class AppUpdateDownloadState extends Equatable {
  const AppUpdateDownloadState({
    this.phase = AppUpdateDialogPhase.idle,
    this.releaseVersion,
    this.assetName,
    this.downloadUrl,
    this.expectedSha256,
    this.totalBytes = 0,
    this.bytesReceived = 0,
    this.downloadedFileName,
    this.isDebugTest = false,
    this.errorCode,
    this.errorMessage,
  });

  final AppUpdateDialogPhase phase;
  final String? releaseVersion;
  final String? assetName;
  final String? downloadUrl;
  final String? expectedSha256;
  final int totalBytes;
  final int bytesReceived;
  final String? downloadedFileName;
  final bool isDebugTest;
  final String? errorCode;
  final String? errorMessage;

  double? get progress {
    if (totalBytes <= 0) return null;
    return (bytesReceived / totalBytes).clamp(0.0, 1.0);
  }

  AppUpdateDownloadState copyWith({
    AppUpdateDialogPhase? phase,
    String? releaseVersion,
    String? assetName,
    String? downloadUrl,
    String? expectedSha256,
    int? totalBytes,
    int? bytesReceived,
    String? downloadedFileName,
    bool? isDebugTest,
    String? errorCode,
    String? errorMessage,
    bool clearError = false,
  }) {
    return AppUpdateDownloadState(
      phase: phase ?? this.phase,
      releaseVersion: releaseVersion ?? this.releaseVersion,
      assetName: assetName ?? this.assetName,
      downloadUrl: downloadUrl ?? this.downloadUrl,
      expectedSha256: expectedSha256 ?? this.expectedSha256,
      totalBytes: totalBytes ?? this.totalBytes,
      bytesReceived: bytesReceived ?? this.bytesReceived,
      downloadedFileName: downloadedFileName ?? this.downloadedFileName,
      isDebugTest: isDebugTest ?? this.isDebugTest,
      errorCode: clearError ? null : (errorCode ?? this.errorCode),
      errorMessage: clearError ? null : (errorMessage ?? this.errorMessage),
    );
  }

  @override
  List<Object?> get props => [
    phase,
    releaseVersion,
    assetName,
    downloadUrl,
    expectedSha256,
    totalBytes,
    bytesReceived,
    downloadedFileName,
    isDebugTest,
    errorCode,
    errorMessage,
  ];
}
