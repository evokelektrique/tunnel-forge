import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:tunnel_forge/core/platform/app_update_bridge.dart';
import 'package:tunnel_forge/core/storage/app_settings_models.dart';
import 'package:tunnel_forge/features/app_update/domain/app_update_models.dart';

/// Fetches GitHub Releases metadata, resolves SHA-256 checksums, and delegates
/// native APK download/install calls to [AppUpdateBridge].
class AppUpdateService {
  AppUpdateService({
    Future<String> Function(Uri uri)? fetcher,
    AppUpdateBridge? bridge,
    bool ownsBridge = false,
    this.owner = 'evokelektrique',
    this.repo = 'tunnel-forge',
  }) : _fetcher = fetcher ?? _fetchText,
       _bridge = bridge ?? AppUpdateBridge(),
       _ownsBridge = bridge == null || ownsBridge;

  static const int maxReleaseJsonBytes = 2 * 1024 * 1024;
  static const int maxChecksumBytes = 256 * 1024;
  static const int _maxRedirects = 5;
  static const Duration _requestTotalTimeout = Duration(seconds: 15);
  static const Set<String> _allowedAssetHosts = <String>{
    'github.com',
    'objects.githubusercontent.com',
    'release-assets.githubusercontent.com',
  };
  static const Set<String> _allowedFetchHosts = <String>{
    'api.github.com',
    'github.com',
    'objects.githubusercontent.com',
    'release-assets.githubusercontent.com',
  };
  static final RegExp _checksumLinePattern = RegExp(
    r'^([0-9a-fA-F]{64})(?:\s+\*?(.+))?$',
  );

  final Future<String> Function(Uri uri) _fetcher;
  final AppUpdateBridge _bridge;
  final bool _ownsBridge;
  final String owner;
  final String repo;

  Stream<AppUpdateDownloadEvent> get downloadEvents => _bridge.downloadEvents;

  Future<bool> isUpdaterEnabled() => _bridge.isUpdaterEnabled();

  Future<bool> consumeFreshColdLaunch() => _bridge.consumeFreshColdLaunch();

  Future<List<String>> getSupportedAbis() => _bridge.getSupportedAbis();

  Future<void> startDownload({
    required String url,
    required String fileName,
    required String expectedSha256,
    int? sizeBytes,
  }) {
    return _bridge.startDownload(
      url: url,
      fileName: fileName,
      expectedSha256: expectedSha256,
      sizeBytes: sizeBytes,
    );
  }

  Future<void> cancelDownload() => _bridge.cancelDownload();

  Future<bool> installApk(String fileName) => _bridge.installApk(fileName);

  Future<DebugSelfApkInfo?> getDebugSelfApkInfo() =>
      _bridge.getDebugSelfApkInfo();

  Future<void> startDebugSelfUpdateCopy({required String expectedSha256}) =>
      _bridge.startDebugSelfUpdateCopy(expectedSha256: expectedSha256);

  void dispose() {
    if (_ownsBridge) {
      _bridge.dispose();
    }
  }

  Future<AppReleaseInfo> fetchLatestRelease() async {
    final uri = Uri.https('api.github.com', '/repos/$owner/$repo/releases');
    final body = await _fetcher(uri);
    final Object decoded;
    try {
      decoded = jsonDecode(body);
    } on FormatException catch (error) {
      throw AppUpdateException(
        kind: AppUpdateErrorKind.response,
        userMessage: 'GitHub Releases returned malformed data.',
        details: error.message,
      );
    }
    if (decoded is! List) {
      throw const AppUpdateException(
        kind: AppUpdateErrorKind.response,
        userMessage: 'GitHub Releases returned malformed data.',
        details: 'Expected a GitHub releases list.',
      );
    }

    final releases =
        decoded
            .whereType<Map>()
            .map((entry) => _parseRelease(Map<String, dynamic>.from(entry)))
            .whereType<AppReleaseInfo>()
            .toList()
          ..sort(
            (left, right) => right.publishedAt.compareTo(left.publishedAt),
          );

    if (releases.isEmpty) {
      throw const AppUpdateException(
        kind: AppUpdateErrorKind.noReleases,
        userMessage: 'GitHub Releases returned no usable releases.',
        details: 'No valid published releases were found.',
      );
    }

    return releases.first;
  }

  Future<String?> resolveAssetSha256(
    AppReleaseInfo release,
    AppReleaseAsset asset,
  ) async {
    if (asset.sha256Digest != null) return asset.sha256Digest;

    final perFileAsset = release.sha256AssetFor(asset);
    if (perFileAsset != null) {
      final parsed = await _fetchChecksumForAsset(
        perFileAsset.downloadUrl,
        asset.name,
        allowBareHash: true,
      );
      if (parsed != null) return parsed;
    }

    final sumsAsset = release.sha256SumsAsset;
    if (sumsAsset != null) {
      return _fetchChecksumForAsset(
        sumsAsset.downloadUrl,
        asset.name,
        allowBareHash: false,
      );
    }
    return null;
  }

  Future<String?> _fetchChecksumForAsset(
    String rawUrl,
    String targetAssetName, {
    required bool allowBareHash,
  }) async {
    final uri = Uri.tryParse(rawUrl.trim());
    if (!_isAllowedAssetUri(uri)) return null;
    try {
      final body = _hasCustomFetcher
          ? await _fetcher(uri!)
          : await _fetchText(uri!, maxBytes: maxChecksumBytes);
      return parseSha256FromChecksumText(
        body,
        targetAssetName,
        allowBareHash: allowBareHash,
      );
    } catch (_) {
      return null;
    }
  }

  bool get _hasCustomFetcher => !identical(_fetcher, _fetchText);

  static String? parseSha256FromChecksumText(
    String text,
    String targetAssetName, {
    required bool allowBareHash,
  }) {
    final lines = text
        .split(RegExp(r'\r?\n'))
        .map((line) => line.trim())
        .where((line) => line.isNotEmpty);
    for (final line in lines) {
      final match = _checksumLinePattern.firstMatch(line);
      if (match == null) continue;
      final digest = match.group(1)!.toLowerCase();
      final rawFile = match.group(2)?.trim();
      if (rawFile == null || rawFile.isEmpty) {
        if (allowBareHash) return digest;
        continue;
      }
      final baseName = rawFile.split('/').last.split(r'\').last;
      if (baseName == targetAssetName) {
        return digest;
      }
    }
    return null;
  }

  static bool _isAllowedAssetUri(Uri? uri) {
    if (uri == null || !uri.hasScheme || uri.scheme.toLowerCase() != 'https') {
      return false;
    }
    if (uri.userInfo.isNotEmpty) return false;
    if (uri.hasPort && uri.port != 443) return false;
    return _allowedAssetHosts.contains(uri.host.toLowerCase());
  }

  static bool isAllowedFetchUri(Uri? uri) {
    if (uri == null || !uri.hasScheme || uri.scheme.toLowerCase() != 'https') {
      return false;
    }
    if (uri.userInfo.isNotEmpty) return false;
    if (uri.hasPort && uri.port != 443) return false;
    return _allowedFetchHosts.contains(uri.host.toLowerCase());
  }

  static Future<String> readResponseTextBounded(
    Stream<List<int>> stream, {
    required int maxBytes,
    required Duration Function() remaining,
  }) async {
    final bytes = <int>[];
    Future<void> collect() async {
      await for (final chunk in stream) {
        remaining();
        if (bytes.length + chunk.length > maxBytes) {
          throw const AppUpdateException(
            kind: AppUpdateErrorKind.response,
            userMessage: 'GitHub Releases response exceeded size limit.',
          );
        }
        bytes.addAll(chunk);
      }
    }

    await collect().timeout(remaining());
    return utf8.decode(bytes);
  }

  AppReleaseInfo? _parseRelease(Map<String, dynamic> json) {
    if (json['draft'] == true || json['prerelease'] == true) return null;

    final publishedAtValue = json['published_at'] as String?;
    final htmlUrl = json['html_url'] as String?;
    final tagName = json['tag_name'] as String?;
    if (publishedAtValue == null || htmlUrl == null || tagName == null) {
      return null;
    }

    final publishedAt = DateTime.tryParse(publishedAtValue);
    final version = SemanticVersion.tryParse(tagName);
    if (publishedAt == null || version == null) return null;

    final assets = <AppReleaseAsset>[];
    final rawAssets = json['assets'];
    if (rawAssets is List) {
      for (final rawAsset in rawAssets.whereType<Map>()) {
        final assetMap = Map<String, dynamic>.from(rawAsset);
        final name = assetMap['name']?.toString().trim() ?? '';
        final downloadUrl =
            assetMap['browser_download_url']?.toString().trim() ?? '';
        final sizeBytes = (assetMap['size'] as num?)?.toInt() ?? 0;
        final sha256Digest = AppReleaseAsset.normalizeSha256Digest(
          assetMap['digest']?.toString(),
        );
        if (name.isEmpty || downloadUrl.isEmpty) continue;
        assets.add(
          AppReleaseAsset(
            name: name,
            downloadUrl: downloadUrl,
            sizeBytes: sizeBytes,
            sha256Digest: sha256Digest,
          ),
        );
      }
    }

    return AppReleaseInfo(
      version: version,
      htmlUrl: htmlUrl,
      publishedAt: publishedAt,
      prerelease: false,
      assets: List<AppReleaseAsset>.unmodifiable(assets),
    );
  }

  static Future<String> _fetchText(
    Uri uri, {
    int maxBytes = maxReleaseJsonBytes,
  }) async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 5);
    final deadline = DateTime.now().add(_requestTotalTimeout);
    Duration remaining() {
      final left = deadline.difference(DateTime.now());
      if (left <= Duration.zero) {
        throw TimeoutException('GitHub Releases request timed out.');
      }
      return left;
    }

    try {
      var currentUri = uri;
      for (var redirects = 0; ; redirects += 1) {
        if (!isAllowedFetchUri(currentUri)) {
          throw const AppUpdateException(
            kind: AppUpdateErrorKind.response,
            userMessage: 'GitHub Releases redirected to an untrusted host.',
          );
        }
        final isApi = currentUri.host.toLowerCase() == 'api.github.com';
        final request = await client.getUrl(currentUri).timeout(remaining());
        request.followRedirects = false;
        request.headers.set(
          HttpHeaders.acceptHeader,
          isApi ? 'application/json' : 'text/plain, */*',
        );
        request.headers.set(HttpHeaders.userAgentHeader, 'TunnelForgeApp/1.0');
        if (isApi) {
          request.headers.set('X-GitHub-Api-Version', '2022-11-28');
        }
        final response = await request.close().timeout(remaining());
        final status = response.statusCode;
        if (status == HttpStatus.movedPermanently ||
            status == HttpStatus.found ||
            status == HttpStatus.movedTemporarily ||
            status == HttpStatus.seeOther ||
            status == HttpStatus.temporaryRedirect ||
            status == HttpStatus.permanentRedirect) {
          final location = response.headers.value(HttpHeaders.locationHeader);
          await response
              .listen((_) {}, onError: (_) {}, cancelOnError: true)
              .cancel();
          if (redirects >= _maxRedirects) {
            throw const AppUpdateException(
              kind: AppUpdateErrorKind.response,
              userMessage: 'GitHub Releases returned too many redirects.',
            );
          }
          if (location == null || location.trim().isEmpty) {
            throw const AppUpdateException(
              kind: AppUpdateErrorKind.response,
              userMessage: 'GitHub Releases returned an invalid redirect.',
            );
          }
          currentUri = currentUri.resolve(location.trim());
          continue;
        }
        final body = await readResponseTextBounded(
          response,
          maxBytes: maxBytes,
          remaining: remaining,
        );
        if (status < 200 || status >= 300) {
          throw AppUpdateException(
            kind: AppUpdateErrorKind.http,
            userMessage: 'GitHub Releases returned HTTP $status.',
            statusCode: status,
            details: body.isEmpty ? null : body,
          );
        }
        return body;
      }
    } on TimeoutException {
      throw const AppUpdateException(
        kind: AppUpdateErrorKind.timeout,
        userMessage: 'GitHub Releases request timed out.',
      );
    } on HandshakeException catch (error) {
      throw AppUpdateException(
        kind: AppUpdateErrorKind.tls,
        userMessage: 'Secure connection to GitHub Releases failed.',
        details: error.message,
      );
    } on SocketException catch (error) {
      throw AppUpdateException(
        kind: AppUpdateErrorKind.network,
        userMessage: 'Network error while contacting GitHub Releases.',
        details: error.message,
      );
    } on AppUpdateException {
      rethrow;
    } on FormatException catch (error) {
      throw AppUpdateException(
        kind: AppUpdateErrorKind.response,
        userMessage: 'GitHub Releases returned malformed data.',
        details: error.message,
      );
    } catch (error) {
      throw AppUpdateException(
        kind: AppUpdateErrorKind.unknown,
        userMessage: 'Unexpected error while checking GitHub Releases.',
        details: error.toString(),
      );
    } finally {
      client.close(force: true);
    }
  }
}
