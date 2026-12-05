import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:equatable/equatable.dart';

import 'package:tunnel_forge/core/network/connectivity_checker.dart';
import 'package:tunnel_forge/core/network/ip_address_utils.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';
import 'package:tunnel_forge/l10n/generated/app_localizations_en.dart';

const int _kMaxIpCheckBodyBytes = 8192;
const int _kMaxIpCheckRedirects = 3;

/// Parses a plain-text, JSON `{"ip": ...}`, or `ip=...` trace response and
/// enforces that the returned literal strictly matches [expectedFamily].
String? parseIpCheckResponseBody(
  String body, {
  required InternetAddressType expectedFamily,
}) {
  if (body.length > _kMaxIpCheckBodyBytes) return null;
  final trimmed = body.trim();
  if (trimmed.isEmpty) return null;

  final direct = _canonicalFamilyIp(trimmed, expectedFamily);
  if (direct != null) return direct;

  if (trimmed.startsWith('{')) {
    try {
      final decoded = jsonDecode(trimmed);
      if (decoded is Map && decoded['ip'] is String) {
        return _canonicalFamilyIp(decoded['ip'] as String, expectedFamily);
      }
    } catch (_) {
      return null;
    }
    return null;
  }

  for (final rawLine in trimmed.split(RegExp(r'\r?\n'))) {
    final line = rawLine.trim();
    if (line.isEmpty) continue;
    final eq = line.indexOf('=');
    if (eq <= 0) continue;
    final key = line.substring(0, eq).trim().toLowerCase();
    if (key != 'ip') continue;
    final value = line.substring(eq + 1).trim();
    final parsed = _canonicalFamilyIp(value, expectedFamily);
    if (parsed != null) return parsed;
  }
  return null;
}

String? _canonicalFamilyIp(String raw, InternetAddressType expectedFamily) {
  return switch (expectedFamily) {
    InternetAddressType.IPv4 => parseIpv4Literal(raw)?.address,
    InternetAddressType.IPv6 => normalizeIpv6Literal(raw),
    _ => null,
  };
}

class IpCheckFamilyResult extends Equatable {
  const IpCheckFamilyResult({
    required this.ok,
    this.ip,
    this.statusCode,
    this.error,
  });

  final bool ok;
  final String? ip;
  final int? statusCode;
  final String? error;

  factory IpCheckFamilyResult.success({required String ip, int? statusCode}) {
    return IpCheckFamilyResult(ok: true, ip: ip, statusCode: statusCode);
  }

  factory IpCheckFamilyResult.failure({int? statusCode, String? error}) {
    return IpCheckFamilyResult(ok: false, statusCode: statusCode, error: error);
  }

  @override
  List<Object?> get props => [ok, ip, statusCode, error];
}

class IpCheckResult extends Equatable {
  const IpCheckResult({this.ipv4, this.ipv6, this.error});

  final IpCheckFamilyResult? ipv4;
  final IpCheckFamilyResult? ipv6;
  final String? error;

  bool get hasAnyIp => (ipv4?.ok ?? false) || (ipv6?.ok ?? false);

  @override
  List<Object?> get props => [ipv4, ipv6, error];
}

class IpCheckRequest extends Equatable {
  const IpCheckRequest._({
    required this.url,
    required this.timeoutMs,
    required this.route,
    this.proxyHost,
    this.proxyPort,
    this.proxyUsername,
    this.proxyPassword,
    this.tunnelIpStack = TunnelIpStack.unknown,
    this.disableIpv6 = false,
  });

  const IpCheckRequest.direct({
    required String url,
    int timeoutMs = IpCheckSettings.defaultTimeoutMs,
    TunnelIpStack tunnelIpStack = TunnelIpStack.unknown,
    bool disableIpv6 = false,
  }) : this._(
         url: url,
         timeoutMs: timeoutMs,
         route: ConnectivityPingRoute.direct,
         tunnelIpStack: tunnelIpStack,
         disableIpv6: disableIpv6,
       );

  const IpCheckRequest.localHttpProxy({
    required String url,
    int timeoutMs = IpCheckSettings.defaultTimeoutMs,
    String proxyHost = _defaultProxyHost,
    required int proxyPort,
    String? proxyUsername,
    String? proxyPassword,
    TunnelIpStack tunnelIpStack = TunnelIpStack.unknown,
    bool disableIpv6 = false,
  }) : this._(
         url: url,
         timeoutMs: timeoutMs,
         route: ConnectivityPingRoute.localHttpProxy,
         proxyHost: proxyHost,
         proxyPort: proxyPort,
         proxyUsername: proxyUsername,
         proxyPassword: proxyPassword,
         tunnelIpStack: tunnelIpStack,
         disableIpv6: disableIpv6,
       );

  static const String _defaultProxyHost = '127.0.0.1';

  final String url;
  final int timeoutMs;
  final ConnectivityPingRoute route;
  final String? proxyHost;
  final int? proxyPort;
  final String? proxyUsername;
  final String? proxyPassword;
  final TunnelIpStack tunnelIpStack;
  final bool disableIpv6;

  IpCheckRequest copyWith({
    int? timeoutMs,
    TunnelIpStack? tunnelIpStack,
    bool? disableIpv6,
  }) {
    return IpCheckRequest._(
      url: url,
      timeoutMs: timeoutMs ?? this.timeoutMs,
      route: route,
      proxyHost: proxyHost,
      proxyPort: proxyPort,
      proxyUsername: proxyUsername,
      proxyPassword: proxyPassword,
      tunnelIpStack: tunnelIpStack ?? this.tunnelIpStack,
      disableIpv6: disableIpv6 ?? this.disableIpv6,
    );
  }

  @override
  List<Object?> get props => [
    url,
    timeoutMs,
    route,
    proxyHost,
    proxyPort,
    proxyUsername,
    proxyPassword,
    tunnelIpStack,
    disableIpv6,
  ];
}

abstract class IpChecker {
  Future<IpCheckResult> check(
    IpCheckRequest request, {
    Future<void>? cancelSignal,
  });
}

class HttpIpChecker implements IpChecker {
  HttpIpChecker({
    this.timeout = const Duration(
      milliseconds: IpCheckSettings.defaultTimeoutMs,
    ),
    HttpClient Function()? clientFactory,
  }) : _clientFactory = clientFactory ?? HttpClient.new;

  final Duration timeout;
  final HttpClient Function() _clientFactory;

  @override
  Future<IpCheckResult> check(
    IpCheckRequest request, {
    Future<void>? cancelSignal,
  }) async {
    final normalizedUrl = IpCheckSettings.normalizeUrl(request.url);
    final validationError = IpCheckSettings.validateUrl(
      normalizedUrl,
      l10n: AppLocalizationsEn(),
    );
    if (validationError != null) {
      return IpCheckResult(error: validationError);
    }

    final uri = Uri.parse(normalizedUrl);
    final effectiveTimeout = request.timeoutMs > 0
        ? Duration(
            milliseconds: IpCheckSettings.normalizeTimeoutMs(request.timeoutMs),
          )
        : timeout;

    final cleanHost = unwrapBracketedHost(uri.host);
    final (:probeV4, :probeV6, requireV6Only: _) = resolveProbeFamilies(
      cleanHost,
      tunnelIpStack: request.tunnelIpStack,
      disableIpv6: request.disableIpv6,
    );

    Future<IpCheckFamilyResult> probeFamily(InternetAddressType family) {
      if (request.route == ConnectivityPingRoute.localHttpProxy) {
        return _fetchProxyFamily(
          uri,
          request,
          family: family,
          effectiveTimeout: effectiveTimeout,
          cancelSignal: cancelSignal,
        );
      }
      return _fetchDirectFamily(
        uri,
        family: family,
        effectiveTimeout: effectiveTimeout,
        cancelSignal: cancelSignal,
      );
    }

    if (probeV4 && probeV6) {
      final results = await Future.wait<IpCheckFamilyResult>([
        probeFamily(InternetAddressType.IPv4),
        probeFamily(InternetAddressType.IPv6),
      ]);
      return IpCheckResult(ipv4: results[0], ipv6: results[1]);
    }
    if (probeV4) {
      return IpCheckResult(ipv4: await probeFamily(InternetAddressType.IPv4));
    }
    if (probeV6) {
      return IpCheckResult(ipv6: await probeFamily(InternetAddressType.IPv6));
    }
    return const IpCheckResult(error: 'No IP family selected');
  }

  Future<IpCheckFamilyResult> _fetchDirectFamily(
    Uri uri, {
    required InternetAddressType family,
    required Duration effectiveTimeout,
    Future<void>? cancelSignal,
  }) {
    final client = _clientFactory();
    client.connectionTimeout = effectiveTimeout;
    client.findProxy = (_) => 'DIRECT';
    client.connectionFactory =
        (Uri targetUri, String? proxyHost, int? proxyPort) {
          return openFamilyPinnedConnection(
            targetUri,
            family: family,
            timeout: effectiveTimeout,
          );
        };

    var clientClosed = false;
    void closeClient() {
      if (clientClosed) return;
      clientClosed = true;
      client.close(force: true);
    }

    Future<IpCheckFamilyResult> runProbe() async {
      final deadline = DateTime.now().add(effectiveTimeout);
      Duration remaining() {
        final left = deadline.difference(DateTime.now());
        if (left <= Duration.zero) {
          throw TimeoutException('Timed out');
        }
        return left;
      }

      try {
        final httpRequest = await client.getUrl(uri).timeout(remaining());
        httpRequest.followRedirects = true;
        httpRequest.maxRedirects = _kMaxIpCheckRedirects;
        httpRequest.headers.set(HttpHeaders.userAgentHeader, 'TunnelForge');
        final response = await httpRequest.close().timeout(remaining());
        final code = response.statusCode;
        if (code < 200 || code >= 300) {
          await response.drain<void>().timeout(remaining());
          return IpCheckFamilyResult.failure(
            statusCode: code,
            error: 'HTTP $code',
          );
        }

        final bodyBytes = <int>[];
        await for (final chunk in response.timeout(remaining())) {
          bodyBytes.addAll(chunk);
          if (bodyBytes.length > _kMaxIpCheckBodyBytes) {
            return IpCheckFamilyResult.failure(
              statusCode: code,
              error: 'Response body too large',
            );
          }
        }
        final bodyText = utf8.decode(bodyBytes, allowMalformed: true);
        final parsedIp = parseIpCheckResponseBody(
          bodyText,
          expectedFamily: family,
        );
        if (parsedIp == null) {
          return IpCheckFamilyResult.failure(
            statusCode: code,
            error: 'Invalid IP response',
          );
        }
        return IpCheckFamilyResult.success(ip: parsedIp, statusCode: code);
      } on TimeoutException {
        return IpCheckFamilyResult.failure(error: 'Timed out');
      } on SocketException catch (e) {
        return IpCheckFamilyResult.failure(error: e.message);
      } on HandshakeException catch (e) {
        return IpCheckFamilyResult.failure(error: e.message);
      } on HttpException catch (e) {
        return IpCheckFamilyResult.failure(error: e.message);
      } catch (e) {
        return IpCheckFamilyResult.failure(error: '$e');
      } finally {
        closeClient();
      }
    }

    if (cancelSignal == null) {
      return runProbe();
    }

    final cancelCompleter = Completer<IpCheckFamilyResult>();
    void onCancel() {
      closeClient();
      if (!cancelCompleter.isCompleted) {
        cancelCompleter.complete(
          IpCheckFamilyResult.failure(error: 'Cancelled'),
        );
      }
    }

    unawaited(
      cancelSignal.then<void>((_) => onCancel(), onError: (_) => onCancel()),
    );
    return Future.any<IpCheckFamilyResult>([
      runProbe(),
      cancelCompleter.future,
    ]);
  }

  Future<IpCheckFamilyResult> _fetchProxyFamily(
    Uri uri,
    IpCheckRequest request, {
    required InternetAddressType family,
    required Duration effectiveTimeout,
    Future<void>? cancelSignal,
  }) {
    final proxyHost = request.proxyHost?.trim() ?? '';
    final proxyPort = request.proxyPort;
    if (proxyHost.isEmpty ||
        proxyPort == null ||
        !ProxySettings.isAllowedPort(proxyPort)) {
      return Future.value(
        IpCheckFamilyResult.failure(
          error: 'Invalid local HTTP proxy configuration',
        ),
      );
    }

    Socket? activeSocket;
    var cancelled = false;
    void closeSocket() {
      cancelled = true;
      try {
        activeSocket?.destroy();
      } catch (_) {}
      activeSocket = null;
    }

    Future<IpCheckFamilyResult> runProbe() async {
      final watch = Stopwatch()..start();
      final deadline = DateTime.now().add(effectiveTimeout);
      Duration remaining() {
        final left = deadline.difference(DateTime.now());
        if (left <= Duration.zero) {
          throw TimeoutException('Timed out');
        }
        return left;
      }

      var currentUri = uri;
      try {
        for (var hop = 0; hop <= _kMaxIpCheckRedirects; hop++) {
          final (
            :transport,
            :reader,
            setupMs: _,
          ) = await openProxyConnectTransport(
            currentUri,
            proxyHost: proxyHost,
            proxyPort: proxyPort,
            proxyUsername: request.proxyUsername,
            proxyPassword: request.proxyPassword,
            family: family,
            remaining: remaining,
            isCancelled: () => cancelled,
            onSocketOpened: (s) => activeSocket = s,
            watch: watch,
          );

          final isHttps = currentUri.scheme.toLowerCase() == 'https';
          final targetHost = unwrapBracketedHost(currentUri.host);
          final targetPort = currentUri.hasPort
              ? currentUri.port
              : (isHttps ? 443 : 80);
          final targetAuthority = formatHostPort(targetHost, targetPort);
          final reqPath = currentUri.path.isEmpty ? '/' : currentUri.path;
          final reqTarget = currentUri.hasQuery
              ? '$reqPath?${currentUri.query}'
              : reqPath;
          final hostHeader = currentUri.hasPort
              ? targetAuthority
              : formatHostForUri(targetHost);
          final httpReq =
              'GET $reqTarget HTTP/1.1\r\n'
              'Host: $hostHeader\r\n'
              'User-Agent: TunnelForge\r\n'
              'Accept-Encoding: identity\r\n'
              'Connection: close\r\n'
              '\r\n';
          transport.add(utf8.encode(httpReq));
          await transport.flush().timeout(remaining());

          final responseReader = reader ?? SocketHeaderReader(transport);
          final (:statusCode, :headers) = await responseReader.readHttpHeaders(
            remaining(),
          );

          if (statusCode >= 300 &&
              statusCode < 400 &&
              headers.containsKey('location') &&
              hop < _kMaxIpCheckRedirects) {
            final nextUri = currentUri.resolve(headers['location']!);
            final validationError = IpCheckSettings.validateUrl(
              nextUri.toString(),
              l10n: AppLocalizationsEn(),
            );
            if (validationError != null) {
              return IpCheckFamilyResult.failure(
                statusCode: statusCode,
                error: validationError,
              );
            }
            activeSocket?.destroy();
            activeSocket = null;
            currentUri = nextUri;
            continue;
          }

          if (statusCode < 200 || statusCode >= 300) {
            return IpCheckFamilyResult.failure(
              statusCode: statusCode,
              error: 'HTTP $statusCode',
            );
          }

          final transferEncoding =
              headers['transfer-encoding']?.toLowerCase() ?? '';
          final isChunked = transferEncoding.contains('chunked');
          final contentLength = isChunked
              ? null
              : int.tryParse(headers['content-length'] ?? '');
          final bodyBytes = await responseReader.readBodyBytes(
            remaining,
            contentLength: contentLength,
            chunked: isChunked,
            maxBytes: _kMaxIpCheckBodyBytes,
          );
          final bodyText = utf8.decode(bodyBytes, allowMalformed: true);
          final parsedIp = parseIpCheckResponseBody(
            bodyText,
            expectedFamily: family,
          );
          if (parsedIp == null) {
            return IpCheckFamilyResult.failure(
              statusCode: statusCode,
              error: 'Invalid IP response',
            );
          }
          return IpCheckFamilyResult.success(
            ip: parsedIp,
            statusCode: statusCode,
          );
        }
        return IpCheckFamilyResult.failure(error: 'Too many redirects');
      } on ProxyConnectHttpException catch (e) {
        return IpCheckFamilyResult.failure(
          statusCode: e.statusCode,
          error: 'HTTP ${e.statusCode}',
        );
      } on TimeoutException {
        return IpCheckFamilyResult.failure(error: 'Timed out');
      } on SocketException catch (e) {
        return IpCheckFamilyResult.failure(error: e.message);
      } on HandshakeException catch (e) {
        return IpCheckFamilyResult.failure(error: e.message);
      } on HttpException catch (e) {
        return IpCheckFamilyResult.failure(error: e.message);
      } catch (e) {
        return IpCheckFamilyResult.failure(error: '$e');
      } finally {
        closeSocket();
      }
    }

    if (cancelSignal == null) {
      return runProbe();
    }

    final cancelCompleter = Completer<IpCheckFamilyResult>();
    void onCancel() {
      closeSocket();
      if (!cancelCompleter.isCompleted) {
        cancelCompleter.complete(
          IpCheckFamilyResult.failure(error: 'Cancelled'),
        );
      }
    }

    unawaited(
      cancelSignal.then<void>((_) => onCancel(), onError: (_) => onCancel()),
    );
    return Future.any<IpCheckFamilyResult>([
      runProbe(),
      cancelCompleter.future,
    ]);
  }
}
