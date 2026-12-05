import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:equatable/equatable.dart';

import 'package:tunnel_forge/core/network/ip_address_utils.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';
import 'package:tunnel_forge/l10n/generated/app_localizations_en.dart';

/// Per-IP-family connectivity probe outcome.
class ConnectivityFamilyResult extends Equatable {
  const ConnectivityFamilyResult({
    required this.reachable,
    this.latencyMs,
    this.statusCode,
    this.error,
    this.setupMs,
    this.totalMs,
  });

  final bool reachable;
  final int? latencyMs;
  final int? statusCode;
  final String? error;
  final int? setupMs;
  final int? totalMs;

  factory ConnectivityFamilyResult.success({
    required int latencyMs,
    required int statusCode,
    int? setupMs,
    int? totalMs,
  }) {
    return ConnectivityFamilyResult(
      reachable: true,
      latencyMs: latencyMs,
      statusCode: statusCode,
      setupMs: setupMs,
      totalMs: totalMs,
    );
  }

  factory ConnectivityFamilyResult.failure({int? statusCode, String? error}) {
    return ConnectivityFamilyResult(
      reachable: false,
      statusCode: statusCode,
      error: error,
    );
  }

  @override
  List<Object?> get props => [
    reachable,
    latencyMs,
    statusCode,
    error,
    setupMs,
    totalMs,
  ];
}

class ConnectivityPingResult {
  const ConnectivityPingResult({
    required this.reachable,
    this.latencyMs,
    this.statusCode,
    this.error,
    this.setupMs,
    this.totalMs,
    this.ipv4,
    this.ipv6,
  });

  final bool reachable;

  /// HTTP request-to-response-headers time, excluding connection setup and body.
  final int? latencyMs;
  final int? statusCode;
  final String? error;
  final int? setupMs;
  final int? totalMs;
  final ConnectivityFamilyResult? ipv4;
  final ConnectivityFamilyResult? ipv6;

  factory ConnectivityPingResult.success({
    required int latencyMs,
    required int statusCode,
    int? setupMs,
    int? totalMs,
    ConnectivityFamilyResult? ipv4,
    ConnectivityFamilyResult? ipv6,
  }) {
    return ConnectivityPingResult(
      reachable: true,
      latencyMs: latencyMs,
      statusCode: statusCode,
      setupMs: setupMs,
      totalMs: totalMs,
      ipv4: ipv4,
      ipv6: ipv6,
    );
  }

  factory ConnectivityPingResult.failure({
    int? statusCode,
    String? error,
    ConnectivityFamilyResult? ipv4,
    ConnectivityFamilyResult? ipv6,
  }) {
    return ConnectivityPingResult(
      reachable: false,
      statusCode: statusCode,
      error: error,
      ipv4: ipv4,
      ipv6: ipv6,
    );
  }
}

enum ConnectivityPingRoute { direct, localHttpProxy }

class ConnectivityPingRequest extends Equatable {
  const ConnectivityPingRequest._({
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

  const ConnectivityPingRequest.direct(
    String url, {
    TunnelIpStack tunnelIpStack = TunnelIpStack.unknown,
    bool disableIpv6 = false,
  }) : this._(
         url: url,
         timeoutMs: ConnectivityCheckSettings.defaultTimeoutMs,
         route: ConnectivityPingRoute.direct,
         tunnelIpStack: tunnelIpStack,
         disableIpv6: disableIpv6,
       );

  const ConnectivityPingRequest.directWithTimeout({
    required String url,
    required int timeoutMs,
    TunnelIpStack tunnelIpStack = TunnelIpStack.unknown,
    bool disableIpv6 = false,
  }) : this._(
         url: url,
         timeoutMs: timeoutMs,
         route: ConnectivityPingRoute.direct,
         tunnelIpStack: tunnelIpStack,
         disableIpv6: disableIpv6,
       );

  const ConnectivityPingRequest.localHttpProxy({
    required String url,
    int timeoutMs = ConnectivityCheckSettings.defaultTimeoutMs,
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

  ConnectivityPingRequest copyWith({
    int? timeoutMs,
    TunnelIpStack? tunnelIpStack,
    bool? disableIpv6,
  }) {
    return ConnectivityPingRequest._(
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

/// Registers single-shot Basic auth credentials on [client] for a local HTTP proxy 407 challenge.
void configureLocalHttpProxyAuth(
  HttpClient client, {
  required String? proxyHost,
  required int? proxyPort,
  required String? username,
  required String? password,
}) {
  final host = proxyHost?.trim();
  if (host == null ||
      host.isEmpty ||
      proxyPort == null ||
      username == null ||
      username.isEmpty ||
      password == null ||
      password.isEmpty) {
    return;
  }
  final normalizedHost = unwrapBracketedHost(host);
  var attempted = false;
  client.authenticateProxy =
      (
        String challengeHost,
        int challengePort,
        String scheme,
        String? realm,
      ) async {
        if (attempted ||
            unwrapBracketedHost(challengeHost) != normalizedHost ||
            challengePort != proxyPort ||
            scheme.toLowerCase() != 'basic') {
          return false;
        }
        attempted = true;
        client.addProxyCredentials(
          challengeHost,
          challengePort,
          realm ?? '',
          HttpClientBasicCredentials(username, password),
        );
        return true;
      };
}

abstract class ConnectivityChecker {
  Future<ConnectivityPingResult> ping(
    ConnectivityPingRequest request, {
    Future<void>? cancelSignal,
  });
}

class HttpConnectivityChecker implements ConnectivityChecker {
  HttpConnectivityChecker({
    this.timeout = const Duration(milliseconds: 5000),
    HttpClient Function()? clientFactory,
  }) : _clientFactory = clientFactory ?? HttpClient.new,
       _hasCustomClientFactory = clientFactory != null;

  final Duration timeout;
  final HttpClient Function() _clientFactory;
  final bool _hasCustomClientFactory;

  @override
  Future<ConnectivityPingResult> ping(
    ConnectivityPingRequest request, {
    Future<void>? cancelSignal,
  }) async {
    final normalizedUrl = ConnectivityCheckSettings.normalizeUrl(request.url);
    final validationError = ConnectivityCheckSettings.validateUrl(
      normalizedUrl,
      l10n: AppLocalizationsEn(),
    );
    if (validationError != null) {
      return ConnectivityPingResult.failure(error: validationError);
    }

    final uri = Uri.parse(normalizedUrl);
    final effectiveTimeout = request.timeoutMs > 0
        ? Duration(
            milliseconds: ConnectivityCheckSettings.normalizeTimeoutMs(
              request.timeoutMs,
            ),
          )
        : timeout;

    // Preserve single-client behavior for injected mock HttpClient tests and
    // legacy proxy-challenge tests with unspecified tunnel stack.
    if (_hasCustomClientFactory &&
        request.route == ConnectivityPingRoute.direct &&
        request.tunnelIpStack == TunnelIpStack.unknown &&
        !request.disableIpv6) {
      return _runSingleHttpClientPing(
        uri,
        request,
        effectiveTimeout,
        cancelSignal: cancelSignal,
      );
    }
    final cleanHost = unwrapBracketedHost(uri.host);
    if (request.route == ConnectivityPingRoute.localHttpProxy &&
        request.tunnelIpStack == TunnelIpStack.unknown &&
        !request.disableIpv6 &&
        !isIpv6Literal(cleanHost)) {
      return _runSingleHttpClientPing(
        uri,
        request,
        effectiveTimeout,
        cancelSignal: cancelSignal,
      );
    }

    final bool probeV4;
    final bool probeV6;
    final bool requireV6Only;
    if (request.disableIpv6 ||
        request.tunnelIpStack == TunnelIpStack.ipv4Only) {
      probeV4 = true;
      probeV6 = false;
      requireV6Only = false;
    } else if (request.tunnelIpStack == TunnelIpStack.ipv6Only) {
      probeV4 = false;
      probeV6 = true;
      requireV6Only = true;
    } else if (isIpv4Literal(cleanHost)) {
      probeV4 = true;
      probeV6 = false;
      requireV6Only = false;
    } else if (isIpv6Literal(cleanHost)) {
      probeV4 = false;
      probeV6 = true;
      requireV6Only = true;
    } else {
      probeV4 = true;
      probeV6 = true;
      requireV6Only = false;
    }

    Future<ConnectivityFamilyResult> probeFamily(InternetAddressType family) {
      if (request.route == ConnectivityPingRoute.localHttpProxy) {
        return _probeProxyConnectFamily(
          uri,
          request,
          family: family,
          effectiveTimeout: effectiveTimeout,
          cancelSignal: cancelSignal,
        );
      }
      return _probeDirectFamily(
        uri,
        family: family,
        effectiveTimeout: effectiveTimeout,
        cancelSignal: cancelSignal,
      );
    }

    ConnectivityFamilyResult? v4;
    ConnectivityFamilyResult? v6;
    if (probeV4 && probeV6) {
      final results = await Future.wait<ConnectivityFamilyResult>([
        probeFamily(InternetAddressType.IPv4),
        probeFamily(InternetAddressType.IPv6),
      ]);
      v4 = results[0];
      v6 = results[1];
    } else if (probeV4) {
      v4 = await probeFamily(InternetAddressType.IPv4);
    } else if (probeV6) {
      v6 = await probeFamily(InternetAddressType.IPv6);
    }

    if (requireV6Only) {
      final primary = v6!;
      if (primary.reachable && primary.latencyMs != null) {
        return ConnectivityPingResult.success(
          latencyMs: primary.latencyMs!,
          statusCode: primary.statusCode ?? 204,
          setupMs: primary.setupMs,
          totalMs: primary.totalMs,
          ipv6: primary,
        );
      }
      return ConnectivityPingResult.failure(
        statusCode: primary.statusCode,
        error: primary.error,
        ipv6: primary,
      );
    }

    final primary = v4!;
    if (primary.reachable && primary.latencyMs != null) {
      return ConnectivityPingResult.success(
        latencyMs: primary.latencyMs!,
        statusCode: primary.statusCode ?? 204,
        setupMs: primary.setupMs,
        totalMs: primary.totalMs,
        ipv4: primary,
        ipv6: v6,
      );
    }
    return ConnectivityPingResult.failure(
      statusCode: primary.statusCode,
      error: primary.error,
      ipv4: primary,
      ipv6: v6,
    );
  }

  Future<ConnectivityPingResult> _runSingleHttpClientPing(
    Uri uri,
    ConnectivityPingRequest request,
    Duration effectiveTimeout, {
    Future<void>? cancelSignal,
  }) {
    final client = _clientFactory();
    client.connectionTimeout = effectiveTimeout;
    client.findProxy = (_) => _proxyDirectiveFor(request);
    if (request.route == ConnectivityPingRoute.localHttpProxy) {
      configureLocalHttpProxyAuth(
        client,
        proxyHost: request.proxyHost,
        proxyPort: request.proxyPort,
        username: request.proxyUsername,
        password: request.proxyPassword,
      );
    }

    var clientClosed = false;
    void closeClient() {
      if (clientClosed) return;
      clientClosed = true;
      client.close(force: true);
    }

    Future<ConnectivityPingResult> runPing() async {
      final watch = Stopwatch()..start();

      try {
        final httpRequest = await client.getUrl(uri).timeout(effectiveTimeout);
        final setupMs = watch.elapsedMilliseconds;
        httpRequest.followRedirects = true;
        final response = await httpRequest.close().timeout(effectiveTimeout);
        final responseMs = watch.elapsedMilliseconds - setupMs;
        await response.drain<void>().timeout(effectiveTimeout);
        watch.stop();

        final code = response.statusCode;
        if (code >= 200 && code < 400) {
          return ConnectivityPingResult.success(
            latencyMs: responseMs,
            statusCode: code,
            setupMs: setupMs,
            totalMs: watch.elapsedMilliseconds,
          );
        }
        return ConnectivityPingResult.failure(
          statusCode: code,
          error: 'HTTP $code',
        );
      } on TimeoutException {
        return ConnectivityPingResult.failure(error: 'Timed out');
      } on SocketException catch (e) {
        return ConnectivityPingResult.failure(error: e.message);
      } on HttpException catch (e) {
        return ConnectivityPingResult.failure(error: e.message);
      } catch (e) {
        return ConnectivityPingResult.failure(error: '$e');
      } finally {
        closeClient();
      }
    }

    if (cancelSignal == null) {
      return runPing();
    }

    final cancelCompleter = Completer<ConnectivityPingResult>();
    void onCancel() {
      closeClient();
      if (!cancelCompleter.isCompleted) {
        cancelCompleter.complete(
          ConnectivityPingResult.failure(error: 'Cancelled'),
        );
      }
    }

    unawaited(
      cancelSignal.then<void>((_) => onCancel(), onError: (_) => onCancel()),
    );
    return Future.any<ConnectivityPingResult>([
      runPing(),
      cancelCompleter.future,
    ]);
  }

  Future<ConnectivityFamilyResult> _probeDirectFamily(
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
          return _openFamilyPinnedConnection(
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

    Future<ConnectivityFamilyResult> runProbe() async {
      final watch = Stopwatch()..start();
      try {
        final httpRequest = await client.getUrl(uri).timeout(effectiveTimeout);
        final setupMs = watch.elapsedMilliseconds;
        httpRequest.followRedirects = true;
        final response = await httpRequest.close().timeout(effectiveTimeout);
        final responseMs = watch.elapsedMilliseconds - setupMs;
        await response.drain<void>().timeout(effectiveTimeout);
        watch.stop();

        final code = response.statusCode;
        if (code >= 200 && code < 400) {
          return ConnectivityFamilyResult.success(
            latencyMs: responseMs,
            statusCode: code,
            setupMs: setupMs,
            totalMs: watch.elapsedMilliseconds,
          );
        }
        return ConnectivityFamilyResult.failure(
          statusCode: code,
          error: 'HTTP $code',
        );
      } on TimeoutException {
        return ConnectivityFamilyResult.failure(error: 'Timed out');
      } on SocketException catch (e) {
        return ConnectivityFamilyResult.failure(error: e.message);
      } on HttpException catch (e) {
        return ConnectivityFamilyResult.failure(error: e.message);
      } catch (e) {
        return ConnectivityFamilyResult.failure(error: '$e');
      } finally {
        closeClient();
      }
    }

    if (cancelSignal == null) {
      return runProbe();
    }

    final cancelCompleter = Completer<ConnectivityFamilyResult>();
    void onCancel() {
      closeClient();
      if (!cancelCompleter.isCompleted) {
        cancelCompleter.complete(
          ConnectivityFamilyResult.failure(error: 'Cancelled'),
        );
      }
    }

    unawaited(
      cancelSignal.then<void>((_) => onCancel(), onError: (_) => onCancel()),
    );
    return Future.any<ConnectivityFamilyResult>([
      runProbe(),
      cancelCompleter.future,
    ]);
  }

  static Future<ConnectionTask<Socket>> _openFamilyPinnedConnection(
    Uri targetUri, {
    required InternetAddressType family,
    required Duration timeout,
  }) async {
    final cleanHost = unwrapBracketedHost(targetUri.host);
    final port = targetUri.hasPort
        ? targetUri.port
        : (targetUri.scheme.toLowerCase() == 'https' ? 443 : 80);
    final literalV4 = parseIpv4Literal(cleanHost);
    final literalV6 = literalV4 == null ? parseIpv6Literal(cleanHost) : null;
    final List<InternetAddress> candidates;
    if (literalV4 != null) {
      if (family != InternetAddressType.IPv4) {
        throw const SocketException('Target is IPv4 literal');
      }
      candidates = <InternetAddress>[literalV4];
    } else if (literalV6 != null) {
      if (family != InternetAddressType.IPv6) {
        throw const SocketException('Target is IPv6 literal');
      }
      candidates = <InternetAddress>[literalV6];
    } else {
      final resolved = await InternetAddress.lookup(
        cleanHost,
        type: family,
      ).timeout(timeout);
      candidates = resolved.where((a) => a.type == family).toList();
      if (candidates.isEmpty) {
        throw SocketException('No ${family.name} addresses for $cleanHost');
      }
    }

    var cancelled = false;
    Socket? activeSocket;
    Future<Socket> dial() async {
      Object? lastError;
      final deadline = DateTime.now().add(timeout);
      for (final addr in candidates) {
        if (cancelled) throw const SocketException('Cancelled');
        final remaining = deadline.difference(DateTime.now());
        if (remaining <= Duration.zero) {
          throw TimeoutException('Timed out');
        }
        try {
          final rawSocket = await Socket.connect(
            addr,
            port,
            timeout: remaining,
          );
          if (cancelled) {
            rawSocket.destroy();
            throw const SocketException('Cancelled');
          }
          activeSocket = rawSocket;
          if (targetUri.scheme.toLowerCase() == 'https') {
            final tlsRemaining = deadline.difference(DateTime.now());
            if (tlsRemaining <= Duration.zero) {
              rawSocket.destroy();
              throw TimeoutException('Timed out');
            }
            final secure = await SecureSocket.secure(
              rawSocket,
              host: cleanHost,
            ).timeout(tlsRemaining);
            activeSocket = secure;
            return secure;
          }
          return rawSocket;
        } catch (error) {
          lastError = error;
        }
      }
      if (lastError != null) {
        Error.throwWithStackTrace(lastError, StackTrace.current);
      }
      throw SocketException('Could not connect to $cleanHost:$port');
    }

    return ConnectionTask.fromSocket(dial(), () {
      cancelled = true;
      activeSocket?.destroy();
    });
  }

  Future<ConnectivityFamilyResult> _probeProxyConnectFamily(
    Uri uri,
    ConnectivityPingRequest request, {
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
        ConnectivityFamilyResult.failure(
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

    Future<ConnectivityFamilyResult> runProbe() async {
      final watch = Stopwatch()..start();
      final deadline = DateTime.now().add(effectiveTimeout);
      Duration remaining() {
        final left = deadline.difference(DateTime.now());
        if (left <= Duration.zero) {
          throw TimeoutException('Timed out');
        }
        return left;
      }

      try {
        final cleanProxyHost = unwrapBracketedHost(proxyHost);
        final proxyIp =
            parseIpv4Literal(cleanProxyHost) ??
            parseIpv6Literal(cleanProxyHost);
        final rawSocket = await Socket.connect(
          proxyIp ?? cleanProxyHost,
          proxyPort,
          timeout: remaining(),
        );
        if (cancelled) {
          rawSocket.destroy();
          return ConnectivityFamilyResult.failure(error: 'Cancelled');
        }
        activeSocket = rawSocket;

        final isHttps = uri.scheme.toLowerCase() == 'https';
        final targetHost = unwrapBracketedHost(uri.host);
        final targetPort = uri.hasPort ? uri.port : (isHttps ? 443 : 80);
        final targetAuthority = formatHostPort(targetHost, targetPort);
        final familyHeader = family == InternetAddressType.IPv6
            ? 'ipv6'
            : 'ipv4';
        final authUsername = request.proxyUsername?.trim() ?? '';
        final authPassword = request.proxyPassword ?? '';
        final hasAuth = authUsername.isNotEmpty && authPassword.isNotEmpty;
        final authHeader = hasAuth
            ? 'Proxy-Authorization: Basic ${base64Encode(utf8.encode('$authUsername:$authPassword'))}\r\n'
            : '';

        final connectReq =
            'CONNECT $targetAuthority HTTP/1.1\r\n'
            'Host: $targetAuthority\r\n'
            'X-TF-IP-Family: $familyHeader\r\n'
            '$authHeader'
            'Proxy-Connection: keep-alive\r\n'
            '\r\n';
        rawSocket.add(utf8.encode(connectReq));
        await rawSocket.flush().timeout(remaining());

        final reader = _SocketHeaderReader(rawSocket);
        final connectStatus = await reader.readStatusCode(remaining());
        if (connectStatus < 200 || connectStatus >= 300) {
          return ConnectivityFamilyResult.failure(
            statusCode: connectStatus,
            error: 'HTTP $connectStatus',
          );
        }

        final Socket transport;
        if (isHttps) {
          reader.pause();
          final secure = await SecureSocket.secure(
            rawSocket,
            host: targetHost,
          ).timeout(remaining());
          activeSocket = secure;
          transport = secure;
        } else {
          transport = rawSocket;
        }

        final setupMs = watch.elapsedMilliseconds;
        final reqPath = uri.path.isEmpty ? '/' : uri.path;
        final reqTarget = uri.hasQuery ? '$reqPath?${uri.query}' : reqPath;
        final hostHeader = uri.hasPort
            ? targetAuthority
            : formatHostForUri(targetHost);
        final httpReq =
            'GET $reqTarget HTTP/1.1\r\n'
            'Host: $hostHeader\r\n'
            'User-Agent: TunnelForge\r\n'
            'Connection: close\r\n'
            '\r\n';
        transport.add(utf8.encode(httpReq));
        await transport.flush().timeout(remaining());

        final responseReader = isHttps
            ? _SocketHeaderReader(transport)
            : reader;
        final statusCode = await responseReader.readStatusCode(remaining());
        final responseMs = watch.elapsedMilliseconds - setupMs;
        watch.stop();
        if (statusCode >= 200 && statusCode < 400) {
          return ConnectivityFamilyResult.success(
            latencyMs: responseMs,
            statusCode: statusCode,
            setupMs: setupMs,
            totalMs: watch.elapsedMilliseconds,
          );
        }
        return ConnectivityFamilyResult.failure(
          statusCode: statusCode,
          error: 'HTTP $statusCode',
        );
      } on TimeoutException {
        return ConnectivityFamilyResult.failure(error: 'Timed out');
      } on SocketException catch (e) {
        return ConnectivityFamilyResult.failure(error: e.message);
      } on HandshakeException catch (e) {
        return ConnectivityFamilyResult.failure(error: e.message);
      } on HttpException catch (e) {
        return ConnectivityFamilyResult.failure(error: e.message);
      } catch (e) {
        return ConnectivityFamilyResult.failure(error: '$e');
      } finally {
        closeSocket();
      }
    }

    if (cancelSignal == null) {
      return runProbe();
    }

    final cancelCompleter = Completer<ConnectivityFamilyResult>();
    void onCancel() {
      closeSocket();
      if (!cancelCompleter.isCompleted) {
        cancelCompleter.complete(
          ConnectivityFamilyResult.failure(error: 'Cancelled'),
        );
      }
    }

    unawaited(
      cancelSignal.then<void>((_) => onCancel(), onError: (_) => onCancel()),
    );
    return Future.any<ConnectivityFamilyResult>([
      runProbe(),
      cancelCompleter.future,
    ]);
  }

  String _proxyDirectiveFor(ConnectivityPingRequest request) {
    return switch (request.route) {
      ConnectivityPingRoute.direct => 'DIRECT',
      ConnectivityPingRoute.localHttpProxy => () {
        final host = request.proxyHost?.trim();
        final port = request.proxyPort;
        if (host == null ||
            host.isEmpty ||
            port == null ||
            !ProxySettings.isAllowedPort(port)) {
          throw SocketException('Invalid local HTTP proxy configuration');
        }
        return 'PROXY ${formatHostPort(host, port)}';
      }(),
    };
  }
}

class _SocketHeaderReader {
  _SocketHeaderReader(Socket socket) {
    _sub = socket.listen(
      (chunk) {
        _buffer.addAll(chunk);
        _tryComplete();
      },
      onError: (Object error, StackTrace stackTrace) {
        _closed = true;
        _error = error;
        final pending = _pending;
        _pending = null;
        if (pending != null && !pending.isCompleted) {
          pending.completeError(error, stackTrace);
        }
      },
      onDone: () {
        _closed = true;
        final pending = _pending;
        _pending = null;
        if (pending != null && !pending.isCompleted) {
          pending.completeError(
            const HttpException('Connection closed before HTTP headers'),
          );
        }
      },
      cancelOnError: true,
    );
  }

  late final StreamSubscription<Uint8List> _sub;
  final List<int> _buffer = <int>[];
  Completer<String>? _pending;
  bool _closed = false;
  Object? _error;

  Future<int> readStatusCode(Duration timeout) async {
    final headerBlock = await _readHeaderBlock().timeout(timeout);
    final firstLine = headerBlock.split('\r\n').first;
    final match = RegExp(r'^HTTP/\d\.\d\s+(\d{3})').firstMatch(firstLine);
    if (match == null) {
      throw const HttpException('Malformed HTTP status line');
    }
    return int.parse(match.group(1)!);
  }

  Future<String> _readHeaderBlock() {
    final existing = _consumeHeaderBlock();
    if (existing != null) return Future<String>.value(existing);
    if (_closed) {
      return Future<String>.error(
        _error ?? const HttpException('Connection closed before HTTP headers'),
      );
    }
    if (_sub.isPaused) _sub.resume();
    final completer = Completer<String>();
    _pending = completer;
    return completer.future;
  }

  void _tryComplete() {
    final pending = _pending;
    if (pending == null || pending.isCompleted) return;
    final header = _consumeHeaderBlock();
    if (header != null) {
      if (!_sub.isPaused) _sub.pause();
      _pending = null;
      pending.complete(header);
    }
  }

  String? _consumeHeaderBlock() {
    for (var i = 0; i <= _buffer.length - 4; i++) {
      if (_buffer[i] == 13 &&
          _buffer[i + 1] == 10 &&
          _buffer[i + 2] == 13 &&
          _buffer[i + 3] == 10) {
        final headerBytes = _buffer.sublist(0, i);
        _buffer.removeRange(0, i + 4);
        return ascii.decode(headerBytes, allowInvalid: true);
      }
    }
    return null;
  }

  // Pause instead of canceling: canceling a dart:io Socket subscription shuts
  // down the receive half and breaks SecureSocket.secure handover.
  void pause() {
    if (!_sub.isPaused) _sub.pause();
  }
}
