import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tunnel_forge/core/network/ip_address_utils.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_bridge.dart';
import 'package:tunnel_forge/features/subscriptions/domain/subscription_models.dart';

/// Fetches plaintext subscription bodies over HTTP(S), routing through local proxy when needed.
abstract class SubscriptionHttpClient {
  Future<String> fetchBody(Uri uri, {required SubscriptionFetchRoute route});
}

class DartSubscriptionHttpClient implements SubscriptionHttpClient {
  DartSubscriptionHttpClient({
    this.connectTimeout = const Duration(seconds: 15),
    this.readTimeout = const Duration(seconds: 20),
    this.maxResponseBytes = defaultMaxResponseBytes,
    this.maxRedirects = defaultMaxRedirects,
    this.allowLoopback = false,
    HttpClient Function()? clientFactory,
    SecurityContext? securityContext,
    Future<List<InternetAddress>> Function(String host)? hostLookup,
  }) : _clientFactory = clientFactory ?? HttpClient.new,
       _securityContext = securityContext,
       _hostLookup = hostLookup ?? InternetAddress.lookup;

  static const int defaultMaxResponseBytes = 5 * 1024 * 1024; // 5 MiB
  static const int defaultMaxRedirects = 5;
  static const int _maxConnectHeaderBytes = 64 * 1024; // 64 KiB

  final Duration connectTimeout;
  final Duration readTimeout;
  final int maxResponseBytes;
  final int maxRedirects;
  final bool allowLoopback;
  final HttpClient Function() _clientFactory;
  final SecurityContext? _securityContext;
  final Future<List<InternetAddress>> Function(String host) _hostLookup;

  @override
  Future<String> fetchBody(
    Uri uri, {
    required SubscriptionFetchRoute route,
  }) async {
    if (route.kind == SubscriptionRouteKind.defer) {
      throw SubscriptionException(
        route.reason ?? 'TunnelForge VPN tunnel is recovering',
        code: SubscriptionErrorCode.tunnelRecovering,
      );
    }

    if (route.kind == SubscriptionRouteKind.localHttpProxy) {
      _validateLocalProxyRoute(route);
    }

    final initialIsPrivate = _isPrivateNetworkHost(uri.host);
    await _validateTargetUri(
      uri,
      route: route,
      previousUri: null,
      initialIsPrivate: initialIsPrivate,
      allowInitialLoopback: allowLoopback,
      hostLookup: _hostLookup,
    );

    final deadline = DateTime.now().add(connectTimeout + readTimeout);
    Duration remainingBudget() {
      final left = deadline.difference(DateTime.now());
      if (left <= Duration.zero) {
        throw TimeoutException('Subscription request timed out');
      }
      return left;
    }

    try {
      var currentUri = uri;
      for (var redirects = 0; ; redirects++) {
        final isRedirect = redirects > 0;
        final hopClient = _clientFactory();
        try {
          // Omit hopClient.connectionTimeout: dart:_http throws SocketException instead of TimeoutException.
          hopClient.findProxy = (_) => 'DIRECT';
          if (route.kind == SubscriptionRouteKind.direct) {
            hopClient.connectionFactory =
                (Uri targetUri, String? proxyHost, int? proxyPort) {
                  final stepBudget = remainingBudget();
                  final stepTimeout = stepBudget < connectTimeout
                      ? stepBudget
                      : connectTimeout;
                  return _openPinnedDirectConnection(
                    targetUri,
                    timeout: stepTimeout,
                    isRedirect: isRedirect,
                    initialIsPrivate: initialIsPrivate,
                    allowLoopback: !isRedirect && allowLoopback,
                    securityContext: _securityContext,
                    hostLookup: _hostLookup,
                  );
                };
          } else if (route.kind == SubscriptionRouteKind.localHttpProxy) {
            hopClient.connectionFactory =
                (Uri targetUri, String? proxyHost, int? proxyPort) {
                  final stepBudget = remainingBudget();
                  final stepTimeout = stepBudget < connectTimeout
                      ? stepBudget
                      : connectTimeout;
                  return _openLocalProxyConnectConnection(
                    targetUri,
                    route: route,
                    timeout: stepTimeout,
                    isRedirect: isRedirect,
                    initialIsPrivate: initialIsPrivate,
                    allowLoopback: allowLoopback,
                    securityContext: _securityContext,
                  );
                };
          }

          final stepTimeout = remainingBudget();
          final connectStep = stepTimeout < connectTimeout
              ? stepTimeout
              : connectTimeout;
          final request = await hopClient
              .getUrl(currentUri)
              .timeout(connectStep);
          request.followRedirects = false;
          request.persistentConnection = false;
          request.headers.set(
            HttpHeaders.acceptHeader,
            'text/plain, */*;q=0.8',
          );
          request.headers.set(HttpHeaders.userAgentHeader, 'TunnelForge');

          final readStep = remainingBudget();
          final closeTimeout = readStep < readTimeout ? readStep : readTimeout;
          final response = await request.close().timeout(closeTimeout);
          final statusCode = response.statusCode;

          if (statusCode == HttpStatus.movedPermanently ||
              statusCode == HttpStatus.found ||
              statusCode == HttpStatus.movedTemporarily ||
              statusCode == HttpStatus.seeOther ||
              statusCode == HttpStatus.temporaryRedirect ||
              statusCode == HttpStatus.permanentRedirect) {
            final location = response.headers.value(HttpHeaders.locationHeader);
            await response
                .listen((_) {}, onError: (_) {}, cancelOnError: true)
                .cancel();
            if (redirects >= maxRedirects) {
              throw const SubscriptionException(
                'Too many redirects',
                code: SubscriptionErrorCode.network,
              );
            }
            if (location == null || location.trim().isEmpty) {
              throw const SubscriptionException(
                'Redirect response missing Location header',
                code: SubscriptionErrorCode.network,
              );
            }
            final nextUri = currentUri.resolve(location.trim());
            await _validateTargetUri(
              nextUri,
              route: route,
              previousUri: currentUri,
              initialIsPrivate: initialIsPrivate,
              allowInitialLoopback: false,
              hostLookup: _hostLookup,
            );
            currentUri = nextUri;
            continue;
          }

          if (statusCode < 200 || statusCode >= 300) {
            throw SubscriptionException(
              'Subscription server returned HTTP $statusCode',
              code: SubscriptionErrorCode.http,
              statusCode: statusCode,
            );
          }

          final builder = BytesBuilder(copy: false);
          var totalBytes = 0;
          Future<void> readAllChunks() async {
            await for (final chunk in response) {
              remainingBudget();
              totalBytes += chunk.length;
              if (totalBytes > maxResponseBytes) {
                throw SubscriptionException(
                  'Subscription response exceeded $maxResponseBytes bytes',
                  code: SubscriptionErrorCode.tooLarge,
                );
              }
              builder.add(chunk);
            }
          }

          await readAllChunks().timeout(remainingBudget());

          try {
            return utf8.decode(builder.takeBytes());
          } on FormatException catch (error) {
            throw SubscriptionException(
              'Subscription response is not valid UTF-8: ${error.message}',
              code: SubscriptionErrorCode.invalidEncoding,
            );
          }
        } finally {
          hopClient.close(force: true);
        }
      }
    } on SubscriptionException {
      rethrow;
    } on TimeoutException {
      throw const SubscriptionException(
        'Subscription request timed out',
        code: SubscriptionErrorCode.timeout,
      );
    } on TlsException catch (error) {
      throw SubscriptionException(
        'TLS handshake failed: ${error.message}',
        code: SubscriptionErrorCode.tls,
      );
    } on SocketException catch (error) {
      throw SubscriptionException(
        'Network error: ${error.message}',
        code: SubscriptionErrorCode.network,
      );
    } on HttpException catch (error) {
      throw SubscriptionException(
        'HTTP error: ${error.message}',
        code: SubscriptionErrorCode.network,
      );
    } catch (error) {
      throw SubscriptionException(
        'Unexpected error: ${error.runtimeType}',
        code: SubscriptionErrorCode.unexpected,
      );
    }
  }

  static Future<void> validateRedirectTarget(
    Uri targetUri, {
    required Uri previousUri,
    required Uri initialUri,
  }) => _validateTargetUri(
    targetUri,
    route: const SubscriptionFetchRoute.direct(),
    previousUri: previousUri,
    initialIsPrivate: _isPrivateNetworkHost(initialUri.host),
    allowInitialLoopback: false,
  );

  static void _validateLocalProxyRoute(SubscriptionFetchRoute route) {
    final host = route.proxyHost?.trim();
    final port = route.proxyPort;
    if (host == null ||
        host.isEmpty ||
        port == null ||
        !ProxySettings.isAllowedPort(port)) {
      throw const SubscriptionException(
        'Network error: Invalid local HTTP proxy configuration',
        code: SubscriptionErrorCode.network,
      );
    }
  }

  static Future<void> _validateTargetUri(
    Uri uri, {
    required SubscriptionFetchRoute route,
    required Uri? previousUri,
    required bool initialIsPrivate,
    required bool allowInitialLoopback,
    Future<List<InternetAddress>> Function(String host) hostLookup =
        InternetAddress.lookup,
  }) async {
    final scheme = uri.scheme.toLowerCase();
    final host = uri.host.trim();
    if ((scheme != 'http' && scheme != 'https') || host.isEmpty) {
      throw const SubscriptionException(
        'Invalid subscription URL',
        code: SubscriptionErrorCode.unexpected,
      );
    }
    if (previousUri != null &&
        previousUri.scheme.toLowerCase() == 'https' &&
        scheme != 'https') {
      throw const SubscriptionException(
        'Blocked insecure HTTPS redirect downgrade',
        code: SubscriptionErrorCode.tls,
      );
    }

    final rawCleanHost = host.replaceFirst(RegExp(r'^\[(.*)\]$'), r'$1');
    if (rawCleanHost.contains('%')) {
      throw const SubscriptionException(
        'Blocked restricted subscription target address',
        code: SubscriptionErrorCode.network,
      );
    }
    final normalizedHost = rawCleanHost.toLowerCase();
    if (!allowInitialLoopback &&
        (normalizedHost == 'localhost' ||
            normalizedHost.endsWith('.localhost'))) {
      throw const SubscriptionException(
        'Blocked loopback subscription target',
        code: SubscriptionErrorCode.network,
      );
    }

    final parsedIp =
        parseIpv4Literal(normalizedHost) ?? parseIpv6Literal(normalizedHost);
    if (parsedIp != null) {
      _validateIpAddress(
        parsedIp,
        isRedirect: previousUri != null,
        initialIsPrivate: initialIsPrivate,
        allowLoopback: allowInitialLoopback,
      );
      return;
    }

    if (route.kind == SubscriptionRouteKind.direct && !allowInitialLoopback) {
      try {
        final resolved = await hostLookup(normalizedHost);
        for (final addr in resolved) {
          _validateIpAddress(
            addr,
            isRedirect: previousUri != null,
            initialIsPrivate: initialIsPrivate,
            allowLoopback: false,
          );
        }
      } on SocketException {
        // Defer unreachable host handling to HttpClient unless it resolved locally.
      }
    }
  }

  static Future<ConnectionTask<Socket>> _openPinnedDirectConnection(
    Uri targetUri, {
    required Duration timeout,
    required bool isRedirect,
    required bool initialIsPrivate,
    required bool allowLoopback,
    SecurityContext? securityContext,
    Future<List<InternetAddress>> Function(String host) hostLookup =
        InternetAddress.lookup,
  }) async {
    final cleanHost = unwrapBracketedHost(targetUri.host);
    if (cleanHost.contains('%') || cleanHost.isEmpty) {
      throw const SubscriptionException(
        'Blocked restricted subscription target address',
        code: SubscriptionErrorCode.network,
      );
    }
    final port = targetUri.hasPort
        ? targetUri.port
        : (targetUri.scheme.toLowerCase() == 'https' ? 443 : 80);
    final literalIp =
        parseIpv4Literal(cleanHost) ?? parseIpv6Literal(cleanHost);
    final List<InternetAddress> candidates;
    if (literalIp != null) {
      _validateIpAddress(
        literalIp,
        isRedirect: isRedirect,
        initialIsPrivate: initialIsPrivate,
        allowLoopback: allowLoopback,
      );
      candidates = <InternetAddress>[literalIp];
    } else {
      final resolved = await hostLookup(cleanHost);
      if (resolved.isEmpty) {
        throw SocketException('Failed host lookup: $cleanHost');
      }
      for (final addr in resolved) {
        _validateIpAddress(
          addr,
          isRedirect: isRedirect,
          initialIsPrivate: initialIsPrivate,
          allowLoopback: allowLoopback,
        );
      }
      candidates = <InternetAddress>[
        ...resolved.where((a) => a.type == InternetAddressType.IPv4),
        ...resolved.where((a) => a.type == InternetAddressType.IPv6),
      ];
    }

    var cancelled = false;
    Socket? activeSocket;
    Future<Socket> dial() async {
      Object? lastError;
      final deadline = DateTime.now().add(timeout);
      for (final addr in candidates) {
        if (cancelled) {
          throw const SocketException('Connection cancelled');
        }
        final remaining = deadline.difference(DateTime.now());
        if (remaining <= Duration.zero) {
          throw const SubscriptionException(
            'Subscription request timed out',
            code: SubscriptionErrorCode.timeout,
          );
        }
        Socket? openedSocket;
        try {
          final rawSocket = await Socket.connect(
            addr,
            port,
            timeout: remaining,
          );
          openedSocket = rawSocket;
          if (cancelled) {
            rawSocket.destroy();
            throw const SocketException('Connection cancelled');
          }
          activeSocket = rawSocket;
          if (targetUri.scheme.toLowerCase() == 'https') {
            final tlsRemaining = deadline.difference(DateTime.now());
            if (tlsRemaining <= Duration.zero) {
              rawSocket.destroy();
              throw const SubscriptionException(
                'Subscription request timed out',
                code: SubscriptionErrorCode.timeout,
              );
            }
            final secure = await SecureSocket.secure(
              rawSocket,
              host: cleanHost,
              context: securityContext,
            ).timeout(tlsRemaining);
            openedSocket = secure;
            if (cancelled) {
              secure.destroy();
              throw const SocketException('Connection cancelled');
            }
            activeSocket = secure;
            return secure;
          }
          return rawSocket;
        } catch (error) {
          openedSocket?.destroy();
          if (identical(activeSocket, openedSocket)) {
            activeSocket = null;
          }
          lastError = error;
          // dart:_http asserts connectionTimeout != null if connectionFactory throws TimeoutException.
          if (error is TimeoutException) {
            throw const SubscriptionException(
              'Subscription request timed out',
              code: SubscriptionErrorCode.timeout,
            );
          }
          if (error is SubscriptionException) rethrow;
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

  static Future<ConnectionTask<Socket>> _openLocalProxyConnectConnection(
    Uri targetUri, {
    required SubscriptionFetchRoute route,
    required Duration timeout,
    required bool isRedirect,
    required bool initialIsPrivate,
    required bool allowLoopback,
    SecurityContext? securityContext,
  }) async {
    _validateLocalProxyRoute(route);
    final cleanHost = unwrapBracketedHost(targetUri.host);
    if (cleanHost.contains('%') ||
        cleanHost.isEmpty ||
        cleanHost.contains('\r') ||
        cleanHost.contains('\n') ||
        cleanHost.contains(RegExp(r'\s'))) {
      throw const SubscriptionException(
        'Blocked restricted subscription target address',
        code: SubscriptionErrorCode.network,
      );
    }

    final isHttps = targetUri.scheme.toLowerCase() == 'https';
    final targetPort = targetUri.hasPort
        ? targetUri.port
        : (isHttps ? 443 : 80);
    final targetAuthority = formatHostPort(cleanHost, targetPort);

    final String? policyValue;
    if (isRedirect) {
      policyValue = initialIsPrivate ? 'no-restricted' : 'public-only';
    } else if (!allowLoopback) {
      policyValue = 'no-restricted';
    } else {
      policyValue = null;
    }

    final authUsername = route.proxyUsername?.trim() ?? '';
    final authPassword = route.proxyPassword ?? '';
    final hasAuth = authUsername.isNotEmpty && authPassword.isNotEmpty;

    final connectReq = StringBuffer()
      ..write('CONNECT $targetAuthority HTTP/1.1\r\n')
      ..write('Host: $targetAuthority\r\n');
    if (policyValue != null) {
      connectReq.write('X-TF-Target-Policy: $policyValue\r\n');
    }
    if (hasAuth) {
      final token = base64Encode(utf8.encode('$authUsername:$authPassword'));
      connectReq.write('Proxy-Authorization: Basic $token\r\n');
    }
    connectReq
      ..write('Proxy-Connection: close\r\n')
      ..write('\r\n');

    final cleanProxyHost = unwrapBracketedHost(route.proxyHost!.trim());
    final proxyIp =
        parseIpv4Literal(cleanProxyHost) ?? parseIpv6Literal(cleanProxyHost);
    final proxyPort = route.proxyPort!;

    var cancelled = false;
    Socket? activeSocket;
    _ConnectHeaderReader? headerReader;

    Future<Socket> dial() async {
      final deadline = DateTime.now().add(timeout);
      Duration remaining() {
        final left = deadline.difference(DateTime.now());
        if (left <= Duration.zero) {
          throw const SubscriptionException(
            'Subscription request timed out',
            code: SubscriptionErrorCode.timeout,
          );
        }
        return left;
      }

      Socket? openedSocket;
      try {
        if (cancelled) {
          throw const SocketException('Connection cancelled');
        }
        final rawSocket = await Socket.connect(
          proxyIp ?? cleanProxyHost,
          proxyPort,
          timeout: remaining(),
        );
        openedSocket = rawSocket;
        if (cancelled) {
          rawSocket.destroy();
          throw const SocketException('Connection cancelled');
        }
        activeSocket = rawSocket;

        rawSocket.add(utf8.encode(connectReq.toString()));
        await rawSocket.flush().timeout(remaining());
        if (cancelled) {
          rawSocket.destroy();
          throw const SocketException('Connection cancelled');
        }

        final reader = _ConnectHeaderReader(
          rawSocket,
          maxBytes: _maxConnectHeaderBytes,
        );
        headerReader = reader;
        final headerResult = await reader.readHeaders().timeout(remaining());
        if (cancelled) {
          reader.cancel(completeError: false);
          rawSocket.destroy();
          throw const SocketException('Connection cancelled');
        }

        final statusLine = ascii
            .decode(headerResult.headerBytes, allowInvalid: true)
            .split('\r\n')
            .first;
        final match = RegExp(
          r'^HTTP/\d\.\d\s+(\d{3})(?:\s|$)',
        ).firstMatch(statusLine);
        if (match == null) {
          throw const HttpException('Malformed local proxy CONNECT response');
        }
        final status = int.parse(match.group(1)!);
        if (status == HttpStatus.forbidden) {
          throw SubscriptionException(
            isRedirect
                ? 'Blocked redirect to private network address'
                : 'Blocked restricted subscription target address',
            code: SubscriptionErrorCode.network,
          );
        }
        if (status < 200 || status >= 300) {
          throw HttpException('Local proxy CONNECT failed with HTTP $status');
        }

        if (isHttps) {
          // Pause instead of canceling so the receive half remains open for TLS upgrade.
          reader.pause();
          headerReader = null;
          final secure = await SecureSocket.secure(
            rawSocket,
            host: cleanHost,
            context: securityContext,
          ).timeout(remaining());
          openedSocket = secure;
          if (cancelled) {
            secure.destroy();
            throw const SocketException('Connection cancelled');
          }
          activeSocket = secure;
          return secure;
        }

        headerReader = null;
        final tunnelSocket = _ProxyTunnelSocket(
          rawSocket,
          headerResult.subscription,
          headerResult.leftoverBytes,
          rawDone: headerResult.done,
          rawError: headerResult.error,
          rawErrorStack: headerResult.errorStack,
        );
        openedSocket = tunnelSocket;
        activeSocket = tunnelSocket;
        return tunnelSocket;
      } catch (error) {
        headerReader?.cancel(completeError: false);
        openedSocket?.destroy();
        if (identical(activeSocket, openedSocket)) {
          activeSocket = null;
        }
        // dart:_http asserts connectionTimeout != null if connectionFactory throws TimeoutException.
        if (error is TimeoutException) {
          throw const SubscriptionException(
            'Subscription request timed out',
            code: SubscriptionErrorCode.timeout,
          );
        }
        rethrow;
      }
    }

    return ConnectionTask.fromSocket(dial(), () {
      cancelled = true;
      headerReader?.cancel();
      activeSocket?.destroy();
    });
  }

  static void _validateIpAddress(
    InternetAddress addr, {
    required bool isRedirect,
    required bool initialIsPrivate,
    required bool allowLoopback,
  }) {
    final classification = classifySsrfAddress(addr);
    switch (classification) {
      case SsrfAddressClass.publicUnicast:
        return;
      case SsrfAddressClass.loopback:
        if (!allowLoopback) {
          throw const SubscriptionException(
            'Blocked restricted subscription target address',
            code: SubscriptionErrorCode.network,
          );
        }
        return;
      case SsrfAddressClass.privateNetwork:
        if (isRedirect && !initialIsPrivate) {
          throw const SubscriptionException(
            'Blocked redirect to private network address',
            code: SubscriptionErrorCode.network,
          );
        }
        return;
      case SsrfAddressClass.alwaysBlocked:
        throw const SubscriptionException(
          'Blocked restricted subscription target address',
          code: SubscriptionErrorCode.network,
        );
    }
  }

  static bool _isPrivateNetworkHost(String host) {
    final clean = host.trim().replaceFirst(RegExp(r'^\[(.*)\]$'), r'$1');
    if (clean.contains('%')) return false;
    final addr = parseIpv4Literal(clean) ?? parseIpv6Literal(clean);
    if (addr == null) return false;
    return classifySsrfAddress(addr) == SsrfAddressClass.privateNetwork;
  }
}

class _ConnectHeaderResult {
  const _ConnectHeaderResult({
    required this.headerBytes,
    required this.leftoverBytes,
    required this.subscription,
    required this.done,
    this.error,
    this.errorStack,
  });

  final Uint8List headerBytes;
  final Uint8List? leftoverBytes;
  final StreamSubscription<Uint8List> subscription;
  final bool done;
  final Object? error;
  final StackTrace? errorStack;
}

class _ConnectHeaderReader {
  _ConnectHeaderReader(Socket socket, {required this.maxBytes}) {
    _subscription = socket.listen(
      _onData,
      onError: _onError,
      onDone: _onDone,
      cancelOnError: true,
    );
  }

  final int maxBytes;
  late final StreamSubscription<Uint8List> _subscription;
  final List<int> _buffer = <int>[];
  final Completer<_ConnectHeaderResult> _completer =
      Completer<_ConnectHeaderResult>();
  bool _done = false;
  Object? _error;
  StackTrace? _errorStack;

  Future<_ConnectHeaderResult> readHeaders() => _completer.future;

  void _onData(Uint8List chunk) {
    if (_completer.isCompleted) return;
    _buffer.addAll(chunk);
    for (var i = 0; i <= _buffer.length - 4; i++) {
      if (_buffer[i] == 13 &&
          _buffer[i + 1] == 10 &&
          _buffer[i + 2] == 13 &&
          _buffer[i + 3] == 10) {
        if (i > maxBytes) {
          _subscription.pause();
          _completer.completeError(
            const HttpException('Local proxy CONNECT headers too large'),
          );
          return;
        }
        _subscription.pause();
        final headerBytes = Uint8List.fromList(_buffer.sublist(0, i));
        final leftover = i + 4 < _buffer.length
            ? Uint8List.fromList(_buffer.sublist(i + 4))
            : null;
        _buffer.clear();
        _completer.complete(
          _ConnectHeaderResult(
            headerBytes: headerBytes,
            leftoverBytes: leftover,
            subscription: _subscription,
            done: _done,
            error: _error,
            errorStack: _errorStack,
          ),
        );
        return;
      }
    }
    if (_buffer.length > maxBytes) {
      _subscription.pause();
      _completer.completeError(
        const HttpException('Local proxy CONNECT headers too large'),
      );
    }
  }

  void _onError(Object error, StackTrace stackTrace) {
    _done = true;
    _error = error;
    _errorStack = stackTrace;
    if (!_completer.isCompleted) {
      _completer.completeError(error, stackTrace);
    }
  }

  void _onDone() {
    _done = true;
    if (!_completer.isCompleted) {
      _completer.completeError(
        const HttpException('Local proxy closed before CONNECT response'),
      );
    }
  }

  void pause() {
    if (!_subscription.isPaused) {
      _subscription.pause();
    }
  }

  void cancel({bool completeError = true}) {
    if (completeError && !_completer.isCompleted) {
      _completer.completeError(const SocketException('Connection cancelled'));
    }
    unawaited(_subscription.cancel());
  }
}

class _ProxyTunnelSocket extends Stream<Uint8List> implements Socket {
  _ProxyTunnelSocket(
    this._raw,
    this._rawSub,
    Uint8List? initialBytes, {
    required bool rawDone,
    Object? rawError,
    StackTrace? rawErrorStack,
  }) : _pendingDone = rawDone,
       _pendingError = rawError,
       _pendingErrorStack = rawErrorStack {
    if (initialBytes != null && initialBytes.isNotEmpty) {
      _pendingChunks.add(initialBytes);
    }
    _rawSub.onData((chunk) {
      if (_listened) {
        if (!_controller.isClosed) _controller.add(chunk);
      } else {
        _pendingChunks.add(chunk);
      }
    });
    _rawSub.onError((Object error, StackTrace stackTrace) {
      if (_listened) {
        if (!_controller.isClosed) _controller.addError(error, stackTrace);
      } else {
        _pendingError = error;
        _pendingErrorStack = stackTrace;
      }
    });
    _rawSub.onDone(() {
      if (_listened) {
        if (!_controller.isClosed) unawaited(_controller.close());
      } else {
        _pendingDone = true;
      }
    });
    _controller = StreamController<Uint8List>(
      onListen: () {
        _listened = true;
        for (final chunk in _pendingChunks) {
          if (!_controller.isClosed) _controller.add(chunk);
        }
        _pendingChunks.clear();
        if (_pendingError != null) {
          if (!_controller.isClosed) {
            _controller.addError(_pendingError!, _pendingErrorStack);
          }
          _pendingError = null;
          _pendingErrorStack = null;
        }
        if (_pendingDone) {
          if (!_controller.isClosed) unawaited(_controller.close());
        } else if (_rawSub.isPaused) {
          _rawSub.resume();
        }
      },
      onPause: () {
        if (!_rawSub.isPaused) _rawSub.pause();
      },
      onResume: () {
        if (_rawSub.isPaused) _rawSub.resume();
      },
      onCancel: () => _rawSub.cancel(),
    );
  }

  final Socket _raw;
  final StreamSubscription<Uint8List> _rawSub;
  late final StreamController<Uint8List> _controller;
  final List<Uint8List> _pendingChunks = <Uint8List>[];
  bool _listened = false;
  bool _pendingDone;
  Object? _pendingError;
  StackTrace? _pendingErrorStack;

  @override
  StreamSubscription<Uint8List> listen(
    void Function(Uint8List event)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) => _controller.stream.listen(
    onData,
    onError: onError,
    onDone: onDone,
    cancelOnError: cancelOnError,
  );

  @override
  InternetAddress get address => _raw.address;

  @override
  InternetAddress get remoteAddress => _raw.remoteAddress;

  @override
  int get port => _raw.port;

  @override
  int get remotePort => _raw.remotePort;

  @override
  void destroy() {
    _raw.destroy();
    unawaited(_rawSub.cancel());
    if (!_controller.isClosed) {
      unawaited(_controller.close());
    }
  }

  @override
  bool setOption(SocketOption option, bool enabled) =>
      _raw.setOption(option, enabled);

  @override
  Uint8List getRawOption(RawSocketOption option) => _raw.getRawOption(option);

  @override
  void setRawOption(RawSocketOption option) => _raw.setRawOption(option);

  @override
  Encoding get encoding => _raw.encoding;

  @override
  set encoding(Encoding value) => _raw.encoding = value;

  @override
  void add(List<int> data) => _raw.add(data);

  @override
  void addError(Object error, [StackTrace? stackTrace]) =>
      _raw.addError(error, stackTrace);

  @override
  Future<dynamic> addStream(Stream<List<int>> stream) => _raw.addStream(stream);

  @override
  Future<dynamic> close() => _raw.close();

  @override
  Future<dynamic> get done => _raw.done;

  @override
  Future<dynamic> flush() => _raw.flush();

  @override
  void write(Object? object) => _raw.write(object);

  @override
  void writeAll(Iterable<dynamic> objects, [String separator = '']) =>
      _raw.writeAll(objects, separator);

  @override
  void writeCharCode(int charCode) => _raw.writeCharCode(charCode);

  @override
  void writeln([Object? object = '']) => _raw.writeln(object);
}
