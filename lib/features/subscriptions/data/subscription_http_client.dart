import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tunnel_forge/core/network/dual_stack_http_probe.dart';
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
  }) : _clientFactory = clientFactory ?? HttpClient.new;

  static const int defaultMaxResponseBytes = 5 * 1024 * 1024; // 5 MiB
  static const int defaultMaxRedirects = 5;

  final Duration connectTimeout;
  final Duration readTimeout;
  final int maxResponseBytes;
  final int maxRedirects;
  final bool allowLoopback;
  final HttpClient Function() _clientFactory;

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

    final initialIsPrivate = _isPrivateNetworkHost(uri.host);
    await _validateTargetUri(
      uri,
      route: route,
      previousUri: null,
      initialIsPrivate: initialIsPrivate,
      allowInitialLoopback: allowLoopback,
    );

    final deadline = DateTime.now().add(connectTimeout + readTimeout);
    Duration remainingBudget() {
      final left = deadline.difference(DateTime.now());
      if (left <= Duration.zero) {
        throw TimeoutException('Subscription request timed out');
      }
      return left;
    }

    final client = _clientFactory();
    client.connectionTimeout = connectTimeout;
    client.findProxy = (_) => _proxyDirectiveFor(route);
    var isCurrentHopRedirect = false;
    if (route.kind == SubscriptionRouteKind.direct) {
      client.connectionFactory =
          (Uri targetUri, String? proxyHost, int? proxyPort) {
            return _openPinnedDirectConnection(
              targetUri,
              timeout: connectTimeout,
              isRedirect: isCurrentHopRedirect,
              initialIsPrivate: initialIsPrivate,
              allowLoopback: !isCurrentHopRedirect && allowLoopback,
            );
          };
    }
    if (route.kind == SubscriptionRouteKind.localHttpProxy) {
      configureLocalHttpProxyAuth(
        client,
        proxyHost: route.proxyHost,
        proxyPort: route.proxyPort,
        username: route.proxyUsername,
        password: route.proxyPassword,
      );
    }

    try {
      var currentUri = uri;
      late HttpClientResponse response;
      for (var redirects = 0; ; redirects++) {
        isCurrentHopRedirect = redirects > 0;
        final stepTimeout = remainingBudget();
        final connectStep = stepTimeout < connectTimeout
            ? stepTimeout
            : connectTimeout;
        final request = await client.getUrl(currentUri).timeout(connectStep);
        request.followRedirects = false;
        request.headers.set(HttpHeaders.acceptHeader, 'text/plain, */*;q=0.8');
        request.headers.set(HttpHeaders.userAgentHeader, 'TunnelForge');

        final readStep = remainingBudget();
        final closeTimeout = readStep < readTimeout ? readStep : readTimeout;
        response = await request.close().timeout(closeTimeout);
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
        break;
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
    } on SubscriptionException {
      rethrow;
    } on TimeoutException {
      throw const SubscriptionException(
        'Subscription request timed out',
        code: SubscriptionErrorCode.timeout,
      );
    } on HandshakeException catch (error) {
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
    } finally {
      client.close(force: true);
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

  static Future<void> _validateTargetUri(
    Uri uri, {
    required SubscriptionFetchRoute route,
    required Uri? previousUri,
    required bool initialIsPrivate,
    required bool allowInitialLoopback,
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
        final resolved = await InternetAddress.lookup(normalizedHost);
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
      final resolved = await InternetAddress.lookup(cleanHost);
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
          throw TimeoutException('Subscription connection timed out');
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
              throw TimeoutException('Subscription TLS handshake timed out');
            }
            final secure = await SecureSocket.secure(
              rawSocket,
              host: cleanHost,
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

  static String _proxyDirectiveFor(SubscriptionFetchRoute route) {
    return switch (route.kind) {
      SubscriptionRouteKind.direct => 'DIRECT',
      SubscriptionRouteKind.localHttpProxy => () {
        final host = route.proxyHost?.trim();
        final port = route.proxyPort;
        if (host == null ||
            host.isEmpty ||
            port == null ||
            !ProxySettings.isAllowedPort(port)) {
          throw const SocketException('Invalid local HTTP proxy configuration');
        }
        return 'PROXY ${formatHostPort(host, port)}';
      }(),
      SubscriptionRouteKind.defer => 'DIRECT',
    };
  }
}
