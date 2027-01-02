import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_bridge.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_http_client.dart';
import 'package:tunnel_forge/features/subscriptions/domain/subscription_models.dart';

// Self-signed EC P-256 test certificate valid 2025-01-01 to 2047-01-01, SAN: DNS:sub.example.test.
const _kTestCertPem = '''
-----BEGIN CERTIFICATE-----
MIIBjDCCATOgAwIBAgIUP50mY/qlngMT49n+2LqduUm4WjYwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQc3ViLmV4YW1wbGUudGVzdDAeFw0yNTAxMDEwMDAwMDBaFw00
NzAxMDEwMDAwMDBaMBsxGTAXBgNVBAMMEHN1Yi5leGFtcGxlLnRlc3QwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAAQ9DSpwCBRu8Kn5iUUhJ0H6WcpjYAToBScZD0AE
CYvVVtFn/+7uy2jh2GV/QCff04YsMOZut4Bjod/ViUedL15Bo1UwUzAPBgNVHRMB
Af8EBTADAQH/MA4GA1UdDwEB/wQEAwIChDATBgNVHSUEDDAKBggrBgEFBQcDATAb
BgNVHREEFDASghBzdWIuZXhhbXBsZS50ZXN0MAoGCCqGSM49BAMCA0cAMEQCICOc
cZo6gDht9TiQXlna2kGDy6RToLkxxH0ULKUqo/QrAiBsEyhqrj4NaMg+K6WZf9fs
3UjjyPYeWS6CNpdX9J6kRg==
-----END CERTIFICATE-----
''';

const _kTestKeyPem = '''
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIIqUwDbVr5sMJPrTbRd2ThiJk7Nb9Xpbs2jVdAkgcXSWoAoGCCqGSM49
AwEHoUQDQgAEPQ0qcAgUbvCp+YlFISdB+lnKY2AE6AUnGQ9ABAmL1VbRZ//u7sto
4dhlf0An39OGLDDmbreAY6Hf1YlHnS9eQQ==
-----END EC PRIVATE KEY-----
''';

class _PassthroughHttpOverrides extends HttpOverrides {}

class _RecordedConnect {
  const _RecordedConnect({required this.target, required this.headers});

  final String target;
  final Map<String, String> headers;
}

class _MockConnectProxy {
  _MockConnectProxy._(this._server, this._handler) {
    _server.listen(_handleClient);
  }

  final ServerSocket _server;
  final Future<void> Function(
    Socket client,
    _RecordedConnect connect,
    int connectIndex,
  )
  _handler;
  final List<_RecordedConnect> connects = <_RecordedConnect>[];
  final List<Socket> _sockets = <Socket>[];

  int get port => _server.port;

  static Future<_MockConnectProxy> start(
    Future<void> Function(
      Socket client,
      _RecordedConnect connect,
      int connectIndex,
    )
    handler,
  ) async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    return _MockConnectProxy._(server, handler);
  }

  Future<void> _handleClient(Socket client) async {
    _sockets.add(client);
    try {
      final reader = _SimpleRequestReader(client);
      final headerBlock = await reader.readHeaderBlock();
      final lines = headerBlock.split('\r\n');
      final parts = lines.first.split(' ');
      final target = parts.length >= 2 ? parts[1] : '';
      final headers = <String, String>{};
      for (var i = 1; i < lines.length; i++) {
        final line = lines[i];
        final colon = line.indexOf(':');
        if (colon <= 0) continue;
        headers[line.substring(0, colon).trim().toLowerCase()] = line
            .substring(colon + 1)
            .trim();
      }
      final record = _RecordedConnect(target: target, headers: headers);
      final index = connects.length;
      connects.add(record);
      reader.detachTo(_handler, client, record, index);
    } catch (_) {
      client.destroy();
    }
  }

  Future<void> close() async {
    for (final s in _sockets) {
      s.destroy();
    }
    await _server.close();
  }
}

/// Reads an HTTP CONNECT request header block from [Socket] and relays remaining
/// bytes through a buffered stream wrapper if a tunnel is opened.
class _SimpleRequestReader {
  _SimpleRequestReader(this._socket) {
    _sub = _socket.listen(
      (chunk) {
        if (_headerDone) {
          _tailController?.add(chunk);
          return;
        }
        _buffer.addAll(chunk);
        for (var i = 0; i <= _buffer.length - 4; i++) {
          if (_buffer[i] == 13 &&
              _buffer[i + 1] == 10 &&
              _buffer[i + 2] == 13 &&
              _buffer[i + 3] == 10) {
            _headerDone = true;
            final header = ascii.decode(_buffer.sublist(0, i));
            final leftover = i + 4 < _buffer.length
                ? Uint8List.fromList(_buffer.sublist(i + 4))
                : null;
            _buffer.clear();
            _leftover = leftover;
            _sub.pause();
            _headerCompleter.complete(header);
            return;
          }
        }
      },
      onError: (Object e, StackTrace st) {
        if (!_headerCompleter.isCompleted) {
          _headerCompleter.completeError(e, st);
        } else {
          _tailController?.addError(e, st);
        }
      },
      onDone: () {
        _done = true;
        if (!_headerCompleter.isCompleted) {
          _headerCompleter.completeError(const HttpException('EOF'));
        } else {
          unawaited(_tailController?.close());
        }
      },
      cancelOnError: true,
    );
  }

  final Socket _socket;
  late final StreamSubscription<Uint8List> _sub;
  final List<int> _buffer = <int>[];
  final Completer<String> _headerCompleter = Completer<String>();
  StreamController<Uint8List>? _tailController;
  Uint8List? _leftover;
  bool _headerDone = false;
  bool _done = false;

  Future<String> readHeaderBlock() => _headerCompleter.future;

  void detachTo(
    Future<void> Function(
      Socket client,
      _RecordedConnect connect,
      int connectIndex,
    )
    handler,
    Socket rawSocket,
    _RecordedConnect record,
    int index,
  ) {
    final controller = StreamController<Uint8List>(
      onListen: () {
        final left = _leftover;
        _leftover = null;
        if (left != null && left.isNotEmpty) {
          _tailController?.add(left);
        }
        if (_done) {
          unawaited(_tailController?.close());
        } else if (_sub.isPaused) {
          _sub.resume();
        }
      },
      onCancel: () => _sub.cancel(),
    );
    _tailController = controller;
    final wrapped = _BufferedServerSocket(rawSocket, controller.stream);
    unawaited(
      handler(wrapped, record, index).catchError((_) {
        rawSocket.destroy();
      }),
    );
  }
}

class _BufferedServerSocket extends Stream<Uint8List> implements Socket {
  _BufferedServerSocket(this._raw, this._stream);

  final Socket _raw;
  final Stream<Uint8List> _stream;

  @override
  StreamSubscription<Uint8List> listen(
    void Function(Uint8List event)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) => _stream.listen(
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
  void destroy() => _raw.destroy();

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

Future<void> _pipeTunnel(Socket client, Socket upstream) async {
  final c2u = client.listen(
    upstream.add,
    onDone: () => unawaited(upstream.close()),
    onError: (_) => upstream.destroy(),
    cancelOnError: true,
  );
  final u2c = upstream.listen(
    client.add,
    onDone: () => unawaited(client.close()),
    onError: (_) => client.destroy(),
    cancelOnError: true,
  );
  await Future.wait<void>([
    c2u.asFuture<void>().catchError((_) {}),
    u2c.asFuture<void>().catchError((_) {}),
  ]);
  client.destroy();
  upstream.destroy();
}

Future<void> _tunnelToLocalPort(Socket client, int targetPort) async {
  final upstream = await Socket.connect(
    InternetAddress.loopbackIPv4,
    targetPort,
  );
  client.add(ascii.encode('HTTP/1.1 200 Connection Established\r\n\r\n'));
  await client.flush();
  await _pipeTunnel(client, upstream);
}

SecurityContext _serverTlsContext() => SecurityContext()
  ..useCertificateChainBytes(utf8.encode(_kTestCertPem))
  ..usePrivateKeyBytes(utf8.encode(_kTestKeyPem));

SecurityContext _trustedClientTlsContext() =>
    SecurityContext(withTrustedRoots: false)
      ..setTrustedCertificatesBytes(utf8.encode(_kTestCertPem));

void main() {
  group('DartSubscriptionHttpClient localHttpProxy CONNECT', () {
    test(
      'sends no-restricted + Proxy-Authorization, decodes chunked body, and switches to public-only on redirect from public URL',
      () async {
        await HttpOverrides.runWithHttpOverrides(() async {
          final origin = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
          addTearDown(() => origin.close(force: true));
          origin.listen((req) async {
            if (req.uri.path == '/start') {
              req.response.statusCode = 302;
              req.response.headers.set(
                HttpHeaders.locationHeader,
                'http://next.example.test/final',
              );
              await req.response.close();
            } else if (req.uri.path == '/final') {
              req.response.statusCode = 200;
              req.response.headers.chunkedTransferEncoding = true;
              req.response.write('tf://node1.example.com\n');
              await req.response.flush();
              req.response.write('tf://node2.example.com');
              await req.response.close();
            }
          });

          final proxy = await _MockConnectProxy.start((
            client,
            connect,
            _,
          ) async {
            await _tunnelToLocalPort(client, origin.port);
          });
          addTearDown(proxy.close);

          final client = DartSubscriptionHttpClient();
          final body = await client.fetchBody(
            Uri.parse('http://public.example.test/start'),
            route: SubscriptionFetchRoute.localHttpProxy(
              port: proxy.port,
              proxyUsername: 'alice',
              proxyPassword: 'secret',
            ),
          );

          expect(body, 'tf://node1.example.com\ntf://node2.example.com');
          expect(proxy.connects, hasLength(2));

          final expectedAuth =
              'Basic ${base64Encode(utf8.encode('alice:secret'))}';
          expect(proxy.connects[0].target, 'public.example.test:80');
          expect(
            proxy.connects[0].headers['x-tf-target-policy'],
            'no-restricted',
          );
          expect(
            proxy.connects[0].headers['proxy-authorization'],
            expectedAuth,
          );
          expect(proxy.connects[0].headers['proxy-connection'], 'close');

          expect(proxy.connects[1].target, 'next.example.test:80');
          expect(
            proxy.connects[1].headers['x-tf-target-policy'],
            'public-only',
          );
          expect(
            proxy.connects[1].headers['proxy-authorization'],
            expectedAuth,
          );
        }, _PassthroughHttpOverrides());
      },
    );

    test(
      'keeps no-restricted on redirect from literal private URL and maps proxy 403 to SubscriptionException(network)',
      () async {
        await HttpOverrides.runWithHttpOverrides(() async {
          final origin = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
          addTearDown(() => origin.close(force: true));
          origin.listen((req) async {
            if (req.uri.path == '/lan-start') {
              req.response.statusCode = 302;
              req.response.headers.set(
                HttpHeaders.locationHeader,
                'http://192.168.1.20/lan-final',
              );
              await req.response.close();
            } else {
              req.response
                ..statusCode = 200
                ..write('tf://lan.example.com');
              await req.response.close();
            }
          });

          final proxy = await _MockConnectProxy.start((
            client,
            connect,
            _,
          ) async {
            if (connect.target == 'blocked.example.test:80') {
              client.add(
                ascii.encode(
                  'HTTP/1.1 403 Forbidden\r\nContent-Length: 7\r\nConnection: close\r\n\r\nBlocked',
                ),
              );
              await client.flush();
              await client.close();
              return;
            }
            await _tunnelToLocalPort(client, origin.port);
          });
          addTearDown(proxy.close);

          final client = DartSubscriptionHttpClient();
          final body = await client.fetchBody(
            Uri.parse('http://192.168.1.10/lan-start'),
            route: SubscriptionFetchRoute.localHttpProxy(port: proxy.port),
          );
          expect(body, 'tf://lan.example.com');
          expect(proxy.connects, hasLength(2));
          expect(
            proxy.connects[0].headers['x-tf-target-policy'],
            'no-restricted',
          );
          expect(
            proxy.connects[1].headers['x-tf-target-policy'],
            'no-restricted',
          );

          await expectLater(
            client.fetchBody(
              Uri.parse('http://blocked.example.test/sub'),
              route: SubscriptionFetchRoute.localHttpProxy(port: proxy.port),
            ),
            throwsA(
              isA<SubscriptionException>()
                  .having((e) => e.code, 'code', SubscriptionErrorCode.network)
                  .having(
                    (e) => e.message,
                    'message',
                    'Blocked restricted subscription target address',
                  ),
            ),
          );
        }, _PassthroughHttpOverrides());
      },
    );

    test(
      'delivers HTTP response bytes coalesced immediately after CONNECT 200 headers',
      () async {
        await HttpOverrides.runWithHttpOverrides(() async {
          final proxy = await _MockConnectProxy.start((client, _, _) async {
            // Drain incoming HTTP GET request headers briefly, then write CONNECT 200 + HTTP 200 in one chunk.
            client.add(
              ascii.encode(
                'HTTP/1.1 200 Connection Established\r\n\r\n'
                'HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\ncoalesced!',
              ),
            );
            await client.flush();
            await client.close();
          });
          addTearDown(proxy.close);

          final client = DartSubscriptionHttpClient();
          final body = await client.fetchBody(
            Uri.parse('http://coalesced.example.test/sub'),
            route: SubscriptionFetchRoute.localHttpProxy(port: proxy.port),
          );
          expect(body, 'coalesced!');
        }, _PassthroughHttpOverrides());
      },
    );

    test(
      'HTTPS CONNECT validates TLS certificate against SecurityContext and hostname SAN',
      () async {
        await HttpOverrides.runWithHttpOverrides(() async {
          final tlsServer = await HttpServer.bindSecure(
            InternetAddress.loopbackIPv4,
            0,
            _serverTlsContext(),
          );
          addTearDown(() => tlsServer.close(force: true));
          tlsServer.listen((req) async {
            req.response
              ..statusCode = 200
              ..write('tf://secure-node.example.com');
            await req.response.close();
          });

          final proxy = await _MockConnectProxy.start((
            client,
            connect,
            _,
          ) async {
            await _tunnelToLocalPort(client, tlsServer.port);
          });
          addTearDown(proxy.close);

          final route = SubscriptionFetchRoute.localHttpProxy(port: proxy.port);

          // 1. Matching SecurityContext + matching SAN succeeds.
          final trustedClient = DartSubscriptionHttpClient(
            securityContext: _trustedClientTlsContext(),
          );
          final body = await trustedClient.fetchBody(
            Uri.parse('https://sub.example.test:${tlsServer.port}/sub'),
            route: route,
          );
          expect(body, 'tf://secure-node.example.com');

          // 2. Untrusted CA fails with SubscriptionErrorCode.tls.
          final untrustedClient = DartSubscriptionHttpClient(
            securityContext: SecurityContext(withTrustedRoots: false),
          );
          await expectLater(
            untrustedClient.fetchBody(
              Uri.parse('https://sub.example.test:${tlsServer.port}/sub'),
              route: route,
            ),
            throwsA(
              isA<SubscriptionException>().having(
                (e) => e.code,
                'code',
                SubscriptionErrorCode.tls,
              ),
            ),
          );

          // 3. Trusted CA + hostname/SAN mismatch fails with SubscriptionErrorCode.tls.
          await expectLater(
            trustedClient.fetchBody(
              Uri.parse('https://wrong.example.test:${tlsServer.port}/sub'),
              route: route,
            ),
            throwsA(
              isA<SubscriptionException>().having(
                (e) => e.code,
                'code',
                SubscriptionErrorCode.tls,
              ),
            ),
          );
        }, _PassthroughHttpOverrides());
      },
    );

    test(
      'times out cleanly and closes socket when mock proxy stalls before CONNECT reply',
      () async {
        await HttpOverrides.runWithHttpOverrides(() async {
          final clientClosed = Completer<void>();
          final proxy = await _MockConnectProxy.start((client, _, _) async {
            client.listen(
              (_) {},
              onDone: () {
                if (!clientClosed.isCompleted) clientClosed.complete();
              },
              onError: (_) {
                if (!clientClosed.isCompleted) clientClosed.complete();
              },
            );
            // Intentionally stall and never send CONNECT response.
            await clientClosed.future;
          });
          addTearDown(proxy.close);

          final client = DartSubscriptionHttpClient(
            connectTimeout: const Duration(milliseconds: 250),
            readTimeout: const Duration(milliseconds: 250),
          );

          await expectLater(
            client.fetchBody(
              Uri.parse('http://stall.example.test/sub'),
              route: SubscriptionFetchRoute.localHttpProxy(port: proxy.port),
            ),
            throwsA(
              isA<SubscriptionException>().having(
                (e) => e.code,
                'code',
                SubscriptionErrorCode.timeout,
              ),
            ),
          );
          await clientClosed.future.timeout(const Duration(seconds: 2));
        }, _PassthroughHttpOverrides());
      },
    );

    test(
      'performs zero off-tunnel DNS lookups on proxy routes (http, https, cross-host & same-origin redirects) and DOES call hostLookup on direct route',
      () async {
        await HttpOverrides.runWithHttpOverrides(() async {
          final httpOrigin = await HttpServer.bind(
            InternetAddress.loopbackIPv4,
            0,
          );
          addTearDown(() => httpOrigin.close(force: true));
          httpOrigin.listen((req) async {
            switch (req.uri.path) {
              case '/plain':
                req.response
                  ..statusCode = 200
                  ..write('plain-ok');
                await req.response.close();
              case '/cross':
                req.response.statusCode = 302;
                req.response.headers.set(
                  HttpHeaders.locationHeader,
                  'http://other.example.test/plain',
                );
                await req.response.close();
              case '/same':
                req.response.statusCode = 302;
                req.response.headers.set(HttpHeaders.locationHeader, '/plain');
                await req.response.close();
            }
          });

          final tlsServer = await HttpServer.bindSecure(
            InternetAddress.loopbackIPv4,
            0,
            _serverTlsContext(),
          );
          addTearDown(() => tlsServer.close(force: true));
          tlsServer.listen((req) async {
            req.response
              ..statusCode = 200
              ..write('tls-ok');
            await req.response.close();
          });

          final proxy = await _MockConnectProxy.start((
            client,
            connect,
            _,
          ) async {
            final targetPort = connect.target.endsWith(':${tlsServer.port}')
                ? tlsServer.port
                : httpOrigin.port;
            await _tunnelToLocalPort(client, targetPort);
          });
          addTearDown(proxy.close);

          final lookedUpHosts = <String>[];
          Future<List<InternetAddress>> spyLookup(String host) async {
            lookedUpHosts.add(host);
            return <InternetAddress>[InternetAddress.loopbackIPv4];
          }

          final proxyClient = DartSubscriptionHttpClient(
            securityContext: _trustedClientTlsContext(),
            hostLookup: spyLookup,
          );
          final proxyRoute = SubscriptionFetchRoute.localHttpProxy(
            port: proxy.port,
          );

          expect(
            await proxyClient.fetchBody(
              Uri.parse('http://public.example.test/plain'),
              route: proxyRoute,
            ),
            'plain-ok',
          );
          expect(
            await proxyClient.fetchBody(
              Uri.parse('https://sub.example.test:${tlsServer.port}/tls'),
              route: proxyRoute,
            ),
            'tls-ok',
          );
          expect(
            await proxyClient.fetchBody(
              Uri.parse('http://public.example.test/cross'),
              route: proxyRoute,
            ),
            'plain-ok',
          );
          expect(
            await proxyClient.fetchBody(
              Uri.parse('http://public.example.test/same'),
              route: proxyRoute,
            ),
            'plain-ok',
          );
          expect(
            lookedUpHosts,
            isEmpty,
            reason: 'Proxy routes must never invoke off-tunnel hostLookup',
          );

          // Positive control: direct route MUST invoke hostLookup.
          final directClient = DartSubscriptionHttpClient(
            allowLoopback: true,
            hostLookup: spyLookup,
          );
          expect(
            await directClient.fetchBody(
              Uri.parse(
                'http://direct-control.example.test:${httpOrigin.port}/plain',
              ),
              route: const SubscriptionFetchRoute.direct(),
            ),
            'plain-ok',
          );
          expect(lookedUpHosts, contains('direct-control.example.test'));
        }, _PassthroughHttpOverrides());
      },
    );

    test(
      'opens a fresh CONNECT with public-only on same-origin keep-alive redirect (HTTP and HTTPS) and blocks on 403',
      () async {
        await HttpOverrides.runWithHttpOverrides(() async {
          // 1. Plain HTTP same-origin keep-alive redirect.
          final httpOrigin = await HttpServer.bind(
            InternetAddress.loopbackIPv4,
            0,
          );
          addTearDown(() => httpOrigin.close(force: true));
          httpOrigin.listen((req) async {
            if (req.uri.path == '/step1') {
              req.response.statusCode = 302;
              req.response.persistentConnection = true;
              req.response.headers.set(
                HttpHeaders.connectionHeader,
                'keep-alive',
              );
              req.response.headers.set(HttpHeaders.locationHeader, '/step2');
              await req.response.close();
            } else {
              req.response
                ..statusCode = 200
                ..write('should-be-blocked');
              await req.response.close();
            }
          });

          final httpProxy = await _MockConnectProxy.start((
            client,
            connect,
            index,
          ) async {
            if (index == 1) {
              client.add(
                ascii.encode(
                  'HTTP/1.1 403 Forbidden\r\nContent-Length: 7\r\nConnection: close\r\n\r\nBlocked',
                ),
              );
              await client.flush();
              await client.close();
              return;
            }
            await _tunnelToLocalPort(client, httpOrigin.port);
          });
          addTearDown(httpProxy.close);

          final httpClient = DartSubscriptionHttpClient();
          await expectLater(
            httpClient.fetchBody(
              Uri.parse('http://same-origin.example.test/step1'),
              route: SubscriptionFetchRoute.localHttpProxy(
                port: httpProxy.port,
              ),
            ),
            throwsA(
              isA<SubscriptionException>()
                  .having((e) => e.code, 'code', SubscriptionErrorCode.network)
                  .having(
                    (e) => e.message,
                    'message',
                    'Blocked redirect to private network address',
                  ),
            ),
          );
          expect(httpProxy.connects, hasLength(2));
          expect(
            httpProxy.connects[0].headers['x-tf-target-policy'],
            'no-restricted',
          );
          expect(
            httpProxy.connects[1].headers['x-tf-target-policy'],
            'public-only',
          );

          // 2. HTTPS same-origin keep-alive redirect.
          final tlsServer = await HttpServer.bindSecure(
            InternetAddress.loopbackIPv4,
            0,
            _serverTlsContext(),
          );
          addTearDown(() => tlsServer.close(force: true));
          tlsServer.listen((req) async {
            if (req.uri.path == '/step1') {
              req.response.statusCode = 302;
              req.response.persistentConnection = true;
              req.response.headers.set(
                HttpHeaders.connectionHeader,
                'keep-alive',
              );
              req.response.headers.set(HttpHeaders.locationHeader, '/step2');
              await req.response.close();
            } else {
              req.response
                ..statusCode = 200
                ..write('tls-step2');
              await req.response.close();
            }
          });

          final httpsProxy = await _MockConnectProxy.start((
            client,
            connect,
            index,
          ) async {
            if (index == 1) {
              client.add(
                ascii.encode(
                  'HTTP/1.1 403 Forbidden\r\nContent-Length: 7\r\nConnection: close\r\n\r\nBlocked',
                ),
              );
              await client.flush();
              await client.close();
              return;
            }
            await _tunnelToLocalPort(client, tlsServer.port);
          });
          addTearDown(httpsProxy.close);

          final httpsClient = DartSubscriptionHttpClient(
            securityContext: _trustedClientTlsContext(),
          );
          await expectLater(
            httpsClient.fetchBody(
              Uri.parse('https://sub.example.test:${tlsServer.port}/step1'),
              route: SubscriptionFetchRoute.localHttpProxy(
                port: httpsProxy.port,
              ),
            ),
            throwsA(
              isA<SubscriptionException>()
                  .having((e) => e.code, 'code', SubscriptionErrorCode.network)
                  .having(
                    (e) => e.message,
                    'message',
                    'Blocked redirect to private network address',
                  ),
            ),
          );
          expect(httpsProxy.connects, hasLength(2));
          expect(
            httpsProxy.connects[0].headers['x-tf-target-policy'],
            'no-restricted',
          );
          expect(
            httpsProxy.connects[1].headers['x-tf-target-policy'],
            'public-only',
          );
        }, _PassthroughHttpOverrides());
      },
    );
  });
}
