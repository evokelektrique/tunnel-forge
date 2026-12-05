import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:mocktail/mocktail.dart';
import 'package:tunnel_forge/core/network/connectivity_checker.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';

class _Client extends Mock implements HttpClient {}

class _Request extends Mock implements HttpClientRequest {}

class _Response extends Mock implements HttpClientResponse {}

void main() {
  test(
    'latency excludes connection setup and response body download',
    () async {
      final client = _Client();
      final request = _Request();
      final response = _Response();
      final uri = Uri.parse('https://example.com/check');
      when(() => client.getUrl(uri)).thenAnswer((_) async {
        await Future<void>.delayed(const Duration(milliseconds: 150));
        return request;
      });
      when(request.close).thenAnswer((_) async {
        await Future<void>.delayed(const Duration(milliseconds: 30));
        return response;
      });
      when(() => response.statusCode).thenReturn(204);
      when(() => response.drain<void>()).thenAnswer((_) async {
        await Future<void>.delayed(const Duration(milliseconds: 150));
      });

      final result = await HttpConnectivityChecker(
        clientFactory: () => client,
      ).ping(ConnectivityPingRequest.direct(uri.toString()));

      expect(result.reachable, isTrue);
      expect(result.setupMs, greaterThanOrEqualTo(140));
      expect(result.latencyMs, greaterThanOrEqualTo(20));
      expect(
        result.totalMs! - result.setupMs! - result.latencyMs!,
        greaterThanOrEqualTo(140),
      );
      verify(() => client.close(force: true)).called(1);
    },
  );

  test('HTTP failures remain unreachable and close the client', () async {
    final client = _Client();
    final request = _Request();
    final response = _Response();
    final uri = Uri.parse('https://example.com/check');
    when(() => client.getUrl(uri)).thenAnswer((_) async => request);
    when(request.close).thenAnswer((_) async => response);
    when(() => response.statusCode).thenReturn(503);
    when(() => response.drain<void>()).thenAnswer((_) async {});

    final result = await HttpConnectivityChecker(
      clientFactory: () => client,
    ).ping(ConnectivityPingRequest.direct(uri.toString()));

    expect(result.reachable, isFalse);
    expect(result.statusCode, 503);
    expect(result.latencyMs, isNull);
    verify(() => client.close(force: true)).called(1);
  });

  test(
    'cancelSignal closes client immediately without waiting for response',
    () async {
      final client = _Client();
      final uri = Uri.parse('https://example.com/check');
      final pendingRequest = Completer<HttpClientRequest>();
      final cancelCompleter = Completer<void>();
      when(() => client.getUrl(uri)).thenAnswer((_) => pendingRequest.future);

      final resultFuture = HttpConnectivityChecker(clientFactory: () => client)
          .ping(
            ConnectivityPingRequest.direct(uri.toString()),
            cancelSignal: cancelCompleter.future,
          );

      cancelCompleter.complete();
      final result = await resultFuture;

      expect(result.reachable, isFalse);
      expect(result.error, 'Cancelled');
      verify(() => client.close(force: true)).called(1);
    },
  );

  test(
    'authenticates HTTP proxy challenges when proxy credentials are provided',
    () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      final expectedAuth = 'Basic ${base64Encode(utf8.encode('user:secret'))}';
      final authHeadersSeen = <String?>[];

      unawaited(() async {
        await for (final socket in server) {
          final buffer = StringBuffer();
          await for (final chunk in socket) {
            buffer.write(utf8.decode(chunk, allowMalformed: true));
            if (buffer.toString().contains('\r\n\r\n')) break;
          }
          final lines = buffer.toString().split('\r\n');
          String? authHeader;
          for (final line in lines) {
            final idx = line.indexOf(':');
            if (idx > 0 &&
                line.substring(0, idx).trim().toLowerCase() ==
                    'proxy-authorization') {
              authHeader = line.substring(idx + 1).trim();
            }
          }
          authHeadersSeen.add(authHeader);
          if (authHeader == expectedAuth) {
            socket.write(
              'HTTP/1.1 204 No Content\r\n'
              'Content-Length: 0\r\n'
              'Connection: close\r\n'
              '\r\n',
            );
          } else {
            socket.write(
              'HTTP/1.1 407 Proxy Authentication Required\r\n'
              'Proxy-Authenticate: Basic realm="TunnelForge"\r\n'
              'Content-Length: 0\r\n'
              'Connection: close\r\n'
              '\r\n',
            );
          }
          await socket.flush();
          await socket.close();
          if (authHeader == expectedAuth) break;
        }
      }());

      final result = await HttpConnectivityChecker().ping(
        ConnectivityPingRequest.localHttpProxy(
          url: 'http://example.com/generate_204',
          proxyPort: server.port,
          proxyUsername: 'user',
          proxyPassword: 'secret',
        ),
      );

      expect(result.reachable, isTrue);
      expect(result.statusCode, 204);
      expect(authHeadersSeen, [null, expectedAuth]);
    },
  );

  test(
    'proxy CONNECT sends X-TF-IP-Family for dualStack and ipv6Only probes',
    () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      final seenFamilies = <String>[];
      final seenAuth = <String?>[];

      unawaited(() async {
        await for (final socket in server) {
          unawaited(() async {
            final buffer = StringBuffer();
            final iterator = StreamIterator<List<int>>(socket);
            while (await iterator.moveNext()) {
              buffer.write(utf8.decode(iterator.current, allowMalformed: true));
              if (buffer.toString().contains('\r\n\r\n')) break;
            }
            final headers = buffer.toString().split('\r\n');
            String? family;
            String? auth;
            for (final line in headers) {
              final idx = line.indexOf(':');
              if (idx <= 0) continue;
              final key = line.substring(0, idx).trim().toLowerCase();
              final val = line.substring(idx + 1).trim();
              if (key == 'x-tf-ip-family') family = val;
              if (key == 'proxy-authorization') auth = val;
            }
            if (family != null) seenFamilies.add(family);
            seenAuth.add(auth);

            socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
            await socket.flush();

            final reqBuf = StringBuffer();
            while (await iterator.moveNext()) {
              reqBuf.write(utf8.decode(iterator.current, allowMalformed: true));
              if (reqBuf.toString().contains('\r\n\r\n')) break;
            }
            socket.write(
              'HTTP/1.1 204 No Content\r\n'
              'Content-Length: 0\r\n'
              'Connection: close\r\n'
              '\r\n',
            );
            await socket.flush();
            await iterator.cancel();
            await socket.close();
          }());
        }
      }());

      final dual = await HttpConnectivityChecker().ping(
        ConnectivityPingRequest.localHttpProxy(
          url: 'http://example.com/generate_204',
          proxyPort: server.port,
          proxyUsername: 'u',
          proxyPassword: 'p',
          tunnelIpStack: TunnelIpStack.dualStack,
        ),
      );
      expect(dual.reachable, isTrue);
      expect(dual.ipv4?.reachable, isTrue);
      expect(dual.ipv6?.reachable, isTrue);
      expect(seenFamilies, containsAll(['ipv4', 'ipv6']));
      expect(
        seenAuth.every((h) => h == 'Basic ${base64Encode(utf8.encode('u:p'))}'),
        isTrue,
      );

      seenFamilies.clear();
      final v6Only = await HttpConnectivityChecker().ping(
        ConnectivityPingRequest.localHttpProxy(
          url: 'http://example.com/generate_204',
          proxyPort: server.port,
          tunnelIpStack: TunnelIpStack.ipv6Only,
        ),
      );
      expect(v6Only.reachable, isTrue);
      expect(v6Only.ipv4, isNull);
      expect(v6Only.ipv6?.reachable, isTrue);
      expect(seenFamilies, ['ipv6']);
    },
  );

  test(
    'HTTPS proxy CONNECT keeps socket open across TLS upgrade handover',
    () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      final clientHelloBytes = <int>[];

      unawaited(() async {
        await for (final socket in server) {
          unawaited(() async {
            final headerBuf = <int>[];
            final iterator = StreamIterator<List<int>>(socket);
            var headerEnd = -1;
            while (await iterator.moveNext()) {
              headerBuf.addAll(iterator.current);
              for (var i = 0; i <= headerBuf.length - 4; i++) {
                if (headerBuf[i] == 13 &&
                    headerBuf[i + 1] == 10 &&
                    headerBuf[i + 2] == 13 &&
                    headerBuf[i + 3] == 10) {
                  headerEnd = i + 4;
                  break;
                }
              }
              if (headerEnd != -1) break;
            }
            socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
            await socket.flush();

            // Expect a TLS ClientHello (record type 0x16) on the same socket.
            if (headerEnd != -1 && headerEnd < headerBuf.length) {
              clientHelloBytes.addAll(headerBuf.sublist(headerEnd));
            }
            while (clientHelloBytes.length < 5 && await iterator.moveNext()) {
              clientHelloBytes.addAll(iterator.current);
            }
            // Reply with a TLS 1.2 fatal handshake_failure alert (0x15 03 03 00 02 02 28).
            // Proves the client's receive half stayed open across SecureSocket.secure.
            socket.add(const <int>[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
            await socket.flush();
            await iterator.cancel();
            await socket.close();
          }());
        }
      }());

      final result = await HttpConnectivityChecker().ping(
        ConnectivityPingRequest.localHttpProxy(
          url: 'https://example.com/generate_204',
          proxyPort: server.port,
          tunnelIpStack: TunnelIpStack.ipv4Only,
        ),
      );

      expect(clientHelloBytes, isNotEmpty);
      expect(clientHelloBytes.first, 0x16);
      expect(result.error, 'Handshake error in client');
    },
  );
}
