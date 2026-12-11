import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:mocktail/mocktail.dart';
import 'package:tunnel_forge/core/network/dual_stack_http_probe.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';

class _Client extends Mock implements HttpClient {}

class _Request extends Mock implements HttpClientRequest {}

class _Headers extends Mock implements HttpHeaders {}

class _Response extends Mock implements HttpClientResponse {}

void main() {
  group('DualStackHttpProbe — connectivity ping', () {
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

        final result = await DualStackHttpProbe(
          clientFactory: () => client,
        ).ping(NetworkProbeRequest.direct(url: uri.toString()));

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

      final result = await DualStackHttpProbe(
        clientFactory: () => client,
      ).ping(NetworkProbeRequest.direct(url: uri.toString()));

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

        final resultFuture = DualStackHttpProbe(clientFactory: () => client)
            .ping(
              NetworkProbeRequest.direct(url: uri.toString()),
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
      'authenticates HTTP proxy CONNECT when proxy credentials are provided even if tunnel stack is unknown',
      () async {
        final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(server.close);
        final expectedAuth =
            'Basic ${base64Encode(utf8.encode('user:secret'))}';
        final connectAuthSeen = <String?>[];

        unawaited(() async {
          await for (final socket in server) {
            unawaited(() async {
              final iterator = StreamIterator<List<int>>(socket);
              final buf = <int>[];
              while (await iterator.moveNext()) {
                buf.addAll(iterator.current);
                if (utf8
                    .decode(buf, allowMalformed: true)
                    .contains('\r\n\r\n')) {
                  break;
                }
              }
              final headerBlock = utf8.decode(buf, allowMalformed: true);
              final lines = headerBlock.split('\r\n');
              expect(lines.first, startsWith('CONNECT example.com:80 '));
              String? authHeader;
              for (final line in lines) {
                final idx = line.indexOf(':');
                if (idx > 0 &&
                    line.substring(0, idx).trim().toLowerCase() ==
                        'proxy-authorization') {
                  authHeader = line.substring(idx + 1).trim();
                }
              }
              connectAuthSeen.add(authHeader);
              socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
              await socket.flush();
              // Read inner HTTP GET request and reply with 204.
              buf.clear();
              while (await iterator.moveNext()) {
                buf.addAll(iterator.current);
                if (utf8
                    .decode(buf, allowMalformed: true)
                    .contains('\r\n\r\n')) {
                  break;
                }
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

        final result = await DualStackHttpProbe().ping(
          NetworkProbeRequest.localHttpProxy(
            url: 'http://example.com/generate_204',
            proxyPort: server.port,
            proxyUsername: 'user',
            proxyPassword: 'secret',
          ),
        );

        expect(result.reachable, isTrue);
        expect(result.statusCode, 204);
        expect(connectAuthSeen, [expectedAuth, expectedAuth]);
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
                buffer.write(
                  utf8.decode(iterator.current, allowMalformed: true),
                );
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
                reqBuf.write(
                  utf8.decode(iterator.current, allowMalformed: true),
                );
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

        final dual = await DualStackHttpProbe().ping(
          NetworkProbeRequest.localHttpProxy(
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
          seenAuth.every(
            (h) => h == 'Basic ${base64Encode(utf8.encode('u:p'))}',
          ),
          isTrue,
        );

        seenFamilies.clear();
        final v6Only = await DualStackHttpProbe().ping(
          NetworkProbeRequest.localHttpProxy(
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

              if (headerEnd != -1 && headerEnd < headerBuf.length) {
                clientHelloBytes.addAll(headerBuf.sublist(headerEnd));
              }
              while (clientHelloBytes.length < 5 && await iterator.moveNext()) {
                clientHelloBytes.addAll(iterator.current);
              }
              // Reply with a TLS 1.2 fatal handshake_failure alert.
              socket.add(const <int>[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
              await socket.flush();
              await iterator.cancel();
              await socket.close();
            }());
          }
        }());

        final result = await DualStackHttpProbe().ping(
          NetworkProbeRequest.localHttpProxy(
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
  });

  group('parseIpCheckResponseBody', () {
    test('parses plain text IPv4 and canonicalizes IPv6', () {
      expect(
        parseIpCheckResponseBody(
          '193.32.127.158\n',
          expectedFamily: InternetAddressType.IPv4,
        ),
        '193.32.127.158',
      );
      expect(
        parseIpCheckResponseBody(
          '2001:0DB8:0000:0000:0000:0000:0000:0001\n',
          expectedFamily: InternetAddressType.IPv6,
        ),
        '2001:db8::1',
      );
    });

    test('parses JSON {"ip": ...} and trace ip=... responses', () {
      expect(
        parseIpCheckResponseBody(
          '{"ip":"198.51.100.7"}',
          expectedFamily: InternetAddressType.IPv4,
        ),
        '198.51.100.7',
      );
      expect(
        parseIpCheckResponseBody(
          'fl=123\nip=2001:db8::42\nts=1.2\n',
          expectedFamily: InternetAddressType.IPv6,
        ),
        '2001:db8::42',
      );
    });

    test('rejects mismatched IP family, HTML, and oversized payloads', () {
      expect(
        parseIpCheckResponseBody(
          '198.51.100.7',
          expectedFamily: InternetAddressType.IPv6,
        ),
        isNull,
      );
      expect(
        parseIpCheckResponseBody(
          '2001:db8::1',
          expectedFamily: InternetAddressType.IPv4,
        ),
        isNull,
      );
      expect(
        parseIpCheckResponseBody(
          '<html><body>198.51.100.7</body></html>',
          expectedFamily: InternetAddressType.IPv4,
        ),
        isNull,
      );
      expect(
        parseIpCheckResponseBody(
          '1' * 9000,
          expectedFamily: InternetAddressType.IPv4,
        ),
        isNull,
      );
    });
  });

  group('DualStackHttpProbe — external IP check', () {
    test(
      'direct probe parses response and respects ipv4Only / cancel',
      () async {
        final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(server.close);
        server.listen((req) async {
          req.response
            ..statusCode = HttpStatus.ok
            ..write('203.0.113.9\n');
          await req.response.close();
        });

        final result = await DualStackHttpProbe().checkIp(
          NetworkProbeRequest.direct(
            url: 'http://127.0.0.1:${server.port}/ip',
            tunnelIpStack: TunnelIpStack.dualStack,
          ),
        );
        expect(result.ipv4?.ok, isTrue);
        expect(result.ipv4?.ip, '203.0.113.9');
        expect(result.ipv6, isNull);
      },
    );

    test('direct cancelSignal closes client immediately', () async {
      final client = _Client();
      final request = _Request();
      final headers = _Headers();
      final uri = Uri.parse('https://api64.ipify.org');
      final pendingResponse = Completer<_Response>();
      final cancelCompleter = Completer<void>();

      when(() => client.getUrl(uri)).thenAnswer((_) async => request);
      when(() => request.headers).thenReturn(headers);
      when(() => request.close()).thenAnswer((_) => pendingResponse.future);

      final resultFuture = DualStackHttpProbe(clientFactory: () => client)
          .checkIp(
            NetworkProbeRequest.direct(
              url: uri.toString(),
              tunnelIpStack: TunnelIpStack.ipv4Only,
            ),
            cancelSignal: cancelCompleter.future,
          );

      cancelCompleter.complete();
      final result = await resultFuture;

      expect(result.hasAnyIp, isFalse);
      expect(result.ipv4?.error, 'Cancelled');
      verify(() => client.close(force: true)).called(1);
    });

    test(
      'proxy CONNECT sends X-TF-IP-Family for both families and parses chunked + redirect responses',
      () async {
        final proxyServer = await ServerSocket.bind(
          InternetAddress.loopbackIPv4,
          0,
        );
        addTearDown(proxyServer.close);

        final familiesSeen = <String>[];
        Future<String> readHeaderBlock(
          StreamIterator<List<int>> iterator,
          List<int> leftover,
        ) async {
          while (true) {
            for (var i = 0; i <= leftover.length - 4; i++) {
              if (leftover[i] == 13 &&
                  leftover[i + 1] == 10 &&
                  leftover[i + 2] == 13 &&
                  leftover[i + 3] == 10) {
                final header = utf8.decode(
                  leftover.sublist(0, i),
                  allowMalformed: true,
                );
                leftover.removeRange(0, i + 4);
                return header;
              }
            }
            if (!await iterator.moveNext()) {
              return utf8.decode(leftover, allowMalformed: true);
            }
            leftover.addAll(iterator.current);
          }
        }

        proxyServer.listen((socket) async {
          final iterator = StreamIterator<List<int>>(socket);
          final leftover = <int>[];
          final connectHeader = await readHeaderBlock(iterator, leftover);
          String? family;
          for (final line in connectHeader.split('\r\n')) {
            final idx = line.indexOf(':');
            if (idx > 0 &&
                line.substring(0, idx).trim().toLowerCase() ==
                    'x-tf-ip-family') {
              family = line.substring(idx + 1).trim();
            }
          }
          if (family != null) familiesSeen.add(family);
          socket.add(
            ascii.encode('HTTP/1.1 200 Connection Established\r\n\r\n'),
          );
          await socket.flush();

          final reqHeader = await readHeaderBlock(iterator, leftover);
          final reqFirstLine = reqHeader.split('\r\n').first;

          if (family == 'ipv4' && reqFirstLine.startsWith('GET /start ')) {
            socket.add(
              ascii.encode(
                'HTTP/1.1 302 Found\r\n'
                'Location: /final\r\n'
                'Content-Length: 0\r\n'
                '\r\n',
              ),
            );
            await socket.flush();
            await socket.close();
            return;
          }

          if (family == 'ipv4') {
            const payload = '{"ip":"198.51.100.10"}';
            final hexLen = payload.length.toRadixString(16);
            socket.add(
              ascii.encode(
                'HTTP/1.1 200 OK\r\n'
                'Transfer-Encoding: chunked\r\n'
                '\r\n'
                '$hexLen\r\n$payload\r\n0\r\n\r\n',
              ),
            );
          } else {
            const payload = '2001:db8::99\n';
            socket.add(
              ascii.encode(
                'HTTP/1.1 200 OK\r\n'
                'Content-Length: ${payload.length}\r\n'
                '\r\n'
                '$payload',
              ),
            );
          }
          await socket.flush();
          await socket.close();
        });

        final result = await DualStackHttpProbe().checkIp(
          NetworkProbeRequest.localHttpProxy(
            url: 'http://example.com/start',
            proxyPort: proxyServer.port,
            tunnelIpStack: TunnelIpStack.dualStack,
          ),
        );

        expect(familiesSeen, containsAll(<String>['ipv4', 'ipv6']));
        expect(result.ipv4?.ok, isTrue);
        expect(result.ipv4?.ip, '198.51.100.10');
        expect(result.ipv6?.ok, isTrue);
        expect(result.ipv6?.ip, '2001:db8::99');
      },
    );

    test(
      'dual-stack ping promotes IPv6 success when IPv4 fails and SocketHeaderReader caps >64 KiB',
      () async {
        final proxyServer = await ServerSocket.bind(
          InternetAddress.loopbackIPv4,
          0,
        );
        addTearDown(proxyServer.close);

        unawaited(() async {
          await for (final socket in proxyServer) {
            unawaited(() async {
              final iterator = StreamIterator<List<int>>(socket);
              final buf = <int>[];
              while (await iterator.moveNext()) {
                buf.addAll(iterator.current);
                if (utf8
                    .decode(buf, allowMalformed: true)
                    .contains('\r\n\r\n')) {
                  break;
                }
              }
              final headerBlock = utf8.decode(buf, allowMalformed: true);
              if (headerBlock.toLowerCase().contains('x-tf-ip-family: ipv4')) {
                socket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n');
              } else {
                socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
                await socket.flush();
                buf.clear();
                while (await iterator.moveNext()) {
                  buf.addAll(iterator.current);
                  if (utf8
                      .decode(buf, allowMalformed: true)
                      .contains('\r\n\r\n')) {
                    break;
                  }
                }
                socket.write(
                  'HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n',
                );
              }
              await socket.flush();
              await iterator.cancel();
              await socket.close();
            }());
          }
        }());

        final result = await DualStackHttpProbe().ping(
          NetworkProbeRequest.localHttpProxy(
            url: 'http://example.com/generate_204',
            proxyPort: proxyServer.port,
            tunnelIpStack: TunnelIpStack.dualStack,
          ),
        );
        expect(result.reachable, isTrue);
        expect(result.ipv4?.reachable, isFalse);
        expect(result.ipv6?.reachable, isTrue);

        // Verify SocketHeaderReader enforces 64 KiB header cap.
        final oversizedServer = await ServerSocket.bind(
          InternetAddress.loopbackIPv4,
          0,
        );
        addTearDown(oversizedServer.close);
        unawaited(() async {
          final clientSock = await oversizedServer.first;
          clientSock.add(
            ascii.encode('HTTP/1.1 200 OK\r\nX-Pad: ${'a' * (65 * 1024)}'),
          );
          await clientSock.flush();
          await clientSock.close();
        }());
        final s = await Socket.connect(
          InternetAddress.loopbackIPv4,
          oversizedServer.port,
        );
        addTearDown(s.destroy);
        final reader = SocketHeaderReader(s);
        await expectLater(
          reader.readStatusCode(const Duration(seconds: 2)),
          throwsA(isA<HttpException>()),
        );
      },
    );
  });
}
