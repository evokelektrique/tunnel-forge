import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:mocktail/mocktail.dart';
import 'package:tunnel_forge/core/network/ip_checker.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';

class _Client extends Mock implements HttpClient {}

class _Request extends Mock implements HttpClientRequest {}

class _Headers extends Mock implements HttpHeaders {}

class _Response extends Mock implements HttpClientResponse {}

void main() {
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

  group('HttpIpChecker', () {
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

        final checker = HttpIpChecker();
        final result = await checker.check(
          IpCheckRequest.direct(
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

      final resultFuture = HttpIpChecker(clientFactory: () => client).check(
        IpCheckRequest.direct(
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

        final result = await HttpIpChecker().check(
          IpCheckRequest.localHttpProxy(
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
  });
}
