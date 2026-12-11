import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:tunnel_forge/core/network/ip_address_utils.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_http_client.dart';
import 'package:tunnel_forge/features/subscriptions/domain/subscription_models.dart';

void main() {
  group('ip_address_utils RFC 5952 and formatting', () {
    test('canonicalizes IPv6 literals per RFC 5952 and rejects zone IDs', () {
      expect(
        canonicalizeIpLiteral('2001:0DB8:0000:0000:0000:0000:0000:0001'),
        '2001:db8::1',
      );
      expect(canonicalizeIpLiteral('[2001:0db8::0001]'), '2001:db8::1');
      // Single zero hextet must not be compressed per RFC 5952 section 4.2.2
      expect(
        canonicalizeIpLiteral('2001:db8:0:1:1:1:1:1'),
        '2001:db8:0:1:1:1:1:1',
      );
      // Equal-length zero runs compress leftmost per RFC 5952 section 4.2.3
      expect(canonicalizeIpLiteral('2001:0:0:1:0:0:0:1'), '2001:0:0:1::1');
      expect(canonicalizeIpLiteral('2001:0:0:1:1:0:0:1'), '2001::1:1:0:0:1');
      expect(canonicalizeIpLiteral('fe80::1%wlan0'), isNull);
      expect(canonicalizeIpLiteral('[fe80::1%eth0]'), isNull);
      expect(isIpv6Literal('2606:4700:4700::1111'), isTrue);
      expect(isIpv6Literal('1.1.1.1'), isFalse);
      expect(isIpv4Literal('1.1.1.1'), isTrue);
      expect(isIpv4Literal('1.0.0.1'), isTrue);
      expect(parseIpv4Literal('01.1.1.1'), isNull);
      expect(parseIpv4Literal('001.1.1.1'), isNull);
      expect(parseIpv4Literal('00.0.0.1'), isNull);
      expect(formatHostForUri('2001:0db8::1'), '[2001:db8::1]');
      expect(formatHostPort('2001:0db8::1', 8080), '[2001:db8::1]:8080');
      expect(formatHostPort('127.0.0.1', 8080), '127.0.0.1:8080');
    });

    test(
      'classifySsrfAddress covers embedded IPv4 and special IPv6 ranges',
      () {
        SsrfAddressClass classify(String literal) =>
            classifySsrfAddress(InternetAddress(literal));

        expect(classify('93.184.216.34'), SsrfAddressClass.publicUnicast);
        expect(
          classify('2606:4700:4700::1111'),
          SsrfAddressClass.publicUnicast,
        );
        expect(classify('127.0.0.1'), SsrfAddressClass.loopback);
        expect(classify('::1'), SsrfAddressClass.loopback);
        expect(classify('::ffff:127.0.0.1'), SsrfAddressClass.loopback);
        expect(classify('64:ff9b::127.0.0.1'), SsrfAddressClass.loopback);
        expect(classify('2002:7f00:0001::1'), SsrfAddressClass.loopback);

        expect(classify('10.0.0.1'), SsrfAddressClass.privateNetwork);
        expect(classify('100.64.0.1'), SsrfAddressClass.privateNetwork);
        expect(classify('fd12:3456:789a::1'), SsrfAddressClass.privateNetwork);
        expect(classify('64:ff9b::10.0.0.1'), SsrfAddressClass.privateNetwork);
        expect(classify('::10.0.0.1'), SsrfAddressClass.privateNetwork);

        expect(classify('0.1.2.3'), SsrfAddressClass.alwaysBlocked);
        expect(classify('169.254.169.254'), SsrfAddressClass.alwaysBlocked);
        expect(classify('224.0.0.1'), SsrfAddressClass.alwaysBlocked);
        expect(classify('::'), SsrfAddressClass.alwaysBlocked);
        expect(classify('fe80::1'), SsrfAddressClass.alwaysBlocked);
        expect(classify('fec0::1'), SsrfAddressClass.alwaysBlocked);
        expect(classify('ff02::1'), SsrfAddressClass.alwaysBlocked);
        expect(
          classify('::ffff:0:169.254.169.254'),
          SsrfAddressClass.alwaysBlocked,
        );
        expect(classify('2001:db8::1'), SsrfAddressClass.alwaysBlocked);
      },
    );

    test(
      'isUsableDnsIpAddress allows public and private VPN ranges and blocks special ranges',
      () {
        for (final usable in [
          '1.1.1.1',
          '1.0.0.1',
          '10.0.0.53',
          '172.16.0.1',
          '192.168.1.1',
          '100.64.0.1',
          '2606:4700:4700::1111',
          'fd00::53',
        ]) {
          expect(
            isUsableDnsIpAddress(InternetAddress(usable)),
            isTrue,
            reason: 'Expected usable DNS IP: $usable',
          );
        }

        for (final blocked in [
          '0.0.0.0',
          '0.1.2.3',
          '127.0.0.1',
          '169.254.1.1',
          '224.0.0.1',
          '255.255.255.255',
          '::',
          '::1',
          'fe80::1',
          'ff02::1',
          '::ffff:1.1.1.1',
          '::1.1.1.1',
        ]) {
          expect(
            isUsableDnsIpAddress(InternetAddress(blocked)),
            isFalse,
            reason: 'Expected blocked DNS IP: $blocked',
          );
        }
      },
    );

    test('subscription redirect validation blocks IPv6 SSRF vectors', () async {
      final initial = Uri.parse('https://example.com/sub.txt');
      for (final blocked in [
        'https://[::1]/sub.txt',
        'https://[fe80::1]/sub.txt',
        'https://[ff02::1]/sub.txt',
        'https://[::ffff:127.0.0.1]/sub.txt',
        'https://[64:ff9b::10.0.0.1]/sub.txt',
        'https://[2002:7f00:0001::1]/sub.txt',
        'https://[fd00::1]/sub.txt',
      ]) {
        await expectLater(
          DartSubscriptionHttpClient.validateRedirectTarget(
            Uri.parse(blocked),
            previousUri: initial,
            initialUri: initial,
          ),
          throwsA(
            isA<SubscriptionException>().having(
              (e) => e.code,
              'code',
              SubscriptionErrorCode.network,
            ),
          ),
        );
      }
    });
  });
}
