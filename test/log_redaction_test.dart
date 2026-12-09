import 'package:flutter_test/flutter_test.dart';
import 'package:tunnel_forge/features/home/domain/log_redaction.dart';

void main() {
  test('leaves plain diagnostic messages and local IPv4 visible', () {
    expect(
      redactLogMessage('vpn ready clientIpv4=10.0.0.2'),
      'vpn ready clientIpv4=10.0.0.2',
    );
    expect(
      redactLogMessage('timestamp 2026-01-02T03:04:05.123Z'),
      'timestamp 2026-01-02T03:04:05.123Z',
    );
  });

  test(
    'redacts underscore compound secret keys, comma secrets, and IPv6 addresses',
    () {
      final redacted = redactLogMessage(
        'api_key=sec123,456 access_token=tok_a,tok_b host=2001:db8::1 peer=[2001:db8::2]:443 mapped=::ffff:192.0.2.1',
      );
      expect(redacted, isNot(contains('sec123')));
      expect(redacted, isNot(contains(',456')));
      expect(redacted, isNot(contains('tok_a')));
      expect(redacted, isNot(contains('tok_b')));
      expect(redacted, isNot(contains('2001:db8::1')));
      expect(redacted, isNot(contains('2001:db8::2')));
      expect(redacted, isNot(contains('192.0.2.1')));
      expect(redacted, contains('api_key=[REDACTED]'));
      expect(redacted, contains('access_token=[REDACTED]'));
      expect(redacted, contains('host=[REDACTED_HOST]'));
      expect(redacted, isNot(contains('[REDACTED_HOST]:1')));
      expect(redacted, contains('peer=[REDACTED_HOST]:443'));
    },
  );

  test(
    'redacts NAT64, mapped IPv6, colon boundaries, and exempts ::1 only',
    () {
      final redacted = redactLogMessage(
        'peerIpv6=2001:db8::5 localIpv6=fd00::7 remoteIpv6=fe80::9 '
        'nat64=64:ff9b::198.51.100.8 bracket=[::ffff:198.51.100.9]:443 '
        'key:2001:db8::aa 2001:db8::bb: loop=::1 loopBracket=[::1]:8080',
      );
      expect(redacted, isNot(contains('198.51.100.8')));
      expect(redacted, isNot(contains('198.51.100.9')));
      expect(redacted, isNot(contains('2001:db8::5')));
      expect(redacted, isNot(contains('fd00::7')));
      expect(redacted, isNot(contains('fe80::9')));
      expect(redacted, isNot(contains('2001:db8::aa')));
      expect(redacted, isNot(contains('2001:db8::bb')));
      expect(redacted, contains('peerIpv6=[REDACTED_HOST]'));
      expect(redacted, contains('localIpv6=[REDACTED_HOST]'));
      expect(redacted, contains('remoteIpv6=[REDACTED_HOST]'));
      expect(redacted, contains('loop=::1'));
      expect(redacted, contains('loopBracket=[::1]:8080'));
    },
  );

  test('redacts PEM certificate/key blocks and certificate field keys', () {
    const sample =
        'clientCert=abc clientKey=def caCert=ghi passphrase=secretpw '
        '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY----- '
        '-----BEGIN CERTIFICATE-----\nMIIDXTCCAkWgAwIBAgIJALa\n-----END CERTIFICATE-----';
    final redacted = redactLogMessage(sample);
    expect(redacted, isNot(contains('MIIEvQIBADAN')));
    expect(redacted, isNot(contains('MIIDXTCCAkWg')));
    expect(redacted, isNot(contains('secretpw')));
    expect(redacted, contains('[REDACTED_PEM]'));
    expect(redacted, contains('clientCert=[REDACTED]'));
    expect(redacted, contains('clientKey=[REDACTED]'));
    expect(redacted, contains('caCert=[REDACTED]'));
    expect(redacted, contains('passphrase=[REDACTED]'));
  });

  test('redacts two DNS servers, spaced usernames, and quoted JSON keys', () {
    final redacted = redactLogMessage(
      'Profile: server=vpn.corp.example user="alice smith" dns="dns1.corp[UDP],dns2.corp[DoH]" '
      'json={"password":"secretpw","server":"hidden.example.com","uri":"https://a.example/x"}',
    );
    expect(redacted, isNot(contains('vpn.corp.example')));
    expect(redacted, isNot(contains('alice')));
    expect(redacted, isNot(contains('smith')));
    expect(redacted, isNot(contains('dns1.corp')));
    expect(redacted, isNot(contains('dns2.corp')));
    expect(redacted, isNot(contains('secretpw')));
    expect(redacted, isNot(contains('hidden.example.com')));
    expect(redacted, isNot(contains('a.example')));
    expect(redacted, contains('user="[REDACTED]"'));
    expect(redacted, contains('dns="[REDACTED_HOST]"'));
    expect(redacted, contains('"password":"[REDACTED]"'));
    expect(redacted, contains('"server":"[REDACTED_HOST]"'));
  });
}
