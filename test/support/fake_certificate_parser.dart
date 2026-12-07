import 'dart:typed_data';

import 'package:tunnel_forge/features/profiles/data/certificate_parser.dart';

class FakeCertificateParser implements CertificateParser {
  FakeCertificateParser({
    this.onParsePkcs12,
    this.onParseX509Cert,
    this.onParsePrivateKey,
  });

  Future<ParsedPkcs12Result> Function(Uint8List bytes, {String? password})?
  onParsePkcs12;
  Future<ParsedX509CertResult> Function(Uint8List bytes)? onParseX509Cert;
  Future<String> Function(
    Uint8List bytes, {
    String? password,
    String? expectedCertPem,
  })?
  onParsePrivateKey;

  @override
  Future<ParsedPkcs12Result> parsePkcs12(Uint8List bytes, {String? password}) {
    final handler = onParsePkcs12;
    if (handler != null) return handler(bytes, password: password);
    return Future<ParsedPkcs12Result>.value(
      const ParsedPkcs12Result(
        clientCertPem:
            '-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----',
        clientKeyPem:
            '-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----',
        caCertPem: '-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----',
        clientCertSummary: 'CN=client',
        caCertSummary: 'CN=ca',
      ),
    );
  }

  @override
  Future<ParsedX509CertResult> parseX509Cert(Uint8List bytes) {
    final handler = onParseX509Cert;
    if (handler != null) return handler(bytes);
    return Future<ParsedX509CertResult>.value(
      const ParsedX509CertResult(
        certPem: '-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----',
        summary: 'CN=cert',
      ),
    );
  }

  @override
  Future<String> parsePrivateKey(
    Uint8List bytes, {
    String? password,
    String? expectedCertPem,
  }) {
    final handler = onParsePrivateKey;
    if (handler != null) {
      return handler(
        bytes,
        password: password,
        expectedCertPem: expectedCertPem,
      );
    }
    return Future<String>.value(
      '-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----',
    );
  }
}
