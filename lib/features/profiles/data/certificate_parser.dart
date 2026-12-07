import 'package:flutter/services.dart';

import 'package:tunnel_forge/features/tunnel/data/vpn_contract.dart';

/// Result of parsing a PKCS#12 (.p12/.pfx) certificate bundle on Android.
class ParsedPkcs12Result {
  const ParsedPkcs12Result({
    required this.clientCertPem,
    required this.clientKeyPem,
    required this.caCertPem,
    required this.clientCertSummary,
    required this.caCertSummary,
  });

  final String clientCertPem;
  final String clientKeyPem;
  final String caCertPem;
  final String clientCertSummary;
  final String caCertSummary;
}

/// Result of parsing an X.509 PEM/DER certificate file on Android.
class ParsedX509CertResult {
  const ParsedX509CertResult({required this.certPem, required this.summary});

  final String certPem;
  final String summary;
}

/// Structured error returned by native certificate/key parsers.
class CertificateParseException implements Exception {
  const CertificateParseException(this.code, [this.message]);

  static const String wrongPassword = 'wrong_password';
  static const String noRsaKey = 'no_rsa_key';
  static const String keyMismatch = 'key_mismatch';
  static const String invalidFormat = 'invalid_format';

  final String code;
  final String? message;
}

/// Injectable platform seam for parsing PKCS#12 bundles, X.509 certs, and RSA keys.
abstract class CertificateParser {
  Future<ParsedPkcs12Result> parsePkcs12(Uint8List bytes, {String? password});

  Future<ParsedX509CertResult> parseX509Cert(Uint8List bytes);

  Future<String> parsePrivateKey(
    Uint8List bytes, {
    String? password,
    String? expectedCertPem,
  });
}

/// Production [CertificateParser] backed by the Android VPN method channel.
class MethodChannelCertificateParser implements CertificateParser {
  const MethodChannelCertificateParser({MethodChannel? channel})
    : _channel = channel ?? _defaultChannel;

  static const MethodChannel _defaultChannel = MethodChannel(
    VpnContract.channel,
  );

  final MethodChannel _channel;

  @override
  Future<ParsedPkcs12Result> parsePkcs12(
    Uint8List bytes, {
    String? password,
  }) async {
    try {
      final raw = await _channel.invokeMethod<Object>(
        VpnContract.parsePkcs12,
        <String, Object?>{
          VpnContract.argCertBytes: bytes,
          VpnContract.argCertPassword: ?password,
        },
      );
      if (raw is! Map) {
        throw const CertificateParseException(
          CertificateParseException.invalidFormat,
        );
      }
      return ParsedPkcs12Result(
        clientCertPem: raw[VpnContract.argClientCertPem]?.toString() ?? '',
        clientKeyPem: raw[VpnContract.argClientKeyPem]?.toString() ?? '',
        caCertPem: raw[VpnContract.argCaCertPem]?.toString() ?? '',
        clientCertSummary:
            raw[VpnContract.argClientCertSummary]?.toString() ?? '',
        caCertSummary: raw[VpnContract.argCaCertSummary]?.toString() ?? '',
      );
    } on PlatformException catch (error) {
      throw CertificateParseException(error.code, error.message);
    } on MissingPluginException {
      throw const CertificateParseException(
        CertificateParseException.invalidFormat,
      );
    }
  }

  @override
  Future<ParsedX509CertResult> parseX509Cert(Uint8List bytes) async {
    try {
      final raw = await _channel.invokeMethod<Object>(
        VpnContract.parseX509Cert,
        <String, Object?>{VpnContract.argCertBytes: bytes},
      );
      if (raw is! Map) {
        throw const CertificateParseException(
          CertificateParseException.invalidFormat,
        );
      }
      return ParsedX509CertResult(
        certPem: raw[VpnContract.argCertPem]?.toString() ?? '',
        summary: raw[VpnContract.argCertSummary]?.toString() ?? '',
      );
    } on PlatformException catch (error) {
      throw CertificateParseException(error.code, error.message);
    } on MissingPluginException {
      throw const CertificateParseException(
        CertificateParseException.invalidFormat,
      );
    }
  }

  @override
  Future<String> parsePrivateKey(
    Uint8List bytes, {
    String? password,
    String? expectedCertPem,
  }) async {
    try {
      final raw = await _channel
          .invokeMethod<Object>(VpnContract.parsePrivateKey, <String, Object?>{
            VpnContract.argCertBytes: bytes,
            VpnContract.argCertPassword: ?password,
            if (expectedCertPem != null && expectedCertPem.isNotEmpty)
              VpnContract.argClientCertPem: expectedCertPem,
          });
      if (raw is! Map) {
        throw const CertificateParseException(
          CertificateParseException.invalidFormat,
        );
      }
      final keyPem = raw[VpnContract.argKeyPem]?.toString() ?? '';
      if (keyPem.isEmpty) {
        throw const CertificateParseException(
          CertificateParseException.invalidFormat,
        );
      }
      return keyPem;
    } on PlatformException catch (error) {
      throw CertificateParseException(error.code, error.message);
    } on MissingPluginException {
      throw const CertificateParseException(
        CertificateParseException.invalidFormat,
      );
    }
  }
}
