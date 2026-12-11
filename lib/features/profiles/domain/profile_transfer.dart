import 'dart:convert';
import 'dart:typed_data';

import 'package:tunnel_forge/core/network/ip_address_utils.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/data/profile_transfer_contract.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

enum ProfileTransferErrorCode {
  multipleProfiles,
  emptyTransfer,
  unsupportedTransfer,
  notJsonObject,
  unsupportedVersion,
  unsupportedProtocol,
  unsupportedIpsecAuth,
  pskRequired,
  clientCertRequired,
  unsupportedPppAuth,
  unsupportedMppe,
  unsupportedLcpExtensions,
  unsupportedSwCompression,
  unsupportedMultilink,
  incompatibleAuthAndMppe,
  bundleEmpty,
  entryNotJsonObject,
  invalidShareLink,
  tooManyDnsServers,
  serverRequired,
  invalidDns,
  manualDnsRequired,
  invalidIntField,
  invalidFlagField,
  missingField,
  ipv6ServerUnsupportedForPptp,
  ipv6ServerDisabledConflict,
  ipv6DnsDisabledConflict,
}

class ProfileTransferFormatException extends FormatException {
  const ProfileTransferFormatException(
    super.message, {
    required this.code,
    this.field,
    this.version,
    this.protocol,
    this.ipsecAuth,
    this.pppAuth,
    this.mppe,
    this.dnsHost,
    this.dnsProtocol,
  });

  final ProfileTransferErrorCode code;
  final String? field;
  final String? version;
  final String? protocol;
  final String? ipsecAuth;
  final String? pppAuth;
  final String? mppe;
  final String? dnsHost;
  final DnsProtocol? dnsProtocol;

  String localizedMessage(AppLocalizations t) {
    return switch (code) {
      ProfileTransferErrorCode.multipleProfiles =>
        t.profileTransferMultipleProfiles,
      ProfileTransferErrorCode.emptyTransfer => t.profileTransferEmpty,
      ProfileTransferErrorCode.unsupportedTransfer =>
        t.profileTransferUnsupported,
      ProfileTransferErrorCode.notJsonObject => t.profileTransferNotJsonObject,
      ProfileTransferErrorCode.unsupportedVersion =>
        t.profileTransferUnsupportedVersion(version ?? ''),
      ProfileTransferErrorCode.unsupportedProtocol =>
        t.profileTransferUnsupportedProtocol(protocol ?? ''),
      ProfileTransferErrorCode.unsupportedIpsecAuth =>
        t.profileTransferUnsupportedIpsecAuth(ipsecAuth ?? ''),
      ProfileTransferErrorCode.pskRequired => t.profileTransferPskRequired,
      ProfileTransferErrorCode.clientCertRequired =>
        t.profileTransferClientCertRequired,
      ProfileTransferErrorCode.unsupportedPppAuth =>
        t.profileTransferUnsupportedPppAuth(pppAuth ?? ''),
      ProfileTransferErrorCode.unsupportedMppe =>
        t.profileTransferUnsupportedMppe(mppe ?? ''),
      ProfileTransferErrorCode.unsupportedLcpExtensions =>
        t.profileTransferUnsupportedLcpExtensions(field ?? ''),
      ProfileTransferErrorCode.unsupportedSwCompression =>
        t.profileTransferUnsupportedSwCompression(field ?? ''),
      ProfileTransferErrorCode.unsupportedMultilink =>
        t.profileTransferUnsupportedMultilink(field ?? ''),
      ProfileTransferErrorCode.incompatibleAuthAndMppe =>
        t.profileTransferIncompatibleAuthAndMppe,
      ProfileTransferErrorCode.bundleEmpty => t.profileTransferBundleEmpty,
      ProfileTransferErrorCode.entryNotJsonObject =>
        t.profileTransferEntryNotJsonObject,
      ProfileTransferErrorCode.invalidShareLink =>
        t.profileTransferInvalidShareLink,
      ProfileTransferErrorCode.tooManyDnsServers =>
        t.profileTransferTooManyDnsServers,
      ProfileTransferErrorCode.serverRequired =>
        t.profileTransferServerRequired,
      ProfileTransferErrorCode.invalidDns =>
        Profile.validationMessageForDnsServer(
          field ?? 'DNS',
          dnsHost ?? '',
          dnsProtocol ?? DnsProtocol.dnsOverUdp,
          l10n: t,
        ),
      ProfileTransferErrorCode.manualDnsRequired =>
        t.profileTransferManualDnsRequired,
      ProfileTransferErrorCode.invalidIntField =>
        t.profileTransferInvalidIntField(field ?? ''),
      ProfileTransferErrorCode.invalidFlagField =>
        t.profileTransferInvalidFlagField(field ?? ''),
      ProfileTransferErrorCode.missingField => t.profileTransferMissingField(
        field ?? '',
      ),
      ProfileTransferErrorCode.ipv6ServerUnsupportedForPptp =>
        t.profileTransferIpv6ServerUnsupportedForPptp,
      ProfileTransferErrorCode.ipv6ServerDisabledConflict =>
        t.profileTransferIpv6ServerDisabledConflict,
      ProfileTransferErrorCode.ipv6DnsDisabledConflict =>
        t.profileTransferIpv6DnsDisabledConflict(field ?? 'DNS'),
    };
  }
}

class ProfileTransferEnvelope {
  const ProfileTransferEnvelope({
    required this.displayName,
    required this.server,
    required this.user,
    required this.password,
    required this.psk,
    required this.dnsAutomatic,
    required this.dns1Host,
    required this.dns1Protocol,
    required this.dns2Host,
    required this.dns2Protocol,
    this.mtu,
    this.protocol = TunnelProtocol.l2tp,
    this.ipsecAuth,
    this.verifyServerCert = true,
    this.clientCert = '',
    this.clientKey = '',
    this.caCert = '',
    this.clientCertSummary = '',
    this.caCertSummary = '',
    this.pppAuth = PppAuthMethod.auto,
    this.mppeMode = MppeMode.auto,
    this.lcpExtensions = LcpExtensionsMode.auto,
    this.swCompression = PppSettingMode.auto,
    this.multilink = PppSettingMode.auto,
    this.forceUserspaceVpn = false,
    this.l2tpv3Mode = L2tpv3Mode.udp1701,
    this.disableIpv6 = false,
    this.version = currentVersion,
  });

  static const int legacyVersion = 3;
  static const int currentVersion = 4;
  static const String fileExtension = 'tfp';
  static const String mimeType = 'application/vnd.tunnelforge.profile+json';
  static const String uriScheme = 'tf';
  static const int maxFileBytes = 256 * 1024;
  static const int maxDnsServers = 2;
  static final RegExp _malformedPercentEscapePattern = RegExp(
    r'%(?![0-9A-Fa-f]{2})',
  );
  static const Map<String, DnsProtocol> _dnsUriSchemes = <String, DnsProtocol>{
    'udp': DnsProtocol.dnsOverUdp,
    'tcp': DnsProtocol.dnsOverTcp,
    'tls': DnsProtocol.dnsOverTls,
    'https': DnsProtocol.dnsOverHttps,
  };

  final int version;
  final TunnelProtocol protocol;
  final IpsecAuthMethod? ipsecAuth;
  final bool verifyServerCert;
  final String clientCert;
  final String clientKey;
  final String caCert;
  final String clientCertSummary;
  final String caCertSummary;
  final PppAuthMethod pppAuth;

  IpsecAuthMethod get effectiveIpsecAuth {
    if (protocol.isPptp) return IpsecAuthMethod.none;
    if (ipsecAuth != null) return ipsecAuth!;
    if (clientCert.isNotEmpty || clientKey.isNotEmpty) {
      return IpsecAuthMethod.certificate;
    }
    return psk.isNotEmpty ? IpsecAuthMethod.psk : IpsecAuthMethod.none;
  }

  final MppeMode mppeMode;
  final LcpExtensionsMode lcpExtensions;
  final PppSettingMode swCompression;
  final PppSettingMode multilink;
  final String displayName;
  final String server;
  final String user;
  final String password;
  final String psk;
  final bool dnsAutomatic;
  final String dns1Host;
  final DnsProtocol dns1Protocol;
  final String dns2Host;
  final DnsProtocol dns2Protocol;
  final int? mtu;
  final bool forceUserspaceVpn;
  final L2tpv3Mode l2tpv3Mode;
  final bool disableIpv6;

  Profile toProfile(
    String id, {
    String? fallbackDisplayName,
    String? subscriptionId,
    bool favorite = false,
  }) {
    final normalizedServer = Profile.normalizeServer(server);
    final trimmedName = displayName.trim();
    final trimmedFallback = fallbackDisplayName?.trim() ?? '';
    final resolvedName = trimmedName.isNotEmpty
        ? trimmedName
        : (trimmedFallback.isNotEmpty ? trimmedFallback : normalizedServer);
    final effectiveAuth = effectiveIpsecAuth;
    return Profile(
      id: id,
      displayName: resolvedName,
      server: normalizedServer,
      user: user,
      protocol: protocol,
      ipsecAuth: effectiveAuth,
      verifyServerCert: protocol.isPptp || verifyServerCert,
      clientCertSummary: effectiveAuth == IpsecAuthMethod.certificate
          ? clientCertSummary.trim()
          : '',
      caCertSummary: effectiveAuth == IpsecAuthMethod.certificate
          ? caCertSummary.trim()
          : '',
      pppAuth: pppAuth,
      mppeMode: protocol.isPptp ? mppeMode : MppeMode.auto,
      lcpExtensions: lcpExtensions,
      swCompression: swCompression,
      multilink: multilink,
      dnsAutomatic: dnsAutomatic,
      dns1Host: Profile.normalizeDnsServerForProtocol(dns1Host, dns1Protocol),
      dns1Protocol: dns1Protocol,
      dns2Host: Profile.normalizeDnsServerForProtocol(dns2Host, dns2Protocol),
      dns2Protocol: dns2Protocol,
      mtu: Profile.normalizeOptionalMtu(mtu),
      favorite: favorite,
      subscriptionId: subscriptionId,
      forceUserspaceVpn: !protocol.isPptp && forceUserspaceVpn,
      l2tpv3Mode: protocol == TunnelProtocol.l2tpv3
          ? l2tpv3Mode
          : L2tpv3Mode.udp1701,
      disableIpv6: disableIpv6,
    );
  }

  bool get usesL2tpv3Ip115 =>
      protocol == TunnelProtocol.l2tpv3 && l2tpv3Mode == L2tpv3Mode.ip115;

  ProfileTransferEnvelope _withL2tpv3Mode(L2tpv3Mode mode) {
    return ProfileTransferEnvelope(
      version: version,
      protocol: protocol,
      ipsecAuth: ipsecAuth,
      verifyServerCert: verifyServerCert,
      clientCert: clientCert,
      clientKey: clientKey,
      caCert: caCert,
      clientCertSummary: clientCertSummary,
      caCertSummary: caCertSummary,
      pppAuth: pppAuth,
      mppeMode: mppeMode,
      lcpExtensions: lcpExtensions,
      swCompression: swCompression,
      multilink: multilink,
      displayName: displayName,
      server: server,
      user: user,
      password: password,
      psk: psk,
      dnsAutomatic: dnsAutomatic,
      dns1Host: dns1Host,
      dns1Protocol: dns1Protocol,
      dns2Host: dns2Host,
      dns2Protocol: dns2Protocol,
      mtu: mtu,
      forceUserspaceVpn: forceUserspaceVpn,
      l2tpv3Mode: protocol == TunnelProtocol.l2tpv3 ? mode : L2tpv3Mode.udp1701,
      disableIpv6: disableIpv6,
    );
  }

  static ({List<ProfileTransferEnvelope> envelopes, int downgradedCount})
  normalizeL2tpv3ModesForRoot(
    List<ProfileTransferEnvelope> envelopes, {
    required bool rootDetected,
  }) {
    if (rootDetected || !envelopes.any((e) => e.usesL2tpv3Ip115)) {
      return (envelopes: envelopes, downgradedCount: 0);
    }
    var downgradedCount = 0;
    final normalized = <ProfileTransferEnvelope>[
      for (final envelope in envelopes)
        if (envelope.usesL2tpv3Ip115)
          (() {
            downgradedCount += 1;
            return envelope._withL2tpv3Mode(L2tpv3Mode.udp1701);
          })()
        else
          envelope,
    ];
    return (envelopes: normalized, downgradedCount: downgradedCount);
  }

  Map<String, Object?> toJson() {
    final effectiveAuth = effectiveIpsecAuth;
    return <String, Object?>{
      'v': version,
      'protocol': protocol.jsonValue,
      if (!protocol.isPptp) 'ipsecAuth': effectiveAuth.jsonValue,
      if (effectiveAuth == IpsecAuthMethod.certificate) ...<String, Object?>{
        'verifyServerCert': verifyServerCert,
        'clientCert': clientCert,
        'clientKey': clientKey,
        if (caCert.isNotEmpty) 'caCert': caCert,
        if (clientCertSummary.isNotEmpty)
          'clientCertSummary': clientCertSummary,
        if (caCertSummary.isNotEmpty) 'caCertSummary': caCertSummary,
      },
      if (pppAuth != PppAuthMethod.auto) 'pppAuth': pppAuth.jsonValue,
      if (protocol.isPptp && mppeMode != MppeMode.auto)
        'mppe': mppeMode.jsonValue,
      if (lcpExtensions != LcpExtensionsMode.auto)
        'lcpExtensions': lcpExtensions.jsonValue,
      if (swCompression != PppSettingMode.auto)
        'swCompression': swCompression.jsonValue,
      if (multilink != PppSettingMode.auto) 'multilink': multilink.jsonValue,
      'displayName': displayName,
      'server': server,
      'user': user,
      'password': password,
      if (!protocol.isPptp)
        'psk': effectiveAuth == IpsecAuthMethod.psk ? psk : '',
      'dnsAutomatic': dnsAutomatic,
      'dns1Host': Profile.normalizeDnsServerForProtocol(dns1Host, dns1Protocol),
      'dns1Protocol': dns1Protocol.jsonValue,
      'dns2Host': Profile.normalizeDnsServerForProtocol(dns2Host, dns2Protocol),
      'dns2Protocol': dns2Protocol.jsonValue,
      if (mtu != null) 'mtu': Profile.normalizeMtu(mtu!),
      if (!protocol.isPptp && forceUserspaceVpn) 'forceUserspaceVpn': 1,
      if (protocol == TunnelProtocol.l2tpv3 && l2tpv3Mode != L2tpv3Mode.udp1701)
        'l2tpv3Mode': l2tpv3Mode.jsonValue,
      if (disableIpv6) 'disableIpv6': 1,
    };
  }

  String toFileJson() => const JsonEncoder.withIndent('  ').convert(toJson());

  static String toBundleFileJson(List<ProfileTransferEnvelope> envelopes) {
    return const JsonEncoder.withIndent('  ').convert(<String, Object?>{
      'v': currentVersion,
      'profiles': envelopes.map((e) => e.toJson()).toList(),
    });
  }

  String toTfUri() {
    final params = <String>[];
    void addParam(String key, String value) {
      params.add('$key=${_encodeQueryValue(value)}');
    }

    addParam('protocol', protocol.jsonValue);
    if (pppAuth != PppAuthMethod.auto) {
      addParam('pppAuth', pppAuth.jsonValue);
    }
    if (protocol.isPptp && mppeMode != MppeMode.auto) {
      addParam('mppe', mppeMode.jsonValue);
    }
    if (lcpExtensions != LcpExtensionsMode.auto) {
      addParam('lcpExtensions', lcpExtensions.jsonValue);
    }
    if (swCompression != PppSettingMode.auto) {
      addParam('swCompression', swCompression.jsonValue);
    }
    if (multilink != PppSettingMode.auto) {
      addParam('multilink', multilink.jsonValue);
    }
    final trimmedName = displayName.trim();
    if (trimmedName.isNotEmpty) {
      addParam('displayName', trimmedName);
    }
    if (user.isNotEmpty) {
      addParam('user', user);
    }
    if (password.isNotEmpty) {
      addParam('password', password);
    }
    if (!protocol.isPptp) {
      final effectiveAuth = effectiveIpsecAuth;
      if (effectiveAuth == IpsecAuthMethod.certificate) {
        addParam('ipsecAuth', IpsecAuthMethod.certificate.jsonValue);
        if (!verifyServerCert) {
          addParam('verifyServerCert', '0');
        }
      } else if (effectiveAuth == IpsecAuthMethod.psk && psk.isNotEmpty) {
        addParam('psk', psk);
      }
    }
    if (!dnsAutomatic) {
      final servers = Profile.orderedDnsServers(
        dns1Host: dns1Host,
        dns1Protocol: dns1Protocol,
        dns2Host: dns2Host,
        dns2Protocol: dns2Protocol,
      );
      for (final entry in servers) {
        addParam('dns', _formatDnsUriValue(entry));
      }
    }
    if (mtu != null) {
      addParam('mtu', '${Profile.normalizeMtu(mtu!)}');
    }
    if (!protocol.isPptp && forceUserspaceVpn) {
      addParam('forceUserspaceVpn', '1');
    }
    if (protocol == TunnelProtocol.l2tpv3 && l2tpv3Mode != L2tpv3Mode.udp1701) {
      addParam('l2tpv3Mode', l2tpv3Mode.jsonValue);
    }
    if (disableIpv6) {
      addParam('disableIpv6', '1');
    }
    final authorityServer = formatHostForAuthority(server.trim());
    final base = '$uriScheme://$authorityServer';
    return params.isEmpty ? base : '$base?${params.join('&')}';
  }

  static ProfileTransferEnvelope fromProfile({
    required Profile profile,
    required String password,
    required String psk,
    String clientCert = '',
    String clientKey = '',
    String caCert = '',
  }) {
    final effectiveAuth = profile.effectiveIpsecAuth;
    return ProfileTransferEnvelope(
      protocol: profile.protocol,
      ipsecAuth: effectiveAuth,
      verifyServerCert: profile.effectiveVerifyServerCert,
      clientCert: effectiveAuth == IpsecAuthMethod.certificate
          ? clientCert
          : '',
      clientKey: effectiveAuth == IpsecAuthMethod.certificate ? clientKey : '',
      caCert: effectiveAuth == IpsecAuthMethod.certificate ? caCert : '',
      clientCertSummary: profile.effectiveClientCertSummary,
      caCertSummary: profile.effectiveCaCertSummary,
      pppAuth: profile.pppAuth,
      mppeMode: profile.protocol.isPptp ? profile.mppeMode : MppeMode.auto,
      lcpExtensions: profile.lcpExtensions,
      swCompression: profile.swCompression,
      multilink: profile.multilink,
      displayName: profile.displayName,
      server: profile.server,
      user: profile.user,
      password: password,
      psk: effectiveAuth == IpsecAuthMethod.psk ? psk : '',
      dnsAutomatic: profile.dnsAutomatic,
      dns1Host: profile.dns1Host,
      dns1Protocol: profile.dns1Protocol,
      dns2Host: profile.dns2Host,
      dns2Protocol: profile.dns2Protocol,
      mtu: profile.mtu,
      forceUserspaceVpn: !profile.protocol.isPptp && profile.forceUserspaceVpn,
      l2tpv3Mode: profile.protocol == TunnelProtocol.l2tpv3
          ? profile.l2tpv3Mode
          : L2tpv3Mode.udp1701,
      disableIpv6: profile.disableIpv6,
    );
  }

  static ProfileTransferEnvelope fromIncomingTransfer(
    IncomingProfileTransfer transfer,
  ) {
    final list = fromIncomingTransferList(transfer);
    if (list.length != 1) {
      throw const ProfileTransferFormatException(
        'Transfer contains multiple profiles',
        code: ProfileTransferErrorCode.multipleProfiles,
      );
    }
    return list.single;
  }

  static List<ProfileTransferEnvelope> fromIncomingTransferList(
    IncomingProfileTransfer transfer,
  ) {
    final data = transfer.data;
    if (data == null || data.isEmpty) {
      throw const ProfileTransferFormatException(
        'Incoming profile transfer is empty',
        code: ProfileTransferErrorCode.emptyTransfer,
      );
    }
    return switch (transfer.type) {
      ProfileTransferContract.typeTfpJson => fromFileJsonList(data),
      ProfileTransferContract.typeTfUri => [fromTfUri(data)],
      _ => throw ProfileTransferFormatException(
        transfer.message ?? 'Unsupported transfer',
        code: ProfileTransferErrorCode.unsupportedTransfer,
      ),
    };
  }

  static ProfileTransferEnvelope fromFileJson(String text) {
    final list = fromFileJsonList(text);
    if (list.length != 1) {
      throw const ProfileTransferFormatException(
        'Profile file contains multiple profiles',
        code: ProfileTransferErrorCode.multipleProfiles,
      );
    }
    return list.single;
  }

  static List<ProfileTransferEnvelope> fromFileJsonList(String text) {
    final decoded = jsonDecode(text);
    if (decoded is! Map) {
      throw const ProfileTransferFormatException(
        'Profile file must contain a JSON object',
        code: ProfileTransferErrorCode.notJsonObject,
      );
    }
    final map = Map<String, Object?>.from(decoded);
    if (map.containsKey('profiles')) {
      final version = map['v'];
      if (version is! int ||
          (version != legacyVersion && version != currentVersion)) {
        throw ProfileTransferFormatException(
          'Unsupported profile transfer version: $version',
          code: ProfileTransferErrorCode.unsupportedVersion,
          version: '$version',
        );
      }
      final rawProfiles = map['profiles'];
      if (rawProfiles is! List || rawProfiles.isEmpty) {
        throw const ProfileTransferFormatException(
          'Profile bundle contains no profiles',
          code: ProfileTransferErrorCode.bundleEmpty,
        );
      }
      return [
        for (final entry in rawProfiles)
          if (entry is Map)
            fromJsonMap(Map<String, Object?>.from(entry))
          else
            throw const ProfileTransferFormatException(
              'Profile entry must be a JSON object',
              code: ProfileTransferErrorCode.entryNotJsonObject,
            ),
      ];
    }
    return [fromJsonMap(map)];
  }

  static ProfileTransferEnvelope fromTfUri(String text) {
    final trimmed = text.trim();
    final uri = Uri.tryParse(trimmed);
    if (uri == null ||
        uri.scheme != uriScheme ||
        uri.userInfo.isNotEmpty ||
        uri.hasPort ||
        (uri.path.isNotEmpty && uri.path != '/') ||
        uri.fragment.isNotEmpty) {
      throw const ProfileTransferFormatException(
        'Invalid TunnelForge share link',
        code: ProfileTransferErrorCode.invalidShareLink,
      );
    }
    final server = Profile.normalizeServer(uri.host);
    if (server.isEmpty) {
      throw const ProfileTransferFormatException(
        'Profile transfer server is required',
        code: ProfileTransferErrorCode.serverRequired,
      );
    }

    final rawQuery = _extractRawQuery(trimmed);
    if (_malformedPercentEscapePattern.hasMatch(rawQuery)) {
      throw const ProfileTransferFormatException(
        'Invalid TunnelForge share link',
        code: ProfileTransferErrorCode.invalidShareLink,
      );
    }
    final queryPairs = _parseRawQuery(uri.query);
    var displayName = '';
    var user = '';
    var password = '';
    var psk = '';
    String? rawProtocol;
    String? rawIpsecAuth;
    String? rawVerifyServerCert;
    String? rawPppAuth;
    String? rawMppe;
    String? rawLcpExtensions;
    String? rawSwCompression;
    String? rawMultilink;
    String? rawMtu;
    String? rawForceUserspaceVpn;
    String? rawL2tpv3Mode;
    String? rawDisableIpv6;
    final rawDnsValues = <String>[];

    for (final pair in queryPairs) {
      switch (pair.key) {
        case 'protocol':
          rawProtocol = pair.value;
        case 'ipsecAuth':
          rawIpsecAuth = pair.value;
        case 'verifyServerCert':
          rawVerifyServerCert = pair.value;
        case 'pppAuth':
          rawPppAuth = pair.value;
        case 'mppe':
          rawMppe = pair.value;
        case 'lcpExtensions':
          rawLcpExtensions = pair.value;
        case 'swCompression':
          rawSwCompression = pair.value;
        case 'multilink':
          rawMultilink = pair.value;
        case 'displayName':
          displayName = pair.value.trim();
        case 'user':
          user = pair.value;
        case 'password':
          password = pair.value;
        case 'psk':
          psk = pair.value;
        case 'mtu':
          rawMtu = pair.value;
        case 'forceUserspaceVpn':
          rawForceUserspaceVpn = pair.value;
        case 'l2tpv3Mode':
          rawL2tpv3Mode = pair.value;
        case 'disableIpv6':
          rawDisableIpv6 = pair.value;
        case 'dns':
          final trimmedDns = pair.value.trim();
          if (trimmedDns.isNotEmpty) {
            rawDnsValues.add(trimmedDns);
          }
      }
    }

    final TunnelProtocol protocol;
    if (rawProtocol == null || rawProtocol.trim().isEmpty) {
      protocol = TunnelProtocol.l2tp;
    } else {
      final parsedProtocol = TunnelProtocol.tryParseWire(rawProtocol);
      if (parsedProtocol == null) {
        final badProtocol = rawProtocol.trim();
        throw ProfileTransferFormatException(
          'Unsupported protocol: $badProtocol',
          code: ProfileTransferErrorCode.unsupportedProtocol,
          protocol: badProtocol,
        );
      }
      protocol = parsedProtocol;
    }
    final IpsecAuthMethod? explicitIpsecAuth;
    if (rawIpsecAuth == null || rawIpsecAuth.trim().isEmpty) {
      explicitIpsecAuth = null;
    } else {
      final parsedIpsecAuth = IpsecAuthMethod.tryParseWire(rawIpsecAuth);
      if (parsedIpsecAuth == null) {
        final badIpsecAuth = rawIpsecAuth.trim();
        throw ProfileTransferFormatException(
          'Unsupported IPsec authentication mode: $badIpsecAuth',
          code: ProfileTransferErrorCode.unsupportedIpsecAuth,
          ipsecAuth: badIpsecAuth,
        );
      }
      explicitIpsecAuth = parsedIpsecAuth;
    }
    final bool verifyServerCert =
        rawVerifyServerCert == null || rawVerifyServerCert.trim().isEmpty
        ? true
        : _parseOptionalFlag(rawVerifyServerCert, 'verifyServerCert');
    final IpsecAuthMethod ipsecAuth;
    if (protocol.isPptp) {
      ipsecAuth = IpsecAuthMethod.none;
      psk = '';
    } else if (explicitIpsecAuth != null) {
      if (explicitIpsecAuth == IpsecAuthMethod.psk && psk.isEmpty) {
        throw const ProfileTransferFormatException(
          'IPsec pre-shared key is required when IPsec authentication is set to PSK',
          code: ProfileTransferErrorCode.pskRequired,
        );
      }
      ipsecAuth = explicitIpsecAuth;
      if (ipsecAuth != IpsecAuthMethod.psk) {
        psk = '';
      }
    } else {
      ipsecAuth = psk.isNotEmpty ? IpsecAuthMethod.psk : IpsecAuthMethod.none;
    }

    final PppAuthMethod pppAuth;
    if (rawPppAuth == null || rawPppAuth.trim().isEmpty) {
      pppAuth = PppAuthMethod.auto;
    } else {
      final parsedPppAuth = PppAuthMethod.tryParseWire(rawPppAuth);
      if (parsedPppAuth == null) {
        final badAuth = rawPppAuth.trim();
        throw ProfileTransferFormatException(
          'Unsupported PPP authentication: $badAuth',
          code: ProfileTransferErrorCode.unsupportedPppAuth,
          pppAuth: badAuth,
        );
      }
      pppAuth = parsedPppAuth;
    }

    final MppeMode mppeMode;
    if (rawMppe == null || rawMppe.trim().isEmpty) {
      mppeMode = MppeMode.auto;
    } else {
      final parsedMppe = MppeMode.tryParseWire(rawMppe);
      if (parsedMppe == null) {
        final badMppe = rawMppe.trim();
        throw ProfileTransferFormatException(
          'Unsupported MPPE mode: $badMppe',
          code: ProfileTransferErrorCode.unsupportedMppe,
          mppe: badMppe,
        );
      }
      mppeMode = protocol.isPptp ? parsedMppe : MppeMode.auto;
    }

    final lcpExtensions = _parseLcpExtensionsString(rawLcpExtensions);
    final swCompression = _parsePppSettingString(
      rawSwCompression,
      errorCode: ProfileTransferErrorCode.unsupportedSwCompression,
      label: 'software compression mode',
    );
    final multilink = _parsePppSettingString(
      rawMultilink,
      errorCode: ProfileTransferErrorCode.unsupportedMultilink,
      label: 'multi-link mode',
    );

    if (Profile.isIncompatiblePppAuthAndMppe(protocol, pppAuth, mppeMode)) {
      throw const ProfileTransferFormatException(
        'MPPE On requires Auto or MS-CHAPv2 authentication',
        code: ProfileTransferErrorCode.incompatibleAuthAndMppe,
      );
    }

    final int? mtu;
    if (rawMtu == null || rawMtu.trim().isEmpty) {
      mtu = null;
    } else {
      final parsedMtu = int.tryParse(rawMtu.trim());
      if (parsedMtu == null) {
        throw const ProfileTransferFormatException(
          'Invalid integer field: mtu',
          code: ProfileTransferErrorCode.invalidIntField,
          field: 'mtu',
        );
      }
      mtu = Profile.normalizeMtu(parsedMtu);
    }

    final parsedForceUserspaceVpn = _parseOptionalFlag(
      rawForceUserspaceVpn,
      'forceUserspaceVpn',
    );
    final forceUserspaceVpn = !protocol.isPptp && parsedForceUserspaceVpn;
    final l2tpv3Mode = protocol == TunnelProtocol.l2tpv3
        ? L2tpv3Mode.fromJson(rawL2tpv3Mode)
        : L2tpv3Mode.udp1701;
    final disableIpv6 = _parseOptionalFlag(rawDisableIpv6, 'disableIpv6');
    if (Profile.isIpv6ServerUnsupportedForPptp(protocol, server)) {
      throw const ProfileTransferFormatException(
        'PPTP does not support IPv6 server addresses',
        code: ProfileTransferErrorCode.ipv6ServerUnsupportedForPptp,
      );
    }
    if (Profile.isIpv6ServerDisabledConflict(disableIpv6, server)) {
      throw const ProfileTransferFormatException(
        'Disable IPv6 conflicts with an IPv6 server address',
        code: ProfileTransferErrorCode.ipv6ServerDisabledConflict,
      );
    }

    final dnsEntries = <DnsServerConfig>[];
    final seenDns = <String>{};
    for (final rawDns in rawDnsValues) {
      final label = dnsEntries.length < 2
          ? 'DNS ${dnsEntries.length + 1}'
          : 'DNS';
      final parsed = _parseDnsUriValue(rawDns, label: label);
      final invalid = Profile.invalidDnsServer(parsed.host, parsed.protocol);
      if (invalid != null) {
        throw ProfileTransferFormatException(
          Profile.englishValidationMessageForDnsServer(
            label,
            parsed.host,
            parsed.protocol,
          ),
          code: ProfileTransferErrorCode.invalidDns,
          field: label,
          dnsHost: parsed.host,
          dnsProtocol: parsed.protocol,
        );
      }
      final normalizedHost = Profile.normalizeDnsServerForProtocol(
        parsed.host,
        parsed.protocol,
      );
      if (Profile.isIpv6DnsDisabledConflict(
        disableIpv6,
        normalizedHost,
        parsed.protocol,
      )) {
        throw ProfileTransferFormatException(
          '$label: IPv6 DNS server conflicts with Disable IPv6',
          code: ProfileTransferErrorCode.ipv6DnsDisabledConflict,
          field: label,
        );
      }
      final fingerprint = '${parsed.protocol.jsonValue}:$normalizedHost';
      if (!seenDns.add(fingerprint)) continue;
      if (dnsEntries.length >= maxDnsServers) {
        throw const ProfileTransferFormatException(
          'Share link can include at most 2 DNS servers',
          code: ProfileTransferErrorCode.tooManyDnsServers,
        );
      }
      dnsEntries.add(
        DnsServerConfig(host: normalizedHost, protocol: parsed.protocol),
      );
    }

    final dnsAutomatic = dnsEntries.isEmpty;
    final dns1 = dnsEntries.isNotEmpty ? dnsEntries[0] : null;
    final dns2 = dnsEntries.length > 1 ? dnsEntries[1] : null;

    return ProfileTransferEnvelope(
      protocol: protocol,
      ipsecAuth: ipsecAuth,
      verifyServerCert: protocol.isPptp || verifyServerCert,
      pppAuth: pppAuth,
      mppeMode: mppeMode,
      lcpExtensions: lcpExtensions,
      swCompression: swCompression,
      multilink: multilink,
      displayName: displayName,
      server: server,
      user: user,
      password: password,
      psk: psk,
      dnsAutomatic: dnsAutomatic,
      dns1Host: dns1?.host ?? '',
      dns1Protocol: dns1?.protocol ?? DnsProtocol.dnsOverUdp,
      dns2Host: dns2?.host ?? '',
      dns2Protocol: dns2?.protocol ?? DnsProtocol.dnsOverUdp,
      mtu: mtu,
      forceUserspaceVpn: forceUserspaceVpn,
      l2tpv3Mode: l2tpv3Mode,
      disableIpv6: disableIpv6,
    );
  }

  static String _formatDnsUriValue(DnsServerConfig entry) {
    final hostAuthority = formatHostForAuthority(entry.host);
    return switch (entry.protocol) {
      DnsProtocol.dnsOverUdp => entry.host,
      DnsProtocol.dnsOverTcp => 'tcp://$hostAuthority',
      DnsProtocol.dnsOverTls => 'tls://$hostAuthority',
      DnsProtocol.dnsOverHttps =>
        entry.host.toLowerCase().startsWith('https://')
            ? entry.host
            : (isIpv6Literal(entry.host)
                  ? 'https://[${normalizeIpv6Literal(entry.host)}]'
                  : 'https://${entry.host}'),
    };
  }

  static DnsServerConfig _parseDnsUriValue(
    String raw, {
    required String label,
  }) {
    final schemeIndex = raw.indexOf('://');
    if (schemeIndex < 0) {
      return DnsServerConfig(
        host: unwrapBracketedHost(raw),
        protocol: DnsProtocol.dnsOverUdp,
      );
    }
    final scheme = raw.substring(0, schemeIndex).toLowerCase();
    final remainder = raw.substring(schemeIndex + 3);
    final protocol = _dnsUriSchemes[scheme];
    if (protocol == null || remainder.isEmpty) {
      final effectiveProtocol = protocol ?? DnsProtocol.dnsOverUdp;
      throw ProfileTransferFormatException(
        Profile.englishValidationMessageForDnsServer(
          label,
          raw,
          effectiveProtocol,
        ),
        code: ProfileTransferErrorCode.invalidDns,
        field: label,
        dnsHost: raw,
        dnsProtocol: effectiveProtocol,
      );
    }
    if (protocol == DnsProtocol.dnsOverHttps) {
      final hasPathOrQuery = remainder.contains('/') || remainder.contains('?');
      if (!hasPathOrQuery) {
        final v6 = normalizeIpv6Literal(remainder);
        if (v6 != null) {
          return DnsServerConfig(host: v6, protocol: protocol);
        }
        if (!remainder.contains(':')) {
          return DnsServerConfig(host: remainder, protocol: protocol);
        }
      }
      return DnsServerConfig(host: 'https://$remainder', protocol: protocol);
    }
    return DnsServerConfig(
      host: unwrapBracketedHost(remainder),
      protocol: protocol,
    );
  }

  static String _extractRawQuery(String uriText) {
    final queryStart = uriText.indexOf('?');
    if (queryStart < 0) return '';
    final afterQuestion = uriText.substring(queryStart + 1);
    final hashIndex = afterQuestion.indexOf('#');
    return hashIndex < 0
        ? afterQuestion
        : afterQuestion.substring(0, hashIndex);
  }

  static List<({String key, String value})> _parseRawQuery(String rawQuery) {
    if (rawQuery.isEmpty) return const [];
    final out = <({String key, String value})>[];
    for (final part in rawQuery.split('&')) {
      if (part.isEmpty) continue;
      final eqIndex = part.indexOf('=');
      final rawKey = eqIndex < 0 ? part : part.substring(0, eqIndex);
      final rawValue = eqIndex < 0 ? '' : part.substring(eqIndex + 1);
      try {
        out.add((
          key: Uri.decodeComponent(rawKey),
          value: Uri.decodeComponent(rawValue),
        ));
      } on ArgumentError {
        throw const ProfileTransferFormatException(
          'Invalid TunnelForge share link',
          code: ProfileTransferErrorCode.invalidShareLink,
        );
      } on FormatException {
        throw const ProfileTransferFormatException(
          'Invalid TunnelForge share link',
          code: ProfileTransferErrorCode.invalidShareLink,
        );
      }
    }
    return out;
  }

  static String _encodeQueryValue(String value) {
    final bytes = utf8.encode(value);
    final buffer = StringBuffer();
    for (final byte in bytes) {
      if (_isUnencodedQueryByte(byte)) {
        buffer.writeCharCode(byte);
      } else {
        buffer.write('%');
        buffer.write(byte.toRadixString(16).toUpperCase().padLeft(2, '0'));
      }
    }
    return buffer.toString();
  }

  static bool _isUnencodedQueryByte(int byte) {
    return (byte >= 0x41 && byte <= 0x5A) ||
        (byte >= 0x61 && byte <= 0x7A) ||
        (byte >= 0x30 && byte <= 0x39) ||
        byte == 0x2D ||
        byte == 0x2E ||
        byte == 0x5F ||
        byte == 0x7E ||
        byte == 0x3A ||
        byte == 0x2F;
  }

  static ProfileTransferEnvelope fromJsonMap(Map<String, Object?> map) {
    final version = map['v'];
    if (version is! int ||
        (version != legacyVersion && version != currentVersion)) {
      throw ProfileTransferFormatException(
        'Unsupported profile transfer version: $version',
        code: ProfileTransferErrorCode.unsupportedVersion,
        version: '$version',
      );
    }
    final TunnelProtocol protocol;
    if (version == legacyVersion && !map.containsKey('protocol')) {
      protocol = TunnelProtocol.l2tp;
    } else {
      final rawProtocol = _requireString(map, 'protocol');
      final parsedProtocol = TunnelProtocol.tryParseWire(rawProtocol);
      if (parsedProtocol == null) {
        final badProtocol = rawProtocol.trim();
        throw ProfileTransferFormatException(
          'Unsupported protocol: $badProtocol',
          code: ProfileTransferErrorCode.unsupportedProtocol,
          protocol: badProtocol,
        );
      }
      protocol = parsedProtocol;
    }
    final PppAuthMethod pppAuth;
    final rawPppAuth = map['pppAuth'];
    if (rawPppAuth == null) {
      pppAuth = PppAuthMethod.auto;
    } else if (rawPppAuth is! String) {
      throw const ProfileTransferFormatException(
        'Missing string field: pppAuth',
        code: ProfileTransferErrorCode.missingField,
        field: 'pppAuth',
      );
    } else if (rawPppAuth.trim().isEmpty) {
      pppAuth = PppAuthMethod.auto;
    } else {
      final parsedPppAuth = PppAuthMethod.tryParseWire(rawPppAuth);
      if (parsedPppAuth == null) {
        final badAuth = rawPppAuth.trim();
        throw ProfileTransferFormatException(
          'Unsupported PPP authentication: $badAuth',
          code: ProfileTransferErrorCode.unsupportedPppAuth,
          pppAuth: badAuth,
        );
      }
      pppAuth = parsedPppAuth;
    }

    final MppeMode mppeMode;
    final rawMppe = map['mppe'];
    if (rawMppe == null) {
      mppeMode = MppeMode.auto;
    } else if (rawMppe is! String) {
      throw const ProfileTransferFormatException(
        'Missing string field: mppe',
        code: ProfileTransferErrorCode.missingField,
        field: 'mppe',
      );
    } else if (rawMppe.trim().isEmpty) {
      mppeMode = MppeMode.auto;
    } else {
      final parsedMppe = MppeMode.tryParseWire(rawMppe);
      if (parsedMppe == null) {
        final badMppe = rawMppe.trim();
        throw ProfileTransferFormatException(
          'Unsupported MPPE mode: $badMppe',
          code: ProfileTransferErrorCode.unsupportedMppe,
          mppe: badMppe,
        );
      }
      mppeMode = protocol.isPptp ? parsedMppe : MppeMode.auto;
    }

    final lcpExtensions = _parseLcpExtensionsJsonField(map, 'lcpExtensions');
    final swCompression = _parsePppSettingJsonField(
      map,
      'swCompression',
      errorCode: ProfileTransferErrorCode.unsupportedSwCompression,
      label: 'software compression mode',
    );
    final multilink = _parsePppSettingJsonField(
      map,
      'multilink',
      errorCode: ProfileTransferErrorCode.unsupportedMultilink,
      label: 'multi-link mode',
    );

    if (Profile.isIncompatiblePppAuthAndMppe(protocol, pppAuth, mppeMode)) {
      throw const ProfileTransferFormatException(
        'MPPE On requires Auto or MS-CHAPv2 authentication',
        code: ProfileTransferErrorCode.incompatibleAuthAndMppe,
      );
    }
    final displayName = _requireString(map, 'displayName');
    final server = Profile.normalizeServer(_requireString(map, 'server'));
    final user = _requireString(map, 'user');
    final password = _requireString(map, 'password');
    final IpsecAuthMethod? explicitIpsecAuth;
    final rawIpsecAuth = _optionalStringField(map, 'ipsecAuth');
    if (rawIpsecAuth == null || rawIpsecAuth.trim().isEmpty) {
      explicitIpsecAuth = null;
    } else {
      final parsedIpsecAuth = IpsecAuthMethod.tryParseWire(rawIpsecAuth);
      if (parsedIpsecAuth == null) {
        final badIpsecAuth = rawIpsecAuth.trim();
        throw ProfileTransferFormatException(
          'Unsupported IPsec authentication mode: $badIpsecAuth',
          code: ProfileTransferErrorCode.unsupportedIpsecAuth,
          ipsecAuth: badIpsecAuth,
        );
      }
      explicitIpsecAuth = parsedIpsecAuth;
    }
    final bool verifyServerCert = map['verifyServerCert'] == null
        ? true
        : _parseOptionalFlag(map['verifyServerCert'], 'verifyServerCert');
    final rawClientCert = _optionalStringField(map, 'clientCert') ?? '';
    final rawClientKey = _optionalStringField(map, 'clientKey') ?? '';
    final rawCaCert = _optionalStringField(map, 'caCert') ?? '';
    final rawClientCertSummary =
        (_optionalStringField(map, 'clientCertSummary') ?? '').trim();
    final rawCaCertSummary = (_optionalStringField(map, 'caCertSummary') ?? '')
        .trim();

    final IpsecAuthMethod ipsecAuth;
    final String psk;
    if (protocol.isPptp) {
      final rawPsk = map['psk'];
      if (rawPsk != null && rawPsk is! String) {
        throw const ProfileTransferFormatException(
          'Missing string field: psk',
          code: ProfileTransferErrorCode.missingField,
          field: 'psk',
        );
      }
      ipsecAuth = IpsecAuthMethod.none;
      psk = '';
    } else if (explicitIpsecAuth == IpsecAuthMethod.certificate) {
      final rawPsk = map['psk'];
      if (rawPsk != null && rawPsk is! String) {
        throw const ProfileTransferFormatException(
          'Missing string field: psk',
          code: ProfileTransferErrorCode.missingField,
          field: 'psk',
        );
      }
      if (rawClientCert.trim().isEmpty || rawClientKey.trim().isEmpty) {
        throw const ProfileTransferFormatException(
          'Client certificate and RSA private key are required when IPsec authentication is set to Certificate',
          code: ProfileTransferErrorCode.clientCertRequired,
        );
      }
      ipsecAuth = IpsecAuthMethod.certificate;
      psk = '';
    } else if (explicitIpsecAuth == IpsecAuthMethod.none) {
      final rawPsk = map['psk'];
      if (rawPsk != null && rawPsk is! String) {
        throw const ProfileTransferFormatException(
          'Missing string field: psk',
          code: ProfileTransferErrorCode.missingField,
          field: 'psk',
        );
      }
      ipsecAuth = IpsecAuthMethod.none;
      psk = '';
    } else if (explicitIpsecAuth == IpsecAuthMethod.psk) {
      psk = _requireString(map, 'psk');
      if (psk.isEmpty) {
        throw const ProfileTransferFormatException(
          'IPsec pre-shared key is required when IPsec authentication is set to PSK',
          code: ProfileTransferErrorCode.pskRequired,
        );
      }
      ipsecAuth = IpsecAuthMethod.psk;
    } else {
      psk = _requireString(map, 'psk');
      ipsecAuth = psk.isNotEmpty ? IpsecAuthMethod.psk : IpsecAuthMethod.none;
    }
    final clientCert = ipsecAuth == IpsecAuthMethod.certificate
        ? rawClientCert
        : '';
    final clientKey = ipsecAuth == IpsecAuthMethod.certificate
        ? rawClientKey
        : '';
    final caCert = ipsecAuth == IpsecAuthMethod.certificate ? rawCaCert : '';
    final clientCertSummary = ipsecAuth == IpsecAuthMethod.certificate
        ? rawClientCertSummary
        : '';
    final caCertSummary = ipsecAuth == IpsecAuthMethod.certificate
        ? rawCaCertSummary
        : '';
    final dnsAutomatic = _requireBool(map, 'dnsAutomatic');
    final dns1Host = _requireString(map, 'dns1Host');
    final dns1Protocol = DnsProtocol.fromJson(
      _requireString(map, 'dns1Protocol'),
    );
    final dns2Host = _requireString(map, 'dns2Host');
    final dns2Protocol = DnsProtocol.fromJson(
      _requireString(map, 'dns2Protocol'),
    );
    final mtu = Profile.normalizeOptionalMtu(_optionalInt(map, 'mtu'));
    final forceUserspaceVpn =
        _parseOptionalFlag(map['forceUserspaceVpn'], 'forceUserspaceVpn') &&
        !protocol.isPptp;
    final l2tpv3Mode = protocol == TunnelProtocol.l2tpv3
        ? L2tpv3Mode.fromJson(_optionalStringField(map, 'l2tpv3Mode'))
        : L2tpv3Mode.udp1701;
    final disableIpv6 = _parseOptionalFlag(map['disableIpv6'], 'disableIpv6');
    if (server.trim().isEmpty) {
      throw const ProfileTransferFormatException(
        'Profile transfer server is required',
        code: ProfileTransferErrorCode.serverRequired,
      );
    }
    if (Profile.isIpv6ServerUnsupportedForPptp(protocol, server)) {
      throw const ProfileTransferFormatException(
        'PPTP does not support IPv6 server addresses',
        code: ProfileTransferErrorCode.ipv6ServerUnsupportedForPptp,
      );
    }
    if (Profile.isIpv6ServerDisabledConflict(disableIpv6, server)) {
      throw const ProfileTransferFormatException(
        'Disable IPv6 conflicts with an IPv6 server address',
        code: ProfileTransferErrorCode.ipv6ServerDisabledConflict,
      );
    }
    if (!dnsAutomatic) {
      final invalidDns1 = Profile.invalidDnsServer(dns1Host, dns1Protocol);
      if (invalidDns1 != null) {
        throw ProfileTransferFormatException(
          Profile.englishValidationMessageForDnsServer(
            'DNS 1',
            dns1Host,
            dns1Protocol,
          ),
          code: ProfileTransferErrorCode.invalidDns,
          field: 'DNS 1',
          dnsHost: dns1Host,
          dnsProtocol: dns1Protocol,
        );
      }
      final invalidDns2 = Profile.invalidDnsServer(dns2Host, dns2Protocol);
      if (invalidDns2 != null) {
        throw ProfileTransferFormatException(
          Profile.englishValidationMessageForDnsServer(
            'DNS 2',
            dns2Host,
            dns2Protocol,
          ),
          code: ProfileTransferErrorCode.invalidDns,
          field: 'DNS 2',
          dnsHost: dns2Host,
          dnsProtocol: dns2Protocol,
        );
      }
      if (Profile.isIpv6DnsDisabledConflict(
        disableIpv6,
        dns1Host,
        dns1Protocol,
      )) {
        throw const ProfileTransferFormatException(
          'DNS 1: IPv6 DNS server conflicts with Disable IPv6',
          code: ProfileTransferErrorCode.ipv6DnsDisabledConflict,
          field: 'DNS 1',
        );
      }
      if (Profile.isIpv6DnsDisabledConflict(
        disableIpv6,
        dns2Host,
        dns2Protocol,
      )) {
        throw const ProfileTransferFormatException(
          'DNS 2: IPv6 DNS server conflicts with Disable IPv6',
          code: ProfileTransferErrorCode.ipv6DnsDisabledConflict,
          field: 'DNS 2',
        );
      }
    }
    if (!dnsAutomatic &&
        Profile.orderedDnsServers(
          dns1Host: dns1Host,
          dns1Protocol: dns1Protocol,
          dns2Host: dns2Host,
          dns2Protocol: dns2Protocol,
        ).isEmpty) {
      throw const ProfileTransferFormatException(
        'Manual DNS requires at least one DNS server',
        code: ProfileTransferErrorCode.manualDnsRequired,
      );
    }
    return ProfileTransferEnvelope(
      version: version,
      protocol: protocol,
      ipsecAuth: ipsecAuth,
      verifyServerCert: protocol.isPptp || verifyServerCert,
      clientCert: clientCert,
      clientKey: clientKey,
      caCert: caCert,
      clientCertSummary: clientCertSummary,
      caCertSummary: caCertSummary,
      pppAuth: pppAuth,
      mppeMode: mppeMode,
      lcpExtensions: lcpExtensions,
      swCompression: swCompression,
      multilink: multilink,
      displayName: displayName,
      server: server,
      user: user,
      password: password,
      psk: psk,
      dnsAutomatic: dnsAutomatic,
      dns1Host: Profile.normalizeDnsServerForProtocol(dns1Host, dns1Protocol),
      dns1Protocol: dns1Protocol,
      dns2Host: Profile.normalizeDnsServerForProtocol(dns2Host, dns2Protocol),
      dns2Protocol: dns2Protocol,
      mtu: mtu,
      forceUserspaceVpn: forceUserspaceVpn,
      l2tpv3Mode: l2tpv3Mode,
      disableIpv6: disableIpv6,
    );
  }

  static LcpExtensionsMode _parseLcpExtensionsString(String? raw) {
    if (raw == null || raw.trim().isEmpty) return LcpExtensionsMode.auto;
    final parsed = LcpExtensionsMode.tryParseWire(raw);
    if (parsed == null) {
      final badValue = raw.trim();
      throw ProfileTransferFormatException(
        'Unsupported LCP extensions mode: $badValue',
        code: ProfileTransferErrorCode.unsupportedLcpExtensions,
        field: badValue,
      );
    }
    return parsed;
  }

  static LcpExtensionsMode _parseLcpExtensionsJsonField(
    Map<String, Object?> map,
    String key,
  ) {
    final raw = _optionalStringField(map, key);
    return _parseLcpExtensionsString(raw);
  }

  static PppSettingMode _parsePppSettingString(
    String? raw, {
    required ProfileTransferErrorCode errorCode,
    required String label,
  }) {
    if (raw == null || raw.trim().isEmpty) return PppSettingMode.auto;
    final parsed = PppSettingMode.tryParseWire(raw);
    if (parsed == null) {
      final badValue = raw.trim();
      throw ProfileTransferFormatException(
        'Unsupported $label: $badValue',
        code: errorCode,
        field: badValue,
      );
    }
    return parsed;
  }

  static PppSettingMode _parsePppSettingJsonField(
    Map<String, Object?> map,
    String key, {
    required ProfileTransferErrorCode errorCode,
    required String label,
  }) {
    final raw = _optionalStringField(map, key);
    return _parsePppSettingString(raw, errorCode: errorCode, label: label);
  }

  static String? _optionalStringField(Map<String, Object?> map, String key) {
    final raw = map[key];
    if (raw == null) return null;
    if (raw is! String) {
      throw ProfileTransferFormatException(
        'Missing string field: $key',
        code: ProfileTransferErrorCode.missingField,
        field: key,
      );
    }
    return raw;
  }

  static String combinedExportFileNameFor(int count) =>
      'tf_export_$count.$fileExtension';

  static String exportFileNameFor(Profile profile) {
    final base = _sanitizeFileName(
      profile.displayName.trim().isEmpty ? profile.server : profile.displayName,
    );
    final fallback = base.isEmpty ? 'tunnel-forge-profile' : base;
    return '$fallback.$fileExtension';
  }

  static List<String> exportFileNamesFor(Iterable<Profile> profiles) {
    final used = <String, int>{};
    final out = <String>[];
    for (final profile in profiles) {
      final initial = exportFileNameFor(profile);
      final count = (used[initial] ?? 0) + 1;
      used[initial] = count;
      if (count == 1) {
        out.add(initial);
      } else {
        final stem = initial.substring(
          0,
          initial.length - fileExtension.length - 1,
        );
        out.add('$stem-$count.$fileExtension');
      }
    }
    return out;
  }

  static String _sanitizeFileName(String value) {
    return value
        .trim()
        .replaceAll(RegExp(r'[\\/:*?"<>|]+'), '-')
        .replaceAll(RegExp(r'\s+'), '-')
        .replaceAll(RegExp(r'-+'), '-')
        .replaceAll(RegExp(r'^-+|-+$'), '')
        .toLowerCase();
  }

  static bool _parseOptionalFlag(Object? value, String field) {
    if (value == null) return false;
    if (value is bool) return value;
    if (value is int && (value == 0 || value == 1)) return value == 1;
    if (value is String) {
      final normalized = value.trim().toLowerCase();
      if (normalized.isEmpty) return false;
      if (normalized == '1' || normalized == 'true') return true;
      if (normalized == '0' || normalized == 'false') return false;
    }
    throw ProfileTransferFormatException(
      'Invalid boolean field: $field',
      code: ProfileTransferErrorCode.invalidFlagField,
      field: field,
    );
  }

  static int? _optionalInt(Map<String, Object?> map, String key) {
    final value = map[key];
    if (value == null) return null;
    if (value is String && value.trim().isEmpty) return null;
    return switch (value) {
      int v => v,
      num v => v.toInt(),
      String v =>
        int.tryParse(v.trim()) ??
            (throw ProfileTransferFormatException(
              'Invalid integer field: $key',
              code: ProfileTransferErrorCode.invalidIntField,
              field: key,
            )),
      _ => throw ProfileTransferFormatException(
        'Invalid integer field: $key',
        code: ProfileTransferErrorCode.invalidIntField,
        field: key,
      ),
    };
  }

  static bool _requireBool(Map<String, Object?> map, String key) {
    final value = map[key];
    if (value is! bool) {
      throw ProfileTransferFormatException(
        'Missing bool field: $key',
        code: ProfileTransferErrorCode.missingField,
        field: key,
      );
    }
    return value;
  }

  static String _requireString(Map<String, Object?> map, String key) {
    final value = map[key];
    if (value is! String) {
      throw ProfileTransferFormatException(
        'Missing string field: $key',
        code: ProfileTransferErrorCode.missingField,
        field: key,
      );
    }
    return value;
  }
}

class IncomingProfileTransfer {
  const IncomingProfileTransfer({
    required this.type,
    this.data,
    this.message,
    this.source,
    this.items = const <IncomingProfileTransfer>[],
  });

  final String type;
  final String? data;
  final String? message;
  final String? source;
  final List<IncomingProfileTransfer> items;

  bool get isError => type == ProfileTransferContract.typeError;
  bool get isBatch => type == ProfileTransferContract.typeTfpBatch;

  static IncomingProfileTransfer fromPickedTfpBytes({
    required String fileName,
    required Uint8List? bytes,
    int? knownSize,
    required AppLocalizations l10n,
    void Function(String reason)? onRejected,
  }) {
    if (knownSize != null && knownSize > ProfileTransferEnvelope.maxFileBytes) {
      onRejected?.call('file_too_large');
      return IncomingProfileTransfer(
        type: ProfileTransferContract.typeError,
        message: l10n.selectedTfpFileTooLarge,
        source: fileName,
      );
    }
    if (bytes == null || bytes.isEmpty) {
      onRejected?.call('empty_file');
      return IncomingProfileTransfer(
        type: ProfileTransferContract.typeError,
        message: l10n.couldNotReadSelectedFile,
        source: fileName,
      );
    }
    if (bytes.length > ProfileTransferEnvelope.maxFileBytes) {
      onRejected?.call('file_too_large');
      return IncomingProfileTransfer(
        type: ProfileTransferContract.typeError,
        message: l10n.selectedTfpFileTooLarge,
        source: fileName,
      );
    }
    try {
      final contents = utf8.decode(bytes);
      return IncomingProfileTransfer(
        type: ProfileTransferContract.typeTfpJson,
        data: contents,
        source: fileName,
      );
    } catch (error) {
      onRejected?.call('${error.runtimeType}');
      return IncomingProfileTransfer(
        type: ProfileTransferContract.typeError,
        message: l10n.couldNotImportTfp,
        source: fileName,
      );
    }
  }

  static IncomingProfileTransfer? tryFromMap(Object? raw) {
    if (raw is! Map) return null;
    final map = Map<String, Object?>.from(raw);
    final type = map[ProfileTransferContract.argType];
    if (type is! String || type.isEmpty) return null;
    if (type == ProfileTransferContract.typeTfpBatch) {
      final rawItems = map[ProfileTransferContract.argItems];
      if (rawItems is! List) return null;
      final items = <IncomingProfileTransfer>[];
      for (final entry in rawItems) {
        final parsed = tryFromMap(entry);
        if (parsed != null && !parsed.isBatch) {
          items.add(parsed);
        }
      }
      if (items.isEmpty) return null;
      return IncomingProfileTransfer(
        type: type,
        source: map[ProfileTransferContract.argSource] as String?,
        items: List<IncomingProfileTransfer>.unmodifiable(items),
      );
    }
    return IncomingProfileTransfer(
      type: type,
      data: map[ProfileTransferContract.argData] as String?,
      message: map[ProfileTransferContract.argMessage] as String?,
      source: map[ProfileTransferContract.argSource] as String?,
    );
  }
}
