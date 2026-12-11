import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/core/storage/app_settings_store.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_transfer.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_store.dart';
import 'package:tunnel_forge/features/subscriptions/domain/subscription_models.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';

class _ThrowingReadSecretStore extends MemorySecretStore {
  @override
  Future<String?> read(String key) async {
    throw PlatformException(code: 'keystore_error', message: 'decrypt failed');
  }
}

class _ThrowingWriteSecretStore extends MemorySecretStore {
  @override
  Future<void> write(String key, String value) async {
    throw PlatformException(code: 'keystore_error', message: 'write failed');
  }
}

class _FakeUpgradeSecretStore extends MemorySecretStore {
  _FakeUpgradeSecretStore(this.status);

  final SecureStorageUpgradeStatus status;
  int calls = 0;

  @override
  Future<SecureStorageUpgradeStatus> checkUpgradeStatus() async {
    calls += 1;
    return status;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Profile.tryFromJson', () {
    test('parses valid map', () {
      final p = Profile.tryFromJson({
        'id': 'a1',
        'displayName': 'Office',
        'server': 'vpn.company.net',
        'user': 'u',
        'dnsAutomatic': false,
        'dns1Host': '1.1.1.1',
        'dns1Protocol': 'dnsOverUdp',
        'dns2Host': '',
        'dns2Protocol': 'dnsOverUdp',
      });
      expect(p, isNotNull);
      expect(p!.id, 'a1');
      expect(p.displayName, 'Office');
      expect(p.server, 'vpn.company.net');
      expect(p.protocol, TunnelProtocol.l2tp);
      expect(p.mtu, isNull);
      expect(p.toJson().containsKey('mtu'), isFalse);
      expect(p.toJson().containsKey('routingMode'), isFalse);
    });

    test('parses and serializes pptp protocol cleanly', () {
      final p = Profile.tryFromJson({
        'id': 'p-pptp',
        'displayName': 'Legacy PPTP',
        'server': 'pptp.company.net',
        'user': 'u',
        'protocol': 'pptp',
        'pppAuth': 'chap-md5',
        'mppe': 'off',
        'dnsAutomatic': true,
        'dns1Host': '',
        'dns1Protocol': 'dnsOverUdp',
        'dns2Host': '',
        'dns2Protocol': 'dnsOverUdp',
      });
      expect(p, isNotNull);
      expect(p!.protocol, TunnelProtocol.pptp);
      expect(p.pppAuth, PppAuthMethod.chapMd5);
      expect(p.mppeMode, MppeMode.off);
      expect(p.toJson()['protocol'], 'pptp');
      expect(p.toJson()['pppAuth'], 'chap-md5');
      expect(p.toJson()['mppe'], 'off');
    });

    test('parses mtu and clamps', () {
      final hi = Profile.tryFromJson({
        'id': 'm1',
        'displayName': 'M',
        'server': 's',
        'user': 'u',
        'dnsAutomatic': true,
        'dns1Host': '',
        'dns1Protocol': 'dnsOverUdp',
        'dns2Host': '',
        'dns2Protocol': 'dnsOverUdp',
        'mtu': 9000,
      });
      expect(hi, isNotNull);
      expect(hi!.mtu, Profile.maxVpnMtu);
      final lo = Profile.tryFromJson({
        'id': 'm2',
        'displayName': 'M',
        'server': 's',
        'user': 'u',
        'dnsAutomatic': true,
        'dns1Host': '',
        'dns1Protocol': 'dnsOverUdp',
        'dns2Host': '',
        'dns2Protocol': 'dnsOverUdp',
        'mtu': 100,
      });
      expect(lo, isNotNull);
      expect(lo!.mtu, Profile.minVpnMtu);

      final explicitDefault = Profile.tryFromJson({
        'id': 'm3',
        'displayName': 'M',
        'server': 's',
        'user': 'u',
        'dnsAutomatic': true,
        'dns1Host': '',
        'dns1Protocol': 'dnsOverUdp',
        'dns2Host': '',
        'dns2Protocol': 'dnsOverUdp',
        'mtu': Profile.defaultVpnMtu,
      });
      expect(explicitDefault, isNotNull);
      expect(explicitDefault!.mtu, Profile.defaultVpnMtu);
      expect(explicitDefault.toJson()['mtu'], Profile.defaultVpnMtu);
    });

    test('ignores legacy routing keys in stored json', () {
      final p = Profile.tryFromJson({
        'id': 'a2',
        'displayName': 'Per',
        'server': 'vpn.example',
        'user': 'u',
        'dnsAutomatic': true,
        'dns1Host': '',
        'dns1Protocol': 'dnsOverUdp',
        'dns2Host': '',
        'dns2Protocol': 'dnsOverUdp',
        'routingMode': 'perAppAllowList',
        'allowedAppPackages': ['com.foo.app', 'com.bar.app'],
      });
      expect(p, isNotNull);
      expect(p!.id, 'a2');
      expect(p.toJson().containsKey('routingMode'), isFalse);
      expect(p.toJson().containsKey('allowedAppPackages'), isFalse);
    });

    test('orders manual dns with dns1 priority and dns2 fallback', () {
      final ordered = Profile.orderedDnsServers(
        dns1Host: ' 1.1.1.1 ',
        dns1Protocol: DnsProtocol.dnsOverUdp,
        dns2Host: 'resolver.example',
        dns2Protocol: DnsProtocol.dnsOverTls,
      );
      expect(ordered, hasLength(2));
      expect(ordered[0].host, '1.1.1.1');
      expect(ordered[0].protocol, DnsProtocol.dnsOverUdp);
      expect(ordered[1].host, 'resolver.example');
      expect(ordered[1].protocol, DnsProtocol.dnsOverTls);
    });

    test('normalizes individual dns inputs', () {
      expect(Profile.normalizeDnsServer(' 1.1.1.1 '), '1.1.1.1');
      expect(Profile.normalizeDnsServer(''), '');
    });

    test('reports invalid dns entries per field', () {
      expect(
        Profile.invalidDnsServer('1.1.1.1', DnsProtocol.dnsOverTls),
        isNull,
      );
      expect(
        Profile.invalidDnsServer(
          '2606:4700:4700::1111',
          DnsProtocol.dnsOverTls,
        ),
        isNull,
      );
      expect(
        Profile.invalidDnsServer('not a host', DnsProtocol.dnsOverTls),
        'not a host',
      );
      expect(
        Profile.invalidDnsServer('fe80::1%wlan0', DnsProtocol.dnsOverUdp),
        'fe80::1%wlan0',
      );
      expect(
        Profile.invalidDnsServer('example.com', DnsProtocol.dnsOverUdp),
        'example.com',
      );
      expect(
        Profile.invalidDnsServer('example.com', DnsProtocol.dnsOverTcp),
        'example.com',
      );
      expect(
        Profile.invalidDnsServer('example.com', DnsProtocol.dnsOverTls),
        isNull,
      );
      expect(
        Profile.invalidDnsServer('1.0.0.1', DnsProtocol.dnsOverUdp),
        isNull,
      );
      expect(
        Profile.invalidDnsServer('10.0.0.53', DnsProtocol.dnsOverTcp),
        isNull,
      );
      expect(
        Profile.invalidDnsServer('fd00::53', DnsProtocol.dnsOverUdp),
        isNull,
      );
      expect(
        Profile.invalidDnsServer(
          '[2606:4700:4700::1111]',
          DnsProtocol.dnsOverTcp,
        ),
        isNull,
      );
      for (final badUdpOrTcp in [
        'abc',
        'dns.google',
        '1.2.3',
        '1.2.3.4.5',
        '256.1.1.1',
        '999.999.999.999',
        '01.1.1.1',
        '0.0.0.0',
        '127.0.0.1',
        '169.254.1.1',
        '224.0.0.1',
        '255.255.255.255',
        '::',
        '::1',
        'fe80::1',
        'ff02::1',
        '::ffff:1.1.1.1',
      ]) {
        expect(
          Profile.invalidDnsServer(badUdpOrTcp, DnsProtocol.dnsOverUdp),
          badUdpOrTcp,
          reason: 'Expected UDP rejection for $badUdpOrTcp',
        );
        expect(
          Profile.invalidDnsServer(badUdpOrTcp, DnsProtocol.dnsOverTcp),
          badUdpOrTcp,
          reason: 'Expected TCP rejection for $badUdpOrTcp',
        );
      }
      expect(
        Profile.invalidDnsServer('one.one.one.one', DnsProtocol.dnsOverTls),
        isNull,
      );
      expect(
        Profile.invalidDnsServer('dns.xn--mgba3a4f16a', DnsProtocol.dnsOverTls),
        isNull,
      );
      for (final badTls in [
        'dns',
        'localhost',
        'foo.123',
        '1.2.3',
        '999.999.999.999',
        '127.0.0.1',
        'https://dns.google',
      ]) {
        expect(
          Profile.invalidDnsServer(badTls, DnsProtocol.dnsOverTls),
          badTls,
          reason: 'Expected TLS rejection for $badTls',
        );
      }
      for (final badDoh in [
        'https://dns/dns-query',
        'https://foo.123/dns-query',
        'https://dns.google:0/dns-query',
        'https://dns.google:70000/dns-query',
        'https://dns.google:/dns-query',
        'https://127.0.0.1/dns-query',
        'https://[::1]/dns-query',
        'http://dns.google/dns-query',
        'https://dns.google/dns query',
        'dns.google/dns\nquery',
        'dns.google/dns\x00query',
      ]) {
        expect(
          Profile.invalidDnsServer(badDoh, DnsProtocol.dnsOverHttps),
          badDoh.trim(),
          reason: 'Expected DoH rejection for $badDoh',
        );
      }
      expect(
        Profile.invalidDnsServer(
          'https://[2606:4700:4700::1111]:443/dns-query',
          DnsProtocol.dnsOverHttps,
        ),
        isNull,
      );
      expect(
        Profile.invalidDnsServer(
          'wikimedia-dns.org/dns-query',
          DnsProtocol.dnsOverHttps,
        ),
        isNull,
      );
      expect(
        Profile.invalidDnsServer(
          'wikimedia-dns.org/custom-path',
          DnsProtocol.dnsOverHttps,
        ),
        isNull,
      );
      expect(
        Profile.invalidDnsServer(
          'https://wikimedia-dns.org/dns-query',
          DnsProtocol.dnsOverHttps,
        ),
        isNull,
      );
      expect(
        Profile.invalidDnsServer(
          'https://[2606:4700:4700::1111]/dns-query',
          DnsProtocol.dnsOverHttps,
        ),
        isNull,
      );
    });

    test('normalizes dns-over-https host and url inputs', () {
      expect(
        Profile.normalizeDnsServerForProtocol(
          ' wikimedia-dns.org/dns-query ',
          DnsProtocol.dnsOverHttps,
        ),
        'wikimedia-dns.org/dns-query',
      );
      expect(
        Profile.normalizeDnsServerForProtocol(
          'wikimedia-dns.org',
          DnsProtocol.dnsOverHttps,
        ),
        'wikimedia-dns.org',
      );
      expect(
        Profile.normalizeDnsServerForProtocol(
          ' https://wikimedia-dns.org/custom-path?dns=1 ',
          DnsProtocol.dnsOverHttps,
        ),
        'https://wikimedia-dns.org/custom-path?dns=1',
      );
      expect(
        Profile.normalizeDnsServerForProtocol(
          '2606:4700:4700:0000::1111',
          DnsProtocol.dnsOverHttps,
        ),
        '2606:4700:4700::1111',
      );
      expect(
        Profile.normalizeDnsServerForProtocol(
          'https://[2606:4700:4700:0000::1111]/dns-query',
          DnsProtocol.dnsOverHttps,
        ),
        'https://[2606:4700:4700::1111]/dns-query',
      );
      expect(
        Profile.validationMessageForDnsServer(
          'DNS 1',
          'dns.google',
          DnsProtocol.dnsOverUdp,
        ),
        'DNS 1: use IPv4 or IPv6 address',
      );
      expect(
        Profile.validationMessageForDnsServer(
          'DNS 1',
          'ftp://bad.example/dns-query',
          DnsProtocol.dnsOverHttps,
        ),
        'DNS 1: use hostname, IPv4/IPv6 address, or HTTPS URL',
      );
    });

    test(
      'canonicalizes IPv6 server in tryFromJson and subscriptionMatchKey',
      () {
        final profile = Profile.tryFromJson({
          'id': 'v6-1',
          'displayName': 'V6',
          'server': '[2001:0DB8:0000:0000::0001]',
          'user': 'alice',
          'dnsAutomatic': true,
          'dns1Host': '',
          'dns1Protocol': 'dnsOverUdp',
          'dns2Host': '',
          'dns2Protocol': 'dnsOverUdp',
        });
        expect(profile, isNotNull);
        expect(profile!.server, '2001:db8::1');
        expect(
          SubscriptionStore.subscriptionMatchKey(
            protocol: TunnelProtocol.l2tp,
            server: '[2001:0DB8::0001]',
            user: 'alice',
          ),
          SubscriptionStore.subscriptionMatchKey(
            protocol: TunnelProtocol.l2tp,
            server: '2001:db8::1',
            user: 'alice',
          ),
        );
      },
    );
  });

  group('ProfileStore', () {
    late SharedPreferences prefs;
    late MemorySecretStore secrets;
    late ProfileStore store;
    late AppSettingsStore settingsStore;

    setUp(() async {
      SharedPreferences.setMockInitialValues({});
      prefs = await SharedPreferences.getInstance();
      await prefs.clear();
      secrets = MemorySecretStore();
      store = ProfileStore(prefsOverride: prefs, secretsOverride: secrets);
      settingsStore = AppSettingsStore(
        prefsOverride: prefs,
        secretsOverride: secrets,
      );
    });

    test('upsert and load with secrets', () async {
      const profile = Profile(
        id: 'id-1',
        displayName: 'One',
        server: 's.example',
        user: 'alice',
        dnsAutomatic: true,
        dns1Host: '',
        dns1Protocol: DnsProtocol.dnsOverUdp,
        dns2Host: '',
        dns2Protocol: DnsProtocol.dnsOverUdp,
      );
      await store.upsertProfile(profile, password: 'pw1', psk: 'psk1');

      final list = await store.loadProfiles();
      expect(list, hasLength(1));
      expect(list.single.server, 's.example');

      final row = await store.loadProfileWithSecrets('id-1');
      expect(row, isNotNull);
      expect(row!.profile.user, 'alice');
      expect(row.password, 'pw1');
      expect(row.psk, 'psk1');
    });

    test('starts empty without seeding a default profile', () async {
      expect(await store.loadProfiles(), isEmpty);
      expect(await store.loadLastProfileId(), isNull);
    });

    test('persists connection mode and proxy settings', () async {
      await settingsStore.saveConnectionMode(ConnectionMode.proxyOnly);
      await settingsStore.saveProxySettings(
        const ProxySettings(
          httpPort: 18080,
          socksPort: 11080,
          allowLanConnections: true,
        ),
      );

      expect(
        await settingsStore.loadConnectionMode(),
        ConnectionMode.proxyOnly,
      );
      final proxy = await settingsStore.loadProxySettings();
      expect(proxy.httpPort, 18080);
      expect(proxy.socksPort, 11080);
      expect(proxy.allowLanConnections, isTrue);
    });

    test(
      'normalizes privileged and Android-reserved proxy ports to defaults',
      () {
        expect(ProxySettings.isAllowedPort(0), isFalse);
        expect(ProxySettings.isAllowedPort(80), isFalse);
        expect(ProxySettings.isAllowedPort(1023), isFalse);
        expect(ProxySettings.isAllowedPort(1024), isTrue);
        expect(ProxySettings.isAllowedPort(1701), isFalse);
        expect(ProxySettings.isAllowedPort(1723), isFalse);
        expect(ProxySettings.isAllowedPort(4500), isFalse);
        expect(ProxySettings.isAllowedPort(5037), isFalse);
        expect(ProxySettings.isAllowedPort(5353), isFalse);
        expect(ProxySettings.isAllowedPort(5554), isFalse);
        expect(ProxySettings.isAllowedPort(5555), isFalse);
        expect(ProxySettings.isAllowedPort(65536), isFalse);
        expect(
          ProxySettings.normalizePort(
            80,
            fallback: ProxySettings.defaultHttpPort,
          ),
          ProxySettings.defaultHttpPort,
        );
        expect(
          ProxySettings.normalizePort(
            5353,
            fallback: ProxySettings.defaultSocksPort,
          ),
          ProxySettings.defaultSocksPort,
        );
        expect(ProxySettings.validatePortText('80'), contains('1–1023'));
        expect(ProxySettings.validatePortText('1723'), contains('1723'));
        expect(ProxySettings.validatePortText('5353'), contains('5353'));
        expect(ProxySettings.validatePortText('5555'), contains('5555'));
        expect(ProxySettings.validatePortText('18080'), isNull);
      },
    );

    test('persists split-tunnel settings', () async {
      await settingsStore.saveSplitTunnelSettings(
        const SplitTunnelSettings(
          enabled: true,
          mode: SplitTunnelMode.exclusive,
          inclusivePackages: ['com.example.alpha'],
          exclusivePackages: [' com.example.beta ', 'com.example.beta'],
        ),
      );

      final settings = await settingsStore.loadSplitTunnelSettings();
      expect(settings.enabled, isTrue);
      expect(settings.mode, SplitTunnelMode.exclusive);
      expect(settings.inclusivePackages, ['com.example.alpha']);
      expect(settings.exclusivePackages, ['com.example.beta']);
    });

    test('persists global connectivity check settings', () async {
      final initial = await settingsStore.loadConnectivityCheckSettings();
      expect(initial.enabled, isTrue);
      expect(initial.url, ConnectivityCheckSettings.defaultUrl);
      expect(initial.timeoutMs, ConnectivityCheckSettings.defaultTimeoutMs);

      await settingsStore.saveConnectivityCheckSettings(
        const ConnectivityCheckSettings(
          enabled: false,
          url: 'https://example.com/health',
          timeoutMs: 3200,
        ),
      );

      final saved = await settingsStore.loadConnectivityCheckSettings();
      expect(saved.enabled, isFalse);
      expect(saved.url, 'https://example.com/health');
      expect(saved.timeoutMs, 3200);
    });

    test('persists global IP check settings', () async {
      final initial = await settingsStore.loadIpCheckSettings();
      expect(initial.enabled, isTrue);
      expect(initial.url, IpCheckSettings.defaultUrl);
      expect(initial.timeoutMs, IpCheckSettings.defaultTimeoutMs);

      await settingsStore.saveIpCheckSettings(
        const IpCheckSettings(
          enabled: false,
          url: 'https://icanhazip.com',
          timeoutMs: 3600,
        ),
      );

      final saved = await settingsStore.loadIpCheckSettings();
      expect(saved.enabled, isFalse);
      expect(saved.url, 'https://icanhazip.com');
      expect(saved.timeoutMs, 3600);
    });

    test('validates connectivity check timeout and preserves copyWith(0)', () {
      expect(ConnectivityCheckSettings.parseTimeoutMs(''), isNull);
      expect(ConnectivityCheckSettings.parseTimeoutMs('0'), isNull);
      expect(ConnectivityCheckSettings.parseTimeoutMs('000'), isNull);
      expect(ConnectivityCheckSettings.parseTimeoutMs('-5'), isNull);
      expect(ConnectivityCheckSettings.parseTimeoutMs('abc'), isNull);
      expect(ConnectivityCheckSettings.parseTimeoutMs('1'), 1);
      expect(ConnectivityCheckSettings.parseTimeoutMs('5000'), 5000);

      expect(ConnectivityCheckSettings.validateTimeoutMs(''), isNotNull);
      expect(ConnectivityCheckSettings.validateTimeoutMs('0'), isNotNull);
      expect(ConnectivityCheckSettings.validateTimeoutMs('000'), isNotNull);
      expect(ConnectivityCheckSettings.validateTimeoutMs('-1'), isNotNull);
      expect(ConnectivityCheckSettings.validateTimeoutMs('abc'), isNotNull);
      expect(ConnectivityCheckSettings.validateTimeoutMs('1'), isNull);
      expect(ConnectivityCheckSettings.validateTimeoutMs('5000'), isNull);

      const base = ConnectivityCheckSettings();
      final zeroed = base.copyWith(timeoutMs: 0);
      expect(zeroed.timeoutMs, 0);
    });

    test('validates connectivity check URLs strictly', () {
      const invalidUrls = <String>[
        '',
        '   ',
        'https://abc',
        'http://localhost',
        'https://foo..bar',
        'https://-a.com',
        'https://.',
        'http://256.256.256.256',
        'http://999.1.1.1',
        'https://example.com:0',
        'https://example.com:99999',
        'https://example.com:',
        'https://example.com/foo bar',
        'https://u:p@example.com',
        'ftp://example.com',
      ];
      for (final url in invalidUrls) {
        expect(
          ConnectivityCheckSettings.validateUrl(url),
          isNotNull,
          reason: 'Expected invalid URL: $url',
        );
      }

      const validUrls = <String>[
        'https://www.gstatic.com/generate_204',
        'https://example.com:8443/ping',
        'https://sub.example.xn--p1ai/health',
        'http://10.0.0.1/health',
        'http://1.1.1.1:8080',
        'http://[2606:4700:4700::1111]/',
      ];
      for (final url in validUrls) {
        expect(
          ConnectivityCheckSettings.validateUrl(url),
          isNull,
          reason: 'Expected valid URL: $url',
        );
      }
    });

    test('defaults connection haptics on and persists updates', () async {
      expect(await settingsStore.loadConnectionHapticsEnabled(), isTrue);

      await settingsStore.saveConnectionHapticsEnabled(false);

      expect(await settingsStore.loadConnectionHapticsEnabled(), isFalse);
    });

    test('defaults log display level to info and persists updates', () async {
      expect(await settingsStore.loadLogDisplayLevel(), LogDisplayLevel.info);

      await settingsStore.saveLogDisplayLevel(LogDisplayLevel.warning);
      expect(
        await settingsStore.loadLogDisplayLevel(),
        LogDisplayLevel.warning,
      );

      await settingsStore.saveLogDisplayLevel(LogDisplayLevel.error);
      expect(await settingsStore.loadLogDisplayLevel(), LogDisplayLevel.error);
    });

    test('persists battery optimization connect prompt flag', () async {
      expect(
        await settingsStore.loadBatteryOptimizationConnectPromptShown(),
        isFalse,
      );

      await settingsStore.saveBatteryOptimizationConnectPromptShown(true);

      expect(
        await settingsStore.loadBatteryOptimizationConnectPromptShown(),
        isTrue,
      );
    });

    test('persists update check consent flag', () async {
      expect(await settingsStore.loadUpdateCheckConsentGranted(), isFalse);

      await settingsStore.saveUpdateCheckConsentGranted(true);

      expect(await settingsStore.loadUpdateCheckConsentGranted(), isTrue);
    });

    test('defaults allowDirectLan false and persists updates', () async {
      expect(await settingsStore.loadAllowDirectLan(), isFalse);

      await settingsStore.saveAllowDirectLan(true);
      expect(await settingsStore.loadAllowDirectLan(), isTrue);

      await settingsStore.saveAllowDirectLan(false);
      expect(await settingsStore.loadAllowDirectLan(), isFalse);
    });

    test('loads v0.7.4 profile JSON fixture with equal fields', () async {
      await prefs.setString(
        ProfileStore.prefsKeyProfilesJson,
        jsonEncode([
          {
            'id': 'v074-1',
            'displayName': 'Legacy VPN',
            'server': 'legacy.example.com',
            'user': 'bob',
            'dnsAutomatic': false,
            'dns1Host': '1.1.1.1',
            'dns1Protocol': 'dnsOverUdp',
            'dns2Host': 'dns.example',
            'dns2Protocol': 'dnsOverTls',
            'mtu': 1380,
          },
        ]),
      );

      final loaded = await store.loadProfiles();
      expect(loaded, hasLength(1));
      final p = loaded.single;
      expect(p.id, 'v074-1');
      expect(p.displayName, 'Legacy VPN');
      expect(p.server, 'legacy.example.com');
      expect(p.user, 'bob');
      expect(p.dnsAutomatic, isFalse);
      expect(p.dns1Host, '1.1.1.1');
      expect(p.dns1Protocol, DnsProtocol.dnsOverUdp);
      expect(p.dns2Host, 'dns.example');
      expect(p.dns2Protocol, DnsProtocol.dnsOverTls);
      expect(p.mtu, 1380);
      expect(p.favorite, isFalse);
    });

    test(
      'null secret sets secretsMissing and logs warning without value',
      () async {
        final logs = <(LogLevel, String)>[];
        final loggedStore = ProfileStore(
          prefsOverride: prefs,
          secretsOverride: secrets,
          onLog: (level, message) => logs.add((level, message)),
        );
        const profile = Profile(
          id: 'id-missing',
          displayName: 'Missing',
          server: 's.example',
          user: 'alice',
          dnsAutomatic: true,
          dns1Host: '',
          dns1Protocol: DnsProtocol.dnsOverUdp,
          dns2Host: '',
          dns2Protocol: DnsProtocol.dnsOverUdp,
        );
        await loggedStore.upsertProfile(
          profile,
          password: 'super-secret-password',
          psk: 'psk1',
        );
        await secrets.delete(ProfileStore.passwordKey('id-missing'));

        final row = await loggedStore.loadProfileWithSecrets('id-missing');
        expect(row, isNotNull);
        expect(row!.secretsMissing, isTrue);
        expect(row.password, '');
        expect(row.psk, 'psk1');
        expect(
          logs.any(
            (l) =>
                l.$1 == LogLevel.warning &&
                l.$2.contains('id-missing') &&
                l.$2.contains('password') &&
                !l.$2.contains('super-secret-password'),
          ),
          isTrue,
        );
      },
    );

    test('throwing SecretStore sets secretsMissing without throwing', () async {
      final logs = <(LogLevel, String)>[];
      final throwingStore = _ThrowingReadSecretStore();
      final loggedStore = ProfileStore(
        prefsOverride: prefs,
        secretsOverride: throwingStore,
        onLog: (level, message) => logs.add((level, message)),
      );
      await prefs.setString(
        ProfileStore.prefsKeyProfilesJson,
        jsonEncode([
          const Profile(
            id: 'id-throw',
            displayName: 'Throw',
            server: 's.example',
            user: 'alice',
            dnsAutomatic: true,
            dns1Host: '',
            dns1Protocol: DnsProtocol.dnsOverUdp,
            dns2Host: '',
            dns2Protocol: DnsProtocol.dnsOverUdp,
          ).toJson(),
        ]),
      );

      final row = await loggedStore.loadProfileWithSecrets('id-throw');
      expect(row, isNotNull);
      expect(row!.secretsMissing, isTrue);
      expect(
        logs.where(
          (l) => l.$1 == LogLevel.error && l.$2.contains('PlatformException'),
        ),
        hasLength(2),
      );
    });

    test('empty string PSK round-trips with secretsMissing false', () async {
      const profile = Profile(
        id: 'id-empty-psk',
        displayName: 'NoPSK',
        server: 's.example',
        user: 'alice',
        dnsAutomatic: true,
        dns1Host: '',
        dns1Protocol: DnsProtocol.dnsOverUdp,
        dns2Host: '',
        dns2Protocol: DnsProtocol.dnsOverUdp,
      );
      await store.upsertProfile(profile, password: 'pw1', psk: '');

      final row = await store.loadProfileWithSecrets('id-empty-psk');
      expect(row, isNotNull);
      expect(row!.secretsMissing, isFalse);
      expect(row.password, 'pw1');
      expect(row.psk, '');
    });

    test('corrupt JSON backs up once and logs error', () async {
      final logs = <(LogLevel, String)>[];
      final loggedStore = ProfileStore(
        prefsOverride: prefs,
        secretsOverride: secrets,
        onLog: (level, message) => logs.add((level, message)),
      );
      await prefs.setString(ProfileStore.prefsKeyProfilesJson, '{not-json');

      expect(await loggedStore.loadProfiles(), isEmpty);
      expect(
        prefs.getString(ProfileStore.prefsKeyProfilesJsonBackup),
        '{not-json',
      );
      expect(
        logs.any(
          (l) => l.$1 == LogLevel.error && l.$2.contains('FormatException'),
        ),
        isTrue,
      );

      await prefs.setString(ProfileStore.prefsKeyProfilesJson, '{corrupt-2');
      expect(await loggedStore.loadProfiles(), isEmpty);
      expect(
        prefs.getString(ProfileStore.prefsKeyProfilesJsonBackup),
        '{not-json',
      );
    });

    test('dropped row backs up and logs keys only without values', () async {
      final logs = <(LogLevel, String)>[];
      final loggedStore = ProfileStore(
        prefsOverride: prefs,
        secretsOverride: secrets,
        onLog: (level, message) => logs.add((level, message)),
      );
      final raw = jsonEncode([
        const Profile(
          id: 'valid-1',
          displayName: 'Valid',
          server: 'ok.example',
          user: 'alice',
          dnsAutomatic: true,
          dns1Host: '',
          dns1Protocol: DnsProtocol.dnsOverUdp,
          dns2Host: '',
          dns2Protocol: DnsProtocol.dnsOverUdp,
        ).toJson(),
        {'id': '', 'server': 'secret-host.internal', 'user': 'secret-user'},
      ]);
      await prefs.setString(ProfileStore.prefsKeyProfilesJson, raw);

      final loaded = await loggedStore.loadProfiles();
      expect(loaded, hasLength(1));
      expect(loaded.single.id, 'valid-1');
      expect(prefs.getString(ProfileStore.prefsKeyProfilesJsonBackup), raw);
      final errLog = logs.singleWhere((l) => l.$1 == LogLevel.error).$2;
      expect(errLog, contains('index=1'));
      expect(errLog, contains('keys=[id, server, user]'));
      expect(errLog, isNot(contains('secret-host.internal')));
      expect(errLog, isNot(contains('secret-user')));
    });

    test(
      'upsertProfile leaves profile list unchanged when secret write throws',
      () async {
        final throwingWriteStore = _ThrowingWriteSecretStore();
        final guardedStore = ProfileStore(
          prefsOverride: prefs,
          secretsOverride: throwingWriteStore,
        );
        const profile = Profile(
          id: 'id-fail-write',
          displayName: 'FailWrite',
          server: 's.example',
          user: 'alice',
          dnsAutomatic: true,
          dns1Host: '',
          dns1Protocol: DnsProtocol.dnsOverUdp,
          dns2Host: '',
          dns2Protocol: DnsProtocol.dnsOverUdp,
        );

        await expectLater(
          guardedStore.upsertProfile(profile, password: 'pw', psk: 'psk'),
          throwsA(isA<PlatformException>()),
        );
        expect(await guardedStore.loadProfiles(), isEmpty);
      },
    );

    test(
      'checkUpgradeStatusOnce logs once and warns when state is not ok',
      () async {
        final logs = <(LogLevel, String)>[];
        final fakeSecrets = _FakeUpgradeSecretStore(
          const SecureStorageUpgradeStatus(
            state: SecureStorageUpgradeState.legacyDataUnreadable,
            reason: SecureStorageUpgradeReason.decryptFailed,
            entryCount: 2,
            willDiscardOnNextAccess: false,
          ),
        );
        final upgradeStore = ProfileStore(
          prefsOverride: prefs,
          secretsOverride: fakeSecrets,
          onLog: (level, message) => logs.add((level, message)),
        );

        await upgradeStore.checkUpgradeStatusOnce();
        await upgradeStore.checkUpgradeStatusOnce();

        expect(fakeSecrets.calls, 1);
        expect(logs, hasLength(1));
        expect(logs.single.$1, LogLevel.warning);
        expect(
          logs.single.$2,
          'secure_storage upgrade state=legacyDataUnreadable reason=decryptFailed entries=2 discardNext=false',
        );
      },
    );

    test(
      'toggleProfileFavorite orders starred first, unstars to top of others, and enforces max 5',
      () async {
        for (var i = 1; i <= 6; i++) {
          await store.upsertProfile(
            Profile(
              id: 'p$i',
              displayName: 'Profile $i',
              server: 's$i.example',
              user: 'u',
            ),
            password: 'pw',
            psk: '',
          );
        }

        // First starred goes to top; second starred follows it.
        var res = await store.toggleProfileFavorite('p4');
        expect(res.limitReached, isFalse);
        expect(res.favorite, isTrue);
        expect(res.profiles.map((p) => p.id), [
          'p4',
          'p1',
          'p2',
          'p3',
          'p5',
          'p6',
        ]);

        res = await store.toggleProfileFavorite('p2');
        expect(res.limitReached, isFalse);
        expect(res.profiles.map((p) => p.id), [
          'p4',
          'p2',
          'p1',
          'p3',
          'p5',
          'p6',
        ]);

        // Star up to 5.
        await store.toggleProfileFavorite('p6');
        await store.toggleProfileFavorite('p1');
        res = await store.toggleProfileFavorite('p5');
        expect(res.profiles.where((p) => p.favorite).length, 5);
        expect(res.profiles.map((p) => p.id), [
          'p4',
          'p2',
          'p6',
          'p1',
          'p5',
          'p3',
        ]);

        // 6th favorite is rejected without modifying order.
        final blocked = await store.toggleProfileFavorite('p3');
        expect(blocked.limitReached, isTrue);
        expect(blocked.favorite, isFalse);
        expect(blocked.profiles.map((p) => p.id), [
          'p4',
          'p2',
          'p6',
          'p1',
          'p5',
          'p3',
        ]);
        expect((await store.loadProfiles()).where((p) => p.favorite).length, 5);

        // Unstarring p4 puts it right below remaining favorites (top of non-favorites).
        final unstarred = await store.toggleProfileFavorite('p4');
        expect(unstarred.limitReached, isFalse);
        expect(unstarred.favorite, isFalse);
        expect(unstarred.profiles.map((p) => p.id), [
          'p2',
          'p6',
          'p1',
          'p5',
          'p4',
          'p3',
        ]);
      },
    );

    test(
      'reorderProfiles moves favorites and non-favorites separately and persists',
      () async {
        for (final id in ['a', 'b', 'c', 'd', 'e']) {
          await store.upsertProfile(
            Profile(
              id: id,
              displayName: id.toUpperCase(),
              server: '$id.example',
              user: 'u',
            ),
            password: 'pw',
            psk: '',
          );
        }
        await store.toggleProfileFavorite('d');
        await store.toggleProfileFavorite('b');
        // Order now: [d*, b*, a, c, e]

        final favReordered = await store.reorderProfiles(
          favoritesSection: true,
          oldIndex: 0,
          newIndex: 1,
        );
        expect(favReordered.map((p) => p.id), ['b', 'd', 'a', 'c', 'e']);

        final otherReordered = await store.reorderProfiles(
          favoritesSection: false,
          oldIndex: 2,
          newIndex: 0,
        );
        expect(otherReordered.map((p) => p.id), ['b', 'd', 'e', 'a', 'c']);

        final reloaded = await store.loadProfiles();
        expect(reloaded.map((p) => p.id), ['b', 'd', 'e', 'a', 'c']);
        expect(reloaded.where((p) => p.favorite).map((p) => p.id), ['b', 'd']);
      },
    );

    test('upsertProfile preserves favorite flag and position', () async {
      await store.upsertProfile(
        const Profile(
          id: 'p1',
          displayName: 'One',
          server: 'one.example',
          user: 'u',
        ),
        password: 'pw',
        psk: '',
      );
      await store.upsertProfile(
        const Profile(
          id: 'p2',
          displayName: 'Two',
          server: 'two.example',
          user: 'u',
        ),
        password: 'pw',
        psk: '',
      );
      await store.toggleProfileFavorite('p2');
      // Order: [p2*, p1]

      await store.upsertProfile(
        const Profile(
          id: 'p2',
          displayName: 'Two Updated',
          server: 'two.example',
          user: 'u',
          favorite: true,
        ),
        password: 'pw',
        psk: '',
      );

      final loaded = await store.loadProfiles();
      expect(loaded.map((p) => p.id), ['p2', 'p1']);
      expect(loaded.first.favorite, isTrue);
      expect(loaded.first.displayName, 'Two Updated');
    });

    test(
      'PPTP profile does not mark secretsMissing when psk secret is absent',
      () async {
        const pptp = Profile(
          id: 'p-pptp',
          displayName: 'PPTP Branch',
          server: 'pptp.example',
          user: 'alice',
          protocol: TunnelProtocol.pptp,
        );
        await store.upsertProfile(pptp, password: 'pw', psk: 'ignored');
        await secrets.delete(ProfileStore.pskKey('p-pptp'));

        final row = await store.loadProfileWithSecrets('p-pptp');
        expect(row, isNotNull);
        expect(row!.profile.protocol, TunnelProtocol.pptp);
        expect(row.password, 'pw');
        expect(row.psk, isEmpty);
        expect(row.secretsMissing, isFalse);
      },
    );

    test('Profile value equality compares all fields', () {
      const a = Profile(
        id: 'p1',
        displayName: 'Alpha',
        server: 'alpha.example',
        user: 'alice',
        protocol: TunnelProtocol.l2tp,
      );
      const b = Profile(
        id: 'p1',
        displayName: 'Alpha',
        server: 'alpha.example',
        user: 'alice',
        protocol: TunnelProtocol.l2tp,
      );
      const c = Profile(
        id: 'p1',
        displayName: 'Alpha',
        server: 'alpha.example',
        user: 'alice',
        protocol: TunnelProtocol.pptp,
      );
      expect(a, equals(b));
      expect(a.hashCode, equals(b.hashCode));
      expect(a, isNot(equals(c)));

      final forced = a.copyWith(forceUserspaceVpn: true);
      expect(forced.forceUserspaceVpn, isTrue);
      expect(forced.toJson()['forceUserspaceVpn'], isTrue);
      expect(a, isNot(equals(forced)));

      final switchedToPptp = forced.copyWith(protocol: TunnelProtocol.pptp);
      expect(switchedToPptp.forceUserspaceVpn, isFalse);
      expect(switchedToPptp.toJson().containsKey('forceUserspaceVpn'), isFalse);

      final parsedL2tp = Profile.tryFromJson(forced.toJson());
      expect(parsedL2tp?.forceUserspaceVpn, isTrue);
      final parsedPptp = Profile.tryFromJson({
        ...switchedToPptp.toJson(),
        'forceUserspaceVpn': true,
      });
      expect(parsedPptp?.forceUserspaceVpn, isFalse);
    });

    test(
      'persists, defaults to auto, and compares lcpExtensions, swCompression, and multilink',
      () {
        const defaults = Profile(
          id: 'p1',
          displayName: 'Default',
          server: 'vpn.example',
          user: 'alice',
        );
        expect(defaults.lcpExtensions, LcpExtensionsMode.auto);
        expect(defaults.swCompression, PppSettingMode.auto);
        expect(defaults.multilink, PppSettingMode.auto);

        final configured = defaults.copyWith(
          lcpExtensions: LcpExtensionsMode.off,
          swCompression: PppSettingMode.on,
          multilink: PppSettingMode.off,
        );
        expect(configured, isNot(equals(defaults)));
        expect(configured.toJson()['lcpExtensions'], 'off');
        expect(configured.toJson()['swCompression'], 'on');
        expect(configured.toJson()['multilink'], 'off');

        final roundTripped = Profile.tryFromJson(configured.toJson());
        expect(roundTripped, equals(configured));
        expect(roundTripped.hashCode, equals(configured.hashCode));

        final legacyJson = Map<String, dynamic>.from(defaults.toJson())
          ..remove('lcpExtensions')
          ..remove('swCompression')
          ..remove('multilink');
        final legacyParsed = Profile.tryFromJson(legacyJson);
        expect(legacyParsed?.lcpExtensions, LcpExtensionsMode.auto);
        expect(legacyParsed?.swCompression, PppSettingMode.auto);
        expect(legacyParsed?.multilink, PppSettingMode.auto);
      },
    );

    test(
      'upsertProfile with selectAsLastProfile=false keeps lastProfileId unchanged',
      () async {
        await store.upsertProfile(
          const Profile(
            id: 'p1',
            displayName: 'One',
            server: 'one.example',
            user: 'u1',
          ),
          password: 'pw1',
          psk: 'psk1',
        );
        expect(await store.loadLastProfileId(), 'p1');

        await store.upsertProfile(
          const Profile(
            id: 'p2',
            displayName: 'Two',
            server: 'two.example',
            user: 'u2',
          ),
          password: 'pw2',
          psk: 'psk2',
          selectAsLastProfile: false,
        );
        expect(await store.loadLastProfileId(), 'p1');
      },
    );

    test(
      'applySubscriptionSync logs added, updated (including l2tpv3Mode and changed fields), and removed profiles without PII',
      () async {
        final logs = <(LogLevel, String)>[];
        final loggedStore = ProfileStore(
          prefsOverride: prefs,
          secretsOverride: secrets,
          onLog: (level, message) => logs.add((level, message)),
        );
        final loggedSubStore = SubscriptionStore(
          profileStore: loggedStore,
          onLog: (level, message) => logs.add((level, message)),
        );
        const sub = Subscription(
          id: 'sub-1',
          name: 'Secret Sub',
          url: 'https://secret.sub.example/list',
        );
        await loggedSubStore.saveSubscription(sub);

        const initialV3 = ProfileTransferEnvelope(
          protocol: TunnelProtocol.l2tpv3,
          l2tpv3Mode: L2tpv3Mode.ip115,
          displayName: 'Secret Node A',
          server: 'a.secret.example',
          user: 'secret-user-a',
          password: 'secret-pw-a',
          psk: 'secret-psk-a',
          dnsAutomatic: true,
          dns1Host: '',
          dns1Protocol: DnsProtocol.dnsOverUdp,
          dns2Host: '',
          dns2Protocol: DnsProtocol.dnsOverUdp,
        );
        const initialL2tp = ProfileTransferEnvelope(
          protocol: TunnelProtocol.l2tp,
          displayName: 'Secret Node B',
          server: 'b.secret.example',
          user: 'secret-user-b',
          password: 'secret-pw-b',
          psk: 'secret-psk-b',
          dnsAutomatic: true,
          dns1Host: '',
          dns1Protocol: DnsProtocol.dnsOverUdp,
          dns2Host: '',
          dns2Protocol: DnsProtocol.dnsOverUdp,
        );

        await loggedSubStore.applySubscriptionSync(
          subscription: sub,
          envelopes: const [initialV3, initialL2tp],
          trigger: SubscriptionSyncTrigger.manual,
          syncedAt: DateTime.utc(2026, 12, 1),
        );

        final savedAfterAdd = await loggedStore.loadProfiles();
        expect(savedAfterAdd, hasLength(2));
        expect(
          logs.where((l) => l.$2.startsWith('Subscription profile added')),
          hasLength(2),
        );
        expect(
          logs.any(
            (l) =>
                l.$2.contains('protocol=l2tpv3') &&
                l.$2.contains('l2tpv3Mode=ip115'),
          ),
          isTrue,
        );

        logs.clear();

        // Second sync: coerce v3 node to udp1701 and drop Node B.
        const updatedV3 = ProfileTransferEnvelope(
          protocol: TunnelProtocol.l2tpv3,
          l2tpv3Mode: L2tpv3Mode.udp1701,
          displayName: 'Secret Node A',
          server: 'a.secret.example',
          user: 'secret-user-a',
          password: 'secret-pw-a',
          psk: 'secret-psk-a',
          dnsAutomatic: true,
          dns1Host: '',
          dns1Protocol: DnsProtocol.dnsOverUdp,
          dns2Host: '',
          dns2Protocol: DnsProtocol.dnsOverUdp,
        );
        final updateSummary = await loggedSubStore.applySubscriptionSync(
          subscription: sub,
          envelopes: const [updatedV3],
          trigger: SubscriptionSyncTrigger.manual,
          syncedAt: DateTime.utc(2026, 12, 2),
        );

        expect(updateSummary.updatedCount, 1);
        expect(updateSummary.removedCount, 1);
        final v3Id = savedAfterAdd.first.id;
        final removedId = savedAfterAdd.last.id;
        expect(
          logs.any(
            (l) =>
                l.$2.contains('Subscription profile updated sub=sub-1') &&
                l.$2.contains('profile=$v3Id') &&
                l.$2.contains('changed=[l2tpv3Mode]') &&
                l.$2.contains('l2tpv3Mode=udp1701'),
          ),
          isTrue,
        );
        expect(
          logs.any(
            (l) =>
                l.$2 ==
                'Subscription profiles removed sub=sub-1 count=1 ids=$removedId',
          ),
          isTrue,
        );

        for (final (_, message) in logs) {
          expect(message, isNot(contains('Secret Sub')));
          expect(message, isNot(contains('Secret Node')));
          expect(message, isNot(contains('secret.example')));
          expect(message, isNot(contains('secret-user')));
          expect(message, isNot(contains('secret-pw')));
          expect(message, isNot(contains('secret-psk')));
        }
      },
    );

    test('autoUpdateCheckEnabled defaults to false and persists', () async {
      expect(await settingsStore.loadAutoUpdateCheckEnabled(), isFalse);
      await settingsStore.saveAutoUpdateCheckEnabled(true);
      expect(await settingsStore.loadAutoUpdateCheckEnabled(), isTrue);
      await settingsStore.saveAutoUpdateCheckEnabled(false);
      expect(await settingsStore.loadAutoUpdateCheckEnabled(), isFalse);
    });

    test('blocks share link and export when secrets are missing', () async {
      const profile = Profile(
        id: 'missing-secret-share',
        displayName: 'Office',
        server: 'vpn.example',
        user: 'alice',
        dnsAutomatic: true,
        dns1Host: '',
        dns1Protocol: DnsProtocol.dnsOverUdp,
        dns2Host: '',
        dns2Protocol: DnsProtocol.dnsOverUdp,
      );
      await store.upsertProfile(profile, password: 'pw', psk: 'psk');
      await secrets.delete(ProfileStore.passwordKey(profile.id));

      await expectLater(
        store.copyProfileShareLink(profile.id),
        throwsA(isA<ProfileStoreException>()),
      );
      await expectLater(
        store.exportProfileFile(profile.id),
        throwsA(isA<ProfileStoreException>()),
      );
    });

    test(
      'copyProfileShareLinks writes one tf uri per line and fails fast on missing secrets',
      () async {
        await store.upsertProfile(
          const Profile(
            id: 'p1',
            displayName: 'Alpha',
            server: 'alpha.example',
            user: 'alice',
          ),
          password: 'pw1',
          psk: 'psk1',
        );
        await store.upsertProfile(
          const Profile(
            id: 'p2',
            displayName: 'Beta',
            server: 'beta.example',
            user: 'bob',
          ),
          password: 'pw2',
          psk: 'psk2',
        );

        String? clipboardText;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SystemChannels.platform, (call) async {
              if (call.method == 'Clipboard.setData') {
                final args = Map<String, dynamic>.from(call.arguments as Map);
                clipboardText = args['text'] as String?;
              }
              return null;
            });
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(SystemChannels.platform, null);
        });

        await store.copyProfileShareLinks(['p1', 'p2']);

        final lines = clipboardText!.split('\n');
        expect(lines, hasLength(2));
        expect(
          ProfileTransferEnvelope.fromTfUri(lines[0]).displayName,
          'Alpha',
        );
        expect(ProfileTransferEnvelope.fromTfUri(lines[1]).displayName, 'Beta');

        clipboardText = null;
        await secrets.delete(ProfileStore.passwordKey('p2'));
        await expectLater(
          store.copyProfileShareLinks(['p1', 'p2']),
          throwsA(
            isA<ProfileStoreException>().having(
              (e) => e.message,
              'message',
              contains('Beta'),
            ),
          ),
        );
        await expectLater(
          store.exportProfileFiles(['p1', 'p2'], combined: true),
          throwsA(
            isA<ProfileStoreException>().having(
              (e) => e.message,
              'message',
              contains('Beta'),
            ),
          ),
        );
        expect(clipboardText, isNull);
      },
    );

    test(
      'migrates legacy profiles without ipsecAuth based on stored PSK and persists certificate secrets',
      () async {
        final legacyJson = jsonEncode([
          {
            'id': 'legacy-psk',
            'displayName': 'With PSK',
            'server': 'psk.example.com',
            'user': 'u1',
            'protocol': 'l2tp',
            'dnsAutomatic': true,
            'dns1Host': '',
            'dns1Protocol': 'dnsOverUdp',
            'dns2Host': '',
            'dns2Protocol': 'dnsOverUdp',
          },
          {
            'id': 'legacy-none',
            'displayName': 'No PSK',
            'server': 'none.example.com',
            'user': 'u2',
            'protocol': 'l2tp',
            'dnsAutomatic': true,
            'dns1Host': '',
            'dns1Protocol': 'dnsOverUdp',
            'dns2Host': '',
            'dns2Protocol': 'dnsOverUdp',
          },
        ]);
        SharedPreferences.setMockInitialValues({
          ProfileStore.prefsKeyProfilesJson: legacyJson,
        });
        final prefs = await SharedPreferences.getInstance();
        final secrets = MemorySecretStore({
          ProfileStore.passwordKey('legacy-psk'): 'pw1',
          ProfileStore.pskKey('legacy-psk'): 'my-secret-psk',
          ProfileStore.passwordKey('legacy-none'): 'pw2',
          ProfileStore.pskKey('legacy-none'): '',
        });
        final store = ProfileStore(
          prefsOverride: prefs,
          secretsOverride: secrets,
        );

        final migrated = await store.loadProfiles();
        expect(migrated, hasLength(2));
        expect(migrated[0].ipsecAuth, IpsecAuthMethod.psk);
        expect(migrated[1].ipsecAuth, IpsecAuthMethod.none);
        // Persisted JSON now contains explicit ipsecAuth values.
        final persistedRaw = prefs.getString(
          ProfileStore.prefsKeyProfilesJson,
        )!;
        expect(persistedRaw, contains('"ipsecAuth":"psk"'));
        expect(persistedRaw, contains('"ipsecAuth":"none"'));

        // Certificate profile stores and cleans up cert secrets cleanly.
        const certProfile = Profile(
          id: 'cert-1',
          displayName: 'Cert VPN',
          server: 'cert.example.com',
          user: 'alice',
          ipsecAuth: IpsecAuthMethod.certificate,
          verifyServerCert: false,
          clientCertSummary: 'alice • 2030-01-01',
          caCertSummary: 'Private CA • 2035-01-01',
        );
        await store.upsertProfile(
          certProfile,
          password: 'pw3',
          psk: 'ignored',
          clientCert:
              '-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----',
          clientKey:
              '-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----',
          caCert: '-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----',
        );
        final row = await store.loadProfileWithSecrets('cert-1');
        expect(row, isNotNull);
        expect(row!.secretsMissing, isFalse);
        expect(row.psk, isEmpty);
        expect(row.clientCert, contains('CERT'));
        expect(row.clientKey, contains('KEY'));
        expect(row.caCert, contains('CA'));

        await store.deleteProfile('cert-1');
        expect(
          await secrets.read(ProfileStore.clientCertKey('cert-1')),
          isNull,
        );
        expect(await secrets.read(ProfileStore.clientKeyKey('cert-1')), isNull);
        expect(await secrets.read(ProfileStore.caCertKey('cert-1')), isNull);
      },
    );
  });
}
