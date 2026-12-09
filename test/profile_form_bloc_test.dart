import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/features/profiles/data/certificate_parser.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/presentation/bloc/profile_form_bloc.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_contract.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

import 'support/fake_certificate_parser.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late ProfileStore store;
  late FakeCertificateParser certParser;
  late ProfileFormBloc bloc;

  setUp(() {
    SharedPreferences.setMockInitialValues({});
    store = ProfileStore(secretsOverride: MemorySecretStore());
    certParser = FakeCertificateParser();
    bloc = ProfileFormBloc(store, certificateParser: certParser);
    addTearDown(bloc.close);
  });

  Future<ProfileFormState> dispatch(
    ProfileFormEvent event,
    bool Function(ProfileFormState) matches,
  ) {
    final result = bloc.stream.firstWhere(matches);
    bloc.add(event);
    return result;
  }

  test('opening a deleted profile reports that it no longer exists', () async {
    final state = await dispatch(
      const ProfileFormStarted('deleted-id'),
      (state) => state.loadError != null,
    );
    expect(state.profileId, 'deleted-id');
    expect(state.loading, isFalse);
    expect(state.loadError, AppL10n.current.profileNoLongerExists);
  });

  test('manual DNS validation keeps invalid settings out of storage', () async {
    await dispatch(
      const ProfileFormStarted(null),
      (state) => !state.loading && state.profileId.isNotEmpty,
    );
    await dispatch(
      const ProfileFormDraftUpdated(psk: 'test-psk', dnsAutomatic: false),
      (state) => state.psk == 'test-psk' && !state.dnsAutomatic,
    );

    Future<void> expectSaveError(String message) async {
      final previousMessage = bloc.state.messageId;
      final state = await dispatch(
        const ProfileFormSaveRequested(),
        (state) => state.messageId > previousMessage,
      );
      expect(state.message, message);
      expect(state.saved, isFalse);
      expect(await store.loadProfiles(), isEmpty);
    }

    await expectSaveError(AppL10n.current.enterDnsOrEnableAutomatic);
    const invalidServer = 'https://example.com/path';
    await dispatch(
      const ProfileFormDraftUpdated(
        dns1Protocol: DnsProtocol.dnsOverTls,
        dns1: invalidServer,
      ),
      (state) =>
          state.dns1Protocol == DnsProtocol.dnsOverTls &&
          state.dns1 == invalidServer,
    );
    await expectSaveError(
      Profile.validationMessageForDnsServer(
        'DNS 1',
        invalidServer,
        DnsProtocol.dnsOverTls,
      ),
    );

    await dispatch(
      const ProfileFormDraftUpdated(
        dns1: 'dns.example.com',
        dns2Protocol: DnsProtocol.dnsOverTls,
        dns2: invalidServer,
      ),
      (state) =>
          state.dns1 == 'dns.example.com' &&
          state.dns2Protocol == DnsProtocol.dnsOverTls &&
          state.dns2 == invalidServer,
    );
    await expectSaveError(
      Profile.validationMessageForDnsServer(
        'DNS 2',
        invalidServer,
        DnsProtocol.dnsOverTls,
      ),
    );
  });

  test('validates and persists pppAuth and mppeMode policies', () async {
    await dispatch(
      const ProfileFormStarted(null),
      (state) => !state.loading && state.profileId.isNotEmpty,
    );
    await dispatch(
      const ProfileFormDraftUpdated(
        protocol: TunnelProtocol.pptp,
        pppAuth: PppAuthMethod.chapMd5,
        mppeMode: MppeMode.on,
      ),
      (state) =>
          state.protocol == TunnelProtocol.pptp &&
          state.pppAuth == PppAuthMethod.chapMd5 &&
          state.mppeMode == MppeMode.on,
    );
    expect(bloc.state.mppeErrorText, AppL10n.current.mppeRequiresMschapV2);

    final prevMsg = bloc.state.messageId;
    final blocked = await dispatch(
      const ProfileFormSaveRequested(),
      (state) => state.messageId > prevMsg,
    );
    expect(blocked.saved, isFalse);
    expect(blocked.message, AppL10n.current.mppeRequiresMschapV2);

    await dispatch(
      const ProfileFormDraftUpdated(pppAuth: PppAuthMethod.mschapV2),
      (state) => state.pppAuth == PppAuthMethod.mschapV2,
    );
    expect(bloc.state.mppeErrorText, isNull);

    final savedState = await dispatch(
      const ProfileFormSaveRequested(),
      (state) => state.saved,
    );
    expect(savedState.saved, isTrue);
    final stored = (await store.loadProfiles()).single;
    expect(stored.protocol, TunnelProtocol.pptp);
    expect(stored.pppAuth, PppAuthMethod.mschapV2);
    expect(stored.mppeMode, MppeMode.on);
  });

  test(
    'loads rootDetected and persists forceUserspaceVpn for L2TP only',
    () async {
      final rootedBloc = ProfileFormBloc(
        store,
        certificateParser: certParser,
        isRootDetected: () async => true,
      );
      addTearDown(rootedBloc.close);

      final startedFuture = rootedBloc.stream.firstWhere(
        (state) =>
            !state.loading && state.rootDetected && state.profileId.isNotEmpty,
      );
      rootedBloc.add(const ProfileFormStarted(null));
      final started = await startedFuture;
      expect(started.rootDetected, isTrue);
      expect(started.forceUserspaceVpn, isFalse);

      final toggledFuture = rootedBloc.stream.firstWhere(
        (state) => state.forceUserspaceVpn,
      );
      rootedBloc.add(
        const ProfileFormDraftUpdated(psk: 'test-psk', forceUserspaceVpn: true),
      );
      await toggledFuture;

      final savedL2tpFuture = rootedBloc.stream.firstWhere(
        (state) => state.saved,
      );
      rootedBloc.add(const ProfileFormSaveRequested());
      await savedL2tpFuture;
      final storedL2tp = (await store.loadProfiles()).single;
      expect(storedL2tp.forceUserspaceVpn, isTrue);

      final switchedPptpFuture = rootedBloc.stream.firstWhere(
        (state) => state.protocol == TunnelProtocol.pptp,
      );
      rootedBloc.add(
        const ProfileFormDraftUpdated(protocol: TunnelProtocol.pptp),
      );
      await switchedPptpFuture;

      final savedPptpFuture = rootedBloc.stream.firstWhere(
        (state) => state.saved,
      );
      rootedBloc.add(const ProfileFormSaveRequested());
      await savedPptpFuture;
      final storedPptp = (await store.loadProfiles()).single;
      expect(storedPptp.forceUserspaceVpn, isFalse);
    },
  );

  test(
    'persists lcpExtensions, swCompression, and multilink policies across protocols',
    () async {
      await dispatch(
        const ProfileFormStarted(null),
        (state) => !state.loading && state.profileId.isNotEmpty,
      );
      expect(bloc.state.lcpExtensions, LcpExtensionsMode.auto);
      expect(bloc.state.swCompression, PppSettingMode.auto);
      expect(bloc.state.multilink, PppSettingMode.auto);

      await dispatch(
        const ProfileFormDraftUpdated(
          psk: 'test-psk',
          lcpExtensions: LcpExtensionsMode.off,
          swCompression: PppSettingMode.on,
          multilink: PppSettingMode.off,
        ),
        (state) =>
            state.psk == 'test-psk' &&
            state.lcpExtensions == LcpExtensionsMode.off &&
            state.swCompression == PppSettingMode.on &&
            state.multilink == PppSettingMode.off,
      );
      await dispatch(const ProfileFormSaveRequested(), (state) => state.saved);

      final stored = (await store.loadProfiles()).single;
      expect(stored.lcpExtensions, LcpExtensionsMode.off);
      expect(stored.swCompression, PppSettingMode.on);
      expect(stored.multilink, PppSettingMode.off);
    },
  );

  test(
    'validates IPsec auth requirements and imports/persists certificate auth settings',
    () async {
      await dispatch(
        const ProfileFormStarted(null),
        (state) => !state.loading && state.profileId.isNotEmpty,
      );
      expect(bloc.state.ipsecAuth, IpsecAuthMethod.psk);

      // Saving PSK mode without a PSK is blocked.
      var prevMsg = bloc.state.messageId;
      var blocked = await dispatch(
        const ProfileFormSaveRequested(),
        (state) => state.messageId > prevMsg,
      );
      expect(blocked.saved, isFalse);
      expect(blocked.message, AppL10n.current.ipsecPskRequired);
      expect(blocked.pskErrorText, AppL10n.current.ipsecPskRequired);

      // Switching to Certificate mode requires both client cert and RSA key.
      await dispatch(
        const ProfileFormDraftUpdated(ipsecAuth: IpsecAuthMethod.certificate),
        (state) => state.ipsecAuth == IpsecAuthMethod.certificate,
      );
      prevMsg = bloc.state.messageId;
      blocked = await dispatch(
        const ProfileFormSaveRequested(),
        (state) => state.messageId > prevMsg,
      );
      expect(blocked.saved, isFalse);
      expect(blocked.message, AppL10n.current.ipsecClientCertRequired);

      certParser.onParseX509Cert = (bytes) async => const ParsedX509CertResult(
        certPem: '-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----',
        summary: 'client.example • 2030-01-01',
      );
      await dispatch(
        ProfileFormClientCertPicked(Uint8List.fromList([1, 2, 3])),
        (state) => state.clientCert.isNotEmpty,
      );
      prevMsg = bloc.state.messageId;
      blocked = await dispatch(
        const ProfileFormSaveRequested(),
        (state) => state.messageId > prevMsg,
      );
      expect(blocked.saved, isFalse);
      expect(blocked.message, AppL10n.current.ipsecClientKeyRequired);

      certParser.onParsePrivateKey =
          (bytes, {String? password, String? expectedCertPem}) async =>
              '-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----';
      await dispatch(
        ProfileFormClientKeyPicked(Uint8List.fromList([4, 5, 6])),
        (state) => state.clientKey.isNotEmpty,
      );

      certParser.onParseX509Cert = (bytes) async => const ParsedX509CertResult(
        certPem: '-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----',
        summary: 'Root CA • 2035-01-01',
      );
      await dispatch(
        ProfileFormCaCertPicked(Uint8List.fromList([7, 8, 9])),
        (state) => state.caCert.isNotEmpty,
      );
      await dispatch(
        const ProfileFormDraftUpdated(verifyServerCert: false),
        (state) => !state.verifyServerCert,
      );

      final saved = await dispatch(
        const ProfileFormSaveRequested(),
        (state) => state.saved,
      );
      expect(saved.saved, isTrue);

      final loaded = await store.loadProfileWithSecrets(saved.profileId);
      expect(loaded, isNotNull);
      expect(loaded!.profile.ipsecAuth, IpsecAuthMethod.certificate);
      expect(loaded.profile.verifyServerCert, isFalse);
      expect(loaded.profile.clientCertSummary, 'client.example • 2030-01-01');
      expect(loaded.profile.caCertSummary, 'Root CA • 2035-01-01');
      expect(loaded.clientCert, contains('BEGIN CERTIFICATE'));
      expect(loaded.clientKey, contains('BEGIN PRIVATE KEY'));
      expect(loaded.caCert, contains('CA'));
      expect(loaded.secretsMissing, isFalse);
    },
  );

  test(
    'PKCS#12 import prompts for passphrase on bad password and retries cleanly',
    () async {
      await dispatch(
        const ProfileFormStarted(null),
        (state) => !state.loading && state.profileId.isNotEmpty,
      );
      certParser.onParsePkcs12 = (bytes, {String? password}) async {
        if (password == 'secret') {
          return const ParsedPkcs12Result(
            clientCertPem:
                '-----BEGIN CERTIFICATE-----\nP12\n-----END CERTIFICATE-----',
            clientKeyPem:
                '-----BEGIN PRIVATE KEY-----\nP12KEY\n-----END PRIVATE KEY-----',
            caCertPem:
                '-----BEGIN CERTIFICATE-----\nP12CA\n-----END CERTIFICATE-----',
            clientCertSummary: 'alice@corp • 2030-01-01',
            caCertSummary: 'Corp CA • 2035-01-01',
          );
        }
        throw const CertificateParseException(
          CertificateParseException.wrongPassword,
          'wrong password',
        );
      };

      final prompt = await dispatch(
        ProfileFormPkcs12Picked(Uint8List.fromList([0x30, 0x82])),
        (state) => state.pendingPassphrase != null,
      );
      expect(prompt.pendingPassphrase?.target, CertPassphraseTarget.pkcs12);
      expect(prompt.pendingPassphrase?.errorText, isNull);

      final retryPrompt = await dispatch(
        const ProfileFormCertPassphraseSubmitted('wrong'),
        (state) => state.pendingPassphrase?.errorText != null,
      );
      expect(
        retryPrompt.pendingPassphrase?.requestId,
        greaterThan(prompt.pendingPassphrase!.requestId),
      );

      final imported = await dispatch(
        const ProfileFormCertPassphraseSubmitted('secret'),
        (state) =>
            state.clientCert.isNotEmpty && state.pendingPassphrase == null,
      );
      expect(imported.clientCertSummary, 'alice@corp • 2030-01-01');
      expect(imported.caCertSummary, 'Corp CA • 2035-01-01');
      expect(imported.clientKey, contains('P12KEY'));

      // Cancellation clears pending passphrase without mutating cert fields.
      final cancelPrompt = await dispatch(
        ProfileFormPkcs12Picked(Uint8List.fromList([0x30, 0x82])),
        (state) => state.pendingPassphrase != null,
      );
      expect(cancelPrompt.pendingPassphrase, isNotNull);
      final cancelled = await dispatch(
        const ProfileFormCertPassphraseCancelled(),
        (state) => state.pendingPassphrase == null,
      );
      expect(cancelled.clientCertSummary, 'alice@corp • 2030-01-01');
    },
  );

  test(
    'importing client cert after private key re-runs key match check and MethodChannelCertificateParser maps errors',
    () async {
      await dispatch(
        const ProfileFormStarted(null),
        (state) => !state.loading && state.profileId.isNotEmpty,
      );
      String? checkedCertPem;
      certParser.onParsePrivateKey =
          (bytes, {String? password, String? expectedCertPem}) async {
            checkedCertPem = expectedCertPem;
            if (expectedCertPem != null && expectedCertPem.contains('NEW')) {
              throw const CertificateParseException(
                CertificateParseException.keyMismatch,
              );
            }
            return '-----BEGIN PRIVATE KEY-----\nEXISTING\n-----END PRIVATE KEY-----';
          };
      certParser.onParseX509Cert = (bytes) async => const ParsedX509CertResult(
        certPem: '-----BEGIN CERTIFICATE-----\nNEW\n-----END CERTIFICATE-----',
        summary: 'new-cert',
      );

      await dispatch(
        ProfileFormClientKeyPicked(Uint8List.fromList([1, 2, 3])),
        (state) => state.clientKey.contains('EXISTING'),
      );
      final prevMsg = bloc.state.messageId;
      final afterMismatch = await dispatch(
        ProfileFormClientCertPicked(Uint8List.fromList([4, 5, 6])),
        (state) => state.messageId > prevMsg && !state.importingCert,
      );
      expect(checkedCertPem, contains('NEW'));
      expect(afterMismatch.messageIsError, isTrue);
      expect(afterMismatch.clientCert, isEmpty);

      // MethodChannelCertificateParser preserves native error codes from PlatformException.
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            const MethodChannel(VpnContract.channel),
            (call) async => throw PlatformException(
              code: CertificateParseException.noRsaKey,
              message: 'RSA required',
            ),
          );
      addTearDown(
        () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              const MethodChannel(VpnContract.channel),
              null,
            ),
      );
      const channelParser = MethodChannelCertificateParser();
      await expectLater(
        channelParser.parsePrivateKey(Uint8List.fromList([1])),
        throwsA(
          isA<CertificateParseException>().having(
            (e) => e.code,
            'code',
            CertificateParseException.noRsaKey,
          ),
        ),
      );
    },
  );

  test(
    'preserving existing L2TPv3 IP115 before async root check finishes does not downgrade to UDP1701',
    () async {
      await store.upsertProfile(
        const Profile(
          id: 'p-ip115',
          displayName: 'IP115 Profile',
          server: 'vpn.example.com',
          user: 'alice',
          protocol: TunnelProtocol.l2tpv3,
          ipsecAuth: IpsecAuthMethod.psk,
          l2tpv3Mode: L2tpv3Mode.ip115,
        ),
        password: 'pw',
        psk: 'psk',
      );
      final slowRootBloc = ProfileFormBloc(
        store,
        certificateParser: certParser,
        isRootDetected: () =>
            Future<bool>.delayed(const Duration(milliseconds: 50), () => true),
      );
      addTearDown(slowRootBloc.close);

      final loadedFuture = slowRootBloc.stream.firstWhere((s) => !s.loading);
      slowRootBloc.add(const ProfileFormStarted('p-ip115'));
      final loaded = await loadedFuture;
      expect(loaded.rootDetectionLoaded, isFalse);

      final savedFuture = slowRootBloc.stream.firstWhere((s) => s.saved);
      slowRootBloc.add(const ProfileFormSaveRequested());
      await savedFuture;

      final persisted = (await store.loadProfiles()).single;
      expect(persisted.l2tpv3Mode, L2tpv3Mode.ip115);
    },
  );
}
