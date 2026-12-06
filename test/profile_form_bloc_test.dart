import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/features/home/data/home_repositories_impl.dart';
import 'package:tunnel_forge/features/profile_form/presentation/bloc/profile_form_bloc.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late ProfileStore store;
  late ProfileFormBloc bloc;

  setUp(() {
    SharedPreferences.setMockInitialValues({});
    store = ProfileStore(secretsOverride: MemorySecretStore());
    bloc = ProfileFormBloc(ProfilesRepositoryImpl(store));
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
      const ProfileFormPskChanged('test-psk'),
      (state) => state.psk == 'test-psk',
    );
    await dispatch(
      const ProfileFormDnsAutomaticChanged(false),
      (state) => !state.dnsAutomatic,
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
    await dispatch(
      const ProfileFormDns1ProtocolChanged(DnsProtocol.dnsOverTls),
      (state) => state.dns1Protocol == DnsProtocol.dnsOverTls,
    );
    const invalidServer = 'https://example.com/path';
    await dispatch(
      const ProfileFormDns1Changed(invalidServer),
      (state) => state.dns1 == invalidServer,
    );
    await expectSaveError(
      Profile.validationMessageForDnsServer(
        'DNS 1',
        invalidServer,
        DnsProtocol.dnsOverTls,
      ),
    );

    await dispatch(
      const ProfileFormDns1Changed('dns.example.com'),
      (state) => state.dns1 == 'dns.example.com',
    );
    await dispatch(
      const ProfileFormDns2ProtocolChanged(DnsProtocol.dnsOverTls),
      (state) => state.dns2Protocol == DnsProtocol.dnsOverTls,
    );
    await dispatch(
      const ProfileFormDns2Changed(invalidServer),
      (state) => state.dns2 == invalidServer,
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
      const ProfileFormProtocolChanged(TunnelProtocol.pptp),
      (state) => state.protocol == TunnelProtocol.pptp,
    );
    await dispatch(
      const ProfileFormPppAuthChanged(PppAuthMethod.chapMd5),
      (state) => state.pppAuth == PppAuthMethod.chapMd5,
    );
    await dispatch(
      const ProfileFormMppeModeChanged(MppeMode.on),
      (state) => state.mppeMode == MppeMode.on,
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
      const ProfileFormPppAuthChanged(PppAuthMethod.mschapV2),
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
        ProfilesRepositoryImpl(store),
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
      rootedBloc.add(const ProfileFormPskChanged('test-psk'));
      rootedBloc.add(const ProfileFormForceUserspaceVpnChanged(true));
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
      rootedBloc.add(const ProfileFormProtocolChanged(TunnelProtocol.pptp));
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
        const ProfileFormPskChanged('test-psk'),
        (state) => state.psk == 'test-psk',
      );
      await dispatch(
        const ProfileFormLcpExtensionsChanged(LcpExtensionsMode.off),
        (state) => state.lcpExtensions == LcpExtensionsMode.off,
      );
      await dispatch(
        const ProfileFormSwCompressionChanged(PppSettingMode.on),
        (state) => state.swCompression == PppSettingMode.on,
      );
      await dispatch(
        const ProfileFormMultilinkChanged(PppSettingMode.off),
        (state) => state.multilink == PppSettingMode.off,
      );
      await dispatch(const ProfileFormSaveRequested(), (state) => state.saved);

      final stored = (await store.loadProfiles()).single;
      expect(stored.lcpExtensions, LcpExtensionsMode.off);
      expect(stored.swCompression, PppSettingMode.on);
      expect(stored.multilink, PppSettingMode.off);
    },
  );

  test(
    'validates IPsec auth requirements and persists certificate auth settings',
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
        const ProfileFormIpsecAuthChanged(IpsecAuthMethod.certificate),
        (state) => state.ipsecAuth == IpsecAuthMethod.certificate,
      );
      prevMsg = bloc.state.messageId;
      blocked = await dispatch(
        const ProfileFormSaveRequested(),
        (state) => state.messageId > prevMsg,
      );
      expect(blocked.saved, isFalse);
      expect(blocked.message, AppL10n.current.ipsecClientCertRequired);

      await dispatch(
        const ProfileFormClientCertImported(
          clientCert:
              '-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----',
          summary: 'client.example • 2030-01-01',
        ),
        (state) => state.clientCert.isNotEmpty,
      );
      prevMsg = bloc.state.messageId;
      blocked = await dispatch(
        const ProfileFormSaveRequested(),
        (state) => state.messageId > prevMsg,
      );
      expect(blocked.saved, isFalse);
      expect(blocked.message, AppL10n.current.ipsecClientKeyRequired);

      await dispatch(
        const ProfileFormClientKeyImported(
          '-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----',
        ),
        (state) => state.clientKey.isNotEmpty,
      );
      await dispatch(
        const ProfileFormCaCertImported(
          caCert: '-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----',
          summary: 'Root CA • 2035-01-01',
        ),
        (state) => state.caCert.isNotEmpty,
      );
      await dispatch(
        const ProfileFormVerifyServerCertChanged(false),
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
}
