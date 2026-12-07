import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/features/home/data/home_repositories_impl.dart';
import 'package:tunnel_forge/features/home/domain/home_models.dart';
import 'package:tunnel_forge/features/home/domain/home_repositories.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/profiles_bloc.dart';
import 'package:tunnel_forge/features/profile_form/presentation/bloc/profile_form_bloc.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/data/profile_transfer_contract.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_transfer.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_bridge.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_http_client.dart';
import 'package:tunnel_forge/features/subscriptions/data/subscription_sync_service.dart';
import 'package:tunnel_forge/features/subscriptions/domain/subscription_models.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

import 'support/fake_diagnostics_bridge.dart';

class _FakeSubBridge extends SubscriptionBridge {
  @override
  Future<void> syncSchedules(List<Subscription> subscriptions) async {}

  @override
  Future<bool> requestNotificationPermission() async => true;

  @override
  Future<SubscriptionFetchRoute> getActiveNetworkRoute() async =>
      const SubscriptionFetchRoute.direct();
}

class _FakeSubHttpClient implements SubscriptionHttpClient {
  @override
  Future<String> fetchBody(
    Uri uri, {
    required SubscriptionFetchRoute route,
  }) async =>
      'tf://sub.secret.example?displayName=SubNode&user=alice&password=pw&psk=k';
}

class _FakeProfileTransferRepository implements ProfileTransferRepository {
  final StreamController<IncomingProfileTransfer> _controller =
      StreamController<IncomingProfileTransfer>.broadcast();

  @override
  Stream<IncomingProfileTransfer> get incomingTransfers => _controller.stream;

  @override
  Future<List<IncomingProfileTransfer>> start() async => const [];

  @override
  Future<void> dispose() => _controller.close();
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late SharedPreferences prefs;
  late ProfileStore store;
  late ProfilesRepositoryImpl profilesRepository;
  late LogsRepositoryImpl logsRepository;
  late _FakeProfileTransferRepository transferRepository;

  setUp(() async {
    SharedPreferences.setMockInitialValues({});
    prefs = await SharedPreferences.getInstance();
    store = ProfileStore(
      prefsOverride: prefs,
      secretsOverride: MemorySecretStore(),
    );
    profilesRepository = ProfilesRepositoryImpl(store);
    logsRepository = LogsRepositoryImpl(
      prefsOverride: prefs,
      bridgeOverride: FakeDiagnosticsBridge(),
    );
    transferRepository = _FakeProfileTransferRepository();
  });

  tearDown(() async {
    await logsRepository.dispose();
    await transferRepository.dispose();
  });

  test(
    'ProfileFormBloc logs redacted create, update, and validation blocks',
    () async {
      final createBloc = ProfileFormBloc(
        profilesRepository,
        logsRepository: logsRepository,
      );
      addTearDown(createBloc.close);

      createBloc.add(const ProfileFormStarted(null));
      await Future<void>.delayed(Duration.zero);

      createBloc.add(const ProfileFormServerChanged(''));
      createBloc.add(const ProfileFormSaveRequested());
      await Future<void>.delayed(Duration.zero);
      expect(
        logsRepository.entries.map((e) => e.message),
        contains('Profile save blocked: empty server'),
      );

      createBloc.add(const ProfileFormDisplayNameChanged('Secret "Home" VPN'));
      createBloc.add(const ProfileFormServerChanged('vpn.secret-home.example'));
      createBloc.add(const ProfileFormUserChanged('alice'));
      createBloc.add(const ProfileFormPasswordChanged('hunter2'));
      createBloc.add(const ProfileFormPskChanged('psk-secret'));
      createBloc.add(const ProfileFormSaveRequested());
      await Future<void>.delayed(Duration.zero);

      final createdLog = logsRepository.entries.last;
      expect(createdLog.level, LogLevel.debug);
      expect(createdLog.tag, 'profile_form');
      expect(createdLog.message, startsWith('Profile created profile='));
      expect(createdLog.message, contains('name="[REDACTED]"'));
      expect(createdLog.message, contains('server=[REDACTED_HOST]'));
      expect(createdLog.message, isNot(contains('Secret')));
      expect(createdLog.message, isNot(contains('Home')));
      expect(createdLog.message, isNot(contains('vpn.secret-home.example')));
      expect(createdLog.message, isNot(contains('hunter2')));
      expect(createdLog.message, isNot(contains('psk-secret')));

      final createdId = createBloc.state.profileId;
      final editBloc = ProfileFormBloc(
        profilesRepository,
        logsRepository: logsRepository,
      );
      addTearDown(editBloc.close);

      editBloc.add(ProfileFormStarted(createdId));
      await Future<void>.delayed(Duration.zero);
      editBloc.add(const ProfileFormDisplayNameChanged('Updated Office'));
      editBloc.add(const ProfileFormSaveRequested());
      await Future<void>.delayed(Duration.zero);

      final updatedLog = logsRepository.entries.last;
      expect(updatedLog.level, LogLevel.debug);
      expect(
        updatedLog.message,
        startsWith('Profile updated profile=$createdId'),
      );
      expect(updatedLog.message, contains('name="[REDACTED]"'));
      expect(updatedLog.message, isNot(contains('Updated Office')));
    },
  );

  test(
    'ProfilesBloc logs redacted select, favorite, 5-favorite limit, reorder, import, share link, and delete',
    () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(SystemChannels.platform, (call) async {
            if (call.method == 'Clipboard.setData') return null;
            return null;
          });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SystemChannels.platform, null);
      });

      for (var i = 1; i <= 6; i++) {
        await store.upsertProfile(
          Profile(
            id: 'p$i',
            displayName: 'Private Label $i',
            server: 'server$i.secret.example',
            user: 'user$i',
          ),
          password: 'pw$i',
          psk: 'psk$i',
        );
      }

      final bloc = ProfilesBloc(
        profilesRepository,
        transferRepository,
        logsRepository: logsRepository,
      );
      addTearDown(bloc.close);

      bloc.add(const ProfilesStarted());
      await Future<void>.delayed(Duration.zero);

      bloc.add(const ProfilesSelectionChanged('p2'));
      await Future<void>.delayed(Duration.zero);
      final selectLog = logsRepository.entries.last;
      expect(selectLog.level, LogLevel.debug);
      expect(selectLog.tag, 'profiles');
      expect(selectLog.message, contains('Profile selected profile=p2'));
      expect(selectLog.message, contains('name="[REDACTED]"'));
      expect(selectLog.message, contains('server=[REDACTED_HOST]'));
      expect(selectLog.message, isNot(contains('Private Label 2')));
      expect(selectLog.message, isNot(contains('server2.secret.example')));

      bloc.add(const ProfilesSelectionChanged(null));
      await Future<void>.delayed(Duration.zero);
      expect(logsRepository.entries.last.message, 'Profile selection cleared');

      bloc.add(const ProfilesSelectionChanged('missing-id'));
      await Future<void>.delayed(Duration.zero);
      expect(logsRepository.entries.last.level, LogLevel.warning);
      expect(
        logsRepository.entries.last.message,
        'Profile selection failed: missing profile=missing-id',
      );

      for (var i = 1; i <= 5; i++) {
        bloc.add(ProfilesFavoriteToggled('p$i'));
        await Future<void>.delayed(Duration.zero);
        expect(
          logsRepository.entries.last.message,
          'Profile favorited profile=p$i favoritesCount=$i',
        );
      }

      bloc.add(const ProfilesFavoriteToggled('p6'));
      await Future<void>.delayed(Duration.zero);
      final limitLog = logsRepository.entries.last;
      expect(limitLog.level, LogLevel.debug);
      expect(
        limitLog.message,
        'Favorite limit reached max=${Profile.maxFavorites} profile=p6',
      );

      bloc.add(const ProfilesFavoriteToggled('p1'));
      await Future<void>.delayed(Duration.zero);
      expect(
        logsRepository.entries.last.message,
        'Profile unfavorited profile=p1 favoritesCount=4',
      );

      bloc.add(
        const ProfilesGroupReordered(
          favoritesSection: true,
          oldIndex: 0,
          newIndex: 1,
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(
        logsRepository.entries.last.message,
        'Profiles reordered section=favorites oldIndex=0 newIndex=1',
      );

      const envelope = ProfileTransferEnvelope(
        displayName: 'Imported Secret',
        server: 'import.secret.example',
        user: 'bob',
        password: 'pw',
        psk: 'psk',
        dnsAutomatic: true,
        dns1Host: '',
        dns1Protocol: DnsProtocol.dnsOverUdp,
        dns2Host: '',
        dns2Protocol: DnsProtocol.dnsOverUdp,
        mtu: 1400,
      );
      bloc.add(
        ProfilesImportRequested(
          ImportTransferRequest(
            transfer: IncomingProfileTransfer(
              type: ProfileTransferContract.typeTfpJson,
              data: envelope.toFileJson(),
              source: 'secret-import.tfp',
            ),
            selectAsLastProfile: false,
          ),
        ),
      );
      await Future<void>.delayed(Duration.zero);
      final importLog = logsRepository.entries.last;
      expect(importLog.level, LogLevel.debug);
      expect(importLog.message, contains('Imported profiles count=1'));
      expect(importLog.message, contains('origin=file file="[REDACTED]"'));
      expect(importLog.message, isNot(contains('secret-import.tfp')));
      expect(importLog.message, isNot(contains('Imported Secret')));
      expect(importLog.message, isNot(contains('import.secret.example')));

      bloc.add(const ProfilesCopyShareLinkRequested('p2'));
      await Future<void>.delayed(Duration.zero);
      expect(logsRepository.entries.last.message, 'Copied share links count=1');
      expect(logsRepository.entries.last.message, isNot(contains('tf://')));

      // Copying a certificate profile link notifies that certificates are omitted.
      await store.upsertProfile(
        const Profile(
          id: 'p-cert',
          displayName: 'Cert VPN',
          server: 'cert.example.com',
          user: 'alice',
          ipsecAuth: IpsecAuthMethod.certificate,
          verifyServerCert: false,
        ),
        password: 'pw',
        psk: '',
        clientCert: '-----BEGIN CERTIFICATE-----\nC\n-----END CERTIFICATE-----',
        clientKey: '-----BEGIN PRIVATE KEY-----\nK\n-----END PRIVATE KEY-----',
      );
      bloc.add(const ProfilesCopyShareLinkRequested('p-cert'));
      await Future<void>.delayed(Duration.zero);
      expect(
        bloc.state.message?.text,
        AppL10n.current.shareLinkCopiedCertOmitted,
      );
      expect(
        logsRepository.entries.last.message,
        'Copied share links count=1 omittedCertificates=true',
      );

      bloc.add(const ProfilesDeleteRequested('p6'));
      await Future<void>.delayed(Duration.zero);
      expect(
        logsRepository.entries.last.message,
        'Deleted profiles count=1 ids=p6',
      );
    },
  );

  test(
    'ProfileFormBloc assigns lowest unused Profile #N and falls back on blank save',
    () async {
      final firstBloc = ProfileFormBloc(
        profilesRepository,
        logsRepository: logsRepository,
      );
      addTearDown(firstBloc.close);

      firstBloc.add(const ProfileFormStarted(null));
      await Future<void>.delayed(Duration.zero);
      expect(firstBloc.state.displayName, 'Profile #1');

      firstBloc.add(const ProfileFormServerChanged('one.example.com'));
      firstBloc.add(const ProfileFormPskChanged('psk-one'));
      firstBloc.add(const ProfileFormDisplayNameChanged('   '));
      firstBloc.add(const ProfileFormSaveRequested());
      await Future<void>.delayed(Duration.zero);
      expect(firstBloc.state.saved, isTrue);

      final afterFirst = await store.loadProfiles();
      expect(afterFirst.map((p) => p.displayName), ['Profile #1']);
      final firstId = afterFirst.single.id;

      final secondBloc = ProfileFormBloc(
        profilesRepository,
        logsRepository: logsRepository,
      );
      addTearDown(secondBloc.close);

      secondBloc.add(const ProfileFormStarted(null));
      await Future<void>.delayed(Duration.zero);
      expect(secondBloc.state.displayName, 'Profile #2');

      secondBloc.add(const ProfileFormServerChanged('two.example.com'));
      secondBloc.add(const ProfileFormPskChanged('psk-two'));
      secondBloc.add(const ProfileFormSaveRequested());
      await Future<void>.delayed(Duration.zero);
      expect(secondBloc.state.saved, isTrue);

      // Editing Profile #1 with a blank name keeps Profile #1 instead of bumping to #3.
      final editFirstBloc = ProfileFormBloc(
        profilesRepository,
        logsRepository: logsRepository,
      );
      addTearDown(editFirstBloc.close);

      editFirstBloc.add(ProfileFormStarted(firstId));
      await Future<void>.delayed(Duration.zero);
      editFirstBloc.add(const ProfileFormDisplayNameChanged(''));
      editFirstBloc.add(const ProfileFormSaveRequested());
      await Future<void>.delayed(Duration.zero);
      expect(editFirstBloc.state.saved, isTrue);

      final profiles = await store.loadProfiles();
      expect(profiles.map((p) => p.displayName), ['Profile #1', 'Profile #2']);

      // Delete Profile #1, then edit Profile #2 with blank name -> reuses Profile #1.
      await store.deleteProfile(firstId);
      final secondId = profiles.last.id;
      final editSecondBloc = ProfileFormBloc(
        profilesRepository,
        logsRepository: logsRepository,
      );
      addTearDown(editSecondBloc.close);

      editSecondBloc.add(ProfileFormStarted(secondId));
      await Future<void>.delayed(Duration.zero);
      editSecondBloc.add(const ProfileFormDisplayNameChanged('  '));
      editSecondBloc.add(const ProfileFormSaveRequested());
      await Future<void>.delayed(Duration.zero);
      expect(editSecondBloc.state.saved, isTrue);

      expect((await store.loadProfiles()).map((p) => p.displayName), [
        'Profile #1',
      ]);
    },
  );

  test(
    'ProfilesBloc redacts plaintext tf:// share links during import and copy',
    () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(SystemChannels.platform, (call) async {
            if (call.method == 'Clipboard.setData') return null;
            return null;
          });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SystemChannels.platform, null);
      });

      final bloc = ProfilesBloc(
        profilesRepository,
        transferRepository,
        logsRepository: logsRepository,
      );
      addTearDown(bloc.close);

      bloc.add(const ProfilesStarted());
      await Future<void>.delayed(Duration.zero);

      const envelope = ProfileTransferEnvelope(
        displayName: 'TopSecret',
        server: 'hidden-gw.example.net',
        user: 'secret-user',
        password: 'secret-password',
        psk: 'secret-psk',
        dnsAutomatic: false,
        dns1Host: '1.1.1.1',
        dns1Protocol: DnsProtocol.dnsOverUdp,
        dns2Host: '',
        dns2Protocol: DnsProtocol.dnsOverUdp,
        mtu: 1400,
      );

      bloc.add(
        ProfilesImportRequested(
          ImportTransferRequest(
            transfer: IncomingProfileTransfer(
              type: ProfileTransferContract.typeTfUri,
              data: envelope.toTfUri(),
              source: 'link',
            ),
            selectAsLastProfile: true,
          ),
        ),
      );
      await Future<void>.delayed(Duration.zero);

      final savedId = (await store.loadProfiles()).single.id;
      bloc.add(ProfilesCopyShareLinkRequested(savedId));
      await Future<void>.delayed(Duration.zero);

      for (final entry in logsRepository.entries) {
        expect(entry.message, isNot(contains('tf://')));
        expect(entry.message, isNot(contains('TopSecret')));
        expect(entry.message, isNot(contains('hidden-gw.example.net')));
        expect(entry.message, isNot(contains('secret-user')));
        expect(entry.message, isNot(contains('secret-password')));
        expect(entry.message, isNot(contains('secret-psk')));
      }
    },
  );

  test('ProfileFormBloc respects canSelectAsLastProfile when false', () async {
    await store.upsertProfile(
      const Profile(
        id: 'p1',
        displayName: 'Active',
        server: 'active.example',
        user: 'u1',
      ),
      password: 'pw1',
      psk: 'psk1',
    );
    expect(await store.loadLastProfileId(), 'p1');

    final bloc = ProfileFormBloc(
      profilesRepository,
      logsRepository: logsRepository,
      canSelectAsLastProfile: () => false,
    );
    addTearDown(bloc.close);

    bloc.add(const ProfileFormStarted(null));
    await Future<void>.delayed(Duration.zero);
    bloc.add(const ProfileFormServerChanged('other.example'));
    bloc.add(const ProfileFormPskChanged('other-psk'));
    bloc.add(const ProfileFormSaveRequested());
    await Future<void>.delayed(Duration.zero);

    expect(bloc.state.saved, isTrue);
    expect(await store.loadLastProfileId(), 'p1');
  });

  test(
    'ProfilesBloc emits reconnect on active profile edit refresh and disconnect on active delete',
    () async {
      await store.upsertProfile(
        const Profile(
          id: 'p1',
          displayName: 'Alpha',
          server: 'alpha.example',
          user: 'u1',
        ),
        password: 'pw1',
        psk: 'psk1',
      );
      await store.upsertProfile(
        const Profile(
          id: 'p2',
          displayName: 'Beta',
          server: 'beta.example',
          user: 'u2',
        ),
        password: 'pw2',
        psk: 'psk2',
      );
      await store.setLastProfileId('p1');

      final bloc = ProfilesBloc(
        profilesRepository,
        transferRepository,
        logsRepository: logsRepository,
      );
      addTearDown(bloc.close);

      bloc.add(const ProfilesStarted());
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.activeProfileId, 'p1');
      expect(bloc.state.pendingTunnelEffect, isNull);

      // Editing a non-active profile does not emit a tunnel effect.
      bloc.add(
        const ProfilesRefreshRequested(
          preferredActiveId: 'p1',
          editedProfileId: null,
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.pendingTunnelEffect, isNull);

      // Editing the active profile emits a reconnect effect.
      bloc.add(
        const ProfilesRefreshRequested(
          preferredActiveId: 'p1',
          editedProfileId: 'p1',
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(
        bloc.state.pendingTunnelEffect?.action,
        ActiveProfileTunnelAction.reconnect,
      );
      expect(bloc.state.pendingTunnelEffect?.row?.profile.id, 'p1');

      // Deleting a non-active profile does not emit a new tunnel effect.
      final effectIdBeforeNonActiveDelete = bloc.state.pendingTunnelEffect!.id;
      bloc.add(const ProfilesDeleteRequested('p2'));
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.pendingTunnelEffect?.id, effectIdBeforeNonActiveDelete);

      // Deleting the active profile emits a disconnect effect.
      bloc.add(const ProfilesDeleteRequested('p1'));
      await Future<void>.delayed(Duration.zero);
      expect(
        bloc.state.pendingTunnelEffect?.action,
        ActiveProfileTunnelAction.disconnect,
      );
      expect(
        bloc.state.pendingTunnelEffect?.id,
        greaterThan(effectIdBeforeNonActiveDelete),
      );
    },
  );

  test(
    'ProfileFormBloc logs l2tpv3Mode, changed fields on update, and unrooted ip115 coercion',
    () async {
      final bloc = ProfileFormBloc(
        profilesRepository,
        logsRepository: logsRepository,
        isRootDetected: () async => false,
      );
      addTearDown(bloc.close);

      bloc.add(const ProfileFormStarted(null));
      await Future<void>.delayed(Duration.zero);
      bloc.add(const ProfileFormDisplayNameChanged('Secret V3'));
      bloc.add(const ProfileFormProtocolChanged(TunnelProtocol.l2tpv3));
      bloc.add(const ProfileFormL2tpv3ModeChanged(L2tpv3Mode.ip115));
      bloc.add(const ProfileFormServerChanged('v3.secret.example'));
      bloc.add(const ProfileFormPasswordChanged('pw1'));
      bloc.add(const ProfileFormPskChanged('v3-psk'));
      bloc.add(const ProfileFormSaveRequested());
      await Future<void>.delayed(Duration.zero);

      expect(bloc.state.saved, isTrue);
      final savedProfile = (await store.loadProfiles()).single;
      expect(savedProfile.l2tpv3Mode, L2tpv3Mode.udp1701);

      expect(
        logsRepository.entries.any(
          (e) =>
              e.level == LogLevel.info &&
              e.message.contains(
                'Profile save coerced L2TPv3 IP115 to UDP1701',
              ) &&
              e.message.contains('reason=root_absent'),
        ),
        isTrue,
      );
      final createLog = logsRepository.entries.last;
      expect(createLog.message, startsWith('Profile created profile='));
      expect(createLog.message, contains('l2tpv3Mode=udp1701'));

      logsRepository.clear();

      final editBloc = ProfileFormBloc(
        profilesRepository,
        logsRepository: logsRepository,
        isRootDetected: () async => true,
      );
      addTearDown(editBloc.close);

      editBloc.add(ProfileFormStarted(savedProfile.id));
      await Future<void>.delayed(Duration.zero);
      editBloc.add(const ProfileFormL2tpv3ModeChanged(L2tpv3Mode.ip115));
      editBloc.add(const ProfileFormMtuChanged('1360'));
      editBloc.add(const ProfileFormPasswordChanged('pw2'));
      editBloc.add(const ProfileFormSaveRequested());
      await Future<void>.delayed(Duration.zero);

      final updateLog = logsRepository.entries.last;
      expect(
        updateLog.message,
        startsWith('Profile updated profile=${savedProfile.id}'),
      );
      expect(updateLog.message, contains('l2tpv3Mode=ip115'));
      expect(updateLog.message, contains('changed=[mtu,l2tpv3Mode,password]'));
      expect(updateLog.message, isNot(contains('pw2')));
      expect(updateLog.message, isNot(contains('Secret V3')));
      expect(updateLog.message, isNot(contains('v3.secret.example')));
    },
  );

  test(
    'ProfilesBloc coerces unrooted L2TPv3 ip115 imports with combined toast and preserves ip115 when rooted',
    () async {
      const ip115Envelope = ProfileTransferEnvelope(
        protocol: TunnelProtocol.l2tpv3,
        l2tpv3Mode: L2tpv3Mode.ip115,
        displayName: 'Branch V3',
        server: 'branch.secret.example',
        user: 'alice',
        password: 'pw',
        psk: 'psk',
        dnsAutomatic: true,
        dns1Host: '',
        dns1Protocol: DnsProtocol.dnsOverUdp,
        dns2Host: '',
        dns2Protocol: DnsProtocol.dnsOverUdp,
      );
      const udpEnvelope = ProfileTransferEnvelope(
        protocol: TunnelProtocol.l2tpv3,
        l2tpv3Mode: L2tpv3Mode.udp1701,
        displayName: 'Branch UDP',
        server: 'udp.secret.example',
        user: 'bob',
        password: 'pw',
        psk: 'psk',
        dnsAutomatic: true,
        dns1Host: '',
        dns1Protocol: DnsProtocol.dnsOverUdp,
        dns2Host: '',
        dns2Protocol: DnsProtocol.dnsOverUdp,
      );

      final unrootedBloc = ProfilesBloc(
        profilesRepository,
        transferRepository,
        logsRepository: logsRepository,
        isRootDetected: () async => false,
      );
      addTearDown(unrootedBloc.close);

      unrootedBloc.add(const ProfilesStarted());
      await Future<void>.delayed(Duration.zero);

      // 1. Single .tfp import on unrooted device.
      unrootedBloc.add(
        ProfilesImportRequested(
          ImportTransferRequest(
            transfer: IncomingProfileTransfer(
              type: ProfileTransferContract.typeTfpJson,
              data: ip115Envelope.toFileJson(),
              source: 'branch.tfp',
            ),
            selectAsLastProfile: true,
          ),
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(unrootedBloc.state.message?.error, isFalse);
      expect(
        unrootedBloc.state.message?.text,
        'Imported profile "Branch V3" from a .tfp file. Due to root being absent, it will now use L2TPv3 over UDP.',
      );
      expect((await store.loadProfiles()).last.l2tpv3Mode, L2tpv3Mode.udp1701);
      expect(
        logsRepository.entries.any(
          (e) =>
              e.level == LogLevel.info &&
              e.message.contains(
                'Imported L2TPv3 IP115 downgraded to UDP1701 count=1',
              ) &&
              e.message.contains('reason=root_absent'),
        ),
        isTrue,
      );
      expect(
        logsRepository.entries.last.message,
        contains('Imported profiles count=1'),
      );

      // 2. Single tf:// import on unrooted device.
      unrootedBloc.add(
        ProfilesImportRequested(
          ImportTransferRequest(
            transfer: IncomingProfileTransfer(
              type: ProfileTransferContract.typeTfUri,
              data: ip115Envelope.toTfUri(),
              source: 'Clipboard',
            ),
            selectAsLastProfile: false,
          ),
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(unrootedBloc.state.message?.error, isFalse);
      expect(
        unrootedBloc.state.message?.text,
        'Imported profile "Branch V3" from a clipboard share link. Due to root being absent, it will now use L2TPv3 over UDP.',
      );
      expect((await store.loadProfiles()).last.l2tpv3Mode, L2tpv3Mode.udp1701);

      // 3. Multi-profile bundle import (2 ip115 + 1 udp1701).
      unrootedBloc.add(
        ProfilesImportRequested(
          ImportTransferRequest(
            transfer: IncomingProfileTransfer(
              type: ProfileTransferContract.typeTfpJson,
              data: ProfileTransferEnvelope.toBundleFileJson([
                ip115Envelope,
                udpEnvelope,
                ip115Envelope,
              ]),
              source: 'bundle.tfp',
            ),
            selectAsLastProfile: false,
          ),
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(unrootedBloc.state.message?.error, isFalse);
      expect(
        unrootedBloc.state.message?.text,
        'Imported 3 profiles from a .tfp file. Due to root being absent, 2 profiles will now use L2TPv3 over UDP.',
      );

      // 4. Clipboard batch import (1 ip115 + 1 udp1701).
      unrootedBloc.add(
        ProfilesImportBatchRequested([
          IncomingProfileTransfer(
            type: ProfileTransferContract.typeTfUri,
            data: ip115Envelope.toTfUri(),
            source: 'Clipboard',
          ),
          IncomingProfileTransfer(
            type: ProfileTransferContract.typeTfUri,
            data: udpEnvelope.toTfUri(),
            source: 'Clipboard',
          ),
        ], selectAsLastProfile: false),
      );
      await Future<void>.delayed(Duration.zero);
      expect(unrootedBloc.state.message?.error, isFalse);
      expect(
        unrootedBloc.state.message?.text,
        'Imported 2 profiles from the clipboard. Due to root being absent, 1 profile will now use L2TPv3 over UDP.',
      );
      for (final p in await store.loadProfiles()) {
        expect(p.l2tpv3Mode, L2tpv3Mode.udp1701);
      }

      // 5. Rooted device preserves ip115 and shows normal toast.
      final rootedBloc = ProfilesBloc(
        profilesRepository,
        transferRepository,
        logsRepository: logsRepository,
        isRootDetected: () async => true,
      );
      addTearDown(rootedBloc.close);
      rootedBloc.add(const ProfilesStarted());
      await Future<void>.delayed(Duration.zero);

      rootedBloc.add(
        ProfilesImportRequested(
          ImportTransferRequest(
            transfer: IncomingProfileTransfer(
              type: ProfileTransferContract.typeTfUri,
              data: ip115Envelope.toTfUri(),
              source: 'link',
            ),
            selectAsLastProfile: false,
          ),
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(rootedBloc.state.message?.error, isFalse);
      expect(
        rootedBloc.state.message?.text,
        'Imported profile "Branch V3" from a share link',
      );
      expect((await store.loadProfiles()).last.l2tpv3Mode, L2tpv3Mode.ip115);

      for (final entry in logsRepository.entries) {
        expect(entry.message, isNot(contains('Branch V3')));
        expect(entry.message, isNot(contains('branch.secret.example')));
      }
    },
  );

  test(
    'ProfilesBloc logs subscription add and edit without leaking URLs or names',
    () async {
      final subBridge = _FakeSubBridge();
      final subHttp = _FakeSubHttpClient();
      final syncService = SubscriptionSyncService(
        profileStore: store,
        bridge: subBridge,
        httpClient: subHttp,
      );
      final subsRepo = SubscriptionsRepositoryImpl(
        profileStore: store,
        bridge: subBridge,
        syncService: syncService,
      );
      final bloc = ProfilesBloc(
        profilesRepository,
        transferRepository,
        subscriptionsRepository: subsRepo,
        logsRepository: logsRepository,
      );
      addTearDown(bloc.close);

      bloc.add(const ProfilesStarted());
      await Future<void>.delayed(Duration.zero);

      bloc.add(
        const ProfilesSubscriptionAddRequested(
          name: 'Secret Provider',
          url: 'https://secret.sub.example/feed?token=abc',
          autoUpdate: true,
          updateIntervalMinutes: 60,
          intervalUnit: SubscriptionIntervalUnit.hours,
        ),
      );
      await Future<void>.delayed(const Duration(milliseconds: 20));

      final subId = bloc.state.lastSavedSubscriptionId!;
      expect(
        logsRepository.entries.any(
          (e) =>
              e.level == LogLevel.debug &&
              e.message.contains('Subscription added id=$subId') &&
              e.message.contains('autoUpdate=true intervalMin=60'),
        ),
        isTrue,
      );

      final savedSub = (await store.loadSubscriptions()).single;
      bloc.add(
        ProfilesSubscriptionEditRequested(
          subscription: savedSub.copyWith(
            name: 'Updated Secret Provider',
            autoUpdate: false,
            updateIntervalMinutes: 120,
          ),
          urlChanged: false,
          autoUpdateNewlyEnabled: false,
        ),
      );
      await Future<void>.delayed(const Duration(milliseconds: 20));

      expect(
        logsRepository.entries.any(
          (e) =>
              e.level == LogLevel.debug &&
              e.message.contains('Subscription updated id=$subId') &&
              e.message.contains(
                'urlChanged=false autoUpdate=false intervalMin=120',
              ),
        ),
        isTrue,
      );

      for (final entry in logsRepository.entries) {
        expect(entry.message, isNot(contains('Secret Provider')));
        expect(entry.message, isNot(contains('secret.sub.example')));
        expect(entry.message, isNot(contains('token=abc')));
      }
    },
  );

  test(
    'ProfilesBloc best-effort tfpFiles batch imports single and bundled files, reports partial failures, and handles total failure',
    () async {
      final bloc = ProfilesBloc(
        profilesRepository,
        transferRepository,
        logsRepository: logsRepository,
        isRootDetected: () async => false,
      );
      addTearDown(bloc.close);

      bloc.add(const ProfilesStarted());
      await Future<void>.delayed(Duration.zero);

      const singleEnv = ProfileTransferEnvelope(
        displayName: 'Alpha',
        server: 'alpha.example.com',
        user: 'alice',
        password: 'pw1',
        psk: 'psk1',
        dnsAutomatic: true,
        dns1Host: '',
        dns1Protocol: DnsProtocol.dnsOverUdp,
        dns2Host: '',
        dns2Protocol: DnsProtocol.dnsOverUdp,
      );
      const bundleEnv1 = ProfileTransferEnvelope(
        displayName: 'Beta',
        server: 'beta.example.com',
        user: 'bob',
        password: 'pw2',
        psk: 'psk2',
        dnsAutomatic: true,
        dns1Host: '',
        dns1Protocol: DnsProtocol.dnsOverUdp,
        dns2Host: '',
        dns2Protocol: DnsProtocol.dnsOverUdp,
      );
      const bundleEnv2 = ProfileTransferEnvelope(
        protocol: TunnelProtocol.l2tpv3,
        l2tpv3Mode: L2tpv3Mode.ip115,
        displayName: 'Gamma V3',
        server: 'gamma.example.com',
        user: 'carol',
        password: 'pw3',
        psk: '',
        dnsAutomatic: true,
        dns1Host: '',
        dns1Protocol: DnsProtocol.dnsOverUdp,
        dns2Host: '',
        dns2Protocol: DnsProtocol.dnsOverUdp,
      );

      // Partial batch: 2 valid files (3 profiles total, 1 downgraded) + 1 invalid file.
      bloc.add(
        ProfilesImportBatchRequested(
          [
            IncomingProfileTransfer(
              type: ProfileTransferContract.typeTfpJson,
              data: singleEnv.toFileJson(),
              source: 'alpha.tfp',
            ),
            IncomingProfileTransfer(
              type: ProfileTransferContract.typeTfpJson,
              data: ProfileTransferEnvelope.toBundleFileJson([
                bundleEnv1,
                bundleEnv2,
              ]),
              source: 'bundle.tfp',
            ),
            const IncomingProfileTransfer(
              type: ProfileTransferContract.typeError,
              message: 'Selected .tfp file is too large',
              source: 'huge.tfp',
            ),
          ],
          selectAsLastProfile: true,
          origin: ProfileBatchImportOrigin.tfpFiles,
        ),
      );
      await Future<void>.delayed(const Duration(milliseconds: 20));

      expect(bloc.state.message?.error, isFalse);
      expect(
        bloc.state.message?.text,
        'Imported 3 profiles from .tfp files (1 file failed). Due to root being absent, 1 profile will now use L2TPv3 over UDP.',
      );
      final saved = await store.loadProfiles();
      expect(saved.map((p) => p.displayName), ['Alpha', 'Beta', 'Gamma V3']);
      expect(saved.last.l2tpv3Mode, L2tpv3Mode.udp1701);

      // All-failed multi-file batch leaves existing profiles untouched and reports error.
      bloc.add(
        const ProfilesImportBatchRequested(
          [
            IncomingProfileTransfer(
              type: ProfileTransferContract.typeTfpJson,
              data: '{bad',
              source: 'bad1.tfp',
            ),
            IncomingProfileTransfer(
              type: ProfileTransferContract.typeError,
              message: "Couldn't read the selected file",
              source: 'bad2.tfp',
            ),
          ],
          selectAsLastProfile: false,
          origin: ProfileBatchImportOrigin.tfpFiles,
        ),
      );
      await Future<void>.delayed(const Duration(milliseconds: 20));

      expect(bloc.state.message?.error, isTrue);
      expect(bloc.state.message?.text, "Couldn't import .tfp files");
      expect((await store.loadProfiles()).length, 3);
    },
  );

  test(
    'IncomingProfileTransfer.tryFromMap parses tfpBatch payloads and drops invalid entries',
    () {
      final parsed = IncomingProfileTransfer.tryFromMap({
        ProfileTransferContract.argType: ProfileTransferContract.typeTfpBatch,
        ProfileTransferContract.argItems: [
          {
            ProfileTransferContract.argType:
                ProfileTransferContract.typeTfpJson,
            ProfileTransferContract.argData: '{}',
            ProfileTransferContract.argSource: 'a.tfp',
          },
          'not-a-map',
          {
            ProfileTransferContract.argType:
                ProfileTransferContract.typeTfpBatch,
            ProfileTransferContract.argItems: [],
          },
          {
            ProfileTransferContract.argType: ProfileTransferContract.typeError,
            ProfileTransferContract.argMessage: 'read error',
            ProfileTransferContract.argSource: 'b.tfp',
          },
        ],
      });

      expect(parsed, isNotNull);
      expect(parsed!.isBatch, isTrue);
      expect(parsed.items, hasLength(2));
      expect(parsed.items[0].source, 'a.tfp');
      expect(parsed.items[1].isError, isTrue);

      expect(
        IncomingProfileTransfer.tryFromMap({
          ProfileTransferContract.argType: ProfileTransferContract.typeTfpBatch,
          ProfileTransferContract.argItems: const <Object?>[],
        }),
        isNull,
      );
    },
  );
}
