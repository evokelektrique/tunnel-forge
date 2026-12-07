import 'dart:async';
import 'dart:convert';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/gestures.dart' show kLongPressTimeout;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/core/platform/app_info_contract.dart';
import 'package:tunnel_forge/core/storage/app_settings_store.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/data/profile_transfer_bridge.dart';
import 'package:tunnel_forge/features/profiles/data/profile_transfer_contract.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_transfer.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_contract.dart';
import 'package:tunnel_forge/main.dart';

import 'support/host_to_dart_channel.dart';
import 'support/vpn_channel_mock.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  Future<void> pumpApp(
    WidgetTester tester,
    ProfileStore store, {
    ProfileTransferBridge? profileTransferBridge,
  }) async {
    await tester.pumpWidget(
      TunnelForgeApp(
        skipOnboardingDisclosure: true,
        profileStore: store,
        profileTransferBridge: profileTransferBridge,
      ),
    );
    await tester.pump();
    for (var i = 0; i < 20; i++) {
      await tester.pump(const Duration(milliseconds: 100));
    }
  }

  Future<void> sendHostTransfer(
    WidgetTester tester, {
    required String type,
    String? data,
    List<Map<String, Object?>>? items,
  }) async {
    const codec = StandardMethodCodec();
    final payload = codec.encodeMethodCall(
      MethodCall(ProfileTransferContract.onIncomingTransfer, {
        ProfileTransferContract.argType: type,
        ProfileTransferContract.argData: ?data,
        ProfileTransferContract.argItems: ?items,
      }),
    );
    await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
      ProfileTransferContract.channel,
      payload,
      (ByteData? _) {},
    );
    await tester.pump();
  }

  setUp(() {
    SharedPreferences.setMockInitialValues({});
    installVpnChannelMock(<String>[]);
  });

  tearDown(uninstallVpnChannelMock);

  testWidgets('transfer emitted during bridge startup is not dropped', (
    tester,
  ) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.clear();
    await prefs.setInt(
      kL2tpDisclosureAcknowledgedVersionPrefsKey,
      kCurrentL2tpDisclosureVersion,
    );
    final store = ProfileStore(
      prefsOverride: prefs,
      secretsOverride: MemorySecretStore(),
    );
    const envelope = ProfileTransferEnvelope(
      displayName: 'Startup Import',
      server: 'startup.example.com',
      user: 'alice',
      password: 'pw',
      psk: '',
      dnsAutomatic: true,
      dns1Host: '',
      dns1Protocol: DnsProtocol.dnsOverUdp,
      dns2Host: '',
      dns2Protocol: DnsProtocol.dnsOverUdp,
      mtu: 1400,
    );
    final bridge = TestProfileTransferBridge(
      onStart: (bridge) async {
        bridge.emit(
          IncomingProfileTransfer(
            type: ProfileTransferContract.typeTfpJson,
            data: envelope.toFileJson(),
            source: 'startup.tfp',
          ),
        );
        return const <IncomingProfileTransfer>[];
      },
    );

    await pumpApp(tester, store, profileTransferBridge: bridge);

    final profiles = await store.loadProfiles();
    expect(profiles, hasLength(1));
    expect(profiles.single.displayName, 'Startup Import');
    expect(
      find.text('Imported profile "Startup Import" from a .tfp file'),
      findsOneWidget,
    );
  });

  testWidgets('host transfer while connected does not replace active profile', (
    tester,
  ) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.clear();
    await prefs.setInt(
      kL2tpDisclosureAcknowledgedVersionPrefsKey,
      kCurrentL2tpDisclosureVersion,
    );
    final store = ProfileStore(
      prefsOverride: prefs,
      secretsOverride: MemorySecretStore(),
    );
    await store.upsertProfile(
      const Profile(
        id: 'active-profile',
        displayName: 'Primary',
        server: 'primary.example.com',
        user: 'alice',
      ),
      password: 'pw',
      psk: '',
    );

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel(ProfileTransferContract.channel),
          (call) async => <Object?>[],
        );
    addTearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            const MethodChannel(ProfileTransferContract.channel),
            null,
          );
    });

    await pumpApp(tester, store);
    await simulateHostTunnelState(tester, VpnTunnelState.connected, 'tun0');
    await tester.pumpAndSettle();

    const envelope = ProfileTransferEnvelope(
      displayName: 'Imported',
      server: 'imported.example.com',
      user: 'bob',
      password: 'pw',
      psk: '',
      dnsAutomatic: true,
      dns1Host: '',
      dns1Protocol: DnsProtocol.dnsOverUdp,
      dns2Host: '',
      dns2Protocol: DnsProtocol.dnsOverUdp,
      mtu: 1400,
    );
    await sendHostTransfer(
      tester,
      type: ProfileTransferContract.typeTfpJson,
      data: envelope.toFileJson(),
    );
    await tester.pumpAndSettle();

    expect(
      find.text('Imported profile "Imported" from a .tfp file'),
      findsOneWidget,
    );
    expect(find.text('Primary'), findsOneWidget);
    expect(find.text('primary.example.com'), findsOneWidget);
  });

  testWidgets(
    'long-press hold without progress bar enters multi-select to copy one link per line and batch delete',
    (tester) async {
      final prefs = await SharedPreferences.getInstance();
      await prefs.clear();
      await prefs.setInt(
        kL2tpDisclosureAcknowledgedVersionPrefsKey,
        kCurrentL2tpDisclosureVersion,
      );
      final store = ProfileStore(
        prefsOverride: prefs,
        secretsOverride: MemorySecretStore(),
      );
      await store.upsertProfile(
        const Profile(
          id: 'p1',
          displayName: 'Alpha',
          server: 'alpha.example.com',
          user: 'alice',
        ),
        password: 'pw1',
        psk: 'psk1',
      );
      await store.upsertProfile(
        const Profile(
          id: 'p2',
          displayName: 'Beta',
          server: 'beta.example.com',
          user: 'bob',
        ),
        password: 'pw2',
        psk: 'psk2',
      );
      await store.upsertProfile(
        const Profile(
          id: 'p3',
          displayName: 'Gamma',
          server: 'gamma.example.com',
          user: 'carol',
        ),
        password: 'pw3',
        psk: 'psk3',
      );

      String? clipboardText;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            const MethodChannel(ProfileTransferContract.channel),
            (call) async => <Object?>[],
          );
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(SystemChannels.platform, (call) async {
            if (call.method == 'Clipboard.setData') {
              final args = Map<String, dynamic>.from(call.arguments as Map);
              clipboardText = args['text'] as String?;
            }
            if (call.method == 'Clipboard.getData') {
              return <String, Object?>{'text': clipboardText};
            }
            return null;
          });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              const MethodChannel(ProfileTransferContract.channel),
              null,
            );
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SystemChannels.platform, null);
      });

      await pumpApp(tester, store);
      await tester.tap(find.byKey(const Key('profile_picker_tile')));
      await tester.pumpAndSettle();

      // Holding for kLongPressTimeout triggers multi-select without a progress overlay.
      final alphaFinder = find.text('Alpha');
      final gesture = await tester.startGesture(tester.getCenter(alphaFinder));
      await tester.pump(const Duration(milliseconds: 250));
      expect(find.byType(FractionallySizedBox), findsNothing);
      await tester.pump(kLongPressTimeout - const Duration(milliseconds: 250));
      await gesture.up();
      await tester.pumpAndSettle();

      await tester.tap(find.text('Beta'));
      await tester.pumpAndSettle();
      expect(find.text('2 selected'), findsOneWidget);

      // Copy share links writes one tf:// link per line.
      await tester.tap(find.byKey(const Key('multi_select_more')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('multi_select_copy')));
      await tester.pumpAndSettle();
      expect(clipboardText, isNotNull);
      final copiedLines = clipboardText!.split('\n');
      expect(copiedLines, hasLength(2));
      expect(
        ProfileTransferEnvelope.fromTfUri(copiedLines[0]).displayName,
        'Alpha',
      );
      expect(
        ProfileTransferEnvelope.fromTfUri(copiedLines[1]).displayName,
        'Beta',
      );

      // Batch delete removes selected profiles.
      await tester.tap(find.byKey(const Key('multi_select_delete')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Delete'));
      await tester.pumpAndSettle();

      expect((await store.loadProfiles()).map((p) => p.displayName), ['Gamma']);

      // Import from clipboard restores both profiles from multi-line links.
      await tester.tap(find.byTooltip('Add profile'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Import from clipboard').last);
      await tester.pumpAndSettle();

      final restored = await store.loadProfiles();
      expect(restored.map((p) => p.displayName), ['Gamma', 'Alpha', 'Beta']);
    },
  );

  testWidgets(
    'incoming L2TPv3 ip115 transfer on unrooted device shows combined informational toast and saves udp1701',
    (tester) async {
      final prefs = await SharedPreferences.getInstance();
      await prefs.clear();
      await prefs.setInt(
        kL2tpDisclosureAcknowledgedVersionPrefsKey,
        kCurrentL2tpDisclosureVersion,
      );
      final store = ProfileStore(
        prefsOverride: prefs,
        secretsOverride: MemorySecretStore(),
      );

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            const MethodChannel(AppInfoContract.channel),
            (call) async {
              if (call.method == AppInfoContract.isRootDetected) return false;
              return null;
            },
          );
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            const MethodChannel(ProfileTransferContract.channel),
            (call) async => <Object?>[],
          );
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              const MethodChannel(AppInfoContract.channel),
              null,
            );
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              const MethodChannel(ProfileTransferContract.channel),
              null,
            );
      });

      await pumpApp(tester, store);

      const envelope = ProfileTransferEnvelope(
        protocol: TunnelProtocol.l2tpv3,
        l2tpv3Mode: L2tpv3Mode.ip115,
        displayName: 'V3 Node',
        server: 'v3.example.com',
        user: 'alice',
        password: 'pw',
        psk: 'psk',
        dnsAutomatic: true,
        dns1Host: '',
        dns1Protocol: DnsProtocol.dnsOverUdp,
        dns2Host: '',
        dns2Protocol: DnsProtocol.dnsOverUdp,
      );
      await sendHostTransfer(
        tester,
        type: ProfileTransferContract.typeTfUri,
        data: envelope.toTfUri(),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));

      final toastFinder = find.byKey(const Key('app_toast'));
      expect(toastFinder, findsOneWidget);
      final toastMaterial = tester.widget<Material>(toastFinder);
      final theme = Theme.of(tester.element(toastFinder));
      expect(toastMaterial.color, theme.colorScheme.inverseSurface);
      expect(
        find.text(
          'Imported profile "V3 Node" from a share link. Due to root being absent, it will now use L2TPv3 over UDP.',
        ),
        findsOneWidget,
      );

      final profiles = await store.loadProfiles();
      expect(profiles, hasLength(1));
      expect(profiles.single.l2tpv3Mode, L2tpv3Mode.udp1701);
    },
  );

  testWidgets(
    'in-app file picker imports multiple .tfp files with best-effort partial failure summary',
    (tester) async {
      final prefs = await SharedPreferences.getInstance();
      await prefs.clear();
      await prefs.setInt(
        kL2tpDisclosureAcknowledgedVersionPrefsKey,
        kCurrentL2tpDisclosureVersion,
      );
      final store = ProfileStore(
        prefsOverride: prefs,
        secretsOverride: MemorySecretStore(),
      );

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            const MethodChannel(ProfileTransferContract.channel),
            (call) async => <Object?>[],
          );
      final previousPicker = FilePickerPlatform.instance;
      final fakePicker = _FakeFilePickerPlatform(
        files: [
          _FakePlatformFile(
            name: 'one.tfp',
            bytes: Uint8List.fromList(
              utf8.encode(
                const ProfileTransferEnvelope(
                  displayName: 'Office One',
                  server: 'one.example.com',
                  user: 'alice',
                  password: 'pw1',
                  psk: 'psk1',
                  dnsAutomatic: true,
                  dns1Host: '',
                  dns1Protocol: DnsProtocol.dnsOverUdp,
                  dns2Host: '',
                  dns2Protocol: DnsProtocol.dnsOverUdp,
                ).toFileJson(),
              ),
            ),
          ),
          _FakePlatformFile(
            name: 'broken.tfp',
            bytes: Uint8List.fromList(utf8.encode('{not valid json')),
          ),
          _FakePlatformFile(
            name: 'two.tfp',
            bytes: Uint8List.fromList(
              utf8.encode(
                const ProfileTransferEnvelope(
                  displayName: 'Office Two',
                  server: 'two.example.com',
                  user: 'bob',
                  password: 'pw2',
                  psk: 'psk2',
                  dnsAutomatic: true,
                  dns1Host: '',
                  dns1Protocol: DnsProtocol.dnsOverUdp,
                  dns2Host: '',
                  dns2Protocol: DnsProtocol.dnsOverUdp,
                ).toFileJson(),
              ),
            ),
          ),
        ],
      );
      FilePickerPlatform.instance = fakePicker;
      addTearDown(() {
        FilePickerPlatform.instance = previousPicker;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              const MethodChannel(ProfileTransferContract.channel),
              null,
            );
      });

      await pumpApp(tester, store);
      await tester.tap(find.byKey(const Key('profile_picker_tile')));
      await tester.pumpAndSettle();

      await tester.tap(find.byTooltip('Add profile'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Import from file(s)').last);
      await tester.pumpAndSettle();

      expect(fakePicker.lastType, FileType.custom);
      expect(fakePicker.lastAllowedExtensions, ['tfp']);
      final profiles = await store.loadProfiles();
      expect(profiles.map((p) => p.displayName), ['Office One', 'Office Two']);
      expect(
        find.text('Imported 2 profiles from .tfp files (1 file failed)'),
        findsOneWidget,
      );
    },
  );

  testWidgets('host tfpBatch transfer imports multiple .tfp files at once', (
    tester,
  ) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.clear();
    await prefs.setInt(
      kL2tpDisclosureAcknowledgedVersionPrefsKey,
      kCurrentL2tpDisclosureVersion,
    );
    final store = ProfileStore(
      prefsOverride: prefs,
      secretsOverride: MemorySecretStore(),
    );

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel(ProfileTransferContract.channel),
          (call) async => <Object?>[],
        );
    addTearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            const MethodChannel(ProfileTransferContract.channel),
            null,
          );
    });

    await pumpApp(tester, store);

    const first = ProfileTransferEnvelope(
      displayName: 'Shared One',
      server: 'shared1.example.com',
      user: 'alice',
      password: 'pw1',
      psk: 'psk1',
      dnsAutomatic: true,
      dns1Host: '',
      dns1Protocol: DnsProtocol.dnsOverUdp,
      dns2Host: '',
      dns2Protocol: DnsProtocol.dnsOverUdp,
    );
    const second = ProfileTransferEnvelope(
      displayName: 'Shared Two',
      server: 'shared2.example.com',
      user: 'bob',
      password: 'pw2',
      psk: 'psk2',
      dnsAutomatic: true,
      dns1Host: '',
      dns1Protocol: DnsProtocol.dnsOverUdp,
      dns2Host: '',
      dns2Protocol: DnsProtocol.dnsOverUdp,
    );

    await sendHostTransfer(
      tester,
      type: ProfileTransferContract.typeTfpBatch,
      items: [
        {
          ProfileTransferContract.argType: ProfileTransferContract.typeTfpJson,
          ProfileTransferContract.argData: first.toFileJson(),
          ProfileTransferContract.argSource: 'shared1.tfp',
        },
        {
          ProfileTransferContract.argType: ProfileTransferContract.typeTfpJson,
          ProfileTransferContract.argData: second.toFileJson(),
          ProfileTransferContract.argSource: 'shared2.tfp',
        },
      ],
    );
    await tester.pumpAndSettle();

    final profiles = await store.loadProfiles();
    expect(profiles.map((p) => p.displayName), ['Shared One', 'Shared Two']);
    expect(find.text('Imported 2 profiles from .tfp files'), findsOneWidget);
  });
}

base class _FakePlatformFile extends PlatformFile {
  _FakePlatformFile({required this.name, required Uint8List bytes})
    : _bytes = bytes,
      uri = Uri.file('/tmp/$name');

  @override
  final String name;

  @override
  final Uri uri;

  final Uint8List _bytes;

  @override
  Never get xFile => throw UnimplementedError();

  @override
  int? lengthSync() => _bytes.length;

  @override
  Future<int?> length() async => _bytes.length;

  @override
  Future<Uint8List> readAsBytes() async => _bytes;

  @override
  Stream<Uint8List> readAsByteStream() => throw UnimplementedError();
}

class _FakeFilePickerPlatform extends FilePickerPlatform {
  _FakeFilePickerPlatform({required this.files});

  final List<PlatformFile> files;
  FileType? lastType;
  List<String>? lastAllowedExtensions;

  @override
  Future<List<PlatformFile>> pickFiles({
    String? dialogTitle,
    String? initialDirectory,
    FileType type = FileType.any,
    List<String>? allowedExtensions,
    Function(FilePickerStatus)? onFileLoading,
    int compressionQuality = 0,
    AndroidOptions androidOptions = const AndroidOptions(),
    DarwinOptions darwinOptions = const DarwinOptions(),
    WindowsOptions windowsOptions = const WindowsOptions(),
    LinuxOptions linuxOptions = const LinuxOptions(),
    WebOptions webOptions = const WebOptions(),
  }) async {
    lastType = type;
    lastAllowedExtensions = allowedExtensions;
    return files;
  }
}

class TestProfileTransferBridge extends ProfileTransferBridge {
  TestProfileTransferBridge({this.onStart});

  final StreamController<IncomingProfileTransfer> _incoming =
      StreamController<IncomingProfileTransfer>.broadcast();
  final Future<List<IncomingProfileTransfer>> Function(
    TestProfileTransferBridge bridge,
  )?
  onStart;

  @override
  Stream<IncomingProfileTransfer> get incomingTransfers => _incoming.stream;

  void emit(IncomingProfileTransfer transfer) {
    if (_incoming.isClosed) return;
    _incoming.add(transfer);
  }

  @override
  Future<List<IncomingProfileTransfer>> start() async {
    return onStart?.call(this) ?? const <IncomingProfileTransfer>[];
  }

  @override
  Future<void> dispose() => _incoming.close();
}
