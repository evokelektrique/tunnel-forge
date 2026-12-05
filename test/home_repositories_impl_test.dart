import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:package_info_plus/package_info_plus.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/features/home/data/home_repositories_impl.dart';
import 'package:tunnel_forge/features/home/domain/home_models.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_transfer.dart';

void main() {
  group('AppVersionRepositoryImpl', () {
    test('combines app version and build number for display', () async {
      final repository = AppVersionRepositoryImpl(
        packageInfoLoader: () async => PackageInfo(
          appName: 'TunnelForge',
          packageName: 'io.github.evokelektrique.tunnelforge',
          version: '0.3.0',
          buildNumber: '11',
          buildSignature: '',
          installerStore: null,
        ),
      );

      final version = await repository.loadInstalledVersion();

      expect(version.displayVersion, '0.3.0+11');
      expect(version.semanticVersion?.toString(), '0.3.0');
    });

    test(
      'falls back to the native app info channel when package_info_plus fails',
      () async {
        final repository = AppVersionRepositoryImpl(
          packageInfoLoader: () async =>
              throw PlatformException(code: 'missing'),
          nativeVersionLoader: () async =>
              (versionName: '0.3.0', buildNumber: '11'),
        );

        final version = await repository.loadInstalledVersion();

        expect(version.displayVersion, '0.3.0+11');
        expect(version.semanticVersion?.toString(), '0.3.0');
        expect(version.errorReason, isNull);
      },
    );

    test(
      'returns an actionable reason when both version sources fail',
      () async {
        final repository = AppVersionRepositoryImpl(
          packageInfoLoader: () async =>
              throw PlatformException(code: 'missing'),
          nativeVersionLoader: () async =>
              throw PlatformException(code: 'native'),
        );

        final version = await repository.loadInstalledVersion();

        expect(version.displayVersion, isNull);
        expect(version.semanticVersion, isNull);
        expect(version.errorReason, contains('Installed version unavailable.'));
      },
    );
  });

  group('AppUpdateRepositoryImpl', () {
    test(
      'selects the newest published stable release, skips prereleases, and parses asset digests',
      () async {
        final repository = AppUpdateRepositoryImpl(
          fetcher: (_) async => '''
[
  {
    "tag_name": "v0.1.7-rc1",
    "html_url": "https://github.com/evokelektrique/tunnel-forge/releases/tag/v0.1.7-rc1",
    "published_at": "2026-04-21T12:00:00Z",
    "draft": false,
    "prerelease": true
  },
  {
    "tag_name": "v0.1.6",
    "html_url": "https://github.com/evokelektrique/tunnel-forge/releases/tag/v0.1.6",
    "published_at": "2026-04-19T22:08:40Z",
    "draft": false,
    "prerelease": false,
    "assets": [
      {
        "name": "tunnel-forge-v0.1.6-android-arm64-v8a.apk",
        "size": 16271858,
        "digest": "sha256:ee629db78139dae8a1d368c6de03802697b0292a43e49264e4c8502426138da6",
        "browser_download_url": "https://github.com/evokelektrique/tunnel-forge/releases/download/v0.1.6/tunnel-forge-v0.1.6-android-arm64-v8a.apk"
      },
      {
        "name": "tunnel-forge-v0.1.6-android-universal.apk",
        "size": 38062562,
        "digest": "sha256:1e48574f6090870b03231c72837d9fb0c8ec899c342ee68021acc8409b375d0b",
        "browser_download_url": "https://github.com/evokelektrique/tunnel-forge/releases/download/v0.1.6/tunnel-forge-v0.1.6-android-universal.apk"
      }
    ]
  },
  {
    "tag_name": "v0.1.5",
    "html_url": "https://github.com/evokelektrique/tunnel-forge/releases/tag/v0.1.5",
    "published_at": "2026-04-01T12:00:00Z",
    "draft": false,
    "prerelease": false
  },
  {
    "tag_name": "not-a-version",
    "html_url": "https://github.com/evokelektrique/tunnel-forge/releases/tag/bad",
    "published_at": "2026-04-22T12:00:00Z",
    "draft": false,
    "prerelease": false
  }
]
''',
        );

        final release = await repository.fetchLatestRelease();

        expect(release.versionLabel, '0.1.6');
        expect(release.prerelease, isFalse);
        expect(release.assets, hasLength(2));
        final arm64Asset = release.selectApkAsset(['arm64-v8a', 'armeabi-v7a']);
        expect(arm64Asset?.name, 'tunnel-forge-v0.1.6-android-arm64-v8a.apk');
        expect(
          await repository.resolveAssetSha256(release, arm64Asset!),
          'ee629db78139dae8a1d368c6de03802697b0292a43e49264e4c8502426138da6',
        );
        final fallbackAsset = release.selectApkAsset(['x86_64']);
        expect(
          fallbackAsset?.name,
          'tunnel-forge-v0.1.6-android-universal.apk',
        );
      },
    );

    test('falls back to .sha256 and SHA256SUMS assets when digest is absent', () async {
      const expectedHash =
          'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
      final repository = AppUpdateRepositoryImpl(
        fetcher: (uri) async {
          if (uri.path.endsWith('SHA256SUMS')) {
            return 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  other.apk\n'
                '$expectedHash  tunnel-forge-v1.1.0-android-arm64-v8a.apk\n';
          }
          return '';
        },
      );
      const asset = AppReleaseAsset(
        name: 'tunnel-forge-v1.1.0-android-arm64-v8a.apk',
        downloadUrl:
            'https://github.com/evokelektrique/tunnel-forge/releases/download/v1.1.0/tunnel-forge-v1.1.0-android-arm64-v8a.apk',
        sizeBytes: 1234,
      );
      const sumsAsset = AppReleaseAsset(
        name: 'SHA256SUMS',
        downloadUrl:
            'https://github.com/evokelektrique/tunnel-forge/releases/download/v1.1.0/SHA256SUMS',
        sizeBytes: 150,
      );
      final release = AppReleaseInfo(
        version: const SemanticVersion(major: 1, minor: 1, patch: 0),
        htmlUrl:
            'https://github.com/evokelektrique/tunnel-forge/releases/tag/v1.1.0',
        publishedAt: DateTime.utc(2026, 5, 1),
        prerelease: false,
        assets: const [asset, sumsAsset],
      );

      expect(await repository.resolveAssetSha256(release, asset), expectedHash);
    });

    test('maps malformed responses to actionable update errors', () async {
      final repository = AppUpdateRepositoryImpl(fetcher: (_) async => '{');

      expect(
        repository.fetchLatestRelease(),
        throwsA(
          isA<AppUpdateException>().having(
            (error) => error.userMessage,
            'userMessage',
            'GitHub Releases returned malformed data.',
          ),
        ),
      );
    });
  });

  group('ProfilesRepositoryImpl', () {
    test('blocks share link and export when secrets are missing', () async {
      SharedPreferences.setMockInitialValues({});
      final prefs = await SharedPreferences.getInstance();
      await prefs.clear();
      final secrets = MemorySecretStore();
      final store = ProfileStore(
        prefsOverride: prefs,
        secretsOverride: secrets,
      );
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

      final repo = ProfilesRepositoryImpl(store);
      await expectLater(
        repo.copyProfileShareLink(profile.id),
        throwsA(isA<ProfileRepositoryException>()),
      );
      await expectLater(
        repo.exportProfileFile(profile.id),
        throwsA(isA<ProfileRepositoryException>()),
      );
    });

    test(
      'copyProfileShareLinks writes one tf uri per line and fails fast on missing secrets',
      () async {
        TestWidgetsFlutterBinding.ensureInitialized();
        SharedPreferences.setMockInitialValues({});
        final prefs = await SharedPreferences.getInstance();
        await prefs.clear();
        final secrets = MemorySecretStore();
        final store = ProfileStore(
          prefsOverride: prefs,
          secretsOverride: secrets,
        );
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

        final repo = ProfilesRepositoryImpl(store);
        await repo.copyProfileShareLinks(['p1', 'p2']);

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
          repo.copyProfileShareLinks(['p1', 'p2']),
          throwsA(
            isA<ProfileRepositoryException>().having(
              (e) => e.message,
              'message',
              contains('Beta'),
            ),
          ),
        );
        await expectLater(
          repo.exportProfileFiles(['p1', 'p2'], combined: true),
          throwsA(
            isA<ProfileRepositoryException>().having(
              (e) => e.message,
              'message',
              contains('Beta'),
            ),
          ),
        );
        expect(clipboardText, isNull);
      },
    );
  });
}
