// Profile list JSON in [SharedPreferences]; password, PSK, and certs in [SecretStore].
import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:share_plus/share_plus.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_transfer.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_session_config.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

/// Persists sensitive strings (password, PSK, certs) outside [SharedPreferences].
abstract class SecretStore {
  Future<String?> read(String key);
  Future<void> write(String key, String value);
  Future<void> delete(String key);
  Future<void> deleteAll();
  Future<SecureStorageUpgradeStatus> checkUpgradeStatus() async =>
      SecureStorageUpgradeStatus.unsupported;
}

/// Production [SecretStore] backed by [FlutterSecureStorage].
class FlutterSecureSecretStore implements SecretStore {
  FlutterSecureSecretStore([FlutterSecureStorage? storage])
    : _storage =
          storage ??
          const FlutterSecureStorage(
            // Throw instead of silently wiping every secret on a keystore/cipher error.
            aOptions: AndroidOptions(resetOnError: false),
          );

  final FlutterSecureStorage _storage;

  @override
  Future<void> delete(String key) => _storage.delete(key: key);

  @override
  Future<void> deleteAll() => _storage.deleteAll();

  @override
  Future<String?> read(String key) => _storage.read(key: key);

  @override
  Future<void> write(String key, String value) =>
      _storage.write(key: key, value: value);

  @override
  Future<SecureStorageUpgradeStatus> checkUpgradeStatus() =>
      _storage.checkUpgradeStatus();
}

/// In-memory [SecretStore] for tests and widget tests.
class MemorySecretStore implements SecretStore {
  MemorySecretStore([Map<String, String>? initial]) {
    if (initial != null) _data.addAll(initial);
  }

  final Map<String, String> _data = {};

  @override
  Future<void> delete(String key) async => _data.remove(key);

  @override
  Future<void> deleteAll() async => _data.clear();

  @override
  Future<String?> read(String key) async => _data[key];

  @override
  Future<void> write(String key, String value) async => _data[key] = value;

  @override
  Future<SecureStorageUpgradeStatus> checkUpgradeStatus() async =>
      SecureStorageUpgradeStatus.unsupported;
}

typedef ProfileStoreLog = void Function(LogLevel level, String message);

enum ProfileStoreErrorCode {
  missingSingle,
  missingMultiple,
  secretsMissingSingle,
  secretsMissingMultiple,
}

class ProfileStoreException implements Exception {
  const ProfileStoreException(
    this.message, {
    this.code,
    this.missingNames = const <String>[],
  });

  final String message;
  final ProfileStoreErrorCode? code;
  final List<String> missingNames;

  String localizedMessage(AppLocalizations t) {
    return switch (code) {
      ProfileStoreErrorCode.missingSingle => t.profileRepoMissingSingle,
      ProfileStoreErrorCode.missingMultiple => t.profileRepoMissingMultiple,
      ProfileStoreErrorCode.secretsMissingSingle =>
        t.profileRepoSecretsMissingSingle,
      ProfileStoreErrorCode.secretsMissingMultiple =>
        t.profileRepoSecretsMissingMultiple(missingNames.join(', ')),
      null => message,
    };
  }
}

/// Loads, saves, exports, and deletes [Profile] rows and their credentials.
///
/// Tests may inject [prefsOverride] and [secretsOverride].
class ProfileStore {
  ProfileStore({
    SharedPreferences? prefsOverride,
    SecretStore? secretsOverride,
    ProfileStoreLog? onLog,
  }) : _prefsOverride = prefsOverride,
       _secrets = secretsOverride ?? FlutterSecureSecretStore(),
       _onLog = onLog;

  static const prefsKeyProfilesJson = 'vpn_profiles_json_v3';
  static const prefsKeyProfilesJsonBackup = 'vpn_profiles_json_v3_backup';
  static const prefsKeyLastProfileId = 'vpn_last_profile_id_v1';

  final SharedPreferences? _prefsOverride;
  final SecretStore _secrets;
  final ProfileStoreLog? _onLog;
  bool _upgradeChecked = false;
  Future<void> _writeQueue = Future<void>.value();

  SecretStore get secrets => _secrets;
  SharedPreferences? get prefsOverride => _prefsOverride;

  Future<SharedPreferences> preferences() async =>
      _prefsOverride ?? SharedPreferences.getInstance();

  Future<T> runSerialized<T>(Future<T> Function() action) {
    final completer = Completer<T>();
    _writeQueue = _writeQueue.catchError((_) {}).then((_) async {
      try {
        completer.complete(await action());
      } catch (error, stackTrace) {
        completer.completeError(error, stackTrace);
      }
    });
    return completer.future;
  }

  /// Keeps favorites at the front (capped at [Profile.maxFavorites] per tab/subscription)
  /// while preserving relative order within each bucket.
  static List<Profile> normalizeProfiles(List<Profile> profiles) {
    final buckets = <String?, List<Profile>>{};
    for (final profile in profiles) {
      buckets
          .putIfAbsent(profile.subscriptionId, () => <Profile>[])
          .add(profile);
    }
    final out = <Profile>[];
    for (final bucket in buckets.values) {
      final favorites = <Profile>[];
      final others = <Profile>[];
      for (final profile in bucket) {
        if (profile.favorite && favorites.length < Profile.maxFavorites) {
          favorites.add(profile);
        } else {
          others.add(
            profile.favorite ? profile.copyWith(favorite: false) : profile,
          );
        }
      }
      out
        ..addAll(favorites)
        ..addAll(others);
    }
    return out;
  }

  /// Reorders an item strictly within either the favorites or non-favorites slice.
  /// When [filterBySubscription] is true, scopes reordering to [subscriptionId] (`null` = Local).
  static List<Profile> reorderProfileSection(
    List<Profile> profiles, {
    required bool favoritesSection,
    required int oldIndex,
    required int newIndex,
    String? subscriptionId,
    bool filterBySubscription = false,
  }) {
    final normalized = normalizeProfiles(profiles);
    if (!filterBySubscription) {
      final favorites = normalized.where((p) => p.favorite).toList();
      final others = normalized.where((p) => !p.favorite).toList();
      final target = favoritesSection ? favorites : others;
      if (oldIndex < 0 ||
          oldIndex >= target.length ||
          newIndex < 0 ||
          newIndex >= target.length ||
          oldIndex == newIndex) {
        return normalized;
      }
      final moved = target.removeAt(oldIndex);
      target.insert(newIndex, moved);
      return <Profile>[...favorites, ...others];
    }
    final inBucket = normalized
        .where((p) => p.subscriptionId == subscriptionId)
        .toList();
    final othersOutside = normalized
        .where((p) => p.subscriptionId != subscriptionId)
        .toList();
    final favorites = inBucket.where((p) => p.favorite).toList();
    final others = inBucket.where((p) => !p.favorite).toList();
    final target = favoritesSection ? favorites : others;
    if (oldIndex < 0 ||
        oldIndex >= target.length ||
        newIndex < 0 ||
        newIndex >= target.length ||
        oldIndex == newIndex) {
      return normalized;
    }
    final moved = target.removeAt(oldIndex);
    target.insert(newIndex, moved);
    return normalizeProfiles(<Profile>[
      ...othersOutside,
      ...favorites,
      ...others,
    ]);
  }

  static String passwordKey(String profileId) =>
      'tunnel_forge/profile/$profileId/password';
  static String pskKey(String profileId) =>
      'tunnel_forge/profile/$profileId/psk';
  static String clientCertKey(String profileId) =>
      'tunnel_forge/profile/$profileId/client_cert';
  static String clientKeyKey(String profileId) =>
      'tunnel_forge/profile/$profileId/client_key';
  static String caCertKey(String profileId) =>
      'tunnel_forge/profile/$profileId/ca_cert';

  /// Refreshes cached [SharedPreferences] after a background isolate write.
  Future<void> reloadPreferences() async {
    if (_prefsOverride != null) return;
    final p = await preferences();
    await p.reload();
  }

  static String newProfileId() {
    final b = Uint8List.fromList(
      List<int>.generate(16, (_) => Random.secure().nextInt(256)),
    );
    return base64UrlEncode(b).replaceAll('=', '');
  }

  static String nextDefaultProfileName(
    Iterable<String> existingNames, {
    String Function(int number)? formatter,
  }) {
    final used = existingNames
        .map((name) => name.trim().toLowerCase())
        .where((name) => name.isNotEmpty)
        .toSet();
    final formatName = formatter ?? AppL10n.current.defaultProfileName;
    for (var n = 1; ; n++) {
      final candidate = formatName(n).trim();
      if (!used.contains(candidate.toLowerCase())) {
        return candidate;
      }
    }
  }

  Future<void> checkUpgradeStatusOnce() async {
    if (_upgradeChecked) return;
    _upgradeChecked = true;
    try {
      final s = await _secrets.checkUpgradeStatus();
      final level = s.state == SecureStorageUpgradeState.ok
          ? LogLevel.info
          : LogLevel.warning;
      _onLog?.call(
        level,
        'secure_storage upgrade state=${s.state.name} reason=${s.reason.name} entries=${s.entryCount} discardNext=${s.willDiscardOnNextAccess}',
      );
    } catch (e) {
      _onLog?.call(
        LogLevel.warning,
        'secure_storage upgrade check failed error=${e.runtimeType}',
      );
    }
  }

  Future<void> _backupProfilesJsonIfAbsent(
    SharedPreferences prefs,
    String raw,
  ) async {
    if (prefs.containsKey(prefsKeyProfilesJsonBackup)) return;
    await prefs.setString(prefsKeyProfilesJsonBackup, raw);
  }

  Future<List<Profile>> loadProfiles() async {
    final p = await preferences();
    final raw = p.getString(prefsKeyProfilesJson);
    if (raw == null || raw.isEmpty) return [];
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! List) {
        await _backupProfilesJsonIfAbsent(p, raw);
        _onLog?.call(
          LogLevel.error,
          'Profile list decode failed (expected List, got ${decoded.runtimeType}); raw backed up (${raw.length} chars)',
        );
        return [];
      }
      final out = <Profile>[];
      var backedUp = false;
      for (var i = 0; i < decoded.length; i++) {
        final entry = decoded[i];
        final row = Profile.tryFromJson(entry);
        if (row != null) {
          out.add(row);
        } else {
          if (!backedUp) {
            await _backupProfilesJsonIfAbsent(p, raw);
            backedUp = true;
          }
          final detail = entry is Map
              ? 'keys=[${(entry.keys.map((k) => k.toString()).toList()..sort()).join(', ')}]'
              : 'type=${entry.runtimeType}';
          _onLog?.call(LogLevel.error, 'Dropped profile row index=$i $detail');
        }
      }
      var migratedAny = false;
      for (var i = 0; i < out.length; i++) {
        final row = out[i];
        if (!row.legacyIpsecAuthUnset || row.protocol.isPptp) continue;
        try {
          final storedPsk = await _secrets.read(pskKey(row.id));
          final migratedAuth = (storedPsk != null && storedPsk.isNotEmpty)
              ? IpsecAuthMethod.psk
              : IpsecAuthMethod.none;
          out[i] = row.copyWith(
            ipsecAuth: migratedAuth,
            legacyIpsecAuthUnset: false,
          );
          migratedAny = true;
        } catch (e) {
          _onLog?.call(
            LogLevel.warning,
            'Legacy ipsecAuth migration deferred profile=${row.id} error=${e.runtimeType}',
          );
        }
      }
      final normalized = normalizeProfiles(out);
      if (migratedAny) {
        await saveProfileListUnlocked(normalized);
      }
      return normalized;
    } catch (e) {
      await _backupProfilesJsonIfAbsent(p, raw);
      _onLog?.call(
        LogLevel.error,
        'Profile list decode failed (${e.runtimeType}); raw backed up (${raw.length} chars)',
      );
      return [];
    }
  }

  Future<String?> loadLastProfileId() async {
    final p = await preferences();
    return p.getString(prefsKeyLastProfileId);
  }

  Future<void> setLastProfileId(String? id) async {
    final p = await preferences();
    if (id == null || id.isEmpty) {
      await p.remove(prefsKeyLastProfileId);
    } else {
      await p.setString(prefsKeyLastProfileId, id);
    }
  }

  Future<void> saveProfileListUnlocked(List<Profile> list) async {
    final p = await preferences();
    final normalized = normalizeProfiles(list);
    await p.setString(
      prefsKeyProfilesJson,
      jsonEncode(normalized.map((e) => e.toJson()).toList()),
    );
  }

  Future<void> writeProfileSecretsUnlocked(
    Profile profile, {
    required String password,
    required String psk,
    required String clientCert,
    required String clientKey,
    required String caCert,
  }) async {
    final effectiveAuth = profile.effectiveIpsecAuth;
    await _secrets.write(passwordKey(profile.id), password);
    await _secrets.write(
      pskKey(profile.id),
      effectiveAuth == IpsecAuthMethod.psk ? psk : '',
    );
    if (effectiveAuth == IpsecAuthMethod.certificate) {
      await _secrets.write(clientCertKey(profile.id), clientCert);
      await _secrets.write(clientKeyKey(profile.id), clientKey);
      if (caCert.isNotEmpty) {
        await _secrets.write(caCertKey(profile.id), caCert);
      } else {
        await _secrets.delete(caCertKey(profile.id));
      }
    } else {
      await _secrets.delete(clientCertKey(profile.id));
      await _secrets.delete(clientKeyKey(profile.id));
      await _secrets.delete(caCertKey(profile.id));
    }
  }

  Future<void> deleteProfileSecretsUnlocked(String id) async {
    await _secrets.delete(passwordKey(id));
    await _secrets.delete(pskKey(id));
    await _secrets.delete(clientCertKey(id));
    await _secrets.delete(clientKeyKey(id));
    await _secrets.delete(caCertKey(id));
  }

  Future<void> upsertProfile(
    Profile profile, {
    required String password,
    required String psk,
    String clientCert = '',
    String clientKey = '',
    String caCert = '',
    bool selectAsLastProfile = true,
  }) {
    return runSerialized(() async {
      final normalizedProfile = profile.copyWith(
        ipsecAuth: profile.effectiveIpsecAuth,
        verifyServerCert: profile.effectiveVerifyServerCert,
        clientCertSummary: profile.effectiveClientCertSummary,
        caCertSummary: profile.effectiveCaCertSummary,
        legacyIpsecAuthUnset: false,
      );
      final list = await loadProfiles();
      final idx = list.indexWhere((e) => e.id == normalizedProfile.id);
      if (idx >= 0) {
        list[idx] = normalizedProfile;
      } else {
        list.add(normalizedProfile);
      }
      // Write secrets before the profile list so a failed secret write never leaves a secretless profile.
      await writeProfileSecretsUnlocked(
        normalizedProfile,
        password: password,
        psk: psk,
        clientCert: clientCert,
        clientKey: clientKey,
        caCert: caCert,
      );
      await saveProfileListUnlocked(list);
      if (selectAsLastProfile) {
        await setLastProfileId(normalizedProfile.id);
      }
    });
  }

  Future<({List<Profile> profiles, bool limitReached, bool favorite})>
  toggleProfileFavorite(String id) {
    return runSerialized(() async {
      final list = await loadProfiles();
      final idx = list.indexWhere((e) => e.id == id);
      if (idx < 0) {
        return (profiles: list, limitReached: false, favorite: false);
      }
      final target = list[idx];
      final bucket = target.subscriptionId;
      final inBucket = list.where((p) => p.subscriptionId == bucket).toList();
      final outsideBucket = list
          .where((p) => p.subscriptionId != bucket)
          .toList();
      final bucketIdx = inBucket.indexWhere((e) => e.id == id);
      final favCount = inBucket.where((p) => p.favorite).length;
      if (!target.favorite) {
        if (favCount >= Profile.maxFavorites) {
          return (profiles: list, limitReached: true, favorite: false);
        }
        final updatedBucket = List<Profile>.of(inBucket)..removeAt(bucketIdx);
        updatedBucket.insert(favCount, target.copyWith(favorite: true));
        final normalized = normalizeProfiles(<Profile>[
          ...outsideBucket,
          ...updatedBucket,
        ]);
        await saveProfileListUnlocked(normalized);
        return (profiles: normalized, limitReached: false, favorite: true);
      }
      final updatedBucket = List<Profile>.of(inBucket)..removeAt(bucketIdx);
      updatedBucket.insert(favCount - 1, target.copyWith(favorite: false));
      final normalized = normalizeProfiles(<Profile>[
        ...outsideBucket,
        ...updatedBucket,
      ]);
      await saveProfileListUnlocked(normalized);
      return (profiles: normalized, limitReached: false, favorite: false);
    });
  }

  Future<List<Profile>> reorderProfiles({
    required bool favoritesSection,
    required int oldIndex,
    required int newIndex,
    String? subscriptionId,
    bool filterBySubscription = false,
  }) {
    return runSerialized(() async {
      final list = await loadProfiles();
      final next = reorderProfileSection(
        list,
        favoritesSection: favoritesSection,
        oldIndex: oldIndex,
        newIndex: newIndex,
        subscriptionId: subscriptionId,
        filterBySubscription: filterBySubscription,
      );
      await saveProfileListUnlocked(next);
      return next;
    });
  }

  Future<Profile> saveImportedProfile(
    ProfileTransferEnvelope envelope, {
    bool selectAsLastProfile = true,
  }) async {
    final saved = await saveImportedProfiles([
      envelope,
    ], selectAsLastProfile: selectAsLastProfile);
    return saved.single;
  }

  Future<List<Profile>> saveImportedProfiles(
    List<ProfileTransferEnvelope> envelopes, {
    bool selectAsLastProfile = true,
  }) {
    if (envelopes.isEmpty) return Future.value(const []);
    return runSerialized(() async {
      final list = await loadProfiles();
      final usedNames = list
          .map((p) => p.displayName.trim().toLowerCase())
          .where((name) => name.isNotEmpty)
          .toSet();
      final imported = <Profile>[];
      for (final envelope in envelopes) {
        final fallbackName = envelope.displayName.trim().isEmpty
            ? nextDefaultProfileName(usedNames)
            : null;
        final profile = envelope.toProfile(
          newProfileId(),
          fallbackDisplayName: fallbackName,
        );
        usedNames.add(profile.displayName.trim().toLowerCase());
        await writeProfileSecretsUnlocked(
          profile,
          password: envelope.password,
          psk: envelope.psk,
          clientCert: envelope.clientCert,
          clientKey: envelope.clientKey,
          caCert: envelope.caCert,
        );
        list.add(profile);
        imported.add(profile);
      }
      await saveProfileListUnlocked(list);
      if (selectAsLastProfile) {
        await setLastProfileId(imported.last.id);
      }
      return imported;
    });
  }

  Future<void> deleteProfile(String id) => deleteProfiles([id]);

  Future<void> deleteProfiles(Iterable<String> ids) {
    final idSet = ids.where((id) => id.isNotEmpty).toSet();
    if (idSet.isEmpty) return Future.value();
    return runSerialized(() async {
      final list = await loadProfiles();
      list.removeWhere((e) => idSet.contains(e.id));
      await saveProfileListUnlocked(list);
      for (final id in idSet) {
        await deleteProfileSecretsUnlocked(id);
      }
      final last = await loadLastProfileId();
      if (last != null && idSet.contains(last)) await setLastProfileId(null);
    });
  }

  Future<void> resetSecureStorage() {
    return runSerialized(() async {
      _onLog?.call(
        LogLevel.warning,
        'Resetting secure storage (deleting all saved credentials)',
      );
      await _secrets.deleteAll();
    });
  }

  Future<String?> readSecretField(String key, String id, String label) async {
    try {
      final v = await _secrets.read(key);
      if (v == null) {
        _onLog?.call(
          LogLevel.warning,
          'Secret missing profile=$id field=$label',
        );
      }
      return v;
    } catch (e) {
      _onLog?.call(
        LogLevel.error,
        'Secret read failed profile=$id field=$label error=${e.runtimeType}',
      );
      return null;
    }
  }

  Future<String?> _readOptionalSecret(
    String key,
    String id,
    String label,
  ) async {
    try {
      return await _secrets.read(key);
    } catch (e) {
      _onLog?.call(
        LogLevel.error,
        'Secret read failed profile=$id field=$label error=${e.runtimeType}',
      );
      return null;
    }
  }

  Future<ProfileWithSecrets?> loadProfileWithSecrets(String id) async {
    final list = await loadProfiles();
    Profile? profile;
    for (final p in list) {
      if (p.id == id) {
        profile = p;
        break;
      }
    }
    if (profile == null) return null;
    final passwordRaw = await readSecretField(passwordKey(id), id, 'password');
    final effectiveAuth = profile.effectiveIpsecAuth;
    if (effectiveAuth == IpsecAuthMethod.none) {
      return ProfileWithSecrets.fields(
        profile: profile,
        password: passwordRaw ?? '',
        secretsMissing: passwordRaw == null,
      );
    }
    if (effectiveAuth == IpsecAuthMethod.certificate) {
      final clientCertRaw = await readSecretField(
        clientCertKey(id),
        id,
        'clientCert',
      );
      final clientKeyRaw = await readSecretField(
        clientKeyKey(id),
        id,
        'clientKey',
      );
      final caCertRaw = await _readOptionalSecret(caCertKey(id), id, 'caCert');
      return ProfileWithSecrets.fields(
        profile: profile,
        password: passwordRaw ?? '',
        clientCert: clientCertRaw ?? '',
        clientKey: clientKeyRaw ?? '',
        caCert: caCertRaw ?? '',
        secretsMissing:
            passwordRaw == null ||
            clientCertRaw == null ||
            clientKeyRaw == null,
      );
    }
    final pskRaw = await readSecretField(pskKey(id), id, 'psk');
    return ProfileWithSecrets.fields(
      profile: profile,
      password: passwordRaw ?? '',
      psk: pskRaw ?? '',
      secretsMissing: passwordRaw == null || pskRaw == null,
    );
  }

  Future<List<({Profile profile, ProfileTransferEnvelope envelope})>>
  _loadTransferEnvelopes(List<String> ids) async {
    final items = <({Profile profile, ProfileTransferEnvelope envelope})>[];
    final missingNames = <String>[];
    for (final id in ids) {
      final row = await loadProfileWithSecrets(id);
      if (row == null) {
        throw ProfileStoreException(
          ids.length == 1
              ? 'This profile no longer exists.'
              : 'One or more selected profiles no longer exist.',
          code: ids.length == 1
              ? ProfileStoreErrorCode.missingSingle
              : ProfileStoreErrorCode.missingMultiple,
        );
      }
      if (row.secretsMissing) {
        missingNames.add(row.profile.displayName);
      } else {
        items.add((
          profile: row.profile,
          envelope: ProfileTransferEnvelope.fromProfile(
            profile: row.profile,
            password: row.password,
            psk: row.psk,
            clientCert: row.clientCert,
            clientKey: row.clientKey,
            caCert: row.caCert,
          ),
        ));
      }
    }
    if (missingNames.isNotEmpty) {
      throw ProfileStoreException(
        ids.length == 1
            ? 'Saved password/PSK could not be read. Re-enter them before sharing.'
            : 'Saved password/PSK could not be read for: ${missingNames.join(', ')}. Re-enter them before sharing.',
        code: ids.length == 1
            ? ProfileStoreErrorCode.secretsMissingSingle
            : ProfileStoreErrorCode.secretsMissingMultiple,
        missingNames: List<String>.unmodifiable(missingNames),
      );
    }
    return items;
  }

  Future<bool> copyProfileShareLink(String id) => copyProfileShareLinks([id]);

  Future<bool> copyProfileShareLinks(List<String> ids) async {
    if (ids.isEmpty) return false;
    final items = await _loadTransferEnvelopes(ids);
    final payload = items.map((item) => item.envelope.toTfUri()).join('\n');
    await Clipboard.setData(ClipboardData(text: payload));
    return items.any(
      (item) => item.profile.effectiveIpsecAuth == IpsecAuthMethod.certificate,
    );
  }

  Future<void> exportProfileFile(String id) => exportProfileFiles([id]);

  Future<void> exportProfileFiles(
    List<String> ids, {
    bool combined = false,
  }) async {
    if (ids.isEmpty) return;
    final items = await _loadTransferEnvelopes(ids);
    final List<XFile> files;
    final List<String> fileNames;
    if (combined && items.length > 1) {
      final jsonText = ProfileTransferEnvelope.toBundleFileJson(
        items.map((item) => item.envelope).toList(),
      );
      files = [
        XFile.fromData(
          Uint8List.fromList(utf8.encode(jsonText)),
          mimeType: ProfileTransferEnvelope.mimeType,
        ),
      ];
      fileNames = [
        ProfileTransferEnvelope.combinedExportFileNameFor(items.length),
      ];
    } else {
      files = items
          .map(
            (item) => XFile.fromData(
              Uint8List.fromList(utf8.encode(item.envelope.toFileJson())),
              mimeType: ProfileTransferEnvelope.mimeType,
            ),
          )
          .toList();
      fileNames = ProfileTransferEnvelope.exportFileNamesFor(
        items.map((item) => item.profile),
      );
    }
    await SharePlus.instance.share(
      ShareParams(
        files: files,
        fileNameOverrides: fileNames,
        title: AppL10n.current.exportProfileShareTitle(ids.length),
      ),
    );
  }
}
