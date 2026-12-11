import 'dart:async';
import 'dart:collection';
import 'dart:convert';

import 'package:shared_preferences/shared_preferences.dart';

import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_transfer.dart';
import 'package:tunnel_forge/features/subscriptions/domain/subscription_models.dart';

/// Persists subscription metadata, secret subscription URLs, pending auto-update
/// summaries, and atomic subscription-to-profile sync diffs.
class SubscriptionStore {
  SubscriptionStore({
    required ProfileStore profileStore,
    SharedPreferences? prefsOverride,
    SecretStore? secretsOverride,
    ProfileStoreLog? onLog,
  }) : _profileStore = profileStore,
       _prefsOverride = prefsOverride,
       _secretsOverride = secretsOverride,
       _onLog = onLog;

  static const prefsKeySubscriptionsJson = 'vpn_subscriptions_json_v1';
  static const prefsKeyPendingSubscriptionSummariesJson =
      'vpn_pending_subscription_summaries_v1';

  static String subscriptionUrlKey(String subscriptionId) =>
      'tunnel_forge/subscription/$subscriptionId/url';

  static String subscriptionMatchKey({
    required TunnelProtocol protocol,
    required String server,
    required String user,
  }) =>
      '${protocol.jsonValue}|${Profile.normalizeServer(server).toLowerCase()}|$user';

  final ProfileStore _profileStore;
  final SharedPreferences? _prefsOverride;
  final SecretStore? _secretsOverride;
  final ProfileStoreLog? _onLog;

  SecretStore get _secrets => _secretsOverride ?? _profileStore.secrets;

  Future<SharedPreferences> _prefs() async =>
      _prefsOverride ?? await _profileStore.preferences();

  Future<void> reloadPreferences() => _profileStore.reloadPreferences();

  Future<List<Subscription>> loadSubscriptions() =>
      _loadSubscriptionsUnlocked(inSerialized: false);

  Future<List<Subscription>> _loadSubscriptionsUnlocked({
    required bool inSerialized,
  }) async {
    final p = await _prefs();
    final raw = p.getString(prefsKeySubscriptionsJson);
    if (raw == null || raw.isEmpty) return const <Subscription>[];
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! List) return const <Subscription>[];
      final out = <Subscription>[];
      final failedMigrationIds = <String>{};
      var migrated = false;
      for (final entry in decoded) {
        final sub = Subscription.tryFromJson(entry);
        if (sub == null) continue;
        if (sub.url.isNotEmpty) {
          if (!inSerialized) {
            migrated = true;
            break;
          }
          try {
            await _secrets.write(subscriptionUrlKey(sub.id), sub.url);
            migrated = true;
            out.add(sub.copyWith(urlMissing: false));
          } catch (e) {
            _onLog?.call(
              LogLevel.warning,
              'Subscription URL secret migration failed id=${sub.id} error=${e.runtimeType}',
            );
            failedMigrationIds.add(sub.id);
            out.add(sub.copyWith(urlMissing: false));
          }
        } else {
          String? secretUrl;
          try {
            secretUrl = await _secrets.read(subscriptionUrlKey(sub.id));
          } catch (e) {
            _onLog?.call(
              LogLevel.error,
              'Subscription URL secret read failed id=${sub.id} error=${e.runtimeType}',
            );
            secretUrl = null;
          }
          final clean = secretUrl?.trim() ?? '';
          if (clean.isEmpty) {
            out.add(sub.copyWith(url: '', urlMissing: true));
          } else {
            out.add(sub.copyWith(url: clean, urlMissing: false));
          }
        }
      }
      if (migrated && !inSerialized) {
        return await _profileStore.runSerialized(
          () => _loadSubscriptionsUnlocked(inSerialized: true),
        );
      }
      if (migrated) {
        await _saveSubscriptions(out, preserveUrlIds: failedMigrationIds);
      }
      return out;
    } catch (e) {
      _onLog?.call(
        LogLevel.error,
        'Subscription list decode failed (${e.runtimeType})',
      );
      return const <Subscription>[];
    }
  }

  Future<void> _saveSubscriptions(
    List<Subscription> subscriptions, {
    Set<String> preserveUrlIds = const <String>{},
  }) async {
    final p = await _prefs();
    await p.setString(
      prefsKeySubscriptionsJson,
      jsonEncode(
        subscriptions
            .map((s) => s.toJson(includeUrl: preserveUrlIds.contains(s.id)))
            .toList(),
      ),
    );
  }

  Future<void> saveSubscription(Subscription subscription) {
    return _profileStore.runSerialized(() async {
      final list = List<Subscription>.of(
        await _loadSubscriptionsUnlocked(inSerialized: true),
      );
      final cleanUrl = subscription.url.trim();
      if (cleanUrl.isNotEmpty) {
        await _secrets.write(subscriptionUrlKey(subscription.id), cleanUrl);
      }
      final stored = subscription.copyWith(
        url: cleanUrl,
        urlMissing: cleanUrl.isEmpty,
      );
      final idx = list.indexWhere((s) => s.id == stored.id);
      if (idx >= 0) {
        list[idx] = stored;
      } else {
        list.add(stored);
      }
      await _saveSubscriptions(list);
    });
  }

  Future<void> recordSubscriptionError(
    String subscriptionId,
    String errorMessage,
  ) {
    return _profileStore.runSerialized(() async {
      final list = List<Subscription>.of(
        await _loadSubscriptionsUnlocked(inSerialized: true),
      );
      final idx = list.indexWhere((s) => s.id == subscriptionId);
      if (idx < 0) return;
      list[idx] = list[idx].copyWith(lastError: errorMessage);
      await _saveSubscriptions(list);
    });
  }

  /// Atomically diffs [envelopes] into [subscription]'s profiles, preserving IDs
  /// and favorite stars on `(protocol, server, user)` matches.
  Future<SubscriptionSyncSummary> applySubscriptionSync({
    required Subscription subscription,
    required List<ProfileTransferEnvelope> envelopes,
    int skippedInvalidLines = 0,
    required SubscriptionSyncTrigger trigger,
    required DateTime syncedAt,
    void Function(int processed, int total)? onProgress,
  }) {
    return _profileStore.runSerialized(() async {
      await _profileStore.reloadPreferences();
      final subs = List<Subscription>.of(
        await _loadSubscriptionsUnlocked(inSerialized: true),
      );
      final subIdx = subs.indexWhere((s) => s.id == subscription.id);
      if (trigger != SubscriptionSyncTrigger.initialAdd && subIdx < 0) {
        return SubscriptionSyncSummary(
          subscriptionId: subscription.id,
          subscriptionName: subscription.name,
          importedCount: 0,
          updatedCount: 0,
          removedCount: 0,
          skippedInvalidLines: skippedInvalidLines,
          syncedAtMs: syncedAt.millisecondsSinceEpoch,
          trigger: trigger,
        );
      }

      final allProfiles = await _profileStore.loadProfiles();
      final otherProfiles = allProfiles
          .where((p) => p.subscriptionId != subscription.id)
          .toList();
      final existingSubProfiles = allProfiles
          .where((p) => p.subscriptionId == subscription.id)
          .toList();

      final queues = <String, ListQueue<Profile>>{};
      for (final profile in existingSubProfiles) {
        final key = subscriptionMatchKey(
          protocol: profile.protocol,
          server: profile.server,
          user: profile.user,
        );
        queues.putIfAbsent(key, ListQueue<Profile>.new).addLast(profile);
      }

      final usedNames = <String>{
        for (final p in otherProfiles)
          if (p.displayName.trim().isNotEmpty)
            p.displayName.trim().toLowerCase(),
      };
      final nextSubProfiles = <Profile>[];
      var importedCount = 0;
      var updatedCount = 0;
      final total = envelopes.length;
      final secretSnapshots =
          <
            ({
              Profile profile,
              String password,
              String psk,
              String clientCert,
              String clientKey,
              String caCert,
            })
          >[];
      final createdProfileIds = <String>[];
      final removedIds = <String>[];

      try {
        for (var i = 0; i < total; i++) {
          final envelope = envelopes[i];
          final key = subscriptionMatchKey(
            protocol: envelope.protocol,
            server: envelope.server,
            user: envelope.user,
          );
          final queue = queues[key];
          final matched = (queue != null && queue.isNotEmpty)
              ? queue.removeFirst()
              : null;
          final desiredAuth = envelope.effectiveIpsecAuth;
          final desiredPsk = desiredAuth == IpsecAuthMethod.psk
              ? envelope.psk
              : '';

          if (matched != null) {
            final fallbackName = envelope.displayName.trim().isEmpty
                ? matched.displayName
                : null;
            final rawCandidate = envelope.toProfile(
              matched.id,
              fallbackDisplayName: fallbackName,
              subscriptionId: subscription.id,
              favorite: matched.favorite,
            );
            final preserveLocalCerts =
                desiredAuth == IpsecAuthMethod.certificate &&
                matched.effectiveIpsecAuth == IpsecAuthMethod.certificate &&
                envelope.clientCert.isEmpty &&
                envelope.clientKey.isEmpty;
            final candidate = preserveLocalCerts
                ? rawCandidate.copyWith(
                    clientCertSummary: matched.effectiveClientCertSummary,
                    caCertSummary: matched.effectiveCaCertSummary,
                  )
                : rawCandidate;
            usedNames.add(candidate.displayName.trim().toLowerCase());
            final existingPassword = await _profileStore.readSecretField(
              ProfileStore.passwordKey(matched.id),
              matched.id,
              'password',
            );
            final existingPsk =
                matched.effectiveIpsecAuth != IpsecAuthMethod.psk
                ? ''
                : await _profileStore.readSecretField(
                    ProfileStore.pskKey(matched.id),
                    matched.id,
                    'psk',
                  );
            final passwordChanged =
                existingPassword == null ||
                existingPassword != envelope.password;
            final pskChanged =
                desiredAuth == IpsecAuthMethod.psk &&
                (existingPsk == null || existingPsk != desiredPsk);
            final certAuthTransition =
                matched.effectiveIpsecAuth != desiredAuth ||
                (desiredAuth == IpsecAuthMethod.certificate &&
                    !preserveLocalCerts);
            final secretsChanged =
                passwordChanged || pskChanged || certAuthTransition;
            final changedProfileFields = Profile.changedFieldNames(
              matched,
              candidate,
              caseInsensitiveServer: true,
            );
            final fieldsChanged = changedProfileFields.isNotEmpty;
            if (secretsChanged) {
              var snapClientCert = '';
              var snapClientKey = '';
              var snapCaCert = '';
              if (matched.effectiveIpsecAuth == IpsecAuthMethod.certificate) {
                snapClientCert =
                    await _secrets.read(
                      ProfileStore.clientCertKey(matched.id),
                    ) ??
                    '';
                snapClientKey =
                    await _secrets.read(
                      ProfileStore.clientKeyKey(matched.id),
                    ) ??
                    '';
                snapCaCert =
                    await _secrets.read(ProfileStore.caCertKey(matched.id)) ??
                    '';
              }
              secretSnapshots.add((
                profile: matched,
                password: existingPassword ?? '',
                psk: existingPsk ?? '',
                clientCert: snapClientCert,
                clientKey: snapClientKey,
                caCert: snapCaCert,
              ));
              if (preserveLocalCerts) {
                await _secrets.write(
                  ProfileStore.passwordKey(matched.id),
                  envelope.password,
                );
                await _secrets.write(ProfileStore.pskKey(matched.id), '');
              } else {
                await _profileStore.writeProfileSecretsUnlocked(
                  candidate,
                  password: envelope.password,
                  psk: desiredPsk,
                  clientCert: envelope.clientCert,
                  clientKey: envelope.clientKey,
                  caCert: envelope.caCert,
                );
              }
            }
            if (fieldsChanged || secretsChanged) {
              final changedFields = <String>[
                ...changedProfileFields,
                if (passwordChanged) 'password',
                if (pskChanged) 'psk',
              ];
              _onLog?.call(
                LogLevel.debug,
                'Subscription profile updated sub=${subscription.id} '
                'profile=${candidate.id} changed=[${changedFields.join(',')}]'
                '${candidate.protocol == TunnelProtocol.l2tpv3 ? ' l2tpv3Mode=${candidate.l2tpv3Mode.jsonValue}' : ''}',
              );
              updatedCount += 1;
              nextSubProfiles.add(candidate);
            } else {
              nextSubProfiles.add(matched);
            }
          } else {
            final fallbackName = envelope.displayName.trim().isEmpty
                ? ProfileStore.nextDefaultProfileName(usedNames)
                : null;
            final newProfile = envelope.toProfile(
              ProfileStore.newProfileId(),
              fallbackDisplayName: fallbackName,
              subscriptionId: subscription.id,
            );
            usedNames.add(newProfile.displayName.trim().toLowerCase());
            createdProfileIds.add(newProfile.id);
            // Write secrets before saving profile list so a failed keystore write never leaves a secretless profile.
            await _profileStore.writeProfileSecretsUnlocked(
              newProfile,
              password: envelope.password,
              psk: desiredPsk,
              clientCert: envelope.clientCert,
              clientKey: envelope.clientKey,
              caCert: envelope.caCert,
            );
            _onLog?.call(
              LogLevel.debug,
              'Subscription profile added sub=${subscription.id} '
              'profile=${newProfile.id} protocol=${newProfile.protocol.jsonValue}'
              '${newProfile.protocol == TunnelProtocol.l2tpv3 ? ' l2tpv3Mode=${newProfile.l2tpv3Mode.jsonValue}' : ''}'
              ' forceUserspace=${newProfile.forceUserspaceVpn} '
              'dnsAuto=${newProfile.dnsAutomatic} '
              'mtu=${newProfile.mtu?.toString() ?? 'auto'}',
            );
            nextSubProfiles.add(newProfile);
            importedCount += 1;
          }
          onProgress?.call(i + 1, total);
        }

        for (final queue in queues.values) {
          for (final leftover in queue) {
            removedIds.add(leftover.id);
          }
        }

        await _profileStore.saveProfileListUnlocked(<Profile>[
          ...otherProfiles,
          ...nextSubProfiles,
        ]);
      } catch (_) {
        for (final snapshot in secretSnapshots.reversed) {
          try {
            await _profileStore.writeProfileSecretsUnlocked(
              snapshot.profile,
              password: snapshot.password,
              psk: snapshot.psk,
              clientCert: snapshot.clientCert,
              clientKey: snapshot.clientKey,
              caCert: snapshot.caCert,
            );
          } catch (_) {}
        }
        for (final id in createdProfileIds) {
          try {
            await _profileStore.deleteProfileSecretsUnlocked(id);
          } catch (_) {}
        }
        rethrow;
      }
      for (final id in removedIds) {
        await _profileStore.deleteProfileSecretsUnlocked(id);
      }
      if (removedIds.isNotEmpty) {
        _onLog?.call(
          LogLevel.debug,
          'Subscription profiles removed sub=${subscription.id} '
          'count=${removedIds.length} ids=${removedIds.join(',')}',
        );
      }

      final lastId = await _profileStore.loadLastProfileId();
      if (lastId != null && removedIds.contains(lastId)) {
        await _profileStore.setLastProfileId(null);
      }

      final baseSub = subIdx >= 0 ? subs[subIdx] : subscription;
      final updatedSub = baseSub.copyWith(
        lastUpdatedAtMs: syncedAt.millisecondsSinceEpoch,
        clearLastError: true,
      );
      if (subIdx >= 0) {
        subs[subIdx] = updatedSub;
      } else {
        final cleanUrl = updatedSub.url.trim();
        if (cleanUrl.isNotEmpty) {
          await _secrets.write(subscriptionUrlKey(updatedSub.id), cleanUrl);
        }
        subs.add(updatedSub);
      }
      await _saveSubscriptions(subs);

      return SubscriptionSyncSummary(
        subscriptionId: updatedSub.id,
        subscriptionName: updatedSub.name,
        importedCount: importedCount,
        updatedCount: updatedCount,
        removedCount: removedIds.length,
        skippedInvalidLines: skippedInvalidLines,
        syncedAtMs: syncedAt.millisecondsSinceEpoch,
        trigger: trigger,
      );
    });
  }

  Future<({int removedProfilesCount})> deleteSubscription(
    String subscriptionId,
  ) {
    return _profileStore.runSerialized(() async {
      final subs = List<Subscription>.of(
        await _loadSubscriptionsUnlocked(inSerialized: true),
      );
      subs.removeWhere((s) => s.id == subscriptionId);
      await _saveSubscriptions(subs);
      await _secrets.delete(subscriptionUrlKey(subscriptionId));

      final profiles = await _profileStore.loadProfiles();
      final removedIds = profiles
          .where((p) => p.subscriptionId == subscriptionId)
          .map((p) => p.id)
          .toList();
      profiles.removeWhere((p) => p.subscriptionId == subscriptionId);
      await _profileStore.saveProfileListUnlocked(profiles);

      for (final id in removedIds) {
        await _profileStore.deleteProfileSecretsUnlocked(id);
      }
      final lastId = await _profileStore.loadLastProfileId();
      if (lastId != null && removedIds.contains(lastId)) {
        await _profileStore.setLastProfileId(null);
      }

      final pending = await _loadPendingSummariesUnlocked();
      final filtered = pending
          .where((s) => s.subscriptionId != subscriptionId)
          .toList();
      if (filtered.length != pending.length) {
        await _savePendingSummariesUnlocked(filtered);
      }
      return (removedProfilesCount: removedIds.length);
    });
  }

  Future<List<SubscriptionSyncSummary>> _loadPendingSummariesUnlocked() async {
    final p = await _prefs();
    final raw = p.getString(prefsKeyPendingSubscriptionSummariesJson);
    if (raw == null || raw.isEmpty) return const <SubscriptionSyncSummary>[];
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! List) return const <SubscriptionSyncSummary>[];
      return decoded
          .map(SubscriptionSyncSummary.tryFromJson)
          .whereType<SubscriptionSyncSummary>()
          .toList();
    } catch (_) {
      return const <SubscriptionSyncSummary>[];
    }
  }

  Future<void> _savePendingSummariesUnlocked(
    List<SubscriptionSyncSummary> summaries,
  ) async {
    final p = await _prefs();
    if (summaries.isEmpty) {
      await p.remove(prefsKeyPendingSubscriptionSummariesJson);
    } else {
      await p.setString(
        prefsKeyPendingSubscriptionSummariesJson,
        jsonEncode(summaries.map((s) => s.toJson()).toList()),
      );
    }
  }

  Future<void> enqueuePendingSubscriptionSummary(
    SubscriptionSyncSummary summary,
  ) {
    return _profileStore.runSerialized(() async {
      final current = List<SubscriptionSyncSummary>.of(
        await _loadPendingSummariesUnlocked(),
      );
      final idx = current.indexWhere(
        (item) => item.subscriptionId == summary.subscriptionId,
      );
      if (idx >= 0) {
        current[idx] = current[idx].coalesceWith(summary);
      } else {
        current.add(summary);
      }
      await _savePendingSummariesUnlocked(current);
    });
  }

  Future<List<SubscriptionSyncSummary>> consumePendingSubscriptionSummaries() {
    return _profileStore.runSerialized(() async {
      final current = await _loadPendingSummariesUnlocked();
      if (current.isNotEmpty) {
        await _savePendingSummariesUnlocked(const <SubscriptionSyncSummary>[]);
      }
      return current;
    });
  }
}
