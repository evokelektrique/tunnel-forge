import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/core/logging/diagnostics_bridge.dart';
import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';

import 'support/fake_diagnostics_bridge.dart';

void main() {
  test('parses log tail with continuation lines and fallback lines', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final bridge = FakeDiagnosticsBridge()
      ..tailText = [
        '2026-01-02T03:04:05.123+0000 WARNING native/proxy_lwip first line',
        '\tsecond line',
        'unmatched raw crash note',
      ].join('\n');
    final repository = DiagnosticsLogStore(
      prefsOverride: prefs,
      bridgeOverride: bridge,
    );

    await repository.loadPersisted();

    expect(repository.entries, hasLength(2));
    expect(repository.entries[0].level, LogLevel.warning);
    expect(repository.entries[0].source, LogSource.native);
    expect(repository.entries[0].tag, 'proxy_lwip');
    expect(repository.entries[0].message, 'first line\nsecond line');
    expect(repository.entries[1].level, LogLevel.info);
    expect(repository.entries[1].source, LogSource.kotlin);
    expect(repository.entries[1].tag, 'DiagnosticLog');
    expect(repository.entries[1].message, 'unmatched raw crash note');
  });

  test('migrates valid legacy JSON entries and deletes legacy key', () async {
    SharedPreferences.setMockInitialValues({
      DiagnosticsLogStore.prefsKeyLogsJson: jsonEncode([
        {
          'timestamp': '2026-01-02T03:04:05.000Z',
          'level': 'warning',
          'source': 'native',
          'tag': 'proxy_lwip',
          'message': 'persisted entry',
        },
      ]),
    });
    final prefs = await SharedPreferences.getInstance();
    final bridge = FakeDiagnosticsBridge();
    final repository = DiagnosticsLogStore(
      prefsOverride: prefs,
      bridgeOverride: bridge,
    );

    await repository.loadPersisted();

    expect(bridge.appendedEntries, hasLength(1));
    expect(
      bridge.appendedEntries.single[DiagnosticsContract.argTs],
      DateTime.parse('2026-01-02T03:04:05.000Z').millisecondsSinceEpoch,
    );
    expect(
      bridge.appendedEntries.single[DiagnosticsContract.argMessage],
      'persisted entry',
    );
    expect(prefs.getString(DiagnosticsLogStore.prefsKeyLogsJson), isNull);
  });

  test(
    'preserves corrupt legacy JSON in a capped entry and keeps key if bridge fails',
    () async {
      final oversized = '{corrupt-${'x' * (260 * 1024)}';
      SharedPreferences.setMockInitialValues({
        DiagnosticsLogStore.prefsKeyLogsJson: oversized,
      });
      final prefs = await SharedPreferences.getInstance();
      final failingBridge = FakeDiagnosticsBridge()
        ..appendError = StateError('disk full');
      final failingRepo = DiagnosticsLogStore(
        prefsOverride: prefs,
        bridgeOverride: failingBridge,
      );

      await failingRepo.loadPersisted();
      expect(prefs.getString(DiagnosticsLogStore.prefsKeyLogsJson), oversized);

      final workingBridge = FakeDiagnosticsBridge();
      final workingRepo = DiagnosticsLogStore(
        prefsOverride: prefs,
        bridgeOverride: workingBridge,
      );
      await workingRepo.loadPersisted();

      expect(workingBridge.appendedEntries, hasLength(1));
      final msg =
          workingBridge.appendedEntries.single[DiagnosticsContract.argMessage]
              as String;
      expect(msg, startsWith('legacy log blob skipped (corrupt JSON,'));
      expect(msg, contains('bytes)'));
      expect(msg, isNot(contains('corrupt-')));
      expect(prefs.getString(DiagnosticsLogStore.prefsKeyLogsJson), isNull);
    },
  );

  test(
    'coalesces bursts over 200ms, caps at 5000, and forwards only dart entries',
    () async {
      SharedPreferences.setMockInitialValues({});
      final prefs = await SharedPreferences.getInstance();
      final bridge = FakeDiagnosticsBridge();
      final repository = DiagnosticsLogStore(
        prefsOverride: prefs,
        bridgeOverride: bridge,
      );
      var streamEmits = 0;
      final sub = repository.entriesStream.listen((_) => streamEmits += 1);

      for (var i = 0; i < 5500; i++) {
        repository.append(
          LogEntry(
            timestamp: DateTime(2026, 1, 2, 3, 4, 5),
            level: LogLevel.info,
            source: i.isEven ? LogSource.dart : LogSource.kotlin,
            tag: 'Test',
            message: 'entry-$i',
          ),
        );
      }

      expect(streamEmits, 0);
      expect(bridge.appendedEntries, isEmpty);
      expect(repository.entries, hasLength(5000));
      expect(repository.entries.first.message, 'entry-500');
      expect(repository.entries.last.message, 'entry-5499');

      await Future<void>.delayed(const Duration(milliseconds: 260));

      expect(streamEmits, 1);
      expect(bridge.appendedEntries, hasLength(2750));
      expect(
        bridge.appendedEntries.every(
          (e) => e[DiagnosticsContract.argSource] == 'dart',
        ),
        isTrue,
      );

      repository.clear();
      await Future<void>.delayed(Duration.zero);
      expect(repository.entries, isEmpty);
      expect(bridge.clearCalls, 1);
      await sub.cancel();
      await repository.dispose();
    },
  );

  test(
    'redacts profile names, filenames, secrets, and endpoints on append and skips after dispose',
    () async {
      SharedPreferences.setMockInitialValues({});
      final prefs = await SharedPreferences.getInstance();
      final bridge = FakeDiagnosticsBridge();
      final repository = DiagnosticsLogStore(
        prefsOverride: prefs,
        bridgeOverride: bridge,
      );

      repository.append(
        LogEntry(
          timestamp: DateTime(2026, 1, 2, 3, 4, 5),
          level: LogLevel.debug,
          source: LogSource.dart,
          tag: 'profiles',
          message:
              'Profile created profile=abc123 name="My Secret VPN" displayName="Work Office" '
              'profileName=CorpVpn file="secret profile.tfp" filename=backup.tfp '
              'server=vpn.example.com target=[REDACTED_TARGET]:443 url=https://example.com/check',
        ),
      );

      expect(repository.entries, hasLength(1));
      final rendered = repository.entries.single.message;
      expect(rendered, isNot(contains('My Secret VPN')));
      expect(rendered, isNot(contains('Work Office')));
      expect(rendered, isNot(contains('CorpVpn')));
      expect(rendered, isNot(contains('secret profile.tfp')));
      expect(rendered, isNot(contains('backup.tfp')));
      expect(rendered, isNot(contains('vpn.example.com')));
      expect(rendered, isNot(contains('https://example.com/check')));
      expect(rendered, contains('profile=abc123'));
      expect(rendered, contains('name="[REDACTED]"'));
      expect(rendered, contains('displayName="[REDACTED]"'));
      expect(rendered, contains('profileName=[REDACTED]'));
      expect(rendered, contains('file="[REDACTED]"'));
      expect(rendered, contains('filename=[REDACTED]'));
      expect(rendered, contains('server=[REDACTED_HOST]'));
      expect(rendered, contains('target=[REDACTED_TARGET]:443'));
      expect(rendered, contains('url=[REDACTED_URI]'));

      await Future<void>.delayed(const Duration(milliseconds: 260));
      expect(bridge.appendedEntries, hasLength(1));
      expect(
        bridge.appendedEntries.single[DiagnosticsContract.argMessage],
        rendered,
      );

      await repository.dispose();
      repository.append(
        LogEntry(
          timestamp: DateTime(2026, 1, 2, 3, 4, 6),
          level: LogLevel.debug,
          source: LogSource.dart,
          tag: 'profiles',
          message: 'ignored after dispose',
        ),
      );
      expect(repository.entries, hasLength(1));
    },
  );
}
