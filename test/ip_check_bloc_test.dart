import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/network/ip_checker.dart';
import 'package:tunnel_forge/features/home/domain/home_repositories.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/ip_check_bloc.dart';

void main() {
  const request = IpCheckRequest.direct(url: 'https://api64.ipify.org');

  group('IpCheckBloc', () {
    test(
      'emits v4 and v6 separately and never logs raw public IP addresses',
      () async {
        final repo = _FakeIpCheckRepository();
        final logs = _RecordingLogsRepository();
        repo.enqueue(
          Future.value(
            IpCheckResult(
              ipv4: IpCheckFamilyResult.success(ip: '198.51.100.42'),
              ipv6: IpCheckFamilyResult.success(ip: '2001:db8::42'),
            ),
          ),
        );

        final bloc = IpCheckBloc(repo, logs, retryDelay: Duration.zero);
        addTearDown(bloc.close);

        bloc.add(const IpCheckRunRequested(request));
        await Future<void>.delayed(Duration.zero);

        expect(bloc.state.badgeState, IpCheckBadgeState.success);
        expect(bloc.state.ipv4, '198.51.100.42');
        expect(bloc.state.ipv6, '2001:db8::42');
        expect(bloc.state.ipv4Probed, isTrue);
        expect(bloc.state.ipv6Probed, isTrue);

        final allLogs = logs.entries.map((e) => e.message).join('\n');
        expect(allLogs, isNot(contains('198.51.100.42')));
        expect(allLogs, isNot(contains('2001:db8::42')));
        expect(allLogs, contains('v4=ok v6=ok'));
      },
    );

    test(
      'does not retry when one family succeeded and marks failed family probed',
      () async {
        final repo = _FakeIpCheckRepository();
        final logs = _RecordingLogsRepository();
        repo.enqueue(
          Future.value(
            IpCheckResult(
              ipv4: IpCheckFamilyResult.success(ip: '198.51.100.42'),
              ipv6: IpCheckFamilyResult.failure(error: 'No IPv6 route'),
            ),
          ),
        );

        final bloc = IpCheckBloc(repo, logs, retryDelay: Duration.zero);
        addTearDown(bloc.close);

        bloc.add(
          const IpCheckRunRequested(request, retryOnTransientFailure: true),
        );
        await Future<void>.delayed(Duration.zero);

        expect(repo.calls.length, 1);
        expect(bloc.state.badgeState, IpCheckBadgeState.success);
        expect(bloc.state.ipv4, '198.51.100.42');
        expect(bloc.state.ipv6, isNull);
        expect(bloc.state.ipv4Probed, isTrue);
        expect(bloc.state.ipv6Probed, isTrue);
      },
    );

    test(
      'retries once on transient total failure during auto-connect',
      () async {
        final repo = _FakeIpCheckRepository();
        final logs = _RecordingLogsRepository();
        repo.enqueue(
          Future.value(
            IpCheckResult(
              ipv4: IpCheckFamilyResult.failure(error: 'Timed out'),
              ipv6: IpCheckFamilyResult.failure(error: 'Timed out'),
            ),
          ),
        );
        repo.enqueue(
          Future.value(
            IpCheckResult(ipv4: IpCheckFamilyResult.success(ip: '203.0.113.5')),
          ),
        );

        final bloc = IpCheckBloc(repo, logs, retryDelay: Duration.zero);
        addTearDown(bloc.close);

        bloc.add(
          const IpCheckRunRequested(request, retryOnTransientFailure: true),
        );
        await Future<void>.delayed(const Duration(milliseconds: 10));

        expect(repo.calls.length, 2);
        expect(repo.calls[0].request.timeoutMs, 2500);
        expect(repo.calls[1].request.timeoutMs, 5000);
        expect(bloc.state.badgeState, IpCheckBadgeState.success);
        expect(bloc.state.ipv4, '203.0.113.5');
        expect(bloc.state.ipv4Probed, isTrue);
        expect(bloc.state.ipv6Probed, isFalse);
      },
    );

    test('cancels first run on overlapping request and on reset', () async {
      final repo = _FakeIpCheckRepository();
      final logs = _RecordingLogsRepository();
      final first = Completer<IpCheckResult>();
      final second = Completer<IpCheckResult>();
      repo.enqueue(first.future);
      repo.enqueue(second.future);

      final bloc = IpCheckBloc(repo, logs, retryDelay: Duration.zero);
      addTearDown(bloc.close);

      bloc.add(const IpCheckRunRequested(request));
      await Future<void>.delayed(Duration.zero);
      expect(repo.calls[0].cancelled, isFalse);

      bloc.add(const IpCheckRunRequested(request));
      await Future<void>.delayed(Duration.zero);
      expect(repo.calls[0].cancelled, isTrue);
      expect(repo.calls[1].cancelled, isFalse);

      first.complete(
        IpCheckResult(ipv4: IpCheckFamilyResult.failure(error: 'stale')),
      );
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.badgeState, IpCheckBadgeState.checking);

      bloc.add(const IpCheckResetRequested());
      await Future<void>.delayed(Duration.zero);
      expect(repo.calls[1].cancelled, isTrue);
      expect(bloc.state, const IpCheckState());
    });
  });
}

class _RecordedCheck {
  _RecordedCheck(this.request);
  final IpCheckRequest request;
  bool cancelled = false;
}

class _FakeIpCheckRepository implements IpCheckRepository {
  final List<Future<IpCheckResult>> _queue = [];
  final List<_RecordedCheck> calls = [];

  void enqueue(Future<IpCheckResult> future) => _queue.add(future);

  @override
  Future<IpCheckResult> check(
    IpCheckRequest request, {
    Future<void>? cancelSignal,
  }) {
    final record = _RecordedCheck(request);
    calls.add(record);
    if (cancelSignal != null) {
      unawaited(cancelSignal.then((_) => record.cancelled = true));
    }
    return _queue.removeAt(0);
  }
}

class _RecordingLogsRepository implements LogsRepository {
  @override
  final List<LogEntry> entries = <LogEntry>[];

  @override
  Stream<List<LogEntry>> get entriesStream => const Stream.empty();

  @override
  Future<void> loadPersisted() async {}

  @override
  void append(LogEntry entry) => entries.add(entry);

  @override
  void clear() => entries.clear();
}
