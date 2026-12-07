import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/network/dual_stack_http_probe.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/network_probe_bloc.dart';

import 'support/fake_diagnostics_bridge.dart';
import 'support/fake_network_probe.dart';

void main() {
  const pingRequest = NetworkProbeRequest.direct(
    url: 'https://www.gstatic.com/generate_204',
  );
  const ipRequest = NetworkProbeRequest.direct(url: 'https://api64.ipify.org');

  setUp(() {
    SharedPreferences.setMockInitialValues({});
  });

  DiagnosticsLogStore makeLogs() =>
      DiagnosticsLogStore(bridgeOverride: FakeDiagnosticsBridge());

  group('NetworkProbeBloc — connectivity', () {
    test(
      'cancels first check signal, ignores late first result, and emits second result',
      () async {
        final probe = FakeNetworkProbe();
        final logs = makeLogs();
        addTearDown(logs.dispose);
        final firstCompleter = Completer<ConnectivityPingResult>();
        final secondCompleter = Completer<ConnectivityPingResult>();
        probe.enqueuePing(firstCompleter.future);
        probe.enqueuePing(secondCompleter.future);

        final bloc = NetworkProbeBloc(probe, logs);
        addTearDown(bloc.close);

        bloc.add(const NetworkProbeConnectivityRequested(pingRequest));
        await Future<void>.delayed(Duration.zero);
        expect(probe.pingCalls.length, 1);
        expect(probe.pingCalls[0].cancelled, isFalse);
        expect(bloc.state.connectivity.badgeState, ProbeBadgeState.checking);
        expect(bloc.state.connectivity.runId, 1);

        bloc.add(const NetworkProbeConnectivityRequested(pingRequest));
        await Future<void>.delayed(Duration.zero);
        expect(probe.pingCalls.length, 2);
        expect(probe.pingCalls[0].cancelled, isTrue);
        expect(probe.pingCalls[1].cancelled, isFalse);
        expect(bloc.state.connectivity.badgeState, ProbeBadgeState.checking);
        expect(bloc.state.connectivity.runId, 2);

        firstCompleter.complete(ConnectivityPingResult.failure(error: 'stale'));
        await Future<void>.delayed(Duration.zero);
        expect(bloc.state.connectivity.badgeState, ProbeBadgeState.checking);

        secondCompleter.complete(
          ConnectivityPingResult.success(latencyMs: 57, statusCode: 204),
        );
        await Future<void>.delayed(Duration.zero);
        expect(
          bloc.state.connectivity,
          const ConnectivityProbeState(
            badgeState: ProbeBadgeState.success,
            latencyMs: 57,
            runId: 2,
          ),
        );
        expect(
          logs.entries.map((e) => e.message),
          contains('Connectivity check cancelled'),
        );
        expect(
          logs.entries.any((e) => e.message.contains('Connectivity failed')),
          isFalse,
        );
      },
    );

    test(
      'reset while checking cancels active check and ignores stale completion',
      () async {
        final probe = FakeNetworkProbe();
        final logs = makeLogs();
        addTearDown(logs.dispose);
        final completer = Completer<ConnectivityPingResult>();
        probe.enqueuePing(completer.future);

        final bloc = NetworkProbeBloc(probe, logs);
        addTearDown(bloc.close);

        bloc.add(const NetworkProbeConnectivityRequested(pingRequest));
        await Future<void>.delayed(Duration.zero);
        expect(probe.pingCalls.single.cancelled, isFalse);

        bloc.add(const NetworkProbeConnectivityReset());
        await Future<void>.delayed(Duration.zero);
        expect(probe.pingCalls.single.cancelled, isTrue);
        expect(bloc.state.connectivity, const ConnectivityProbeState());

        completer.complete(
          ConnectivityPingResult.success(latencyMs: 12, statusCode: 204),
        );
        await Future<void>.delayed(Duration.zero);
        expect(bloc.state.connectivity, const ConnectivityProbeState());
      },
    );

    test('close cancels active check', () async {
      final probe = FakeNetworkProbe();
      final logs = makeLogs();
      addTearDown(logs.dispose);
      final completer = Completer<ConnectivityPingResult>();
      probe.enqueuePing(completer.future);

      final bloc = NetworkProbeBloc(probe, logs);
      bloc.add(const NetworkProbeConnectivityRequested(pingRequest));
      await Future<void>.delayed(Duration.zero);
      expect(probe.pingCalls.single.cancelled, isFalse);

      await bloc.close();
      expect(probe.pingCalls.single.cancelled, isTrue);
    });

    test(
      'auto-retry recovers after transient timeout using bounded first attempt',
      () async {
        final probe = FakeNetworkProbe();
        final logs = makeLogs();
        addTearDown(logs.dispose);
        probe.enqueuePing(
          Future.value(ConnectivityPingResult.failure(error: 'Timed out')),
        );
        probe.enqueuePing(
          Future.value(
            ConnectivityPingResult.success(latencyMs: 90, statusCode: 204),
          ),
        );

        final bloc = NetworkProbeBloc(probe, logs, retryDelay: Duration.zero);
        addTearDown(bloc.close);

        bloc.add(
          const NetworkProbeConnectivityRequested(
            pingRequest,
            retryOnTransientFailure: true,
          ),
        );
        await Future<void>.delayed(Duration.zero);
        await Future<void>.delayed(Duration.zero);

        expect(probe.pingCalls.length, 2);
        expect(probe.pingCalls[0].request.timeoutMs, 2500);
        expect(probe.pingCalls[1].request.timeoutMs, 5000);
        expect(
          bloc.state.connectivity,
          const ConnectivityProbeState(
            badgeState: ProbeBadgeState.success,
            latencyMs: 90,
            runId: 1,
          ),
        );
        expect(
          logs.entries.any((e) => e.message.contains('Connectivity failed')),
          isFalse,
        );
      },
    );

    test(
      'auto-retry skips HTTP errors and respects reset during retry delay',
      () async {
        final probe = FakeNetworkProbe();
        final logs = makeLogs();
        addTearDown(logs.dispose);
        probe.enqueuePing(
          Future.value(
            ConnectivityPingResult.failure(statusCode: 503, error: 'HTTP 503'),
          ),
        );

        final httpFailBloc = NetworkProbeBloc(
          probe,
          logs,
          retryDelay: Duration.zero,
        );
        addTearDown(httpFailBloc.close);

        httpFailBloc.add(
          const NetworkProbeConnectivityRequested(
            pingRequest,
            retryOnTransientFailure: true,
          ),
        );
        await Future<void>.delayed(Duration.zero);

        expect(probe.pingCalls.length, 1);
        expect(
          httpFailBloc.state.connectivity.badgeState,
          ProbeBadgeState.failure,
        );

        final cancelProbe = FakeNetworkProbe();
        cancelProbe.enqueuePing(
          Future.value(ConnectivityPingResult.failure(error: 'Timed out')),
        );
        final cancelBloc = NetworkProbeBloc(
          cancelProbe,
          logs,
          retryDelay: const Duration(milliseconds: 50),
        );
        addTearDown(cancelBloc.close);

        cancelBloc.add(
          const NetworkProbeConnectivityRequested(
            pingRequest,
            retryOnTransientFailure: true,
          ),
        );
        await Future<void>.delayed(Duration.zero);
        cancelBloc.add(const NetworkProbeConnectivityReset());
        await Future<void>.delayed(const Duration(milliseconds: 70));

        expect(cancelProbe.pingCalls.length, 1);
        expect(cancelBloc.state.connectivity, const ConnectivityProbeState());
      },
    );

    test('formats badge label with v4+v6, v4, and v6 stack suffixes', () async {
      final probe = FakeNetworkProbe();
      final logs = makeLogs();
      addTearDown(logs.dispose);
      probe.enqueuePing(
        Future.value(
          ConnectivityPingResult.success(
            latencyMs: 42,
            statusCode: 204,
            ipv4: ConnectivityFamilyResult.success(
              latencyMs: 42,
              statusCode: 204,
            ),
            ipv6: ConnectivityFamilyResult.success(
              latencyMs: 55,
              statusCode: 204,
            ),
          ),
        ),
      );
      probe.enqueuePing(
        Future.value(
          ConnectivityPingResult.success(
            latencyMs: 42,
            statusCode: 204,
            ipv4: ConnectivityFamilyResult.success(
              latencyMs: 42,
              statusCode: 204,
            ),
            ipv6: ConnectivityFamilyResult.failure(error: 'No route'),
          ),
        ),
      );
      probe.enqueuePing(
        Future.value(
          ConnectivityPingResult.success(
            latencyMs: 58,
            statusCode: 204,
            ipv6: ConnectivityFamilyResult.success(
              latencyMs: 58,
              statusCode: 204,
            ),
          ),
        ),
      );

      final bloc = NetworkProbeBloc(probe, logs, retryDelay: Duration.zero);
      addTearDown(bloc.close);

      bloc.add(const NetworkProbeConnectivityRequested(pingRequest));
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.connectivity.badgeLabel, '42 ms · v4+v6');

      bloc.add(const NetworkProbeConnectivityRequested(pingRequest));
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.connectivity.badgeLabel, '42 ms · v4');

      bloc.add(const NetworkProbeConnectivityRequested(pingRequest));
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.connectivity.badgeLabel, '58 ms · v6');
    });
  });

  group('NetworkProbeBloc — IP check', () {
    test(
      'emits v4 and v6 separately and never logs raw public IP addresses',
      () async {
        final probe = FakeNetworkProbe();
        final logs = makeLogs();
        addTearDown(logs.dispose);
        probe.enqueueIp(
          Future.value(
            IpCheckResult(
              ipv4: IpCheckFamilyResult.success(ip: '198.51.100.42'),
              ipv6: IpCheckFamilyResult.success(ip: '2001:db8::42'),
            ),
          ),
        );

        final bloc = NetworkProbeBloc(probe, logs, retryDelay: Duration.zero);
        addTearDown(bloc.close);

        bloc.add(const NetworkProbeIpCheckRequested(ipRequest));
        await Future<void>.delayed(Duration.zero);

        expect(bloc.state.ipCheck.badgeState, ProbeBadgeState.success);
        expect(bloc.state.ipCheck.ipv4, '198.51.100.42');
        expect(bloc.state.ipCheck.ipv6, '2001:db8::42');
        expect(bloc.state.ipCheck.ipv4Probed, isTrue);
        expect(bloc.state.ipCheck.ipv6Probed, isTrue);

        final allLogs = logs.entries.map((e) => e.message).join('\n');
        expect(allLogs, isNot(contains('198.51.100.42')));
        expect(allLogs, isNot(contains('2001:db8::42')));
        expect(allLogs, contains('v4=ok v6=ok'));
      },
    );

    test(
      'does not retry when one family succeeded and marks failed family probed',
      () async {
        final probe = FakeNetworkProbe();
        final logs = makeLogs();
        addTearDown(logs.dispose);
        probe.enqueueIp(
          Future.value(
            IpCheckResult(
              ipv4: IpCheckFamilyResult.success(ip: '198.51.100.42'),
              ipv6: IpCheckFamilyResult.failure(error: 'No IPv6 route'),
            ),
          ),
        );

        final bloc = NetworkProbeBloc(probe, logs, retryDelay: Duration.zero);
        addTearDown(bloc.close);

        bloc.add(
          const NetworkProbeIpCheckRequested(
            ipRequest,
            retryOnTransientFailure: true,
          ),
        );
        await Future<void>.delayed(Duration.zero);

        expect(probe.ipCalls.length, 1);
        expect(bloc.state.ipCheck.badgeState, ProbeBadgeState.success);
        expect(bloc.state.ipCheck.ipv4, '198.51.100.42');
        expect(bloc.state.ipCheck.ipv6, isNull);
        expect(bloc.state.ipCheck.ipv4Probed, isTrue);
        expect(bloc.state.ipCheck.ipv6Probed, isTrue);
      },
    );

    test(
      'retries once on transient total failure during auto-connect',
      () async {
        final probe = FakeNetworkProbe();
        final logs = makeLogs();
        addTearDown(logs.dispose);
        probe.enqueueIp(
          Future.value(
            IpCheckResult(
              ipv4: IpCheckFamilyResult.failure(error: 'Timed out'),
              ipv6: IpCheckFamilyResult.failure(error: 'Timed out'),
            ),
          ),
        );
        probe.enqueueIp(
          Future.value(
            IpCheckResult(ipv4: IpCheckFamilyResult.success(ip: '203.0.113.5')),
          ),
        );

        final bloc = NetworkProbeBloc(probe, logs, retryDelay: Duration.zero);
        addTearDown(bloc.close);

        bloc.add(
          const NetworkProbeIpCheckRequested(
            ipRequest,
            retryOnTransientFailure: true,
          ),
        );
        await Future<void>.delayed(const Duration(milliseconds: 10));

        expect(probe.ipCalls.length, 2);
        expect(probe.ipCalls[0].request.timeoutMs, 2500);
        expect(probe.ipCalls[1].request.timeoutMs, 5000);
        expect(bloc.state.ipCheck.badgeState, ProbeBadgeState.success);
        expect(bloc.state.ipCheck.ipv4, '203.0.113.5');
        expect(bloc.state.ipCheck.ipv4Probed, isTrue);
        expect(bloc.state.ipCheck.ipv6Probed, isFalse);
      },
    );

    test('cancels first run on overlapping request and on reset', () async {
      final probe = FakeNetworkProbe();
      final logs = makeLogs();
      addTearDown(logs.dispose);
      final first = Completer<IpCheckResult>();
      final second = Completer<IpCheckResult>();
      probe.enqueueIp(first.future);
      probe.enqueueIp(second.future);

      final bloc = NetworkProbeBloc(probe, logs, retryDelay: Duration.zero);
      addTearDown(bloc.close);

      bloc.add(const NetworkProbeIpCheckRequested(ipRequest));
      await Future<void>.delayed(Duration.zero);
      expect(probe.ipCalls[0].cancelled, isFalse);

      bloc.add(const NetworkProbeIpCheckRequested(ipRequest));
      await Future<void>.delayed(Duration.zero);
      expect(probe.ipCalls[0].cancelled, isTrue);
      expect(probe.ipCalls[1].cancelled, isFalse);

      first.complete(
        IpCheckResult(ipv4: IpCheckFamilyResult.failure(error: 'stale')),
      );
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.ipCheck.badgeState, ProbeBadgeState.checking);

      bloc.add(const NetworkProbeIpCheckReset());
      await Future<void>.delayed(Duration.zero);
      expect(probe.ipCalls[1].cancelled, isTrue);
      expect(bloc.state.ipCheck, const IpProbeState());
    });

    test('resetAll cancels both active probes independently', () async {
      final probe = FakeNetworkProbe();
      final logs = makeLogs();
      addTearDown(logs.dispose);
      probe.enqueuePing(Completer<ConnectivityPingResult>().future);
      probe.enqueueIp(Completer<IpCheckResult>().future);

      final bloc = NetworkProbeBloc(probe, logs);
      addTearDown(bloc.close);

      bloc.add(const NetworkProbeConnectivityRequested(pingRequest));
      bloc.add(const NetworkProbeIpCheckRequested(ipRequest));
      await Future<void>.delayed(Duration.zero);

      bloc.add(const NetworkProbeAllReset());
      await Future<void>.delayed(Duration.zero);

      expect(probe.pingCalls.single.cancelled, isTrue);
      expect(probe.ipCalls.single.cancelled, isTrue);
      expect(bloc.state, const NetworkProbeState());
    });
  });
}
