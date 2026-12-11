import 'dart:async';

import 'package:bloc_test/bloc_test.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/features/home/domain/home_models.dart';
import 'package:tunnel_forge/features/home/presentation/bloc/tunnel_bloc.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_contract.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_failure.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_session_config.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

import 'support/fake_diagnostics_bridge.dart';
import 'support/fake_vpn_client.dart';

void main() {
  setUp(() {
    SharedPreferences.setMockInitialValues({});
  });

  DiagnosticsLogStore makeLogs() =>
      DiagnosticsLogStore(bridgeOverride: FakeDiagnosticsBridge());

  late DiagnosticsLogStore failureLogs;
  const authFailure = TunnelFailure(namespace: 'mschap', code: '691');
  blocTest<TunnelBloc, TunnelState>(
    'reports a structured failure once and logs its code and label',
    build: () {
      failureLogs = makeLogs();
      return TunnelBloc(FakeVpnClient(), failureLogs);
    },
    seed: () => const TunnelState(
      activeAttemptId: 'attempt-auth',
      awaitingTunnel: true,
    ),
    act: (bloc) {
      const event = TunnelHostStateReceived(
        TunnelHostUpdate(
          state: VpnTunnelState.failed,
          detail: 'PPP negotiation failed.',
          attemptId: 'attempt-auth',
          failure: authFailure,
        ),
      );
      bloc.add(event);
      bloc.add(event);
    },
    expect: () => [
      const TunnelState(),
      const TunnelState(
        message: HomeMessage(
          id: 1,
          text: 'PPP negotiation failed.',
          error: true,
          failure: authFailure,
        ),
      ),
    ],
    verify: (_) {
      expect(
        failureLogs.entries
            .where((entry) => entry.tag == 'TunnelFailure')
            .single
            .message,
        authFailure.summary,
      );
    },
  );

  blocTest<TunnelBloc, TunnelState>(
    'ignores stale failure from an older attempt while a newer tunnel is up',
    build: () => TunnelBloc(FakeVpnClient(), makeLogs()),
    seed: () =>
        const TunnelState(tunnelUp: true, activeAttemptId: 'attempt-new'),
    act: (bloc) {
      bloc.add(
        const TunnelHostStateReceived(
          TunnelHostUpdate(
            state: VpnTunnelState.failed,
            detail: 'L2TP handshake failed.',
            attemptId: 'attempt-old',
          ),
        ),
      );
    },
    expect: () => const <TunnelState>[],
  );

  blocTest<TunnelBloc, TunnelState>(
    'current failure clears active attempt and disconnects the tunnel',
    build: () => TunnelBloc(FakeVpnClient(), makeLogs()),
    seed: () =>
        const TunnelState(tunnelUp: true, activeAttemptId: 'attempt-current'),
    act: (bloc) {
      bloc.add(
        const TunnelHostStateReceived(
          TunnelHostUpdate(
            state: VpnTunnelState.failed,
            detail: 'L2TP handshake failed.',
            attemptId: 'attempt-current',
          ),
        ),
      );
    },
    expect: () => [
      const TunnelState(tunnelUp: false, activeAttemptId: null),
      const TunnelState(
        tunnelUp: false,
        activeAttemptId: null,
        message: HomeMessage(
          id: 1,
          text: 'L2TP handshake failed.',
          error: true,
          failure: TunnelFailure(
            namespace: 'app',
            code: 'UNKNOWN',
            detail: 'L2TP handshake failed.',
          ),
        ),
      ),
    ],
  );

  blocTest<TunnelBloc, TunnelState>(
    'shutdown-induced proxy failure during stop is treated as stopped',
    build: () => TunnelBloc(FakeVpnClient(), makeLogs()),
    seed: () => const TunnelState(
      tunnelUp: true,
      stopRequested: true,
      connectionMode: ConnectionMode.proxyOnly,
      activeAttemptId: 'attempt-current',
    ),
    act: (bloc) {
      bloc.add(
        const TunnelHostStateReceived(
          TunnelHostUpdate(
            state: VpnTunnelState.failed,
            detail: 'Local proxy connection was lost.',
            attemptId: 'attempt-current',
          ),
        ),
      );
    },
    expect: () => const [TunnelState(connectionMode: ConnectionMode.proxyOnly)],
  );

  blocTest<TunnelBloc, TunnelState>(
    'connect request is ignored while disconnect is pending',
    build: () {
      return TunnelBloc(_vpnClient, makeLogs());
    },
    setUp: () {
      _vpnClient = FakeVpnClient();
    },
    seed: () => const TunnelState(stopRequested: true),
    act: (bloc) {
      bloc.add(TunnelConnectRequested(_connectRequest()));
    },
    expect: () => const <TunnelState>[],
    verify: (_) {
      expect(_vpnClient.connectCalls, isEmpty);
    },
  );

  blocTest<TunnelBloc, TunnelState>(
    'startup bootstraps connected vpn runtime state',
    build: () => TunnelBloc(
      FakeVpnClient(
        runtimeState: const TunnelRuntimeState(
          state: VpnTunnelState.connected,
          detail: 'VPN connected',
          connectionMode: ConnectionMode.vpnTunnel,
          attemptId: 'attempt-vpn',
        ),
      ),
      makeLogs(),
    ),
    act: (bloc) => bloc.add(const TunnelStarted()),
    expect: () => const [
      TunnelState(
        tunnelUp: true,
        connectionMode: ConnectionMode.vpnTunnel,
        activeAttemptId: 'attempt-vpn',
      ),
    ],
  );

  blocTest<TunnelBloc, TunnelState>(
    'startup bootstraps connected proxy runtime state with exposure',
    build: () => TunnelBloc(
      FakeVpnClient(
        runtimeState: const TunnelRuntimeState(
          state: VpnTunnelState.connected,
          detail: 'Local proxy listeners are active.',
          connectionMode: ConnectionMode.proxyOnly,
          attemptId: 'attempt-proxy',
          proxyExposure: ProxyExposure(
            active: true,
            bindAddress: '0.0.0.0',
            displayAddress: '192.168.1.20',
            httpPort: 18080,
            socksPort: 11080,
            lanRequested: true,
            lanActive: true,
          ),
        ),
      ),
      makeLogs(),
    ),
    act: (bloc) => bloc.add(const TunnelStarted()),
    expect: () => const [
      TunnelState(
        tunnelUp: true,
        connectionMode: ConnectionMode.proxyOnly,
        activeAttemptId: 'attempt-proxy',
        proxyExposure: ProxyExposure(
          active: true,
          bindAddress: '0.0.0.0',
          displayAddress: '192.168.1.20',
          httpPort: 18080,
          socksPort: 11080,
          lanRequested: true,
          lanActive: true,
        ),
      ),
    ],
  );

  blocTest<TunnelBloc, TunnelState>(
    'connect request is ignored when runtime bootstrap has tunnel up',
    build: () {
      _vpnClient = FakeVpnClient(
        runtimeState: const TunnelRuntimeState(
          state: VpnTunnelState.connected,
          detail: 'Local proxy listeners are active.',
          connectionMode: ConnectionMode.proxyOnly,
          attemptId: 'attempt-proxy',
        ),
      );
      return TunnelBloc(_vpnClient, makeLogs());
    },
    act: (bloc) async {
      bloc.add(const TunnelStarted());
      await Future<void>.delayed(Duration.zero);
      bloc.add(TunnelConnectRequested(_connectRequest()));
    },
    expect: () => const [
      TunnelState(
        tunnelUp: true,
        connectionMode: ConnectionMode.proxyOnly,
        activeAttemptId: 'attempt-proxy',
      ),
    ],
    verify: (_) {
      expect(_vpnClient.connectCalls, isEmpty);
    },
  );

  blocTest<TunnelBloc, TunnelState>(
    'connect request waits for pending runtime bootstrap before guard',
    build: () {
      _runtimeCompleter = Completer<TunnelRuntimeState>();
      _vpnClient = FakeVpnClient()
        ..onGetRuntimeState = () => _runtimeCompleter.future;
      return TunnelBloc(_vpnClient, makeLogs());
    },
    act: (bloc) async {
      bloc.add(const TunnelStarted());
      await Future<void>.delayed(Duration.zero);
      bloc.add(TunnelConnectRequested(_connectRequest()));
      await Future<void>.delayed(Duration.zero);
      expect(_vpnClient.connectCalls, isEmpty);
      _runtimeCompleter.complete(
        const TunnelRuntimeState(
          state: VpnTunnelState.connected,
          detail: 'Local proxy listeners are active.',
          connectionMode: ConnectionMode.proxyOnly,
          attemptId: 'attempt-proxy',
        ),
      );
    },
    expect: () => const [
      TunnelState(
        tunnelUp: true,
        connectionMode: ConnectionMode.proxyOnly,
        activeAttemptId: 'attempt-proxy',
      ),
    ],
    verify: (_) {
      expect(_vpnClient.connectCalls, isEmpty);
    },
  );

  blocTest<TunnelBloc, TunnelState>(
    'untagged terminal event is ignored while an attempt is active',
    build: () => TunnelBloc(FakeVpnClient(), makeLogs()),
    seed: () => const TunnelState(
      tunnelUp: true,
      stopRequested: true,
      connectionMode: ConnectionMode.proxyOnly,
      activeAttemptId: 'attempt-current',
    ),
    act: (bloc) {
      bloc.add(
        const TunnelHostStateReceived(
          TunnelHostUpdate(
            state: VpnTunnelState.stopped,
            detail: 'Stopped by app',
            attemptId: '',
          ),
        ),
      );
    },
    expect: () => const <TunnelState>[],
  );

  blocTest<TunnelBloc, TunnelState>(
    'await timeout stays non-terminal while Android is still connecting',
    build: () => TunnelBloc(FakeVpnClient(), makeLogs()),
    seed: () => const TunnelState(
      awaitingTunnel: true,
      activeAttemptId: 'attempt-current',
      connectionMode: ConnectionMode.proxyOnly,
    ),
    act: (bloc) {
      bloc.add(const TunnelAwaitTimedOut('attempt-current'));
    },
    expect: () => const <TunnelState>[],
    verify: (bloc) {
      expect(bloc.state.awaitingTunnel, isTrue);
      expect(bloc.state.activeAttemptId, 'attempt-current');
      expect(bloc.state.message, isNull);
      expect(bloc.state.timedOutThisAttempt, isFalse);
    },
  );

  blocTest<TunnelBloc, TunnelState>(
    'disconnect timeout clears stop-pending state when runtime is idle',
    build: () => TunnelBloc(
      FakeVpnClient(runtimeState: const TunnelRuntimeState.idle()),
      makeLogs(),
    ),
    seed: () => const TunnelState(
      tunnelUp: true,
      stopRequested: true,
      activeAttemptId: 'attempt-current',
    ),
    act: (bloc) {
      bloc.add(const TunnelDisconnectTimedOut('attempt-current'));
    },
    expect: () => const [TunnelState()],
  );

  blocTest<TunnelBloc, TunnelState>(
    'disconnect timeout keeps waiting when runtime is still active',
    build: () => TunnelBloc(
      FakeVpnClient(
        runtimeState: const TunnelRuntimeState(
          state: VpnTunnelState.connected,
          detail: 'Still active',
          connectionMode: ConnectionMode.proxyOnly,
          attemptId: 'attempt-current',
        ),
      ),
      makeLogs(),
    ),
    seed: () => const TunnelState(
      tunnelUp: true,
      stopRequested: true,
      connectionMode: ConnectionMode.proxyOnly,
      activeAttemptId: 'attempt-current',
    ),
    act: (bloc) {
      bloc.add(const TunnelDisconnectTimedOut('attempt-current'));
    },
    expect: () => const <TunnelState>[],
  );

  blocTest<TunnelBloc, TunnelState>(
    'proxy connected event surfaces changed port notice',
    build: () => TunnelBloc(FakeVpnClient(), makeLogs()),
    seed: () => const TunnelState(
      awaitingTunnel: true,
      connectionMode: ConnectionMode.proxyOnly,
      activeAttemptId: 'attempt-current',
    ),
    act: (bloc) {
      bloc.add(
        const TunnelHostStateReceived(
          TunnelHostUpdate(
            state: VpnTunnelState.connected,
            detail:
                'Proxy ports changed: HTTP 127.0.0.1:8081, SOCKS5 127.0.0.1:1081',
            attemptId: 'attempt-current',
          ),
        ),
      );
    },
    expect: () => const [
      TunnelState(
        tunnelUp: true,
        connectionMode: ConnectionMode.proxyOnly,
        activeAttemptId: 'attempt-current',
      ),
      TunnelState(
        tunnelUp: true,
        connectionMode: ConnectionMode.proxyOnly,
        activeAttemptId: 'attempt-current',
        message: HomeMessage(
          id: 1,
          text:
              'Proxy ports changed: HTTP 127.0.0.1:8081, SOCKS5 127.0.0.1:1081',
        ),
      ),
    ],
  );

  blocTest<TunnelBloc, TunnelState>(
    'vpn connected event does not surface proxy changed port notice',
    build: () => TunnelBloc(FakeVpnClient(), makeLogs()),
    seed: () => const TunnelState(
      awaitingTunnel: true,
      connectionMode: ConnectionMode.vpnTunnel,
      activeAttemptId: 'attempt-current',
    ),
    act: (bloc) {
      bloc.add(
        const TunnelHostStateReceived(
          TunnelHostUpdate(
            state: VpnTunnelState.connected,
            detail:
                'Proxy ports changed: HTTP 127.0.0.1:8081, SOCKS5 127.0.0.1:1081',
            attemptId: 'attempt-current',
          ),
        ),
      );
    },
    expect: () => const [
      TunnelState(
        tunnelUp: true,
        connectionMode: ConnectionMode.vpnTunnel,
        activeAttemptId: 'attempt-current',
      ),
      TunnelState(
        tunnelUp: true,
        connectionMode: ConnectionMode.vpnTunnel,
        activeAttemptId: 'attempt-current',
        message: HomeMessage(id: 1, text: 'VPN connected'),
      ),
    ],
  );

  blocTest<TunnelBloc, TunnelState>(
    'reports failed lastTerminal from idle getRuntimeState on startup',
    build: () {
      const failure = TunnelFailure(namespace: 'mschap', code: '691');
      final logs = makeLogs();
      return TunnelBloc(
        FakeVpnClient(
          runtimeState: const TunnelRuntimeState(
            state: VpnTunnelState.stopped,
            detail: 'Idle',
            connectionMode: ConnectionMode.vpnTunnel,
            lastTerminal: TunnelHostUpdate(
              state: VpnTunnelState.failed,
              detail: 'PPP negotiation failed.',
              attemptId: 'attempt-bg',
              failure: failure,
            ),
          ),
        ),
        logs,
      );
    },
    act: (bloc) => bloc.add(const TunnelStarted()),
    expect: () => const [
      TunnelState(
        message: HomeMessage(
          id: 1,
          text: 'PPP negotiation failed.',
          error: true,
          failure: TunnelFailure(namespace: 'mschap', code: '691'),
        ),
      ),
    ],
  );

  blocTest<TunnelBloc, TunnelState>(
    'reports revoked android lastTerminal on startup so return to app shows error',
    build: () {
      const failure = TunnelFailure(namespace: 'android', code: '1');
      final logs = makeLogs();
      return TunnelBloc(
        FakeVpnClient(
          runtimeState: const TunnelRuntimeState(
            state: VpnTunnelState.stopped,
            detail: 'Idle',
            connectionMode: ConnectionMode.vpnTunnel,
            lastTerminal: TunnelHostUpdate(
              state: VpnTunnelState.failed,
              detail: 'Disconnected: VPN revoked by Android',
              attemptId: 'attempt-revoked',
              failure: failure,
            ),
          ),
        ),
        logs,
      );
    },
    act: (bloc) => bloc.add(const TunnelStarted()),
    expect: () => const [
      TunnelState(
        message: HomeMessage(
          id: 1,
          text: 'Disconnected: VPN revoked by Android',
          error: true,
          failure: TunnelFailure(namespace: 'android', code: '1'),
        ),
      ),
    ],
  );

  blocTest<TunnelBloc, TunnelState>(
    'reports live android system-kill failure while connected',
    build: () => TunnelBloc(FakeVpnClient(), makeLogs()),
    seed: () => const TunnelState(
      tunnelUp: true,
      activeAttemptId: 'attempt-kill',
      connectionMode: ConnectionMode.proxyOnly,
    ),
    act: (bloc) {
      bloc.add(
        const TunnelHostStateReceived(
          TunnelHostUpdate(
            state: VpnTunnelState.failed,
            detail: 'Disconnected: stopped by Android system',
            attemptId: 'attempt-kill',
            failure: TunnelFailure(namespace: 'android', code: '2'),
          ),
        ),
      );
    },
    expect: () => const [
      TunnelState(
        tunnelUp: false,
        awaitingTunnel: false,
        recoveryPhase: TunnelRecoveryPhase.none,
        stopRequested: false,
        timedOutThisAttempt: false,
        connectionMode: ConnectionMode.proxyOnly,
        activeAttemptId: null,
      ),
      TunnelState(
        tunnelUp: false,
        awaitingTunnel: false,
        recoveryPhase: TunnelRecoveryPhase.none,
        stopRequested: false,
        timedOutThisAttempt: false,
        connectionMode: ConnectionMode.proxyOnly,
        activeAttemptId: null,
        message: HomeMessage(
          id: 1,
          text: 'Disconnected: stopped by Android system',
          error: true,
          failure: TunnelFailure(namespace: 'android', code: '2'),
        ),
      ),
    ],
  );

  blocTest<TunnelBloc, TunnelState>(
    'logs stopped lastTerminal without error toast on startup',
    build: () {
      final logs = makeLogs();
      return TunnelBloc(
        FakeVpnClient(
          runtimeState: const TunnelRuntimeState(
            state: VpnTunnelState.stopped,
            detail: 'Idle',
            connectionMode: ConnectionMode.vpnTunnel,
            lastTerminal: TunnelHostUpdate(
              state: VpnTunnelState.stopped,
              detail: 'Disconnected cleanly.',
              attemptId: 'attempt-bg-stop',
            ),
          ),
        ),
        logs,
      );
    },
    act: (bloc) => bloc.add(const TunnelStarted()),
    expect: () => const <TunnelState>[],
  );

  blocTest<TunnelBloc, TunnelState>(
    'transitions connected through waitingForNetwork and reconnecting back to connected',
    build: () => TunnelBloc(FakeVpnClient(), makeLogs()),
    seed: () =>
        const TunnelState(tunnelUp: true, activeAttemptId: 'attempt-recover'),
    act: (bloc) {
      bloc.add(
        const TunnelHostStateReceived(
          TunnelHostUpdate(
            state: VpnTunnelState.waitingForNetwork,
            detail: 'Waiting for network (blocking internet)',
            attemptId: 'attempt-recover',
          ),
        ),
      );
      bloc.add(
        const TunnelHostStateReceived(
          TunnelHostUpdate(
            state: VpnTunnelState.reconnecting,
            detail: 'Reconnecting...',
            attemptId: 'attempt-recover',
          ),
        ),
      );
      bloc.add(
        const TunnelHostStateReceived(
          TunnelHostUpdate(
            state: VpnTunnelState.connected,
            detail: 'TUN ready',
            attemptId: 'attempt-recover',
          ),
        ),
      );
    },
    expect: () => [
      const TunnelState(
        tunnelUp: false,
        awaitingTunnel: true,
        recoveryPhase: TunnelRecoveryPhase.waitingForNetwork,
        activeAttemptId: 'attempt-recover',
      ),
      const TunnelState(
        tunnelUp: false,
        awaitingTunnel: true,
        recoveryPhase: TunnelRecoveryPhase.reconnecting,
        activeAttemptId: 'attempt-recover',
      ),
      const TunnelState(
        tunnelUp: true,
        awaitingTunnel: false,
        recoveryPhase: TunnelRecoveryPhase.none,
        activeAttemptId: 'attempt-recover',
      ),
      const TunnelState(
        tunnelUp: true,
        awaitingTunnel: false,
        recoveryPhase: TunnelRecoveryPhase.none,
        activeAttemptId: 'attempt-recover',
        message: HomeMessage(id: 1, text: 'VPN connected'),
      ),
    ],
  );

  blocTest<TunnelBloc, TunnelState>(
    'syncs waitingForNetwork and clears stale active state when runtime reports stopped',
    build: () {
      _vpnClient = FakeVpnClient(
        runtimeState: const TunnelRuntimeState(
          state: VpnTunnelState.waitingForNetwork,
          detail: 'Waiting for network (blocking internet)',
          attemptId: 'attempt-bg-wait',
          connectionMode: ConnectionMode.vpnTunnel,
        ),
      );
      return TunnelBloc(_vpnClient, makeLogs());
    },
    act: (bloc) async {
      bloc.add(const TunnelRuntimeSyncRequested());
      await Future<void>.delayed(Duration.zero);
      _vpnClient.runtimeState = const TunnelRuntimeState.idle();
      bloc.add(const TunnelRuntimeSyncRequested());
    },
    expect: () => [
      const TunnelState(
        tunnelUp: false,
        awaitingTunnel: true,
        recoveryPhase: TunnelRecoveryPhase.waitingForNetwork,
        activeAttemptId: 'attempt-bg-wait',
        connectionMode: ConnectionMode.vpnTunnel,
      ),
      const TunnelState(
        tunnelUp: false,
        awaitingTunnel: false,
        recoveryPhase: TunnelRecoveryPhase.none,
        activeAttemptId: null,
        connectionMode: ConnectionMode.vpnTunnel,
      ),
    ],
  );

  blocTest<TunnelBloc, TunnelState>(
    'emits failure popup message when connected tunnel is closed by server',
    build: () => TunnelBloc(FakeVpnClient(), makeLogs()),
    seed: () => const TunnelState(
      tunnelUp: true,
      connectionMode: ConnectionMode.vpnTunnel,
      activeAttemptId: 'attempt-server-close',
    ),
    act: (bloc) {
      bloc.add(
        const TunnelHostStateReceived(
          TunnelHostUpdate(
            state: VpnTunnelState.failed,
            detail: 'VPN server closed the connection.',
            attemptId: 'attempt-server-close',
            failure: TunnelFailure(
              namespace: 'l2tp-cdn',
              code: '1',
              detail: 'VPN server closed the connection.',
            ),
          ),
        ),
      );
    },
    expect: () => const [
      TunnelState(
        tunnelUp: false,
        awaitingTunnel: false,
        recoveryPhase: TunnelRecoveryPhase.none,
        connectionMode: ConnectionMode.vpnTunnel,
        activeAttemptId: null,
      ),
      TunnelState(
        tunnelUp: false,
        awaitingTunnel: false,
        recoveryPhase: TunnelRecoveryPhase.none,
        connectionMode: ConnectionMode.vpnTunnel,
        activeAttemptId: null,
        message: HomeMessage(
          id: 1,
          text: 'VPN server closed the connection.',
          error: true,
          failure: TunnelFailure(
            namespace: 'l2tp-cdn',
            code: '1',
            detail: 'VPN server closed the connection.',
          ),
        ),
      ),
    ],
  );

  test(
    'TunnelReconnectRequested replaces an active tunnel with a new attemptId',
    () async {
      final client = FakeVpnClient();
      final bloc = TunnelBloc(client, makeLogs());
      addTearDown(() async {
        await bloc.close();
        client.dispose();
      });

      bloc.add(TunnelConnectRequested(_connectRequest()));
      await Future<void>.delayed(Duration.zero);
      final firstAttempt = bloc.state.activeAttemptId;
      expect(firstAttempt, isNotNull);

      bloc.add(
        TunnelHostStateReceived(
          TunnelHostUpdate(
            state: VpnTunnelState.connected,
            detail: 'Connected',
            attemptId: firstAttempt!,
          ),
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.tunnelUp, isTrue);

      bloc.add(
        const TunnelReconnectRequested(
          TunnelSessionConfig(
            profileId: 'p2',
            profileName: 'Second',
            server: 'vpn2.example',
            user: 'u2',
            dnsAutomatic: true,
            dnsServers: [],
            mtu: Profile.defaultVpnMtu,
            secrets: ProfileSecrets(password: 'pw2', psk: 'psk2'),
            runtime: TunnelRuntimeSettings(
              connectionMode: ConnectionMode.vpnTunnel,
              splitTunnelSettings: SplitTunnelSettings(),
              proxySettings: ProxySettings(),
            ),
          ),
        ),
      );
      await Future<void>.delayed(Duration.zero);

      expect(client.connectCalls, hasLength(2));
      expect(bloc.state.tunnelUp, isFalse);
      expect(bloc.state.awaitingTunnel, isTrue);
      expect(bloc.state.activeAttemptId, isNotNull);
      expect(bloc.state.activeAttemptId, isNot(equals(firstAttempt)));

      // Late stopped from old attempt must be ignored.
      bloc.add(
        TunnelHostStateReceived(
          TunnelHostUpdate(
            state: VpnTunnelState.stopped,
            detail: 'Restarted by app',
            attemptId: firstAttempt,
          ),
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.awaitingTunnel, isTrue);
    },
  );

  test('Quick Settings attempt while idle triggers runtime sync', () async {
    final client = FakeVpnClient(runtimeState: const TunnelRuntimeState.idle());
    final bloc = TunnelBloc(client, makeLogs());
    addTearDown(() async {
      await bloc.close();
      client.dispose();
    });

    bloc.add(const TunnelStarted());
    await Future<void>.delayed(Duration.zero);
    expect(bloc.state.tunnelUp, isFalse);

    client.runtimeState = const TunnelRuntimeState(
      state: VpnTunnelState.connected,
      detail: 'Connected',
      connectionMode: ConnectionMode.vpnTunnel,
      attemptId: 'qs-123',
    );
    bloc.add(
      const TunnelHostStateReceived(
        TunnelHostUpdate(
          state: VpnTunnelState.connected,
          detail: 'Connected',
          attemptId: 'qs-123',
        ),
      ),
    );
    await Future<void>.delayed(Duration.zero);

    expect(bloc.state.tunnelUp, isTrue);
    expect(bloc.state.activeAttemptId, 'qs-123');
  });

  test(
    'runtime sync while prepareVpn is pending preserves activeAttemptId and connected transition',
    () async {
      final prepCompleter = Completer<bool>();
      final client = FakeVpnClient()..onPrepareVpn = () => prepCompleter.future;
      final bloc = TunnelBloc(client, makeLogs());
      addTearDown(() async {
        await bloc.close();
        client.dispose();
      });

      bloc.add(const TunnelStarted());
      await Future<void>.delayed(Duration.zero);

      bloc.add(TunnelConnectRequested(_connectRequest()));
      await Future<void>.delayed(Duration.zero);
      final attemptId = bloc.state.activeAttemptId;
      expect(attemptId, isNotNull);
      expect(bloc.state.busy, isTrue);

      // Simulate Activity resume from Android VPN consent dialog while prepareVpn is pending.
      bloc.add(const TunnelRuntimeSyncRequested());
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.activeAttemptId, attemptId);

      prepCompleter.complete(true);
      await Future<void>.delayed(Duration.zero);

      client.emitTunnelState(
        TunnelHostUpdate(
          state: VpnTunnelState.connected,
          detail: 'Connected',
          attemptId: attemptId!,
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.tunnelUp, isTrue);
    },
  );

  test(
    'fast native connected event during connect() is not overwritten when connect returns',
    () async {
      final connectCompleter = Completer<void>();
      final client = FakeVpnClient()
        ..onConnect = (_, _) => connectCompleter.future;
      final bloc = TunnelBloc(client, makeLogs());
      addTearDown(() async {
        await bloc.close();
        client.dispose();
      });

      bloc.add(const TunnelStarted());
      await Future<void>.delayed(Duration.zero);

      bloc.add(TunnelConnectRequested(_connectRequest()));
      await Future<void>.delayed(Duration.zero);
      final attemptId = client.connectCalls.single.attemptId;
      expect(attemptId, isNotNull);

      client.emitTunnelState(
        TunnelHostUpdate(
          state: VpnTunnelState.connected,
          detail: 'Connected fast',
          attemptId: attemptId!,
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.tunnelUp, isTrue);

      connectCompleter.complete();
      await Future<void>.delayed(Duration.zero);
      expect(bloc.state.tunnelUp, isTrue);
      expect(bloc.state.awaitingTunnel, isFalse);
      expect(bloc.state.busy, isFalse);
    },
  );

  blocTest<TunnelBloc, TunnelState>(
    'inclusive split tunneling with no apps emits error toast without TunnelFailure',
    build: () => TunnelBloc(FakeVpnClient(), makeLogs()),
    act: (bloc) {
      bloc.add(
        const TunnelConnectRequested(
          TunnelSessionConfig(
            profileId: null,
            profileName: null,
            server: 'vpn.example',
            user: '',
            dnsAutomatic: true,
            dnsServers: [],
            mtu: Profile.defaultVpnMtu,
            runtime: TunnelRuntimeSettings(
              connectionMode: ConnectionMode.vpnTunnel,
              splitTunnelSettings: SplitTunnelSettings(
                enabled: true,
                mode: SplitTunnelMode.inclusive,
              ),
              proxySettings: ProxySettings(),
            ),
          ),
        ),
      );
    },
    expect: () => [
      TunnelState(
        message: HomeMessage(
          id: 1,
          text: AppL10n.current.selectAppsForInclusiveSplitTunnel,
          error: true,
        ),
      ),
    ],
  );

  for (final caseEntry in const [
    (
      label: 'empty username and password without LAN',
      settings: ProxySettings(allowLanConnections: false, authEnabled: true),
    ),
    (
      label: 'whitespace-only username without LAN',
      settings: ProxySettings(
        allowLanConnections: false,
        authEnabled: true,
        authUsername: '   ',
        authPassword: 'secret',
      ),
    ),
    (
      label: 'empty password with LAN',
      settings: ProxySettings(
        allowLanConnections: true,
        authEnabled: true,
        authUsername: 'alice',
      ),
    ),
  ]) {
    blocTest<TunnelBloc, TunnelState>(
      'proxy auth enabled with ${caseEntry.label} emits error toast without connecting',
      build: () {
        _vpnClient = FakeVpnClient();
        return TunnelBloc(_vpnClient, makeLogs());
      },
      act: (bloc) {
        bloc.add(
          TunnelConnectRequested(
            TunnelSessionConfig(
              profileId: 'p1',
              profileName: 'Office',
              server: 'vpn.example',
              user: '',
              dnsAutomatic: true,
              dnsServers: const [],
              mtu: Profile.defaultVpnMtu,
              runtime: TunnelRuntimeSettings(
                connectionMode: ConnectionMode.proxyOnly,
                splitTunnelSettings: const SplitTunnelSettings(),
                proxySettings: caseEntry.settings,
              ),
            ),
          ),
        );
      },
      expect: () => [
        TunnelState(
          message: HomeMessage(
            id: 1,
            text: AppL10n.current.proxyAuthCredentialsRequired,
            error: true,
          ),
        ),
      ],
      verify: (_) {
        expect(_vpnClient.connectCalls, isEmpty);
      },
    );
  }

  blocTest<TunnelBloc, TunnelState>(
    'proxy auth enabled without LAN connects when credentials are complete',
    build: () {
      _vpnClient = FakeVpnClient();
      return TunnelBloc(_vpnClient, makeLogs());
    },
    act: (bloc) async {
      bloc.add(
        const TunnelConnectRequested(
          TunnelSessionConfig(
            profileId: 'p1',
            profileName: 'Office',
            server: 'vpn.example',
            user: '',
            dnsAutomatic: true,
            dnsServers: [],
            mtu: Profile.defaultVpnMtu,
            runtime: TunnelRuntimeSettings(
              connectionMode: ConnectionMode.proxyOnly,
              splitTunnelSettings: SplitTunnelSettings(),
              proxySettings: ProxySettings(
                allowLanConnections: false,
                authEnabled: true,
                authUsername: 'alice',
                authPassword: 'secret',
              ),
            ),
          ),
        ),
      );
    },
    verify: (bloc) {
      expect(_vpnClient.connectCalls, hasLength(1));
      final req = _vpnClient.connectCalls.single.config;
      expect(req.proxySettings.allowLanConnections, isFalse);
      expect(req.proxySettings.authEnabled, isTrue);
      expect(req.proxySettings.authUsername, 'alice');
      expect(req.proxySettings.authPassword, 'secret');
    },
  );

  test(
    'blocks connect when PSK or certificate credentials are missing and forwards valid cert config',
    () async {
      final client = FakeVpnClient();
      final logs = makeLogs();
      final bloc = TunnelBloc(client, logs);
      addTearDown(() async {
        await bloc.close();
        client.dispose();
        await logs.dispose();
      });

      bloc.add(
        const TunnelConnectRequested(
          TunnelSessionConfig(
            profileId: 'p-psk',
            profileName: 'Missing PSK',
            server: 'vpn.example',
            user: 'alice',
            ipsecAuth: IpsecAuthMethod.psk,
            dnsAutomatic: true,
            dnsServers: [],
            secrets: ProfileSecrets(password: 'pw', psk: ''),
            runtime: TunnelRuntimeSettings(
              connectionMode: ConnectionMode.vpnTunnel,
              splitTunnelSettings: SplitTunnelSettings(),
              proxySettings: ProxySettings(),
            ),
          ),
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(client.connectCalls, isEmpty);
      expect(
        bloc.state.message?.text,
        AppL10n.current.connectBlockedMissingPsk,
      );

      bloc.add(
        const TunnelConnectRequested(
          TunnelSessionConfig(
            profileId: 'p-cert-missing',
            profileName: 'Missing Cert',
            server: 'vpn.example',
            user: 'alice',
            ipsecAuth: IpsecAuthMethod.certificate,
            dnsAutomatic: true,
            dnsServers: [],
            secrets: ProfileSecrets(password: 'pw', psk: ''),
            runtime: TunnelRuntimeSettings(
              connectionMode: ConnectionMode.vpnTunnel,
              splitTunnelSettings: SplitTunnelSettings(),
              proxySettings: ProxySettings(),
            ),
          ),
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(client.connectCalls, isEmpty);
      expect(
        bloc.state.message?.text,
        AppL10n.current.connectBlockedMissingCert,
      );

      bloc.add(
        const TunnelConnectRequested(
          TunnelSessionConfig(
            profileId: 'p-cert-ok',
            profileName: 'Cert OK',
            server: 'vpn.example',
            user: 'alice',
            ipsecAuth: IpsecAuthMethod.certificate,
            verifyServerCert: false,
            dnsAutomatic: true,
            dnsServers: [],
            secrets: ProfileSecrets(
              password: 'pw',
              psk: 'ignored-psk',
              clientCert:
                  '-----BEGIN CERTIFICATE-----\nC\n-----END CERTIFICATE-----',
              clientKey:
                  '-----BEGIN PRIVATE KEY-----\nK\n-----END PRIVATE KEY-----',
              caCert:
                  '-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----',
            ),
            runtime: TunnelRuntimeSettings(
              connectionMode: ConnectionMode.vpnTunnel,
              splitTunnelSettings: SplitTunnelSettings(),
              proxySettings: ProxySettings(),
            ),
          ),
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(client.connectCalls, hasLength(1));
      final req = client.connectCalls.single.config;
      expect(req.effectiveIpsecAuth, IpsecAuthMethod.certificate);
      expect(req.verifyServerCert, isFalse);
      expect(req.toPlatformPayload()[VpnContract.argPsk], isEmpty);
      expect(req.clientCert, contains('BEGIN CERTIFICATE'));
      expect(req.clientKey, contains('BEGIN PRIVATE KEY'));
      expect(req.caCert, contains('CA'));
    },
  );
}

late FakeVpnClient _vpnClient;
late Completer<TunnelRuntimeState> _runtimeCompleter;

TunnelSessionConfig _connectRequest() {
  return const TunnelSessionConfig(
    profileId: null,
    profileName: null,
    server: 'vpn.example',
    user: '',
    dnsAutomatic: true,
    dnsServers: [],
    mtu: Profile.defaultVpnMtu,
    runtime: TunnelRuntimeSettings(
      connectionMode: ConnectionMode.vpnTunnel,
      splitTunnelSettings: SplitTunnelSettings(),
      proxySettings: ProxySettings(),
    ),
  );
}
