import 'dart:async';

import 'package:bloc/bloc.dart';
import 'package:equatable/equatable.dart';

import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/network/dual_stack_http_probe.dart';
import 'package:tunnel_forge/core/storage/app_settings_models.dart';
import 'package:tunnel_forge/features/home/domain/log_redaction.dart';
import 'package:tunnel_forge/l10n/generated/app_localizations_en.dart';

enum ProbeBadgeState { idle, checking, success, failure }

sealed class NetworkProbeEvent extends Equatable {
  const NetworkProbeEvent();

  @override
  List<Object?> get props => const [];
}

final class NetworkProbeConnectivityRequested extends NetworkProbeEvent {
  const NetworkProbeConnectivityRequested(
    this.request, {
    this.retryOnTransientFailure = false,
  });

  final NetworkProbeRequest request;
  final bool retryOnTransientFailure;

  @override
  List<Object?> get props => [request, retryOnTransientFailure];
}

final class NetworkProbeConnectivityReset extends NetworkProbeEvent {
  const NetworkProbeConnectivityReset();
}

final class NetworkProbeIpCheckRequested extends NetworkProbeEvent {
  const NetworkProbeIpCheckRequested(
    this.request, {
    this.retryOnTransientFailure = false,
  });

  final NetworkProbeRequest request;
  final bool retryOnTransientFailure;

  @override
  List<Object?> get props => [request, retryOnTransientFailure];
}

final class NetworkProbeIpCheckReset extends NetworkProbeEvent {
  const NetworkProbeIpCheckReset();
}

final class NetworkProbeAllReset extends NetworkProbeEvent {
  const NetworkProbeAllReset();
}

class ConnectivityProbeState extends Equatable {
  const ConnectivityProbeState({
    this.badgeState = ProbeBadgeState.idle,
    this.latencyMs,
    this.ipv4Reachable,
    this.ipv6Reachable,
    this.runId = 0,
  });

  final ProbeBadgeState badgeState;
  final int? latencyMs;
  final bool? ipv4Reachable;
  final bool? ipv6Reachable;
  final int runId;

  String? get stackSuffix {
    if (ipv4Reachable == true && ipv6Reachable == true) return 'v4+v6';
    if (ipv4Reachable == true) return 'v4';
    if (ipv6Reachable == true) return 'v6';
    return null;
  }

  String get badgeLabel {
    return switch (badgeState) {
      ProbeBadgeState.idle => 'Tap to check',
      ProbeBadgeState.checking => 'Checking...',
      ProbeBadgeState.success => () {
        final suffix = stackSuffix;
        return suffix == null
            ? '${latencyMs ?? 0} ms'
            : '${latencyMs ?? 0} ms · $suffix';
      }(),
      ProbeBadgeState.failure => 'Unreachable',
    };
  }

  ConnectivityProbeState copyWith({
    ProbeBadgeState? badgeState,
    int? latencyMs,
    bool? ipv4Reachable,
    bool? ipv6Reachable,
    int? runId,
    bool clearLatency = false,
    bool clearFamilyStatus = false,
  }) {
    return ConnectivityProbeState(
      badgeState: badgeState ?? this.badgeState,
      latencyMs: clearLatency ? null : (latencyMs ?? this.latencyMs),
      ipv4Reachable: clearFamilyStatus
          ? null
          : (ipv4Reachable ?? this.ipv4Reachable),
      ipv6Reachable: clearFamilyStatus
          ? null
          : (ipv6Reachable ?? this.ipv6Reachable),
      runId: runId ?? this.runId,
    );
  }

  @override
  List<Object?> get props => [
    badgeState,
    latencyMs,
    ipv4Reachable,
    ipv6Reachable,
    runId,
  ];
}

class IpProbeState extends Equatable {
  const IpProbeState({
    this.badgeState = ProbeBadgeState.idle,
    this.ipv4,
    this.ipv6,
    this.ipv4Probed = false,
    this.ipv6Probed = false,
    this.runId = 0,
  });

  final ProbeBadgeState badgeState;
  final String? ipv4;
  final String? ipv6;
  final bool ipv4Probed;
  final bool ipv6Probed;
  final int runId;

  IpProbeState copyWith({
    ProbeBadgeState? badgeState,
    String? ipv4,
    String? ipv6,
    bool? ipv4Probed,
    bool? ipv6Probed,
    int? runId,
    bool clearIps = false,
  }) {
    return IpProbeState(
      badgeState: badgeState ?? this.badgeState,
      ipv4: clearIps ? null : (ipv4 ?? this.ipv4),
      ipv6: clearIps ? null : (ipv6 ?? this.ipv6),
      ipv4Probed: clearIps ? false : (ipv4Probed ?? this.ipv4Probed),
      ipv6Probed: clearIps ? false : (ipv6Probed ?? this.ipv6Probed),
      runId: runId ?? this.runId,
    );
  }

  @override
  List<Object?> get props => [
    badgeState,
    ipv4,
    ipv6,
    ipv4Probed,
    ipv6Probed,
    runId,
  ];
}

class NetworkProbeState extends Equatable {
  const NetworkProbeState({
    this.connectivity = const ConnectivityProbeState(),
    this.ipCheck = const IpProbeState(),
  });

  final ConnectivityProbeState connectivity;
  final IpProbeState ipCheck;

  NetworkProbeState copyWith({
    ConnectivityProbeState? connectivity,
    IpProbeState? ipCheck,
  }) {
    return NetworkProbeState(
      connectivity: connectivity ?? this.connectivity,
      ipCheck: ipCheck ?? this.ipCheck,
    );
  }

  @override
  List<Object?> get props => [connectivity, ipCheck];
}

class _ProbeSlot {
  Completer<void>? activeCancel;
  int runId = 0;

  void cancel(void Function() onCancelled) {
    final cancel = activeCancel;
    activeCancel = null;
    if (cancel != null && !cancel.isCompleted) {
      cancel.complete();
      onCancelled();
    }
  }
}

/// Unified BLoC coordinating both connectivity reachability pings and external IP
/// lookups over one shared run-fencing, cancellation, and retry loop.
class NetworkProbeBloc extends Bloc<NetworkProbeEvent, NetworkProbeState> {
  NetworkProbeBloc(
    this._probe,
    this._logStore, {
    Duration retryDelay = defaultRetryDelay,
  }) : _retryDelay = retryDelay,
       super(const NetworkProbeState()) {
    on<NetworkProbeConnectivityRequested>(_onConnectivityRequested);
    on<NetworkProbeConnectivityReset>(_onConnectivityReset);
    on<NetworkProbeIpCheckRequested>(_onIpCheckRequested);
    on<NetworkProbeIpCheckReset>(_onIpCheckReset);
    on<NetworkProbeAllReset>(_onAllReset);
  }

  static const Duration defaultRetryDelay = Duration(milliseconds: 250);
  static const int _initialFastTimeoutMs = 2500;
  static const int _splitTimeoutThresholdMs = 3000;

  final NetworkProbe _probe;
  final DiagnosticsLogStore _logStore;
  final Duration _retryDelay;
  final _ProbeSlot _connectivitySlot = _ProbeSlot();
  final _ProbeSlot _ipCheckSlot = _ProbeSlot();

  void _onConnectivityReset(
    NetworkProbeConnectivityReset event,
    Emitter<NetworkProbeState> emit,
  ) {
    _connectivitySlot.runId++;
    _connectivitySlot.cancel(() {});
    emit(state.copyWith(connectivity: const ConnectivityProbeState()));
  }

  void _onIpCheckReset(
    NetworkProbeIpCheckReset event,
    Emitter<NetworkProbeState> emit,
  ) {
    _ipCheckSlot.runId++;
    _ipCheckSlot.cancel(() {});
    emit(state.copyWith(ipCheck: const IpProbeState()));
  }

  void _onAllReset(
    NetworkProbeAllReset event,
    Emitter<NetworkProbeState> emit,
  ) {
    _connectivitySlot.runId++;
    _connectivitySlot.cancel(() {});
    _ipCheckSlot.runId++;
    _ipCheckSlot.cancel(() {});
    emit(const NetworkProbeState());
  }

  NetworkProbeRequest _initialAttemptRequest(NetworkProbeRequest request) {
    final normalizedTimeoutMs = ProbeEndpointSettings.normalizeTimeoutMs(
      request.timeoutMs,
    );
    if (normalizedTimeoutMs >= _splitTimeoutThresholdMs) {
      return request.copyWith(timeoutMs: _initialFastTimeoutMs);
    }
    return request;
  }

  Future<T?> _runWithRetry<T>({
    required _ProbeSlot slot,
    required NetworkProbeRequest request,
    required bool retryOnTransientFailure,
    required String label,
    required String tag,
    required Future<T> Function(NetworkProbeRequest req, Future<void> cancel)
    execute,
    required bool Function(T result) isSuccess,
    required bool Function(T result) isTransientFailure,
    required String? Function(T result) failureReason,
    required void Function(int runId) onStart,
    required bool Function() isEmitDone,
  }) async {
    final runId = ++slot.runId;
    slot.cancel(() => _log(LogLevel.debug, '$label cancelled', tag: tag));
    final cancel = Completer<void>();
    slot.activeCancel = cancel;

    onStart(runId);
    _log(
      LogLevel.debug,
      '$label: ${request.url}'
      '${request.route == NetworkProbeRoute.direct ? ' via direct' : ' via proxy ${request.proxyHost}:${request.proxyPort}'}',
      tag: tag,
    );

    Future<T?> executeOnce(NetworkProbeRequest req) {
      return Future.any<T?>([
        execute(req, cancel.future),
        cancel.future.then<T?>((_) => null),
      ]);
    }

    T? result;
    try {
      final firstRequest = retryOnTransientFailure
          ? _initialAttemptRequest(request)
          : request;
      result = await executeOnce(firstRequest);
      if (cancel.isCompleted ||
          runId != slot.runId ||
          isEmitDone() ||
          result == null) {
        return null;
      }
      if (!isSuccess(result) &&
          retryOnTransientFailure &&
          isTransientFailure(result) &&
          ProbeEndpointSettings.validateUrl(
                request.url,
                l10n: AppLocalizationsEn(),
              ) ==
              null) {
        final reason = failureReason(result)?.trim();
        _log(
          LogLevel.debug,
          '$label transient failure'
          '${reason == null || reason.isEmpty ? '' : ' (${redactLogMessage(reason)})'}'
          '; retrying',
          tag: tag,
        );
        if (_retryDelay > Duration.zero) {
          await Future.any<void>([
            Future<void>.delayed(_retryDelay),
            cancel.future,
          ]);
        } else {
          await Future<void>.delayed(Duration.zero);
        }
        if (cancel.isCompleted || runId != slot.runId || isEmitDone()) {
          return null;
        }
        result = await executeOnce(request);
      }
    } finally {
      if (identical(slot.activeCancel, cancel)) {
        slot.activeCancel = null;
      }
    }
    if (cancel.isCompleted ||
        runId != slot.runId ||
        isEmitDone() ||
        result == null) {
      return null;
    }
    return result;
  }

  Future<void> _onConnectivityRequested(
    NetworkProbeConnectivityRequested event,
    Emitter<NetworkProbeState> emit,
  ) async {
    final result = await _runWithRetry<ConnectivityPingResult>(
      slot: _connectivitySlot,
      request: event.request,
      retryOnTransientFailure: event.retryOnTransientFailure,
      label: 'Connectivity check',
      tag: 'connectivity',
      execute: (req, cancel) => _probe.ping(req, cancelSignal: cancel),
      isSuccess: (r) => r.reachable && r.latencyMs != null,
      isTransientFailure: (r) => r.statusCode == null && r.error != 'Cancelled',
      failureReason: (r) => r.error,
      onStart: (runId) => emit(
        state.copyWith(
          connectivity: state.connectivity.copyWith(
            badgeState: ProbeBadgeState.checking,
            clearLatency: true,
            clearFamilyStatus: true,
            runId: runId,
          ),
        ),
      ),
      isEmitDone: () => emit.isDone,
    );
    if (result == null) return;

    if (result.reachable && result.latencyMs != null) {
      emit(
        state.copyWith(
          connectivity: state.connectivity.copyWith(
            badgeState: ProbeBadgeState.success,
            latencyMs: result.latencyMs,
            ipv4Reachable: result.ipv4?.reachable,
            ipv6Reachable: result.ipv6?.reachable,
          ),
        ),
      );
      final familySummary = [
        if (result.ipv4 != null)
          'v4=${result.ipv4!.reachable ? '${result.ipv4!.latencyMs ?? 0}ms' : 'fail'}',
        if (result.ipv6 != null)
          'v6=${result.ipv6!.reachable ? '${result.ipv6!.latencyMs ?? 0}ms' : 'fail'}',
      ].join(' ');
      _log(
        LogLevel.info,
        'Connectivity OK: ${result.latencyMs} ms'
        '${familySummary.isEmpty ? '' : ' $familySummary'}'
        '${result.setupMs == null ? '' : ' setup=${result.setupMs} ms'}'
        '${result.totalMs == null ? '' : ' total=${result.totalMs} ms'}'
        '${result.statusCode == null ? '' : ' status=${result.statusCode}'}',
        tag: 'connectivity',
      );
      return;
    }

    emit(
      state.copyWith(
        connectivity: state.connectivity.copyWith(
          badgeState: ProbeBadgeState.failure,
          clearLatency: true,
          clearFamilyStatus: true,
        ),
      ),
    );
    _log(
      LogLevel.warning,
      'Connectivity failed'
      '${result.statusCode == null ? '' : ' status=${result.statusCode}'}'
      '${result.error == null || result.error!.isEmpty ? '' : ': ${redactLogMessage(result.error!)}'}',
      tag: 'connectivity',
    );
  }

  Future<void> _onIpCheckRequested(
    NetworkProbeIpCheckRequested event,
    Emitter<NetworkProbeState> emit,
  ) async {
    final result = await _runWithRetry<IpCheckResult>(
      slot: _ipCheckSlot,
      request: event.request,
      retryOnTransientFailure: event.retryOnTransientFailure,
      label: 'IP check',
      tag: 'ip_check',
      execute: (req, cancel) => _probe.checkIp(req, cancelSignal: cancel),
      isSuccess: (r) => r.hasAnyIp,
      isTransientFailure: (r) {
        if (r.hasAnyIp || r.error != null) return false;
        final families = [r.ipv4, r.ipv6].whereType<IpCheckFamilyResult>();
        if (families.isEmpty) return false;
        return !families.every(
          (f) => f.statusCode != null || f.error == 'Cancelled',
        );
      },
      failureReason: (r) => r.ipv4?.error ?? r.ipv6?.error,
      onStart: (runId) => emit(
        state.copyWith(
          ipCheck: state.ipCheck.copyWith(
            badgeState: ProbeBadgeState.checking,
            clearIps: true,
            runId: runId,
          ),
        ),
      ),
      isEmitDone: () => emit.isDone,
    );
    if (result == null) return;

    final ipv4Probed = result.ipv4 != null;
    final ipv6Probed = result.ipv6 != null;
    final ipv4 = result.ipv4?.ok == true ? result.ipv4!.ip : null;
    final ipv6 = result.ipv6?.ok == true ? result.ipv6!.ip : null;

    if (result.hasAnyIp) {
      emit(
        state.copyWith(
          ipCheck: state.ipCheck.copyWith(
            badgeState: ProbeBadgeState.success,
            ipv4: ipv4,
            ipv6: ipv6,
            ipv4Probed: ipv4Probed,
            ipv6Probed: ipv6Probed,
          ),
        ),
      );
      final familySummary = [
        if (result.ipv4 != null) 'v4=${result.ipv4!.ok ? 'ok' : 'fail'}',
        if (result.ipv6 != null) 'v6=${result.ipv6!.ok ? 'ok' : 'fail'}',
      ].join(' ');
      _log(
        LogLevel.info,
        'IP check OK${familySummary.isEmpty ? '' : ': $familySummary'}',
        tag: 'ip_check',
      );
      return;
    }

    emit(
      state.copyWith(
        ipCheck: state.ipCheck.copyWith(
          badgeState: ProbeBadgeState.failure,
          ipv4Probed: ipv4Probed,
          ipv6Probed: ipv6Probed,
        ),
      ),
    );
    final firstError =
        result.error ?? result.ipv4?.error ?? result.ipv6?.error ?? '';
    _log(
      LogLevel.warning,
      'IP check failed'
      '${firstError.isEmpty ? '' : ': ${redactLogMessage(firstError)}'}',
      tag: 'ip_check',
    );
  }

  @override
  Future<void> close() {
    _connectivitySlot.runId++;
    _connectivitySlot.cancel(() {});
    _ipCheckSlot.runId++;
    _ipCheckSlot.cancel(() {});
    return super.close();
  }

  void _log(LogLevel level, String message, {required String tag}) {
    _logStore.append(
      LogEntry(
        timestamp: DateTime.now(),
        level: level,
        source: LogSource.dart,
        tag: tag,
        message: redactLogMessage(message),
      ),
    );
  }
}
