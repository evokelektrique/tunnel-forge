import 'dart:async';

import 'package:bloc/bloc.dart';
import 'package:equatable/equatable.dart';

import 'package:tunnel_forge/core/network/connectivity_checker.dart';
import 'package:tunnel_forge/features/home/presentation/widgets/connection_panel.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/l10n/generated/app_localizations_en.dart';
import '../../../home/domain/log_redaction.dart';
import '../../../home/domain/home_repositories.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';

sealed class ConnectivityEvent extends Equatable {
  const ConnectivityEvent();

  @override
  List<Object?> get props => const [];
}

final class ConnectivityResetRequested extends ConnectivityEvent {
  const ConnectivityResetRequested();
}

final class ConnectivityRunRequested extends ConnectivityEvent {
  const ConnectivityRunRequested(
    this.request, {
    this.retryOnTransientFailure = false,
  });

  final ConnectivityPingRequest request;
  final bool retryOnTransientFailure;

  @override
  List<Object?> get props => [request, retryOnTransientFailure];
}

class ConnectivityState extends Equatable {
  const ConnectivityState({
    this.badgeState = ConnectivityBadgeState.idle,
    this.latencyMs,
    this.ipv4Reachable,
    this.ipv6Reachable,
    this.runId = 0,
  });

  final ConnectivityBadgeState badgeState;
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
      ConnectivityBadgeState.idle => 'Tap to check',
      ConnectivityBadgeState.checking => 'Checking...',
      ConnectivityBadgeState.success => () {
        final suffix = stackSuffix;
        return suffix == null
            ? '${latencyMs ?? 0} ms'
            : '${latencyMs ?? 0} ms · $suffix';
      }(),
      ConnectivityBadgeState.failure => 'Unreachable',
    };
  }

  ConnectivityState copyWith({
    ConnectivityBadgeState? badgeState,
    int? latencyMs,
    bool? ipv4Reachable,
    bool? ipv6Reachable,
    int? runId,
    bool clearLatency = false,
    bool clearFamilyStatus = false,
  }) {
    return ConnectivityState(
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

class ConnectivityBloc extends Bloc<ConnectivityEvent, ConnectivityState> {
  ConnectivityBloc(
    this._connectivityRepository,
    this._logsRepository, {
    Duration retryDelay = defaultRetryDelay,
  }) : _retryDelay = retryDelay,
       super(const ConnectivityState()) {
    on<ConnectivityResetRequested>(_onResetRequested);
    on<ConnectivityRunRequested>(_onRunRequested);
  }

  static const Duration defaultRetryDelay = Duration(milliseconds: 250);
  static const int _initialFastTimeoutMs = 2500;
  static const int _splitTimeoutThresholdMs = 3000;

  final ConnectivityRepository _connectivityRepository;
  final LogsRepository _logsRepository;
  final Duration _retryDelay;
  Completer<void>? _activeCancel;
  int _runId = 0;

  void _cancelActiveRun({bool logCancellation = false}) {
    final activeCancel = _activeCancel;
    _activeCancel = null;
    if (activeCancel != null && !activeCancel.isCompleted) {
      activeCancel.complete();
      if (logCancellation) {
        _log(
          LogLevel.debug,
          'Connectivity check cancelled',
          tag: 'connectivity',
        );
      }
    }
  }

  void _onResetRequested(
    ConnectivityResetRequested event,
    Emitter<ConnectivityState> emit,
  ) {
    _runId++;
    _cancelActiveRun();
    emit(const ConnectivityState());
  }

  ConnectivityPingRequest _initialAttemptRequest(
    ConnectivityPingRequest request,
  ) {
    final normalizedTimeoutMs = ConnectivityCheckSettings.normalizeTimeoutMs(
      request.timeoutMs,
    );
    if (normalizedTimeoutMs >= _splitTimeoutThresholdMs) {
      return request.copyWith(timeoutMs: _initialFastTimeoutMs);
    }
    return request;
  }

  bool _shouldRetryTransientFailure(
    ConnectivityPingResult result,
    ConnectivityPingRequest request,
  ) {
    if (result.statusCode != null || result.error == 'Cancelled') {
      return false;
    }
    return ConnectivityCheckSettings.validateUrl(
          request.url,
          l10n: AppLocalizationsEn(),
        ) ==
        null;
  }

  Future<ConnectivityPingResult?> _executePingOnce(
    ConnectivityPingRequest request,
    Completer<void> cancel,
  ) {
    return Future.any<ConnectivityPingResult?>([
      _connectivityRepository.ping(request, cancelSignal: cancel.future),
      cancel.future.then<ConnectivityPingResult?>((_) => null),
    ]);
  }

  Future<void> _onRunRequested(
    ConnectivityRunRequested event,
    Emitter<ConnectivityState> emit,
  ) async {
    final runId = ++_runId;
    _cancelActiveRun(logCancellation: true);
    final cancel = Completer<void>();
    _activeCancel = cancel;

    emit(
      state.copyWith(
        badgeState: ConnectivityBadgeState.checking,
        clearLatency: true,
        clearFamilyStatus: true,
        runId: runId,
      ),
    );
    _log(
      LogLevel.debug,
      'Connectivity check: ${event.request.url}'
      '${event.request.route == ConnectivityPingRoute.direct ? ' via direct' : ' via proxy ${event.request.proxyHost}:${event.request.proxyPort}'}',
      tag: 'connectivity',
    );

    ConnectivityPingResult? result;
    try {
      final firstRequest = event.retryOnTransientFailure
          ? _initialAttemptRequest(event.request)
          : event.request;
      result = await _executePingOnce(firstRequest, cancel);
      if (cancel.isCompleted ||
          runId != _runId ||
          emit.isDone ||
          result == null) {
        return;
      }
      if ((!result.reachable || result.latencyMs == null) &&
          event.retryOnTransientFailure &&
          _shouldRetryTransientFailure(result, event.request)) {
        final reason = result.error?.trim();
        _log(
          LogLevel.debug,
          'Connectivity check transient failure'
          '${reason == null || reason.isEmpty ? '' : ' (${redactLogMessage(reason)})'}'
          '; retrying',
          tag: 'connectivity',
        );
        if (_retryDelay > Duration.zero) {
          await Future.any<void>([
            Future<void>.delayed(_retryDelay),
            cancel.future,
          ]);
        } else {
          await Future<void>.delayed(Duration.zero);
        }
        if (cancel.isCompleted || runId != _runId || emit.isDone) {
          return;
        }
        result = await _executePingOnce(event.request, cancel);
      }
    } finally {
      if (identical(_activeCancel, cancel)) {
        _activeCancel = null;
      }
    }
    if (cancel.isCompleted ||
        runId != _runId ||
        emit.isDone ||
        result == null) {
      return;
    }

    if (result.reachable && result.latencyMs != null) {
      emit(
        state.copyWith(
          badgeState: ConnectivityBadgeState.success,
          latencyMs: result.latencyMs,
          ipv4Reachable: result.ipv4?.reachable,
          ipv6Reachable: result.ipv6?.reachable,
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
        badgeState: ConnectivityBadgeState.failure,
        clearLatency: true,
        clearFamilyStatus: true,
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

  @override
  Future<void> close() {
    _runId++;
    _cancelActiveRun();
    return super.close();
  }

  void _log(LogLevel level, String message, {required String tag}) {
    _logsRepository.append(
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
