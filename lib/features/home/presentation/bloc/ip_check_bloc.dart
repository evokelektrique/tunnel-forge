import 'dart:async';

import 'package:bloc/bloc.dart';
import 'package:equatable/equatable.dart';

import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/network/connectivity_checker.dart';
import 'package:tunnel_forge/core/network/ip_checker.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/l10n/generated/app_localizations_en.dart';
import '../../../home/domain/home_repositories.dart';
import '../../../home/domain/log_redaction.dart';

enum IpCheckBadgeState { idle, checking, success, failure }

sealed class IpCheckEvent extends Equatable {
  const IpCheckEvent();

  @override
  List<Object?> get props => const [];
}

final class IpCheckResetRequested extends IpCheckEvent {
  const IpCheckResetRequested();
}

final class IpCheckRunRequested extends IpCheckEvent {
  const IpCheckRunRequested(
    this.request, {
    this.retryOnTransientFailure = false,
  });

  final IpCheckRequest request;
  final bool retryOnTransientFailure;

  @override
  List<Object?> get props => [request, retryOnTransientFailure];
}

class IpCheckState extends Equatable {
  const IpCheckState({
    this.badgeState = IpCheckBadgeState.idle,
    this.ipv4,
    this.ipv6,
    this.ipv4Probed = false,
    this.ipv6Probed = false,
    this.runId = 0,
  });

  final IpCheckBadgeState badgeState;
  final String? ipv4;
  final String? ipv6;
  final bool ipv4Probed;
  final bool ipv6Probed;
  final int runId;

  IpCheckState copyWith({
    IpCheckBadgeState? badgeState,
    String? ipv4,
    String? ipv6,
    bool? ipv4Probed,
    bool? ipv6Probed,
    int? runId,
    bool clearIps = false,
  }) {
    return IpCheckState(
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

class IpCheckBloc extends Bloc<IpCheckEvent, IpCheckState> {
  IpCheckBloc(
    this._ipCheckRepository,
    this._logsRepository, {
    Duration retryDelay = defaultRetryDelay,
  }) : _retryDelay = retryDelay,
       super(const IpCheckState()) {
    on<IpCheckResetRequested>(_onResetRequested);
    on<IpCheckRunRequested>(_onRunRequested);
  }

  static const Duration defaultRetryDelay = Duration(milliseconds: 250);
  static const int _initialFastTimeoutMs = 2500;
  static const int _splitTimeoutThresholdMs = 3000;

  final IpCheckRepository _ipCheckRepository;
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
        _log(LogLevel.debug, 'IP check cancelled', tag: 'ip_check');
      }
    }
  }

  void _onResetRequested(
    IpCheckResetRequested event,
    Emitter<IpCheckState> emit,
  ) {
    _runId++;
    _cancelActiveRun();
    emit(const IpCheckState());
  }

  IpCheckRequest _initialAttemptRequest(IpCheckRequest request) {
    final normalizedTimeoutMs = IpCheckSettings.normalizeTimeoutMs(
      request.timeoutMs,
    );
    if (normalizedTimeoutMs >= _splitTimeoutThresholdMs) {
      return request.copyWith(timeoutMs: _initialFastTimeoutMs);
    }
    return request;
  }

  bool _shouldRetryTransientFailure(
    IpCheckResult result,
    IpCheckRequest request,
  ) {
    if (result.hasAnyIp || result.error != null) {
      return false;
    }
    final families = [
      result.ipv4,
      result.ipv6,
    ].whereType<IpCheckFamilyResult>();
    if (families.isEmpty) return false;
    final hasNonTransient = families.every(
      (f) => f.statusCode != null || f.error == 'Cancelled',
    );
    if (hasNonTransient) return false;
    return IpCheckSettings.validateUrl(
          request.url,
          l10n: AppLocalizationsEn(),
        ) ==
        null;
  }

  Future<IpCheckResult?> _executeCheckOnce(
    IpCheckRequest request,
    Completer<void> cancel,
  ) {
    return Future.any<IpCheckResult?>([
      _ipCheckRepository.check(request, cancelSignal: cancel.future),
      cancel.future.then<IpCheckResult?>((_) => null),
    ]);
  }

  Future<void> _onRunRequested(
    IpCheckRunRequested event,
    Emitter<IpCheckState> emit,
  ) async {
    final runId = ++_runId;
    _cancelActiveRun(logCancellation: true);
    final cancel = Completer<void>();
    _activeCancel = cancel;

    emit(
      state.copyWith(
        badgeState: IpCheckBadgeState.checking,
        clearIps: true,
        runId: runId,
      ),
    );
    _log(
      LogLevel.debug,
      'IP check: ${event.request.url}'
      '${event.request.route == ConnectivityPingRoute.direct ? ' via direct' : ' via proxy ${event.request.proxyHost}:${event.request.proxyPort}'}',
      tag: 'ip_check',
    );

    IpCheckResult? result;
    try {
      final firstRequest = event.retryOnTransientFailure
          ? _initialAttemptRequest(event.request)
          : event.request;
      result = await _executeCheckOnce(firstRequest, cancel);
      if (cancel.isCompleted ||
          runId != _runId ||
          emit.isDone ||
          result == null) {
        return;
      }
      if (!result.hasAnyIp &&
          event.retryOnTransientFailure &&
          _shouldRetryTransientFailure(result, event.request)) {
        final reason = result.ipv4?.error?.trim() ?? result.ipv6?.error?.trim();
        _log(
          LogLevel.debug,
          'IP check transient failure'
          '${reason == null || reason.isEmpty ? '' : ' (${redactLogMessage(reason)})'}'
          '; retrying',
          tag: 'ip_check',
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
        result = await _executeCheckOnce(event.request, cancel);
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

    final ipv4Probed = result.ipv4 != null;
    final ipv6Probed = result.ipv6 != null;
    final ipv4 = result.ipv4?.ok == true ? result.ipv4!.ip : null;
    final ipv6 = result.ipv6?.ok == true ? result.ipv6!.ip : null;

    if (result.hasAnyIp) {
      emit(
        state.copyWith(
          badgeState: IpCheckBadgeState.success,
          ipv4: ipv4,
          ipv6: ipv6,
          ipv4Probed: ipv4Probed,
          ipv6Probed: ipv6Probed,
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
        badgeState: IpCheckBadgeState.failure,
        ipv4Probed: ipv4Probed,
        ipv6Probed: ipv6Probed,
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
