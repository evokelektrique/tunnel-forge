import 'dart:async';

import 'package:bloc/bloc.dart';
import 'package:equatable/equatable.dart';
import 'package:flutter/foundation.dart';

import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/storage/app_settings_store.dart';

const int kOnboardingAgreeCountdownSeconds = 10;

enum OnboardingFlowStatus { loading, presenting, accepted }

enum OnboardingStep { language, intro, acknowledgement }

sealed class OnboardingEvent extends Equatable {
  const OnboardingEvent();

  @override
  List<Object?> get props => const [];
}

final class OnboardingStarted extends OnboardingEvent {
  const OnboardingStarted();
}

final class OnboardingContinuePressed extends OnboardingEvent {
  const OnboardingContinuePressed();
}

final class OnboardingCheckboxChanged extends OnboardingEvent {
  const OnboardingCheckboxChanged(this.checked);

  final bool checked;

  @override
  List<Object?> get props => [checked];
}

final class OnboardingAgreePressed extends OnboardingEvent {
  const OnboardingAgreePressed();
}

final class _OnboardingTimerTicked extends OnboardingEvent {
  const _OnboardingTimerTicked(this.secondsRemaining);

  final int secondsRemaining;

  @override
  List<Object?> get props => [secondsRemaining];
}

class OnboardingState extends Equatable {
  const OnboardingState({
    this.status = OnboardingFlowStatus.loading,
    this.step = OnboardingStep.language,
    this.checkboxChecked = false,
    this.secondsRemaining = kOnboardingAgreeCountdownSeconds,
    this.skipDisclosureSteps = false,
  });

  final OnboardingFlowStatus status;
  final OnboardingStep step;
  final bool checkboxChecked;
  final int secondsRemaining;
  final bool skipDisclosureSteps;

  bool get timerComplete => secondsRemaining <= 0;
  bool get isPresenting => status == OnboardingFlowStatus.presenting;
  bool get canAgree =>
      step == OnboardingStep.acknowledgement &&
      checkboxChecked &&
      timerComplete &&
      status == OnboardingFlowStatus.presenting;

  OnboardingState copyWith({
    OnboardingFlowStatus? status,
    OnboardingStep? step,
    bool? checkboxChecked,
    int? secondsRemaining,
    bool? skipDisclosureSteps,
  }) {
    return OnboardingState(
      status: status ?? this.status,
      step: step ?? this.step,
      checkboxChecked: checkboxChecked ?? this.checkboxChecked,
      secondsRemaining: secondsRemaining ?? this.secondsRemaining,
      skipDisclosureSteps: skipDisclosureSteps ?? this.skipDisclosureSteps,
    );
  }

  @override
  List<Object?> get props => [
    status,
    step,
    checkboxChecked,
    secondsRemaining,
    skipDisclosureSteps,
  ];
}

class OnboardingBloc extends Bloc<OnboardingEvent, OnboardingState> {
  OnboardingBloc(
    this._settingsStore, {
    bool? skipDisclosureSteps,
    DiagnosticsLogStore? logStore,
  }) : _skipDisclosureSteps = skipDisclosureSteps ?? kDebugMode,
       _logStore = logStore,
       super(const OnboardingState()) {
    on<OnboardingStarted>(_onStarted);
    on<OnboardingContinuePressed>(_onContinuePressed);
    on<OnboardingCheckboxChanged>(_onCheckboxChanged);
    on<OnboardingAgreePressed>(_onAgreePressed);
    on<_OnboardingTimerTicked>(_onTimerTicked);
  }

  final AppSettingsStore _settingsStore;
  final bool _skipDisclosureSteps;
  final DiagnosticsLogStore? _logStore;
  StreamSubscription<int>? _countdownSubscription;

  void _logDebug(String message) {
    _logStore?.logDart(LogLevel.debug, 'onboarding', message);
  }

  Future<void> _onStarted(
    OnboardingStarted event,
    Emitter<OnboardingState> emit,
  ) async {
    final version = await _settingsStore.loadAcknowledgedDisclosureVersion();
    if (version == kCurrentL2tpDisclosureVersion) {
      emit(state.copyWith(status: OnboardingFlowStatus.accepted));
      return;
    }
    emit(
      state.copyWith(
        status: OnboardingFlowStatus.presenting,
        step: OnboardingStep.language,
        checkboxChecked: false,
        secondsRemaining: kOnboardingAgreeCountdownSeconds,
        skipDisclosureSteps: _skipDisclosureSteps,
      ),
    );
  }

  Future<void> _onContinuePressed(
    OnboardingContinuePressed event,
    Emitter<OnboardingState> emit,
  ) async {
    if (state.step == OnboardingStep.language) {
      if (_skipDisclosureSteps) {
        await _settingsStore.saveAcknowledgedDisclosureVersion(
          kCurrentL2tpDisclosureVersion,
        );
        _logDebug(
          'Onboarding completed from language step (disclosure skipped)',
        );
        emit(state.copyWith(status: OnboardingFlowStatus.accepted));
        return;
      }
      _logDebug('Onboarding step=language nextStep=intro');
      emit(state.copyWith(step: OnboardingStep.intro));
      return;
    }
    if (state.step != OnboardingStep.intro) return;
    _logDebug('Onboarding step=intro nextStep=acknowledgement');
    emit(
      state.copyWith(
        step: OnboardingStep.acknowledgement,
        checkboxChecked: false,
        secondsRemaining: kOnboardingAgreeCountdownSeconds,
      ),
    );
    _startCountdown();
  }

  void _onCheckboxChanged(
    OnboardingCheckboxChanged event,
    Emitter<OnboardingState> emit,
  ) {
    if (state.step != OnboardingStep.acknowledgement) {
      return;
    }
    emit(state.copyWith(checkboxChecked: event.checked));
  }

  Future<void> _onAgreePressed(
    OnboardingAgreePressed event,
    Emitter<OnboardingState> emit,
  ) async {
    if (!state.canAgree) return;
    await _settingsStore.saveAcknowledgedDisclosureVersion(
      kCurrentL2tpDisclosureVersion,
    );
    await _stopCountdown();
    _logDebug(
      'Onboarding L2TP disclosure accepted version=$kCurrentL2tpDisclosureVersion',
    );
    emit(state.copyWith(status: OnboardingFlowStatus.accepted));
  }

  void _onTimerTicked(
    _OnboardingTimerTicked event,
    Emitter<OnboardingState> emit,
  ) {
    if (state.step != OnboardingStep.acknowledgement) {
      return;
    }
    emit(state.copyWith(secondsRemaining: event.secondsRemaining));
  }

  void _startCountdown() {
    _countdownSubscription?.cancel();
    _countdownSubscription =
        Stream<int>.periodic(
          const Duration(seconds: 1),
          (tick) => kOnboardingAgreeCountdownSeconds - tick - 1,
        ).take(kOnboardingAgreeCountdownSeconds).listen((secondsRemaining) {
          add(_OnboardingTimerTicked(secondsRemaining));
        });
  }

  Future<void> _stopCountdown() async {
    await _countdownSubscription?.cancel();
    _countdownSubscription = null;
  }

  @override
  Future<void> close() async {
    await _stopCountdown();
    return super.close();
  }
}
