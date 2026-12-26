import 'package:bloc_test/bloc_test.dart';
import 'package:fake_async/fake_async.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tunnel_forge/core/storage/app_settings_store.dart';
import 'package:tunnel_forge/features/onboarding/presentation/bloc/onboarding_bloc.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';

void main() {
  setUp(() {
    SharedPreferences.setMockInitialValues({});
  });

  AppSettingsStore makeStore({int? acknowledgedVersion}) {
    if (acknowledgedVersion != null) {
      SharedPreferences.setMockInitialValues({
        kL2tpDisclosureAcknowledgedVersionPrefsKey: acknowledgedVersion,
      });
    }
    return AppSettingsStore(secretsOverride: MemorySecretStore());
  }

  group('OnboardingBloc', () {
    blocTest<OnboardingBloc, OnboardingState>(
      'accepts immediately when the stored version matches',
      build: () => OnboardingBloc(
        makeStore(acknowledgedVersion: kCurrentL2tpDisclosureVersion),
      ),
      act: (bloc) => bloc.add(const OnboardingStarted()),
      expect: () => [
        const OnboardingState(status: OnboardingFlowStatus.accepted),
      ],
    );

    blocTest<OnboardingBloc, OnboardingState>(
      'presents language choice on first launch',
      build: () => OnboardingBloc(makeStore(), skipDisclosureSteps: false),
      act: (bloc) => bloc.add(const OnboardingStarted()),
      expect: () => [
        const OnboardingState(status: OnboardingFlowStatus.presenting),
      ],
    );

    test(
      'debug mode skips intro and security notice on continue from language',
      () async {
        final store = makeStore();
        final bloc = OnboardingBloc(store);
        addTearDown(bloc.close);

        bloc.add(const OnboardingStarted());
        await Future<void>.delayed(Duration.zero);
        expect(bloc.state.status, OnboardingFlowStatus.presenting);
        expect(bloc.state.step, OnboardingStep.language);
        expect(bloc.state.skipDisclosureSteps, isTrue);

        bloc.add(const OnboardingContinuePressed());
        await Future<void>.delayed(Duration.zero);

        expect(
          await store.loadAcknowledgedDisclosureVersion(),
          kCurrentL2tpDisclosureVersion,
        );
        expect(bloc.state.status, OnboardingFlowStatus.accepted);
      },
    );

    test(
      'continue moves through intro to acknowledgement and arms countdown',
      () {
        fakeAsync((async) {
          final bloc = OnboardingBloc(makeStore(), skipDisclosureSteps: false);

          bloc.add(const OnboardingStarted());
          async.flushMicrotasks();
          bloc.add(const OnboardingContinuePressed());
          async.flushMicrotasks();
          expect(bloc.state.step, OnboardingStep.intro);

          bloc.add(const OnboardingContinuePressed());
          async.elapse(const Duration(milliseconds: 1100));
          async.flushMicrotasks();

          expect(bloc.state.status, OnboardingFlowStatus.presenting);
          expect(bloc.state.step, OnboardingStep.acknowledgement);
          expect(bloc.state.secondsRemaining, 9);

          bloc.close();
          async.flushMicrotasks();
        });
      },
    );

    test('agree requires both checkbox and completed timer', () {
      fakeAsync((async) {
        final store = makeStore();
        final bloc = OnboardingBloc(store, skipDisclosureSteps: false);

        bloc.add(const OnboardingStarted());
        async.flushMicrotasks();

        bloc.add(const OnboardingCheckboxChanged(true));
        async.flushMicrotasks();
        expect(bloc.state.checkboxChecked, isFalse);

        bloc.add(const OnboardingContinuePressed());
        async.flushMicrotasks();
        bloc.add(const OnboardingContinuePressed());
        async.flushMicrotasks();

        expect(bloc.state.canAgree, isFalse);

        bloc.add(const OnboardingCheckboxChanged(true));
        async.flushMicrotasks();
        expect(bloc.state.canAgree, isFalse);

        async.elapse(
          const Duration(
            seconds: kOnboardingAgreeCountdownSeconds,
            milliseconds: 100,
          ),
        );
        async.flushMicrotasks();
        expect(bloc.state.timerComplete, isTrue);
        expect(bloc.state.canAgree, isTrue);

        bloc.add(const OnboardingCheckboxChanged(false));
        async.flushMicrotasks();
        expect(bloc.state.canAgree, isFalse);

        bloc.close();
        async.flushMicrotasks();
      });
    });

    test(
      'agree saves the acknowledgement version and accepts the flow',
      () async {
        final store = makeStore();
        late final OnboardingBloc bloc;

        fakeAsync((async) {
          bloc = OnboardingBloc(store, skipDisclosureSteps: false);
          bloc.add(const OnboardingStarted());
          async.flushMicrotasks();
          bloc.add(const OnboardingContinuePressed());
          async.flushMicrotasks();
          bloc.add(const OnboardingContinuePressed());
          async.flushMicrotasks();
          async.elapse(
            const Duration(
              seconds: kOnboardingAgreeCountdownSeconds,
              milliseconds: 100,
            ),
          );
          async.flushMicrotasks();
          bloc.add(const OnboardingCheckboxChanged(true));
          async.flushMicrotasks();
          bloc.add(const OnboardingAgreePressed());
          async.flushMicrotasks();
        });
        addTearDown(bloc.close);

        // Stream.periodic().take(n).cancel() completes on the outer event loop.
        await Future<void>.delayed(Duration.zero);

        expect(
          await store.loadAcknowledgedDisclosureVersion(),
          kCurrentL2tpDisclosureVersion,
        );
        expect(bloc.state.status, OnboardingFlowStatus.accepted);
      },
    );
  });
}
