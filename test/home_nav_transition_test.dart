import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:tunnel_forge/app/theme/app_theme.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/features/home/presentation/pages/home_page.dart';
import 'package:tunnel_forge/features/home/presentation/widgets/logs_panel.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

void main() {
  group('buildHomeTabTransition', () {
    testWidgets(
      'incoming tab stays clickable immediately and after settle, including rapid bounce',
      (tester) async {
        var activeIndex = 0;
        var slideDirection = 1.0;
        var settingsTapped = 0;
        var homeTapped = 0;

        late void Function(int next) switchTo;

        await tester.pumpWidget(
          MaterialApp(
            home: StatefulBuilder(
              builder: (context, setState) {
                switchTo = (next) {
                  setState(() {
                    slideDirection = next > activeIndex ? 1.0 : -1.0;
                    activeIndex = next;
                  });
                };
                return Scaffold(
                  body: ClipRect(
                    child: AnimatedSwitcher(
                      duration: const Duration(milliseconds: 280),
                      switchInCurve: Curves.easeOutCubic,
                      switchOutCurve: Curves.easeInCubic,
                      layoutBuilder: (currentChild, previousChildren) => Stack(
                        fit: StackFit.expand,
                        children: <Widget>[...previousChildren, ?currentChild],
                      ),
                      transitionBuilder: (child, animation) =>
                          buildHomeTabTransition(
                            child: child,
                            animation: animation,
                            activeIndex: activeIndex,
                            slideDirection: slideDirection,
                            disableAnimations: false,
                          ),
                      child: SizedBox.expand(
                        key: ValueKey<int>(activeIndex),
                        child: Center(
                          child: activeIndex == 2
                              ? FilledButton(
                                  key: const Key('settings_action'),
                                  onPressed: () => settingsTapped += 1,
                                  child: const Text('Settings action'),
                                )
                              : FilledButton(
                                  key: const Key('home_action'),
                                  onPressed: () => homeTapped += 1,
                                  child: const Text('Home action'),
                                ),
                        ),
                      ),
                    ),
                  ),
                );
              },
            ),
          ),
        );

        switchTo(2);
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 280));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('settings_action')));
        expect(settingsTapped, 1);

        // Rapid bounce: 2 -> 0, then immediately 0 -> 2 mid-animation.
        switchTo(0);
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 80));
        switchTo(2);
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('settings_action')));
        expect(settingsTapped, 2);

        switchTo(0);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('home_action')));
        expect(homeTapped, 1);
      },
    );
  });

  group('LogsPanel O(1) reverse rendering', () {
    testWidgets(
      'opens 5000 logs at latest entry on frame 1 without laying out distant entries',
      (tester) async {
        final controller = ScrollController();
        addTearDown(controller.dispose);

        final logs = List<LogEntry>.generate(
          5000,
          (index) => LogEntry(
            timestamp: DateTime(2026, 1, 1, 0, 0, index % 60),
            level: LogLevel.info,
            source: LogSource.dart,
            tag: 'vpn',
            message: 'Entry #$index',
          ),
        );

        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('en'),
            supportedLocales: AppLocalizations.supportedLocales,
            localizationsDelegates: AppL10n.localizationsDelegates,
            theme: appTheme(Brightness.light),
            home: Scaffold(
              body: Builder(
                builder: (context) {
                  final theme = Theme.of(context);
                  return LogsPanel(
                    logs: logs,
                    scrollController: controller,
                    colorScheme: theme.colorScheme,
                    textTheme: theme.textTheme,
                    stickToBottom: true,
                    onJumpToLatest: () {},
                    wordWrap: true,
                    hasAnyLogs: true,
                  );
                },
              ),
            ),
          ),
        );

        // Single pump only: latest entry is visible at offset 0.0 and older
        // distant entries are not laid out.
        expect(controller.positions.last.pixels, 0.0);
        expect(find.textContaining('Entry #4999'), findsOneWidget);
        expect(find.textContaining('Entry #4998'), findsOneWidget);
        expect(find.textContaining('Entry #0'), findsNothing);

        final dyNewest = tester
            .getTopLeft(find.textContaining('Entry #4999'))
            .dy;
        final dyOlder = tester
            .getTopLeft(find.textContaining('Entry #4998'))
            .dy;
        expect(dyNewest, greaterThan(dyOlder));

        // Scrolling upward reveals older entries, and jumping to 0.0 returns to latest.
        await tester.drag(find.byType(ListView), const Offset(0, 500));
        await tester.pumpAndSettle();
        expect(controller.positions.last.pixels, greaterThan(0));

        controller.jumpTo(0.0);
        await tester.pumpAndSettle();
        expect(controller.positions.last.pixels, 0.0);
        expect(find.textContaining('Entry #4999'), findsOneWidget);
      },
    );
  });
}
