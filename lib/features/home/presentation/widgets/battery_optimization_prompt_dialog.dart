import 'package:material_ui/material_ui.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

/// One-time Material 3 dialog explaining why background battery exemption helps
/// keep tunnels alive and offering to open the Android exemption flow.
class BatteryOptimizationPromptDialog extends StatelessWidget {
  const BatteryOptimizationPromptDialog({super.key});

  static Future<bool?> show(BuildContext context) {
    return showDialog<bool>(
      context: context,
      barrierDismissible: true,
      builder: (_) => const BatteryOptimizationPromptDialog(),
    );
  }

  @override
  Widget build(BuildContext context) {
    final t = AppL10n.of(context);
    final colorScheme = Theme.of(context).colorScheme;
    return AlertDialog(
      key: const Key('battery_optimization_prompt_dialog'),
      insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 24),
      actionsPadding: const EdgeInsets.fromLTRB(24, 0, 24, 24),
      icon: ExcludeSemantics(
        child: Center(
          child: Container(
            width: 48,
            height: 48,
            decoration: BoxDecoration(
              color: colorScheme.primaryContainer,
              borderRadius: BorderRadius.circular(16),
            ),
            alignment: Alignment.center,
            child: Icon(
              Icons.shield_outlined,
              size: 26,
              color: colorScheme.onPrimaryContainer,
            ),
          ),
        ),
      ),
      title: Semantics(
        header: true,
        child: Text(
          t.batteryOptimizationPromptTitle,
          textAlign: TextAlign.center,
        ),
      ),
      content: SingleChildScrollView(
        child: Text(t.batteryOptimizationPromptMessage),
      ),
      actions: [
        SizedBox(
          width: double.maxFinite,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              FilledButton(
                key: const Key('battery_optimization_prompt_confirm_button'),
                onPressed: () => Navigator.of(context).pop(true),
                style: FilledButton.styleFrom(
                  shape: const StadiumBorder(),
                  minimumSize: const Size.fromHeight(50),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 24,
                    vertical: 12,
                  ),
                ),
                child: Text(
                  t.batteryOptimizationPromptAction,
                  textAlign: TextAlign.center,
                ),
              ),
              const SizedBox(height: 8),
              TextButton(
                key: const Key('battery_optimization_prompt_dismiss_button'),
                onPressed: () => Navigator.of(context).pop(false),
                style: TextButton.styleFrom(
                  shape: const StadiumBorder(),
                  minimumSize: const Size.fromHeight(48),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 24,
                    vertical: 12,
                  ),
                ),
                child: Text(t.notNow, textAlign: TextAlign.center),
              ),
            ],
          ),
        ),
      ],
    );
  }
}
