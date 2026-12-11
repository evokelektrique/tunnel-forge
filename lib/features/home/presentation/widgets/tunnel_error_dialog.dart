import 'package:material_ui/material_ui.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_failure.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

class TunnelErrorDialog extends StatelessWidget {
  const TunnelErrorDialog({super.key, required this.failure});

  final TunnelFailure failure;

  @override
  Widget build(BuildContext context) {
    final t = AppL10n.of(context);
    final cs = Theme.of(context).colorScheme;
    return AlertDialog(
      insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 24),
      actionsPadding: const EdgeInsets.fromLTRB(24, 0, 24, 24),
      icon: ExcludeSemantics(
        child: Center(
          child: Container(
            width: 48,
            height: 48,
            decoration: BoxDecoration(
              color: cs.errorContainer,
              borderRadius: BorderRadius.circular(16),
            ),
            alignment: Alignment.center,
            child: Icon(
              Icons.error_outline_rounded,
              size: 26,
              color: cs.onErrorContainer,
            ),
          ),
        ),
      ),
      title: Text(failure.localizedLabel(t), textAlign: TextAlign.center),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              failure.codeLabel,
              style: Theme.of(
                context,
              ).textTheme.labelMedium?.copyWith(color: cs.onSurfaceVariant),
            ),
            const SizedBox(height: 12),
            Text(failure.localizedExplanation(t)),
            if (failure.detail.isNotEmpty) ...[
              const SizedBox(height: 8),
              ExpansionTile(
                tilePadding: EdgeInsets.zero,
                childrenPadding: const EdgeInsets.only(bottom: 8),
                expandedCrossAxisAlignment: CrossAxisAlignment.start,
                title: Text(
                  t.errorDetails,
                  style: Theme.of(context).textTheme.bodyMedium,
                ),
                children: [SelectableText(failure.detail)],
              ),
            ],
          ],
        ),
      ),
      actions: [
        SizedBox(
          width: double.maxFinite,
          child: FilledButton(
            key: const Key('tunnel_error_close_button'),
            onPressed: () => Navigator.of(context).pop(),
            style: FilledButton.styleFrom(
              shape: const StadiumBorder(),
              minimumSize: const Size.fromHeight(50),
              padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 12),
            ),
            child: Text(t.close),
          ),
        ),
      ],
    );
  }
}
