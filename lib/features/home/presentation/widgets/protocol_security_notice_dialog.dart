import 'package:material_ui/material_ui.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

/// Dismissible Material 3 dialog displaying legacy protocol security details.
class ProtocolSecurityNoticeDialog extends StatelessWidget {
  const ProtocolSecurityNoticeDialog({super.key});

  static Future<void> show(BuildContext context) {
    return showDialog<void>(
      context: context,
      barrierDismissible: true,
      builder: (_) => const ProtocolSecurityNoticeDialog(),
    );
  }

  @override
  Widget build(BuildContext context) {
    final t = AppL10n.of(context);
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    final bodyStyle = theme.textTheme.bodyMedium?.copyWith(
      color: colorScheme.onSurfaceVariant,
      height: 1.4,
    );

    return AlertDialog(
      key: const Key('protocol_security_notice_dialog'),
      insetPadding: const EdgeInsets.symmetric(horizontal: 20, vertical: 24),
      iconPadding: const EdgeInsets.fromLTRB(24, 24, 24, 12),
      titlePadding: const EdgeInsets.fromLTRB(24, 0, 24, 12),
      contentPadding: const EdgeInsets.fromLTRB(24, 0, 24, 20),
      actionsPadding: const EdgeInsets.fromLTRB(24, 0, 24, 24),
      constraints: const BoxConstraints(minWidth: 280, maxWidth: 400),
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
              Icons.gpp_maybe_outlined,
              color: colorScheme.onPrimaryContainer,
            ),
          ),
        ),
      ),
      title: Text(t.l2tpSecurityNotice, textAlign: TextAlign.center),
      content: SingleChildScrollView(
        child: Text(t.protocolSecurityNoticeBody, style: bodyStyle),
      ),
      actions: [
        SizedBox(
          width: double.maxFinite,
          child: FilledButton(
            key: const Key('protocol_security_notice_dismiss_button'),
            onPressed: () => Navigator.of(context).pop(),
            style: FilledButton.styleFrom(
              shape: const StadiumBorder(),
              minimumSize: const Size.fromHeight(50),
              padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 12),
            ),
            child: Text(t.dismiss),
          ),
        ),
      ],
    );
  }
}
