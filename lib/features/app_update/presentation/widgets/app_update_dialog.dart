import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:material_ui/material_ui.dart';

import 'package:tunnel_forge/features/app_update/domain/app_update_models.dart';
import 'package:tunnel_forge/features/app_update/presentation/bloc/app_update_bloc.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

/// Un-dismissible Material 3 dialog guiding the user through update download,
/// SHA-256 verification, and Android package-installer handoff.
class AppUpdateDialog extends StatefulWidget {
  const AppUpdateDialog({super.key});

  static Future<void> show(
    BuildContext context, {
    required AppUpdateBloc appUpdateBloc,
  }) {
    return showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => BlocProvider<AppUpdateBloc>.value(
        value: appUpdateBloc,
        child: const AppUpdateDialog(),
      ),
    );
  }

  @override
  State<AppUpdateDialog> createState() => _AppUpdateDialogState();
}

class _AppUpdateDialogState extends State<AppUpdateDialog> {
  bool _popScheduled = false;

  @override
  Widget build(BuildContext context) {
    final t = AppL10n.of(context);
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;

    return PopScope(
      canPop: false,
      child: BlocConsumer<AppUpdateBloc, AppUpdateState>(
        listenWhen: (previous, current) =>
            previous.downloadState.phase != current.downloadState.phase,
        listener: (context, state) {
          if (state.downloadState.phase == AppUpdateDialogPhase.idle &&
              !_popScheduled &&
              mounted) {
            _popScheduled = true;
            Navigator.of(context).pop();
          }
        },
        builder: (context, state) {
          final downloadState = state.downloadState;
          final phase = downloadState.phase;
          final installedLabel = state.installedVersion ?? t.unknownBuild;
          final latestLabel = downloadState.releaseVersion ?? '';
          final showProgressBar =
              phase == AppUpdateDialogPhase.downloading ||
              phase == AppUpdateDialogPhase.verifying ||
              phase == AppUpdateDialogPhase.readyToInstall ||
              phase == AppUpdateDialogPhase.failed;

          final double? progressValue = switch (phase) {
            AppUpdateDialogPhase.downloading => downloadState.progress,
            AppUpdateDialogPhase.verifying => null,
            AppUpdateDialogPhase.readyToInstall => 1.0,
            AppUpdateDialogPhase.failed => 0.0,
            _ => null,
          };

          final isBusy =
              phase == AppUpdateDialogPhase.downloading ||
              phase == AppUpdateDialogPhase.verifying;

          return AlertDialog(
            key: const Key('app_update_dialog'),
            icon: ExcludeSemantics(
              child: Center(
                child: Container(
                  width: 48,
                  height: 48,
                  decoration: BoxDecoration(
                    color: phase == AppUpdateDialogPhase.failed
                        ? colorScheme.errorContainer
                        : colorScheme.primaryContainer,
                    borderRadius: BorderRadius.circular(16),
                  ),
                  alignment: Alignment.center,
                  child: Icon(
                    phase == AppUpdateDialogPhase.readyToInstall
                        ? Icons.verified_outlined
                        : Icons.system_update_rounded,
                    color: phase == AppUpdateDialogPhase.failed
                        ? colorScheme.onErrorContainer
                        : colorScheme.onPrimaryContainer,
                  ),
                ),
              ),
            ),
            title: Text(
              downloadState.isDebugTest ? t.updateTestTitle : t.updateAvailable,
            ),
            content: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (latestLabel.isNotEmpty)
                    Text(
                      t.updateVersionTransition(installedLabel, latestLabel),
                      style: theme.textTheme.titleSmall?.copyWith(
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  if (downloadState.assetName != null) ...[
                    const SizedBox(height: 6),
                    Text(
                      downloadState.totalBytes > 0
                          ? '${downloadState.assetName} (${_formatBytes(downloadState.totalBytes)})'
                          : downloadState.assetName!,
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: colorScheme.onSurfaceVariant,
                      ),
                    ),
                  ],
                  if (showProgressBar) ...[
                    const SizedBox(height: 16),
                    LinearProgressIndicator(
                      key: const Key('app_update_progress_bar'),
                      value: progressValue,
                      color: phase == AppUpdateDialogPhase.failed
                          ? colorScheme.error
                          : null,
                    ),
                    const SizedBox(height: 8),
                    Semantics(
                      liveRegion: true,
                      child: Text(
                        _statusText(t, downloadState),
                        key: const Key('app_update_status_text'),
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: phase == AppUpdateDialogPhase.failed
                              ? colorScheme.error
                              : colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ),
                  ],
                ],
              ),
            ),
            actions: [
              TextButton(
                key: const Key('app_update_ignore_button'),
                onPressed: () {
                  final bloc = context.read<AppUpdateBloc>();
                  if (isBusy) {
                    bloc.add(const AppUpdateDownloadCancelled());
                  } else {
                    bloc.add(const AppUpdateIgnored());
                  }
                  if (!_popScheduled && mounted) {
                    _popScheduled = true;
                    Navigator.of(context).pop();
                  }
                },
                child: Text(isBusy ? t.cancel : t.updateActionIgnore),
              ),
              FilledButton(
                key: const Key('app_update_primary_button'),
                onPressed: switch (phase) {
                  AppUpdateDialogPhase.ready ||
                  AppUpdateDialogPhase.failed => () {
                    final retryInstall =
                        phase == AppUpdateDialogPhase.failed &&
                        downloadState.errorCode == 'install_failed' &&
                        (downloadState.downloadedFileName?.isNotEmpty ?? false);
                    context.read<AppUpdateBloc>().add(
                      retryInstall
                          ? const AppUpdateInstallRequested()
                          : const AppUpdateDownloadRequested(),
                    );
                  },
                  AppUpdateDialogPhase.readyToInstall => () {
                    context.read<AppUpdateBloc>().add(
                      const AppUpdateInstallRequested(),
                    );
                  },
                  _ => null,
                },
                child: Text(switch (phase) {
                  AppUpdateDialogPhase.downloading => t.updateDownloadingAction,
                  AppUpdateDialogPhase.verifying => t.updateVerifyingAction,
                  AppUpdateDialogPhase.readyToInstall => t.updateActionInstall,
                  AppUpdateDialogPhase.failed => t.updateActionRetry,
                  _ => t.updateActionDownload,
                }),
              ),
            ],
          );
        },
      ),
    );
  }

  String _statusText(AppLocalizations t, AppUpdateDownloadState state) {
    return switch (state.phase) {
      AppUpdateDialogPhase.downloading =>
        state.totalBytes > 0
            ? t.updateDownloadingStatus(
                ((state.progress ?? 0) * 100).round().clamp(0, 100),
                _formatBytes(state.bytesReceived),
                _formatBytes(state.totalBytes),
              )
            : t.updateDownloadingIndeterminate(
                _formatBytes(state.bytesReceived),
              ),
      AppUpdateDialogPhase.verifying => t.updateVerifyingSha256,
      AppUpdateDialogPhase.readyToInstall => t.updateVerifiedReady,
      AppUpdateDialogPhase.failed => switch (state.errorCode) {
        'sha256_mismatch' => t.updateSha256Mismatch,
        'install_failed' => t.updateInstallLaunchFailed,
        'network_error' => t.updateErrorNetwork,
        'timeout' => t.updateErrorTimeout,
        _ => t.updateDownloadFailed,
      },
      _ => '',
    };
  }

  static String _formatBytes(int bytes) {
    if (bytes <= 0) return '0 B';
    const kb = 1024.0;
    const mb = kb * 1024.0;
    if (bytes >= mb) {
      return '${(bytes / mb).toStringAsFixed(1)} MB';
    }
    if (bytes >= kb) {
      return '${(bytes / kb).toStringAsFixed(1)} KB';
    }
    return '$bytes B';
  }
}
