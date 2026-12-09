import 'dart:async';

import 'package:bloc/bloc.dart';
import 'package:equatable/equatable.dart';
import 'package:flutter/foundation.dart';

import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/platform/app_info_bridge.dart';
import 'package:tunnel_forge/core/platform/app_update_bridge.dart';
import 'package:tunnel_forge/core/storage/app_settings_models.dart';
import 'package:tunnel_forge/core/storage/app_settings_store.dart';
import 'package:tunnel_forge/features/app_update/data/app_update_service.dart';
import 'package:tunnel_forge/features/app_update/domain/app_update_models.dart';
import 'package:tunnel_forge/features/home/domain/home_models.dart';

sealed class AppUpdateEvent extends Equatable {
  const AppUpdateEvent();

  @override
  List<Object?> get props => const [];
}

final class AppUpdateStarted extends AppUpdateEvent {
  const AppUpdateStarted();
}

final class AppUpdateCheckRequested extends AppUpdateEvent {
  const AppUpdateCheckRequested({this.automatic = false});

  final bool automatic;

  @override
  List<Object?> get props => [automatic];
}

final class AppUpdateConsentGranted extends AppUpdateEvent {
  const AppUpdateConsentGranted();
}

final class AppUpdateAutoCheckChanged extends AppUpdateEvent {
  const AppUpdateAutoCheckChanged(this.enabled, {this.grantConsent = false});

  final bool enabled;
  final bool grantConsent;

  @override
  List<Object?> get props => [enabled, grantConsent];
}

final class AppUpdateDownloadRequested extends AppUpdateEvent {
  const AppUpdateDownloadRequested();
}

final class AppUpdateDownloadCancelled extends AppUpdateEvent {
  const AppUpdateDownloadCancelled();
}

final class AppUpdateIgnored extends AppUpdateEvent {
  const AppUpdateIgnored();
}

final class AppUpdateInstallRequested extends AppUpdateEvent {
  const AppUpdateInstallRequested();
}

final class AppUpdateDebugTestRequested extends AppUpdateEvent {
  const AppUpdateDebugTestRequested({this.automatic = false});

  final bool automatic;

  @override
  List<Object?> get props => [automatic];
}

final class _AppUpdateDownloadEventReceived extends AppUpdateEvent {
  const _AppUpdateDownloadEventReceived(this.event);

  final AppUpdateDownloadEvent event;

  @override
  List<Object?> get props => [event];
}

const bool _kDefaultUpdaterEnabled =
    !AppUpdateBridge.compileTimeUpdaterDisabled;

class AppUpdateState extends Equatable {
  const AppUpdateState({
    this.installedVersionLoaded = false,
    this.installedVersion,
    this.installedVersionError,
    this.installedSemanticVersion,
    this.updaterEnabled = _kDefaultUpdaterEnabled,
    this.autoUpdateCheckEnabled = false,
    this.updateCheckConsentGranted = false,
    this.status = AppUpdateStatus.idle,
    this.latestReleaseVersion,
    this.latestReleaseUrl,
    this.errorMessage,
    this.errorKind,
    this.errorStatusCode,
    this.promptId = 0,
    this.downloadState = const AppUpdateDownloadState(),
    this.message,
  });

  final bool installedVersionLoaded;
  final String? installedVersion;
  final String? installedVersionError;
  final SemanticVersion? installedSemanticVersion;
  final bool updaterEnabled;
  final bool autoUpdateCheckEnabled;
  final bool updateCheckConsentGranted;
  final AppUpdateStatus status;
  final String? latestReleaseVersion;
  final String? latestReleaseUrl;
  final String? errorMessage;
  final AppUpdateErrorKind? errorKind;
  final int? errorStatusCode;
  final int promptId;
  final AppUpdateDownloadState downloadState;
  final HomeMessage? message;

  AppUpdateState copyWith({
    bool? installedVersionLoaded,
    String? installedVersion,
    String? installedVersionError,
    bool clearInstalledVersionError = false,
    SemanticVersion? installedSemanticVersion,
    bool preserveInstalledSemanticVersion = true,
    bool? updaterEnabled,
    bool? autoUpdateCheckEnabled,
    bool? updateCheckConsentGranted,
    AppUpdateStatus? status,
    String? latestReleaseVersion,
    String? latestReleaseUrl,
    String? errorMessage,
    AppUpdateErrorKind? errorKind,
    int? errorStatusCode,
    bool clearErrorMessage = false,
    int? promptId,
    AppUpdateDownloadState? downloadState,
    HomeMessage? message,
    bool clearMessage = false,
  }) {
    return AppUpdateState(
      installedVersionLoaded:
          installedVersionLoaded ?? this.installedVersionLoaded,
      installedVersion: installedVersion ?? this.installedVersion,
      installedVersionError: clearInstalledVersionError
          ? null
          : (installedVersionError ?? this.installedVersionError),
      installedSemanticVersion: preserveInstalledSemanticVersion
          ? (installedSemanticVersion ?? this.installedSemanticVersion)
          : installedSemanticVersion,
      updaterEnabled: updaterEnabled ?? this.updaterEnabled,
      autoUpdateCheckEnabled:
          autoUpdateCheckEnabled ?? this.autoUpdateCheckEnabled,
      updateCheckConsentGranted:
          updateCheckConsentGranted ?? this.updateCheckConsentGranted,
      status: status ?? this.status,
      latestReleaseVersion: latestReleaseVersion ?? this.latestReleaseVersion,
      latestReleaseUrl: latestReleaseUrl ?? this.latestReleaseUrl,
      errorMessage: clearErrorMessage
          ? null
          : (errorMessage ?? this.errorMessage),
      errorKind: clearErrorMessage ? null : (errorKind ?? this.errorKind),
      errorStatusCode: clearErrorMessage
          ? null
          : (errorStatusCode ?? this.errorStatusCode),
      promptId: promptId ?? this.promptId,
      downloadState: downloadState ?? this.downloadState,
      message: clearMessage ? null : (message ?? this.message),
    );
  }

  @override
  List<Object?> get props => [
    installedVersionLoaded,
    installedVersion,
    installedVersionError,
    installedSemanticVersion,
    updaterEnabled,
    autoUpdateCheckEnabled,
    updateCheckConsentGranted,
    status,
    latestReleaseVersion,
    latestReleaseUrl,
    errorMessage,
    errorKind,
    errorStatusCode,
    promptId,
    downloadState,
    message,
  ];
}

/// Manages installed-version lookup, GitHub release checks, consent/auto-check
/// preferences, APK download/SHA-256 verification, and Android installer handoff.
class AppUpdateBloc extends Bloc<AppUpdateEvent, AppUpdateState> {
  AppUpdateBloc({
    required AppSettingsStore settingsStore,
    required AppInfoBridge appInfoBridge,
    required AppUpdateService updateService,
    required DiagnosticsLogStore logStore,
    bool? useDebugSelfUpdateForAutoCheck,
  }) : _settingsStore = settingsStore,
       _appInfoBridge = appInfoBridge,
       _updateService = updateService,
       _logStore = logStore,
       _useDebugSelfUpdateForAutoCheck =
           useDebugSelfUpdateForAutoCheck ?? kDebugMode,
       super(const AppUpdateState()) {
    on<AppUpdateStarted>(_onStarted);
    on<AppUpdateCheckRequested>(_onCheckRequested);
    on<AppUpdateConsentGranted>(_onConsentGranted);
    on<AppUpdateAutoCheckChanged>(_onAutoCheckChanged);
    on<AppUpdateDownloadRequested>(_onDownloadRequested);
    on<AppUpdateDownloadCancelled>(_onDownloadCancelled);
    on<AppUpdateIgnored>(_onIgnored);
    on<AppUpdateInstallRequested>(_onInstallRequested);
    on<AppUpdateDebugTestRequested>(_onDebugTestRequested);
    on<_AppUpdateDownloadEventReceived>(_onDownloadEventReceived);
    _downloadSubscription = _updateService.downloadEvents.listen((event) {
      if (!isClosed) {
        add(_AppUpdateDownloadEventReceived(event));
      }
    });
  }

  final AppSettingsStore _settingsStore;
  final AppInfoBridge _appInfoBridge;
  final AppUpdateService _updateService;
  final DiagnosticsLogStore _logStore;
  final bool _useDebugSelfUpdateForAutoCheck;
  StreamSubscription<AppUpdateDownloadEvent>? _downloadSubscription;
  int _messageId = 0;

  @override
  Future<void> close() async {
    await _downloadSubscription?.cancel();
    return super.close();
  }

  HomeMessage _nextMessage(String text, {bool error = false}) {
    _messageId += 1;
    return HomeMessage(id: _messageId, text: text, error: error);
  }

  void _log(LogLevel level, String message) {
    _logStore.logDart(level, 'settings_update', message);
  }

  Future<void> _onStarted(
    AppUpdateStarted event,
    Emitter<AppUpdateState> emit,
  ) async {
    final consentFuture = _settingsStore.loadUpdateCheckConsentGranted();
    final autoCheckFuture = _settingsStore.loadAutoUpdateCheckEnabled();
    final updaterEnabledFuture = _updateService.isUpdaterEnabled();
    final installedVersionFuture = _appInfoBridge.loadInstalledVersionInfo();
    final freshColdLaunchFuture = _updateService.consumeFreshColdLaunch();

    final updateCheckConsentGranted = await consentFuture;
    final autoUpdateCheckEnabled = await autoCheckFuture;
    final updaterEnabled =
        !AppUpdateBridge.compileTimeUpdaterDisabled &&
        await updaterEnabledFuture;

    emit(
      state.copyWith(
        updaterEnabled: updaterEnabled,
        autoUpdateCheckEnabled: updaterEnabled && autoUpdateCheckEnabled,
        updateCheckConsentGranted: updateCheckConsentGranted,
        clearErrorMessage: true,
      ),
    );

    final installedVersion = await installedVersionFuture;
    final isFreshColdLaunch = await freshColdLaunchFuture;
    if (installedVersion.errorReason != null) {
      _log(LogLevel.warning, 'version: ${installedVersion.errorReason!}');
    }
    emit(
      state.copyWith(
        installedVersion: installedVersion.displayVersion,
        installedVersionError: installedVersion.errorReason,
        clearInstalledVersionError: installedVersion.errorReason == null,
        installedSemanticVersion: installedVersion.semanticVersion,
        preserveInstalledSemanticVersion: false,
        installedVersionLoaded: true,
      ),
    );

    if (updaterEnabled && autoUpdateCheckEnabled) {
      if (!updateCheckConsentGranted) {
        _log(LogLevel.info, 'update: auto-check skipped (consent not granted)');
      } else if (!isFreshColdLaunch) {
        _log(
          LogLevel.info,
          'update: auto-check skipped (recovered from recent apps)',
        );
      } else if (_useDebugSelfUpdateForAutoCheck) {
        add(const AppUpdateDebugTestRequested(automatic: true));
      } else {
        add(const AppUpdateCheckRequested(automatic: true));
      }
    }
  }

  Future<void> _onCheckRequested(
    AppUpdateCheckRequested event,
    Emitter<AppUpdateState> emit,
  ) async {
    if (!state.updaterEnabled) return;
    final phase = state.downloadState.phase;
    if (phase == AppUpdateDialogPhase.downloading ||
        phase == AppUpdateDialogPhase.verifying) {
      return;
    }

    final checkKind = event.automatic ? 'auto-check' : 'check';
    if (!state.updateCheckConsentGranted) {
      emit(
        state.copyWith(status: AppUpdateStatus.idle, clearErrorMessage: true),
      );
      _log(
        LogLevel.info,
        'update: GitHub release check skipped until consent is granted.',
      );
      return;
    }

    _log(LogLevel.info, 'update: $checkKind started');
    emit(
      state.copyWith(status: AppUpdateStatus.loading, clearErrorMessage: true),
    );

    try {
      final release = await _updateService.fetchLatestRelease();
      final installedVersion = state.installedSemanticVersion;
      final status = switch (installedVersion?.compareTo(release.version)) {
        null => AppUpdateStatus.comparisonUnavailable,
        < 0 => AppUpdateStatus.updateAvailable,
        > 0 => AppUpdateStatus.aheadOfRelease,
        _ => AppUpdateStatus.upToDate,
      };
      final updateMessage = status == AppUpdateStatus.comparisonUnavailable
          ? (state.installedVersionError ??
                'Installed version unavailable, so this build cannot be compared.')
          : null;

      if (status == AppUpdateStatus.updateAvailable) {
        final supportedAbis = await _updateService.getSupportedAbis();
        final asset = release.selectApkAsset(supportedAbis);
        if (asset == null) {
          _log(
            LogLevel.info,
            'update: $checkKind found ${release.versionLabel} with no compatible APK asset',
          );
          emit(
            state.copyWith(
              status: AppUpdateStatus.error,
              latestReleaseVersion: release.versionLabel,
              latestReleaseUrl: release.htmlUrl,
              errorKind: AppUpdateErrorKind.noCompatibleApk,
              errorMessage:
                  'No compatible APK asset was found for this device.',
            ),
          );
          return;
        }

        final sha256 = await _updateService.resolveAssetSha256(release, asset);
        if (sha256 == null) {
          _log(
            LogLevel.info,
            'update: $checkKind found ${release.versionLabel} but SHA-256 is unavailable',
          );
          emit(
            state.copyWith(
              status: AppUpdateStatus.error,
              latestReleaseVersion: release.versionLabel,
              latestReleaseUrl: release.htmlUrl,
              errorKind: AppUpdateErrorKind.sha256Unavailable,
              errorMessage: 'SHA-256 checksum is unavailable for this release.',
            ),
          );
          return;
        }

        _log(
          LogLevel.info,
          'update: $checkKind update available installed=${state.installedVersion ?? 'unknown'} latest=${release.versionLabel} asset=${asset.name}',
        );
        emit(
          state.copyWith(
            status: AppUpdateStatus.updateAvailable,
            latestReleaseVersion: release.versionLabel,
            latestReleaseUrl: release.htmlUrl,
            clearErrorMessage: true,
            promptId: state.promptId + 1,
            downloadState: AppUpdateDownloadState(
              phase: AppUpdateDialogPhase.ready,
              releaseVersion: release.versionLabel,
              assetName: asset.name,
              downloadUrl: asset.downloadUrl,
              expectedSha256: sha256,
              totalBytes: asset.sizeBytes,
            ),
          ),
        );
        return;
      }

      emit(
        state.copyWith(
          status: status,
          latestReleaseVersion: release.versionLabel,
          latestReleaseUrl: release.htmlUrl,
          errorMessage: updateMessage,
          clearErrorMessage: updateMessage == null,
        ),
      );
      if (status == AppUpdateStatus.comparisonUnavailable) {
        _log(
          LogLevel.info,
          'update: $checkKind fetched ${release.versionLabel} but could not compare installed build. ${updateMessage ?? ''}'
              .trim(),
        );
      } else {
        _log(
          LogLevel.info,
          'update: $checkKind status=${status.name} latest=${release.versionLabel}',
        );
      }
    } on AppUpdateException catch (error) {
      _log(
        LogLevel.info,
        'update: $checkKind failed (${error.userMessage})${error.details == null ? '' : ' ${error.details!}'}',
      );
      emit(
        state.copyWith(
          status: AppUpdateStatus.error,
          errorMessage: error.userMessage,
          errorKind: error.kind,
          errorStatusCode: error.statusCode,
        ),
      );
    } catch (error) {
      _log(LogLevel.info, 'update: $checkKind unexpected failure $error');
      emit(
        state.copyWith(
          status: AppUpdateStatus.error,
          errorMessage: 'Unexpected error while checking GitHub Releases.',
          errorKind: AppUpdateErrorKind.unknown,
        ),
      );
    }
  }

  Future<void> _onConsentGranted(
    AppUpdateConsentGranted event,
    Emitter<AppUpdateState> emit,
  ) async {
    if (!state.updaterEnabled) return;
    await _settingsStore.saveUpdateCheckConsentGranted(true);
    _log(LogLevel.info, 'update: consent granted by user');
    emit(state.copyWith(updateCheckConsentGranted: true));
    add(const AppUpdateCheckRequested());
  }

  Future<void> _onAutoCheckChanged(
    AppUpdateAutoCheckChanged event,
    Emitter<AppUpdateState> emit,
  ) async {
    if (!state.updaterEnabled) return;
    var consentGranted = state.updateCheckConsentGranted;
    if (event.enabled && event.grantConsent && !consentGranted) {
      await _settingsStore.saveUpdateCheckConsentGranted(true);
      consentGranted = true;
    }
    await _settingsStore.saveAutoUpdateCheckEnabled(event.enabled);
    _log(
      LogLevel.info,
      'update: auto-check ${event.enabled ? 'enabled' : 'disabled'}',
    );
    emit(
      state.copyWith(
        autoUpdateCheckEnabled: event.enabled,
        updateCheckConsentGranted: consentGranted,
      ),
    );
  }

  Future<void> _onDownloadRequested(
    AppUpdateDownloadRequested event,
    Emitter<AppUpdateState> emit,
  ) async {
    if (!state.updaterEnabled) return;
    final current = state.downloadState;
    if (current.phase != AppUpdateDialogPhase.ready &&
        current.phase != AppUpdateDialogPhase.failed) {
      return;
    }
    final expectedSha256 = current.expectedSha256;
    final assetName = current.assetName;
    if (expectedSha256 == null || assetName == null) return;

    emit(
      state.copyWith(
        downloadState: current.copyWith(
          phase: AppUpdateDialogPhase.downloading,
          bytesReceived: 0,
          clearError: true,
        ),
      ),
    );

    try {
      if (current.isDebugTest) {
        _log(
          LogLevel.info,
          'update: debug update test copy started asset=$assetName',
        );
        await _updateService.startDebugSelfUpdateCopy(
          expectedSha256: expectedSha256,
        );
      } else {
        final downloadUrl = current.downloadUrl;
        if (downloadUrl == null) {
          emit(
            state.copyWith(
              downloadState: current.copyWith(
                phase: AppUpdateDialogPhase.failed,
                errorCode: 'invalid_url',
                errorMessage: 'Download URL is missing.',
              ),
            ),
          );
          return;
        }
        _log(LogLevel.info, 'update: download started asset=$assetName');
        await _updateService.startDownload(
          url: downloadUrl,
          fileName: assetName,
          expectedSha256: expectedSha256,
          sizeBytes: current.totalBytes > 0 ? current.totalBytes : null,
        );
      }
    } catch (error) {
      _log(LogLevel.info, 'update: download failed ($error)');
      emit(
        state.copyWith(
          downloadState: state.downloadState.copyWith(
            phase: AppUpdateDialogPhase.failed,
            errorCode: 'start_failed',
            errorMessage: error.toString(),
          ),
        ),
      );
    }
  }

  Future<void> _onDownloadCancelled(
    AppUpdateDownloadCancelled event,
    Emitter<AppUpdateState> emit,
  ) async {
    await _updateService.cancelDownload();
    _log(LogLevel.info, 'update: download cancelled');
    emit(state.copyWith(downloadState: const AppUpdateDownloadState()));
  }

  void _onIgnored(AppUpdateIgnored event, Emitter<AppUpdateState> emit) {
    final version = state.downloadState.releaseVersion;
    _log(
      LogLevel.info,
      'update: prompt ignored${version == null ? '' : ' version=$version'}',
    );
    emit(state.copyWith(downloadState: const AppUpdateDownloadState()));
  }

  Future<void> _onInstallRequested(
    AppUpdateInstallRequested event,
    Emitter<AppUpdateState> emit,
  ) async {
    if (!state.updaterEnabled) return;
    final current = state.downloadState;
    final canInstall =
        current.phase == AppUpdateDialogPhase.readyToInstall ||
        (current.phase == AppUpdateDialogPhase.failed &&
            current.errorCode == 'install_failed');
    if (!canInstall) return;
    final fileName = current.downloadedFileName;
    if (fileName == null || fileName.isEmpty) return;

    try {
      final launched = await _updateService.installApk(fileName);
      if (launched) {
        _log(
          LogLevel.info,
          'update: launched Android installer asset=$fileName',
        );
      } else {
        _log(
          LogLevel.info,
          'update: installer launch returned false asset=$fileName',
        );
        emit(
          state.copyWith(
            downloadState: current.copyWith(
              phase: AppUpdateDialogPhase.failed,
              errorCode: 'install_failed',
              errorMessage: 'Could not launch Android installer.',
            ),
          ),
        );
      }
    } catch (error) {
      _log(LogLevel.info, 'update: installer launch failed ($error)');
      emit(
        state.copyWith(
          downloadState: current.copyWith(
            phase: AppUpdateDialogPhase.failed,
            errorCode: 'install_failed',
            errorMessage: error.toString(),
          ),
        ),
      );
    }
  }

  Future<void> _onDebugTestRequested(
    AppUpdateDebugTestRequested event,
    Emitter<AppUpdateState> emit,
  ) async {
    if (!kDebugMode || !state.updaterEnabled) return;
    final currentPhase = state.downloadState.phase;
    if (currentPhase == AppUpdateDialogPhase.downloading ||
        currentPhase == AppUpdateDialogPhase.verifying) {
      return;
    }

    final prefix = event.automatic
        ? 'update: auto-check debug update test'
        : 'update: debug update test';
    try {
      final info = await _updateService.getDebugSelfApkInfo();
      if (info == null) {
        _log(LogLevel.info, '$prefix unavailable (no APK info)');
        if (!event.automatic) {
          emit(
            state.copyWith(
              message: _nextMessage(
                'Installed APK could not be read for update test.',
                error: true,
              ),
            ),
          );
        }
        return;
      }

      _log(
        LogLevel.info,
        '$prefix started asset=${info.fileName} bytes=${info.sizeBytes}',
      );
      emit(
        state.copyWith(
          promptId: state.promptId + 1,
          downloadState: AppUpdateDownloadState(
            phase: AppUpdateDialogPhase.ready,
            releaseVersion: '99.0.0-test',
            assetName: info.fileName,
            expectedSha256: info.sha256,
            totalBytes: info.sizeBytes,
            isDebugTest: true,
          ),
        ),
      );
    } catch (error) {
      _log(LogLevel.info, '$prefix failed ($error)');
      if (!event.automatic) {
        emit(
          state.copyWith(
            message: _nextMessage('Update test failed: $error', error: true),
          ),
        );
      }
    }
  }

  void _onDownloadEventReceived(
    _AppUpdateDownloadEventReceived event,
    Emitter<AppUpdateState> emit,
  ) {
    final current = state.downloadState;
    if (current.phase != AppUpdateDialogPhase.downloading &&
        current.phase != AppUpdateDialogPhase.verifying) {
      return;
    }
    final payload = event.event;
    switch (payload.phase) {
      case AppUpdateDownloadEventPhase.downloading:
        emit(
          state.copyWith(
            downloadState: current.copyWith(
              phase: AppUpdateDialogPhase.downloading,
              bytesReceived: payload.bytesReceived,
              totalBytes: payload.totalBytes > 0
                  ? payload.totalBytes
                  : current.totalBytes,
              clearError: true,
            ),
          ),
        );
      case AppUpdateDownloadEventPhase.verifying:
        emit(
          state.copyWith(
            downloadState: current.copyWith(
              phase: AppUpdateDialogPhase.verifying,
              bytesReceived: payload.bytesReceived > 0
                  ? payload.bytesReceived
                  : current.totalBytes,
              totalBytes: payload.totalBytes > 0
                  ? payload.totalBytes
                  : current.totalBytes,
              clearError: true,
            ),
          ),
        );
      case AppUpdateDownloadEventPhase.verified:
        final fileName = payload.fileName ?? current.assetName;
        _log(
          LogLevel.info,
          'update: SHA-256 verified asset=${fileName ?? 'apk'}',
        );
        emit(
          state.copyWith(
            downloadState: current.copyWith(
              phase: AppUpdateDialogPhase.readyToInstall,
              bytesReceived: payload.bytesReceived > 0
                  ? payload.bytesReceived
                  : current.totalBytes,
              totalBytes: payload.totalBytes > 0
                  ? payload.totalBytes
                  : current.totalBytes,
              downloadedFileName: fileName,
              clearError: true,
            ),
          ),
        );
      case AppUpdateDownloadEventPhase.cancelled:
        if (current.phase != AppUpdateDialogPhase.idle) {
          emit(state.copyWith(downloadState: const AppUpdateDownloadState()));
        }
      case AppUpdateDownloadEventPhase.failed:
        _log(
          LogLevel.info,
          'update: download failed code=${payload.errorCode ?? 'unknown'}',
        );
        emit(
          state.copyWith(
            downloadState: current.copyWith(
              phase: AppUpdateDialogPhase.failed,
              errorCode: payload.errorCode ?? 'unknown',
              errorMessage: payload.errorMessage,
            ),
          ),
        );
    }
  }
}
