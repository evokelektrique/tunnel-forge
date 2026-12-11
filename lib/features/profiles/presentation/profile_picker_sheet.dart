import 'dart:async';

import 'package:file_picker/file_picker.dart';
import 'package:intl/intl.dart';
import 'package:flutter/gestures.dart'
    show
        GestureDisposition,
        GestureMultiDragStartCallback,
        MultiDragGestureRecognizer,
        MultiDragPointerState,
        computeHitSlop,
        kLongPressTimeout,
        kTouchSlop;
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_bloc/flutter_bloc.dart';

import 'package:tunnel_forge/app/theme/app_theme.dart';
import 'package:tunnel_forge/app/ui/app_scaffold_messenger.dart';
import 'package:tunnel_forge/app/ui/m3_surface_group.dart';
import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/features/home/domain/home_models.dart';
import 'package:tunnel_forge/features/home/domain/log_redaction.dart';
import 'package:tunnel_forge/features/profiles/data/certificate_parser.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/data/profile_transfer_contract.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_transfer.dart';
import 'package:tunnel_forge/features/profiles/presentation/bloc/profile_form_bloc.dart';
import 'package:tunnel_forge/features/profiles/presentation/bloc/profiles_bloc.dart';
import 'package:tunnel_forge/features/profiles/presentation/profile_editor_sheet.dart';
import 'package:tunnel_forge/features/subscriptions/domain/subscription_models.dart';
import 'package:tunnel_forge/features/subscriptions/presentation/subscription_editor_view.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

/// Bottom sheet listing saved profiles with select, edit, delete, and import actions.
class ProfilePickerSheet extends StatefulWidget {
  static const AnimationStyle _kSheetAnimationStyle = AnimationStyle(
    duration: Duration(milliseconds: 360),
    reverseDuration: Duration(milliseconds: 260),
  );

  const ProfilePickerSheet({
    super.key,
    required this.profilesBloc,
    required this.store,
    this.certificateParser,
    this.logStore,
    this.isTunnelActive,
  });

  final ProfilesBloc profilesBloc;
  final ProfileStore store;
  final CertificateParser? certificateParser;
  final DiagnosticsLogStore? logStore;
  final bool Function()? isTunnelActive;

  static Future<String?> show(
    BuildContext context, {
    required ProfilesBloc profilesBloc,
    required ProfileStore store,
    CertificateParser? certificateParser,
    DiagnosticsLogStore? logStore,
    bool Function()? isTunnelActive,
  }) {
    final theme = Theme.of(context);
    final sheetColor =
        theme.bottomSheetTheme.backgroundColor ??
        theme.colorScheme.surfaceContainerLow;
    return showModalBottomSheet<String>(
      context: context,
      isScrollControlled: true,
      showDragHandle: true,
      useRootNavigator: true,
      useSafeArea: true,
      sheetAnimationStyle: MediaQuery.disableAnimationsOf(context)
          ? AnimationStyle.noAnimation
          : _kSheetAnimationStyle,
      backgroundColor: sheetColor,
      builder: (sheetContext) => BlocProvider.value(
        value: profilesBloc,
        child: ProfilePickerSheet(
          profilesBloc: profilesBloc,
          store: store,
          certificateParser: certificateParser,
          logStore: logStore,
          isTunnelActive: isTunnelActive,
        ),
      ),
    );
  }

  @override
  State<ProfilePickerSheet> createState() => _ProfilePickerSheetState();
}

class _ProfilePickerSheetState extends State<ProfilePickerSheet>
    with TickerProviderStateMixin {
  static const Color _kFavoriteStarLight = Color(0xFF9A5B00);
  static const Color _kFavoriteStarDark = Color(0xFFF5C249);
  static const BoxConstraints _kCompactButtonConstraints = BoxConstraints(
    minWidth: 48,
    minHeight: 48,
  );
  static const EdgeInsets _kCompactButtonPadding = EdgeInsets.all(12);

  _ProfileSheetMode _mode = _ProfileSheetMode.list;
  String? _editingProfileId;
  int _editorSession = 0;
  Subscription? _editingSubscription;
  int _subscriptionEditorSession = 0;
  int _lastHandledSubmissionId = 0;
  TabController? _tabController;
  String? _selectedSubscriptionId;
  bool _initializedSelectedTab = false;
  bool _multiSelectMode = false;
  final Set<String> _selectedProfileIds = <String>{};

  ProfilesBloc get _profilesBloc => widget.profilesBloc;

  @override
  void initState() {
    super.initState();
    final initialState = _profilesBloc.state;
    _lastHandledSubmissionId = initialState.subscriptionSubmissionId;
    _syncTabs(initialState, initial: true);
  }

  @override
  void dispose() {
    _tabController?.removeListener(_handleTabChanged);
    _tabController?.dispose();
    super.dispose();
  }

  void _syncTabs(ProfilesState state, {bool initial = false}) {
    final subs = state.subscriptions;
    if (subs.isEmpty) {
      _selectedSubscriptionId = null;
      _tabController?.removeListener(_handleTabChanged);
      _tabController?.dispose();
      _tabController = null;
      return;
    }

    if (initial || !_initializedSelectedTab) {
      _initializedSelectedTab = true;
      final activeId = state.activeProfileId;
      if (activeId != null) {
        for (final profile in state.profiles) {
          if (profile.id == activeId) {
            final subId = profile.subscriptionId;
            if (subId != null && subs.any((s) => s.id == subId)) {
              _selectedSubscriptionId = subId;
            }
            break;
          }
        }
      }
    } else if (_selectedSubscriptionId != null &&
        !subs.any((s) => s.id == _selectedSubscriptionId)) {
      _selectedSubscriptionId = null;
    }

    final totalLength = 1 + subs.length;
    final rawIndex = _selectedSubscriptionId == null
        ? 0
        : subs.indexWhere((s) => s.id == _selectedSubscriptionId) + 1;
    final targetIndex = rawIndex.clamp(0, totalLength - 1);

    if (_tabController == null || _tabController!.length != totalLength) {
      _tabController?.removeListener(_handleTabChanged);
      _tabController?.dispose();
      _tabController = TabController(
        length: totalLength,
        initialIndex: targetIndex,
        vsync: this,
      )..addListener(_handleTabChanged);
    } else if (_tabController!.index != targetIndex) {
      _tabController!.index = targetIndex;
    }
  }

  void _handleTabChanged() {
    final controller = _tabController;
    if (controller == null) return;
    final subs = _profilesBloc.state.subscriptions;
    final idx = controller.index;
    final nextId = (idx <= 0 || idx > subs.length) ? null : subs[idx - 1].id;
    if (nextId == _selectedSubscriptionId) return;
    setState(() {
      _selectedSubscriptionId = nextId;
      _multiSelectMode = false;
      _selectedProfileIds.clear();
    });
  }

  List<Profile> _visibleProfiles(ProfilesState state) {
    if (state.subscriptions.isEmpty) return state.profiles;
    return state.profiles
        .where((p) => p.subscriptionId == _selectedSubscriptionId)
        .toList();
  }

  bool _isMultiSelect(List<Profile> visibleProfiles) =>
      _multiSelectMode && visibleProfiles.isNotEmpty;

  Set<String> _activeSelection(List<Profile> profiles) {
    if (_selectedProfileIds.isEmpty) return const <String>{};
    final existingIds = profiles.map((p) => p.id).toSet();
    return _selectedProfileIds.intersection(existingIds);
  }

  List<String> _orderedSelectedIds(List<Profile> profiles) {
    final selected = _activeSelection(profiles);
    return profiles
        .where((p) => selected.contains(p.id))
        .map((p) => p.id)
        .toList();
  }

  void _exitMultiSelect() {
    if (!_multiSelectMode && _selectedProfileIds.isEmpty) return;
    setState(() {
      _multiSelectMode = false;
      _selectedProfileIds.clear();
    });
  }

  void _enterMultiSelect(String id) {
    setState(() {
      _multiSelectMode = true;
      _selectedProfileIds.add(id);
    });
  }

  void _toggleSelection(String id, List<Profile> profiles) {
    setState(() {
      final validIds = profiles.map((p) => p.id).toSet();
      _selectedProfileIds.retainAll(validIds);
      if (!_selectedProfileIds.remove(id)) {
        _selectedProfileIds.add(id);
      }
      if (_selectedProfileIds.isEmpty) {
        _multiSelectMode = false;
      }
    });
  }

  void _toggleSelectAll(List<Profile> profiles, bool allSelected) {
    setState(() {
      _selectedProfileIds.clear();
      if (!allSelected) {
        _selectedProfileIds.addAll(profiles.map((p) => p.id));
      }
    });
  }

  void _openEditor({String? profileId}) {
    setState(() {
      _mode = _ProfileSheetMode.editor;
      _editingProfileId = profileId;
      _editorSession += 1;
    });
  }

  void _openSubscriptionEditor({Subscription? subscription}) {
    setState(() {
      _mode = _ProfileSheetMode.subscriptionEditor;
      _editingSubscription = subscription;
      _subscriptionEditorSession += 1;
    });
  }

  void _closeEditor() {
    if (!mounted) return;
    FocusScope.of(context).unfocus();
    setState(() {
      _mode = _ProfileSheetMode.list;
      _editingProfileId = null;
      _editingSubscription = null;
    });
  }

  Future<void> _selectProfile(String id) async {
    Navigator.of(context).pop(id);
    _profilesBloc.add(ProfilesSelectionChanged(id));
  }

  Future<void> _refreshProfiles({
    required String savedProfileId,
    required String? preferredActiveId,
    String? editedProfileId,
  }) async {
    final refreshResult = _profilesBloc.stream
        .firstWhere((state) {
          final activeMatches = preferredActiveId == null
              ? state.activeProfileId == null
              : state.activeProfileId == preferredActiveId;
          return !state.loading &&
              activeMatches &&
              state.profiles.any((profile) => profile.id == savedProfileId);
        })
        .timeout(const Duration(seconds: 5));
    _profilesBloc.add(
      ProfilesRefreshRequested(
        preferredActiveId: preferredActiveId,
        editedProfileId: editedProfileId,
      ),
    );
    try {
      await refreshResult;
    } on TimeoutException {
      if (!mounted) return;
      showAppSnackBar(
        context,
        AppL10n.of(context).profileRefreshTimedOut,
        error: true,
      );
    }
  }

  Future<void> _importTransfer(IncomingProfileTransfer transfer) async {
    final initialMessageId = _profilesBloc.state.message?.id ?? 0;
    final importResult = _profilesBloc.stream
        .firstWhere((state) {
          return !state.loading &&
              state.message != null &&
              state.message!.id > initialMessageId;
        })
        .timeout(const Duration(seconds: 30));
    _profilesBloc.add(
      ProfilesImportRequested(
        ImportTransferRequest(
          transfer: transfer,
          selectAsLastProfile:
              _profilesBloc.state.selectImportedProfileWhenIdle,
        ),
      ),
    );
    try {
      await importResult;
      if (mounted) setState(() {});
    } on TimeoutException {
      if (!mounted) return;
      showAppSnackBar(
        context,
        AppL10n.of(context).profileImportTimedOut,
        error: true,
      );
    } on StateError {
      // Stream closed while importing (e.g. sheet disposed).
    }
  }

  Future<void> _importTransferBatch(
    List<IncomingProfileTransfer> transfers, {
    ProfileBatchImportOrigin origin = ProfileBatchImportOrigin.clipboard,
  }) async {
    final initialMessageId = _profilesBloc.state.message?.id ?? 0;
    final timeoutSeconds = (5 + transfers.length).clamp(5, 30);
    final importResult = _profilesBloc.stream
        .firstWhere((state) {
          return !state.loading &&
              state.message != null &&
              state.message!.id > initialMessageId;
        })
        .timeout(Duration(seconds: timeoutSeconds));
    _profilesBloc.add(
      ProfilesImportBatchRequested(
        transfers,
        selectAsLastProfile: _profilesBloc.state.selectImportedProfileWhenIdle,
        origin: origin,
      ),
    );
    try {
      await importResult;
      if (mounted) setState(() {});
    } on TimeoutException {
      if (!mounted) return;
      showAppSnackBar(
        context,
        AppL10n.of(context).profileImportTimedOut,
        error: true,
      );
    } on StateError {
      // Stream closed while batch import was pending.
    }
  }

  Future<void> _importFromFile() async {
    try {
      final files = await FilePicker.pickFiles(
        type: FileType.custom,
        allowedExtensions: const [ProfileTransferEnvelope.fileExtension],
      );
      if (!mounted || files.isEmpty) return;

      final t = AppL10n.of(context);
      final transfers = <IncomingProfileTransfer>[];
      for (final file in files) {
        final knownSize = file.lengthSync();
        if (knownSize != null &&
            knownSize > ProfileTransferEnvelope.maxFileBytes) {
          transfers.add(
            IncomingProfileTransfer.fromPickedTfpBytes(
              fileName: file.name,
              bytes: null,
              knownSize: knownSize,
              l10n: t,
              onRejected: (reason) => widget.logStore?.logDart(
                LogLevel.warning,
                'profiles',
                'Profile import failed origin=file file=${quoteLogValue(file.name)} reason=$reason',
              ),
            ),
          );
          continue;
        }
        try {
          final bytes = await file.readAsBytes();
          if (!mounted) return;
          transfers.add(
            IncomingProfileTransfer.fromPickedTfpBytes(
              fileName: file.name,
              bytes: bytes,
              knownSize: knownSize,
              l10n: t,
              onRejected: (reason) => widget.logStore?.logDart(
                LogLevel.warning,
                'profiles',
                'Profile import failed origin=file file=${quoteLogValue(file.name)} reason=$reason',
              ),
            ),
          );
        } catch (error) {
          widget.logStore?.logDart(
            LogLevel.warning,
            'profiles',
            'Profile import failed origin=file file=${quoteLogValue(file.name)} reason=${error.runtimeType}',
          );
          transfers.add(
            IncomingProfileTransfer(
              type: ProfileTransferContract.typeError,
              message: t.couldNotImportTfp,
              source: file.name,
            ),
          );
        }
      }
      if (!mounted || transfers.isEmpty) return;
      if (transfers.length == 1) {
        await _importTransfer(transfers.single);
      } else {
        await _importTransferBatch(
          transfers,
          origin: ProfileBatchImportOrigin.tfpFiles,
        );
      }
    } catch (error) {
      widget.logStore?.logDart(
        LogLevel.warning,
        'profiles',
        'Profile import failed origin=file reason=${error.runtimeType}',
      );
      if (!mounted) return;
      showAppSnackBar(
        context,
        AppL10n.of(context).couldNotImportTfp,
        error: true,
      );
    }
  }

  Future<void> _importFromClipboard() async {
    try {
      final data = await Clipboard.getData('text/plain');
      final text = data?.text?.trim() ?? '';
      if (text.isEmpty) {
        widget.logStore?.logDart(
          LogLevel.debug,
          'profiles',
          'Profile clipboard import skipped: clipboard empty',
        );
        if (!mounted) return;
        showAppSnackBar(
          context,
          AppL10n.of(context).clipboardEmpty,
          error: true,
        );
        return;
      }
      final uriPrefix = '${ProfileTransferEnvelope.uriScheme}://';
      final lines = text
          .split(RegExp(r'\r?\n'))
          .map((line) => line.trim())
          .where((line) => line.isNotEmpty)
          .toList();
      if (lines.length > 1 && lines.first.toLowerCase().startsWith(uriPrefix)) {
        await _importTransferBatch([
          for (final line in lines)
            IncomingProfileTransfer(
              type: ProfileTransferContract.typeTfUri,
              data: line,
              source: 'Clipboard',
            ),
        ]);
        return;
      }
      final IncomingProfileTransfer transfer;
      if (text.toLowerCase().startsWith(uriPrefix)) {
        transfer = IncomingProfileTransfer(
          type: ProfileTransferContract.typeTfUri,
          data: text,
          source: 'Clipboard',
        );
      } else {
        final envelopes = ProfileTransferEnvelope.fromFileJsonList(text);
        transfer = IncomingProfileTransfer(
          type: ProfileTransferContract.typeTfpJson,
          data: envelopes.length == 1
              ? envelopes.single.toFileJson()
              : ProfileTransferEnvelope.toBundleFileJson(envelopes),
          source: 'Clipboard',
        );
      }
      await _importTransfer(transfer);
    } on FormatException catch (error) {
      widget.logStore?.logDart(
        LogLevel.warning,
        'profiles',
        'Profile import failed origin=clipboard reason=${error.runtimeType}',
      );
      if (!mounted) return;
      final t = AppL10n.of(context);
      final userMessage = error is ProfileTransferFormatException
          ? error.localizedMessage(t)
          : t.clipboardInvalidProfile;
      showAppSnackBar(context, userMessage, error: true);
    } catch (error) {
      widget.logStore?.logDart(
        LogLevel.warning,
        'profiles',
        'Profile import failed origin=clipboard reason=${error.runtimeType}',
      );
      if (!mounted) return;
      showAppSnackBar(
        context,
        AppL10n.of(context).couldNotImportClipboard,
        error: true,
      );
    }
  }

  Future<bool> _confirmDeleteProfiles(List<String> ids) async {
    final uniqueIds = ids.where((id) => id.isNotEmpty).toSet().toList();
    if (uniqueIds.isEmpty) return false;
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) {
        final t = AppL10n.of(ctx);
        return AlertDialog(
          title: Text(t.deleteProfilesQuestion(uniqueIds.length)),
          content: Text(t.deleteProfilesBody(uniqueIds.length)),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: Text(t.cancel),
            ),
            FilledButton(
              style: FilledButton.styleFrom(
                backgroundColor: Theme.of(ctx).colorScheme.error,
                foregroundColor: Theme.of(ctx).colorScheme.onError,
              ),
              onPressed: () => Navigator.pop(ctx, true),
              child: Text(t.delete),
            ),
          ],
        );
      },
    );
    if (ok != true || !mounted) return false;
    final initialMessageId = _profilesBloc.state.message?.id ?? 0;
    final deleteResult = _profilesBloc.stream
        .firstWhere((state) {
          final remaining = state.profiles.map((p) => p.id).toSet();
          final deletedAll =
              !state.loading &&
              uniqueIds.every((id) => !remaining.contains(id));
          final failed =
              !state.loading &&
              uniqueIds.any(remaining.contains) &&
              state.message != null &&
              state.message!.error &&
              state.message!.id > initialMessageId;
          return deletedAll || failed;
        })
        .timeout(const Duration(seconds: 5));
    _profilesBloc.add(
      uniqueIds.length == 1
          ? ProfilesDeleteRequested(uniqueIds.single)
          : ProfilesDeleteMultipleRequested(uniqueIds),
    );
    try {
      final state = await deleteResult;
      final remaining = state.profiles.map((p) => p.id).toSet();
      final deletedAll = uniqueIds.every((id) => !remaining.contains(id));
      if (mounted) {
        setState(() {
          _selectedProfileIds.removeAll(uniqueIds);
          if (deletedAll || remaining.isEmpty) {
            _multiSelectMode = false;
          }
        });
      }
      return deletedAll;
    } on TimeoutException {
      return false;
    }
  }

  void _copySelectedLinks(List<Profile> profiles) {
    final ids = _orderedSelectedIds(profiles);
    if (ids.isEmpty) return;
    _profilesBloc.add(
      ids.length == 1
          ? ProfilesCopyShareLinkRequested(ids.single)
          : ProfilesCopyShareLinksRequested(ids),
    );
  }

  Future<void> _exportSelectedFiles(List<Profile> profiles) async {
    final ids = _orderedSelectedIds(profiles);
    if (ids.isEmpty) return;
    if (ids.length == 1) {
      _profilesBloc.add(ProfilesExportFileRequested(ids.single));
      return;
    }
    final combinedFileName = ProfileTransferEnvelope.combinedExportFileNameFor(
      ids.length,
    );
    final combined = await showDialog<bool>(
      context: context,
      builder: (ctx) {
        final t = AppL10n.of(ctx);
        return AlertDialog(
          scrollable: true,
          title: Text(t.exportTfp),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(t.chooseExportFormat),
              const SizedBox(height: 12),
              ListTile(
                contentPadding: EdgeInsets.zero,
                leading: const Icon(Icons.inventory_2_outlined),
                title: Text(t.combinedTfpFile(combinedFileName)),
                onTap: () => Navigator.pop(ctx, true),
              ),
              ListTile(
                contentPadding: EdgeInsets.zero,
                leading: const Icon(Icons.file_copy_outlined),
                title: Text(t.separateTfpFiles(ids.length)),
                onTap: () => Navigator.pop(ctx, false),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: Text(t.cancel),
            ),
          ],
        );
      },
    );
    if (combined == null || !mounted) return;
    _profilesBloc.add(ProfilesExportFilesRequested(ids, combined: combined));
  }

  Widget _buildHeader(
    BuildContext context,
    ProfilesState state,
    List<Profile> visibleProfiles,
    Set<String> selectedIds,
  ) {
    final theme = Theme.of(context);
    final cs = theme.colorScheme;
    final tt = theme.textTheme;
    final t = AppL10n.of(context);
    final isMultiSelect = _isMultiSelect(visibleProfiles);
    final hasSelection = selectedIds.isNotEmpty;
    final allSelected =
        visibleProfiles.isNotEmpty &&
        selectedIds.length == visibleProfiles.length;
    const compactConstraints = _kCompactButtonConstraints;
    const compactPadding = _kCompactButtonPadding;

    final addButton = PopupMenuButton<_AddProfileAction>(
      tooltip: t.addProfile,
      icon: const Icon(Icons.add),
      style: IconButton.styleFrom(
        backgroundColor: cs.primaryContainer,
        foregroundColor: cs.onPrimaryContainer,
      ),
      onSelected: (action) async {
        _exitMultiSelect();
        switch (action) {
          case _AddProfileAction.create:
            _openEditor();
            break;
          case _AddProfileAction.addSubscription:
            _openSubscriptionEditor();
            break;
          case _AddProfileAction.importFile:
            await _importFromFile();
            break;
          case _AddProfileAction.importClipboard:
            await _importFromClipboard();
            break;
        }
      },
      itemBuilder: (context) => [
        PopupMenuItem<_AddProfileAction>(
          value: _AddProfileAction.create,
          child: _PopupMenuIconLabel(
            icon: Icons.add_circle_outline,
            label: t.createNewProfile,
          ),
        ),
        PopupMenuItem<_AddProfileAction>(
          value: _AddProfileAction.addSubscription,
          child: _PopupMenuIconLabel(
            icon: Icons.rss_feed_outlined,
            label: t.addSubscriptionUrl,
          ),
        ),
        PopupMenuItem<_AddProfileAction>(
          value: _AddProfileAction.importFile,
          child: _PopupMenuIconLabel(
            icon: Icons.file_upload_outlined,
            label: t.importFromFile,
          ),
        ),
        PopupMenuItem<_AddProfileAction>(
          value: _AddProfileAction.importClipboard,
          child: _PopupMenuIconLabel(
            icon: Icons.content_paste_outlined,
            label: t.importFromClipboard,
          ),
        ),
      ],
    );

    if (!isMultiSelect) {
      return Padding(
        padding: const EdgeInsets.fromLTRB(20, 0, 12, 8),
        child: Row(
          children: [
            Expanded(
              child: Semantics(
                header: true,
                child: Text(t.profiles, style: tt.titleLarge),
              ),
            ),
            addButton,
          ],
        ),
      );
    }

    return Container(
      margin: const EdgeInsets.fromLTRB(16, 0, 16, 8),
      padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 2),
      decoration: BoxDecoration(
        color: cs.surfaceContainerHigh,
        borderRadius: BorderRadius.circular(20),
        border: MediaQuery.highContrastOf(context)
            ? Border.all(color: cs.outline, width: 1.2)
            : null,
      ),
      child: Row(
        children: [
          IconButton(
            key: const Key('multi_select_close'),
            tooltip: t.cancel,
            constraints: compactConstraints,
            padding: compactPadding,
            icon: const Icon(Icons.close),
            onPressed: _exitMultiSelect,
          ),
          Expanded(
            child: Semantics(
              liveRegion: true,
              child: Text(
                t.selectedCount(selectedIds.length),
                style: tt.titleMedium,
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ),
          IconButton(
            key: const Key('multi_select_toggle_all'),
            tooltip: allSelected ? t.clearAll : t.selectAll,
            constraints: compactConstraints,
            padding: compactPadding,
            icon: Icon(
              allSelected ? Icons.deselect_outlined : Icons.select_all_outlined,
            ),
            onPressed: state.loading
                ? null
                : () => _toggleSelectAll(visibleProfiles, allSelected),
          ),
          IconButton(
            key: const Key('multi_select_delete'),
            tooltip: t.delete,
            constraints: compactConstraints,
            padding: compactPadding,
            icon: Icon(
              Icons.delete_outline,
              color: state.loading || !hasSelection ? null : cs.error,
            ),
            onPressed: state.loading || !hasSelection
                ? null
                : () => _confirmDeleteProfiles(
                    _orderedSelectedIds(visibleProfiles),
                  ),
          ),
          PopupMenuButton<_MultiSelectOverflowAction>(
            key: const Key('multi_select_more'),
            tooltip: t.moreActions,
            enabled: !state.loading && hasSelection,
            icon: const Icon(Icons.more_vert),
            onSelected: (action) async {
              switch (action) {
                case _MultiSelectOverflowAction.copyShareLinks:
                  _copySelectedLinks(visibleProfiles);
                  break;
                case _MultiSelectOverflowAction.exportFile:
                  await _exportSelectedFiles(visibleProfiles);
                  break;
              }
            },
            itemBuilder: (context) => [
              PopupMenuItem<_MultiSelectOverflowAction>(
                key: const Key('multi_select_copy'),
                value: _MultiSelectOverflowAction.copyShareLinks,
                child: _PopupMenuIconLabel(
                  icon: Icons.copy_all_outlined,
                  label: t.copyShareLinks,
                ),
              ),
              PopupMenuItem<_MultiSelectOverflowAction>(
                key: const Key('multi_select_export'),
                value: _MultiSelectOverflowAction.exportFile,
                child: _PopupMenuIconLabel(
                  icon: Icons.file_download_outlined,
                  label: t.exportTfp,
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _reorderProxyDecorator(
    Widget child,
    int index,
    Animation<double> animation,
  ) {
    final theme = Theme.of(context);
    final sheetColor =
        theme.bottomSheetTheme.backgroundColor ??
        theme.colorScheme.surfaceContainerLow;
    return AnimatedBuilder(
      animation: animation,
      builder: (context, child) {
        final elev = 4.0 * Curves.easeInOut.transform(animation.value);
        return Material(elevation: elev, color: sheetColor, child: child);
      },
      child: child,
    );
  }

  Widget _buildReorderableSection(
    BuildContext context, {
    required ProfilesState state,
    required List<Profile> visibleProfiles,
    required List<Profile> section,
    required bool favoritesSection,
    required Set<String> selectedIds,
    required bool isMultiSelect,
    required bool atFavoriteLimit,
    required bool filterBySubscription,
    required String? subscriptionId,
  }) {
    final theme = Theme.of(context);
    final cs = theme.colorScheme;
    final t = AppL10n.of(context);
    final canReorder = section.length > 1;

    return SliverReorderableList(
      itemCount: section.length,
      proxyDecorator: _reorderProxyDecorator,
      onReorderStart: (_) => unawaited(HapticFeedback.mediumImpact()),
      onReorderItem: (oldIndex, newIndex) => _profilesBloc.add(
        ProfilesGroupReordered(
          favoritesSection: favoritesSection,
          oldIndex: oldIndex,
          newIndex: newIndex,
          subscriptionId: subscriptionId,
          filterBySubscription: filterBySubscription,
        ),
      ),
      itemBuilder: (context, i) {
        final profile = section[i];
        final isActive = profile.id == state.activeProfileId;
        final isChecked = selectedIds.contains(profile.id);
        final starColor = profile.favorite
            ? (theme.brightness == Brightness.light
                  ? _kFavoriteStarLight
                  : _kFavoriteStarDark)
            : (atFavoriteLimit
                  ? cs.onSurface.withValues(alpha: 0.38)
                  : cs.onSurfaceVariant);

        return ReorderableDelayedDragStartListener(
          key: ValueKey<String>(profile.id),
          index: i,
          enabled: isMultiSelect && canReorder && !state.loading,
          child: Padding(
            padding: EdgeInsets.fromLTRB(
              16,
              i == 0 ? 4 : 0,
              16,
              i == section.length - 1 ? 6 : kM3GroupGap,
            ),
            child: Material(
              color: (isMultiSelect ? isChecked : isActive)
                  ? cs.primaryContainer
                  : cs.surfaceContainer,
              surfaceTintColor: Colors.transparent,
              shape: m3GroupItemShape(
                i,
                section.length,
                side: m3GroupBorderSide(context),
              ),
              clipBehavior: Clip.antiAlias,
              child: _HoldToSelectTile(
                index: i,
                canReorder: canReorder,
                enabled: !state.loading,
                multiSelect: isMultiSelect,
                checked: isChecked,
                active: isActive,
                title: profile.displayName,
                subtitle: profile.server,
                protocol: profile.protocol,
                onHoldTriggered: () => _enterMultiSelect(profile.id),
                onTap: () {
                  if (isMultiSelect) {
                    _toggleSelection(profile.id, visibleProfiles);
                  } else {
                    _selectProfile(profile.id);
                  }
                },
                trailing: isMultiSelect
                    ? null
                    : Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          IconButton(
                            key: ValueKey<String>(
                              'favorite_button_${profile.id}',
                            ),
                            tooltip: profile.favorite
                                ? t.removeFromFavorites
                                : t.addToFavorites,
                            constraints: _kCompactButtonConstraints,
                            padding: _kCompactButtonPadding,
                            icon: Icon(
                              profile.favorite
                                  ? Icons.star_rounded
                                  : Icons.star_border_rounded,
                              color: starColor,
                            ),
                            onPressed: state.loading
                                ? null
                                : () => _profilesBloc.add(
                                    ProfilesFavoriteToggled(profile.id),
                                  ),
                          ),
                          PopupMenuButton<_ProfileTileAction>(
                            tooltip: t.profileActions,
                            enabled: !state.loading,
                            onSelected: (action) async {
                              switch (action) {
                                case _ProfileTileAction.edit:
                                  _openEditor(profileId: profile.id);
                                  break;
                                case _ProfileTileAction.copyShareLink:
                                  _profilesBloc.add(
                                    ProfilesCopyShareLinkRequested(profile.id),
                                  );
                                  break;
                                case _ProfileTileAction.exportFile:
                                  _profilesBloc.add(
                                    ProfilesExportFileRequested(profile.id),
                                  );
                                  break;
                                case _ProfileTileAction.delete:
                                  await _confirmDeleteProfiles([profile.id]);
                                  break;
                              }
                            },
                            itemBuilder: (context) => [
                              PopupMenuItem<_ProfileTileAction>(
                                value: _ProfileTileAction.edit,
                                child: _PopupMenuIconLabel(
                                  icon: Icons.edit_outlined,
                                  label: t.editProfile,
                                ),
                              ),
                              PopupMenuItem<_ProfileTileAction>(
                                value: _ProfileTileAction.copyShareLink,
                                child: _PopupMenuIconLabel(
                                  icon: Icons.link_outlined,
                                  label: t.copyShareLink,
                                ),
                              ),
                              PopupMenuItem<_ProfileTileAction>(
                                value: _ProfileTileAction.exportFile,
                                child: _PopupMenuIconLabel(
                                  icon: Icons.file_download_outlined,
                                  label: t.exportTfp,
                                ),
                              ),
                              PopupMenuItem<_ProfileTileAction>(
                                value: _ProfileTileAction.delete,
                                child: _PopupMenuIconLabel(
                                  icon: Icons.delete_outline,
                                  label: t.deleteProfile,
                                  color: cs.error,
                                ),
                              ),
                            ],
                          ),
                        ],
                      ),
              ),
            ),
          ),
        );
      },
    );
  }

  String _formatSubscriptionTimestamp(BuildContext context, DateTime dt) {
    final local = dt.toLocal();
    final locale = Localizations.maybeLocaleOf(context)?.toLanguageTag();
    try {
      return DateFormat.yMMMd(locale).add_Hm().format(local);
    } catch (_) {
      return DateFormat('yyyy-MM-dd HH:mm').format(local);
    }
  }

  Future<void> _confirmDeleteSubscription(
    Subscription subscription,
    int profileCount,
  ) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) {
        final t = AppL10n.of(ctx);
        return AlertDialog(
          title: Text(t.deleteSubscriptionQuestion),
          content: Text(
            t.deleteSubscriptionBody(subscription.name, profileCount),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: Text(t.cancel),
            ),
            FilledButton(
              style: FilledButton.styleFrom(
                backgroundColor: Theme.of(ctx).colorScheme.error,
                foregroundColor: Theme.of(ctx).colorScheme.onError,
              ),
              onPressed: () => Navigator.pop(ctx, true),
              child: Text(t.delete),
            ),
          ],
        );
      },
    );
    if (ok != true || !mounted) return;
    _exitMultiSelect();
    _profilesBloc.add(ProfilesSubscriptionDeleteRequested(subscription.id));
  }

  Widget _buildSubscriptionStrip(
    BuildContext context,
    ProfilesState state,
    Subscription subscription,
    int profileCount,
  ) {
    final theme = Theme.of(context);
    final cs = theme.colorScheme;
    final tt = theme.textTheme;
    final t = AppL10n.of(context);
    final updating = state.updatingSubscriptionIds.contains(subscription.id);
    final lastUpdated = subscription.lastUpdatedAt;
    final updatedLabel = lastUpdated == null
        ? t.neverUpdated
        : t.lastUpdatedAt(_formatSubscriptionTimestamp(context, lastUpdated));
    final scheduleLabel = subscription.autoUpdate
        ? t.autoUpdateEvery(subscription.formatIntervalLabel(t))
        : t.autoUpdateOff;
    final errorText = subscription.localizedLastError(t);

    return Container(
      key: ValueKey<String>('subscription_header_${subscription.id}'),
      margin: const EdgeInsets.fromLTRB(16, 8, 16, 6),
      padding: const EdgeInsets.fromLTRB(16, 10, 8, 10),
      decoration: BoxDecoration(
        color: cs.surfaceContainerHigh,
        borderRadius: BorderRadius.circular(20),
        border: MediaQuery.highContrastOf(context)
            ? Border.all(color: cs.outline, width: 1.2)
            : null,
      ),
      child: Row(
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(
                  updatedLabel,
                  key: ValueKey<String>(
                    'subscription_last_updated_${subscription.id}',
                  ),
                  style: tt.bodySmall?.copyWith(color: cs.onSurface),
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                ),
                const SizedBox(height: 2),
                Text(
                  scheduleLabel,
                  style: tt.labelSmall?.copyWith(color: cs.onSurfaceVariant),
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                ),
                if (errorText != null) ...[
                  const SizedBox(height: 2),
                  Text(
                    errorText,
                    style: tt.labelSmall?.copyWith(color: cs.error),
                    maxLines: 3,
                    overflow: TextOverflow.ellipsis,
                  ),
                ],
              ],
            ),
          ),
          IconButton(
            key: ValueKey<String>('subscription_refresh_${subscription.id}'),
            tooltip: t.updateSubscription,
            constraints: _kCompactButtonConstraints,
            padding: _kCompactButtonPadding,
            onPressed: updating || state.loading
                ? null
                : () => _profilesBloc.add(
                    ProfilesSubscriptionSyncRequested(
                      subscription.id,
                      trigger: SubscriptionSyncTrigger.manual,
                    ),
                  ),
            icon: updating
                ? const ExcludeSemantics(
                    child: SizedBox(
                      width: 18,
                      height: 18,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    ),
                  )
                : const Icon(Icons.refresh),
          ),
          PopupMenuButton<_SubscriptionHeaderAction>(
            key: ValueKey<String>('subscription_actions_${subscription.id}'),
            tooltip: t.subscriptionActions,
            enabled: !updating && !state.loading,
            onSelected: (action) async {
              switch (action) {
                case _SubscriptionHeaderAction.edit:
                  _openSubscriptionEditor(subscription: subscription);
                  break;
                case _SubscriptionHeaderAction.delete:
                  await _confirmDeleteSubscription(subscription, profileCount);
                  break;
              }
            },
            itemBuilder: (context) => [
              PopupMenuItem<_SubscriptionHeaderAction>(
                value: _SubscriptionHeaderAction.edit,
                child: _PopupMenuIconLabel(
                  icon: Icons.edit_outlined,
                  label: t.editSubscription,
                ),
              ),
              PopupMenuItem<_SubscriptionHeaderAction>(
                value: _SubscriptionHeaderAction.delete,
                child: _PopupMenuIconLabel(
                  icon: Icons.delete_outline,
                  label: t.deleteSubscription,
                  color: cs.error,
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildList(BuildContext context, ProfilesState state) {
    final theme = Theme.of(context);
    final cs = theme.colorScheme;
    final tt = theme.textTheme;
    final t = AppL10n.of(context);
    final hasTabs = state.subscriptions.isNotEmpty && _tabController != null;
    final visibleProfiles = _visibleProfiles(state);
    final selectedIds = _activeSelection(visibleProfiles);
    final isMultiSelect = _isMultiSelect(visibleProfiles);
    final favorites = visibleProfiles.where((p) => p.favorite).toList();
    final others = visibleProfiles.where((p) => !p.favorite).toList();
    final atFavoriteLimit = favorites.length >= Profile.maxFavorites;

    Subscription? activeSubscription;
    if (hasTabs && _selectedSubscriptionId != null) {
      for (final sub in state.subscriptions) {
        if (sub.id == _selectedSubscriptionId) {
          activeSubscription = sub;
          break;
        }
      }
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _buildHeader(context, state, visibleProfiles, selectedIds),
        if (hasTabs)
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12),
            child: TabBar(
              key: const Key('profile_tabs'),
              controller: _tabController,
              isScrollable: true,
              tabAlignment: TabAlignment.start,
              indicatorPadding: const EdgeInsets.symmetric(
                horizontal: 2,
                vertical: 4,
              ),
              tabs: [
                Tab(key: const Key('profile_tab_local'), text: t.localTab),
                for (final sub in state.subscriptions)
                  Tab(
                    key: ValueKey<String>('profile_tab_${sub.id}'),
                    text: sub.name,
                  ),
              ],
            ),
          ),
        if (activeSubscription != null)
          _buildSubscriptionStrip(
            context,
            state,
            activeSubscription,
            visibleProfiles.length,
          ),
        if (state.loading)
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            child: Semantics(
              label: t.loading,
              child: const LinearProgressIndicator(),
            ),
          ),
        Expanded(
          child: visibleProfiles.isEmpty
              ? Padding(
                  padding: const EdgeInsets.fromLTRB(24, 16, 24, 32),
                  child: Text(
                    activeSubscription != null
                        ? t.noSubscriptionProfilesYet
                        : t.noProfilesYet,
                    style: tt.bodyMedium?.copyWith(color: cs.onSurfaceVariant),
                  ),
                )
              : CustomScrollView(
                  slivers: [
                    if (favorites.isNotEmpty)
                      _buildReorderableSection(
                        context,
                        state: state,
                        visibleProfiles: visibleProfiles,
                        section: favorites,
                        favoritesSection: true,
                        selectedIds: selectedIds,
                        isMultiSelect: isMultiSelect,
                        atFavoriteLimit: atFavoriteLimit,
                        filterBySubscription: hasTabs,
                        subscriptionId: _selectedSubscriptionId,
                      ),
                    if (favorites.isNotEmpty && others.isNotEmpty)
                      const SliverToBoxAdapter(
                        child: SizedBox(
                          height: 8,
                          key: Key('favorites_divider'),
                        ),
                      ),
                    if (others.isNotEmpty)
                      _buildReorderableSection(
                        context,
                        state: state,
                        visibleProfiles: visibleProfiles,
                        section: others,
                        favoritesSection: false,
                        selectedIds: selectedIds,
                        isMultiSelect: isMultiSelect,
                        atFavoriteLimit: atFavoriteLimit,
                        filterBySubscription: hasTabs,
                        subscriptionId: _selectedSubscriptionId,
                      ),
                  ],
                ),
        ),
      ],
    );
  }

  Widget _buildSubscriptionEditor(BuildContext context, ProfilesState state) {
    final editing = _editingSubscription;
    return SubscriptionEditorView(
      key: ValueKey<String>(
        'sub-editor:${editing?.id ?? 'new'}:$_subscriptionEditorSession',
      ),
      initialSubscription: editing,
      submitting: state.subscriptionSubmitting,
      onClose: _closeEditor,
      onSubmit:
          ({
            required name,
            required url,
            required autoUpdate,
            required updateIntervalMinutes,
            required intervalUnit,
            required urlChanged,
            required autoUpdateNewlyEnabled,
          }) {
            if (editing == null) {
              _profilesBloc.add(
                ProfilesSubscriptionAddRequested(
                  name: name,
                  url: url,
                  autoUpdate: autoUpdate,
                  updateIntervalMinutes: updateIntervalMinutes,
                  intervalUnit: intervalUnit,
                ),
              );
            } else {
              _profilesBloc.add(
                ProfilesSubscriptionEditRequested(
                  subscription: editing.copyWith(
                    name: name,
                    url: url,
                    autoUpdate: autoUpdate,
                    updateIntervalMinutes: updateIntervalMinutes,
                    intervalUnit: intervalUnit,
                  ),
                  urlChanged: urlChanged,
                  autoUpdateNewlyEnabled: autoUpdateNewlyEnabled,
                ),
              );
            }
          },
    );
  }

  Widget _buildEditor(BuildContext context) {
    return BlocProvider(
      key: ValueKey<String>(
        'editor:${_editingProfileId ?? 'draft'}:$_editorSession',
      ),
      create: (_) => ProfileFormBloc(
        widget.store,
        certificateParser: widget.certificateParser,
        logStore: widget.logStore,
        canSelectAsLastProfile: () =>
            _profilesBloc.state.selectImportedProfileWhenIdle ||
            _editingProfileId == _profilesBloc.state.activeProfileId,
      )..add(ProfileFormStarted(_editingProfileId)),
      child: ProfileEditorView(
        onClose: _closeEditor,
        onSaved: (profileId) async {
          final wasActive = profileId == _profilesBloc.state.activeProfileId;
          final tunnelActive = widget.isTunnelActive?.call() ?? false;
          final shouldSelect =
              _profilesBloc.state.selectImportedProfileWhenIdle || wasActive;
          final preferredActiveId = shouldSelect
              ? profileId
              : _profilesBloc.state.activeProfileId;
          await _refreshProfiles(
            savedProfileId: profileId,
            preferredActiveId: preferredActiveId,
            editedProfileId: wasActive ? profileId : null,
          );
          if (!mounted) return;
          showAppSnackBar(this.context, AppL10n.of(this.context).profileSaved);
          if (wasActive && tunnelActive) {
            Navigator.of(this.context).pop();
          } else {
            _closeEditor();
          }
        },
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final sheetColor =
        theme.bottomSheetTheme.backgroundColor ??
        theme.colorScheme.surfaceContainerLow;
    final listHeight = MediaQuery.sizeOf(context).height * 0.62;
    final editorHeight = MediaQuery.sizeOf(context).height * 0.9;
    final targetHeight = _mode == _ProfileSheetMode.list
        ? listHeight
        : editorHeight;

    final disableAnimations = MediaQuery.disableAnimationsOf(context);
    final modeTransitionDuration = disableAnimations
        ? Duration.zero
        : const Duration(milliseconds: 260);

    return SafeArea(
      child: Material(
        color: sheetColor,
        child: BlocConsumer<ProfilesBloc, ProfilesState>(
          bloc: _profilesBloc,
          listenWhen: (previous, current) =>
              previous.subscriptions != current.subscriptions ||
              previous.subscriptionSubmissionId !=
                  current.subscriptionSubmissionId,
          listener: (context, state) {
            if (state.subscriptionSubmissionId != _lastHandledSubmissionId) {
              _lastHandledSubmissionId = state.subscriptionSubmissionId;
              if (_mode == _ProfileSheetMode.subscriptionEditor &&
                  state.subscriptionSubmissionError == null) {
                final savedId = state.lastSavedSubscriptionId;
                if (savedId != null &&
                    state.subscriptions.any((s) => s.id == savedId)) {
                  _selectedSubscriptionId = savedId;
                  _initializedSelectedTab = true;
                }
                _syncTabs(state);
                _closeEditor();
                return;
              }
            }
            setState(() {
              _syncTabs(state);
            });
          },
          builder: (context, state) {
            final visibleProfiles = _visibleProfiles(state);
            final isMultiSelect =
                _mode == _ProfileSheetMode.list &&
                _isMultiSelect(visibleProfiles);
            return PopScope(
              canPop: !isMultiSelect && _mode == _ProfileSheetMode.list,
              onPopInvokedWithResult: (didPop, _) {
                if (didPop) return;
                if (_mode != _ProfileSheetMode.list) {
                  if (!state.subscriptionSubmitting) _closeEditor();
                } else if (isMultiSelect) {
                  _exitMultiSelect();
                }
              },
              child: () {
                final content = SizedBox(
                  height: targetHeight,
                  child: AnimatedSwitcher(
                    duration: modeTransitionDuration,
                    switchInCurve: Curves.easeOutCubic,
                    switchOutCurve: Curves.easeInCubic,
                    transitionBuilder: (child, animation) {
                      if (disableAnimations) return child;
                      final offset = Tween<Offset>(
                        begin: const Offset(0.08, 0),
                        end: Offset.zero,
                      ).animate(animation);
                      return FadeTransition(
                        opacity: animation,
                        child: SlideTransition(position: offset, child: child),
                      );
                    },
                    child: switch (_mode) {
                      _ProfileSheetMode.editor => KeyedSubtree(
                        key: const ValueKey<String>('profile-editor-mode'),
                        child: _buildEditor(context),
                      ),
                      _ProfileSheetMode.subscriptionEditor => KeyedSubtree(
                        key: const ValueKey<String>('subscription-editor-mode'),
                        child: _buildSubscriptionEditor(context, state),
                      ),
                      _ProfileSheetMode.list => KeyedSubtree(
                        key: const ValueKey<String>('profile-list-mode'),
                        child: _buildList(context, state),
                      ),
                    },
                  ),
                );
                if (disableAnimations) return content;
                return AnimatedSize(
                  duration: modeTransitionDuration,
                  curve: Curves.easeOutCubic,
                  alignment: Alignment.topCenter,
                  child: content,
                );
              }(),
            );
          },
        ),
      ),
    );
  }
}

class _HoldToSelectTile extends StatefulWidget {
  const _HoldToSelectTile({
    required this.index,
    required this.canReorder,
    required this.enabled,
    required this.multiSelect,
    required this.checked,
    required this.active,
    required this.title,
    required this.subtitle,
    required this.protocol,
    required this.onHoldTriggered,
    required this.onTap,
    this.trailing,
  });

  static const Duration holdDuration = kLongPressTimeout;

  final int index;
  final bool canReorder;
  final bool enabled;
  final bool multiSelect;
  final bool checked;
  final bool active;
  final String title;
  final String subtitle;
  final TunnelProtocol protocol;
  final VoidCallback onHoldTriggered;
  final VoidCallback onTap;
  final Widget? trailing;

  @override
  State<_HoldToSelectTile> createState() => _HoldToSelectTileState();
}

class _HoldToSelectTileState extends State<_HoldToSelectTile> {
  Timer? _holdTimer;
  int? _activePointer;
  Offset? _downPosition;
  bool _usingRecognizer = false;
  final Set<int> _ignoredPointers = <int>{};
  bool _suppressNextTap = false;

  @override
  void didUpdateWidget(covariant _HoldToSelectTile oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!widget.enabled) {
      _cancelHold();
    } else if (widget.multiSelect && !_usingRecognizer) {
      _cancelHold();
    }
  }

  @override
  void dispose() {
    _holdTimer?.cancel();
    super.dispose();
  }

  void _completeHold() {
    _holdTimer = null;
    if (_activePointer == null || !widget.enabled || widget.multiSelect) return;
    _activePointer = null;
    _downPosition = null;
    _suppressNextTap = true;
    unawaited(HapticFeedback.mediumImpact());
    widget.onHoldTriggered();
  }

  void _completeHoldFromRecognizer() {
    if (!mounted || !widget.enabled || widget.multiSelect) return;
    _activePointer = null;
    _downPosition = null;
    _usingRecognizer = false;
    unawaited(HapticFeedback.mediumImpact());
    widget.onHoldTriggered();
  }

  void _cancelHoldFromRecognizer() {
    if (!mounted) return;
    _cancelHold();
  }

  void _cancelHold() {
    _holdTimer?.cancel();
    _holdTimer = null;
    _activePointer = null;
    _downPosition = null;
    _usingRecognizer = false;
  }

  void _handleTrailingPointerDown(PointerDownEvent event) {
    _ignoredPointers.add(event.pointer);
  }

  void _handlePointerDown(PointerDownEvent event) {
    _suppressNextTap = false;
    if (_ignoredPointers.contains(event.pointer)) return;
    if (!widget.enabled || widget.multiSelect || _activePointer != null) return;
    _activePointer = event.pointer;
    _downPosition = event.position;
    final reorderableList = widget.canReorder
        ? SliverReorderableList.maybeOf(context)
        : null;
    _holdTimer?.cancel();
    if (reorderableList != null) {
      _usingRecognizer = true;
      reorderableList.startItemDragReorder(
        index: widget.index,
        event: event,
        recognizer: _HoldThenMoveDragRecognizer(
          delay: _HoldToSelectTile.holdDuration,
          onHoldTriggered: _completeHoldFromRecognizer,
          onHoldCancelled: _cancelHoldFromRecognizer,
          debugOwner: this,
        )..gestureSettings = MediaQuery.maybeGestureSettingsOf(context),
      );
      return;
    }
    _usingRecognizer = false;
    _holdTimer = Timer(_HoldToSelectTile.holdDuration, _completeHold);
  }

  void _handlePointerMove(PointerMoveEvent event) {
    if (_usingRecognizer ||
        event.pointer != _activePointer ||
        _downPosition == null) {
      return;
    }
    if ((event.position - _downPosition!).distance > kTouchSlop) {
      _cancelHold();
    }
  }

  void _handlePointerEnd(PointerEvent event) {
    _ignoredPointers.remove(event.pointer);
    if (event.pointer == _activePointer) {
      if (_usingRecognizer) {
        _activePointer = null;
        _downPosition = null;
        _usingRecognizer = false;
      } else {
        _cancelHold();
      }
    }
  }

  void _handleTap() {
    if (_suppressNextTap) {
      _suppressNextTap = false;
      return;
    }
    if (!widget.enabled) return;
    widget.onTap();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final cs = theme.colorScheme;
    final tt = theme.textTheme;
    final semanticColors =
        theme.extension<AppSemanticColors>() ??
        AppSemanticColors.fallback(theme.brightness);
    final isSelected = widget.multiSelect ? widget.checked : widget.active;

    return Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: _handlePointerDown,
      onPointerMove: _handlePointerMove,
      onPointerUp: _handlePointerEnd,
      onPointerCancel: _handlePointerEnd,
      child: Semantics(
        checked: widget.multiSelect ? widget.checked : null,
        onLongPress: widget.enabled && !widget.multiSelect
            ? widget.onHoldTriggered
            : null,
        child: ListTile(
          contentPadding: const EdgeInsetsDirectional.only(
            start: 16,
            end: 8,
            top: 4,
            bottom: 4,
          ),
          tileColor: Colors.transparent,
          selectedTileColor: Colors.transparent,
          selected: isSelected,
          leading: widget.multiSelect
              ? ExcludeSemantics(
                  child: Checkbox(
                    value: widget.checked,
                    onChanged: widget.enabled ? (_) => _handleTap() : null,
                  ),
                )
              : null,
          title: Wrap(
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 8,
            runSpacing: 4,
            children: [
              if (!widget.multiSelect && widget.active)
                ExcludeSemantics(
                  child: Container(
                    width: 8,
                    height: 8,
                    decoration: BoxDecoration(
                      color: semanticColors.connected,
                      shape: BoxShape.circle,
                    ),
                  ),
                ),
              Text(
                widget.title,
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: tt.titleSmall?.copyWith(
                  color: isSelected ? cs.onPrimaryContainer : cs.onSurface,
                  fontWeight: isSelected ? FontWeight.w700 : FontWeight.w600,
                ),
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                decoration: ShapeDecoration(
                  color: isSelected
                      ? cs.surface.withValues(alpha: 0.72)
                      : cs.surfaceContainerHighest,
                  shape: const StadiumBorder(),
                ),
                child: Text(
                  widget.protocol.shortLabel,
                  style: tt.labelSmall?.copyWith(
                    color: isSelected ? cs.onSurface : cs.onSurfaceVariant,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
            ],
          ),
          subtitle: Text(
            widget.subtitle,
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: tt.bodySmall?.copyWith(color: cs.onSurfaceVariant),
          ),
          trailing: widget.trailing == null
              ? null
              : Listener(
                  behavior: HitTestBehavior.translucent,
                  onPointerDown: _handleTrailingPointerDown,
                  child: widget.trailing,
                ),
          onTap: widget.enabled ? _handleTap : null,
        ),
      ),
    );
  }
}

/// Recognizes a long-press hold to enter multi-select and starts dragging only after
/// the pointer moves past touch slop so lifting immediately causes no bounce.
class _HoldThenMoveDragRecognizer extends MultiDragGestureRecognizer {
  _HoldThenMoveDragRecognizer({
    required this.delay,
    required this.onHoldTriggered,
    required this.onHoldCancelled,
    super.debugOwner,
  });

  final Duration delay;
  final VoidCallback onHoldTriggered;
  final VoidCallback onHoldCancelled;

  @override
  MultiDragPointerState createNewPointerState(PointerDownEvent event) {
    return _HoldThenMovePointerState(
      event.position,
      event.kind,
      gestureSettings,
      delay: delay,
      onHoldTriggered: onHoldTriggered,
      onHoldCancelled: onHoldCancelled,
    );
  }

  @override
  String get debugDescription => 'hold then move multidrag';
}

class _HoldThenMovePointerState extends MultiDragPointerState {
  _HoldThenMovePointerState(
    super.initialPosition,
    super.kind,
    super.gestureSettings, {
    required Duration delay,
    required this.onHoldTriggered,
    required this.onHoldCancelled,
  }) {
    _timer = Timer(delay, _delayPassed);
  }

  final VoidCallback onHoldTriggered;
  final VoidCallback onHoldCancelled;

  Timer? _timer;
  GestureMultiDragStartCallback? _starter;
  bool _holdCompleted = false;
  bool _notifiedCancel = false;
  Offset _deltaAtHoldComplete = Offset.zero;

  void _delayPassed() {
    _timer = null;
    _holdCompleted = true;
    _deltaAtHoldComplete = pendingDelta ?? Offset.zero;
    resolve(GestureDisposition.accepted);
    onHoldTriggered();
  }

  void _cancelHoldBeforeCompletion() {
    _timer?.cancel();
    _timer = null;
    if (!_holdCompleted && !_notifiedCancel) {
      _notifiedCancel = true;
      onHoldCancelled();
    }
  }

  @override
  void accepted(GestureMultiDragStartCallback starter) {
    _starter = starter;
  }

  @override
  void checkForResolutionAfterMove() {
    final delta = pendingDelta;
    if (delta == null) return;
    final slop = computeHitSlop(kind, gestureSettings);

    if (!_holdCompleted) {
      if (_timer != null && delta.distance > slop) {
        resolve(GestureDisposition.rejected);
        _cancelHoldBeforeCompletion();
      }
      return;
    }

    if (_starter != null) {
      final postHoldDelta = delta - _deltaAtHoldComplete;
      if (delta.distance > slop || postHoldDelta.distance > slop) {
        final starter = _starter!;
        _starter = null;
        starter(initialPosition);
      }
    }
  }

  @override
  void rejected() {
    _starter = null;
    _cancelHoldBeforeCompletion();
    super.rejected();
  }

  @override
  void dispose() {
    _starter = null;
    _cancelHoldBeforeCompletion();
    super.dispose();
  }
}

class _PopupMenuIconLabel extends StatelessWidget {
  const _PopupMenuIconLabel({
    required this.icon,
    required this.label,
    this.color,
  });

  final IconData icon;
  final String label;
  final Color? color;

  @override
  Widget build(BuildContext context) {
    final effectiveColor =
        color ?? Theme.of(context).colorScheme.onSurfaceVariant;
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Icon(icon, size: 20, color: effectiveColor),
        const SizedBox(width: 12),
        Flexible(
          child: Text(label, style: TextStyle(color: color)),
        ),
      ],
    );
  }
}

enum _AddProfileAction { create, addSubscription, importFile, importClipboard }

enum _MultiSelectOverflowAction { copyShareLinks, exportFile }

enum _ProfileTileAction { edit, copyShareLink, exportFile, delete }

enum _SubscriptionHeaderAction { edit, delete }

enum _ProfileSheetMode { list, editor, subscriptionEditor }
