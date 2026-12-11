import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_bloc/flutter_bloc.dart';

import 'package:tunnel_forge/app/ui/m3_surface_group.dart';
import 'package:tunnel_forge/features/app_selector/presentation/bloc/app_selector_bloc.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';

/// Full-screen picker for split-tunneling app selection.
class AppSelectorPage extends StatelessWidget {
  const AppSelectorPage({
    super.key,
    required this.title,
    required this.initialSelection,
    required this.loadApps,
    required this.loadIcon,
    this.description,
  });

  final String title;
  final String? description;
  final Set<String> initialSelection;
  final Future<List<CandidateApp>> Function() loadApps;
  final Future<Uint8List?> Function(String packageName) loadIcon;

  @override
  Widget build(BuildContext context) {
    return BlocProvider(
      create: (_) => AppSelectorBloc(
        loadApps: loadApps,
        initialSelection: Set<String>.from(initialSelection),
      )..add(const AppSelectorStarted()),
      child: _AppSelectorView(
        title: title,
        description: description,
        loadIcon: loadIcon,
      ),
    );
  }
}

class _AppSelectorView extends StatefulWidget {
  const _AppSelectorView({
    required this.title,
    required this.loadIcon,
    this.description,
  });

  final String title;
  final String? description;
  final Future<Uint8List?> Function(String packageName) loadIcon;

  @override
  State<_AppSelectorView> createState() => _AppSelectorViewState();
}

class _AppSelectorViewState extends State<_AppSelectorView> {
  final TextEditingController _searchController = TextEditingController();

  @override
  void dispose() {
    _searchController.dispose();
    _selectorIconCache.clear();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final tt = Theme.of(context).textTheme;
    final highContrast = MediaQuery.highContrastOf(context);
    final t = AppL10n.of(context);
    return BlocBuilder<AppSelectorBloc, AppSelectorState>(
      builder: (context, state) {
        final filtered = state.filteredApps;
        final searchBorder = OutlineInputBorder(
          borderRadius: BorderRadius.circular(999),
          borderSide: highContrast
              ? BorderSide(color: cs.outline, width: 1.5)
              : BorderSide.none,
        );
        return Scaffold(
          appBar: AppBar(
            title: Text(widget.title),
            leading: Padding(
              padding: const EdgeInsetsDirectional.only(start: 8),
              child: Center(
                child: IconButton.filledTonal(
                  icon: const Icon(Icons.close),
                  style: IconButton.styleFrom(
                    backgroundColor: cs.surfaceContainerHigh,
                    foregroundColor: cs.onSurface,
                  ),
                  onPressed: () => Navigator.of(context).pop(),
                  tooltip: t.cancel,
                ),
              ),
            ),
            actions: [
              Center(
                child: PopupMenuButton<String>(
                  icon: const Icon(Icons.more_vert),
                  style: IconButton.styleFrom(
                    backgroundColor: cs.surfaceContainerHigh,
                    foregroundColor: cs.onSurface,
                  ),
                  onSelected: (action) {
                    if (action == 'clear') {
                      context.read<AppSelectorBloc>().add(
                        const AppSelectorClearAllRequested(),
                      );
                    } else if (action == 'all') {
                      context.read<AppSelectorBloc>().add(
                        const AppSelectorSelectAllRequested(),
                      );
                    }
                  },
                  itemBuilder: (ctx) => [
                    PopupMenuItem(value: 'all', child: Text(t.selectAll)),
                    PopupMenuItem(value: 'clear', child: Text(t.clearAll)),
                  ],
                ),
              ),
              const SizedBox(width: 4),
              Padding(
                padding: const EdgeInsetsDirectional.only(end: 12),
                child: FilledButton(
                  onPressed: () => Navigator.of(
                    context,
                  ).pop(Set<String>.from(state.selected)),
                  child: Text(t.done),
                ),
              ),
            ],
          ),
          body: Column(
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 4, 16, 10),
                child: TextField(
                  controller: _searchController,
                  onChanged: (value) => context.read<AppSelectorBloc>().add(
                    AppSelectorQueryChanged(value),
                  ),
                  decoration: InputDecoration(
                    hintText: t.searchApps,
                    prefixIcon: const Icon(Icons.search, size: 22),
                    suffixIcon: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        if (state.selected.isNotEmpty)
                          Padding(
                            padding: const EdgeInsetsDirectional.only(end: 6),
                            child: Semantics(
                              label: t.selectedCount(state.selected.length),
                              child: ExcludeSemantics(
                                child: Container(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 10,
                                    vertical: 4,
                                  ),
                                  decoration: ShapeDecoration(
                                    color: cs.primaryContainer,
                                    shape: const StadiumBorder(),
                                  ),
                                  child: Text(
                                    '${state.selected.length}',
                                    style: tt.labelSmall?.copyWith(
                                      color: cs.onPrimaryContainer,
                                      fontWeight: FontWeight.w700,
                                    ),
                                  ),
                                ),
                              ),
                            ),
                          ),
                        if (state.query.isNotEmpty)
                          IconButton(
                            tooltip: t.clear,
                            onPressed: () {
                              _searchController.clear();
                              context.read<AppSelectorBloc>().add(
                                const AppSelectorQueryChanged(''),
                              );
                            },
                            icon: const Icon(Icons.close),
                          ),
                      ],
                    ),
                    isDense: true,
                    filled: true,
                    fillColor: cs.surfaceContainerHigh,
                    border: searchBorder,
                    enabledBorder: searchBorder,
                    focusedBorder: searchBorder.copyWith(
                      borderSide: BorderSide(color: cs.primary, width: 1.6),
                    ),
                  ),
                ),
              ),
              Expanded(
                child: Builder(
                  builder: (context) {
                    if (state.loading) {
                      return Center(
                        child: Semantics(
                          label: t.loading,
                          child: const CircularProgressIndicator(),
                        ),
                      );
                    }
                    if (state.apps.isEmpty) {
                      return Center(
                        child: SingleChildScrollView(
                          padding: const EdgeInsets.all(24),
                          child: Semantics(
                            liveRegion: true,
                            child: Text(
                              t.noLaunchableApps,
                              textAlign: TextAlign.center,
                              style: tt.bodyLarge?.copyWith(
                                color: cs.onSurfaceVariant,
                              ),
                            ),
                          ),
                        ),
                      );
                    }
                    if (filtered.isEmpty) {
                      return Center(
                        child: Semantics(
                          liveRegion: true,
                          child: Text(t.noMatches, style: tt.bodyLarge),
                        ),
                      );
                    }
                    return ListView.builder(
                      padding: const EdgeInsets.fromLTRB(16, 4, 16, 20),
                      itemCount:
                          filtered.length +
                          (widget.description == null ? 0 : 1),
                      itemBuilder: (_, index) {
                        if (widget.description != null && index == 0) {
                          return Padding(
                            padding: const EdgeInsets.fromLTRB(4, 2, 4, 10),
                            child: Text(
                              widget.description!,
                              style: tt.bodyMedium?.copyWith(
                                color: cs.onSurfaceVariant,
                              ),
                            ),
                          );
                        }
                        final appIndex =
                            index - (widget.description == null ? 0 : 1);
                        final app = filtered[appIndex];
                        final selected = state.selected.contains(
                          app.packageName,
                        );
                        return Padding(
                          padding: const EdgeInsets.only(bottom: kM3GroupGap),
                          child: Material(
                            color: cs.surfaceContainer,
                            surfaceTintColor: Colors.transparent,
                            shape: m3GroupItemShape(
                              appIndex,
                              filtered.length,
                              side: m3GroupBorderSide(context),
                            ),
                            clipBehavior: Clip.antiAlias,
                            child: SwitchListTile(
                              secondary: ExcludeSemantics(
                                child: _SelectorAppIcon(
                                  key: ValueKey<String>(app.packageName),
                                  packageName: app.packageName,
                                  loadIcon: widget.loadIcon,
                                ),
                              ),
                              title: Text(
                                app.label,
                                maxLines: 2,
                                overflow: TextOverflow.ellipsis,
                              ),
                              subtitle: Text(
                                app.packageName,
                                maxLines: 2,
                                overflow: TextOverflow.ellipsis,
                                style: tt.bodySmall,
                              ),
                              value: selected,
                              onChanged: (next) =>
                                  context.read<AppSelectorBloc>().add(
                                    AppSelectorToggled(
                                      packageName: app.packageName,
                                      selected: next,
                                    ),
                                  ),
                            ),
                          ),
                        );
                      },
                    );
                  },
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}

/// In-memory icon cache so scrolling the list does not refetch the same package.
final Map<String, Uint8List?> _selectorIconCache = {};

class _SelectorAppIcon extends StatefulWidget {
  const _SelectorAppIcon({
    super.key,
    required this.packageName,
    required this.loadIcon,
  });

  final String packageName;
  final Future<Uint8List?> Function(String packageName) loadIcon;

  @override
  State<_SelectorAppIcon> createState() => _SelectorAppIconState();
}

class _SelectorAppIconState extends State<_SelectorAppIcon> {
  Uint8List? _bytes;
  bool _done = false;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void didUpdateWidget(covariant _SelectorAppIcon oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.packageName != widget.packageName) {
      _bytes = null;
      _done = false;
      _load();
    }
  }

  Future<void> _load() async {
    final key = widget.packageName;
    if (_selectorIconCache.containsKey(key)) {
      if (!mounted) return;
      setState(() {
        _bytes = _selectorIconCache[key];
        _done = true;
      });
      return;
    }
    final bytes = await widget.loadIcon(key);
    _selectorIconCache[key] = bytes;
    if (!mounted || key != widget.packageName) return;
    setState(() {
      _bytes = bytes;
      _done = true;
    });
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    if (!_done) {
      return Container(
        width: 40,
        height: 40,
        decoration: BoxDecoration(
          color: cs.surfaceContainerHigh,
          borderRadius: BorderRadius.circular(14),
        ),
        alignment: Alignment.center,
        child: SizedBox(
          width: 18,
          height: 18,
          child: CircularProgressIndicator(strokeWidth: 2, color: cs.primary),
        ),
      );
    }
    if (_bytes != null && _bytes!.isNotEmpty) {
      return ClipRRect(
        borderRadius: BorderRadius.circular(14),
        child: Container(
          width: 40,
          height: 40,
          color: cs.surfaceContainerHigh,
          child: Image.memory(_bytes!, fit: BoxFit.cover),
        ),
      );
    }
    return Container(
      width: 40,
      height: 40,
      decoration: BoxDecoration(
        color: cs.surfaceContainerHigh,
        borderRadius: BorderRadius.circular(14),
      ),
      alignment: Alignment.center,
      child: Icon(Icons.apps_outlined, color: cs.onSurfaceVariant, size: 22),
    );
  }
}
