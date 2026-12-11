import 'package:material_ui/material_ui.dart';

import 'package:tunnel_forge/app/ui/m3_surface_group.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

/// Shared selectable card tile used by Onboarding and the language picker.
class LanguageChoiceTile extends StatelessWidget {
  const LanguageChoiceTile({
    super.key,
    required this.locale,
    required this.title,
    required this.selected,
    required this.onTap,
    this.shape,
  });

  final Locale? locale;
  final String title;
  final bool selected;
  final VoidCallback onTap;
  final ShapeBorder? shape;

  @override
  Widget build(BuildContext context) {
    final colorScheme = Theme.of(context).colorScheme;
    final textTheme = Theme.of(context).textTheme;
    final highContrast = MediaQuery.highContrastOf(context);
    final backgroundColor = selected
        ? colorScheme.primaryContainer
        : colorScheme.surfaceContainer;
    final titleColor = selected
        ? colorScheme.onPrimaryContainer
        : colorScheme.onSurface;
    final effectiveShape =
        shape ??
        RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(kM3GroupOuterRadius),
          side: selected && highContrast
              ? BorderSide(color: colorScheme.primary, width: 1.5)
              : m3GroupBorderSide(context),
        );
    final direction = locale == null
        ? Directionality.of(context)
        : AppLanguageController.textDirectionFor(locale!);

    return Semantics(
      button: true,
      selected: selected,
      inMutuallyExclusiveGroup: true,
      child: Material(
        color: backgroundColor,
        surfaceTintColor: Colors.transparent,
        shape: effectiveShape,
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onTap,
          customBorder: effectiveShape,
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 54),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 14),
              child: Directionality(
                textDirection: direction,
                child: Row(
                  children: [
                    Expanded(
                      child: Text(
                        title,
                        textAlign: TextAlign.start,
                        style: textTheme.titleMedium?.copyWith(
                          color: titleColor,
                          fontWeight: selected
                              ? FontWeight.w700
                              : FontWeight.w600,
                        ),
                      ),
                    ),
                    if (selected) ...[
                      const SizedBox(width: 12),
                      Icon(
                        Icons.check_rounded,
                        size: 20,
                        color: colorScheme.onPrimaryContainer,
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// Opens a scrollable, searchable bottom sheet listing System default and all
/// locales discovered in [AppLocalizations.supportedLocales].
Future<void> showLanguagePickerSheet(
  BuildContext context, {
  required Locale? selectedLocale,
  required ValueChanged<Locale?> onSelected,
  bool? showSearchOverride,
}) {
  final theme = Theme.of(context);
  final sheetColor =
      theme.bottomSheetTheme.backgroundColor ??
      theme.colorScheme.surfaceContainerLow;
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    showDragHandle: true,
    useRootNavigator: true,
    useSafeArea: true,
    sheetAnimationStyle: MediaQuery.disableAnimationsOf(context)
        ? AnimationStyle.noAnimation
        : null,
    backgroundColor: sheetColor,
    builder: (_) => _LanguagePickerSheet(
      selectedLocale: selectedLocale,
      onSelected: onSelected,
      showSearchOverride: showSearchOverride,
    ),
  );
}

class _LanguagePickerSheet extends StatefulWidget {
  const _LanguagePickerSheet({
    required this.selectedLocale,
    required this.onSelected,
    this.showSearchOverride,
  });

  final Locale? selectedLocale;
  final ValueChanged<Locale?> onSelected;
  final bool? showSearchOverride;

  @override
  State<_LanguagePickerSheet> createState() => _LanguagePickerSheetState();
}

class _LanguagePickerSheetState extends State<_LanguagePickerSheet> {
  final TextEditingController _searchController = TextEditingController();
  String _query = '';

  @override
  void dispose() {
    _searchController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = AppL10n.of(context);
    final colorScheme = Theme.of(context).colorScheme;
    final textTheme = Theme.of(context).textTheme;
    final locales = AppLocalizations.supportedLocales;
    final showSearch = widget.showSearchOverride ?? (locales.length >= 6);
    final normalizedQuery = _query.trim().toLowerCase();
    final showSystemDefault =
        normalizedQuery.isEmpty ||
        t.systemDefaultLanguage.toLowerCase().contains(normalizedQuery) ||
        t.systemDefaultLanguageSubtitle.toLowerCase().contains(normalizedQuery);
    final filteredLocales = locales
        .where((locale) {
          if (normalizedQuery.isEmpty) return true;
          final nativeName = AppLanguageController.nativeNameFor(
            locale,
          ).toLowerCase();
          final tag = AppLanguageController.localeTag(locale).toLowerCase();
          return nativeName.contains(normalizedQuery) ||
              tag.contains(normalizedQuery);
        })
        .toList(growable: false);

    final maxHeight = MediaQuery.sizeOf(context).height * 0.72;
    final selectedTag = widget.selectedLocale == null
        ? null
        : AppLanguageController.localeTag(widget.selectedLocale!);
    final highContrast = MediaQuery.highContrastOf(context);
    final searchBorder = OutlineInputBorder(
      borderRadius: BorderRadius.circular(999),
      borderSide: highContrast
          ? BorderSide(color: colorScheme.outline, width: 1.5)
          : BorderSide.none,
    );
    final totalOptions = (showSystemDefault ? 1 : 0) + filteredLocales.length;
    final side = m3GroupBorderSide(context);

    return SafeArea(
      child: ConstrainedBox(
        constraints: BoxConstraints(maxHeight: maxHeight),
        child: Padding(
          padding: EdgeInsets.fromLTRB(
            16,
            0,
            16,
            16 + MediaQuery.viewInsetsOf(context).bottom,
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Padding(
                padding: const EdgeInsets.only(bottom: 12),
                child: Semantics(
                  header: true,
                  child: Text(
                    t.chooseLanguage,
                    style: textTheme.titleLarge?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
              ),
              if (showSearch) ...[
                TextField(
                  key: const Key('language_picker_search_field'),
                  controller: _searchController,
                  onChanged: (value) => setState(() => _query = value),
                  decoration: InputDecoration(
                    hintText: t.searchLanguages,
                    prefixIcon: const Icon(Icons.search),
                    filled: true,
                    fillColor: colorScheme.surfaceContainerHigh,
                    border: searchBorder,
                    enabledBorder: searchBorder,
                    focusedBorder: searchBorder.copyWith(
                      borderSide: BorderSide(
                        color: colorScheme.primary,
                        width: 1.6,
                      ),
                    ),
                    suffixIcon: _query.isEmpty
                        ? null
                        : IconButton(
                            tooltip: t.clear,
                            onPressed: () {
                              _searchController.clear();
                              setState(() => _query = '');
                            },
                            icon: const Icon(Icons.close),
                          ),
                  ),
                ),
                const SizedBox(height: 12),
              ],
              Flexible(
                child: totalOptions == 0
                    ? Padding(
                        padding: const EdgeInsets.symmetric(vertical: 24),
                        child: Semantics(
                          liveRegion: true,
                          child: Text(
                            t.noLanguagesMatch,
                            textAlign: TextAlign.center,
                            style: textTheme.bodyMedium?.copyWith(
                              color: colorScheme.onSurfaceVariant,
                            ),
                          ),
                        ),
                      )
                    : ListView(
                        shrinkWrap: true,
                        children: [
                          if (showSystemDefault) ...[
                            LanguageChoiceTile(
                              key: const Key('language_option_system'),
                              locale: null,
                              title: t.systemDefaultLanguage,
                              selected: selectedTag == null,
                              shape: m3GroupItemShape(
                                0,
                                totalOptions,
                                side: side,
                              ),
                              onTap: () {
                                widget.onSelected(null);
                                Navigator.of(context).pop();
                              },
                            ),
                            if (filteredLocales.isNotEmpty)
                              const SizedBox(height: kM3GroupGap),
                          ],
                          for (var i = 0; i < filteredLocales.length; i++) ...[
                            LanguageChoiceTile(
                              key: Key(
                                'language_option_${AppLanguageController.localeTag(filteredLocales[i])}',
                              ),
                              locale: filteredLocales[i],
                              title: AppLanguageController.nativeNameFor(
                                filteredLocales[i],
                              ),
                              selected:
                                  selectedTag ==
                                  AppLanguageController.localeTag(
                                    filteredLocales[i],
                                  ),
                              shape: m3GroupItemShape(
                                (showSystemDefault ? 1 : 0) + i,
                                totalOptions,
                                side: side,
                              ),
                              onTap: () {
                                widget.onSelected(filteredLocales[i]);
                                Navigator.of(context).pop();
                              },
                            ),
                            if (i < filteredLocales.length - 1)
                              const SizedBox(height: kM3GroupGap),
                          ],
                        ],
                      ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
