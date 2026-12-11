import 'package:file_picker/file_picker.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_bloc/flutter_bloc.dart';

import 'package:tunnel_forge/app/ui/app_scaffold_messenger.dart';
import 'package:tunnel_forge/app/ui/m3_dropdown_field.dart';
import 'package:tunnel_forge/app/ui/m3_surface_group.dart';
import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/features/profiles/data/certificate_parser.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/presentation/bloc/profile_form_bloc.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

/// Modal sheet to view or edit one [Profile] and its stored secrets.
class ProfileEditorSheet extends StatelessWidget {
  static const AnimationStyle _kSheetAnimationStyle = AnimationStyle(
    duration: Duration(milliseconds: 360),
    reverseDuration: Duration(milliseconds: 260),
  );

  const ProfileEditorSheet({
    super.key,
    required this.profileId,
    required this.store,
    this.certificateParser,
    this.logStore,
  });

  final String profileId;
  final ProfileStore store;
  final CertificateParser? certificateParser;
  final DiagnosticsLogStore? logStore;

  static Future<bool> show(
    BuildContext context, {
    required String profileId,
    required ProfileStore store,
    CertificateParser? certificateParser,
    DiagnosticsLogStore? logStore,
  }) {
    final theme = Theme.of(context);
    final sheetColor =
        theme.bottomSheetTheme.backgroundColor ??
        theme.colorScheme.surfaceContainerLow;
    return showModalBottomSheet<bool>(
      context: context,
      isScrollControlled: true,
      showDragHandle: true,
      useRootNavigator: true,
      useSafeArea: true,
      sheetAnimationStyle: MediaQuery.disableAnimationsOf(context)
          ? AnimationStyle.noAnimation
          : _kSheetAnimationStyle,
      backgroundColor: sheetColor,
      builder: (ctx) => ProfileEditorSheet(
        profileId: profileId,
        store: store,
        certificateParser: certificateParser,
        logStore: logStore,
      ),
    ).then((value) => value ?? false);
  }

  @override
  Widget build(BuildContext context) {
    return BlocProvider(
      create: (_) => ProfileFormBloc(
        store,
        certificateParser: certificateParser,
        logStore: logStore,
      )..add(ProfileFormStarted(profileId)),
      child: ProfileEditorView(
        onClose: () => Navigator.of(context).pop(false),
        onSaved: (_) => Navigator.of(context).pop(true),
      ),
    );
  }
}

class ProfileEditorView extends StatefulWidget {
  const ProfileEditorView({
    super.key,
    required this.onClose,
    required this.onSaved,
  });

  final VoidCallback onClose;
  final ValueChanged<String> onSaved;

  @override
  State<ProfileEditorView> createState() => _ProfileEditorViewState();
}

class _ProfileEditorViewState extends State<ProfileEditorView>
    with SingleTickerProviderStateMixin {
  static const EdgeInsets _kSectionPadding = EdgeInsets.fromLTRB(
    16,
    16,
    16,
    20,
  );
  static const EdgeInsets _kTilePadding = EdgeInsets.fromLTRB(16, 12, 16, 12);

  late final TabController _tabController;
  late final TextEditingController _displayNameController;
  late final TextEditingController _serverController;
  late final TextEditingController _userController;
  late final TextEditingController _passwordController;
  late final TextEditingController _pskController;
  late final TextEditingController _dns1Controller;
  late final TextEditingController _dns2Controller;
  late final TextEditingController _mtuController;
  late final FocusNode _displayNameFocusNode;
  late final FocusNode _serverFocusNode;
  late final FocusNode _userFocusNode;
  late final FocusNode _passwordFocusNode;
  late final FocusNode _pskFocusNode;
  late final FocusNode _dns1FocusNode;
  late final FocusNode _dns2FocusNode;
  late final FocusNode _mtuFocusNode;
  late final List<FocusNode> _textInputFocusNodes;
  bool _anyTextInputFocused = false;
  bool _pickingCert = false;
  bool _passwordVisible = false;
  bool _pskVisible = false;
  int _lastMessageId = 0;
  int _lastPassphraseRequestId = 0;
  String? _hydratedProfileId;

  @override
  void initState() {
    super.initState();
    _tabController = TabController(length: 3, vsync: this);
    _displayNameController = TextEditingController();
    _serverController = TextEditingController();
    _userController = TextEditingController();
    _passwordController = TextEditingController();
    _pskController = TextEditingController();
    _dns1Controller = TextEditingController();
    _dns2Controller = TextEditingController();
    _mtuController = TextEditingController();
    _displayNameFocusNode = FocusNode();
    _serverFocusNode = FocusNode();
    _userFocusNode = FocusNode();
    _passwordFocusNode = FocusNode();
    _pskFocusNode = FocusNode();
    _dns1FocusNode = FocusNode();
    _dns2FocusNode = FocusNode();
    _mtuFocusNode = FocusNode();
    _textInputFocusNodes = [
      _displayNameFocusNode,
      _serverFocusNode,
      _userFocusNode,
      _passwordFocusNode,
      _pskFocusNode,
      _dns1FocusNode,
      _dns2FocusNode,
      _mtuFocusNode,
    ];
    for (final node in _textInputFocusNodes) {
      node.addListener(_handleAnyTextInputFocusChanged);
    }
  }

  @override
  void dispose() {
    for (final node in _textInputFocusNodes) {
      node
        ..removeListener(_handleAnyTextInputFocusChanged)
        ..dispose();
    }
    _tabController.dispose();
    _displayNameController.dispose();
    _serverController.dispose();
    _userController.dispose();
    _passwordController.dispose();
    _pskController.dispose();
    _dns1Controller.dispose();
    _dns2Controller.dispose();
    _mtuController.dispose();
    super.dispose();
  }

  void _handleAnyTextInputFocusChanged() {
    final focused = _textInputFocusNodes.any((node) => node.hasFocus);
    if (focused == _anyTextInputFocused || !mounted) return;
    setState(() => _anyTextInputFocused = focused);
  }

  void _syncController(TextEditingController controller, String value) {
    if (controller.text == value) return;
    controller.value = TextEditingValue(
      text: value,
      selection: TextSelection.collapsed(offset: value.length),
    );
  }

  /// Absorbs horizontal drags on unfocused text fields so tab swipes never
  /// interfere with text selection or horizontal cursor scrolling.
  Widget _guardTextFieldFromTabSwipe({
    required FocusNode focusNode,
    required Widget child,
  }) {
    return GestureDetector(
      behavior: HitTestBehavior.translucent,
      excludeFromSemantics: true,
      onHorizontalDragStart: focusNode.hasFocus ? null : (_) {},
      onHorizontalDragUpdate: focusNode.hasFocus ? null : (_) {},
      onHorizontalDragEnd: focusNode.hasFocus ? null : (_) {},
      child: child,
    );
  }

  Widget _sectionHeader(BuildContext context, String text) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsetsDirectional.fromSTEB(6, 2, 6, 8),
      child: Semantics(
        header: true,
        child: Text(
          text,
          style: theme.textTheme.labelLarge?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
            fontWeight: FontWeight.w600,
          ),
        ),
      ),
    );
  }

  Widget _sectionTitle(BuildContext context, String text) {
    final theme = Theme.of(context);
    return Text(
      text,
      style: theme.textTheme.titleMedium?.copyWith(
        fontWeight: FontWeight.w500,
        color: theme.colorScheme.onSurface,
      ),
    );
  }

  Widget _hairlineDivider(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Divider(
      height: 1,
      thickness: 1,
      color: MediaQuery.highContrastOf(context)
          ? cs.outline
          : cs.outlineVariant.withValues(alpha: 0.6),
    );
  }

  Widget _sectionSubtitle(BuildContext context, String text) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.only(top: 4),
      child: Text(
        text,
        style: theme.textTheme.bodySmall?.copyWith(
          color: theme.colorScheme.onSurfaceVariant,
        ),
      ),
    );
  }

  Widget _secretField({
    Key? fieldKey,
    required TextEditingController controller,
    required FocusNode focusNode,
    required String label,
    String? hint,
    String? errorText,
    String? helperText,
    required bool visible,
    required String showTooltip,
    required String hideTooltip,
    required VoidCallback onToggle,
    required ValueChanged<String> onChanged,
  }) {
    return _guardTextFieldFromTabSwipe(
      focusNode: focusNode,
      child: TextField(
        key: fieldKey,
        controller: controller,
        focusNode: focusNode,
        obscureText: !visible,
        enableSuggestions: false,
        autocorrect: false,
        onChanged: onChanged,
        decoration: InputDecoration(
          labelText: label,
          hintText: hint,
          errorText: errorText,
          errorMaxLines: 2,
          helperText: helperText,
          helperMaxLines: 2,
          suffixIcon: IconButton(
            tooltip: visible ? hideTooltip : showTooltip,
            icon: Icon(
              visible
                  ? Icons.visibility_off_outlined
                  : Icons.visibility_outlined,
            ),
            onPressed: onToggle,
          ),
        ),
      ),
    );
  }

  Widget _settingDropdown<T>({
    required Key dropdownKey,
    required String label,
    String? helperText,
    String? errorText,
    required T value,
    required List<T> items,
    required String Function(T) labelOf,
    required bool enabled,
    required ValueChanged<T> onChanged,
  }) {
    return M3DropdownField<T>(
      key: dropdownKey,
      label: label,
      helperText: helperText,
      errorText: errorText,
      value: value,
      items: items,
      labelOf: labelOf,
      enabled: enabled,
      onChanged: onChanged,
    );
  }

  Widget _dnsRow({
    required BuildContext context,
    required TextEditingController controller,
    required FocusNode focusNode,
    required DnsProtocol protocol,
    required bool dnsAutomatic,
    required String label,
    required String hint,
    required String? errorText,
    required ValueChanged<String> onChanged,
    required ValueChanged<DnsProtocol?> onProtocolChanged,
  }) {
    final t = AppL10n.of(context);
    final stackVertically = MediaQuery.textScalerOf(context).scale(14) > 20;
    final hostField = _guardTextFieldFromTabSwipe(
      focusNode: focusNode,
      child: TextField(
        key: ValueKey('dns_input_$label'),
        controller: controller,
        focusNode: focusNode,
        enabled: !dnsAutomatic,
        keyboardType: TextInputType.url,
        autocorrect: false,
        enableSuggestions: false,
        onChanged: onChanged,
        decoration: InputDecoration(
          labelText: label,
          hintText: hint,
          floatingLabelBehavior: FloatingLabelBehavior.always,
          error: errorText != null ? const SizedBox.shrink() : null,
        ),
      ),
    );
    final protocolDropdown = M3DropdownField<DnsProtocol>(
      key: ValueKey('dns_protocol_$label'),
      label: stackVertically ? t.dnsProtocolLabel(label) : null,
      sheetTitle: t.dnsProtocolLabel(label),
      semanticsLabel: t.dnsProtocolLabel(label),
      value: protocol,
      items: DnsProtocol.orderedValues,
      labelOf: (value) => value.shortLabel,
      enabled: !dnsAutomatic,
      expands: !stackVertically,
      contentPadding: stackVertically
          ? null
          : const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
      onChanged: onProtocolChanged,
    );

    final Widget controls = stackVertically
        ? Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [hostField, const SizedBox(height: 10), protocolDropdown],
          )
        : IntrinsicHeight(
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Expanded(child: Center(child: hostField)),
                const SizedBox(width: 12),
                ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: 118,
                    maxWidth: 148,
                  ),
                  child: IntrinsicWidth(child: protocolDropdown),
                ),
              ],
            ),
          );

    // Keep tree depth constant when errorText toggles so TextField never loses focus.
    final theme = Theme.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        controls,
        if (errorText != null)
          Padding(
            padding: const EdgeInsetsDirectional.fromSTEB(12, 4, 12, 0),
            child: Semantics(
              liveRegion: true,
              child: Text(
                errorText,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.error,
                ),
              ),
            ),
          ),
      ],
    );
  }

  String _dnsHint(DnsProtocol protocol, {required bool isPrimary}) {
    return switch (protocol) {
      DnsProtocol.dnsOverUdp ||
      DnsProtocol.dnsOverTcp => isPrimary ? '1.1.1.1' : '8.8.8.8',
      DnsProtocol.dnsOverTls => isPrimary ? 'dns.google' : 'one.one.one.one',
      DnsProtocol.dnsOverHttps =>
        isPrimary
            ? 'https://dns.google/dns-query'
            : 'https://cloudflare-dns.com/dns-query',
    };
  }

  Widget _dnsSection(
    BuildContext context,
    ProfileFormState state,
    ThemeData theme,
    TextTheme tt,
  ) {
    return Column(
      key: const Key('dns_servers_section'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _dnsRow(
          context: context,
          controller: _dns1Controller,
          focusNode: _dns1FocusNode,
          protocol: state.dns1Protocol,
          dnsAutomatic: state.dnsAutomatic,
          label: 'DNS 1',
          hint: _dnsHint(state.dns1Protocol, isPrimary: true),
          errorText: state.dns1ErrorText,
          onChanged: (value) => context.read<ProfileFormBloc>().add(
            ProfileFormDraftUpdated(dns1: value),
          ),
          onProtocolChanged: (value) => context.read<ProfileFormBloc>().add(
            ProfileFormDraftUpdated(
              dns1Protocol: value ?? DnsProtocol.dnsOverUdp,
            ),
          ),
        ),
        const SizedBox(height: 14),
        _dnsRow(
          context: context,
          controller: _dns2Controller,
          focusNode: _dns2FocusNode,
          protocol: state.dns2Protocol,
          dnsAutomatic: state.dnsAutomatic,
          label: 'DNS 2',
          hint: _dnsHint(state.dns2Protocol, isPrimary: false),
          errorText: state.dns2ErrorText,
          onChanged: (value) => context.read<ProfileFormBloc>().add(
            ProfileFormDraftUpdated(dns2: value),
          ),
          onProtocolChanged: (value) => context.read<ProfileFormBloc>().add(
            ProfileFormDraftUpdated(
              dns2Protocol: value ?? DnsProtocol.dnsOverUdp,
            ),
          ),
        ),
      ],
    );
  }

  int _firstSaveErrorTabIndex(ProfileFormState state) {
    if (Profile.normalizeServer(state.server).isEmpty ||
        state.serverErrorText != null) {
      return 0;
    }
    if (state.userErrorText != null ||
        state.passwordErrorText != null ||
        state.pskErrorText != null ||
        state.certErrorText != null) {
      return 1;
    }
    if (state.mtuErrorText != null) {
      return 2;
    }
    if (state.mppeErrorText != null) {
      return 1;
    }
    if (!state.dnsAutomatic) {
      if (state.dns1ErrorText != null ||
          state.dns2ErrorText != null ||
          Profile.orderedDnsServers(
            dns1Host: state.dns1,
            dns1Protocol: state.dns1Protocol,
            dns2Host: state.dns2,
            dns2Protocol: state.dns2Protocol,
          ).isEmpty) {
        return 2;
      }
    }
    return _tabController.index;
  }

  Widget _buildTab({
    required Key key,
    required IconData icon,
    required String label,
    required bool hasError,
    required Color errorColor,
    required Color onErrorColor,
    required AppLocalizations t,
  }) {
    return Tab(
      key: key,
      icon: Badge(
        backgroundColor: errorColor,
        textColor: onErrorColor,
        isLabelVisible: hasError,
        label: hasError ? const ExcludeSemantics(child: Text('!')) : null,
        child: Icon(icon),
      ),
      child: Text(
        label,
        semanticsLabel: hasError ? t.tabHasErrors(label) : label,
      ),
    );
  }

  Widget _buildSectionsList({
    required List<Widget> sections,
    required double safeBottom,
  }) {
    return GestureDetector(
      behavior: HitTestBehavior.translucent,
      excludeFromSemantics: true,
      onTap: () => FocusManager.instance.primaryFocus?.unfocus(),
      child: ListView(
        keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag,
        padding: EdgeInsets.fromLTRB(16, 10, 16, 24 + safeBottom),
        children: sections,
      ),
    );
  }

  Widget _buildGeneralTab(
    BuildContext context,
    ProfileFormState state,
    AppLocalizations t, {
    required double safeBottom,
  }) {
    final enabled = !(state.loading || state.saving);
    return _buildSectionsList(
      safeBottom: safeBottom,
      sections: [
        M3SurfaceGroup(
          children: [
            Padding(
              padding: _kSectionPadding,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  _guardTextFieldFromTabSwipe(
                    focusNode: _displayNameFocusNode,
                    child: TextField(
                      controller: _displayNameController,
                      focusNode: _displayNameFocusNode,
                      textInputAction: TextInputAction.next,
                      onChanged: (value) => context.read<ProfileFormBloc>().add(
                        ProfileFormDraftUpdated(displayName: value),
                      ),
                      decoration: InputDecoration(
                        labelText: t.name,
                        hintText: t.nameHint,
                      ),
                    ),
                  ),
                  const SizedBox(height: 14),
                  _settingDropdown<TunnelProtocol>(
                    dropdownKey: const Key('protocol_dropdown'),
                    label: t.protocol,
                    value: state.protocol,
                    items: TunnelProtocol.orderedValues,
                    labelOf: (value) => value.localizedDropdownLabel(t),
                    enabled: enabled,
                    onChanged: (value) => context.read<ProfileFormBloc>().add(
                      ProfileFormDraftUpdated(protocol: value),
                    ),
                  ),
                  if (state.protocol == TunnelProtocol.l2tpv3 &&
                      state.rootDetected) ...[
                    const SizedBox(height: 14),
                    _settingDropdown<L2tpv3Mode>(
                      dropdownKey: const Key('l2tpv3_mode_dropdown'),
                      label: t.l2tpv3Mode,
                      helperText: t.l2tpv3ModeHelp,
                      value: state.l2tpv3Mode,
                      items: L2tpv3Mode.orderedValues,
                      labelOf: (value) => value.localizedDropdownLabel(t),
                      enabled: enabled,
                      onChanged: (value) => context.read<ProfileFormBloc>().add(
                        ProfileFormDraftUpdated(l2tpv3Mode: value),
                      ),
                    ),
                  ],
                  const SizedBox(height: 14),
                  _guardTextFieldFromTabSwipe(
                    focusNode: _serverFocusNode,
                    child: TextField(
                      controller: _serverController,
                      focusNode: _serverFocusNode,
                      textInputAction: TextInputAction.next,
                      keyboardType: TextInputType.url,
                      onChanged: (value) => context.read<ProfileFormBloc>().add(
                        ProfileFormDraftUpdated(server: value),
                      ),
                      decoration: InputDecoration(
                        labelText: t.server,
                        hintText: t.serverHint,
                        errorText: state.serverErrorText,
                        errorMaxLines: 2,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ],
    );
  }

  Future<String?> _promptCertPassphrase(
    BuildContext context, {
    String? errorText,
  }) async {
    final controller = TextEditingController();
    var obscure = true;
    try {
      return await showDialog<String>(
        context: context,
        builder: (ctx) {
          final t = AppL10n.of(ctx);
          return StatefulBuilder(
            builder: (ctx, setDialogState) {
              return AlertDialog(
                title: Text(t.certPassphraseTitle),
                content: SingleChildScrollView(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Text(t.certPassphraseBody),
                      const SizedBox(height: 12),
                      TextField(
                        key: const Key('cert_passphrase_field'),
                        controller: controller,
                        autofocus: true,
                        obscureText: obscure,
                        enableSuggestions: false,
                        autocorrect: false,
                        onSubmitted: (_) =>
                            Navigator.of(ctx).pop(controller.text),
                        decoration: InputDecoration(
                          labelText: t.certPassphraseLabel,
                          errorText: errorText,
                          errorMaxLines: 2,
                          suffixIcon: IconButton(
                            tooltip: obscure ? t.showPassword : t.hidePassword,
                            icon: Icon(
                              obscure
                                  ? Icons.visibility_outlined
                                  : Icons.visibility_off_outlined,
                            ),
                            onPressed: () =>
                                setDialogState(() => obscure = !obscure),
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
                actions: [
                  TextButton(
                    style: TextButton.styleFrom(
                      minimumSize: const Size(48, 48),
                    ),
                    onPressed: () => Navigator.of(ctx).pop(null),
                    child: Text(t.cancel),
                  ),
                  FilledButton(
                    style: FilledButton.styleFrom(
                      minimumSize: const Size(48, 48),
                    ),
                    onPressed: () => Navigator.of(ctx).pop(controller.text),
                    child: Text(t.certImportUnlock),
                  ),
                ],
              );
            },
          );
        },
      );
    } finally {
      controller.dispose();
    }
  }

  Future<void> _handlePassphrasePrompt(
    BuildContext context,
    PendingCertPassphrase prompt,
  ) async {
    final bloc = context.read<ProfileFormBloc>();
    final password = await _promptCertPassphrase(
      context,
      errorText: prompt.errorText,
    );
    if (!mounted) return;
    if (password == null) {
      bloc.add(const ProfileFormCertPassphraseCancelled());
    } else {
      bloc.add(ProfileFormCertPassphraseSubmitted(password));
    }
  }

  Future<void> _pickAndDispatchCert(
    BuildContext context,
    ProfileFormEvent Function(Uint8List bytes) eventBuilder,
  ) async {
    final bloc = context.read<ProfileFormBloc>();
    if (_pickingCert || bloc.state.importingCert) return;
    _pickingCert = true;
    try {
      final file = await FilePicker.pickFile(type: FileType.any);
      if (!mounted || file == null) return;
      final knownSize = file.lengthSync();
      if (knownSize != null && knownSize > 128 * 1024) {
        showAppSnackBar(
          this.context,
          AppL10n.of(this.context).certImportInvalidFormat,
          error: true,
        );
        return;
      }
      final bytes = await file.readAsBytes();
      if (!mounted) return;
      bloc.add(eventBuilder(bytes));
    } catch (_) {
      if (!mounted) return;
      showAppSnackBar(
        this.context,
        AppL10n.of(this.context).certImportInvalidFormat,
        error: true,
      );
    } finally {
      _pickingCert = false;
    }
  }

  Widget _buildCertificateCard(
    BuildContext context, {
    required Key cardKey,
    required String title,
    required List<Widget> statusRows,
    String? errorText,
    required List<Widget> actions,
  }) {
    final theme = Theme.of(context);
    final cs = theme.colorScheme;
    final hasError = errorText != null && errorText.isNotEmpty;
    return Container(
      key: cardKey,
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: cs.surfaceContainerLowest,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: hasError ? cs.error : cs.outlineVariant,
          width: hasError ? 1.5 : 1,
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          _sectionTitle(context, title),
          const SizedBox(height: 8),
          ...statusRows,
          if (hasError) ...[
            const SizedBox(height: 8),
            Semantics(
              liveRegion: true,
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  ExcludeSemantics(
                    child: Icon(Icons.error_outline, size: 18, color: cs.error),
                  ),
                  const SizedBox(width: 6),
                  Expanded(
                    child: Text(
                      errorText,
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: cs.error,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
          const SizedBox(height: 10),
          Wrap(spacing: 8, runSpacing: 8, children: actions),
        ],
      ),
    );
  }

  Widget _buildCertStatusRow(
    BuildContext context, {
    required IconData icon,
    required Color iconColor,
    required String text,
    TextStyle? textStyle,
  }) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Padding(
          padding: const EdgeInsets.only(top: 1),
          child: ExcludeSemantics(
            child: Icon(icon, size: 18, color: iconColor),
          ),
        ),
        const SizedBox(width: 8),
        Expanded(child: Text(text, style: textStyle)),
      ],
    );
  }

  Widget _buildIpsecSection(
    BuildContext context,
    ProfileFormState state,
    AppLocalizations t, {
    required bool enabled,
  }) {
    final theme = Theme.of(context);
    final cs = theme.colorScheme;
    final hasClientCert = state.clientCert.trim().isNotEmpty;
    final hasClientKey = state.clientKey.trim().isNotEmpty;
    final hasCaCert = state.caCert.trim().isNotEmpty;
    final buttonsEnabled = enabled && !state.importingCert;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _sectionHeader(context, 'IPsec'),
        M3SurfaceGroup(
          children: [
            Padding(
              padding: _kSectionPadding,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  _settingDropdown<IpsecAuthMethod>(
                    dropdownKey: const Key('ipsec_auth_dropdown'),
                    label: t.ipsecAuthentication,
                    helperText: state.ipsecAuth.localizedHelperText(t),
                    value: state.ipsecAuth,
                    items: IpsecAuthMethod.orderedValues,
                    labelOf: (value) => value.localizedDropdownLabel(t),
                    enabled: enabled,
                    onChanged: (value) => context.read<ProfileFormBloc>().add(
                      ProfileFormDraftUpdated(ipsecAuth: value),
                    ),
                  ),
                  if (state.ipsecAuth == IpsecAuthMethod.psk) ...[
                    const SizedBox(height: 14),
                    _hairlineDivider(context),
                    const SizedBox(height: 14),
                    _secretField(
                      fieldKey: const Key('ipsec_psk_field'),
                      controller: _pskController,
                      focusNode: _pskFocusNode,
                      label: t.ipsecPsk,
                      hint: t.ipsecPskHint,
                      errorText: state.pskErrorText,
                      visible: _pskVisible,
                      showTooltip: t.showIpsecPsk,
                      hideTooltip: t.hideIpsecPsk,
                      onToggle: () =>
                          setState(() => _pskVisible = !_pskVisible),
                      onChanged: (value) => context.read<ProfileFormBloc>().add(
                        ProfileFormDraftUpdated(psk: value),
                      ),
                    ),
                  ] else if (state.ipsecAuth ==
                      IpsecAuthMethod.certificate) ...[
                    const SizedBox(height: 14),
                    _hairlineDivider(context),
                    const SizedBox(height: 14),
                    FilledButton.tonalIcon(
                      key: const Key('import_pkcs12_button'),
                      style: FilledButton.styleFrom(
                        minimumSize: const Size(48, 48),
                      ),
                      onPressed: buttonsEnabled
                          ? () => _pickAndDispatchCert(
                              context,
                              ProfileFormPkcs12Picked.new,
                            )
                          : null,
                      icon: const Icon(Icons.file_open_outlined),
                      label: Text(t.importPkcs12Bundle),
                    ),
                    _sectionSubtitle(context, t.importPkcs12BundleHelp),
                    const SizedBox(height: 14),
                    _buildCertificateCard(
                      context,
                      cardKey: const Key('client_cert_card'),
                      title: t.clientCertificateTitle,
                      errorText: state.certErrorText,
                      statusRows: [
                        _buildCertStatusRow(
                          context,
                          icon: hasClientCert
                              ? Icons.verified_user_outlined
                              : Icons.badge_outlined,
                          iconColor: hasClientCert
                              ? cs.primary
                              : cs.onSurfaceVariant,
                          text: hasClientCert
                              ? (state.clientCertSummary.isNotEmpty
                                    ? state.clientCertSummary
                                    : t.clientCertificateImportedFallback)
                              : t.clientCertificateNotImported,
                          textStyle: theme.textTheme.bodyMedium?.copyWith(
                            color: hasClientCert
                                ? cs.onSurface
                                : cs.onSurfaceVariant,
                          ),
                        ),
                        const SizedBox(height: 6),
                        _buildCertStatusRow(
                          context,
                          icon: hasClientKey
                              ? Icons.key_outlined
                              : Icons.key_off_outlined,
                          iconColor: hasClientKey
                              ? cs.primary
                              : cs.onSurfaceVariant,
                          text: hasClientKey
                              ? t.clientKeyPresent
                              : t.clientKeyMissing,
                          textStyle: theme.textTheme.bodySmall?.copyWith(
                            color: hasClientKey
                                ? cs.onSurface
                                : cs.onSurfaceVariant,
                          ),
                        ),
                      ],
                      actions: [
                        OutlinedButton.icon(
                          key: const Key('import_client_cert_button'),
                          style: OutlinedButton.styleFrom(
                            minimumSize: const Size(48, 48),
                          ),
                          onPressed: buttonsEnabled
                              ? () => _pickAndDispatchCert(
                                  context,
                                  ProfileFormClientCertPicked.new,
                                )
                              : null,
                          icon: const Icon(
                            Icons.description_outlined,
                            size: 18,
                          ),
                          label: Text(t.importClientCert),
                        ),
                        OutlinedButton.icon(
                          key: const Key('import_client_key_button'),
                          style: OutlinedButton.styleFrom(
                            minimumSize: const Size(48, 48),
                          ),
                          onPressed: buttonsEnabled
                              ? () => _pickAndDispatchCert(
                                  context,
                                  ProfileFormClientKeyPicked.new,
                                )
                              : null,
                          icon: const Icon(Icons.vpn_key_outlined, size: 18),
                          label: Text(t.importPrivateKey),
                        ),
                        if (hasClientCert || hasClientKey)
                          TextButton(
                            key: const Key('clear_client_cert_button'),
                            style: TextButton.styleFrom(
                              minimumSize: const Size(48, 48),
                            ),
                            onPressed: buttonsEnabled
                                ? () => context.read<ProfileFormBloc>().add(
                                    const ProfileFormClientCertCleared(),
                                  )
                                : null,
                            child: Text(t.clearAction),
                          ),
                      ],
                    ),
                    const SizedBox(height: 12),
                    _buildCertificateCard(
                      context,
                      cardKey: const Key('ca_cert_card'),
                      title: t.caCertificateTitle,
                      statusRows: [
                        _buildCertStatusRow(
                          context,
                          icon: hasCaCert
                              ? Icons.account_balance_outlined
                              : Icons.shield_outlined,
                          iconColor: hasCaCert
                              ? cs.primary
                              : cs.onSurfaceVariant,
                          text: hasCaCert
                              ? (state.caCertSummary.isNotEmpty
                                    ? state.caCertSummary
                                    : t.caCertificateImportedFallback)
                              : t.caCertificateSystemFallback,
                          textStyle: theme.textTheme.bodyMedium?.copyWith(
                            color: hasCaCert
                                ? cs.onSurface
                                : cs.onSurfaceVariant,
                          ),
                        ),
                      ],
                      actions: [
                        OutlinedButton.icon(
                          key: const Key('import_ca_cert_button'),
                          style: OutlinedButton.styleFrom(
                            minimumSize: const Size(48, 48),
                          ),
                          onPressed: buttonsEnabled
                              ? () => _pickAndDispatchCert(
                                  context,
                                  ProfileFormCaCertPicked.new,
                                )
                              : null,
                          icon: const Icon(Icons.verified_outlined, size: 18),
                          label: Text(t.importCaCert),
                        ),
                        if (hasCaCert)
                          TextButton(
                            key: const Key('clear_ca_cert_button'),
                            style: TextButton.styleFrom(
                              minimumSize: const Size(48, 48),
                            ),
                            onPressed: buttonsEnabled
                                ? () => context.read<ProfileFormBloc>().add(
                                    const ProfileFormCaCertCleared(),
                                  )
                                : null,
                            child: Text(t.clearAction),
                          ),
                      ],
                    ),
                  ],
                ],
              ),
            ),
            if (state.ipsecAuth == IpsecAuthMethod.certificate)
              SwitchListTile(
                key: const Key('verify_server_cert_switch'),
                value: state.verifyServerCert,
                contentPadding: _kTilePadding,
                title: _sectionTitle(context, t.verifyServerCertTitle),
                subtitle: _sectionSubtitle(context, t.verifyServerCertHelp),
                onChanged: !enabled
                    ? null
                    : (value) => context.read<ProfileFormBloc>().add(
                        ProfileFormDraftUpdated(verifyServerCert: value),
                      ),
              ),
          ],
        ),
      ],
    );
  }

  Widget _buildSecurityTab(
    BuildContext context,
    ProfileFormState state,
    AppLocalizations t, {
    required double safeBottom,
  }) {
    final enabled = !(state.loading || state.saving);
    return _buildSectionsList(
      safeBottom: safeBottom,
      sections: [
        _sectionHeader(context, t.authentication),
        M3SurfaceGroup(
          children: [
            Padding(
              padding: _kSectionPadding,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  _guardTextFieldFromTabSwipe(
                    focusNode: _userFocusNode,
                    child: TextField(
                      key: const Key('username_field'),
                      controller: _userController,
                      focusNode: _userFocusNode,
                      textInputAction: TextInputAction.next,
                      onChanged: (value) => context.read<ProfileFormBloc>().add(
                        ProfileFormDraftUpdated(user: value),
                      ),
                      decoration: InputDecoration(
                        labelText: t.username,
                        errorText: state.userErrorText,
                        errorMaxLines: 2,
                      ),
                    ),
                  ),
                  const SizedBox(height: 14),
                  _secretField(
                    fieldKey: const Key('password_field'),
                    controller: _passwordController,
                    focusNode: _passwordFocusNode,
                    label: t.password,
                    errorText: state.passwordErrorText,
                    helperText: state.passwordHelperText,
                    visible: _passwordVisible,
                    showTooltip: t.showPassword,
                    hideTooltip: t.hidePassword,
                    onToggle: () =>
                        setState(() => _passwordVisible = !_passwordVisible),
                    onChanged: (value) => context.read<ProfileFormBloc>().add(
                      ProfileFormDraftUpdated(password: value),
                    ),
                  ),
                  const SizedBox(height: 14),
                  _settingDropdown<PppAuthMethod>(
                    dropdownKey: const Key('ppp_auth_dropdown'),
                    label: t.pppAuthentication,
                    helperText: state.pppAuth.localizedHelperText(t),
                    value: state.pppAuth,
                    items: PppAuthMethod.orderedValues,
                    labelOf: (value) => value.localizedDropdownLabel(t),
                    enabled: enabled,
                    onChanged: (value) => context.read<ProfileFormBloc>().add(
                      ProfileFormDraftUpdated(pppAuth: value),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
        const SizedBox(height: 16),
        if (!state.protocol.isPptp)
          _buildIpsecSection(context, state, t, enabled: enabled)
        else ...[
          _sectionHeader(context, t.mppe),
          M3SurfaceGroup(
            children: [
              Padding(
                padding: _kSectionPadding,
                child: _settingDropdown<MppeMode>(
                  dropdownKey: const Key('mppe_dropdown'),
                  label: t.mppe,
                  helperText: state.mppeMode.localizedHelperText(t),
                  errorText: state.mppeErrorText,
                  value: state.mppeMode,
                  items: MppeMode.orderedValues,
                  labelOf: (value) => value.localizedDropdownLabel(t),
                  enabled: enabled,
                  onChanged: (value) => context.read<ProfileFormBloc>().add(
                    ProfileFormDraftUpdated(mppeMode: value),
                  ),
                ),
              ),
            ],
          ),
        ],
      ],
    );
  }

  Widget _buildNetworkTab(
    BuildContext context,
    ProfileFormState state,
    ThemeData theme,
    TextTheme tt,
    AppLocalizations t, {
    required String mtuHelper,
    required double safeBottom,
  }) {
    final enabled = !(state.loading || state.saving);
    return _buildSectionsList(
      safeBottom: safeBottom,
      sections: [
        _sectionHeader(context, 'DNS'),
        M3SurfaceGroup(
          children: [
            Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                SwitchListTile(
                  key: const Key('dns_automatic_switch'),
                  value: state.dnsAutomatic,
                  contentPadding: _kTilePadding,
                  title: _sectionTitle(context, t.automaticDns),
                  subtitle: _sectionSubtitle(context, t.automaticDnsHelp),
                  onChanged: state.loading || state.saving
                      ? null
                      : (value) => context.read<ProfileFormBloc>().add(
                          ProfileFormDraftUpdated(dnsAutomatic: value),
                        ),
                ),
                if (!state.dnsAutomatic) ...[
                  _hairlineDivider(context),
                  Padding(
                    padding: _kSectionPadding,
                    child: _dnsSection(context, state, theme, tt),
                  ),
                ],
              ],
            ),
          ],
        ),
        const SizedBox(height: 16),
        _sectionHeader(context, t.tunnel),
        M3SurfaceGroup(
          children: [
            SwitchListTile(
              key: const Key('disable_ipv6_switch'),
              value: state.disableIpv6,
              contentPadding: _kTilePadding,
              title: _sectionTitle(context, t.disableIpv6Title),
              subtitle: _sectionSubtitle(context, t.disableIpv6Help),
              onChanged: !enabled
                  ? null
                  : (value) => context.read<ProfileFormBloc>().add(
                      ProfileFormDraftUpdated(disableIpv6: value),
                    ),
            ),
            if (!state.protocol.isPptp && state.rootDetected)
              SwitchListTile(
                key: const Key('force_userspace_vpn_switch'),
                value: state.forceUserspaceVpn,
                contentPadding: _kTilePadding,
                title: _sectionTitle(context, t.forceUserspaceVpnTitle),
                subtitle: _sectionSubtitle(context, t.forceUserspaceVpnHelp),
                onChanged: !enabled
                    ? null
                    : (value) => context.read<ProfileFormBloc>().add(
                        ProfileFormDraftUpdated(forceUserspaceVpn: value),
                      ),
              ),
            Padding(
              padding: _kSectionPadding,
              child: _guardTextFieldFromTabSwipe(
                focusNode: _mtuFocusNode,
                child: TextField(
                  key: const Key('mtu_field'),
                  controller: _mtuController,
                  focusNode: _mtuFocusNode,
                  keyboardType: TextInputType.number,
                  inputFormatters: <TextInputFormatter>[
                    FilteringTextInputFormatter.digitsOnly,
                  ],
                  onChanged: (value) => context.read<ProfileFormBloc>().add(
                    ProfileFormDraftUpdated(mtu: value),
                  ),
                  decoration: InputDecoration(
                    labelText: 'MTU',
                    hintText: t.mtuHint,
                    errorText: state.mtuErrorText,
                    errorMaxLines: 2,
                    helperText: mtuHelper,
                    helperMaxLines: 2,
                  ),
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 16),
        _sectionHeader(context, t.pppSettings),
        M3SurfaceGroup(
          key: const Key('ppp_settings_card'),
          children: [
            Padding(
              padding: _kSectionPadding,
              child: _settingDropdown<LcpExtensionsMode>(
                dropdownKey: const Key('lcp_extensions_dropdown'),
                label: t.lcpExtensionsTitle,
                helperText: state.lcpExtensions.localizedHelperText(t),
                value: state.lcpExtensions,
                items: LcpExtensionsMode.orderedValues,
                labelOf: (v) => v.localizedDropdownLabel(t),
                enabled: enabled,
                onChanged: (value) => context.read<ProfileFormBloc>().add(
                  ProfileFormDraftUpdated(lcpExtensions: value),
                ),
              ),
            ),
            Padding(
              padding: _kSectionPadding,
              child: _settingDropdown<PppSettingMode>(
                dropdownKey: const Key('sw_compression_dropdown'),
                label: t.swCompressionTitle,
                helperText: state.swCompression
                    .localizedSwCompressionHelperText(t),
                value: state.swCompression,
                items: PppSettingMode.orderedValues,
                labelOf: (v) => v.localizedDropdownLabel(t),
                enabled: enabled,
                onChanged: (value) => context.read<ProfileFormBloc>().add(
                  ProfileFormDraftUpdated(swCompression: value),
                ),
              ),
            ),
            Padding(
              padding: _kSectionPadding,
              child: _settingDropdown<PppSettingMode>(
                dropdownKey: const Key('multilink_dropdown'),
                label: t.multilinkTitle,
                helperText: state.multilink.localizedMultilinkHelperText(t),
                value: state.multilink,
                items: PppSettingMode.orderedValues,
                labelOf: (v) => v.localizedDropdownLabel(t),
                enabled: enabled,
                onChanged: (value) => context.read<ProfileFormBloc>().add(
                  ProfileFormDraftUpdated(multilink: value),
                ),
              ),
            ),
          ],
        ),
      ],
    );
  }

  Future<void> _confirmResetSecureStorage(BuildContext context) async {
    final bloc = context.read<ProfileFormBloc>();
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) {
        final t = AppL10n.of(ctx);
        return AlertDialog(
          title: Text(t.resetSecureStorageTitle),
          content: Text(t.resetSecureStorageBody),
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
              child: Text(t.resetAndSave),
            ),
          ],
        );
      },
    );
    if (ok == true && mounted) {
      bloc.add(const ProfileFormSecureStorageResetRequested());
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final tt = theme.textTheme;
    final sheetColor =
        theme.bottomSheetTheme.backgroundColor ??
        theme.colorScheme.surfaceContainerLow;
    final maxH = MediaQuery.sizeOf(context).height * 0.9;
    final keyboard = MediaQuery.viewInsetsOf(context).bottom;
    final safeBottom = MediaQuery.paddingOf(context).bottom;
    final t = AppL10n.of(context);
    final mtuHelper = t.mtuHelper(Profile.minVpnMtu, Profile.maxVpnMtu);

    return BlocConsumer<ProfileFormBloc, ProfileFormState>(
      listenWhen: (previous, current) =>
          previous.messageId != current.messageId ||
          previous.saved != current.saved ||
          previous.secureStorageWriteFailed !=
              current.secureStorageWriteFailed ||
          previous.pendingPassphrase?.requestId !=
              current.pendingPassphrase?.requestId,
      listener: (context, state) {
        if (state.message != null && state.messageId != _lastMessageId) {
          _lastMessageId = state.messageId;
          showAppSnackBar(context, state.message!, error: state.messageIsError);
          if (state.messageIsError &&
              state.focusErrorTab &&
              !state.secureStorageWriteFailed) {
            final errorTab = _firstSaveErrorTabIndex(state);
            if (errorTab != _tabController.index) {
              FocusManager.instance.primaryFocus?.unfocus();
              _tabController.animateTo(errorTab);
            }
          }
        }
        final prompt = state.pendingPassphrase;
        if (prompt != null && prompt.requestId != _lastPassphraseRequestId) {
          _lastPassphraseRequestId = prompt.requestId;
          _handlePassphrasePrompt(context, prompt);
        }
        if (state.secureStorageWriteFailed) {
          _confirmResetSecureStorage(context);
        }
        if (state.saved) {
          widget.onSaved(state.profileId);
        }
      },
      builder: (context, state) {
        if (!state.loading &&
            state.loadError == null &&
            _hydratedProfileId != state.profileId) {
          _hydratedProfileId = state.profileId;
          _syncController(_displayNameController, state.displayName);
          _syncController(_serverController, state.server);
          _syncController(_userController, state.user);
          _syncController(_passwordController, state.password);
          _syncController(_pskController, state.psk);
          _syncController(_dns1Controller, state.dns1);
          _syncController(_dns2Controller, state.dns2);
          _syncController(_mtuController, state.mtu);
        }

        if (state.loadError != null) {
          return Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(state.loadError!, style: tt.bodyLarge),
                const SizedBox(height: 16),
                FilledButton(onPressed: widget.onClose, child: Text(t.close)),
              ],
            ),
          );
        }

        final generalHasError = state.serverErrorText != null;
        final securityHasError =
            state.userErrorText != null ||
            state.passwordErrorText != null ||
            state.pskErrorText != null ||
            state.certErrorText != null ||
            state.mppeErrorText != null;
        final networkHasError =
            state.dns1ErrorText != null ||
            state.dns2ErrorText != null ||
            state.mtuErrorText != null;

        return AnimatedPadding(
          duration: MediaQuery.disableAnimationsOf(context)
              ? Duration.zero
              : const Duration(milliseconds: 180),
          curve: Curves.easeOutCubic,
          padding: EdgeInsets.only(bottom: keyboard),
          child: SizedBox(
            height: maxH,
            child: Scaffold(
              backgroundColor: sheetColor,
              resizeToAvoidBottomInset: false,
              appBar: AppBar(
                automaticallyImplyLeading: false,
                backgroundColor: sheetColor,
                surfaceTintColor: Colors.transparent,
                title: Text(t.profileDetails),
                leading: Padding(
                  padding: const EdgeInsetsDirectional.only(start: 8),
                  child: Center(
                    child: IconButton.filledTonal(
                      tooltip: t.close,
                      style: IconButton.styleFrom(
                        backgroundColor: theme.colorScheme.surfaceContainerHigh,
                        foregroundColor: theme.colorScheme.onSurface,
                      ),
                      icon: const Icon(Icons.close),
                      onPressed: widget.onClose,
                    ),
                  ),
                ),
                actions: [
                  Padding(
                    padding: const EdgeInsetsDirectional.only(end: 12),
                    child: FilledButton(
                      onPressed:
                          state.loading || state.saving || state.importingCert
                          ? null
                          : () => context.read<ProfileFormBloc>().add(
                              const ProfileFormSaveRequested(),
                            ),
                      child: Text(t.save),
                    ),
                  ),
                ],
              ),
              body: state.loading
                  ? Center(
                      child: Semantics(
                        label: t.loading,
                        child: const CircularProgressIndicator(),
                      ),
                    )
                  : Column(
                      children: [
                        Padding(
                          padding: const EdgeInsets.symmetric(horizontal: 12),
                          child: TabBar(
                            key: const Key('profile_editor_tab_bar'),
                            controller: _tabController,
                            indicatorPadding: const EdgeInsets.symmetric(
                              horizontal: 2,
                              vertical: 4,
                            ),
                            onTap: (_) =>
                                FocusManager.instance.primaryFocus?.unfocus(),
                            tabs: [
                              _buildTab(
                                key: const Key('profile_editor_tab_general'),
                                icon: Icons.tune_outlined,
                                label: t.general,
                                hasError: generalHasError,
                                errorColor: theme.colorScheme.error,
                                onErrorColor: theme.colorScheme.onError,
                                t: t,
                              ),
                              _buildTab(
                                key: const Key('profile_editor_tab_security'),
                                icon: Icons.shield_outlined,
                                label: t.security,
                                hasError: securityHasError,
                                errorColor: theme.colorScheme.error,
                                onErrorColor: theme.colorScheme.onError,
                                t: t,
                              ),
                              _buildTab(
                                key: const Key('profile_editor_tab_network'),
                                icon: Icons.settings_ethernet_rounded,
                                label: t.network,
                                hasError: networkHasError,
                                errorColor: theme.colorScheme.error,
                                onErrorColor: theme.colorScheme.onError,
                                t: t,
                              ),
                            ],
                          ),
                        ),
                        Expanded(
                          child: TabBarView(
                            key: const Key('profile_editor_tab_view'),
                            controller: _tabController,
                            // Lock horizontal tab swipes while any text field is focused or selecting text.
                            physics: _anyTextInputFocused
                                ? const NeverScrollableScrollPhysics()
                                : null,
                            children: [
                              _KeepAliveTabPage(
                                child: _buildGeneralTab(
                                  context,
                                  state,
                                  t,
                                  safeBottom: safeBottom,
                                ),
                              ),
                              _KeepAliveTabPage(
                                child: _buildSecurityTab(
                                  context,
                                  state,
                                  t,
                                  safeBottom: safeBottom,
                                ),
                              ),
                              _KeepAliveTabPage(
                                child: _buildNetworkTab(
                                  context,
                                  state,
                                  theme,
                                  tt,
                                  t,
                                  mtuHelper: mtuHelper,
                                  safeBottom: safeBottom,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ],
                    ),
            ),
          ),
        );
      },
    );
  }
}

class _KeepAliveTabPage extends StatefulWidget {
  const _KeepAliveTabPage({required this.child});

  final Widget child;

  @override
  State<_KeepAliveTabPage> createState() => _KeepAliveTabPageState();
}

class _KeepAliveTabPageState extends State<_KeepAliveTabPage>
    with AutomaticKeepAliveClientMixin {
  @override
  bool get wantKeepAlive => true;

  @override
  Widget build(BuildContext context) {
    super.build(context);
    return widget.child;
  }
}
