import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_bloc/flutter_bloc.dart';

import 'package:tunnel_forge/app/ui/app_scaffold_messenger.dart';
import 'package:tunnel_forge/features/home/data/home_repositories_impl.dart';
import 'package:tunnel_forge/features/home/domain/home_repositories.dart';
import 'package:tunnel_forge/features/profile_form/presentation/bloc/profile_form_bloc.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';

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
    this.logsRepository,
  });

  final String profileId;
  final ProfileStore store;
  final LogsRepository? logsRepository;

  static Future<bool> show(
    BuildContext context, {
    required String profileId,
    required ProfileStore store,
    LogsRepository? logsRepository,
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
      sheetAnimationStyle: _kSheetAnimationStyle,
      backgroundColor: sheetColor,
      builder: (ctx) => ProfileEditorSheet(
        profileId: profileId,
        store: store,
        logsRepository: logsRepository,
      ),
    ).then((value) => value ?? false);
  }

  @override
  Widget build(BuildContext context) {
    return BlocProvider(
      create: (_) => ProfileFormBloc(
        ProfilesRepositoryImpl(store),
        logsRepository: logsRepository,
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

class _ProfileEditorViewState extends State<ProfileEditorView> {
  static const double _kDnsControlHeight = 56;
  late final TextEditingController _displayNameController;
  late final TextEditingController _serverController;
  late final TextEditingController _userController;
  late final TextEditingController _passwordController;
  late final TextEditingController _pskController;
  late final TextEditingController _dns1Controller;
  late final TextEditingController _dns2Controller;
  late final TextEditingController _mtuController;
  bool _passwordVisible = false;
  bool _pskVisible = false;
  int _lastMessageId = 0;
  String? _hydratedProfileId;

  @override
  void initState() {
    super.initState();
    _displayNameController = TextEditingController();
    _serverController = TextEditingController();
    _userController = TextEditingController();
    _passwordController = TextEditingController();
    _pskController = TextEditingController();
    _dns1Controller = TextEditingController();
    _dns2Controller = TextEditingController();
    _mtuController = TextEditingController();
  }

  @override
  void dispose() {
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

  void _syncController(TextEditingController controller, String value) {
    if (controller.text == value) return;
    controller.value = TextEditingValue(
      text: value,
      selection: TextSelection.collapsed(offset: value.length),
    );
  }

  InputDecoration _deco(BuildContext context, {String? label, String? hint}) {
    final cs = Theme.of(context).colorScheme;
    final radius = BorderRadius.circular(8);
    final border = OutlineInputBorder(borderRadius: radius);
    return InputDecoration(
      labelText: label,
      hintText: hint,
      border: border,
      enabledBorder: border,
      focusedBorder: border.copyWith(
        borderSide: BorderSide(color: cs.primary, width: 2),
      ),
    );
  }

  Widget _secretField({
    Key? fieldKey,
    required BuildContext context,
    required TextEditingController controller,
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
    return TextField(
      key: fieldKey,
      controller: controller,
      obscureText: !visible,
      enableSuggestions: false,
      autocorrect: false,
      onChanged: onChanged,
      decoration: _deco(context, label: label, hint: hint).copyWith(
        errorText: errorText,
        errorMaxLines: 2,
        helperText: helperText,
        helperMaxLines: 2,
        suffixIcon: IconButton(
          tooltip: visible ? hideTooltip : showTooltip,
          icon: Icon(
            visible ? Icons.visibility_off_outlined : Icons.visibility_outlined,
          ),
          onPressed: onToggle,
        ),
      ),
    );
  }

  Widget _pppSettingDropdown<T>({
    required BuildContext context,
    required Key dropdownKey,
    required String label,
    required String helperText,
    required T value,
    required List<T> items,
    required String Function(T) labelOf,
    required bool enabled,
    required ValueChanged<T> onChanged,
  }) {
    return InputDecorator(
      isEmpty: false,
      decoration: _deco(context, label: label).copyWith(
        contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
        helperText: helperText,
        helperMaxLines: 2,
      ),
      child: DropdownButtonHideUnderline(
        child: DropdownButton<T>(
          key: dropdownKey,
          value: value,
          isExpanded: true,
          borderRadius: BorderRadius.circular(12),
          onChanged: enabled
              ? (selected) {
                  if (selected != null) onChanged(selected);
                }
              : null,
          items: items
              .map(
                (item) => DropdownMenuItem<T>(
                  value: item,
                  child: Text(labelOf(item)),
                ),
              )
              .toList(growable: false),
        ),
      ),
    );
  }

  Widget _dnsRow({
    required BuildContext context,
    required TextEditingController controller,
    required DnsProtocol protocol,
    required bool dnsAutomatic,
    required String label,
    required String hint,
    required String? errorText,
    required ValueChanged<String> onChanged,
    required ValueChanged<DnsProtocol?> onProtocolChanged,
  }) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Expanded(
          child: TextField(
            key: ValueKey('dns_input_$label'),
            controller: controller,
            enabled: !dnsAutomatic,
            keyboardType: TextInputType.text,
            onChanged: onChanged,
            decoration: _deco(context, label: label, hint: hint).copyWith(
              floatingLabelBehavior: FloatingLabelBehavior.always,
              errorText: errorText,
              errorMaxLines: 2,
            ),
          ),
        ),
        const SizedBox(width: 12),
        SizedBox(
          width: 118,
          height: _kDnsControlHeight,
          child: InputDecorator(
            key: ValueKey('dns_protocol_$label'),
            isEmpty: false,
            expands: false,
            decoration: _deco(context).copyWith(
              labelText: null,
              hintText: null,
              enabled: !dnsAutomatic,
              contentPadding: const EdgeInsets.symmetric(horizontal: 12),
            ),
            child: DropdownButtonHideUnderline(
              child: DropdownButton<DnsProtocol>(
                value: protocol,
                isExpanded: true,
                alignment: Alignment.centerLeft,
                borderRadius: BorderRadius.circular(12),
                onChanged: dnsAutomatic ? null : onProtocolChanged,
                items: DnsProtocol.orderedValues
                    .map(
                      (value) => DropdownMenuItem<DnsProtocol>(
                        value: value,
                        child: FittedBox(
                          fit: BoxFit.scaleDown,
                          alignment: Alignment.centerLeft,
                          child: Text(value.shortLabel),
                        ),
                      ),
                    )
                    .toList(growable: false),
              ),
            ),
          ),
        ),
      ],
    );
  }

  Widget _dnsSection(
    BuildContext context,
    ProfileFormState state,
    ThemeData theme,
    TextTheme tt,
  ) {
    final t = AppL10n.of(context);
    return Column(
      key: const Key('dns_servers_section'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          t.dnsHelp,
          style: tt.bodySmall?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
          ),
        ),
        const SizedBox(height: 12),
        _dnsRow(
          context: context,
          controller: _dns1Controller,
          protocol: state.dns1Protocol,
          dnsAutomatic: state.dnsAutomatic,
          label: 'DNS 1',
          hint: t.dns1Hint,
          errorText: state.dns1ErrorText,
          onChanged: (value) => context.read<ProfileFormBloc>().add(
            ProfileFormDns1Changed(value),
          ),
          onProtocolChanged: (value) => context.read<ProfileFormBloc>().add(
            ProfileFormDns1ProtocolChanged(value ?? DnsProtocol.dnsOverUdp),
          ),
        ),
        const SizedBox(height: 12),
        _dnsRow(
          context: context,
          controller: _dns2Controller,
          protocol: state.dns2Protocol,
          dnsAutomatic: state.dnsAutomatic,
          label: 'DNS 2',
          hint: t.dns2Hint,
          errorText: state.dns2ErrorText,
          onChanged: (value) => context.read<ProfileFormBloc>().add(
            ProfileFormDns2Changed(value),
          ),
          onProtocolChanged: (value) => context.read<ProfileFormBloc>().add(
            ProfileFormDns2ProtocolChanged(value ?? DnsProtocol.dnsOverUdp),
          ),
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
          previous.secureStorageWriteFailed != current.secureStorageWriteFailed,
      listener: (context, state) {
        if (state.message != null && state.messageId != _lastMessageId) {
          _lastMessageId = state.messageId;
          showAppSnackBar(context, state.message!, error: true);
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

        return AnimatedPadding(
          duration: const Duration(milliseconds: 180),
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
                leading: IconButton(
                  icon: const Icon(Icons.close),
                  onPressed: widget.onClose,
                ),
                actions: [
                  TextButton(
                    onPressed: state.loading || state.saving
                        ? null
                        : () => context.read<ProfileFormBloc>().add(
                            const ProfileFormSaveRequested(),
                          ),
                    child: Text(t.save),
                  ),
                ],
              ),
              body: state.loading
                  ? const Center(child: CircularProgressIndicator())
                  : SingleChildScrollView(
                      keyboardDismissBehavior:
                          ScrollViewKeyboardDismissBehavior.onDrag,
                      padding: EdgeInsets.fromLTRB(16, 8, 16, 24 + safeBottom),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          TextField(
                            controller: _displayNameController,
                            textInputAction: TextInputAction.next,
                            onChanged: (value) => context
                                .read<ProfileFormBloc>()
                                .add(ProfileFormDisplayNameChanged(value)),
                            decoration: _deco(
                              context,
                              label: t.name,
                              hint: t.nameHint,
                            ),
                          ),
                          const SizedBox(height: 12),
                          InputDecorator(
                            isEmpty: false,
                            decoration: _deco(context, label: t.protocol)
                                .copyWith(
                                  contentPadding: const EdgeInsets.symmetric(
                                    horizontal: 12,
                                    vertical: 4,
                                  ),
                                ),
                            child: DropdownButtonHideUnderline(
                              child: DropdownButton<TunnelProtocol>(
                                key: const Key('protocol_dropdown'),
                                value: state.protocol,
                                isExpanded: true,
                                borderRadius: BorderRadius.circular(12),
                                onChanged: state.loading || state.saving
                                    ? null
                                    : (value) =>
                                          context.read<ProfileFormBloc>().add(
                                            ProfileFormProtocolChanged(
                                              value ?? TunnelProtocol.l2tp,
                                            ),
                                          ),
                                items: TunnelProtocol.orderedValues
                                    .map(
                                      (value) =>
                                          DropdownMenuItem<TunnelProtocol>(
                                            value: value,
                                            child: Text(
                                              value.localizedDropdownLabel(t),
                                            ),
                                          ),
                                    )
                                    .toList(growable: false),
                              ),
                            ),
                          ),
                          if (state.protocol == TunnelProtocol.l2tpv3 &&
                              state.rootDetected) ...[
                            const SizedBox(height: 12),
                            _pppSettingDropdown<L2tpv3Mode>(
                              context: context,
                              dropdownKey: const Key('l2tpv3_mode_dropdown'),
                              label: t.l2tpv3Mode,
                              helperText: t.l2tpv3ModeHelp,
                              value: state.l2tpv3Mode,
                              items: L2tpv3Mode.orderedValues,
                              labelOf: (value) =>
                                  value.localizedDropdownLabel(t),
                              enabled: !state.loading && !state.saving,
                              onChanged: (value) => context
                                  .read<ProfileFormBloc>()
                                  .add(ProfileFormL2tpv3ModeChanged(value)),
                            ),
                          ],
                          const SizedBox(height: 12),
                          TextField(
                            controller: _serverController,
                            textInputAction: TextInputAction.next,
                            keyboardType: TextInputType.url,
                            onChanged: (value) => context
                                .read<ProfileFormBloc>()
                                .add(ProfileFormServerChanged(value)),
                            decoration:
                                _deco(
                                  context,
                                  label: t.server,
                                  hint: t.serverHint,
                                ).copyWith(
                                  errorText: state.serverErrorText,
                                  errorMaxLines: 2,
                                ),
                          ),
                          const SizedBox(height: 12),
                          TextField(
                            key: const Key('username_field'),
                            controller: _userController,
                            textInputAction: TextInputAction.next,
                            onChanged: (value) => context
                                .read<ProfileFormBloc>()
                                .add(ProfileFormUserChanged(value)),
                            decoration: _deco(context, label: t.username)
                                .copyWith(
                                  errorText: state.userErrorText,
                                  errorMaxLines: 2,
                                ),
                          ),
                          const SizedBox(height: 12),
                          _secretField(
                            fieldKey: const Key('password_field'),
                            context: context,
                            controller: _passwordController,
                            label: t.password,
                            errorText: state.passwordErrorText,
                            helperText: state.passwordHelperText,
                            visible: _passwordVisible,
                            showTooltip: t.showPassword,
                            hideTooltip: t.hidePassword,
                            onToggle: () => setState(
                              () => _passwordVisible = !_passwordVisible,
                            ),
                            onChanged: (value) => context
                                .read<ProfileFormBloc>()
                                .add(ProfileFormPasswordChanged(value)),
                          ),
                          if (!state.protocol.isPptp) ...[
                            const SizedBox(height: 12),
                            _secretField(
                              context: context,
                              controller: _pskController,
                              label: t.ipsecPsk,
                              hint: t.ipsecPskHint,
                              visible: _pskVisible,
                              showTooltip: t.showIpsecPsk,
                              hideTooltip: t.hideIpsecPsk,
                              onToggle: () =>
                                  setState(() => _pskVisible = !_pskVisible),
                              onChanged: (value) => context
                                  .read<ProfileFormBloc>()
                                  .add(ProfileFormPskChanged(value)),
                            ),
                          ],
                          const SizedBox(height: 12),
                          Material(
                            color: Colors.transparent,
                            shape: RoundedRectangleBorder(
                              borderRadius: BorderRadius.circular(12),
                              side: BorderSide(
                                color: theme.colorScheme.outlineVariant,
                              ),
                            ),
                            clipBehavior: Clip.antiAlias,
                            child: Padding(
                              padding: const EdgeInsets.all(12),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.stretch,
                                children: [
                                  Text('DNS', style: tt.titleSmall),
                                  const SizedBox(height: 4),
                                  CheckboxListTile(
                                    value: state.dnsAutomatic,
                                    controlAffinity:
                                        ListTileControlAffinity.leading,
                                    contentPadding: EdgeInsets.zero,
                                    title: Text(t.automatic),
                                    subtitle: Text(t.automaticDnsHelp),
                                    onChanged: state.loading
                                        ? null
                                        : (value) => context
                                              .read<ProfileFormBloc>()
                                              .add(
                                                ProfileFormDnsAutomaticChanged(
                                                  value ?? true,
                                                ),
                                              ),
                                  ),
                                  if (!state.dnsAutomatic) ...[
                                    const SizedBox(height: 8),
                                    const Divider(height: 1),
                                    const SizedBox(height: 12),
                                    _dnsSection(context, state, theme, tt),
                                  ],
                                ],
                              ),
                            ),
                          ),
                          const SizedBox(height: 12),
                          TextField(
                            key: const Key('mtu_field'),
                            controller: _mtuController,
                            keyboardType: TextInputType.number,
                            inputFormatters: <TextInputFormatter>[
                              FilteringTextInputFormatter.digitsOnly,
                            ],
                            onChanged: (value) => context
                                .read<ProfileFormBloc>()
                                .add(ProfileFormMtuChanged(value)),
                            decoration:
                                _deco(
                                  context,
                                  label: 'MTU',
                                  hint: t.mtuHint,
                                ).copyWith(
                                  errorText: state.mtuErrorText,
                                  errorMaxLines: 2,
                                  helperText: mtuHelper,
                                  helperMaxLines: 2,
                                ),
                          ),
                          const SizedBox(height: 12),
                          InputDecorator(
                            isEmpty: false,
                            decoration:
                                _deco(
                                  context,
                                  label: t.pppAuthentication,
                                ).copyWith(
                                  contentPadding: const EdgeInsets.symmetric(
                                    horizontal: 12,
                                    vertical: 4,
                                  ),
                                  helperText: state.pppAuth.localizedHelperText(
                                    t,
                                  ),
                                  helperMaxLines: 2,
                                ),
                            child: DropdownButtonHideUnderline(
                              child: DropdownButton<PppAuthMethod>(
                                key: const Key('ppp_auth_dropdown'),
                                value: state.pppAuth,
                                isExpanded: true,
                                borderRadius: BorderRadius.circular(12),
                                onChanged: state.loading || state.saving
                                    ? null
                                    : (value) =>
                                          context.read<ProfileFormBloc>().add(
                                            ProfileFormPppAuthChanged(
                                              value ?? PppAuthMethod.auto,
                                            ),
                                          ),
                                items: PppAuthMethod.orderedValues
                                    .map(
                                      (value) =>
                                          DropdownMenuItem<PppAuthMethod>(
                                            value: value,
                                            child: Text(
                                              value.localizedDropdownLabel(t),
                                            ),
                                          ),
                                    )
                                    .toList(growable: false),
                              ),
                            ),
                          ),
                          if (state.protocol.isPptp) ...[
                            const SizedBox(height: 12),
                            InputDecorator(
                              isEmpty: false,
                              decoration: _deco(context, label: t.mppe)
                                  .copyWith(
                                    contentPadding: const EdgeInsets.symmetric(
                                      horizontal: 12,
                                      vertical: 4,
                                    ),
                                    helperText: state.mppeMode
                                        .localizedHelperText(t),
                                    helperMaxLines: 2,
                                    errorText: state.mppeErrorText,
                                    errorMaxLines: 2,
                                  ),
                              child: DropdownButtonHideUnderline(
                                child: DropdownButton<MppeMode>(
                                  key: const Key('mppe_dropdown'),
                                  value: state.mppeMode,
                                  isExpanded: true,
                                  borderRadius: BorderRadius.circular(12),
                                  onChanged: state.loading || state.saving
                                      ? null
                                      : (value) =>
                                            context.read<ProfileFormBloc>().add(
                                              ProfileFormMppeModeChanged(
                                                value ?? MppeMode.auto,
                                              ),
                                            ),
                                  items: MppeMode.orderedValues
                                      .map(
                                        (value) => DropdownMenuItem<MppeMode>(
                                          value: value,
                                          child: Text(
                                            value.localizedDropdownLabel(t),
                                          ),
                                        ),
                                      )
                                      .toList(growable: false),
                                ),
                              ),
                            ),
                          ],
                          const SizedBox(height: 12),
                          Material(
                            color: Colors.transparent,
                            shape: RoundedRectangleBorder(
                              borderRadius: BorderRadius.circular(12),
                              side: BorderSide(
                                color: theme.colorScheme.outlineVariant,
                              ),
                            ),
                            clipBehavior: Clip.antiAlias,
                            child: SwitchListTile(
                              key: const Key('disable_ipv6_switch'),
                              value: state.disableIpv6,
                              contentPadding: const EdgeInsets.symmetric(
                                horizontal: 12,
                                vertical: 4,
                              ),
                              title: Text(t.disableIpv6Title),
                              subtitle: Text(t.disableIpv6Help),
                              onChanged: state.loading || state.saving
                                  ? null
                                  : (value) =>
                                        context.read<ProfileFormBloc>().add(
                                          ProfileFormDisableIpv6Changed(value),
                                        ),
                            ),
                          ),
                          if (!state.protocol.isPptp && state.rootDetected) ...[
                            const SizedBox(height: 12),
                            Material(
                              color: Colors.transparent,
                              shape: RoundedRectangleBorder(
                                borderRadius: BorderRadius.circular(12),
                                side: BorderSide(
                                  color: theme.colorScheme.outlineVariant,
                                ),
                              ),
                              clipBehavior: Clip.antiAlias,
                              child: SwitchListTile(
                                key: const Key('force_userspace_vpn_switch'),
                                value: state.forceUserspaceVpn,
                                contentPadding: const EdgeInsets.symmetric(
                                  horizontal: 12,
                                  vertical: 4,
                                ),
                                title: Text(t.forceUserspaceVpnTitle),
                                subtitle: Text(t.forceUserspaceVpnHelp),
                                onChanged: state.loading || state.saving
                                    ? null
                                    : (value) =>
                                          context.read<ProfileFormBloc>().add(
                                            ProfileFormForceUserspaceVpnChanged(
                                              value,
                                            ),
                                          ),
                              ),
                            ),
                          ],
                          const SizedBox(height: 12),
                          Material(
                            key: const Key('ppp_settings_card'),
                            color: Colors.transparent,
                            shape: RoundedRectangleBorder(
                              borderRadius: BorderRadius.circular(12),
                              side: BorderSide(
                                color: theme.colorScheme.outlineVariant,
                              ),
                            ),
                            clipBehavior: Clip.antiAlias,
                            child: Padding(
                              padding: const EdgeInsets.all(12),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.stretch,
                                children: [
                                  Text(
                                    t.pppSettings,
                                    style: theme.textTheme.titleSmall,
                                  ),
                                  const SizedBox(height: 12),
                                  _pppSettingDropdown<LcpExtensionsMode>(
                                    context: context,
                                    dropdownKey: const Key(
                                      'lcp_extensions_dropdown',
                                    ),
                                    label: t.lcpExtensionsTitle,
                                    helperText: state.lcpExtensions
                                        .localizedHelperText(t),
                                    value: state.lcpExtensions,
                                    items: LcpExtensionsMode.orderedValues,
                                    labelOf: (v) => v.localizedDropdownLabel(t),
                                    enabled: !(state.loading || state.saving),
                                    onChanged: (value) =>
                                        context.read<ProfileFormBloc>().add(
                                          ProfileFormLcpExtensionsChanged(
                                            value,
                                          ),
                                        ),
                                  ),
                                  const SizedBox(height: 12),
                                  _pppSettingDropdown<PppSettingMode>(
                                    context: context,
                                    dropdownKey: const Key(
                                      'sw_compression_dropdown',
                                    ),
                                    label: t.swCompressionTitle,
                                    helperText: state.swCompression
                                        .localizedSwCompressionHelperText(t),
                                    value: state.swCompression,
                                    items: PppSettingMode.orderedValues,
                                    labelOf: (v) => v.localizedDropdownLabel(t),
                                    enabled: !(state.loading || state.saving),
                                    onChanged: (value) =>
                                        context.read<ProfileFormBloc>().add(
                                          ProfileFormSwCompressionChanged(
                                            value,
                                          ),
                                        ),
                                  ),
                                  const SizedBox(height: 12),
                                  _pppSettingDropdown<PppSettingMode>(
                                    context: context,
                                    dropdownKey: const Key(
                                      'multilink_dropdown',
                                    ),
                                    label: t.multilinkTitle,
                                    helperText: state.multilink
                                        .localizedMultilinkHelperText(t),
                                    value: state.multilink,
                                    items: PppSettingMode.orderedValues,
                                    labelOf: (v) => v.localizedDropdownLabel(t),
                                    enabled: !(state.loading || state.saving),
                                    onChanged: (value) =>
                                        context.read<ProfileFormBloc>().add(
                                          ProfileFormMultilinkChanged(value),
                                        ),
                                  ),
                                ],
                              ),
                            ),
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
}
