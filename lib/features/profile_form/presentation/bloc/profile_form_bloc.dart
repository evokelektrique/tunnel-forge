import 'dart:async' show unawaited;

import 'package:bloc/bloc.dart';
import 'package:equatable/equatable.dart';

import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/platform/app_info_bridge.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import '../../../home/domain/home_repositories.dart';
import '../../../home/domain/log_redaction.dart';

sealed class ProfileFormEvent extends Equatable {
  const ProfileFormEvent();

  @override
  List<Object?> get props => const [];
}

final class ProfileFormStarted extends ProfileFormEvent {
  const ProfileFormStarted(this.profileId);

  final String? profileId;

  @override
  List<Object?> get props => [profileId];
}

final class ProfileFormDisplayNameChanged extends ProfileFormEvent {
  const ProfileFormDisplayNameChanged(this.value);

  final String value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormProtocolChanged extends ProfileFormEvent {
  const ProfileFormProtocolChanged(this.value);

  final TunnelProtocol value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormServerChanged extends ProfileFormEvent {
  const ProfileFormServerChanged(this.value);

  final String value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormUserChanged extends ProfileFormEvent {
  const ProfileFormUserChanged(this.value);

  final String value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormPasswordChanged extends ProfileFormEvent {
  const ProfileFormPasswordChanged(this.value);

  final String value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormPskChanged extends ProfileFormEvent {
  const ProfileFormPskChanged(this.value);

  final String value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormIpsecAuthChanged extends ProfileFormEvent {
  const ProfileFormIpsecAuthChanged(this.value);

  final IpsecAuthMethod value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormVerifyServerCertChanged extends ProfileFormEvent {
  const ProfileFormVerifyServerCertChanged(this.value);

  final bool value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormPkcs12Imported extends ProfileFormEvent {
  const ProfileFormPkcs12Imported({
    required this.clientCert,
    required this.clientKey,
    required this.caCert,
    required this.clientCertSummary,
    required this.caCertSummary,
  });

  final String clientCert;
  final String clientKey;
  final String caCert;
  final String clientCertSummary;
  final String caCertSummary;

  @override
  List<Object?> get props => [
    clientCert,
    clientKey,
    caCert,
    clientCertSummary,
    caCertSummary,
  ];
}

final class ProfileFormClientCertImported extends ProfileFormEvent {
  const ProfileFormClientCertImported({
    required this.clientCert,
    required this.summary,
  });

  final String clientCert;
  final String summary;

  @override
  List<Object?> get props => [clientCert, summary];
}

final class ProfileFormClientKeyImported extends ProfileFormEvent {
  const ProfileFormClientKeyImported(this.clientKey);

  final String clientKey;

  @override
  List<Object?> get props => [clientKey];
}

final class ProfileFormClientCertCleared extends ProfileFormEvent {
  const ProfileFormClientCertCleared();
}

final class ProfileFormCaCertImported extends ProfileFormEvent {
  const ProfileFormCaCertImported({
    required this.caCert,
    required this.summary,
  });

  final String caCert;
  final String summary;

  @override
  List<Object?> get props => [caCert, summary];
}

final class ProfileFormCaCertCleared extends ProfileFormEvent {
  const ProfileFormCaCertCleared();
}

final class ProfileFormDnsAutomaticChanged extends ProfileFormEvent {
  const ProfileFormDnsAutomaticChanged(this.value);

  final bool value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormDns1Changed extends ProfileFormEvent {
  const ProfileFormDns1Changed(this.value);

  final String value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormDns1ProtocolChanged extends ProfileFormEvent {
  const ProfileFormDns1ProtocolChanged(this.value);

  final DnsProtocol value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormDns2Changed extends ProfileFormEvent {
  const ProfileFormDns2Changed(this.value);

  final String value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormDns2ProtocolChanged extends ProfileFormEvent {
  const ProfileFormDns2ProtocolChanged(this.value);

  final DnsProtocol value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormMtuChanged extends ProfileFormEvent {
  const ProfileFormMtuChanged(this.value);

  final String value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormPppAuthChanged extends ProfileFormEvent {
  const ProfileFormPppAuthChanged(this.value);

  final PppAuthMethod value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormMppeModeChanged extends ProfileFormEvent {
  const ProfileFormMppeModeChanged(this.value);

  final MppeMode value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormLcpExtensionsChanged extends ProfileFormEvent {
  const ProfileFormLcpExtensionsChanged(this.value);

  final LcpExtensionsMode value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormSwCompressionChanged extends ProfileFormEvent {
  const ProfileFormSwCompressionChanged(this.value);

  final PppSettingMode value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormMultilinkChanged extends ProfileFormEvent {
  const ProfileFormMultilinkChanged(this.value);

  final PppSettingMode value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormForceUserspaceVpnChanged extends ProfileFormEvent {
  const ProfileFormForceUserspaceVpnChanged(this.value);

  final bool value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormDisableIpv6Changed extends ProfileFormEvent {
  const ProfileFormDisableIpv6Changed(this.value);

  final bool value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormL2tpv3ModeChanged extends ProfileFormEvent {
  const ProfileFormL2tpv3ModeChanged(this.value);

  final L2tpv3Mode value;

  @override
  List<Object?> get props => [value];
}

final class _ProfileFormRootDetectedLoaded extends ProfileFormEvent {
  const _ProfileFormRootDetectedLoaded(this.value);

  final bool value;

  @override
  List<Object?> get props => [value];
}

final class ProfileFormSaveRequested extends ProfileFormEvent {
  const ProfileFormSaveRequested();
}

final class ProfileFormSecureStorageResetRequested extends ProfileFormEvent {
  const ProfileFormSecureStorageResetRequested();
}

class ProfileFormState extends Equatable {
  const ProfileFormState({
    this.profileId = '',
    this.loading = true,
    this.saving = false,
    this.loadError,
    this.displayName = '',
    this.protocol = TunnelProtocol.l2tp,
    this.server = '',
    this.user = '',
    this.password = '',
    this.psk = '',
    this.ipsecAuth = IpsecAuthMethod.psk,
    this.verifyServerCert = true,
    this.clientCert = '',
    this.clientKey = '',
    this.caCert = '',
    this.clientCertSummary = '',
    this.caCertSummary = '',
    this.validationAttempted = false,
    this.dnsAutomatic = true,
    this.dns1 = '',
    this.dns1Protocol = DnsProtocol.dnsOverUdp,
    this.dns2 = '',
    this.dns2Protocol = DnsProtocol.dnsOverUdp,
    this.mtu = '',
    this.pppAuth = PppAuthMethod.auto,
    this.mppeMode = MppeMode.auto,
    this.lcpExtensions = LcpExtensionsMode.auto,
    this.swCompression = PppSettingMode.auto,
    this.multilink = PppSettingMode.auto,
    this.rootDetected = false,
    this.forceUserspaceVpn = false,
    this.l2tpv3Mode = L2tpv3Mode.udp1701,
    this.disableIpv6 = false,
    this.favorite = false,
    this.subscriptionId,
    this.messageId = 0,
    this.message,
    this.saved = false,
    this.secureStorageWriteFailed = false,
  });

  final String profileId;
  final bool loading;
  final bool saving;
  final String? loadError;
  final String displayName;
  final TunnelProtocol protocol;
  final String server;
  final String user;
  final String password;
  final String psk;
  final IpsecAuthMethod ipsecAuth;
  final bool verifyServerCert;
  final String clientCert;
  final String clientKey;
  final String caCert;
  final String clientCertSummary;
  final String caCertSummary;
  final bool validationAttempted;
  final bool dnsAutomatic;
  final String dns1;
  final DnsProtocol dns1Protocol;
  final String dns2;
  final DnsProtocol dns2Protocol;
  final String mtu;
  final PppAuthMethod pppAuth;
  final MppeMode mppeMode;
  final LcpExtensionsMode lcpExtensions;
  final PppSettingMode swCompression;
  final PppSettingMode multilink;
  final bool rootDetected;
  final bool forceUserspaceVpn;
  final L2tpv3Mode l2tpv3Mode;
  final bool disableIpv6;
  final bool favorite;
  final String? subscriptionId;
  final int messageId;
  final String? message;
  final bool saved;
  final bool secureStorageWriteFailed;

  String? get serverErrorText {
    final t = AppL10n.current;
    if (Profile.isIpv6ServerUnsupportedForPptp(protocol, server)) {
      return t.ipv6ServerUnsupportedForPptp;
    }
    if (Profile.isIpv6ServerDisabledConflict(disableIpv6, server)) {
      return t.ipv6ServerConflictsWithDisableIpv6;
    }
    return null;
  }

  String? get userErrorText => _userValidationMessage(user);
  String? get passwordErrorText => _passwordValidationMessage(password);
  String? get passwordHelperText => _passwordPapWarningMessage(password);
  String? get dns1ErrorText => dnsAutomatic
      ? null
      : _dnsErrorText('DNS 1', dns1, dns1Protocol, disableIpv6: disableIpv6);
  String? get dns2ErrorText => dnsAutomatic
      ? null
      : _dnsErrorText('DNS 2', dns2, dns2Protocol, disableIpv6: disableIpv6);
  String? get mtuErrorText => _mtuValidationMessage(mtu);
  String? get mppeErrorText =>
      Profile.isIncompatiblePppAuthAndMppe(protocol, pppAuth, mppeMode)
      ? AppL10n.current.mppeRequiresMschapV2
      : null;
  String? get pskErrorText =>
      !protocol.isPptp &&
          ipsecAuth == IpsecAuthMethod.psk &&
          validationAttempted &&
          psk.isEmpty
      ? AppL10n.current.ipsecPskRequired
      : null;
  String? get certErrorText {
    if (protocol.isPptp ||
        ipsecAuth != IpsecAuthMethod.certificate ||
        !validationAttempted) {
      return null;
    }
    if (clientCert.trim().isEmpty) {
      return AppL10n.current.ipsecClientCertRequired;
    }
    if (clientKey.trim().isEmpty) {
      return AppL10n.current.ipsecClientKeyRequired;
    }
    return null;
  }

  ProfileFormState copyWith({
    String? profileId,
    bool? loading,
    bool? saving,
    String? loadError,
    bool clearLoadError = false,
    String? displayName,
    TunnelProtocol? protocol,
    String? server,
    String? user,
    String? password,
    String? psk,
    IpsecAuthMethod? ipsecAuth,
    bool? verifyServerCert,
    String? clientCert,
    String? clientKey,
    String? caCert,
    String? clientCertSummary,
    String? caCertSummary,
    bool? validationAttempted,
    bool? dnsAutomatic,
    String? dns1,
    DnsProtocol? dns1Protocol,
    String? dns2,
    DnsProtocol? dns2Protocol,
    String? mtu,
    PppAuthMethod? pppAuth,
    MppeMode? mppeMode,
    LcpExtensionsMode? lcpExtensions,
    PppSettingMode? swCompression,
    PppSettingMode? multilink,
    bool? rootDetected,
    bool? forceUserspaceVpn,
    L2tpv3Mode? l2tpv3Mode,
    bool? disableIpv6,
    bool? favorite,
    String? subscriptionId,
    bool clearSubscriptionId = false,
    int? messageId,
    String? message,
    bool clearMessage = false,
    bool? saved,
    bool? secureStorageWriteFailed,
  }) {
    return ProfileFormState(
      profileId: profileId ?? this.profileId,
      loading: loading ?? this.loading,
      saving: saving ?? this.saving,
      loadError: clearLoadError ? null : (loadError ?? this.loadError),
      displayName: displayName ?? this.displayName,
      protocol: protocol ?? this.protocol,
      server: server ?? this.server,
      user: user ?? this.user,
      password: password ?? this.password,
      psk: psk ?? this.psk,
      ipsecAuth: ipsecAuth ?? this.ipsecAuth,
      verifyServerCert: verifyServerCert ?? this.verifyServerCert,
      clientCert: clientCert ?? this.clientCert,
      clientKey: clientKey ?? this.clientKey,
      caCert: caCert ?? this.caCert,
      clientCertSummary: clientCertSummary ?? this.clientCertSummary,
      caCertSummary: caCertSummary ?? this.caCertSummary,
      validationAttempted: validationAttempted ?? this.validationAttempted,
      dnsAutomatic: dnsAutomatic ?? this.dnsAutomatic,
      dns1: dns1 ?? this.dns1,
      dns1Protocol: dns1Protocol ?? this.dns1Protocol,
      dns2: dns2 ?? this.dns2,
      dns2Protocol: dns2Protocol ?? this.dns2Protocol,
      mtu: mtu ?? this.mtu,
      pppAuth: pppAuth ?? this.pppAuth,
      mppeMode: mppeMode ?? this.mppeMode,
      lcpExtensions: lcpExtensions ?? this.lcpExtensions,
      swCompression: swCompression ?? this.swCompression,
      multilink: multilink ?? this.multilink,
      rootDetected: rootDetected ?? this.rootDetected,
      forceUserspaceVpn: forceUserspaceVpn ?? this.forceUserspaceVpn,
      l2tpv3Mode: l2tpv3Mode ?? this.l2tpv3Mode,
      disableIpv6: disableIpv6 ?? this.disableIpv6,
      favorite: favorite ?? this.favorite,
      subscriptionId: clearSubscriptionId
          ? null
          : (subscriptionId ?? this.subscriptionId),
      messageId: messageId ?? this.messageId,
      message: clearMessage ? null : (message ?? this.message),
      saved: saved ?? this.saved,
      secureStorageWriteFailed:
          secureStorageWriteFailed ?? this.secureStorageWriteFailed,
    );
  }

  @override
  List<Object?> get props => [
    profileId,
    loading,
    saving,
    loadError,
    displayName,
    protocol,
    server,
    user,
    password,
    psk,
    ipsecAuth,
    verifyServerCert,
    clientCert,
    clientKey,
    caCert,
    clientCertSummary,
    caCertSummary,
    validationAttempted,
    dnsAutomatic,
    dns1,
    dns1Protocol,
    dns2,
    dns2Protocol,
    mtu,
    pppAuth,
    mppeMode,
    lcpExtensions,
    swCompression,
    multilink,
    rootDetected,
    forceUserspaceVpn,
    l2tpv3Mode,
    disableIpv6,
    favorite,
    subscriptionId,
    messageId,
    message,
    saved,
    secureStorageWriteFailed,
  ];
}

String? _userValidationMessage(String value) {
  final bytes = Profile.utf8ByteLength(value);
  if (bytes > Profile.maxPppUsernameUtf8Bytes) {
    return AppL10n.current.usernameTooLong(
      Profile.maxPppUsernameUtf8Bytes,
      bytes,
    );
  }
  return null;
}

String? _passwordValidationMessage(String value) {
  if (value.length > Profile.maxPppMschapV2PasswordUtf16CodeUnits) {
    return AppL10n.current.passwordTooLong(
      Profile.maxPppMschapV2PasswordUtf16CodeUnits,
      value.length,
    );
  }
  return null;
}

String? _passwordPapWarningMessage(String value) {
  if (value.length > Profile.maxPppMschapV2PasswordUtf16CodeUnits) {
    return null;
  }
  if (Profile.utf8ByteLength(value) > Profile.maxPppPapPasswordUtf8Bytes) {
    return AppL10n.current.passwordPapLimitWarning(
      Profile.maxPppPapPasswordUtf8Bytes,
    );
  }
  return null;
}

String? _mtuValidationMessage(String value) {
  final t = AppL10n.current;
  final normalized = value.trim();
  if (normalized.isEmpty) {
    return null;
  }
  final mtuParsed = int.tryParse(normalized);
  if (mtuParsed == null) {
    return t.mtuWholeNumber;
  }
  if (mtuParsed < Profile.minVpnMtu || mtuParsed > Profile.maxVpnMtu) {
    return t.mtuOutOfRange(Profile.minVpnMtu, Profile.maxVpnMtu);
  }
  return null;
}

class ProfileFormBloc extends Bloc<ProfileFormEvent, ProfileFormState> {
  ProfileFormBloc(
    this._profilesRepository, {
    LogsRepository? logsRepository,
    bool Function()? canSelectAsLastProfile,
    Future<bool> Function()? isRootDetected,
  }) : _logsRepository = logsRepository,
       _canSelectAsLastProfile = canSelectAsLastProfile,
       _isRootDetected = isRootDetected ?? _defaultRootDetector,
       super(const ProfileFormState()) {
    on<ProfileFormStarted>(_onStarted);
    on<ProfileFormDisplayNameChanged>(
      (event, emit) =>
          emit(state.copyWith(displayName: event.value, saved: false)),
    );
    on<ProfileFormProtocolChanged>(
      (event, emit) =>
          emit(state.copyWith(protocol: event.value, saved: false)),
    );
    on<ProfileFormServerChanged>(
      (event, emit) => emit(state.copyWith(server: event.value, saved: false)),
    );
    on<ProfileFormUserChanged>(
      (event, emit) => emit(state.copyWith(user: event.value, saved: false)),
    );
    on<ProfileFormPasswordChanged>(
      (event, emit) =>
          emit(state.copyWith(password: event.value, saved: false)),
    );
    on<ProfileFormPskChanged>(
      (event, emit) => emit(state.copyWith(psk: event.value, saved: false)),
    );
    on<ProfileFormIpsecAuthChanged>(
      (event, emit) => emit(
        state.copyWith(
          ipsecAuth: event.value,
          validationAttempted: false,
          saved: false,
        ),
      ),
    );
    on<ProfileFormVerifyServerCertChanged>(
      (event, emit) =>
          emit(state.copyWith(verifyServerCert: event.value, saved: false)),
    );
    on<ProfileFormPkcs12Imported>(
      (event, emit) => emit(
        state.copyWith(
          clientCert: event.clientCert,
          clientKey: event.clientKey,
          caCert: event.caCert.isNotEmpty ? event.caCert : state.caCert,
          clientCertSummary: event.clientCertSummary,
          caCertSummary: event.caCert.isNotEmpty
              ? event.caCertSummary
              : state.caCertSummary,
          saved: false,
        ),
      ),
    );
    on<ProfileFormClientCertImported>(
      (event, emit) => emit(
        state.copyWith(
          clientCert: event.clientCert,
          clientCertSummary: event.summary,
          saved: false,
        ),
      ),
    );
    on<ProfileFormClientKeyImported>(
      (event, emit) =>
          emit(state.copyWith(clientKey: event.clientKey, saved: false)),
    );
    on<ProfileFormClientCertCleared>(
      (event, emit) => emit(
        state.copyWith(
          clientCert: '',
          clientKey: '',
          clientCertSummary: '',
          saved: false,
        ),
      ),
    );
    on<ProfileFormCaCertImported>(
      (event, emit) => emit(
        state.copyWith(
          caCert: event.caCert,
          caCertSummary: event.summary,
          saved: false,
        ),
      ),
    );
    on<ProfileFormCaCertCleared>(
      (event, emit) =>
          emit(state.copyWith(caCert: '', caCertSummary: '', saved: false)),
    );
    on<ProfileFormDnsAutomaticChanged>(
      (event, emit) =>
          emit(state.copyWith(dnsAutomatic: event.value, saved: false)),
    );
    on<ProfileFormDns1Changed>(
      (event, emit) => emit(state.copyWith(dns1: event.value, saved: false)),
    );
    on<ProfileFormDns1ProtocolChanged>(
      (event, emit) =>
          emit(state.copyWith(dns1Protocol: event.value, saved: false)),
    );
    on<ProfileFormDns2Changed>(
      (event, emit) => emit(state.copyWith(dns2: event.value, saved: false)),
    );
    on<ProfileFormDns2ProtocolChanged>(
      (event, emit) =>
          emit(state.copyWith(dns2Protocol: event.value, saved: false)),
    );
    on<ProfileFormMtuChanged>(
      (event, emit) =>
          emit(state.copyWith(mtu: event.value.trim(), saved: false)),
    );
    on<ProfileFormPppAuthChanged>(
      (event, emit) => emit(state.copyWith(pppAuth: event.value, saved: false)),
    );
    on<ProfileFormMppeModeChanged>(
      (event, emit) =>
          emit(state.copyWith(mppeMode: event.value, saved: false)),
    );
    on<ProfileFormLcpExtensionsChanged>(
      (event, emit) =>
          emit(state.copyWith(lcpExtensions: event.value, saved: false)),
    );
    on<ProfileFormSwCompressionChanged>(
      (event, emit) =>
          emit(state.copyWith(swCompression: event.value, saved: false)),
    );
    on<ProfileFormMultilinkChanged>(
      (event, emit) =>
          emit(state.copyWith(multilink: event.value, saved: false)),
    );
    on<ProfileFormForceUserspaceVpnChanged>(
      (event, emit) =>
          emit(state.copyWith(forceUserspaceVpn: event.value, saved: false)),
    );
    on<ProfileFormDisableIpv6Changed>(
      (event, emit) =>
          emit(state.copyWith(disableIpv6: event.value, saved: false)),
    );
    on<ProfileFormL2tpv3ModeChanged>(
      (event, emit) =>
          emit(state.copyWith(l2tpv3Mode: event.value, saved: false)),
    );
    on<_ProfileFormRootDetectedLoaded>(
      (event, emit) => emit(state.copyWith(rootDetected: event.value)),
    );
    on<ProfileFormSaveRequested>(_onSaveRequested);
    on<ProfileFormSecureStorageResetRequested>(_onSecureStorageResetRequested);
  }

  final ProfilesRepository _profilesRepository;
  final LogsRepository? _logsRepository;
  final bool Function()? _canSelectAsLastProfile;
  final Future<bool> Function() _isRootDetected;
  bool _isNewProfile = false;
  Profile? _initialProfile;
  String _initialPassword = '';
  String _initialPsk = '';
  String _initialClientCert = '';
  String _initialClientKey = '';
  String _initialCaCert = '';

  static Future<bool> _defaultRootDetector() =>
      AppInfoBridge().isRootDetected();

  void _log(LogLevel level, String message) {
    _logsRepository?.logDart(level, 'profile_form', message);
  }

  void _logSaved(Profile profile, {bool afterReset = false}) {
    if (state.protocol == TunnelProtocol.l2tpv3 &&
        !state.rootDetected &&
        state.l2tpv3Mode == L2tpv3Mode.ip115) {
      _log(
        LogLevel.info,
        'Profile save coerced L2TPv3 IP115 to UDP1701 '
        'profile=${profile.id} reason=root_absent',
      );
    }
    final action = _isNewProfile ? 'created' : 'updated';
    final suffix = afterReset ? ' after reset' : '';
    final List<String>? changedFields =
        (!_isNewProfile && _initialProfile != null)
        ? <String>[
            ...Profile.changedFieldNames(_initialProfile!, profile),
            if (_initialPassword != state.password) 'password',
            if (profile.effectiveIpsecAuth == IpsecAuthMethod.psk &&
                _initialPsk != state.psk)
              'psk',
            if (profile.effectiveIpsecAuth == IpsecAuthMethod.certificate &&
                _initialClientCert != state.clientCert)
              'clientCert',
            if (profile.effectiveIpsecAuth == IpsecAuthMethod.certificate &&
                _initialClientKey != state.clientKey)
              'clientKey',
            if (profile.effectiveIpsecAuth == IpsecAuthMethod.certificate &&
                _initialCaCert != state.caCert)
              'caCert',
          ]
        : null;
    _log(
      LogLevel.debug,
      'Profile $action$suffix profile=${profile.id} '
      'protocol=${profile.protocol.jsonValue} '
      'ipsecAuth=${profile.effectiveIpsecAuth.jsonValue} '
      '${profile.effectiveIpsecAuth == IpsecAuthMethod.certificate ? 'verifyServerCert=${profile.effectiveVerifyServerCert} customCa=${state.caCert.isNotEmpty} ' : ''}'
      '${profile.protocol == TunnelProtocol.l2tpv3 ? 'l2tpv3Mode=${profile.l2tpv3Mode.jsonValue} ' : ''}'
      'pppAuth=${profile.pppAuth.jsonValue} '
      'mppe=${profile.mppeMode.jsonValue} '
      'lcpExt=${profile.lcpExtensions.jsonValue} '
      'swComp=${profile.swCompression.jsonValue} '
      'multilink=${profile.multilink.jsonValue} '
      'forceUserspace=${profile.forceUserspaceVpn} '
      'disableIpv6=${profile.disableIpv6} '
      'name=${quoteLogValue(profile.displayName)} server=${profile.server} '
      'dnsAuto=${profile.dnsAutomatic} mtu=${profile.mtu?.toString() ?? 'auto'}'
      '${changedFields != null ? ' changed=[${changedFields.join(',')}]' : ''}',
    );
    _isNewProfile = false;
    _initialProfile = profile;
    _initialPassword = state.password;
    _initialPsk = profile.effectiveIpsecAuth == IpsecAuthMethod.psk
        ? state.psk
        : '';
    _initialClientCert =
        profile.effectiveIpsecAuth == IpsecAuthMethod.certificate
        ? state.clientCert
        : '';
    _initialClientKey =
        profile.effectiveIpsecAuth == IpsecAuthMethod.certificate
        ? state.clientKey
        : '';
    _initialCaCert = profile.effectiveIpsecAuth == IpsecAuthMethod.certificate
        ? state.caCert
        : '';
  }

  Future<void> _refreshRootDetection() async {
    final detected = await _isRootDetected();
    if (!isClosed && detected != state.rootDetected) {
      add(_ProfileFormRootDetectedLoaded(detected));
    }
  }

  Future<void> _onStarted(
    ProfileFormStarted event,
    Emitter<ProfileFormState> emit,
  ) async {
    final profileId = event.profileId;
    _isNewProfile = profileId == null;
    if (profileId == null) {
      _initialProfile = null;
      _initialPassword = '';
      _initialPsk = '';
      _initialClientCert = '';
      _initialClientKey = '';
      _initialCaCert = '';
      final existing = await _profilesRepository.loadProfiles();
      final defaultName = ProfileStore.nextDefaultProfileName(
        existing.map((p) => p.displayName),
      );
      emit(
        state.copyWith(
          profileId: _profilesRepository.newProfileId(),
          loading: false,
          clearLoadError: true,
          displayName: defaultName,
          protocol: TunnelProtocol.l2tp,
          ipsecAuth: IpsecAuthMethod.psk,
          verifyServerCert: true,
          clientCert: '',
          clientKey: '',
          caCert: '',
          clientCertSummary: '',
          caCertSummary: '',
          validationAttempted: false,
          server: 'vpn.example.com',
          user: '',
          password: '',
          psk: '',
          dnsAutomatic: true,
          dns1: '',
          dns1Protocol: DnsProtocol.dnsOverUdp,
          dns2: '',
          dns2Protocol: DnsProtocol.dnsOverUdp,
          mtu: '',
          pppAuth: PppAuthMethod.auto,
          mppeMode: MppeMode.auto,
          lcpExtensions: LcpExtensionsMode.auto,
          swCompression: PppSettingMode.auto,
          multilink: PppSettingMode.auto,
          rootDetected: false,
          forceUserspaceVpn: false,
          l2tpv3Mode: L2tpv3Mode.udp1701,
          disableIpv6: false,
          favorite: false,
          clearSubscriptionId: true,
          saved: false,
        ),
      );
      unawaited(_refreshRootDetection());
      return;
    }
    final row = await _profilesRepository.loadProfileWithSecrets(profileId);
    if (row == null) {
      emit(
        state.copyWith(
          profileId: profileId,
          loading: false,
          loadError: AppL10n.current.profileNoLongerExists,
        ),
      );
      return;
    }
    final profile = row.profile;
    final effectiveAuth = profile.effectiveIpsecAuth;
    _initialProfile = profile;
    _initialPassword = row.password;
    _initialPsk = effectiveAuth == IpsecAuthMethod.psk ? row.psk : '';
    _initialClientCert = effectiveAuth == IpsecAuthMethod.certificate
        ? row.clientCert
        : '';
    _initialClientKey = effectiveAuth == IpsecAuthMethod.certificate
        ? row.clientKey
        : '';
    _initialCaCert = effectiveAuth == IpsecAuthMethod.certificate
        ? row.caCert
        : '';
    emit(
      state.copyWith(
        profileId: profile.id,
        loading: false,
        clearLoadError: true,
        displayName: profile.displayName,
        protocol: profile.protocol,
        ipsecAuth: effectiveAuth,
        verifyServerCert: profile.effectiveVerifyServerCert,
        clientCert: row.clientCert,
        clientKey: row.clientKey,
        caCert: row.caCert,
        clientCertSummary: profile.effectiveClientCertSummary,
        caCertSummary: profile.effectiveCaCertSummary,
        validationAttempted: false,
        server: profile.server,
        user: profile.user,
        password: row.password,
        psk: row.psk,
        dnsAutomatic: profile.dnsAutomatic,
        dns1: profile.dns1Host,
        dns1Protocol: profile.dns1Protocol,
        dns2: profile.dns2Host,
        dns2Protocol: profile.dns2Protocol,
        mtu: profile.mtu?.toString() ?? '',
        pppAuth: profile.pppAuth,
        mppeMode: profile.mppeMode,
        lcpExtensions: profile.lcpExtensions,
        swCompression: profile.swCompression,
        multilink: profile.multilink,
        rootDetected: false,
        forceUserspaceVpn:
            !profile.protocol.isPptp && profile.forceUserspaceVpn,
        l2tpv3Mode: profile.protocol == TunnelProtocol.l2tpv3
            ? profile.l2tpv3Mode
            : L2tpv3Mode.udp1701,
        disableIpv6: profile.disableIpv6,
        favorite: profile.favorite,
        subscriptionId: profile.subscriptionId,
        clearSubscriptionId: profile.subscriptionId == null,
      ),
    );
    unawaited(_refreshRootDetection());
  }

  Profile? _validateAndBuildProfile(
    Emitter<ProfileFormState> emit, {
    String? fallbackDisplayName,
  }) {
    final serverTrim = Profile.normalizeServer(state.server);
    if (serverTrim.isEmpty) {
      _log(LogLevel.debug, 'Profile save blocked: empty server');
      emit(_messageState(AppL10n.current.enterServerAddress));
      return null;
    }
    final serverErrorText = state.serverErrorText;
    if (serverErrorText != null) {
      _log(
        LogLevel.debug,
        'Profile save blocked: invalid server configuration',
      );
      emit(_messageState(serverErrorText));
      return null;
    }
    final userErrorText = state.userErrorText;
    if (userErrorText != null) {
      _log(LogLevel.debug, 'Profile save blocked: username exceeds RFC limit');
      emit(_messageState(userErrorText));
      return null;
    }
    final passwordErrorText = state.passwordErrorText;
    if (passwordErrorText != null) {
      _log(LogLevel.debug, 'Profile save blocked: password exceeds RFC limit');
      emit(_messageState(passwordErrorText));
      return null;
    }
    final mtuErrorText = state.mtuErrorText;
    if (mtuErrorText != null) {
      _log(LogLevel.debug, 'Profile save blocked: invalid mtu');
      emit(_messageState(mtuErrorText));
      return null;
    }
    final mtuTrimmed = state.mtu.trim();
    final int? mtu = mtuTrimmed.isEmpty
        ? null
        : Profile.normalizeMtu(int.parse(mtuTrimmed));
    final mppeErrorText = state.mppeErrorText;
    if (mppeErrorText != null) {
      _log(LogLevel.debug, 'Profile save blocked: incompatible pppAuth/mppe');
      emit(_messageState(mppeErrorText));
      return null;
    }
    if (!state.protocol.isPptp &&
        state.ipsecAuth == IpsecAuthMethod.psk &&
        state.psk.isEmpty) {
      _log(LogLevel.debug, 'Profile save blocked: empty ipsec psk');
      emit(
        _messageState(
          AppL10n.current.ipsecPskRequired,
          validationAttempted: true,
        ),
      );
      return null;
    }
    if (!state.protocol.isPptp &&
        state.ipsecAuth == IpsecAuthMethod.certificate) {
      if (state.clientCert.trim().isEmpty) {
        _log(LogLevel.debug, 'Profile save blocked: missing client cert');
        emit(
          _messageState(
            AppL10n.current.ipsecClientCertRequired,
            validationAttempted: true,
          ),
        );
        return null;
      }
      if (state.clientKey.trim().isEmpty) {
        _log(LogLevel.debug, 'Profile save blocked: missing client key');
        emit(
          _messageState(
            AppL10n.current.ipsecClientKeyRequired,
            validationAttempted: true,
          ),
        );
        return null;
      }
    }
    if (!state.dnsAutomatic) {
      final dns1ErrorText = state.dns1ErrorText;
      if (dns1ErrorText != null) {
        _log(LogLevel.debug, 'Profile save blocked: invalid dns1');
        emit(_messageState(dns1ErrorText));
        return null;
      }
      final dns2ErrorText = state.dns2ErrorText;
      if (dns2ErrorText != null) {
        _log(LogLevel.debug, 'Profile save blocked: invalid dns2');
        emit(_messageState(dns2ErrorText));
        return null;
      }
      if (Profile.orderedDnsServers(
        dns1Host: state.dns1,
        dns1Protocol: state.dns1Protocol,
        dns2Host: state.dns2,
        dns2Protocol: state.dns2Protocol,
      ).isEmpty) {
        _log(LogLevel.debug, 'Profile save blocked: empty custom dns');
        emit(_messageState(AppL10n.current.enterDnsOrEnableAutomatic));
        return null;
      }
    }

    final trimmedDisplayName = state.displayName.trim();
    final trimmedFallback = fallbackDisplayName?.trim() ?? '';
    final resolvedDisplayName = trimmedDisplayName.isNotEmpty
        ? trimmedDisplayName
        : (trimmedFallback.isNotEmpty ? trimmedFallback : serverTrim);

    final effectiveIpsecAuth = state.protocol.isPptp
        ? IpsecAuthMethod.none
        : state.ipsecAuth;
    return Profile(
      id: state.profileId,
      displayName: resolvedDisplayName,
      server: serverTrim,
      user: state.user,
      protocol: state.protocol,
      ipsecAuth: effectiveIpsecAuth,
      verifyServerCert: state.protocol.isPptp || state.verifyServerCert,
      clientCertSummary: effectiveIpsecAuth == IpsecAuthMethod.certificate
          ? state.clientCertSummary.trim()
          : '',
      caCertSummary: effectiveIpsecAuth == IpsecAuthMethod.certificate
          ? state.caCertSummary.trim()
          : '',
      pppAuth: state.pppAuth,
      mppeMode: state.protocol.isPptp ? state.mppeMode : MppeMode.auto,
      lcpExtensions: state.lcpExtensions,
      swCompression: state.swCompression,
      multilink: state.multilink,
      dnsAutomatic: state.dnsAutomatic,
      dns1Host: Profile.normalizeDnsServerForProtocol(
        state.dns1,
        state.dns1Protocol,
      ),
      dns1Protocol: state.dns1Protocol,
      dns2Host: Profile.normalizeDnsServerForProtocol(
        state.dns2,
        state.dns2Protocol,
      ),
      dns2Protocol: state.dns2Protocol,
      mtu: mtu,
      favorite: state.favorite,
      subscriptionId: state.subscriptionId,
      forceUserspaceVpn: !state.protocol.isPptp && state.forceUserspaceVpn,
      l2tpv3Mode: state.protocol == TunnelProtocol.l2tpv3 && state.rootDetected
          ? state.l2tpv3Mode
          : L2tpv3Mode.udp1701,
      disableIpv6: state.disableIpv6,
    );
  }

  Future<String?> _resolveFallbackDisplayName() async {
    if (state.displayName.trim().isNotEmpty) return null;
    final existing = await _profilesRepository.loadProfiles();
    return ProfileStore.nextDefaultProfileName(
      existing.where((p) => p.id != state.profileId).map((p) => p.displayName),
    );
  }

  Future<void> _onSaveRequested(
    ProfileFormSaveRequested event,
    Emitter<ProfileFormState> emit,
  ) async {
    final fallbackDisplayName = await _resolveFallbackDisplayName();
    final profile = _validateAndBuildProfile(
      emit,
      fallbackDisplayName: fallbackDisplayName,
    );
    if (profile == null) return;

    emit(
      state.copyWith(
        saving: true,
        clearMessage: true,
        saved: false,
        secureStorageWriteFailed: false,
      ),
    );
    try {
      final effectiveAuth = profile.effectiveIpsecAuth;
      await _profilesRepository.upsertProfile(
        profile,
        password: state.password,
        psk: effectiveAuth == IpsecAuthMethod.psk ? state.psk : '',
        clientCert: effectiveAuth == IpsecAuthMethod.certificate
            ? state.clientCert
            : '',
        clientKey: effectiveAuth == IpsecAuthMethod.certificate
            ? state.clientKey
            : '',
        caCert: effectiveAuth == IpsecAuthMethod.certificate
            ? state.caCert
            : '',
        selectAsLastProfile: _canSelectAsLastProfile?.call() ?? true,
      );
      _logSaved(profile);
      emit(state.copyWith(saving: false, saved: true));
    } catch (error) {
      _log(
        LogLevel.warning,
        'Profile save failed profile=${profile.id} error=${error.runtimeType}',
      );
      emit(
        _messageState(
          AppL10n.current.couldNotSaveChanges,
          saving: false,
          secureStorageWriteFailed: true,
        ),
      );
    }
  }

  Future<void> _onSecureStorageResetRequested(
    ProfileFormSecureStorageResetRequested event,
    Emitter<ProfileFormState> emit,
  ) async {
    final fallbackDisplayName = await _resolveFallbackDisplayName();
    final profile = _validateAndBuildProfile(
      emit,
      fallbackDisplayName: fallbackDisplayName,
    );
    if (profile == null) return;

    emit(
      state.copyWith(
        saving: true,
        clearMessage: true,
        saved: false,
        secureStorageWriteFailed: false,
      ),
    );
    _log(
      LogLevel.debug,
      'Retrying profile save after secure storage reset profile=${profile.id}',
    );
    try {
      await _profilesRepository.resetSecureStorage();
      final effectiveAuth = profile.effectiveIpsecAuth;
      await _profilesRepository.upsertProfile(
        profile,
        password: state.password,
        psk: effectiveAuth == IpsecAuthMethod.psk ? state.psk : '',
        clientCert: effectiveAuth == IpsecAuthMethod.certificate
            ? state.clientCert
            : '',
        clientKey: effectiveAuth == IpsecAuthMethod.certificate
            ? state.clientKey
            : '',
        caCert: effectiveAuth == IpsecAuthMethod.certificate
            ? state.caCert
            : '',
        selectAsLastProfile: _canSelectAsLastProfile?.call() ?? true,
      );
      _logSaved(profile, afterReset: true);
      emit(state.copyWith(saving: false, saved: true));
    } catch (error) {
      _log(
        LogLevel.warning,
        'Profile save after secure storage reset failed profile=${profile.id} error=${error.runtimeType}',
      );
      emit(
        _messageState(
          AppL10n.current.couldNotSaveChanges,
          saving: false,
          secureStorageWriteFailed: false,
        ),
      );
    }
  }

  ProfileFormState _messageState(
    String message, {
    bool? saving,
    bool? secureStorageWriteFailed,
    bool? validationAttempted,
  }) {
    return state.copyWith(
      saving: saving ?? false,
      messageId: state.messageId + 1,
      message: message,
      saved: false,
      secureStorageWriteFailed: secureStorageWriteFailed,
      validationAttempted: validationAttempted,
    );
  }
}

String? _dnsErrorText(
  String label,
  String value,
  DnsProtocol protocol, {
  required bool disableIpv6,
}) {
  final invalid = Profile.invalidDnsServer(value, protocol);
  if (invalid != null) {
    return Profile.validationMessageForDnsServer(label, value, protocol);
  }
  if (Profile.isIpv6DnsDisabledConflict(disableIpv6, value, protocol)) {
    return AppL10n.current.ipv6DnsConflictsWithDisableIpv6(label);
  }
  return null;
}
