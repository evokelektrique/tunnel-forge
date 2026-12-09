import 'dart:async' show unawaited;
import 'dart:convert' show utf8;
import 'dart:typed_data';

import 'package:bloc/bloc.dart';
import 'package:equatable/equatable.dart';

import 'package:tunnel_forge/core/logging/diagnostics_log_store.dart';
import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/platform/app_info_bridge.dart';
import 'package:tunnel_forge/features/home/domain/log_redaction.dart';
import 'package:tunnel_forge/features/profiles/data/certificate_parser.dart';
import 'package:tunnel_forge/features/profiles/data/profile_store.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/l10n/app_localizations.dart';

enum CertPassphraseTarget { pkcs12, privateKey }

class PendingCertPassphrase extends Equatable {
  const PendingCertPassphrase({
    required this.requestId,
    required this.target,
    this.errorText,
  });

  final int requestId;
  final CertPassphraseTarget target;
  final String? errorText;

  @override
  List<Object?> get props => [requestId, target, errorText];
}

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

final class ProfileFormDraftUpdated extends ProfileFormEvent {
  const ProfileFormDraftUpdated({
    this.displayName,
    this.protocol,
    this.server,
    this.user,
    this.password,
    this.psk,
    this.ipsecAuth,
    this.verifyServerCert,
    this.dnsAutomatic,
    this.dns1,
    this.dns1Protocol,
    this.dns2,
    this.dns2Protocol,
    this.mtu,
    this.pppAuth,
    this.mppeMode,
    this.lcpExtensions,
    this.swCompression,
    this.multilink,
    this.forceUserspaceVpn,
    this.disableIpv6,
    this.l2tpv3Mode,
  });

  final String? displayName;
  final TunnelProtocol? protocol;
  final String? server;
  final String? user;
  final String? password;
  final String? psk;
  final IpsecAuthMethod? ipsecAuth;
  final bool? verifyServerCert;
  final bool? dnsAutomatic;
  final String? dns1;
  final DnsProtocol? dns1Protocol;
  final String? dns2;
  final DnsProtocol? dns2Protocol;
  final String? mtu;
  final PppAuthMethod? pppAuth;
  final MppeMode? mppeMode;
  final LcpExtensionsMode? lcpExtensions;
  final PppSettingMode? swCompression;
  final PppSettingMode? multilink;
  final bool? forceUserspaceVpn;
  final bool? disableIpv6;
  final L2tpv3Mode? l2tpv3Mode;

  @override
  List<Object?> get props => [
    displayName,
    protocol,
    server,
    user,
    password,
    psk,
    ipsecAuth,
    verifyServerCert,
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
    forceUserspaceVpn,
    disableIpv6,
    l2tpv3Mode,
  ];
}

final class ProfileFormPkcs12Picked extends ProfileFormEvent {
  const ProfileFormPkcs12Picked(this.bytes);

  final Uint8List bytes;

  @override
  List<Object?> get props => [bytes];
}

final class ProfileFormClientCertPicked extends ProfileFormEvent {
  const ProfileFormClientCertPicked(this.bytes);

  final Uint8List bytes;

  @override
  List<Object?> get props => [bytes];
}

final class ProfileFormClientKeyPicked extends ProfileFormEvent {
  const ProfileFormClientKeyPicked(this.bytes);

  final Uint8List bytes;

  @override
  List<Object?> get props => [bytes];
}

final class ProfileFormCaCertPicked extends ProfileFormEvent {
  const ProfileFormCaCertPicked(this.bytes);

  final Uint8List bytes;

  @override
  List<Object?> get props => [bytes];
}

final class ProfileFormCertPassphraseSubmitted extends ProfileFormEvent {
  const ProfileFormCertPassphraseSubmitted(this.password);

  final String password;

  @override
  List<Object?> get props => [password];
}

final class ProfileFormCertPassphraseCancelled extends ProfileFormEvent {
  const ProfileFormCertPassphraseCancelled();
}

final class ProfileFormClientCertCleared extends ProfileFormEvent {
  const ProfileFormClientCertCleared();
}

final class ProfileFormCaCertCleared extends ProfileFormEvent {
  const ProfileFormCaCertCleared();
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
    this.importingCert = false,
    this.pendingPassphrase,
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
    this.rootDetectionLoaded = false,
    this.forceUserspaceVpn = false,
    this.l2tpv3Mode = L2tpv3Mode.udp1701,
    this.disableIpv6 = false,
    this.favorite = false,
    this.subscriptionId,
    this.messageId = 0,
    this.message,
    this.messageIsError = true,
    this.focusErrorTab = true,
    this.saved = false,
    this.secureStorageWriteFailed = false,
  });

  final String profileId;
  final bool loading;
  final bool saving;
  final bool importingCert;
  final PendingCertPassphrase? pendingPassphrase;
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
  final bool rootDetectionLoaded;
  final bool forceUserspaceVpn;
  final L2tpv3Mode l2tpv3Mode;
  final bool disableIpv6;
  final bool favorite;
  final String? subscriptionId;
  final int messageId;
  final String? message;
  final bool messageIsError;
  final bool focusErrorTab;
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
    bool? importingCert,
    PendingCertPassphrase? pendingPassphrase,
    bool clearPendingPassphrase = false,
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
    bool? rootDetectionLoaded,
    bool? forceUserspaceVpn,
    L2tpv3Mode? l2tpv3Mode,
    bool? disableIpv6,
    bool? favorite,
    String? subscriptionId,
    bool clearSubscriptionId = false,
    int? messageId,
    String? message,
    bool clearMessage = false,
    bool? messageIsError,
    bool? focusErrorTab,
    bool? saved,
    bool? secureStorageWriteFailed,
  }) {
    return ProfileFormState(
      profileId: profileId ?? this.profileId,
      loading: loading ?? this.loading,
      saving: saving ?? this.saving,
      importingCert: importingCert ?? this.importingCert,
      pendingPassphrase: clearPendingPassphrase
          ? null
          : (pendingPassphrase ?? this.pendingPassphrase),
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
      rootDetectionLoaded: rootDetectionLoaded ?? this.rootDetectionLoaded,
      forceUserspaceVpn: forceUserspaceVpn ?? this.forceUserspaceVpn,
      l2tpv3Mode: l2tpv3Mode ?? this.l2tpv3Mode,
      disableIpv6: disableIpv6 ?? this.disableIpv6,
      favorite: favorite ?? this.favorite,
      subscriptionId: clearSubscriptionId
          ? null
          : (subscriptionId ?? this.subscriptionId),
      messageId: messageId ?? this.messageId,
      message: clearMessage ? null : (message ?? this.message),
      messageIsError: messageIsError ?? this.messageIsError,
      focusErrorTab: focusErrorTab ?? this.focusErrorTab,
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
    importingCert,
    pendingPassphrase,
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
    rootDetectionLoaded,
    forceUserspaceVpn,
    l2tpv3Mode,
    disableIpv6,
    favorite,
    subscriptionId,
    messageId,
    message,
    messageIsError,
    focusErrorTab,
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
    this._profileStore, {
    CertificateParser? certificateParser,
    DiagnosticsLogStore? logStore,
    bool Function()? canSelectAsLastProfile,
    Future<bool> Function()? isRootDetected,
  }) : _certificateParser =
           certificateParser ?? const MethodChannelCertificateParser(),
       _logStore = logStore,
       _canSelectAsLastProfile = canSelectAsLastProfile,
       _isRootDetected = isRootDetected ?? _defaultRootDetector,
       super(const ProfileFormState()) {
    on<ProfileFormStarted>(_onStarted);
    on<ProfileFormDraftUpdated>(_onDraftUpdated);
    on<ProfileFormPkcs12Picked>(_onPkcs12Picked);
    on<ProfileFormClientCertPicked>(
      (event, emit) => _onX509CertPicked(event.bytes, isCa: false, emit: emit),
    );
    on<ProfileFormCaCertPicked>(
      (event, emit) => _onX509CertPicked(event.bytes, isCa: true, emit: emit),
    );
    on<ProfileFormClientKeyPicked>(_onClientKeyPicked);
    on<ProfileFormCertPassphraseSubmitted>(_onCertPassphraseSubmitted);
    on<ProfileFormCertPassphraseCancelled>(_onCertPassphraseCancelled);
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
    on<ProfileFormCaCertCleared>(
      (event, emit) =>
          emit(state.copyWith(caCert: '', caCertSummary: '', saved: false)),
    );
    on<_ProfileFormRootDetectedLoaded>(
      (event, emit) => emit(
        state.copyWith(rootDetected: event.value, rootDetectionLoaded: true),
      ),
    );
    on<ProfileFormSaveRequested>(_onSaveRequested);
    on<ProfileFormSecureStorageResetRequested>(_onSecureStorageResetRequested);
  }

  final ProfileStore _profileStore;
  final CertificateParser _certificateParser;
  final DiagnosticsLogStore? _logStore;
  final bool Function()? _canSelectAsLastProfile;
  final Future<bool> Function() _isRootDetected;
  bool _isNewProfile = false;
  Profile? _initialProfile;
  String _initialPassword = '';
  String _initialPsk = '';
  String _initialClientCert = '';
  String _initialClientKey = '';
  String _initialCaCert = '';
  Uint8List? _pendingCertBytes;
  CertPassphraseTarget? _pendingCertTarget;
  int _passphraseRequestId = 0;

  static Future<bool> _defaultRootDetector() =>
      AppInfoBridge().isRootDetected();

  void _log(LogLevel level, String message) {
    _logStore?.logDart(level, 'profile_form', message);
  }

  void _onDraftUpdated(
    ProfileFormDraftUpdated event,
    Emitter<ProfileFormState> emit,
  ) {
    emit(
      state.copyWith(
        displayName: event.displayName,
        protocol: event.protocol,
        server: event.server,
        user: event.user,
        password: event.password,
        psk: event.psk,
        ipsecAuth: event.ipsecAuth,
        validationAttempted: event.ipsecAuth != null ? false : null,
        verifyServerCert: event.verifyServerCert,
        dnsAutomatic: event.dnsAutomatic,
        dns1: event.dns1,
        dns1Protocol: event.dns1Protocol,
        dns2: event.dns2,
        dns2Protocol: event.dns2Protocol,
        mtu: event.mtu?.trim(),
        pppAuth: event.pppAuth,
        mppeMode: event.mppeMode,
        lcpExtensions: event.lcpExtensions,
        swCompression: event.swCompression,
        multilink: event.multilink,
        forceUserspaceVpn: event.forceUserspaceVpn,
        disableIpv6: event.disableIpv6,
        l2tpv3Mode: event.l2tpv3Mode,
        saved: false,
      ),
    );
  }

  String _localizedCertParseError(
    AppLocalizations t,
    CertificateParseException error,
  ) {
    return switch (error.code) {
      CertificateParseException.wrongPassword => t.certImportWrongPassword,
      CertificateParseException.noRsaKey => t.certImportNoRsaKey,
      CertificateParseException.keyMismatch => t.certImportKeyMismatch,
      _ => t.certImportInvalidFormat,
    };
  }

  void _clearPendingCertImport() {
    _pendingCertBytes = null;
    _pendingCertTarget = null;
  }

  Future<void> _onPkcs12Picked(
    ProfileFormPkcs12Picked event,
    Emitter<ProfileFormState> emit,
  ) async {
    if (state.importingCert) return;
    final t = AppL10n.current;
    if (event.bytes.isEmpty) {
      emit(
        _messageState(
          t.couldNotReadSelectedFile,
          messageIsError: true,
          focusErrorTab: false,
        ),
      );
      return;
    }
    await _attemptPkcs12Parse(
      event.bytes,
      password: '',
      retryErrorText: null,
      emit: emit,
    );
  }

  Future<void> _attemptPkcs12Parse(
    Uint8List bytes, {
    required String? password,
    required String? retryErrorText,
    required Emitter<ProfileFormState> emit,
  }) async {
    final t = AppL10n.current;
    emit(state.copyWith(importingCert: true, clearPendingPassphrase: true));
    try {
      final parsed = await _certificateParser.parsePkcs12(
        bytes,
        password: password,
      );
      _clearPendingCertImport();
      emit(
        state.copyWith(
          importingCert: false,
          clearPendingPassphrase: true,
          clientCert: parsed.clientCertPem,
          clientKey: parsed.clientKeyPem,
          caCert: parsed.caCertPem.isNotEmpty ? parsed.caCertPem : state.caCert,
          clientCertSummary: parsed.clientCertSummary,
          caCertSummary: parsed.caCertPem.isNotEmpty
              ? parsed.caCertSummary
              : state.caCertSummary,
          messageId: state.messageId + 1,
          message: t.certImportSuccess,
          messageIsError: false,
          focusErrorTab: false,
          saved: false,
        ),
      );
    } on CertificateParseException catch (error) {
      if (error.code == CertificateParseException.wrongPassword) {
        _pendingCertBytes = bytes;
        _pendingCertTarget = CertPassphraseTarget.pkcs12;
        _passphraseRequestId += 1;
        emit(
          state.copyWith(
            importingCert: true,
            pendingPassphrase: PendingCertPassphrase(
              requestId: _passphraseRequestId,
              target: CertPassphraseTarget.pkcs12,
              errorText: retryErrorText,
            ),
          ),
        );
        return;
      }
      _clearPendingCertImport();
      emit(
        _messageState(
          _localizedCertParseError(t, error),
          importingCert: false,
          messageIsError: true,
          focusErrorTab: false,
        ),
      );
    } catch (_) {
      _clearPendingCertImport();
      emit(
        _messageState(
          t.certImportInvalidFormat,
          importingCert: false,
          messageIsError: true,
          focusErrorTab: false,
        ),
      );
    }
  }

  Future<void> _onX509CertPicked(
    Uint8List bytes, {
    required bool isCa,
    required Emitter<ProfileFormState> emit,
  }) async {
    if (state.importingCert) return;
    final t = AppL10n.current;
    if (bytes.isEmpty) {
      emit(
        _messageState(
          t.couldNotReadSelectedFile,
          messageIsError: true,
          focusErrorTab: false,
        ),
      );
      return;
    }
    emit(state.copyWith(importingCert: true));
    try {
      final parsed = await _certificateParser.parseX509Cert(bytes);
      if (isCa) {
        emit(
          state.copyWith(
            importingCert: false,
            caCert: parsed.certPem,
            caCertSummary: parsed.summary,
            messageId: state.messageId + 1,
            message: t.caCertImportSuccess,
            messageIsError: false,
            focusErrorTab: false,
            saved: false,
          ),
        );
      } else {
        if (state.clientKey.trim().isNotEmpty) {
          await _certificateParser.parsePrivateKey(
            Uint8List.fromList(utf8.encode(state.clientKey)),
            expectedCertPem: parsed.certPem,
          );
        }
        emit(
          state.copyWith(
            importingCert: false,
            clientCert: parsed.certPem,
            clientCertSummary: parsed.summary,
            messageId: state.messageId + 1,
            message: t.certImportSuccess,
            messageIsError: false,
            focusErrorTab: false,
            saved: false,
          ),
        );
      }
    } on CertificateParseException catch (error) {
      emit(
        _messageState(
          _localizedCertParseError(t, error),
          importingCert: false,
          messageIsError: true,
          focusErrorTab: false,
        ),
      );
    } catch (_) {
      emit(
        _messageState(
          t.certImportInvalidFormat,
          importingCert: false,
          messageIsError: true,
          focusErrorTab: false,
        ),
      );
    }
  }

  Future<void> _onClientKeyPicked(
    ProfileFormClientKeyPicked event,
    Emitter<ProfileFormState> emit,
  ) async {
    if (state.importingCert) return;
    final t = AppL10n.current;
    if (event.bytes.isEmpty) {
      emit(
        _messageState(
          t.couldNotReadSelectedFile,
          messageIsError: true,
          focusErrorTab: false,
        ),
      );
      return;
    }
    await _attemptPrivateKeyParse(
      event.bytes,
      password: null,
      retryErrorText: null,
      emit: emit,
    );
  }

  Future<void> _attemptPrivateKeyParse(
    Uint8List bytes, {
    required String? password,
    required String? retryErrorText,
    required Emitter<ProfileFormState> emit,
  }) async {
    final t = AppL10n.current;
    emit(state.copyWith(importingCert: true, clearPendingPassphrase: true));
    try {
      final expectedCertPem = state.clientCert;
      final keyPem = await _certificateParser.parsePrivateKey(
        bytes,
        password: password,
        expectedCertPem: expectedCertPem.isEmpty ? null : expectedCertPem,
      );
      _clearPendingCertImport();
      emit(
        state.copyWith(
          importingCert: false,
          clearPendingPassphrase: true,
          clientKey: keyPem,
          messageId: state.messageId + 1,
          message: t.certKeyImportSuccess,
          messageIsError: false,
          focusErrorTab: false,
          saved: false,
        ),
      );
    } on CertificateParseException catch (error) {
      if (error.code == CertificateParseException.wrongPassword) {
        _pendingCertBytes = bytes;
        _pendingCertTarget = CertPassphraseTarget.privateKey;
        _passphraseRequestId += 1;
        emit(
          state.copyWith(
            importingCert: true,
            pendingPassphrase: PendingCertPassphrase(
              requestId: _passphraseRequestId,
              target: CertPassphraseTarget.privateKey,
              errorText: retryErrorText,
            ),
          ),
        );
        return;
      }
      _clearPendingCertImport();
      emit(
        _messageState(
          _localizedCertParseError(t, error),
          importingCert: false,
          messageIsError: true,
          focusErrorTab: false,
        ),
      );
    } catch (_) {
      _clearPendingCertImport();
      emit(
        _messageState(
          t.certImportInvalidFormat,
          importingCert: false,
          messageIsError: true,
          focusErrorTab: false,
        ),
      );
    }
  }

  Future<void> _onCertPassphraseSubmitted(
    ProfileFormCertPassphraseSubmitted event,
    Emitter<ProfileFormState> emit,
  ) async {
    final bytes = _pendingCertBytes;
    final target = _pendingCertTarget;
    if (bytes == null || target == null) {
      emit(state.copyWith(importingCert: false, clearPendingPassphrase: true));
      return;
    }
    final wrongPasswordText = AppL10n.current.certImportWrongPassword;
    switch (target) {
      case CertPassphraseTarget.pkcs12:
        await _attemptPkcs12Parse(
          bytes,
          password: event.password,
          retryErrorText: wrongPasswordText,
          emit: emit,
        );
      case CertPassphraseTarget.privateKey:
        await _attemptPrivateKeyParse(
          bytes,
          password: event.password,
          retryErrorText: wrongPasswordText,
          emit: emit,
        );
    }
  }

  void _onCertPassphraseCancelled(
    ProfileFormCertPassphraseCancelled event,
    Emitter<ProfileFormState> emit,
  ) {
    _clearPendingCertImport();
    emit(state.copyWith(importingCert: false, clearPendingPassphrase: true));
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
    if (!isClosed) {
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
      final existing = await _profileStore.loadProfiles();
      final defaultName = ProfileStore.nextDefaultProfileName(
        existing.map((p) => p.displayName),
      );
      emit(
        state.copyWith(
          profileId: ProfileStore.newProfileId(),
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
          rootDetectionLoaded: false,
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
    final row = await _profileStore.loadProfileWithSecrets(profileId);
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
        rootDetectionLoaded: false,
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
      l2tpv3Mode:
          state.protocol == TunnelProtocol.l2tpv3 &&
              (state.rootDetected || !state.rootDetectionLoaded)
          ? state.l2tpv3Mode
          : L2tpv3Mode.udp1701,
      disableIpv6: state.disableIpv6,
    );
  }

  Future<String?> _resolveFallbackDisplayName() async {
    if (state.displayName.trim().isNotEmpty) return null;
    final existing = await _profileStore.loadProfiles();
    return ProfileStore.nextDefaultProfileName(
      existing.where((p) => p.id != state.profileId).map((p) => p.displayName),
    );
  }

  Future<void> _onSaveRequested(
    ProfileFormSaveRequested event,
    Emitter<ProfileFormState> emit,
  ) async {
    if (state.loading || state.saving || state.importingCert) return;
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
      await _profileStore.upsertProfile(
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
    if (state.loading || state.saving || state.importingCert) return;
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
      await _profileStore.resetSecureStorage();
      final effectiveAuth = profile.effectiveIpsecAuth;
      await _profileStore.upsertProfile(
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
    bool? importingCert,
    bool? secureStorageWriteFailed,
    bool? validationAttempted,
    bool messageIsError = true,
    bool focusErrorTab = true,
  }) {
    return state.copyWith(
      saving: saving ?? false,
      importingCert: importingCert,
      clearPendingPassphrase: importingCert == false,
      messageId: state.messageId + 1,
      message: message,
      messageIsError: messageIsError,
      focusErrorTab: focusErrorTab,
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
