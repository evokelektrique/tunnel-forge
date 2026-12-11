import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/core/platform/app_info_bridge.dart';
import 'package:tunnel_forge/core/platform/app_info_contract.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_client.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_contract.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_session_config.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('ProxyExposure', () {
    test('displayAddresses prepends loopback only when LAN IP is active', () {
      const lanActive = ProxyExposure(
        active: true,
        bindAddress: '192.168.1.24',
        displayAddress: '192.168.1.24',
        httpPort: 8080,
        socksPort: 1080,
        lanRequested: true,
        lanActive: true,
      );
      expect(lanActive.displayAddresses, ['127.0.0.1', '192.168.1.24']);

      const lanInactive = ProxyExposure(
        active: true,
        bindAddress: '127.0.0.1',
        displayAddress: '127.0.0.1',
        httpPort: 8080,
        socksPort: 1080,
        lanRequested: false,
        lanActive: false,
      );
      expect(lanInactive.displayAddresses, ['127.0.0.1']);

      const lanActiveLoopback = ProxyExposure(
        active: true,
        bindAddress: '127.0.0.1',
        displayAddress: '127.0.0.1',
        httpPort: 8080,
        socksPort: 1080,
        lanRequested: true,
        lanActive: true,
      );
      expect(lanActiveLoopback.displayAddresses, ['127.0.0.1']);
    });
  });

  group('VpnClient', () {
    late List<MethodCall> calls;

    setUp(() {
      calls = [];
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(const MethodChannel(VpnContract.channel), (
            call,
          ) async {
            calls.add(call);
            switch (call.method) {
              case VpnContract.prepareVpn:
                return true;
              case VpnContract.setLogLevel:
              case VpnContract.connect:
              case VpnContract.disconnect:
              case VpnContract.onEngineLogBatch:
                return null;
              case VpnContract.listVpnCandidateApps:
                return <Map<String, String>>[];
              case VpnContract.getAppIcon:
                return Uint8List.fromList([0x89, 0x50, 0x4e, 0x47]);
              case VpnContract.getBatteryOptimizationStatus:
                return <String, Object?>{
                  VpnContract.argBatteryOptimizationState: 'restricted',
                  VpnContract.argBatteryOptimizationPowerSaveMode: true,
                  VpnContract.argBatteryOptimizationManufacturer: 'Google',
                  VpnContract.argBatteryOptimizationAndroidSdkInt: 35,
                };
              case VpnContract.requestIgnoreBatteryOptimizations:
              case VpnContract.openBatteryOptimizationSettings:
              case VpnContract.openManufacturerBackgroundSettings:
                return <String, Object?>{
                  VpnContract.argBatteryOptimizationOutcome: 'settingsOpened',
                };
              default:
                fail('unexpected method ${call.method}');
            }
          });
    });

    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            const MethodChannel(VpnContract.channel),
            null,
          );
    });

    test('prepareVpn', () async {
      final client = VpnClient();
      final ok = await client.prepareVpn();
      expect(ok, isTrue);
      expect(calls, hasLength(1));
      expect(calls.single.method, VpnContract.prepareVpn);
    });

    test('getBatteryOptimizationStatus maps native snapshot', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            const MethodChannel(AppInfoContract.channel),
            (call) async {
              calls.add(call);
              return <String, Object?>{
                VpnContract.argBatteryOptimizationState: 'restricted',
                VpnContract.argBatteryOptimizationPowerSaveMode: true,
                VpnContract.argBatteryOptimizationManufacturer: 'Google',
                VpnContract.argBatteryOptimizationAndroidSdkInt: 35,
              };
            },
          );
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              const MethodChannel(AppInfoContract.channel),
              null,
            );
      });
      final bridge = AppInfoBridge();
      final status = await bridge.getBatteryOptimizationStatus();
      bridge.dispose();
      expect(status.state, BatteryOptimizationState.restricted);
      expect(status.powerSaveMode, isTrue);
      expect(status.manufacturer, 'Google');
      expect(status.androidSdkInt, 35);
      expect(calls.single.method, AppInfoContract.getBatteryOptimizationStatus);
    });

    test('requestIgnoreBatteryOptimizations maps outcome', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            const MethodChannel(AppInfoContract.channel),
            (call) async {
              calls.add(call);
              return <String, Object?>{
                VpnContract.argBatteryOptimizationOutcome: 'settingsOpened',
              };
            },
          );
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              const MethodChannel(AppInfoContract.channel),
              null,
            );
      });
      final bridge = AppInfoBridge();
      final result = await bridge.requestIgnoreBatteryOptimizations();
      bridge.dispose();
      expect(result.outcome, BatteryOptimizationRequestOutcome.settingsOpened);
      expect(
        calls.single.method,
        AppInfoContract.requestIgnoreBatteryOptimizations,
      );
    });

    test('connect map', () async {
      final client = VpnClient();
      await client.connect(
        const TunnelSessionConfig(
          server: '10.0.0.1',
          user: 'u',
          dnsAutomatic: false,
          dnsServers: [
            DnsServerConfig(host: '1.1.1.1', protocol: DnsProtocol.dnsOverUdp),
          ],
          secrets: ProfileSecrets(password: 'p', psk: 's'),
        ),
      );
      expect(calls.single.method, VpnContract.connect);
      final args = calls.single.arguments as Map;
      expect(args[VpnContract.argServer], '10.0.0.1');
      expect(args[VpnContract.argUser], 'u');
      expect(args[VpnContract.argPassword], 'p');
      expect(args[VpnContract.argPsk], 's');
      expect(args[VpnContract.argDnsAutomatic], isFalse);
      expect(args[VpnContract.argDnsServers], [
        {
          VpnContract.argDnsServerHost: '1.1.1.1',
          VpnContract.argDnsServerProtocol: DnsProtocol.dnsOverUdp.jsonValue,
        },
      ]);
      expect(args.containsKey(VpnContract.argMtu), isFalse);
      expect(args[VpnContract.argPppAuth], VpnContract.pppAuthAuto);
      expect(args[VpnContract.argMppe], VpnContract.mppeAuto);
      expect(args[VpnContract.argLcpExtensions], VpnContract.pppSettingAuto);
      expect(args[VpnContract.argSwCompression], VpnContract.pppSettingAuto);
      expect(args[VpnContract.argMultilink], VpnContract.pppSettingAuto);
      expect(
        args[VpnContract.argConnectionMode],
        ConnectionMode.vpnTunnel.jsonValue,
      );
      expect(args[VpnContract.argSplitTunnelEnabled], isFalse);
      expect(
        args[VpnContract.argSplitTunnelMode],
        SplitTunnelMode.inclusive.jsonValue,
      );
      expect(
        args[VpnContract.argSplitTunnelInclusivePackages],
        isA<List<Object?>>(),
      );
      expect(
        (args[VpnContract.argSplitTunnelInclusivePackages] as List).isEmpty,
        isTrue,
      );
      expect(
        args[VpnContract.argSplitTunnelExclusivePackages],
        isA<List<Object?>>(),
      );
      expect(
        (args[VpnContract.argSplitTunnelExclusivePackages] as List).isEmpty,
        isTrue,
      );
      expect(args[VpnContract.argProxyHttpPort], ProxySettings.defaultHttpPort);
      expect(
        args[VpnContract.argProxySocksPort],
        ProxySettings.defaultSocksPort,
      );
      expect(args[VpnContract.argProxyAllowLan], isFalse);
      expect(args[VpnContract.argAllowDirectLan], isFalse);
      calls.clear();

      await client.connect(
        const TunnelSessionConfig(server: '10.0.0.1', mtu: 1400),
      );
      final explicitArgs = calls.single.arguments as Map;
      expect(explicitArgs[VpnContract.argMtu], 1400);
    });

    test('connect map includes split-tunnel settings', () async {
      final client = VpnClient();
      await client.connect(
        const TunnelSessionConfig(
          server: '10.0.0.1',
          runtime: TunnelRuntimeSettings(
            splitTunnelSettings: SplitTunnelSettings(
              enabled: true,
              mode: SplitTunnelMode.exclusive,
              inclusivePackages: ['com.example.a'],
              exclusivePackages: ['com.example.b'],
            ),
          ),
        ),
      );
      final args = calls.single.arguments as Map;
      expect(args[VpnContract.argSplitTunnelEnabled], isTrue);
      expect(
        args[VpnContract.argSplitTunnelMode],
        SplitTunnelMode.exclusive.jsonValue,
      );
      expect(args[VpnContract.argSplitTunnelInclusivePackages], [
        'com.example.a',
      ]);
      expect(args[VpnContract.argSplitTunnelExclusivePackages], [
        'com.example.b',
      ]);
    });

    test('connect map includes proxy-only settings', () async {
      final client = VpnClient();
      await client.connect(
        const TunnelSessionConfig(
          server: '10.0.0.1',
          runtime: TunnelRuntimeSettings(
            connectionMode: ConnectionMode.proxyOnly,
            proxySettings: ProxySettings(
              httpPort: 18080,
              socksPort: 11080,
              allowLanConnections: true,
            ),
          ),
        ),
      );
      final args = calls.single.arguments as Map;
      expect(
        args[VpnContract.argConnectionMode],
        ConnectionMode.proxyOnly.jsonValue,
      );
      expect(args[VpnContract.argProxyHttpPort], 18080);
      expect(args[VpnContract.argProxySocksPort], 11080);
      expect(args[VpnContract.argProxyAllowLan], isTrue);
    });

    test('connect map includes proxy auth independently of LAN', () async {
      final client = VpnClient();
      await client.connect(
        const TunnelSessionConfig(
          server: '10.0.0.1',
          runtime: TunnelRuntimeSettings(
            connectionMode: ConnectionMode.proxyOnly,
            proxySettings: ProxySettings(
              allowLanConnections: false,
              authEnabled: true,
              authUsername: ' alice ',
              authPassword: 'secret',
            ),
          ),
        ),
      );
      final args = calls.single.arguments as Map;
      expect(args[VpnContract.argProxyAllowLan], isFalse);
      expect(args[VpnContract.argProxyAuthEnabled], isTrue);
      expect(args[VpnContract.argProxyAuthUsername], 'alice');
      expect(args[VpnContract.argProxyAuthPassword], 'secret');
    });

    test('listVpnCandidateApps maps rows', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(const MethodChannel(VpnContract.channel), (
            call,
          ) async {
            if (call.method == VpnContract.listVpnCandidateApps) {
              return [
                {'packageName': 'a.b', 'label': 'App B'},
                {'packageName': 'bad', 'label': 1},
              ];
            }
            return null;
          });
      final client = VpnClient();
      final apps = await client.listVpnCandidateApps();
      expect(apps, hasLength(1));
      expect(apps.single.packageName, 'a.b');
      expect(apps.single.label, 'App B');
    });

    test('getAppIcon', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(const MethodChannel(VpnContract.channel), (
            call,
          ) async {
            expect(call.method, VpnContract.getAppIcon);
            expect(call.arguments, 'com.example.app');
            return Uint8List.fromList([1, 2, 3]);
          });
      final client = VpnClient();
      final bytes = await client.getAppIcon('com.example.app');
      expect(bytes, Uint8List.fromList([1, 2, 3]));
    });

    test('disconnect', () async {
      final client = VpnClient();
      await client.disconnect(
        connectionMode: ConnectionMode.proxyOnly,
        attemptId: 'attempt-1',
      );
      expect(calls.single.method, VpnContract.disconnect);
      expect(calls.single.arguments, <String, Object?>{
        VpnContract.argConnectionMode: VpnContract.modeProxyOnly,
        VpnContract.argAttemptId: 'attempt-1',
      });
    });

    test('getRuntimeState parses connected proxy snapshot', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(const MethodChannel(VpnContract.channel), (
            call,
          ) async {
            expect(call.method, VpnContract.getRuntimeState);
            return <String, Object?>{
              VpnContract.argTunnelState: VpnTunnelState.connected,
              VpnContract.argTunnelDetail: 'Local proxy listeners are active.',
              VpnContract.argAttemptId: 'attempt-proxy',
              VpnContract.argConnectionMode: ConnectionMode.proxyOnly.jsonValue,
              VpnContract.argProxyExposureActive: true,
              VpnContract.argProxyExposureBindAddress: '0.0.0.0',
              VpnContract.argProxyExposureDisplayAddress: '192.168.1.24',
              VpnContract.argProxyExposureHttpPort: 18080,
              VpnContract.argProxyExposureSocksPort: 11080,
              VpnContract.argProxyExposureLanRequested: true,
              VpnContract.argProxyExposureLanActive: true,
              VpnContract.argProxyExposureWarning: null,
            };
          });
      final state = await VpnClient().getRuntimeState();
      expect(
        state,
        const TunnelRuntimeState(
          state: VpnTunnelState.connected,
          detail: 'Local proxy listeners are active.',
          connectionMode: ConnectionMode.proxyOnly,
          attemptId: 'attempt-proxy',
          proxyExposure: ProxyExposure(
            active: true,
            bindAddress: '0.0.0.0',
            displayAddress: '192.168.1.24',
            httpPort: 18080,
            socksPort: 11080,
            lanRequested: true,
            lanActive: true,
          ),
        ),
      );
    });

    test(
      'getRuntimeState parses pending lastTerminal payload when stopped',
      () async {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              const MethodChannel(VpnContract.channel),
              (call) async {
                expect(call.method, VpnContract.getRuntimeState);
                return <String, Object?>{
                  VpnContract.argTunnelState: VpnTunnelState.stopped,
                  VpnContract.argTunnelDetail: 'Idle',
                  VpnContract.argAttemptId: '',
                  VpnContract.argConnectionMode:
                      ConnectionMode.vpnTunnel.jsonValue,
                  VpnContract.argLastTerminal: <String, Object?>{
                    VpnContract.argTunnelState: VpnTunnelState.failed,
                    VpnContract.argTunnelDetail: 'PPP negotiation failed.',
                    VpnContract.argAttemptId: 'attempt-7',
                    VpnContract.argTunnelFailure: <String, Object?>{
                      'namespace': 'mschap',
                      'code': 691,
                    },
                  },
                };
              },
            );
        final state = await VpnClient().getRuntimeState();
        expect(state.state, VpnTunnelState.stopped);
        expect(state.lastTerminal?.state, VpnTunnelState.failed);
        expect(state.lastTerminal?.detail, 'PPP negotiation failed.');
        expect(state.lastTerminal?.attemptId, 'attempt-7');
        expect(state.lastTerminal?.failure?.code, '691');
      },
    );

    test('getRuntimeState returns idle on platform error', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(const MethodChannel(VpnContract.channel), (
            call,
          ) async {
            throw PlatformException(code: 'boom');
          });
      expect(
        await VpnClient().getRuntimeState(),
        const TunnelRuntimeState.idle(),
      );
    });

    test('tunnel state callback parses attempt id when present', () async {
      String? seenState;
      String? seenDetail;
      String? seenAttemptId;
      String? seenFailureSummary;
      final client = VpnClient(
        onTunnelState: (state, detail, attemptId, failure, tunnelIpStack) {
          seenState = state;
          seenDetail = detail;
          seenAttemptId = attemptId;
          seenFailureSummary = failure?.summary;
        },
      );
      const codec = StandardMethodCodec();
      final data = codec.encodeMethodCall(
        const MethodCall(VpnContract.onTunnelState, <String, Object?>{
          VpnContract.argTunnelState: VpnTunnelState.failed,
          VpnContract.argTunnelDetail: 'L2TP handshake failed.',
          VpnContract.argAttemptId: 'attempt-2',
          'failure': {
            'namespace': 'l2tp-stopccn',
            'code': 2,
            'generalError': 8,
          },
        }),
      );
      await TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .handlePlatformMessage(VpnContract.channel, data, (ByteData? _) {});
      await Future<void>.delayed(Duration.zero);
      client.dispose();

      expect(seenState, VpnTunnelState.failed);
      expect(seenDetail, 'L2TP handshake failed.');
      expect(seenAttemptId, 'attempt-2');
      expect(seenFailureSummary, contains('Unsupported mandatory attribute'));
    });

    test('setLogLevel', () async {
      final client = VpnClient();
      await client.setLogLevel(LogDisplayLevel.warning);
      expect(calls.single.method, VpnContract.setLogLevel);
      expect(calls.single.arguments, <String, Object?>{
        VpnContract.argLogLevel: 'warning',
      });
    });

    test(
      'engine log batch callback parses source and preserves entry order',
      () async {
        final seen = <(LogLevel, LogSource, String, String)>[];
        final client = VpnClient(
          onEngineLog: (level, source, tag, message) {
            seen.add((level, source, tag, message));
          },
        );
        const codec = StandardMethodCodec();
        final data = codec.encodeMethodCall(
          const MethodCall(VpnContract.onEngineLogBatch, <String, Object?>{
            VpnContract.argEngineLogEntries: <Map<String, Object?>>[
              <String, Object?>{
                VpnContract.argEngineLogLevel: 5,
                VpnContract.argEngineLogSource: 'native',
                VpnContract.argEngineLogTag: 'tunnel_engine',
                VpnContract.argEngineLogMessage: 'hello',
              },
              <String, Object?>{
                VpnContract.argEngineLogLevel: 4,
                VpnContract.argEngineLogTag: 'MainActivity',
                VpnContract.argEngineLogMessage: 'world',
              },
            ],
          }),
        );
        await TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .handlePlatformMessage(VpnContract.channel, data, (ByteData? _) {});
        await Future<void>.delayed(Duration.zero);
        client.dispose();

        expect(seen, [
          (LogLevel.warning, LogSource.native, 'tunnel_engine', 'hello'),
          (LogLevel.info, LogSource.kotlin, 'MainActivity', 'world'),
        ]);
      },
    );

    test('proxy exposure callback parses runtime address', () async {
      ProxyExposure? seenExposure;
      final client = VpnClient(
        onProxyExposureChanged: (exposure) {
          seenExposure = exposure;
        },
      );
      const codec = StandardMethodCodec();
      final data = codec.encodeMethodCall(
        const MethodCall(VpnContract.onProxyExposureChanged, <String, Object?>{
          VpnContract.argProxyExposureActive: true,
          VpnContract.argProxyExposureBindAddress: '192.168.1.24',
          VpnContract.argProxyExposureDisplayAddress: '192.168.1.24',
          VpnContract.argProxyExposureHttpPort: 18080,
          VpnContract.argProxyExposureSocksPort: 11080,
          VpnContract.argProxyExposureLanRequested: true,
          VpnContract.argProxyExposureLanActive: true,
          VpnContract.argProxyExposureWarning: null,
        }),
      );
      await TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .handlePlatformMessage(VpnContract.channel, data, (ByteData? _) {});
      await Future<void>.delayed(Duration.zero);
      client.dispose();

      expect(
        seenExposure,
        const ProxyExposure(
          active: true,
          bindAddress: '192.168.1.24',
          displayAddress: '192.168.1.24',
          httpPort: 18080,
          socksPort: 11080,
          lanRequested: true,
          lanActive: true,
        ),
      );
    });

    test('battery optimization status callback parses native update', () async {
      BatteryOptimizationStatus? seenStatus;
      final bridge = AppInfoBridge(listenForHostUpdates: true);
      final sub = bridge.batteryOptimizationStatuses.listen((status) {
        seenStatus = status;
      });
      const codec = StandardMethodCodec();
      final data = codec.encodeMethodCall(
        const MethodCall(
          AppInfoContract.onBatteryOptimizationStatusChanged,
          <String, Object?>{
            VpnContract.argBatteryOptimizationState: 'allowed',
            VpnContract.argBatteryOptimizationPowerSaveMode: false,
            VpnContract.argBatteryOptimizationManufacturer: 'Samsung',
            VpnContract.argBatteryOptimizationAndroidSdkInt: 35,
          },
        ),
      );
      await TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .handlePlatformMessage(
            AppInfoContract.channel,
            data,
            (ByteData? _) {},
          );
      await Future<void>.delayed(Duration.zero);
      await sub.cancel();
      bridge.dispose();

      expect(
        seenStatus,
        const BatteryOptimizationStatus(
          state: BatteryOptimizationState.allowed,
          powerSaveMode: false,
          manufacturer: 'Samsung',
          androidSdkInt: 35,
        ),
      );
    });

    test(
      'checkProxyPortAvailable passes args and handles missing plugin',
      () async {
        final client = VpnClient();
        expect(
          await client.checkProxyPortAvailable(
            18080,
            allowLanConnections: true,
          ),
          isNull,
        );

        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              const MethodChannel(VpnContract.channel),
              (call) async {
                if (call.method == VpnContract.checkProxyPortAvailable) {
                  final args = call.arguments as Map;
                  expect(args[VpnContract.argPort], 18080);
                  expect(args[VpnContract.argProxyAllowLan], isTrue);
                  return false;
                }
                return null;
              },
            );

        expect(
          await client.checkProxyPortAvailable(
            18080,
            allowLanConnections: true,
          ),
          isFalse,
        );
        client.dispose();
      },
    );

    test('prepareVpn returns false on null or non-bool response', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(const MethodChannel(VpnContract.channel), (
            call,
          ) async {
            return null;
          });
      expect(await VpnClient().prepareVpn(), isFalse);

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(const MethodChannel(VpnContract.channel), (
            call,
          ) async {
            return 'yes';
          });
      expect(await VpnClient().prepareVpn(), isFalse);
    });

    test('connect propagates PlatformException from host', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(const MethodChannel(VpnContract.channel), (
            call,
          ) async {
            if (call.method == VpnContract.connect) {
              throw PlatformException(
                code: 'vpn_permission',
                message: 'not granted',
              );
            }
            return null;
          });
      expect(
        () =>
            VpnClient().connect(const TunnelSessionConfig(server: 'x.example')),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'vpn_permission',
          ),
        ),
      );
    });

    test(
      'connect clears PSK for PPTP and normalizes mppeMode for L2TP',
      () async {
        await VpnClient().connect(
          const TunnelSessionConfig(
            server: 'pptp.example',
            protocol: TunnelProtocol.pptp,
            user: 'alice',
            secrets: ProfileSecrets(password: 'pw', psk: 'ignored'),
            pppAuth: PppAuthMethod.mschapV2,
            mppeMode: MppeMode.off,
            lcpExtensions: LcpExtensionsMode.off,
            swCompression: PppSettingMode.on,
            multilink: PppSettingMode.off,
            forceUserspaceVpn: true,
          ),
        );
        var args = Map<Object?, Object?>.from(calls.last.arguments as Map);
        expect(args[VpnContract.argProtocol], VpnContract.protocolPptp);
        expect(args[VpnContract.argPsk], isEmpty);
        expect(args[VpnContract.argPppAuth], VpnContract.pppAuthMschapV2);
        expect(args[VpnContract.argMppe], VpnContract.mppeOff);
        expect(args[VpnContract.argLcpExtensions], VpnContract.pppSettingOff);
        expect(args[VpnContract.argSwCompression], VpnContract.pppSettingOn);
        expect(args[VpnContract.argMultilink], VpnContract.pppSettingOff);
        expect(args[VpnContract.argForceUserspaceVpn], isFalse);

        await VpnClient().connect(
          const TunnelSessionConfig(
            server: 'l2tp.example',
            protocol: TunnelProtocol.l2tp,
            pppAuth: PppAuthMethod.pap,
            mppeMode: MppeMode.on,
            lcpExtensions: LcpExtensionsMode.off,
            swCompression: PppSettingMode.off,
            multilink: PppSettingMode.on,
            forceUserspaceVpn: true,
          ),
        );
        args = Map<Object?, Object?>.from(calls.last.arguments as Map);
        expect(args[VpnContract.argPppAuth], VpnContract.pppAuthPap);
        expect(args[VpnContract.argMppe], VpnContract.mppeAuto);
        expect(args[VpnContract.argLcpExtensions], VpnContract.pppSettingOff);
        expect(args[VpnContract.argSwCompression], VpnContract.pppSettingOff);
        expect(args[VpnContract.argMultilink], VpnContract.pppSettingOn);
        expect(args[VpnContract.argForceUserspaceVpn], isTrue);
      },
    );

    test(
      'TunnelSessionConfig derives certificate auth when ipsecAuth is omitted and cert/key are provided',
      () async {
        await VpnClient().connect(
          const TunnelSessionConfig(
            server: 'cert-fallback.example',
            protocol: TunnelProtocol.l2tp,
            secrets: ProfileSecrets(
              psk: 'ignored-psk',
              clientCert:
                  '-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----',
              clientKey:
                  '-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----',
            ),
          ),
        );
        final args = Map<Object?, Object?>.from(calls.last.arguments as Map);
        expect(
          args[VpnContract.argIpsecAuth],
          IpsecAuthMethod.certificate.jsonValue,
        );
        expect(args[VpnContract.argPsk], isEmpty);
        expect(args[VpnContract.argClientCertPem], contains('CERT'));
        expect(args[VpnContract.argClientKeyPem], contains('KEY'));
      },
    );

    test(
      'connect and syncQuickSettingsProfile include allowDirectLan',
      () async {
        const qsChannel = MethodChannel(QuickSettingsContract.channel);
        final qsCalls = <MethodCall>[];
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(qsChannel, (call) async {
              qsCalls.add(call);
              return null;
            });
        addTearDown(
          () => TestDefaultBinaryMessengerBinding
              .instance
              .defaultBinaryMessenger
              .setMockMethodCallHandler(qsChannel, null),
        );

        const config = TunnelSessionConfig(
          server: 'vpn.example.com',
          runtime: TunnelRuntimeSettings(allowDirectLan: true),
        );
        final client = VpnClient();
        await client.connect(config);
        expect(
          (calls.last.arguments as Map)[VpnContract.argAllowDirectLan],
          isTrue,
        );

        await client.syncQuickSettingsProfile(config);
        expect(qsCalls.single.method, QuickSettingsContract.syncProfile);
        expect(
          (qsCalls.single.arguments as Map)[VpnContract.argAllowDirectLan],
          isTrue,
        );
      },
    );
  });
}
