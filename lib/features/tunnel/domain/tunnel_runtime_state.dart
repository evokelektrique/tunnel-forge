import 'package:equatable/equatable.dart';

import 'package:tunnel_forge/features/home/domain/home_models.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_models.dart';
import 'package:tunnel_forge/features/tunnel/data/vpn_contract.dart';

enum TunnelIpStack {
  unknown('unknown'),
  ipv4Only('ipv4Only'),
  dualStack('dualStack'),
  ipv6Only('ipv6Only');

  const TunnelIpStack(this.wireValue);
  final String wireValue;

  bool get hasIpv4 =>
      this == TunnelIpStack.ipv4Only || this == TunnelIpStack.dualStack;

  bool get hasIpv6 =>
      this == TunnelIpStack.dualStack || this == TunnelIpStack.ipv6Only;

  static TunnelIpStack fromWire(Object? raw) {
    return switch (raw?.toString()) {
      'ipv4Only' => TunnelIpStack.ipv4Only,
      'dualStack' => TunnelIpStack.dualStack,
      'ipv6Only' => TunnelIpStack.ipv6Only,
      _ => TunnelIpStack.unknown,
    };
  }
}

class TunnelRuntimeState extends Equatable {
  const TunnelRuntimeState({
    required this.state,
    required this.detail,
    required this.connectionMode,
    this.attemptId = '',
    this.tunnelIpStack = TunnelIpStack.unknown,
    this.proxyExposure,
    this.lastTerminal,
  });

  const TunnelRuntimeState.idle()
    : this(
        state: VpnTunnelState.stopped,
        detail: 'Idle',
        connectionMode: ConnectionMode.vpnTunnel,
      );

  final String state;
  final String detail;
  final ConnectionMode connectionMode;
  final String attemptId;
  final TunnelIpStack tunnelIpStack;
  final ProxyExposure? proxyExposure;
  final TunnelHostUpdate? lastTerminal;

  @override
  List<Object?> get props => [
    state,
    detail,
    connectionMode,
    attemptId,
    tunnelIpStack,
    proxyExposure,
    lastTerminal,
  ];
}
