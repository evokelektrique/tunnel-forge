import 'dart:async';

import 'package:tunnel_forge/core/network/dual_stack_http_probe.dart';

class RecordedProbeCall {
  RecordedProbeCall(this.request);

  final NetworkProbeRequest request;
  bool cancelled = false;
}

class FakeNetworkProbe implements NetworkProbe {
  FakeNetworkProbe({
    Future<ConnectivityPingResult> Function(
      NetworkProbeRequest request, {
      Future<void>? cancelSignal,
    })?
    onPing,
    Future<IpCheckResult> Function(
      NetworkProbeRequest request, {
      Future<void>? cancelSignal,
    })?
    onCheckIp,
  }) : _onPing = onPing,
       _onCheckIp = onCheckIp;

  final Future<ConnectivityPingResult> Function(
    NetworkProbeRequest request, {
    Future<void>? cancelSignal,
  })?
  _onPing;
  final Future<IpCheckResult> Function(
    NetworkProbeRequest request, {
    Future<void>? cancelSignal,
  })?
  _onCheckIp;

  final List<Future<ConnectivityPingResult>> _pingQueue =
      <Future<ConnectivityPingResult>>[];
  final List<Future<IpCheckResult>> _ipQueue = <Future<IpCheckResult>>[];
  final List<RecordedProbeCall> pingCalls = <RecordedProbeCall>[];
  final List<RecordedProbeCall> ipCalls = <RecordedProbeCall>[];

  void enqueuePing(Future<ConnectivityPingResult> future) =>
      _pingQueue.add(future);

  void enqueueIp(Future<IpCheckResult> future) => _ipQueue.add(future);

  @override
  Future<ConnectivityPingResult> ping(
    NetworkProbeRequest request, {
    Future<void>? cancelSignal,
  }) {
    final record = RecordedProbeCall(request);
    pingCalls.add(record);
    if (cancelSignal != null) {
      unawaited(cancelSignal.then((_) => record.cancelled = true));
    }
    if (_onPing != null) {
      return _onPing(request, cancelSignal: cancelSignal);
    }
    if (_pingQueue.isNotEmpty) {
      return _pingQueue.removeAt(0);
    }
    return Future<ConnectivityPingResult>.value(
      ConnectivityPingResult.success(latencyMs: 42, statusCode: 204),
    );
  }

  @override
  Future<IpCheckResult> checkIp(
    NetworkProbeRequest request, {
    Future<void>? cancelSignal,
  }) {
    final record = RecordedProbeCall(request);
    ipCalls.add(record);
    if (cancelSignal != null) {
      unawaited(cancelSignal.then((_) => record.cancelled = true));
    }
    if (_onCheckIp != null) {
      return _onCheckIp(request, cancelSignal: cancelSignal);
    }
    if (_ipQueue.isNotEmpty) {
      return _ipQueue.removeAt(0);
    }
    return Future<IpCheckResult>.value(
      IpCheckResult(ipv4: IpCheckFamilyResult.success(ip: '203.0.113.10')),
    );
  }
}
