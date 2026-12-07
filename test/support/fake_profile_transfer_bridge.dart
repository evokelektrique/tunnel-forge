import 'dart:async';

import 'package:tunnel_forge/features/profiles/data/profile_transfer_bridge.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_transfer.dart';

class FakeProfileTransferBridge extends ProfileTransferBridge {
  FakeProfileTransferBridge({
    this.pendingTransfers = const <IncomingProfileTransfer>[],
  });

  final StreamController<IncomingProfileTransfer> _incoming =
      StreamController<IncomingProfileTransfer>.broadcast();
  List<IncomingProfileTransfer> pendingTransfers;
  int startCalls = 0;

  @override
  Stream<IncomingProfileTransfer> get incomingTransfers => _incoming.stream;

  void emitIncoming(IncomingProfileTransfer transfer) {
    if (!_incoming.isClosed) _incoming.add(transfer);
  }

  @override
  Future<List<IncomingProfileTransfer>> start() async {
    startCalls += 1;
    final items = List<IncomingProfileTransfer>.of(pendingTransfers);
    pendingTransfers = const <IncomingProfileTransfer>[];
    return items;
  }

  @override
  Future<void> dispose() async {
    await _incoming.close();
  }
}
