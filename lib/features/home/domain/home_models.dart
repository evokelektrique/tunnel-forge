import 'package:equatable/equatable.dart';

import 'package:tunnel_forge/core/logging/log_entry.dart';
import 'package:tunnel_forge/features/profiles/domain/profile_transfer.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_failure.dart';
import 'package:tunnel_forge/features/tunnel/domain/tunnel_runtime_state.dart';

class HomeMessage extends Equatable {
  const HomeMessage({
    required this.id,
    required this.text,
    this.error = false,
    this.failure,
  });

  final int id;
  final String text;
  final bool error;
  final TunnelFailure? failure;

  @override
  List<Object?> get props => [id, text, error, failure];
}

class TunnelHostUpdate extends Equatable {
  const TunnelHostUpdate({
    required this.state,
    required this.detail,
    this.attemptId = '',
    this.failure,
    this.tunnelIpStack = TunnelIpStack.unknown,
  });

  final String state;
  final String detail;
  final String attemptId;
  final TunnelFailure? failure;
  final TunnelIpStack tunnelIpStack;

  @override
  List<Object?> get props => [state, detail, attemptId, failure, tunnelIpStack];
}

class EngineLogMessage extends Equatable {
  const EngineLogMessage({
    required this.timestamp,
    required this.level,
    required this.source,
    required this.tag,
    required this.message,
  });

  final DateTime timestamp;
  final LogLevel level;
  final LogSource source;
  final String tag;
  final String message;

  LogEntry toLogEntry() {
    return LogEntry(
      timestamp: timestamp,
      level: level,
      source: source,
      tag: tag,
      message: message,
    );
  }

  @override
  List<Object?> get props => [timestamp, level, source, tag, message];
}

class ImportTransferRequest extends Equatable {
  const ImportTransferRequest({
    required this.transfer,
    this.selectAsLastProfile = false,
  });

  final IncomingProfileTransfer transfer;
  final bool selectAsLastProfile;

  @override
  List<Object?> get props => [transfer, selectAsLastProfile];
}
