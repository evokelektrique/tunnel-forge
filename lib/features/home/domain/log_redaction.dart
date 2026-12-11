import 'package:tunnel_forge/core/network/ip_address_utils.dart';

final RegExp _logPemBlockPattern = RegExp(
  r'-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----',
);
final RegExp _logHeaderPattern = RegExp(
  r'\b(authorization|cookie|set-cookie)\b(\s*:\s*)([^\n]+)',
  caseSensitive: false,
);
final RegExp _logBearerPattern = RegExp(
  r'\bBearer\s+[A-Za-z0-9._~+/=-]+',
  caseSensitive: false,
);
final RegExp _logUriPattern = RegExp(
  r'\b(?:[a-z][a-z0-9+.-]*):\/\/[^\s]+',
  caseSensitive: false,
);
final RegExp _logSecretFieldPattern = _logKeyValuePattern(
  <String>[
    'password',
    'passphrase',
    'psk',
    'secret',
    'clientCert',
    'clientKey',
    'caCert',
    'cert',
    'key',
    'token',
    'cookie',
    'authorization',
    'auth',
    'user',
    'username',
    'displayName',
    'profileName',
    'name',
    'file',
    'filename',
  ],
  allowCommas: true,
  allowCompoundKeys: true,
);
final RegExp _logDnsFieldPattern = _logKeyValuePattern(<String>[
  'dns',
], allowCommas: true);
final RegExp _logLocationFieldPattern = _logKeyValuePattern(<String>[
  'server',
  'host',
  'uri',
  'url',
  'target',
  'from',
  'next',
  'resolved',
  'source',
  'hostname',
  'ip',
  'ipv6',
  'local',
  'remote',
  'peer',
  'addr',
  'cidr',
  'prefix',
  'primary_dns',
  'secondary_dns',
  'dns1',
  'dns2',
  'clientIpv4',
  'clientIpv6',
  'peerIpv6',
  'localIpv6',
  'remoteIpv6',
]);
final RegExp _logContextFieldPattern = RegExp(
  "\\b(server|host|hostname|dns|uri|url|target)\\b(\\s+)(\\([^)]+\\)|\"[^\"]*\"|'[^']*'|[^\\s,;]+)",
  caseSensitive: false,
);
final RegExp _logIpv6Pattern = RegExp(
  r'(?<![0-9A-Fa-f])(?<!::)(?<![0-9A-Fa-f]:)(?:\[(?:(?:[0-9A-Fa-f]{1,4}:){1,6}:?(?:\d{1,3}\.){3}\d{1,3}|::(?:[fF]{4}:)?(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?:%[A-Za-z0-9._-]+)?\](?::\d{1,5})?|::(?:[fF]{4}:)?(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9A-Fa-f]{1,4}:){6}(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9A-Fa-f]{1,4}:){1,5}:(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9A-Fa-f]{1,4}:){1,4}:(?:[0-9A-Fa-f]{1,4}:){0,3}(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?:%[A-Za-z0-9._-]+)?|(?:[0-9A-Fa-f]{1,4}:){1,7}:(?:%[A-Za-z0-9._-]+)?|:(?::[0-9A-Fa-f]{1,4}){1,7}(?:%[A-Za-z0-9._-]+)?|(?:[0-9A-Fa-f]{1,4}:){1,6}(?::[0-9A-Fa-f]{1,4}){1,6}(?:%[A-Za-z0-9._-]+)?)(?![0-9A-Fa-f])(?!:[0-9A-Fa-f:])',
);
final RegExp _logIpv4Pattern = RegExp(
  r'\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b',
);
final RegExp _logLongHexPattern = RegExp(r'\b[0-9A-Fa-f]{16,}\b');
final RegExp _logIpv4EndpointPattern = RegExp(
  r'^(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?$',
);
final RegExp _logHostnameEndpointPattern = RegExp(
  r'^(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+(?::\d{1,5})?$',
);

String quoteLogValue(String value) {
  final safe = value.replaceAll('"', "'").replaceAll(RegExp(r'[\r\n]+'), ' ');
  return '"$safe"';
}

String redactLogMessage(String input) {
  var output = input;
  output = output.replaceAll(_logPemBlockPattern, '[REDACTED_PEM]');
  output = output.replaceAllMapped(_logHeaderPattern, (match) {
    return '${match.group(1)}${match.group(2)}[REDACTED]';
  });
  output = output.replaceAllMapped(
    _logBearerPattern,
    (_) => 'Bearer [REDACTED]',
  );
  output = output.replaceAllMapped(_logUriPattern, (_) => '[REDACTED_URI]');
  output = _replaceLogKeyedValues(
    output,
    _logSecretFieldPattern,
    (key, value) => '[REDACTED]',
  );
  output = _replaceLogKeyedValues(
    output,
    _logDnsFieldPattern,
    _logLocationPlaceholder,
  );
  output = _replaceLogKeyedValues(
    output,
    _logLocationFieldPattern,
    _logLocationPlaceholder,
  );
  output = output.replaceAllMapped(_logContextFieldPattern, (match) {
    final rawValue = match.group(3)!;
    final replacement = _logLocationPlaceholder(match.group(1)!, rawValue);
    if (replacement == null) return match.group(0)!;
    return '${match.group(1)}${match.group(2)}${_preserveLogWrapping(rawValue, replacement)}';
  });
  output = output.replaceAllMapped(_logIpv6Pattern, (match) {
    final value = match.group(0)!;
    if (_isLocalIpv6Endpoint(value)) return value;
    return _preserveLogWrapping(
      value,
      _logPlaceholderWithPort(value, '[REDACTED_HOST]'),
    );
  });
  output = output.replaceAllMapped(_logIpv4Pattern, (match) {
    final value = match.group(0)!;
    if (_isLocalIpv4Endpoint(value)) return value;
    return _preserveLogWrapping(
      value,
      _logPlaceholderWithPort(value, '[REDACTED_HOST]'),
    );
  });
  output = output.replaceAllMapped(_logLongHexPattern, (_) => '[REDACTED]');
  return output;
}

String _replaceLogKeyedValues(
  String input,
  RegExp pattern,
  String? Function(String key, String value) replacementFor,
) {
  return input.replaceAllMapped(pattern, (match) {
    final key = match.group(1)!;
    final separator = match.group(2)!;
    final value = match.group(3)!;
    final replacement = replacementFor(key, value);
    if (replacement == null) return match.group(0)!;
    return '$key$separator${_preserveLogWrapping(value, replacement)}';
  });
}

RegExp _logKeyValuePattern(
  List<String> keys, {
  bool allowCommas = false,
  bool allowCompoundKeys = false,
}) {
  final body = keys.map(RegExp.escape).join('|');
  final keyPattern = allowCompoundKeys
      ? '(?:[A-Za-z0-9]+_)*(?:$body)|(?:[A-Za-z0-9]+_)+key'
      : body;
  final bareValueClass = allowCommas
      ? r'(?:[^\s,;]|,(?=[^\s;]))+'
      : r'[^\s,;]+';
  final valueClass = '("[^"]*"|\'[^\']*\'|\\([^)]+\\)|$bareValueClass)';
  return RegExp(
    '("(?:$keyPattern)"|\\b(?:$keyPattern)\\b)(\\s*[=:]\\s*)$valueClass',
    caseSensitive: false,
  );
}

String? _logLocationPlaceholder(String key, String value) {
  final lowerKey = key.replaceAll('"', '').toLowerCase();
  final token = _trimLogWrappedToken(value);
  if (token.isEmpty) return null;
  if (_isLocalIpv4Endpoint(token) || _isLocalIpv6Endpoint(token)) return null;
  if (token.startsWith('[REDACTED')) return token;
  final placeholder = switch (lowerKey) {
    'target' => '[REDACTED_TARGET]',
    'uri' || 'url' => '[REDACTED_URI]',
    _ => '[REDACTED_HOST]',
  };
  if (_logIpv6Pattern.hasMatch(token)) {
    return _logPlaceholderWithPort(token, placeholder);
  }
  if (_logIpv4EndpointPattern.hasMatch(token)) {
    return _logPlaceholderWithPort(token, placeholder);
  }
  if (_logHostnameEndpointPattern.hasMatch(token)) {
    return _logPlaceholderWithPort(token, placeholder);
  }
  if (token.contains('/')) return '[REDACTED_URI]';
  return placeholder;
}

String _trimLogWrappedToken(String value) {
  var token = value.trim();
  if (token.startsWith('"') && token.endsWith('"') && token.length >= 2) {
    token = token.substring(1, token.length - 1);
  } else if (token.startsWith("'") &&
      token.endsWith("'") &&
      token.length >= 2) {
    token = token.substring(1, token.length - 1);
  } else if (token.startsWith('(') &&
      token.endsWith(')') &&
      token.length >= 2) {
    token = token.substring(1, token.length - 1);
  }
  return token;
}

String _preserveLogWrapping(String original, String replacement) {
  final prefix = original.startsWith('"')
      ? '"'
      : original.startsWith("'")
      ? "'"
      : original.startsWith('(')
      ? '('
      : '';
  final suffix = original.endsWith('"')
      ? '"'
      : original.endsWith("'")
      ? "'"
      : original.endsWith(')')
      ? ')'
      : '';
  return '$prefix$replacement$suffix';
}

String _logPlaceholderWithPort(String original, String placeholder) {
  final core = _trimLogWrappedToken(original);
  if (core.startsWith('[')) {
    final match = RegExp(r'\]:(\d{1,5})$').firstMatch(core);
    if (match == null) return placeholder;
    return '$placeholder:${match.group(1)}';
  }
  final firstColon = core.indexOf(':');
  final lastColon = core.lastIndexOf(':');
  if (firstColon != lastColon) return placeholder;
  if (lastColon <= 0 || lastColon == core.length - 1) return placeholder;
  final port = core.substring(lastColon + 1);
  if (!RegExp(r'^\d{1,5}$').hasMatch(port)) return placeholder;
  return '$placeholder:$port';
}

bool _isLocalIpv4Endpoint(String value) {
  final token = _trimLogWrappedToken(value);
  if (!_logIpv4EndpointPattern.hasMatch(token)) return false;
  final host = token.split(':').first;
  final octets = host.split('.');
  if (octets.length != 4) return false;
  final parsedParts = octets.map(int.tryParse).toList(growable: false);
  if (parsedParts.contains(null)) {
    return false;
  }
  final parts = parsedParts.cast<int>();
  if (parts.any((part) => part < 0 || part > 255)) return false;
  final a = parts[0];
  final b = parts[1];
  return a == 10 ||
      a == 127 ||
      (a == 169 && b == 254) ||
      (a == 172 && b >= 16 && b <= 31) ||
      (a == 192 && b == 168);
}

bool _isLocalIpv6Endpoint(String value) {
  var token = _trimLogWrappedToken(value);
  if (token.startsWith('[')) {
    final close = token.indexOf(']');
    if (close <= 1) return false;
    token = token.substring(1, close);
  }
  final slash = token.indexOf('/');
  if (slash >= 0) token = token.substring(0, slash);
  final pct = token.indexOf('%');
  if (pct >= 0) token = token.substring(0, pct);
  final addr = parseIpv6Literal(token);
  if (addr == null) return false;
  final bytes = addr.rawAddress;
  if (bytes.length != 16) return false;
  for (var i = 0; i < 15; i++) {
    if (bytes[i] != 0) return false;
  }
  return bytes[15] == 1; // ::1 loopback only
}
