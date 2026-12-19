/// Turns a raw connection error into a short message that never shows a server address (port of Android ErrText.kt):
/// no host name, domain, SNI, IP (v4 / v6), port or URL ever reaches a toast or the status line.
///   'Server did not answer in time (Unable to resolve host "www.example.com": ...)'
///   -> 'Server did not answer in time (cannot find the server, DNS lookup failed)'
class ErrText {
  static final _known = <(RegExp, String)>[
    (RegExp(r'unable to resolve host|no address associated|unknownhost|name or service not known|nodename nor servname|EAI_NODATA|EAI_NONAME|cannot resolve|failed host lookup', caseSensitive: false), 'cannot find the server, DNS lookup failed'),
    (RegExp(r'network is unreachable|ENETUNREACH|no route to host|EHOSTUNREACH|network unreachable', caseSensitive: false), 'no network route to the server'),
    (RegExp(r'connection refused|ECONNREFUSED|failed to connect|refused the connection', caseSensitive: false), 'server refused the connection'),
    (RegExp(r'connection reset|ECONNRESET|broken pipe|EPIPE', caseSensitive: false), 'connection was reset'),
    (RegExp(r'handshake|certificate|TlsException|trust anchor|CertPath|hostname .* not verified|TLS error', caseSensitive: false), 'secure (TLS) handshake failed'),
    (RegExp(r'timed out|timeout|ETIMEDOUT', caseSensitive: false), 'timed out'),
    (RegExp(r'permission denied|EACCES', caseSensitive: false), 'network permission denied'),
  ];

  static final _url = RegExp(r'\b[a-z][a-z0-9+.\-]*://\S+', caseSensitive: false);
  static final _quoted = RegExp('"[^"]*"|\'[^\']*\'|`[^`]*`');
  static final _ipv6 = RegExp(r'\[?\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b\]?(?::\d{1,5})?', caseSensitive: false);
  static final _ipv4 = RegExp(r'/?\b(?:\d{1,3}\.){3}\d{1,3}\b(?::\d{1,5})?');
  static final _host = RegExp(r'/?\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b(?::\d{1,5})?', caseSensitive: false);
  static final _port = RegExp(r'\b(?:port|on port)\s*\d{1,5}\b', caseSensitive: false);

  static String? clean(String? raw) {
    if (raw == null || raw.trim().isEmpty) return raw;
    // "Reason · tunnel refused, protected refused": the words after " · " carry no address; keep them
    final dot = raw.indexOf(' · ');
    if (dot > 0 && !raw.substring(dot + 3).contains(RegExp(r'[./:]'))) return '${clean(raw.substring(0, dot))}${raw.substring(dot)}';
    final m = RegExp(r'^(.*?)\s*\((.*)\)\s*$', dotAll: true).firstMatch(raw);
    if (m != null) {
      final prefix = _up(_strip(m.group(1)!));
      final detail = _describe(m.group(2)!);
      if (prefix.isEmpty) return _up(detail);
      if (detail.isEmpty) return prefix;
      return '$prefix ($detail)';
    }
    return _up(_describe(raw));
  }

  static String _up(String s) => s.isEmpty ? s : s[0].toUpperCase() + s.substring(1);

  static String _describe(String s) {
    for (final (re, text) in _known) { if (re.hasMatch(s)) return text; }
    return _strip(s);
  }

  /// Removes anything that looks like an address; keeps the rest of the sentence readable.
  static String _strip(String s) {
    var t = s;
    t = t.replaceAll(_url, 'server');
    t = t.replaceAll(_quoted, 'server');
    t = t.replaceAllMapped(_ipv6, (m) => ':'.allMatches(m.group(0)!).length >= 2 ? 'server' : m.group(0)!);
    t = t.replaceAll(_ipv4, 'server');
    t = t.replaceAll(_host, 'server');
    t = t.replaceAll(_port, '');
    return t
        .replaceAll(RegExp(r'\bserver(?:\W+server\b)+', caseSensitive: false), 'server')
        .replaceAll(RegExp(r'\(\s*\)'), '')
        .replaceAll(RegExp(r'\s*:\s*$'), '')
        .replaceAll(RegExp(r'\s{2,}'), ' ')
        .trim();
  }
}
