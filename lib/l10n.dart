import 'strings_km.dart';

/// App language (English / Khmer), picked in the menu (port of Android L10n.kt).
/// The English text is the key. Errors stay English inside the app and are translated only when shown ([msg]).
class L {
  static const en = 'en', km = 'km';
  static String lang = en;
  static bool get isKm => lang == km;

  static String t(String s) => isKm ? kmStrings[s] ?? s : s;
  static String theme(String name) => isKm ? kmThemes[name] ?? name : name;

  static final _slot = RegExp(r'%[sd]');

  /// Text with values: the key holds %s / %d placeholders.
  static String f(String key, List<Object?> args) {
    var i = 0;
    return t(key).replaceAllMapped(_slot, (m) => i < args.length ? '${args[i++]}' : m.group(0)!);
  }

  static String servers(int n) => n == 1 ? t('1 server') : f('%d servers', [n]);

  static const _enMonths = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  static const _kmMonths = ['មករា', 'កុម្ភៈ', 'មីនា', 'មេសា', 'ឧសភា', 'មិថុនា', 'កក្កដា', 'សីហា', 'កញ្ញា', 'តុលា', 'វិច្ឆិកា', 'ធ្នូ'];
  static final _date = RegExp(r'\b(\d{1,2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\b');

  /// "12 Dec 2026" with the month in the app language.
  static String date(String s) => !isKm ? s : s.replaceAllMapped(_date, (m) => '${m[1]} ${_kmMonths[_enMonths.indexOf(m[2]!)]}');

  /// Keys with values, as patterns: "Deleted %s" also finds "Deleted My Server". Longest fixed text first.
  static final List<(RegExp, String)> _patterns = () {
    int fixed(String k) => k.replaceAll(_slot, '').length;
    final keys = kmStrings.keys.where((k) => k.contains(_slot) && fixed(k) >= 4).toList()..sort((a, b) => fixed(b) - fixed(a));
    return [
      for (final k in keys)
        (RegExp('^${k.splitMapJoin(_slot, onMatch: (m) => m[0] == '%d' ? r'(\d+)' : '(.+?)', onNonMatch: RegExp.escape)}\$', dotAll: true), k)
    ];
  }();

  /// Translates a finished English message, piece by piece; unknown pieces (names, technical details) stay as they are.
  static String msg(String s) {
    if (!isKm || s.isEmpty) return s;
    final hit = kmStrings[s];
    if (hit != null) return hit;
    for (final (re, key) in _patterns) {
      final m = re.firstMatch(s);
      // a captured value may itself be a known text (a date, "Server says: <why>")
      if (m != null) return f(key, [for (var i = 1; i <= m.groupCount; i++) _value(key, m.group(i)!)]);
    }
    if (s.contains(' · ')) return s.split(' · ').map(msg).join(' · ');
    final p = RegExp(r'^(.+?) \((.+)\)$').firstMatch(s);
    if (p != null) return '${t(p[1]!)} (${msg(p[2]!)})';
    return date(s);
  }

  // values inside a pattern: only server messages are translated further; names of servers and groups are kept
  static String _value(String key, String v) => key.startsWith('Server says') ? msg(v) : date(v);
}
