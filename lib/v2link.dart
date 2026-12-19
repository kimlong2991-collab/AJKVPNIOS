import 'dart:convert';
import 'profile.dart';

/// vless:// URL or vmess://base64(JSON) -> internal ajk:// link (port of Android V2Conn.toAjk in core/V2ray.kt).
/// Flow is always none (an xtls-rprx-* flow in the link is ignored). TLS server with an SNI but no host: host = SNI.
class V2Link {
  static bool isV2(String s) { final x = s.trimLeft().toLowerCase(); return x.startsWith('vless://') || x.startsWith('vmess://'); }

  static String toAjk(String link) {
    final p = Profile();
    p.type = Profile.v2T;
    var tls = '', net = 'tcp';
    final l = link.trim();
    if (l.toLowerCase().startsWith('vmess://')) {
      var raw = l.substring(8);
      final h = raw.indexOf('#');
      if (h >= 0) raw = raw.substring(0, h);
      raw = raw.trim().replaceAll('-', '+').replaceAll('_', '/').replaceAll(RegExp(r'=+$'), '');
      final Map j;
      try { j = jsonDecode(utf8.decode(base64.decode(base64.normalize(raw)), allowMalformed: true)) as Map; }
      catch (_) { throw const FormatException('Bad vmess:// link'); }
      String s(String k, [String d = '']) { final v = j[k]; return v == null ? d : '$v'; }
      final aid = s('aid', '0');
      if (aid != '0' && aid != '') throw const FormatException('VMess alterId must be 0');
      final ty = s('type', 'none');
      if (ty != 'none' && ty != '') throw const FormatException('VMess header obfuscation is not supported');
      p.proto = 'vmess';
      p.address = s('add').trim();
      p.port = int.tryParse(s('port').trim()) ?? 0;
      p.secret = s('id');
      net = s('net', 'tcp'); tls = s('tls');
      p.host = s('host'); p.sni = s('sni'); p.path = s('path', '/');
      p.name = s('ps', 'V2RAY');
    } else {
      final Uri u;
      try { final h = l.indexOf('#'); u = Uri.parse(h >= 0 ? l.substring(0, h) : l); } catch (_) { throw const FormatException('Bad vless:// link'); }
      final q = u.queryParameters;
      p.proto = 'vless';
      p.address = u.host.replaceAll('[', '').replaceAll(']', '');
      p.port = u.hasPort ? u.port : 0;
      p.secret = Uri.decodeComponent(u.userInfo);
      net = q['type'] ?? 'tcp'; tls = q['security'] ?? '';
      p.host = q['host'] ?? ''; p.sni = q['sni'] ?? '';
      p.path = q['path'] ?? q['serviceName'] ?? '/';
      if (net == 'grpc' && q['serviceName'] != null) p.path = q['serviceName']!;
      final fi = l.indexOf('#');
      var nm = 'V2RAY';
      if (fi >= 0) { try { nm = Uri.decodeComponent(l.substring(fi + 1).replaceAll('+', '%2B')); } catch (_) { nm = l.substring(fi + 1); } }
      p.name = nm;
    }
    if (p.address.isEmpty || p.port < 1 || p.port > 65535) throw const FormatException('Link has no host or port');
    p.net = (net == 'raw' || net == '') ? 'tcp' : net;
    if (!(tls == '' || tls == 'none' || tls == 'tls')) throw const FormatException('Only TLS or no security is supported');
    p.security = tls == 'tls' ? 'tls' : 'none';
    // TLS server with an SNI but no host: the host is filled from the SNI (grpc authority, ws / xhttp Host header)
    p.autoFillHostSni();
    if (p.path.isEmpty) p.path = '/';
    return p.toLink();
  }
}
