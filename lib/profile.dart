import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'native.dart';
import 'v2link.dart';

/// One AJK server entry (port of Profile.java).
/// ajk://SECRET@ADDRESS:PORT?type=ws|xhttp|dns|dns2|socks5|udp&security=none|tls&path=/ajk&host=HOST&sni=SNI&insecure=1
///   &proxy=HOST:PORT&payload=TEMPLATE&hostcdn=HOST&dns_type=txt|dnskey&resolver=IP:53#NAME
class Profile {
  static const wsT = 'ws', xhttpT = 'xhttp', dnsT = 'dns', dns2T = 'dns2', socks5T = 'socks5', grpcT = 'grpc', upgradeT = 'httpupgrade', vayT = 'vaydns', v2T = 'v2ray', udpT = 'udp';
  String proto = 'vless', net = 'tcp', pubkey = '';
  static const secNone = 'none', secTls = 'tls';
  static const legacyLockSeed = 'AJK-LOCKED-LINK-KEY-v1', legacyLockAad = 'AJK-L1';
  /// Optional own lock key (same as ajkLockKey / ajkLockAad on Android). Empty = built-in key.
  static String lockSeed = legacyLockSeed, lockAad = legacyLockAad;
  static bool lockAcceptLegacy = true;

  String secret = '', address = '', type = wsT, security = secNone, path = '/ajk', host = '', sni = '';
  int port = 80;
  bool insecure = false;
  String hostcdn = '', proxy = '', payload = '', resolver = '', dnsType = 'txt', name = 'AJK', bind = '';
  /// udp: the server's port range ('10000-65535', port = the first one), the inbound's password, and the name the server must confirm at
  /// login (name-cert-verify, empty = not checked).
  String ports = '', obfs = '', verify = '';
  bool lock = false, notice = false;
  int exp = 0;

  Profile();

  Profile copy() {
    final c = Profile();
    c.proto = proto; c.net = net; c.pubkey = pubkey; c.ports = ports; c.obfs = obfs; c.verify = verify;
    c.secret = secret; c.address = address; c.port = port; c.type = type; c.security = security; c.path = path;
    c.host = host; c.sni = sni; c.insecure = insecure; c.hostcdn = hostcdn; c.proxy = proxy; c.payload = payload;
    c.resolver = resolver; c.dnsType = dnsType; c.name = name; c.lock = lock; c.exp = exp; c.notice = notice; c.bind = bind;
    return c;
  }

  bool get isTls => security == secTls;

  /// A host name / domain (not an IP address): letters, digits, hyphens and at least one dot.
  static bool isDomain(String s) {
    final t = s.trim();
    if (t.isEmpty || RegExp(r'^[\d.]+$').hasMatch(t) || t.contains(':')) return false;
    return RegExp(r'^[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?)+$').hasMatch(t);
  }

  /// TLS over ws / xhttp / grpc / httpupgrade (also V2RAY with one of those networks): Host header and SNI are normally the same name.
  bool get usesHostSni => isTls && (type == wsT || type == xhttpT || type == grpcT || type == upgradeT ||
      (type == v2T && (net == 'ws' || net == 'grpc' || net == 'httpupgrade' || net == 'xhttp')));

  /// When only one of Host / SNI holds a domain, the other one is filled with it.
  void autoFillHostSni() {
    if (!usesHostSni) return;
    if (host.trim().isEmpty && isDomain(sni)) host = sni.trim();
    else if (sni.trim().isEmpty && isDomain(host)) sni = host.trim();
  }
  bool get isDns => type == dnsT;
  bool get isDns2 => type == dns2T;
  bool get isDnsLike => isDns || isDns2;
  bool get isSocks5 => type == socks5T;
  bool get isUdp => type == udpT;
  bool get hasProxy => proxy.trim().isNotEmpty;
  bool get proxyAllowed => type == wsT && security == secNone;
  bool get isExpired => exp > 0 && DateTime.now().millisecondsSinceEpoch ~/ 1000 >= exp;
  String get socksUser { final c = secret.indexOf(':'); return c < 0 ? secret : secret.substring(0, c); }
  String get socksPass { final c = secret.indexOf(':'); return c < 0 ? '' : secret.substring(c + 1); }

  /// Short tag shown on the card: ws, xhttp, dns, dnskey, dns2, dns2key, socks5.
  String get typeTag => switch (type) {
        xhttpT => 'xhttp',
        grpcT => 'grpc',
        upgradeT => 'httpupgrade',
        v2T => 'V2RAY',
        vayT => 'vdns',
        socks5T => 'socks5',
        udpT => 'udp',
        dnsT => dnsType == 'dnskey' ? 'dnskey' : dnsType == 'null' ? 'dnsnull' : 'dns',
        dns2T => dnsType == 'dnskey' ? 'dns2key' : dnsType == 'null' ? 'dns2null' : 'dns2',
        _ => 'ws',
      };

  static const _b32 = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

  /// Public client ID AJK-XXXX-XXXX-XXXX-XXXX (SHA-256 of the secret).
  String uid() {
    final d = sha256.convert(utf8.encode(secret)).bytes;
    final sb = StringBuffer('AJK');
    for (var g = 0; g < 16; g++) {
      if (g % 4 == 0) sb.write('-');
      final bit = 75 - 5 * g;
      var v = 0;
      for (var b = 0; b < 5; b++) {
        final pos = bit + b, byteIdx = 9 - pos ~/ 8;
        v |= ((d[byteIdx] >> (pos % 8)) & 1) << b;
      }
      sb.write(_b32[v]);
    }
    return sb.toString();
  }

  /// Same as Android Profile.normDnsType: txt (default), dnskey or null (raw record, no base64).
  static String normDnsType(String? v) {
    final x = (v ?? '').trim().toLowerCase();
    if (x.isEmpty || x == 'txt' || x == 'text' || x == '16') return 'txt';
    if (x == 'dnskey' || x == 'key' || x == '48') return 'dnskey';
    if (x == 'null' || x == 'raw' || x == '10') return 'null';
    throw const FormatException('DNS record must be txt, dnskey or null');
  }

  /// VayDNS record names (Android Profile.normVayType).
  static String normVayType(String? v) {
    final x = (v ?? '').trim().toLowerCase();
    if (x.isEmpty) return 'txt';
    if (const ['txt', 'null', 'cname', 'ns', 'mx', 'srv', 'a', 'aaaa', 'caa'].contains(x)) return x;
    throw const FormatException('VDNS record must be txt, null, cname, ns, mx, srv, a, aaaa or caa');
  }

  static List<String>? splitHostPort(String? value, int defPort) {
    final x = (value ?? '').trim();
    if (x.isEmpty) return null;
    String h, port = '';
    if (x.startsWith('[')) {
      final e = x.indexOf(']');
      if (e < 0) return null;
      h = x.substring(1, e);
      final rest = x.substring(e + 1);
      if (rest.startsWith(':')) { port = rest.substring(1); } else if (rest.isNotEmpty) { return null; }
    } else if (x.contains(':') && x.indexOf(':') == x.lastIndexOf(':')) {
      final c = x.indexOf(':');
      h = x.substring(0, c); port = x.substring(c + 1);
    } else { h = x; }
    h = h.trim();
    if (h.isEmpty || h.contains(' ')) return null;
    var pn = defPort;
    if (port.trim().isNotEmpty) { final v = int.tryParse(port.trim()); if (v == null) return null; pn = v; }
    if (pn < 1 || pn > 65535) return null;
    return [h, '$pn'];
  }

  String get proxyHost {
    final x = proxy.trim();
    if (x.startsWith('[')) { final e = x.indexOf(']'); return e > 0 ? x.substring(1, e) : x.substring(1); }
    final c = x.lastIndexOf(':');
    return c >= 0 ? x.substring(0, c) : x;
  }

  int get proxyPort {
    final x = proxy.trim();
    final c = x.lastIndexOf(':');
    if (c < 0 || x.endsWith(']')) return 80;
    return int.tryParse(x.substring(c + 1).trim()) ?? -1;
  }

  static String _hostLit(String a) { final t = a.trim(); return t.contains(':') && !t.startsWith('[') ? '[$t]' : t; }
  static String autoProxy(String address) => '${_hostLit(address)}:80';
  static String autoPayload(String address) {
    final h = _hostLit(address);
    return 'GET /cdn-cgi/trace HTTP/1.1[crlf]Host: $h[crlf][crlf]'
        'GET-RAY / HTTP/1.1[crlf]Host: [hostdomainvpscdn][crlf]Connection: AJK Upgrade[crlf]'
        'User-Agent:https://$h/ [ua][crlf]Upgrade:websocket: AJK[crlf][crlf]';
  }
  bool get isAutoProxy => hasProxy && proxy.trim() == autoProxy(address) && payload.trim() == autoPayload(address);

  /// A port range as people write it (10000–65535 from phone keyboards and copied text, 10000:65535, spaces) as '10000-65535'; one port
  /// as '443'. Null = not valid.
  static String? normPorts(String v) {
    final m = RegExp(r'^(\d{1,5})(?:\s*[-:~\u2010-\u2014\u2212]\s*(\d{1,5}))?$').firstMatch(v.trim());
    if (m == null) return null;
    final lo = int.parse(m.group(1)!), hi = m.group(2) == null ? lo : int.parse(m.group(2)!);
    if (lo < 1 || hi > 65535 || hi < lo) return null;
    return lo == hi ? '$lo' : '$lo-$hi';
  }

  /// Throws FormatException with a readable message when something is wrong.
  void validate() {
    FormatException e(String m) => FormatException(m);
    if (!isSocks5 && secret.trim().isEmpty) throw e('Secret is empty');
    if (isDnsLike) {
      final hp = splitHostPort(address, port);
      if (hp != null) { address = hp[0]; port = int.parse(hp[1]); }
      final rv = isDns ? resolver.trim() : '';
      if (rv.isEmpty) { resolver = ''; } else {
        final r = splitHostPort(rv, 53);
        if (r == null) throw e('Resolver must be host:port (e.g. 8.8.8.8:53 or ipvps:53)');
        resolver = '${r[0].contains(':') ? '[${r[0]}]' : r[0]}:${r[1]}';
      }
    } else if (type != vayT) { resolver = ''; }
    if (address.trim().isEmpty) throw e('Address is empty');
    if (isUdp) {
      if (security != secNone) throw e('UDP transport requires security None (it is always encrypted)');
      obfs = obfs.trim(); verify = verify.trim(); sni = ''; host = '';
      if (verify.isNotEmpty && !(verify.length <= 253 && isDomain(verify))) throw e('Name to verify must be a host name like example.com');
      if (ports.trim().isEmpty) { ports = ''; } else {
        final r = normPorts(ports);
        if (r == null) throw e('Ports must be a range like 20000-20199');
        ports = r; port = int.parse(r.split('-').first);
      }
    } else { ports = ''; obfs = ''; verify = ''; }
    if (port < 1 || port > 65535) throw e('Port must be 1-65535');
    if (![wsT, xhttpT, dnsT, dns2T, socks5T, grpcT, upgradeT, vayT, v2T, udpT].contains(type)) throw e('Unknown transport type');
    if (isSocks5) {
      if (security != secNone) throw e('SOCKS5 transport requires security None');
      if (utf8.encode(socksUser).length > 255 || utf8.encode(socksPass).length > 255) throw e('SOCKS5 username / password is too long (max 255 bytes each)');
      if (proxy.trim().isNotEmpty) throw e('Proxy works only with WS + None (not SOCKS5)');
    }
    if (security != secNone && security != secTls) throw e('Security must be none or tls');
    dnsType = type == vayT ? normVayType(dnsType) : normDnsType(dnsType);
    if (isDns) {
      if (security != secNone) throw e('DNS transport requires security None');
      if (host.trim().isEmpty) throw e('DNS transport needs Host = delegated zone (e.g. t.example.com)');
    }
    if (isDns2) {
      if (security != secNone) throw e('AJKDNS2 transport requires security None');
      final t = host.trim().toLowerCase();
      if (!RegExp(r'^[a-z0-9]{3,16}$').hasMatch(t)) throw e('AJKDNS2 transport needs Host = tag (3-16 lowercase letters/digits, from your link)');
      host = t;
    }
    if (!path.startsWith('/')) path = '/$path';
    if (name.trim().isEmpty) name = 'AJK';
    proxy = proxy.trim();
    if (proxy.isNotEmpty) {
      if (!proxyAllowed) throw e('Proxy works only with WS + None (not XHTTP, not TLS)');
      if (proxyHost.isEmpty) throw e('Proxy host is empty (use host:port)');
      if (proxyPort < 1 || proxyPort > 65535) throw e('Proxy port must be 1-65535');
    }
  }

  /// All fields, exactly the keys the Swift `Profile` decodes.
  Map<String, dynamic> toNative() => {
        'proto': proto, 'net': net, 'secret': secret, 'address': address, 'port': port, 'type': type, 'security': security, 'path': path, 'host': host,
        'sni': sni, 'insecure': insecure, 'hostcdn': hostcdn, 'proxy': proxy, 'payload': payload, 'resolver': resolver,
        'dnsType': dnsType, 'name': name, 'lock': lock, 'exp': exp, 'notice': notice, 'bind': bind, 'pubkey': pubkey,
        'ports': ports, 'obfs': obfs, 'verify': verify,
      };

  // ------------------------------------------------------------------ link
  String toLink([bool compact = false]) {
    final auto = compact && isAutoProxy;
    final sb = StringBuffer('ajk://')..write(_enc(secret, '', false))..write('@');
    sb.write(address.contains(':') ? '[$address]' : address);
    sb..write(':$port')..write('?type=$type')..write('&security=$security');
    if (isUdp) {
      if (ports.isNotEmpty) sb.write('&ports=$ports');
      if (obfs.isNotEmpty) sb.write('&obfs=${_enc(obfs, '', true)}');
      if (verify.isNotEmpty) sb.write('&name-cert-verify=${_enc(verify, '', true)}');
    } else if (!isSocks5) { sb.write('&path=${_enc(path, '', true)}'); }
    if (isDnsLike) sb.write('&dns_type=${_enc(dnsType, '', true)}');
    if ((isDns || type == vayT) && resolver.isNotEmpty) sb.write('&resolver=${_enc(resolver, '', true)}');
    if (host.isNotEmpty && !isSocks5) sb.write('&host=${_enc(host, '', true)}');
    if (sni.isNotEmpty) sb.write('&sni=${_enc(sni, '', true)}');
    if (hostcdn.isNotEmpty) sb.write('&hostcdn=${_enc(hostcdn, '', true)}');
    if (auto) { sb.write('&proxy=1'); } else {
      if (proxy.isNotEmpty) sb.write('&proxy=${_enc(proxy, '', true)}');
      if (payload.isNotEmpty) sb.write('&payload=${_enc(payload, '', true)}');
    }
    if (type == v2T) sb.write('&proto=$proto&net=$net');
    if (type == vayT && pubkey.isNotEmpty) sb.write('&pubkey=${_enc(pubkey, '', true)}');
    if (insecure) sb.write('&insecure=1');
    if (lock) sb.write('&lock=1');
    if (exp > 0) sb.write('&exp=$exp');
    if (notice) sb.write('&notice=1');
    if (bind.isNotEmpty) sb.write('&uuid=${_enc(bind, '', true)}');
    sb..write('#')..write(_enc(name, '/', false));
    return sb.toString();
  }

  /// Link to hand to other people: plain, or for a locked profile ajk://L1.<AES-256-GCM blob>.
  Future<String> toShareLink() async {
    if (!lock) return toLink(true);
    final blob = await Native.l1Encrypt(toLink(true), lockSeed, lockAad);
    return 'ajk://L1.$blob';
  }

  // ------------------------------------------------------------------ parsing
  /// Parses any link, including locked ones (ajk://L1.… key built into the app, ajk://L2.… encrypted to this device).
  static Future<Profile> parseAsync(String link) async {
    var s = link.trim();
    if (s.length >= 9 && s.substring(0, 6).toLowerCase() == 'ajk://') {
      final rest = s.substring(6);
      if (rest.startsWith('L2.') || rest.startsWith('L1.')) {
        var blob = rest.substring(3);
        final cut = blob.indexOf('#');
        if (cut >= 0) blob = blob.substring(0, cut);
        blob = blob.trim();
        String? plain;
        if (rest.startsWith('L2.')) {
          plain = await Native.l2Decrypt(blob);
          if (plain == null) throw const FormatException('Locked link is for another device or damaged');
        } else {
          plain = await Native.l1Decrypt(blob, lockSeed, lockAad);
          if (plain == null && lockAcceptLegacy && (lockSeed != legacyLockSeed || lockAad != legacyLockAad)) {
            plain = await Native.l1Decrypt(blob, legacyLockSeed, legacyLockAad);
          }
          if (plain == null) throw const FormatException('Locked link is damaged or not valid');
        }
        if (plain.startsWith('ajk://L1.') || plain.startsWith('ajk://L2.')) throw const FormatException('Locked link is not valid');
        return parse(plain);
      }
    }
    return parse(s);
  }

  static bool _flag(String? v) { final x = (v ?? '').trim().toLowerCase(); return x == '1' || x == 'true' || x == 'on' || x == 'yes'; }

  static Profile parse(String link) {
    var s = link.trim();
    if (V2Link.isV2(s)) s = V2Link.toAjk(s);                      // vless:// / vmess:// -> internal ajk:// link
    if (s.length < 7 || s.substring(0, 6).toLowerCase() != 'ajk://') throw const FormatException('Not an ajk:// link');
    s = s.substring(6);
    var frag = '';
    final h = s.indexOf('#');
    if (h >= 0) { frag = s.substring(h + 1); s = s.substring(0, h); }
    var query = '';
    final q = s.indexOf('?');
    if (q >= 0) { query = s.substring(q + 1); s = s.substring(0, q); }
    final slash = s.indexOf('/');
    if (slash >= 0) s = s.substring(0, slash);
    final at = s.lastIndexOf('@');
    if (at < 0 || (at == 0 && !query.toLowerCase().contains('type=socks5'))) throw const FormatException('Link has no secret (SECRET@host:port)');
    final user = s.substring(0, at);
    var hostPort = s.substring(at + 1);
    if (hostPort.startsWith('[') && !hostPort.contains(']')) hostPort = hostPort.substring(1);
    String hostName, portStr = '';
    if (hostPort.startsWith('[')) {
      final e = hostPort.indexOf(']');
      if (e < 0) throw const FormatException('Bad IPv6 address');
      hostName = hostPort.substring(1, e);
      final rest = hostPort.substring(e + 1);
      if (rest.startsWith(':')) portStr = rest.substring(1);
    } else {
      final c = hostPort.lastIndexOf(':');
      if (c >= 0) { hostName = hostPort.substring(0, c); portStr = hostPort.substring(c + 1); } else { hostName = hostPort; }
    }
    if (hostName.isEmpty) throw const FormatException('Link has no host');

    final p = Profile();
    p.secret = _dec(user, false);
    p.address = hostName.toLowerCase();
    final map = <String, String>{};
    if (query.isNotEmpty) {
      for (final kv in query.split('&')) {
        final eq = kv.indexOf('=');
        if (eq < 0) continue;
        map.putIfAbsent(_dec(kv.substring(0, eq), true), () => _dec(kv.substring(eq + 1), true));
      }
    }
    String? dt;
    for (final k in ['dns_type', 'dnsrecord', 'record', 'qtype']) { if (map.containsKey(k)) { dt = map[k]; break; } }
    p.dnsType = dt ?? 'txt';
    final sec = map['security'] ?? 'none';
    p.security = sec;
    p.type = map['type'] ?? wsT;
    if (p.type == 'vdns') p.type = vayT;
    p.proto = map['proto'] ?? 'vless'; p.net = map['net'] ?? 'tcp'; p.pubkey = map['pubkey'] ?? '';
    p.ports = (map['ports'] ?? '').trim(); p.obfs = (map['obfs'] ?? '').trim(); p.verify = (map['name-cert-verify'] ?? '').trim();
    if (portStr.isEmpty) {
      p.port = p.isDnsLike ? 53 : p.isSocks5 ? 1080 : sec == 'tls' ? 443 : 80;
    } else {
      final v = int.tryParse(portStr.trim());
      if (v == null) throw FormatException('Bad port: $portStr');
      p.port = v;
    }
    p.path = map['path'] ?? '/ajk';
    p.host = map['host'] ?? '';
    p.sni = map['sni'] ?? '';
    p.hostcdn = map['hostcdn'] ?? '';
    p.resolver = (map['resolver'] ?? '').trim();
    p.proxy = (map['proxy'] ?? '').trim();
    p.payload = map['payload'] ?? '';
    if (_flag(p.proxy)) {
      p.proxy = autoProxy(p.address);
      if (p.payload.trim().isEmpty) p.payload = autoPayload(p.address);
    }
    p.insecure = _flag(map['insecure']);
    p.lock = _flag(map['lock']);
    p.exp = int.tryParse((map['exp'] ?? '').trim()) ?? 0;
    p.notice = _flag(map['notice']);
    p.bind = (map['uuid'] ?? '').trim().toUpperCase();
    final nm = _dec(frag, false);
    p.name = nm.isEmpty ? 'AJK' : nm;
    p.autoFillHostSni();
    p.validate();
    return p;
  }

  // ------------------------------------------------------------------ percent coding (python quote / unquote compatible)
  static String _dec(String s, bool plusIsSpace) {
    if (!s.contains('%') && (!plusIsSpace || !s.contains('+'))) return s;
    final out = <int>[];
    final u = utf8.encode(s);
    for (var i = 0; i < u.length; i++) {
      final c = u[i];
      if (c == 0x25 && i + 2 < u.length + 0 && _hex(u[i + 1]) >= 0 && _hex(u[i + 2]) >= 0) {
        out.add(_hex(u[i + 1]) * 16 + _hex(u[i + 2]));
        i += 2;
      } else if (c == 0x2b && plusIsSpace) { out.add(0x20); } else { out.add(c); }
    }
    return utf8.decode(out, allowMalformed: true);
  }

  static int _hex(int c) {
    if (c >= 48 && c <= 57) return c - 48;
    if (c >= 97 && c <= 102) return c - 87;
    if (c >= 65 && c <= 70) return c - 55;
    return -1;
  }

  static String _enc(String s, String safe, bool plus) {
    final sb = StringBuffer();
    for (final c in utf8.encode(s)) {
      final ok = (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c == 95 || c == 46 || c == 45 || c == 126 || safe.contains(String.fromCharCode(c));
      if (ok) { sb.writeCharCode(c); }
      else if (plus && c == 32) { sb.write('+'); }
      else { sb..write('%')..write(c.toRadixString(16).toUpperCase().padLeft(2, '0')); }
    }
    return sb.toString();
  }

  @override
  String toString() => '$name ($address:$port)';
}
