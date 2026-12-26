import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:ui' show PlatformDispatcher;
import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'err_text.dart';
import 'l10n.dart';
import 'native.dart';
import 'profile.dart';
import 'theme.dart';
import 'wallpaper.dart';

class ServerEntry {
  static const pingNone = -1, pingTesting = -2, pingFailed = -3;
  final String id;
  Profile profile;
  int pingMs = pingNone;
  String? groupId, subId;
  ServerEntry(this.id, this.profile, {this.groupId, this.subId});
}

class ServerGroup { final String id; String name; ServerGroup(this.id, this.name); }

class Subscription {
  final String id;
  String url, name;
  int lastOk; // unix ms
  bool insecure, encrypted, expired;
  String pin;
  String? groupId;
  int expire; // unix s
  bool collapsed; // the container in the "All" list is folded: its servers are hidden
  Subscription(this.id, this.url, this.name, {this.lastOk = 0, this.insecure = false, this.pin = '', this.groupId, this.expire = 0, this.encrypted = false, this.expired = false, this.collapsed = false});
}

class ImportResult { final int added, duplicates, invalid; final List<String> newIds; ImportResult(this.added, this.duplicates, this.invalid, [this.newIds = const []]); }

class SubResult {
  final int added, removed, invalid, wrongDevice, expire;
  final String? error;
  final bool sslTrust, expired, encrypted;
  SubResult(this.added, this.removed, this.invalid, this.wrongDevice, this.expire, {this.error, this.sslTrust = false, this.expired = false, this.encrypted = false});
  String summary() {
    if (expired) return Subs.expiredText(expire);
    var m = added == 1 ? '1 server imported' : '$added servers imported';
    if (expire > 0) m += ' · expires ${Subs.fmtDate(expire)}';
    if (encrypted) m += ' · encrypted';
    return m;
  }
}

class Fetched { final String body; final int expire; final String title, fp; Fetched(this.body, this.expire, this.title, this.fp); }

class SubPreview {
  final String url, name, title;
  final bool insecure, encrypted, expired, existing, sslTrust;
  final int servers, invalid, wrongDevice, expire;
  final String? error;
  final Fetched? fetched;
  SubPreview(this.url, this.name, this.insecure, this.title, this.servers, this.invalid, this.wrongDevice, this.expire, this.encrypted,
      this.expired, this.existing, {this.error, this.sslTrust = false, this.fetched});
}

enum VpnStatus { idle, connecting, connected, error }

/// Everything the UI shows: servers, groups, subscriptions, settings, VPN state. Persists in SharedPreferences.
class AppStore extends ChangeNotifier {
  static const ccDefault = 0, ccBbr = 1, ccCubic = 2, ccBbr2 = 3, ccBbr3 = 4;
  /// Latency shown = measured x 50 % (same scaling as the Android app: 100 ms measured -> 50 ms shown).
  static const appVersion = '1.4.28';   // keep in step with pubspec.yaml version

  late SharedPreferences _p;
  final List<ServerEntry> servers = [];
  final List<ServerGroup> groups = [];
  final List<Subscription> subs = [];
  String? currentGroup, selectedId;
  String dns1 = '8.8.8.8', dns2 = '8.8.4.4';                     // first install: Google DNS
  bool dnsOn = true, bypassLan = true, dnsCache = true;
  /// Tunnel settings like V2Box Pro: everything on the phone through the VPN, local networks and Apple push (APNs) too.
  /// Include All Networks / Local Networks: OFF by default. With them on, iOS also carries the Personal Hotspot guests'
  /// traffic in this tunnel, and a guest (iPad, PC) that runs its own VPN gets no internet and cannot connect.
  bool includeAll = false, includeLocal = false, includeApns = true;

  /// iOS version as major * 100 + minor (16.4 -> 1604); 0 when unknown (not iOS).
  static final int iosVersion = () {
    if (!Platform.isIOS) return 0;
    final m = RegExp(r'(\d+)\.(\d+)').firstMatch(Platform.operatingSystemVersion);
    return m == null ? 0 : int.parse(m.group(1)!) * 100 + int.parse(m.group(2)!);
  }();
  /// Include All Networks needs iOS 16.4 (it also keeps calls / SMS / MMS outside the VPN there); older iOS: off, locked.
  static bool get canIncludeAll => iosVersion == 0 || iosVersion >= 1604;
  /// Include Local Networks (excludeLocalNetworks) needs iOS 14.2; older iOS: off, locked.
  static bool get canIncludeLocal => iosVersion == 0 || iosVersion >= 1402;
  /// Smart connect: "Connect" takes the fastest server that works and replaces one that stops working (gocore/smart.go).
  bool smartConnect = false;
  int congestion = ccBbr3;                                        // first install: BBR v3
  /// AJK-MUX (XTCP / XUDP): app connections share a few warm tunnels (old servers are detected and used the old way).
  bool mux = true;
  /// Parallel mux tunnels: 2, 4 or 8.
  int muxSessions = 4;
  /// QUIC / HTTP3 (UDP 443) through the tunnel instead of dropping it so apps use TCP.
  bool quic = false;
  /// Cloudflare WARP: phone -> your server -> WARP, websites see a Cloudflare address. Off at first (like Android).
  bool warp = false;
  String themeId = defaultTheme;
  /// Wallpaper dim (0 - 0.8) and the Smart theme made from the wallpaper (wallpaper.dart).
  double wallDim = Wallpaper.defaultDim;
  String smartSaved = '';
  /// Snow, fireworks, lanterns and flowers of the holiday themes move (Theme > Moving effects).
  bool holidayFx = true;
  String lang = L.en;
  static const defaultTheme = 'light';
  String deviceUuid = '', deviceName = '', devicePub = '', deviceOs = 'iOS', deviceOsVersion = '', deviceModel = '';
  int wrongDevice = 0;

  VpnStatus status = VpnStatus.idle;
  String? error, connectedId;
  int upBytes = 0, downBytes = 0;
  DateTime? connectedAt;
  StreamSubscription? _ev;
  Timer? _auto, _connTimer;
  final _rnd = Random.secure();

  static final _linkRe = RegExp(r'''(?:ajk|vless|vmess)://[^\s"'<>]+''', caseSensitive: false);

  // ------------------------------------------------------------------ init / save
  Future<void> init() async {
    _p = await SharedPreferences.getInstance();
    // Native metadata is optional at startup. A missing/unavailable channel
    // must not prevent Flutter from rendering the app.
    try {
      final info = await Native.deviceInfo();
      deviceName = info['name'] ?? 'iPhone';
      devicePub = info['publicKey'] ?? '';
      deviceOsVersion = info['osVersion'] ?? '';
      deviceModel = info['model'] ?? 'iPhone';
    } catch (error, stackTrace) {
      debugPrint('AJK native deviceInfo initialization failed: $error');
      debugPrintStack(stackTrace: stackTrace);
      deviceName = 'iPhone';
      devicePub = '';
      deviceOsVersion = '';
      deviceModel = 'iPhone';
    }
    try { for (final o in jsonDecode(_p.getString('subscriptions') ?? '[]')) {
      subs.add(Subscription(o['id'], o['url'], o['name'] ?? 'Subscription', lastOk: o['ok'] ?? 0, insecure: o['insecure'] ?? false, pin: o['pin'] ?? '',
          groupId: (o['gid'] ?? '') == '' ? null : o['gid'], expire: o['exp'] ?? 0, encrypted: o['enc'] ?? false, expired: o['expired'] ?? false, collapsed: o['col'] ?? false));
    } } catch (_) {}
    try { for (final o in jsonDecode(_p.getString('groups') ?? '[]')) { groups.add(ServerGroup(o['id'], o['name'])); } } catch (_) {}
    try { for (final o in jsonDecode(_p.getString('servers') ?? '[]')) {
      try {
        final g = (o['group'] ?? '') as String, s = (o['sub'] ?? '') as String;
        servers.add(ServerEntry(o['id'], Profile.parse(o['link']),
            groupId: groups.any((x) => x.id == g) ? g : null, subId: subs.any((x) => x.id == s) ? s : null));
      } catch (_) {}
    } } catch (_) {}
    final cg = _p.getString('cur_group');
    currentGroup = groups.any((g) => g.id == cg) ? cg : null;
    selectedId = _p.getString('selected');
    dns1 = _p.getString('dns1') ?? dns1; dns2 = _p.getString('dns2') ?? dns2;
    dnsOn = _p.getBool('dns_on') ?? true;
    bypassLan = _p.getBool('bypass_lan') ?? true;
    final cc = _p.getInt('congestion') ?? ccBbr3;                   // never set (first install): BBR v3
    congestion = cc >= 0 && cc <= 4 ? cc : ccBbr3;
    dnsCache = _p.getBool('dns_cache') ?? true;
    includeAll = _p.getBool('include_all') ?? false;
    includeLocal = _p.getBool('include_local') ?? false;
    // Update from an older version (1.4.17 and before had both ON): turned OFF once, so hotspot guests can run their own
    // VPN. Afterwards the user's own choice in Settings is kept.
    // an iOS that does not support them: always off (the switches are locked in Settings)
    if (!canIncludeAll) includeAll = false;
    if (!canIncludeLocal) includeLocal = false;
    if (_p.getBool('tunnel_opts_v2') != true) {
      includeAll = false;
      includeLocal = false;
      _p.setBool('include_all', false);
      _p.setBool('include_local', false);
      _p.setBool('tunnel_opts_v2', true);
    }
    includeApns = _p.getBool('include_apns') ?? true;
    mux = _p.getBool('mux') ?? true;
    final mn = _p.getInt('mux_sessions') ?? 4;
    muxSessions = (mn == 2 || mn == 4 || mn == 8) ? mn : 4;
    quic = _p.getBool('quic') ?? false;
    warp = _p.getBool('warp') ?? false;
    smartConnect = _p.getBool('smart_connect') ?? false;            // off until the user turns it on
    themeId = _p.getString('theme') ?? defaultTheme;
    wallDim = (_p.getDouble('wall_dim') ?? Wallpaper.defaultDim).clamp(0.0, 0.8);
    smartSaved = _p.getString('smart') ?? '';
    holidayFx = _p.getBool('holiday_fx') ?? true;
    await Wallpaper.load();
    Wallpaper.dim = wallDim;
    smartTheme = Wallpaper.has ? Wallpaper.decode(smartSaved) : null;
    if (themeId == smartId && smartTheme == null) themeId = defaultTheme;
    // first start: follows the phone's language; afterwards the choice made in the menu
    lang = _p.getString('lang') ?? (PlatformDispatcher.instance.locale.languageCode == L.km ? L.km : L.en);
    L.lang = lang;
    deviceUuid = _p.getString('device_uuid') ?? _newUuid();
    await _p.setString('device_uuid', deviceUuid);
    if (find(selectedId) == null) selectedId = servers.isEmpty ? null : servers.first.id;
    _ev = Native.events().listen(
      _onEvent,
      onError: (Object error, StackTrace stackTrace) {
        debugPrint('AJKVPN event channel error: $error');
      },
    );
    _auto = Timer.periodic(const Duration(minutes: 1), (_) => autoUpdate());
    _syncSoon();
    notifyListeners();
    autoUpdate();
  }

  String _newUuid() {
    const a = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    final sb = StringBuffer('AJK');
    for (var i = 0; i < 16; i++) { if (i % 4 == 0) sb.write('-'); sb.write(a[_rnd.nextInt(32)]); }
    return sb.toString();
  }

  String _newId() => List.generate(16, (_) => _rnd.nextInt(256).toRadixString(16).padLeft(2, '0')).join();

  void save() {
    _syncSoon();
    _p.setString('servers', jsonEncode([for (final s in servers) {'id': s.id, 'link': s.profile.toLink(), if (s.groupId != null) 'group': s.groupId, if (s.subId != null) 'sub': s.subId}]));
    _p.setString('groups', jsonEncode([for (final g in groups) {'id': g.id, 'name': g.name}]));
    _p.setString('subscriptions', jsonEncode([for (final x in subs) {'id': x.id, 'url': x.url, 'name': x.name, 'ok': x.lastOk, 'insecure': x.insecure,
      'pin': x.pin, 'gid': x.groupId ?? '', 'exp': x.expire, 'enc': x.encrypted, 'expired': x.expired, 'col': x.collapsed}]));
    if (currentGroup == null) { _p.remove('cur_group'); } else { _p.setString('cur_group', currentGroup!); }
    if (selectedId == null) { _p.remove('selected'); } else { _p.setString('selected', selectedId!); }
    _p.setString('dns1', dns1); _p.setString('dns2', dns2); _p.setBool('bypass_lan', bypassLan); _p.setInt('congestion', congestion);
    _p.setBool('dns_cache', dnsCache); _p.setBool('include_all', includeAll); _p.setBool('include_local', includeLocal); _p.setBool('include_apns', includeApns); _p.setBool('dns_on', dnsOn); _p.setString('theme', themeId); _p.setString('lang', lang); _p.setDouble('wall_dim', wallDim); _p.setString('smart', smartSaved); _p.setBool('holiday_fx', holidayFx);
    _p.setBool('mux', mux); _p.setInt('mux_sessions', muxSessions); _p.setBool('quic', quic); _p.setBool('warp', warp); _p.setBool('smart_connect', smartConnect);
  }

  void changed() { save(); notifyListeners(); }
  void setLang(String code) { lang = code; L.lang = code; changed(); }

  // ------------------------------------------------------------------ servers
  ServerEntry? find(String? id) { if (id == null) return null; for (final s in servers) { if (s.id == id) return s; } return null; }
  ServerEntry? get selected => find(selectedId);
  ServerGroup? group(String? id) { if (id == null) return null; for (final g in groups) { if (g.id == id) return g; } return null; }
  bool allowedHere(Profile p) => p.bind.isEmpty || p.bind == deviceUuid;

  /// A server that came from an encrypted subscription (ajk://L1 / L2 links): it cannot be deleted one by one (remove the whole subscription instead).
  bool noDelete(ServerEntry e) {
    final sid = e.subId;
    if (sid == null) return false;
    return e.profile.lock || subs.any((x) => x.id == sid && x.encrypted);
  }

  /// New servers show on TOP of the list ([at] = 0) unless [at] says otherwise.
  ServerEntry add(Profile p, {bool select = false, String? groupId, bool useCurrent = true, int at = 0}) {
    final e = ServerEntry(_newId(), p, groupId: useCurrent ? (groupId ?? currentGroup) : groupId);
    servers.insert(at.clamp(0, servers.length), e);
    if (select || selectedId == null) selectedId = e.id;
    save();
    return e;
  }

  void remove(String id) {
    servers.removeWhere((s) => s.id == id);
    if (selectedId == id) selectedId = servers.isEmpty ? null : servers.first.id;
    changed();
  }

  List<ServerEntry> visible() => currentGroup == null ? List.of(servers) : servers.where((s) => s.groupId == currentGroup).toList();
  int count(String? gid) => gid == null ? servers.length : servers.where((s) => s.groupId == gid).length;

  // ------------------------------------------------------------------ groups
  bool groupExists(String name, [String? except]) => groups.any((g) => g.id != except && g.name.toLowerCase() == name.trim().toLowerCase());
  static const maxGroupName = 24;
  static String fitGroupName(String n) { final r = n.trim().runes.toList(); return String.fromCharCodes(r.length > maxGroupName ? r.take(maxGroupName) : r).trim(); }
  /// [top]: the new folder is the first one in the folder bar (used for a new subscription), else it goes last.
  ServerGroup addGroup(String name, {bool top = false}) { final g = ServerGroup(_newId(), fitGroupName(name)); if (top) { groups.insert(0, g); } else { groups.add(g); } save(); return g; }
  void renameGroup(String id, String name) {
    group(id)?.name = fitGroupName(name);
    for (final s in subs) { if (s.groupId == id) s.name = fitGroupName(name); }
    changed();
  }
  void removeGroup(String id) {
    for (final s in servers) { if (s.groupId == id) s.groupId = null; }
    groups.removeWhere((g) => g.id == id);
    if (currentGroup == id) currentGroup = null;
    changed();
  }
  void restoreGroup(ServerGroup g, int index, Iterable<String> memberIds) {
    if (!groups.any((x) => x.id == g.id)) groups.insert(index.clamp(0, groups.length), g);
    for (final s in servers) { if (memberIds.contains(s.id)) s.groupId = g.id; }
    changed();
  }
  bool isSubGroup(String? id) => id != null && subs.any((s) => s.groupId == id);
  void moveToGroup(Iterable<String> ids, String? gid) {
    final g = (gid != null && group(gid) == null) ? null : gid;
    if (isSubGroup(g)) return;
    for (final s in servers) { if (ids.contains(s.id) && s.subId == null) s.groupId = g; }
    changed();
  }
  void setGroup(String? id) { currentGroup = id; changed(); }

  // ------------------------------------------------------------------ import / export
  /// Clipboard text from iOS often carries invisible characters (zero-width, NBSP, BOM, full-width colon/slash) that break ajk:// matching.
  static String cleanText(String t) => t
      .replaceAll(RegExp('[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]'), '')
      .replaceAll('\u00A0', ' ').replaceAll('\uFF1A', ':').replaceAll('\uFF0F', '/');

  List<String> extractLinks(String text) {
    text = cleanText(text);
    var links = _linkRe.allMatches(text).map((m) {
      var v = m.group(0)!;
      final i = v.indexOf('](');
      if (i >= 0) v = v.substring(0, i);
      return v.replaceAll(RegExp(r'[,;).\]]+$'), '');
    }).toList();
    if (links.isEmpty) {
      try {
        final t = text.trim();
        final d = utf8.decode(base64.decode(base64.normalize(t.replaceAll('-', '+').replaceAll('_', '/'))), allowMalformed: true);
        links = _linkRe.allMatches(d).map((m) => m.group(0)!).toList();
      } catch (_) {}
    }
    return links;
  }

  /// A server's link without its name and expiry: the same server stays the same after renaming ("AJK (1)") or a subscription end date.
  static String linkKey(Profile p) { final c = p.copy()..name = ''..exp = 0; return c.toLink(); }

  Future<bool> hasNewLinks(String text) async {
    final known = servers.map((s) => linkKey(s.profile)).toSet();
    for (final l in extractLinks(text)) {
      try { if (!known.contains(linkKey(await Profile.parseAsync(l)))) return true; } catch (_) {}
    }
    return false;
  }

  String uniqueName(String name) {
    final n = name.trim().isEmpty ? 'AJK' : name.trim();
    final taken = servers.map((s) => s.profile.name.trim().toLowerCase()).toSet();
    if (!taken.contains(n.toLowerCase())) return n;
    var base = n.replaceAll(RegExp(r'\s*\(\d+\)$'), '');
    if (base.isEmpty) base = n;
    var i = 1;
    while (taken.contains('$base ($i)'.toLowerCase())) { i++; }
    return '$base ($i)';
  }

  Future<ImportResult> importText(String text, {String? subId, int defaultExp = 0, String? groupId, bool useCurrent = true, int insertAt = 0}) async {
    wrongDevice = 0;
    final newIds = <String>[];
    var added = 0, dup = 0, bad = 0;
    final batch = <String>{};
    for (final l in extractLinks(text)) {
      try {
        final p = await Profile.parseAsync(l);
        if (!allowedHere(p)) { bad++; wrongDevice++; continue; }
        if (!batch.add(p.toLink())) { dup++; continue; }
        if (defaultExp > 0 && p.exp == 0) p.exp = defaultExp;
        p.name = uniqueName(p.name);
        // new servers go on TOP of the list, in the order of the import (first link = first card)
        final e = add(p, groupId: groupId, useCurrent: useCurrent, at: insertAt + added);
        e.subId = subId; newIds.add(e.id);
        added++;
      } catch (_) { bad++; }
    }
    // An import never takes the selected (or connected) server away; only without a usable one the first new server is selected.
    final cur = selected;
    if (subId == null && (cur == null || cur.profile.notice)) {
      final n = newIds.where((id) => find(id)?.profile.notice == false).firstOrNull;
      if (n != null) { selectedId = n; save(); }
    }
    if (subId != null) save();
    notifyListeners();
    return ImportResult(added, dup, bad, newIds);
  }

  String exportAll() => servers.where((s) => !s.profile.lock).map((s) => s.profile.toLink(true)).join('\n');

  // ------------------------------------------------------------------ latency
  int _pinging = 0;
  final _queue = <ServerEntry>[];
  void ping(ServerEntry e) {
    if (e.profile.notice || e.pingMs == ServerEntry.pingTesting) return;
    e.pingMs = ServerEntry.pingTesting;
    notifyListeners();
    _queue.add(e);
    _pump();
  }

  void pingAll() { for (final s in visible()) { ping(s); } }

  // ------------------------------------------------------------------ ping check chosen by the user (same as Android PingQueue)
  final _ordered = <String>{};          // test all: shown one by one in list order, even when a later server answers first
  final _single = <String>{};           // one server tapped: shown as soon as it answers
  Timer? _reveal;
  bool waiting(String id) => _ordered.contains(id) || _single.contains(id);
  bool get testingAll => _ordered.isNotEmpty;

  void pingOne(ServerEntry e) {
    if (e.profile.notice) return;
    if (!_ordered.contains(e.id)) _single.add(e.id);
    ping(e);
    _startReveal();
    notifyListeners();
  }

  /// [order]: the server ids as they are on screen, top to bottom.
  void pingListed(List<String> order) {
    if (testingAll) return;                       // still showing the last check
    _ordered.addAll(order);
    _single.removeAll(order);
    // the connected server is tested first
    final mine = status == VpnStatus.connected ? find(connectedId) : null;
    if (mine != null) ping(mine);
    pingAll();
    _startReveal();
    notifyListeners();
  }

  /// Reveals what is ready: every finished single check, and at most ONE more server of "test all".
  void _step() {
    bool done(String id) => find(id)?.pingMs != ServerEntry.pingTesting;
    var changed = false;
    for (final id in _single.where(done).toList()) { _single.remove(id); changed = true; }
    if (_ordered.isNotEmpty && done(_ordered.first)) { _ordered.remove(_ordered.first); changed = true; }
    if (_ordered.isEmpty && _single.isEmpty) { _reveal?.cancel(); _reveal = null; }
    if (changed) notifyListeners();
  }

  void _startReveal() {
    if (_reveal != null) return;
    // the loading sign is seen first, then 130 ms between two servers
    _reveal = Timer(const Duration(milliseconds: 320), () { _reveal = Timer.periodic(const Duration(milliseconds: 130), (_) => _step()); });
  }

  void _pump() {
    // connected: 2 at a time (on iOS the test runs inside the VPN extension, which has little memory)
    while (_pinging < (status == VpnStatus.connected ? 2 : 8) && _queue.isNotEmpty) {
      final e = _queue.removeAt(0);
      _pinging++;
      // real round trip on an open connection (like a speed test), after an end-to-end check of the server. While connected the
      // test runs inside the VPN extension (its sockets bypass the tunnel; the connected VDNS server shares its open tunnel).
      final live = status == VpnStatus.connected;
      final mine = live && connectedId == e.id;
      Future<int> once() => Native.ping(jsonEncode(e.profile.toNative()), deviceUuid, deviceName, viaTunnel: live, timeoutMs: live ? 10000 : 6000);
      once().catchError((Object first) async {
        // the connected server shares its tunnel with every app: one busy moment is not a dead server, try once more
        if (!mine) throw first;
        await Future<void>.delayed(const Duration(milliseconds: 1500));
        return once();
      }).then((ms) {
        e.pingMs = max(1, ms);
      }).catchError((_) { e.pingMs = ServerEntry.pingFailed; }).whenComplete(() { _pinging--; notifyListeners(); _pump(); });
    }
  }

  // ------------------------------------------------------------------ VPN
  List<String> dnsServers() {
    if (!dnsOn) return [];
    final re = RegExp(r'^\d{1,3}(\.\d{1,3}){3}$');
    return [dns1.trim(), dns2.trim()].where(re.hasMatch).toList();
  }

  // Fixed: no mux, QUIC refused (apps use TCP), calls / SMS / MMS (cellular services) stay outside the VPN.
  // Include All Networks / Local Networks / APNs: the user's choice in Settings.
  String _config(ServerEntry e) => jsonEncode({'profile': e.profile.toNative(), 'serverId': e.id,
      if (smartConnect) 'smart': [for (final s in _smartList(e)) {'id': s.id, 'profile': s.profile.toNative()}],
      'dns': dnsServers(), 'bypassLan': false, 'congestion': congestion,
      'dnsCache': dnsCache, 'deviceId': deviceUuid, 'deviceName': deviceName,
      'mux': false, 'muxSessions': muxSessions, 'quic': false,
      'includeAll': includeAll && canIncludeAll, 'includeLocal': includeLocal && canIncludeLocal, 'includeApns': includeApns, 'chatDirect': false, 'includeCellular': false,
      'warp': warp});

  bool _usable(ServerEntry e) => !e.profile.notice && !e.profile.isExpired && allowedHere(e.profile);

  /// Servers for Smart connect, at most 30: the selected one first, servers that failed their last ping test last.
  List<ServerEntry> _smartList(ServerEntry first) {
    final rest = servers.where((s) => s.id != first.id && _usable(s)).toList();
    return [first, ...rest.where((s) => s.pingMs != ServerEntry.pingFailed), ...rest.where((s) => s.pingMs == ServerEntry.pingFailed)].take(30).toList();
  }

  /// The selected server, or with Smart connect any usable one when the selected one has ended.
  ServerEntry? get _start {
    final e = selected;
    if (!smartConnect || (e != null && _usable(e))) return e;
    return servers.where(_usable).firstOrNull ?? e;
  }

  String _title(ServerEntry e) => smartConnect ? 'AJKVPN Smart' : e.profile.lock ? 'AJKVPN' : e.profile.name;

  /// Smart connect is looking for a server right now.
  bool get picking => status == VpnStatus.connecting && smartConnect && !_exact;
  bool _exact = false, _switching = false;
  /// Another server was chosen while the VPN is on: it stays up, on the old server, until this one has taken over.
  String? _movingTo;
  int _choice = 0;                                         // only the newest tap counts

  /// The Control Center button, the widget and Shortcuts connect without the app: what they connect to is kept equal to the
  /// server and settings chosen here (only while the VPN is off). No usable server: nothing to connect to.
  Timer? _syncTimer;
  void _syncSoon() {
    if (kIsWeb) return;
    _syncTimer?.cancel();
    _syncTimer = Timer(const Duration(milliseconds: 700), () {
      if (status == VpnStatus.connected || status == VpnStatus.connecting) return;
      final e = _start;
      if (e == null || !_usable(e)) { Native.prepare('', 'AJKVPN'); return; }
      Native.prepare(_config(e), _title(e));
    });
  }

  /// [exact]: the user tapped this very server, Smart connect does not choose another one (unless it is dead).
  Future<void> connect({bool exact = false}) async {
    _exact = exact; _switching = false; _movingTo = null; _choice++;
    final e = exact ? selected : _start;
    if (e == null) return;
    if (kIsWeb) {
      status = VpnStatus.error;
      error = 'VPN connections are only available in the iOS app.';
      notifyListeners();
      return;
    }
    final p = e.profile;
    String? err;
    if (p.notice) { err = 'Subscription expired - renew it, then update the subscription'; }
    else if (p.isExpired) { err = 'This server has expired'; }
    else if (!allowedHere(p)) { err = 'This server is locked to another device'; }
    if (err != null) { status = VpnStatus.error; error = ErrText.clean(err); notifyListeners(); return; }
    status = VpnStatus.connecting; error = null; connectedId = e.id; notifyListeners();
    _syncTimer?.cancel();
    final cfg = _config(e);
    _connTimer?.cancel();
    _connTimer = Timer(Duration(seconds: smartConnect ? 75 : 25), () {
      if (status == VpnStatus.connecting) { status = VpnStatus.error; error ??= 'Connection failed'; Native.disconnect(); notifyListeners(); }
    });
    try { await Native.connect(cfg, _title(e), exact: exact); }
    catch (ex) { status = VpnStatus.error; error = ErrText.clean(ex is PlatformException ? (ex.message ?? 'VPN error') : '$ex'); notifyListeners(); }
  }

  Future<void> disconnect() async {
    _connTimer?.cancel();
    _movingTo = null; _choice++;
    status = VpnStatus.idle; error = null; connectedAt = null; notifyListeners();
    await Native.disconnect();
    _syncSoon();                                           // settings changed while it was on
  }

  /// While connected, picking another server moves the running VPN to it (tapping the same one again connects anew).
  Future<void> select(String id) async {
    final again = id == connectedId && _movingTo == null;
    selectedId = id; changed();
    if (status != VpnStatus.connected && status != VpnStatus.connecting) return;
    final e = selected;
    final n = ++_choice;
    if (e != null && !again && !kIsWeb && _usable(e)) {
      _exact = true; _movingTo = id; connectedId = id;
      status = VpnStatus.connecting; error = null; connectedAt = null; notifyListeners();
      _connTimer?.cancel();
      _connTimer = Timer(Duration(seconds: smartConnect ? 75 : 45), () {
        if (status == VpnStatus.connecting) { _movingTo = null; status = VpnStatus.error; error ??= 'Connection failed'; Native.disconnect(); notifyListeners(); }
      });
      String used = '';
      try { used = await Native.switchServer(_config(e)); }
      on PlatformException catch (ex) {
        if (n != _choice) return;
        _connTimer?.cancel();                              // _movingTo stays: "connected" of the old server does not count until the VPN is off
        status = VpnStatus.error; error = ErrText.clean(ex.message ?? 'VPN error'); notifyListeners();
        return;
      }
      catch (_) {}
      if (n != _choice || _movingTo == null) return;       // another tap, disconnected, or an event was faster
      if (used != '') { _moved(used); notifyListeners(); return; }
      _movingTo = null;
    }
    _switching = true;                                     // events of the old server do not count any more
    await Native.disconnect();                             // returns when the old session is really down
    await Future.delayed(const Duration(milliseconds: 100));
    if (n != _choice) return;
    await connect(exact: true);
  }

  /// The new server carries the traffic now.
  void _moved(String id) {
    _connTimer?.cancel();
    _movingTo = null; status = VpnStatus.connected; error = null; connectedAt = DateTime.now();
    if (find(id) == null) return;
    connectedId = id;
    if (selectedId != id) { selectedId = id; save(); }     // Smart connect: that one did not work, this one does
  }

  void _onEvent(Map ev) {
    final s = ev['status'] as String? ?? 'idle';
    final prev = status;
    switch (s) {
      case 'connected':
        if (_movingTo != null) {
          if (ev['server'] != _movingTo) return;           // still the old server
          _moved(_movingTo!);
        }
        _connTimer?.cancel();
        status = VpnStatus.connected;
        if (prev != VpnStatus.connected && prev != VpnStatus.connecting) connectedId = selectedId;   // from the Control Center
        // Smart connect chose (or changed to) another server: show that one
        final sid = ev['server'] as String?;
        if (smartConnect && !_switching && sid != null && sid != connectedId && find(sid) != null) { connectedId = sid; selectedId = sid; save(); }
        connectedAt ??= DateTime.now();
        upBytes = (ev['up'] as num?)?.toInt() ?? upBytes;
        downBytes = (ev['down'] as num?)?.toInt() ?? downBytes;
        error = null;
      case 'connecting':
        if (status != VpnStatus.connecting) { status = VpnStatus.connecting; if (prev != VpnStatus.connected) connectedId = selectedId; }
      case 'disconnecting':
        break;
      default:
        connectedAt = null; upBytes = 0; downBytes = 0;
        final er = ev['error'] as String?;
        if (_movingTo != null) {                           // the VPN ended in the middle of a change
          _movingTo = null; _choice++; _connTimer?.cancel();
          if (er == null && prev == VpnStatus.connecting) status = VpnStatus.idle;
        }
        if (er != null && (prev == VpnStatus.connecting || prev == VpnStatus.connected)) { status = VpnStatus.error; error = ErrText.clean(er); _connTimer?.cancel(); }
        else if (status == VpnStatus.connecting) { /* the extension has not reported yet: stay "connecting" (timeout below) */ }
        else if (prev == VpnStatus.connected) { status = VpnStatus.idle; }
        if (prev == VpnStatus.connected) _syncSoon();
    }
    notifyListeners();
  }

  // ------------------------------------------------------------------ subscriptions
  /// Ids of subscriptions that are being downloaded right now (the container header / Update button spin).
  final Set<String> updating = {};

  /// Manual "Update subscription" (button, container header, long-press menu).
  Future<SubResult> updateSub(Subscription sub) async {
    if (updating.contains(sub.id)) return SubResult(0, 0, 0, 0, 0, error: 'Already updating');
    updating.add(sub.id); notifyListeners();
    try { return await Subs.update(this, sub); }
    finally { updating.remove(sub.id); notifyListeners(); }
  }

  Future<void> autoUpdate() async {
    if (subs.isEmpty) return;
    final r = await Subs.autoUpdate(this);
    if (r > 0) notifyListeners();
  }

  @override
  void dispose() { _syncTimer?.cancel(); _ev?.cancel(); _auto?.cancel(); _reveal?.cancel(); super.dispose(); }
}

/// Subscription URL import (port of Subscription.kt). The URL answers plain text: one ajk:// link per line (or base64 of that,
/// or ajk://L1. / ajk://L2. locked links). Request headers: x-hwid, x-pubkey, x-device-os, x-device-os-version, x-device-model, x-app-version.
class Subs {
  static const _maxBytes = 2 * 1024 * 1024;
  static const _autoSec = 3600, _retrySec = 300, _recheckSec = 900;
  static final _lastTry = <String, int>{};

  /// Only https:// (plain http:// is refused: the request carries the device ID).
  static bool validUrl(String u) { final x = u.trim(); return x.toLowerCase().startsWith('https://') && x.length > 10 && !x.contains(' '); }

  /// Same subscription URL, however it was written: spaces, upper / lower case of scheme and host, #fragment, trailing "/", {hwid} filled in.
  static bool sameUrl(AppStore st, String a, String b) => _norm(st, a) == _norm(st, b);
  static String _norm(AppStore st, String u) {
    var x = u.trim().replaceAll(RegExp(r'\{hwid\}', caseSensitive: false), st.deviceUuid);
    final h = x.indexOf('#'); if (h >= 0) x = x.substring(0, h);
    final i = x.indexOf('://');
    if (i > 0) {
      final rest = x.substring(i + 3);
      final sl = rest.indexOf(RegExp(r'[/?]'));
      final host = sl < 0 ? rest : rest.substring(0, sl);
      x = '${x.substring(0, i).toLowerCase()}://${host.toLowerCase()}${sl < 0 ? '' : rest.substring(sl)}';
    }
    return x.replaceAll('/?', '?').replaceAll(RegExp(r'/+$'), '');
  }

  /// Deep link of a panel's AJKVPN "Import" button / QR code: ajk://sub?url=<https URL>&name=<title> (also ajk://install-sub?...). Returns the URL.
  static String? deepLink(String text) {
    final t = text.trim();
    if (!RegExp(r'^ajk://(sub|install-sub)\?', caseSensitive: false).hasMatch(t)) return null;
    var q = t.substring(t.indexOf('?') + 1);
    final h = q.indexOf('#'); if (h >= 0) q = q.substring(0, h);
    for (final kv in q.split('&')) {
      if (!kv.toLowerCase().startsWith('url=')) continue;
      try { final u = Uri.decodeComponent(kv.substring(4)).trim(); return validUrl(u) ? u : null; } catch (_) { return null; }
    }
    return null;
  }
  static String? urlIn(String? text) { final t = (text ?? '').trim(); return t.isNotEmpty && !RegExp(r'\s').hasMatch(t) && validUrl(t) ? t : null; }

  static String fmtDate(int sec) {
    const m = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    final d = DateTime.fromMillisecondsSinceEpoch(sec * 1000);
    return '${d.day} ${m[d.month - 1]} ${d.year}';
  }
  static String expiredText(int exp) => 'Subscription expired${exp > 1 ? ' · ${fmtDate(exp)}' : ''}';
  static String relative(int exp) {
    final diff = exp - DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final days = diff.abs() ~/ 86400;
    if (diff > 0 && days >= 2) return 'in $days days';
    if (diff > 0 && days == 1) return 'tomorrow';
    if (diff <= 0 && days >= 1) return days == 1 ? 'yesterday' : '$days days ago';
    return 'today';
  }
  static bool _locked(String l) { final x = l.toLowerCase(); return x.startsWith('ajk://l1.') || x.startsWith('ajk://l2.'); }

  static String _resolve(AppStore st, String url) => url.trim()
      .replaceAll(RegExp(r'\{hwid\}', caseSensitive: false), Uri.encodeQueryComponent(st.deviceUuid))
      .replaceAll(RegExp(r'\{pubkey\}', caseSensitive: false), st.devicePub);

  static Future<Fetched> _fetch(AppStore st, String url, bool insecure, String pin) async {
    final seen = ['']; 
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 15);
    if (insecure) {
      client.badCertificateCallback = (X509Certificate c, String host, int port) {
        final fp = sha256.convert(c.der).toString();
        if (pin.isNotEmpty && fp != pin) return false;       // pinned on first use: must stay the same
        seen[0] = fp; return true;
      };
    }
    try {
      final req = await client.getUrl(Uri.parse(_resolve(st, url))).timeout(const Duration(seconds: 20));
      req.followRedirects = true;
      req.headers.set('User-Agent', 'AJKVPN/${AppStore.appVersion} (iOS)');
      req.headers.set('Accept', 'text/plain, */*');
      req.headers.set('x-hwid', st.deviceUuid);
      req.headers.set('x-pubkey', st.devicePub);
      req.headers.set('x-device-os', 'iOS');
      req.headers.set('x-device-os-version', st.deviceOsVersion);
      req.headers.set('x-device-model', st.deviceModel);
      req.headers.set('x-app-version', AppStore.appVersion);
      final resp = await req.close().timeout(const Duration(seconds: 20));
      final bytes = <int>[];
      await for (final c in resp) { bytes.addAll(c); if (bytes.length > _maxBytes) throw Exception('Subscription is too large'); }
      final text = utf8.decode(bytes, allowMalformed: true);
      if (resp.statusCode < 200 || resp.statusCode > 299) {
        // the panel may explain itself (device limit, expired ...): first line only (the panel adds a second-language copy below)
        final t = text.trim();
        String? why;
        if (t.isNotEmpty && !t.contains('<')) { why = t.split('\n').map((x) => x.trim()).firstWhere((x) => x.isNotEmpty, orElse: () => ''); if (why.length > 160) why = why.substring(0, 160); if (why.isEmpty) why = null; }
        final hint = resp.statusCode == 403 && why == null ? ' — the panel refused this connection' : '';
        throw Exception(why != null ? 'Server says: $why' : 'HTTP ${resp.statusCode}$hint');
      }
      var exp = 0;
      final ui = resp.headers.value('Subscription-Userinfo');
      if (ui != null) { final m = RegExp(r'expire\s*=\s*(\d+)', caseSensitive: false).firstMatch(ui); if (m != null) exp = int.tryParse(m.group(1)!) ?? 0; }
      var title = (resp.headers.value('Profile-Title') ?? '').trim();
      if (title.toLowerCase().startsWith('base64:')) { try { title = utf8.decode(base64.decode(title.substring(7))); } catch (_) { title = ''; } }
      return Fetched(text, exp, title.length > 40 ? title.substring(0, 40) : title, seen[0]);
    } on HandshakeException {
      throw _SslTrust(insecure && pin.isNotEmpty ? "The server's certificate changed — it may not be your server"
          : 'Certificate not trusted (self-signed server). Turn on “Allow self-signed certificate”.');
    } on TlsException {
      throw _SslTrust('Certificate not trusted (self-signed server). Turn on “Allow self-signed certificate”.');
    } finally { client.close(force: true); }
  }

  static String _msg(Object e) => e is _SslTrust ? e.m : (ErrText.clean(e.toString().replaceFirst('Exception: ', '')) ?? 'Download failed');
  static bool _isExpiredMsg(String? m) => m != null && m.toLowerCase().startsWith('server says') && m.toLowerCase().contains('expired');

  static Future<SubPreview> preview(AppStore st, String url, String name, {bool insecure = false}) async {
    final u = url.trim();
    if (!validUrl(u)) return SubPreview(u, name, insecure, '', 0, 0, 0, 0, false, false, false, error: 'Enter a valid https:// subscription URL (plain http:// is not allowed)');
    final old = st.subs.where((s) => sameUrl(st, s.url, u)).firstOrNull;
    final ins = insecure || (old?.insecure ?? false);
    Fetched f;
    try { f = await _fetch(st, u, ins, old?.pin ?? ''); }
    catch (e) { return SubPreview(u, name, ins, '', 0, 0, 0, 0, false, false, old != null, error: _msg(e), sslTrust: e is _SslTrust && !(ins && (old?.pin.isNotEmpty ?? false))); }
    final links = st.extractLinks(f.body);
    if (links.isEmpty) return SubPreview(u, name, ins, f.title, 0, 0, 0, f.expire, false, false, old != null, error: 'No ajk:// links in this subscription');
    var servers = 0, bad = 0, wrong = 0, notice = 0, maxExp = 0;
    var enc = false;
    for (final l in links) {
      if (_locked(l)) enc = true;
      try {
        final p = await Profile.parseAsync(l);
        if (!st.allowedHere(p)) { bad++; wrong++; continue; }
        if (p.notice) { notice++; if (p.exp > maxExp) maxExp = p.exp; continue; }
        servers++;
        if (p.exp > maxExp) maxExp = p.exp;
      } catch (_) { bad++; }
    }
    final exp = f.expire > 0 ? f.expire : maxExp;
    final expired = (servers == 0 && notice > 0) || (exp > 0 && DateTime.now().millisecondsSinceEpoch ~/ 1000 >= exp);
    if (servers == 0 && notice == 0) {
      return SubPreview(u, name, ins, f.title, 0, bad, wrong, exp, enc, false, old != null,
          error: wrong > 0 ? 'These links are locked to another device HWID' : 'No valid server in this subscription');
    }
    return SubPreview(u, name, ins, f.title, servers, bad, wrong, exp, enc, expired, old != null, fetched: f);
  }

  /// Import like the Android app: no name to type and no confirm. The folder is named by the provider (Profile-Title header of the
  /// subscription URL), else "Subscription". A self-signed https panel is trusted automatically (certificate pinned on first use).
  static Future<SubResult> quickAdd(AppStore st, String url, {bool insecure = false}) async {
    var pv = await preview(st, url, '', insecure: insecure);
    if (pv.error != null && pv.sslTrust && !insecure) pv = await preview(st, url, '', insecure: true);
    if (pv.error != null) return SubResult(0, 0, 0, 0, 0, error: pv.error, sslTrust: pv.sslTrust);
    return commit(st, pv);
  }

  static Future<SubResult> commit(AppStore st, SubPreview pv) async {
    final f = pv.fetched;
    if (f == null) return SubResult(0, 0, 0, 0, 0, error: pv.error ?? 'Nothing to add');
    final old = st.subs.where((s) => sameUrl(st, s.url, pv.url)).firstOrNull;
    if (old != null) { if (pv.insecure) old.insecure = true; return _apply(st, old, f, false); }
    final sub = Subscription(st._newId(), pv.url, pv.name.trim(), insecure: pv.insecure && pv.url.toLowerCase().startsWith('https'));
    return _apply(st, sub, f, true);
  }

  static Future<SubResult> update(AppStore st, Subscription sub) async {
    Fetched f;
    try { f = await _fetch(st, sub.url, sub.insecure, sub.pin); }
    catch (e) {
      final m = _msg(e);
      if (_isExpiredMsg(m)) return markExpired(st, sub);
      return SubResult(0, 0, 0, 0, 0, error: m, sslTrust: e is _SslTrust && !(sub.insecure && sub.pin.isNotEmpty));
    }
    return _apply(st, sub, f, false);
  }

  static String _uniqueGroupName(AppStore st, String base) {
    final b = AppStore.fitGroupName(base.trim().isEmpty ? 'Subscription' : base);
    if (!st.groupExists(b)) return b;
    var n = 1;
    while (st.groupExists(AppStore.fitGroupName('$b ($n)'))) { n++; }
    return AppStore.fitGroupName('$b ($n)');
  }

  static Future<SubResult> _apply(AppStore st, Subscription sub, Fetched f, bool isNew) async {
    if (sub.insecure && sub.pin.isEmpty && f.fp.isNotEmpty) sub.pin = f.fp;          // trust on first use
    if (st.extractLinks(f.body).isEmpty) return SubResult(0, 0, 0, 0, 0, error: 'No ajk:// links in this subscription');
    if (sub.name.trim().isEmpty) { sub.name = f.title.isNotEmpty ? f.title : 'Subscription'; }     // "Subscription" unless the provider names it
    final old = st.servers.where((s) => s.subId == sub.id).toList();
    // a NEW subscription shows on top of the list; an update keeps the place its servers already had
    final at = isNew ? 0 : max(0, st.servers.indexWhere((s) => s.subId == sub.id));
    st.servers.removeWhere((s) => s.subId == sub.id);
    final existing = isNew ? null : (st.group(sub.groupId) ?? st.groups.where((g) => g.name.toLowerCase() == sub.name.toLowerCase() && !st.subs.any((o) => o.id != sub.id && o.groupId == g.id)).firstOrNull);
    final g = existing ?? st.addGroup(_uniqueGroupName(st, sub.name), top: true);      // a new subscription folder is the first one in the bar
    sub.groupId = g.id; sub.name = g.name;
    final r = await st.importText(f.body, subId: sub.id, defaultExp: f.expire, groupId: g.id, useCurrent: false, insertAt: at);
    if (r.added == 0) {                                  // nothing usable: keep what the user had
      st.servers.insertAll(at.clamp(0, st.servers.length), old);        // back where they were
      if (existing == null) st.removeGroup(g.id);
      st.save();
      return SubResult(0, 0, r.invalid, st.wrongDevice, f.expire, error: st.wrongDevice > 0 ? 'These links are locked to another device HWID' : 'No valid server in this subscription');
    }
    if (!st.subs.any((s) => s.id == sub.id)) st.subs.add(sub);
    sub.lastOk = DateTime.now().millisecondsSinceEpoch;
    keepIds(st, old, st.servers.where((s) => s.subId == sub.id).toList());
    final mine = st.servers.where((s) => s.subId == sub.id).toList();
    sub.encrypted = st.extractLinks(f.body).any(_locked);
    sub.expired = mine.isNotEmpty && mine.every((s) => s.profile.notice);
    sub.expire = f.expire > 0 ? f.expire : mine.fold<int>(0, (m, s) => max(m, s.profile.exp));
    final cur = st.find(st.selectedId);
    if (cur == null || cur.profile.notice) st.selectedId = (st.servers.where((s) => !s.profile.notice).firstOrNull ?? st.servers.firstOrNull)?.id;
    st.changed();
    return SubResult(r.added, old.length, r.invalid, st.wrongDevice, sub.expire, expired: sub.expired, encrypted: sub.encrypted);
  }

  /// An update downloads every server anew. One that was in the list before stays the same entry (id, last ping): first by its
  /// settings, then by its name. A new id each time took the "selected" and "connected" marks away and gave them to another server.
  static void keepIds(AppStore st, List<ServerEntry> old, List<ServerEntry> fresh) {
    final left = old.where((s) => !s.profile.notice).toList();
    var open = fresh.where((s) => !s.profile.notice).toList();
    void pass(bool Function(ServerEntry o, ServerEntry n) same) {
      final rest = <ServerEntry>[];
      for (final n in open) {
        final o = left.where((x) => same(x, n)).firstOrNull;
        if (o == null) { rest.add(n); continue; }
        left.remove(o);
        o.profile = n.profile; o.groupId = n.groupId; o.subId = n.subId;
        final at = st.servers.indexOf(n);
        if (at >= 0) st.servers[at] = o;
      }
      open = rest;
    }
    // two servers with the same settings: the name decides
    pass((o, n) => o.profile.name == n.profile.name && AppStore.linkKey(o.profile) == AppStore.linkKey(n.profile));
    pass((o, n) => AppStore.linkKey(o.profile) == AppStore.linkKey(n.profile));
    pass((o, n) => o.profile.name == n.profile.name);
  }

  static Profile _notice(int exp) {
    final name = Uri.encodeComponent(expiredText(exp));
    return Profile.parse('ajk://expired@expired.invalid:80?type=ws&security=none&path=%2Fajk&lock=1&notice=1&exp=${exp > 0 ? exp : 1}#$name');
  }

  /// All servers of [sub] become the single text entry "Subscription expired · date" (the next update brings them back if renewed).
  static SubResult markExpired(AppStore st, Subscription sub) {
    final old = st.servers.where((s) => s.subId == sub.id).toList();
    final exp = sub.expire > 0 ? sub.expire : old.fold<int>(0, (m, s) => max(m, s.profile.exp));
    final gid = st.group(sub.groupId)?.id;
    final at = max(0, st.servers.indexWhere((s) => s.subId == sub.id));
    st.servers.removeWhere((s) => s.subId == sub.id);
    st.add(_notice(exp), groupId: gid, useCurrent: false, at: at).subId = sub.id;
    sub.expire = exp; sub.expired = true;
    final cur = st.find(st.selectedId);
    if (cur == null || cur.profile.notice) st.selectedId = (st.servers.where((s) => !s.profile.notice).firstOrNull ?? st.servers.firstOrNull)?.id;
    st.changed();
    return SubResult(0, old.length, 0, 0, exp, expired: true, encrypted: sub.encrypted);
  }

  /// Every subscription once per hour, plus ended ones, plus "expired" ones that may have been renewed. Returns the number updated.
  static Future<int> autoUpdate(AppStore st) async {
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    var updated = 0;
    for (final sub in List.of(st.subs)) {
      final tried = now - (_lastTry[sub.id] ?? 0);
      final passed = sub.expire > 0 && now >= sub.expire;
      final due = (passed && !sub.expired && tried >= 60) || (sub.expired && tried >= _recheckSec) ||
          (!sub.expired && now - sub.lastOk ~/ 1000 >= _autoSec && tried >= _retrySec);
      if (!due) continue;
      _lastTry[sub.id] = now;
      final was = sub.expired;
      final r = await update(st, sub);
      if (r.error != null) {
        final other = r.error!.toLowerCase().startsWith('server says') && !r.error!.toLowerCase().contains('expired');
        if (!was && passed && !other) { markExpired(st, sub); updated++; }
        continue;
      }
      updated++;
    }
    return updated;
  }

  static void removeSub(AppStore st, Subscription sub) {
    st.servers.removeWhere((s) => s.subId == sub.id);
    st.subs.removeWhere((s) => s.id == sub.id);
    final gid = st.group(sub.groupId)?.id ?? st.groups.where((g) => g.name.toLowerCase() == sub.name.toLowerCase() && !st.servers.any((s) => s.groupId == g.id)).firstOrNull?.id;
    if (gid != null) st.removeGroup(gid);
    if (st.find(st.selectedId) == null) st.selectedId = st.servers.firstOrNull?.id;
    st.changed();
  }
}

class _SslTrust implements Exception { final String m; _SslTrust(this.m); @override String toString() => m; }
