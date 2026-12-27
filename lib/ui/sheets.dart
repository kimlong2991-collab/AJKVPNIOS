import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter/services.dart' show rootBundle;
import 'package:url_launcher/url_launcher.dart';
import '../l10n.dart';
import '../profile.dart';
import '../store.dart';
import '../theme.dart';
import '../wallpaper.dart';
import '../holiday_art.dart';
import 'holiday.dart';
import 'flag_text.dart';
import 'ui_scale.dart';
import 'widgets.dart';

// ====================================================================== add / edit server
class EditServerSheet extends StatefulWidget {
  final AppStore st; final ServerEntry? entry; final VoidCallback onDone;
  const EditServerSheet(this.st, this.entry, this.onDone, {super.key});
  @override
  State<EditServerSheet> createState() => _EditServerState();
}

class _EditServerState extends State<EditServerSheet> {
  static const types = [Profile.wsT, Profile.xhttpT, Profile.dnsT, Profile.dns2T, Profile.socks5T, Profile.grpcT, Profile.upgradeT, Profile.vayT, Profile.v2T, Profile.udpT];
  static const families = [[0, 1, 5, 6], [2, 3, 7], [4], [8], [9]];
  static const netLabels = [['WS', 'XHTTP', 'gRPC', 'HTTPUPGRADE'], ['DNS', 'DNS2', 'VDNS']];
  static const v2Protos = ['vless', 'vmess'], v2Nets = ['tcp', 'ws', 'grpc', 'httpupgrade', 'xhttp'];
  int proto = 0, v2net = 0;
  final pubkey = TextEditingController(), ports = TextEditingController(), obfs = TextEditingController(), verify = TextEditingController();
  int get family => families.indexWhere((f) => f.contains(type));
  final name = TextEditingController(), address = TextEditingController(), port = TextEditingController(), secret = TextEditingController(),
      path = TextEditingController(), host = TextEditingController(), sni = TextEditingController(), resolver = TextEditingController(),
      proxy = TextEditingController(), payload = TextEditingController();
  int type = 0, sec = 0, dnsRec = 0;
  bool insecure = false, proxyOn = false, customDns = false;
  bool _autoProxy = true, _autoPayload = true, _autoHost = true, _autoSni = true;

  /// TLS + ws / xhttp / grpc / httpupgrade: a domain typed in Host or SNI is copied to the other empty (or auto-filled) field.
  bool get _hostSniActive => sec == 1 && !isDnsLike && !isSocks && !isUdp && (type != 8 || v2net != 0);
  void _hostEdited(String v) {
    _autoHost = false;
    if (_hostSniActive && Profile.isDomain(v) && (sni.text.trim().isEmpty || _autoSni)) { sni.text = v.trim(); _autoSni = true; }
  }
  void _sniEdited(String v) {
    _autoSni = false;
    if (_hostSniActive && Profile.isDomain(v) && (host.text.trim().isEmpty || _autoHost)) { host.text = v.trim(); _autoHost = true; }
  }
  void _fillHostSni() {
    if (!_hostSniActive) return;
    if (host.text.trim().isEmpty && Profile.isDomain(sni.text)) { host.text = sni.text.trim(); _autoHost = true; }
    else if (sni.text.trim().isEmpty && Profile.isDomain(host.text)) { sni.text = host.text.trim(); _autoSni = true; }
  }
  void _initHostSniAuto() { _autoHost = host.text.trim().isEmpty || host.text.trim() == sni.text.trim(); _autoSni = sni.text.trim().isEmpty || sni.text.trim() == host.text.trim(); }
  String? err;

  bool get isDnsLike => type == 2 || type == 3 || type == 7;
  bool get isSocks => type == 4;
  /// UDP: address, port range, secret and the inbound's password; always encrypted, so no TLS.
  bool get isUdp => type == 9;

  @override
  void initState() {
    super.initState();
    final e = widget.entry;
    if (e != null) {
      final p = e.profile;
      name.text = p.name; address.text = p.address; port.text = '${p.port}'; secret.text = p.secret; path.text = p.path; host.text = p.host;
      ports.text = p.isUdp ? (p.ports.isEmpty ? '${p.port}' : p.ports) : ''; obfs.text = p.obfs; verify.text = p.verify;
      pubkey.text = p.pubkey; proto = v2Protos.indexOf(p.proto).clamp(0, 1); v2net = v2Nets.indexOf(p.net).clamp(0, 4);
      sni.text = p.sni; resolver.text = p.resolver; type = types.indexOf(p.type).clamp(0, 9); sec = p.isTls ? 1 : 0;
      dnsRec = p.dnsType == 'dnskey' ? 1 : p.dnsType == 'null' ? 2 : 0; insecure = p.insecure; customDns = p.resolver.isNotEmpty;
      proxyOn = p.hasProxy; proxy.text = p.proxy; payload.text = p.payload;
      _autoProxy = !p.hasProxy || p.proxy == Profile.autoProxy(p.address);
      _autoPayload = !p.hasProxy || p.payload == Profile.autoPayload(p.address);
      _initHostSniAuto();
    } else { path.text = '/ajk'; port.text = '80'; }
  }

  void _typeChanged(int i) => setState(() {
        type = i;
        if (isDnsLike || isSocks || isUdp) { sec = 0; proxyOn = false; }
        if (isUdp && ports.text.trim().isEmpty) ports.text = '1-65535';
        if (isDnsLike && (port.text == '80' || port.text == '443')) port.text = '53';
        if (isSocks && (port.text == '80' || port.text == '443' || port.text == '53')) port.text = '1080';
        if (!isDnsLike && !isSocks && port.text == '53') port.text = sec == 1 ? '443' : '80';
      });

  void _syncAuto() {
    if (!proxyOn) return;
    if (_autoProxy) proxy.text = Profile.autoProxy(address.text);
    if (_autoPayload) payload.text = Profile.autoPayload(address.text);
  }

  Profile? _build() {
    final p = Profile();
    p.name = name.text.trim(); p.address = address.text.trim(); p.port = int.tryParse(port.text.trim()) ?? 0;
    p.secret = secret.text; p.type = types[type]; p.security = (isDnsLike || isSocks || isUdp) ? 'none' : (sec == 1 ? 'tls' : 'none');
    p.path = path.text.trim().isEmpty ? '/ajk' : path.text.trim(); p.host = host.text.trim(); p.sni = sni.text.trim();
    p.proto = v2Protos[proto]; p.net = v2Nets[v2net]; p.pubkey = type == 7 ? pubkey.text.trim() : '';
    p.dnsType = dnsRec == 1 ? 'dnskey' : dnsRec == 2 ? 'null' : 'txt'; p.resolver = ((type == 2 || type == 7) && customDns) ? resolver.text.trim() : '';
    if (isUdp) { p.ports = ports.text.trim().isEmpty ? '1-65535' : ports.text.trim(); p.obfs = obfs.text.trim(); p.verify = verify.text.trim(); p.path = '/ajk'; p.host = ''; p.sni = ''; p.port = 1; }
    p.insecure = p.isTls && insecure;
    if (proxyOn && p.proxyAllowed) { p.proxy = proxy.text.trim(); p.payload = payload.text; }
    final old = widget.entry?.profile;
    if (old != null) { p.hostcdn = old.hostcdn; p.exp = old.exp; p.bind = old.bind; p.lock = old.lock; }
    p.autoFillHostSni();
    if (!isUdp && host.text.trim() != p.host) host.text = p.host;
    if (!isUdp && sni.text.trim() != p.sni) sni.text = p.sni;
    try { p.validate(); setState(() => err = null); return p; }
    catch (e) { setState(() => err = e is FormatException ? e.message : '$e'); return null; }
  }

  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    final isWs = type == 0, tls = sec == 1 && !isDnsLike && !isSocks && !isUdp;
    final hostLabel = type == 2 ? 'Host (delegated zone, e.g. t.example.com)' : type == 3 ? 'Tag (3-16 lowercase letters/digits)' : 'Host header (CDN / fronting)';
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      sheetTitle(c, widget.entry == null ? 'Add server' : 'Edit server'),
      Field('Name', name, hint: 'AJK'),
      Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Expanded(flex: 10, child: Field(isDnsLike ? 'Server IP / resolver' : 'Address', address, hint: 'example.com', type: TextInputType.url, onChanged: (_) => setState(_syncAuto))),
        const SizedBox(width: 10),
        Expanded(flex: 6, child: isUdp ? Field('UDP ports', ports, hint: '1-65535') : Field('Port', port, hint: '443', type: TextInputType.number)),
      ]),
      Field(isSocks ? 'Username:password (empty = no login)' : 'Secret', secret),
      if (isUdp) Field('Obfuscation password', obfs, hint: 'from your server'),
      if (isUdp) Field('Name to verify (name-cert-verify)', verify, hint: 'empty = not checked'),
      Row(crossAxisAlignment: CrossAxisAlignment.start, children: [                       // Network is the widest ("HTTPUPGRADE")
        Expanded(flex: 100, child: Padding(padding: const EdgeInsets.only(top: 10), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Padding(padding: const EdgeInsets.only(bottom: 4), child: Text(L.t('Transport'), style: TextStyle(color: p.mut, fontSize: 12))),
          SelectField(items: const ['AJK', 'DNS', 'SOCKS5', 'V2RAY', 'UDP'], sel: family, onChanged: (i) => _typeChanged(families[i][0])),
        ]))),
        if (family < 2) ...[const SizedBox(width: 10), Expanded(flex: 135, child: Padding(padding: const EdgeInsets.only(top: 10), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Padding(padding: const EdgeInsets.only(bottom: 4), child: Text(L.t('Network'), style: TextStyle(color: p.mut, fontSize: 12))),
          SelectField(items: netLabels[family], sel: families[family].indexOf(type), onChanged: (i) => _typeChanged(families[family][i])),
        ])))],
        if (!isDnsLike && !isSocks && !isUdp) ...[const SizedBox(width: 10), Expanded(flex: 100, child: Padding(padding: const EdgeInsets.only(top: 10), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Padding(padding: const EdgeInsets.only(bottom: 4), child: Text(L.t('Security'), style: TextStyle(color: p.mut, fontSize: 12))),
          SelectField(items: const ['None', 'TLS'], sel: sec, onChanged: (i) => setState(() {
            sec = i; if (i == 1) { proxyOn = false; if (port.text == '80') port.text = '443'; _fillHostSni(); } else if (port.text == '443') { port.text = '80'; }
          })),
        ])))],
      ]),
      if (type == 8) Padding(padding: const EdgeInsets.only(top: 10), child: Row(children: [
        Expanded(child: SelectField(items: const ['VLESS', 'VMESS'], sel: proto, onChanged: (i) => setState(() => proto = i))),
        const SizedBox(width: 10),
        Expanded(child: SelectField(items: const ['TCP', 'WS', 'gRPC', 'HTTPUPGRADE', 'XHTTP'], sel: v2net, onChanged: (i) => setState(() => v2net = i))),
      ])),
      if (type == 7) Field('Server public key', pubkey, hint: '64 hex characters'),
      if (isDnsLike) Padding(padding: const EdgeInsets.only(top: 10), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Padding(padding: const EdgeInsets.only(bottom: 4), child: Text(L.t('DNS record'), style: TextStyle(color: p.mut, fontSize: 12))),
        SelectField(items: const ['TXT', 'DNSKEY', 'NULL'], sel: dnsRec, onChanged: (i) => setState(() => dnsRec = i)),
      ])),
      if (type == 2 || type == 7) Padding(padding: const EdgeInsets.only(top: 4), child: Row(crossAxisAlignment: CrossAxisAlignment.end, children: [
        Expanded(child: Field('Custom DNS resolver (host:port)', resolver, hint: '8.8.8.8:53')),
        Padding(padding: const EdgeInsets.only(left: 12, bottom: 6), child: AjkSwitch(value: customDns, onChanged: (v) => setState(() => customDns = v))),
      ])),
      if (!isDnsLike && !isSocks && !isUdp) Field('Path', path, hint: '/ajk'),
      if (!isSocks && !isUdp) Field(hostLabel, host, hint: isDnsLike ? '' : 'CDN / fronting', onChanged: _hostEdited),
      if (tls) Field('TLS server name (SNI)', sni, hint: 'TLS server name', onChanged: _sniEdited),
      if (isWs && sec == 0) RowCard(margin: const EdgeInsets.only(top: 14), child: Row(children: [
        Expanded(child: Text(L.t('Proxy'), style: TextStyle(color: p.tx, fontSize: 14))),
        AjkSwitch(value: proxyOn, onChanged: (v) => setState(() {
          proxyOn = v;
          // like Android: empty values become the automatic ones; a custom proxy / payload is kept
          if (v) { if (proxy.text.trim().isEmpty) _autoProxy = true; if (payload.text.trim().isEmpty) _autoPayload = true; _syncAuto(); }
        })),
      ])),
      // like Android: only the switch. Proxy host and payload are filled from the server address (a custom value saved
      // before - from a link or an older version - is kept as it is)
      if (tls) RowCard(margin: const EdgeInsets.only(top: 14), child: Row(children: [
        Expanded(child: Text(L.t('Allow self-signed certificate'), style: TextStyle(color: p.tx, fontSize: 14))),
        AjkSwitch(value: insecure, onChanged: (v) => setState(() => insecure = v)),
      ])),
      if (err != null) Padding(padding: const EdgeInsets.only(top: 12), child: Text(L.msg(err!), style: const TextStyle(color: Palette.bad, fontSize: 13))),
      const SizedBox(height: 18),
      if (widget.entry != null) ...[Row(children: [
        Expanded(child: GradButton('Copy link', () {
          final x = _build(); if (x == null) return;
          Clipboard.setData(ClipboardData(text: x.toLink(true))); Toaster.show(c, 'Copied to clipboard');
        }, ghost: true)),
      ]),
      const SizedBox(height: 10)],
      Row(children: [
        Expanded(child: GradButton('Cancel', () => Navigator.pop(c), ghost: true)),
        const SizedBox(width: 10),
        Expanded(child: GradButton('Save', () {
          final x = _build(); if (x == null) return;
          final st = widget.st;
          if (widget.entry == null) { st.add(x..name = st.uniqueName(x.name), select: false); }
          else { widget.entry!.profile = x; st.save(); }
          st.changed(); Navigator.pop(c); widget.onDone();
        })),
      ]),
    ]);
  }
}

// ====================================================================== settings
class SettingsSheet extends StatefulWidget {
  final AppStore st; final VoidCallback onSaved;
  const SettingsSheet(this.st, this.onSaved, {super.key});
  @override
  State<SettingsSheet> createState() => _SettingsState();
}

/// Congestion control: 0 server default, 1 BBR, 2 CUBIC, 3 BBR v2, 4 BBR v3 (shown in this order).
const _ccOrder = [0, 1, 3, 4, 2];
const _ccOpts = [
  ('Default', "Server's own setting"),
  ('BBR', 'Best on lossy / mobile links'),
  ('BBR v2', 'Stability and congestion handling'),
  ('BBR v3', 'High speed, lower latency'),
  ('CUBIC', 'Classic, steady on clean links'),
];

class _SettingsState extends State<SettingsSheet> {
  late bool dnsOn, cache, all, local, apns, warp, smart; late int cc;
  late final d1 = TextEditingController(text: widget.st.dns1), d2 = TextEditingController(text: widget.st.dns2);
  @override
  void initState() { super.initState(); final s = widget.st; dnsOn = s.dnsOn; cache = s.dnsCache; all = s.includeAll; local = s.includeLocal; apns = s.includeApns; cc = s.congestion; warp = s.warp; smart = s.smartConnect;
  }

  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      sheetTitle(c, 'Settings'),
      ToggleRow('Smart connect', smart ? 'On · connects to the fastest working server, changes it when it stops' : 'Off · connects to the server you select', smart, (v) => setState(() => smart = v)),
      ToggleRow('DNS', dnsOn ? 'Custom DNS servers are used' : 'Off · system DNS', dnsOn, (v) => setState(() => dnsOn = v)),
      if (dnsOn) ...[
        Padding(padding: const EdgeInsets.only(top: 10), child: Text(L.t('Custom DNS server'), style: TextStyle(color: p.mut, fontSize: 12))),
        Row(children: [Expanded(child: Field('', d1, hint: 'DNS 1', type: TextInputType.number)), const SizedBox(width: 8), Expanded(child: Field('', d2, hint: 'DNS 2', type: TextInputType.number))]),
      ],
      // one row + compact themed picker (same as Android). Shown order -> value sent to the server.
      ChoiceRow(title: 'Congestion control', options: _ccOpts, sel: _ccOrder.contains(cc) ? _ccOrder.indexOf(cc) : 1,
          margin: const EdgeInsets.only(top: 18), onChanged: (i) => setState(() => cc = _ccOrder[i])),
      Padding(padding: const EdgeInsets.only(top: 6, left: 4), child: Text(L.t('BBR v2 / v3 need a server kernel that has them; otherwise the server uses BBR.'), style: TextStyle(color: p.mut, fontSize: 11))),
      ToggleRow('DNS cache', 'Instant repeat lookups, lower ping', cache, (v) => setState(() => cache = v)),
      // Tunnel settings like V2Box Pro (used from the next connect)
      ToggleRow('Include All Networks',
          !AppStore.canIncludeAll ? 'Needs iOS 16.4 or newer' : all ? 'All traffic goes through the VPN' : 'Off · some system traffic skips the VPN',
          all && AppStore.canIncludeAll, (v) => setState(() => all = v), enabled: AppStore.canIncludeAll),
      ToggleRow('Include Local Networks',
          !AppStore.canIncludeLocal ? 'Needs iOS 14.2 or newer' : local ? 'Wi-Fi devices go through the VPN too' : 'Off · printers, TVs, AirPlay stay reachable',
          local && AppStore.canIncludeLocal, (v) => setState(() => local = v), enabled: AppStore.canIncludeLocal),
      ToggleRow('Include APNs', apns ? 'App notifications come through the VPN' : 'Off · notifications use your own network', apns, (v) => setState(() => apns = v)),
      // phone -> your server -> Cloudflare WARP (used from the next connect)
      ToggleRow('Cloudflare WARP', warp ? "On · websites see a Cloudflare IP, higher ping. Cloudflare's terms apply" : "Off · websites see your server's IP", warp, (v) => setState(() => warp = v)),
      RowCard(onTap: () => showSheet(c, (_) => const QuickButtonSheet()),
          child: Row(children: [Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(L.t('Control Center button'), style: TextStyle(color: p.tx, fontSize: 15, fontWeight: FontWeight.bold)),
            Text(L.t('Connect and disconnect without opening the app'), style: TextStyle(color: p.mut, fontSize: 12)),
          ])), Icon(Icons.chevron_right, size: 20, color: p.mut)])),
      RowCard(onTap: () { Clipboard.setData(ClipboardData(text: widget.st.deviceUuid)); Toaster.show(c, 'HWID copied'); },
          child: Row(children: [Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(L.t('Device ID (HWID)'), style: TextStyle(color: p.tx, fontSize: 15, fontWeight: FontWeight.bold)),
            FitText(widget.st.deviceUuid, style: TextStyle(color: p.mut, fontSize: 12.5)),
          ])), Icon(Icons.copy, size: 18, color: p.mut)])),
      const SizedBox(height: 18),
      Row(children: [
        Expanded(child: GradButton('Cancel', () => Navigator.pop(c), ghost: true)), const SizedBox(width: 10),
        Expanded(child: GradButton('Save', () {
          final s = widget.st;
          s.dnsOn = dnsOn; s.dns1 = d1.text.trim(); s.dns2 = d2.text.trim(); s.dnsCache = cache; s.includeAll = all && AppStore.canIncludeAll; s.includeLocal = local && AppStore.canIncludeLocal; s.includeApns = apns; s.congestion = cc; s.warp = warp; s.smartConnect = smart;
          s.mux = false; s.quic = false;
          s.changed(); Navigator.pop(c); widget.onSaved();
        })),
      ]),
    ]);
  }
}

// ====================================================================== theme
class ThemeSheet extends StatefulWidget {
  final AppStore st; final ValueChanged<String> onPick;
  const ThemeSheet(this.st, this.onPick, {super.key});
  @override
  State<ThemeSheet> createState() => _ThemeSheetState();
}

class _ThemeSheetState extends State<ThemeSheet> {
  bool busy = false;
  AppStore get st => widget.st;

  Future<void> _choose() async {
    if (busy) return;
    setState(() => busy = true);
    bool ok = false;
    try { ok = await Wallpaper.pick(); } catch (_) {}
    if (!ok) { if (mounted) setState(() => busy = false); return; }
    // the Smart theme takes the picture's colours and is shown at once
    final smart = await Wallpaper.smartPalette(Wallpaper.bytes!);
    smartTheme = smart;
    st.smartSaved = smart == null ? '' : Wallpaper.encode(smart);
    st.changed();
    if (!mounted) return;
    setState(() => busy = false);
    if (smart != null) widget.onPick(smartId);
    Toaster.show(context, 'Wallpaper set · Smart theme from its colours');
  }

  Future<void> _remove() async {
    await Wallpaper.clear();
    final wasSmart = st.themeId == smartId;
    smartTheme = null;
    st.smartSaved = '';
    st.changed();
    if (wasSmart) widget.onPick(defaultThemeId);
    if (mounted) setState(() {});
  }

  Widget _head(Palette p, String t) => Text(L.t(t), style: TextStyle(color: p.tx, fontSize: 15.5, fontWeight: FontWeight.bold));

  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    final wall = Wallpaper.bytes;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      sheetTitle(c, 'Theme'),
      const SizedBox(height: 8),
      // ---- special and holiday themes: 2 per row, with a picture of their scene
      _head(p, 'Special themes'),
      const SizedBox(height: 10),
      GridView.count(crossAxisCount: 2, shrinkWrap: true, physics: const NeverScrollableScrollPhysics(), mainAxisSpacing: 10, crossAxisSpacing: 10, childAspectRatio: 1.2, children: [
        for (final t in holidayThemes) GestureDetector(onTap: () { widget.onPick(t.id); Navigator.pop(c); }, child: Column(children: [
          Expanded(child: AnimatedContainer(duration: const Duration(milliseconds: 200), padding: const EdgeInsets.all(3),
            decoration: BoxDecoration(borderRadius: BorderRadius.circular(18),
                border: Border.all(color: st.themeId == t.id ? p.a : p.mut.withOpacity(.2), width: st.themeId == t.id ? 2.5 : 1)),
            child: ClipRRect(borderRadius: BorderRadius.circular(14), child: HolidayThumb(holidayOf(t.id)!)))),
          const SizedBox(height: 6),
          FitText(L.theme(t.name), style: TextStyle(color: p.tx, fontSize: 12.5, fontWeight: FontWeight.w600)),
        ])),
      ]),
      const SizedBox(height: 10),
      ToggleRow('Moving effects', 'Snow, fireworks, lanterns and flowers. Turn off to save battery.', st.holidayFx,
          (v) { setState(() => st.holidayFx = v); st.changed(); }),
      const SizedBox(height: 12),
      _head(p, 'Colours'),
      const SizedBox(height: 10),
      GridView.count(crossAxisCount: 3, shrinkWrap: true, physics: const NeverScrollableScrollPhysics(), mainAxisSpacing: 10, crossAxisSpacing: 10, childAspectRatio: 1.05, children: [
        for (final t in colourThemes) GestureDetector(onTap: () { widget.onPick(t.id); Navigator.pop(c); }, child: AnimatedContainer(
          duration: const Duration(milliseconds: 200), padding: const EdgeInsets.all(8),
          decoration: BoxDecoration(color: t.bg, borderRadius: BorderRadius.circular(16),
              border: Border.all(color: st.themeId == t.id ? t.a : p.mut.withOpacity(.2), width: st.themeId == t.id ? 2.5 : 1)),
          child: Column(children: [
            Expanded(child: Container(decoration: BoxDecoration(color: t.card, borderRadius: BorderRadius.circular(10)), padding: const EdgeInsets.all(6),
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Container(height: 8, width: 36, decoration: BoxDecoration(borderRadius: BorderRadius.circular(4), gradient: t.grad)),
                const SizedBox(height: 5), Container(height: 5, color: t.card2), const SizedBox(height: 4), Container(height: 5, width: 28, color: t.card2),
              ]))),
            const SizedBox(height: 6),
            FitText(L.theme(t.name), style: TextStyle(color: t.tx, fontSize: 12, fontWeight: FontWeight.w600)),
          ]))),
      ]),
      // ---- wallpaper: own picture behind the app, Smart theme from its colours
      const SizedBox(height: 18),
      _head(p, 'Wallpaper'),
      const SizedBox(height: 4),
      Text(L.t('Your own picture behind the app. The Smart theme takes its colours.'), style: TextStyle(color: p.mut, fontSize: 12)),
      const SizedBox(height: 10),
      Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        ClipRRect(borderRadius: BorderRadius.circular(12), child: Container(width: 64, height: 110, color: p.card2,
            child: wall != null
                ? Image.memory(wall, fit: BoxFit.cover, gaplessPlayback: true)
                : Center(child: Text(L.t('No wallpaper'), textAlign: TextAlign.center, style: TextStyle(color: p.mut, fontSize: 10.5))))),
        const SizedBox(width: 12),
        Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          busy ? const Center(child: Padding(padding: EdgeInsets.all(10), child: SizedBox(width: 22, height: 22, child: CircularProgressIndicator(strokeWidth: 2.5))))
               : GradButton('Choose image', _choose),
          if (wall != null) ...[
            const SizedBox(height: 8),
            GradButton('Remove', _remove, ghost: true),
            const SizedBox(height: 6),
            Row(children: [
              Text(L.t('Dim'), style: TextStyle(color: p.mut, fontSize: 12.5)),
              Expanded(child: Slider(value: Wallpaper.dim, min: 0, max: 0.8, activeColor: p.a,
                  onChanged: (v) => setState(() => Wallpaper.setDim(v)),
                  onChangeEnd: (v) { st.wallDim = Wallpaper.dim; st.changed(); })),
              SizedBox(width: 34, child: Text('${(Wallpaper.dim * 100).round()}%', style: TextStyle(color: p.mut, fontSize: 12))),
            ]),
          ],
        ])),
      ]),
    ]);
  }
}

// ====================================================================== about
class AboutSheet extends StatelessWidget {
  final String telegram, website;
  const AboutSheet({super.key, this.telegram = '', this.website = ''});
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    Widget card(Gradient? g, IconData ic, String t, String sub, String url) => GestureDetector(
      onTap: () { if (url.isNotEmpty) { launchUrl(Uri.parse(url), mode: LaunchMode.externalApplication); } else { Toaster.show(c, 'Link is not set'); } },
      child: Container(margin: const EdgeInsets.only(bottom: 10), padding: const EdgeInsets.all(14),
        decoration: BoxDecoration(gradient: g, color: g == null ? p.card2 : null, borderRadius: BorderRadius.circular(18)),
        child: Row(children: [
          Container(width: 48, height: 48, decoration: BoxDecoration(shape: g != null ? BoxShape.circle : BoxShape.rectangle, borderRadius: g != null ? null : BorderRadius.circular(14),
              color: g != null ? Colors.white24 : null, gradient: g == null ? p.grad : null), child: Icon(ic, color: g != null ? Colors.white : p.onGrad)),
          const SizedBox(width: 14),
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(L.t(t), style: TextStyle(color: g != null ? Colors.white : p.tx, fontSize: 15.5, fontWeight: FontWeight.bold)),
            Text(L.t(sub), maxLines: 1, overflow: TextOverflow.ellipsis, style: TextStyle(color: g != null ? Colors.white70 : p.mut, fontSize: 12)),
          ])),
          Text('›', style: TextStyle(color: g != null ? Colors.white : p.mut, fontSize: 26)),
        ])));
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      sheetTitle(c, 'About'),
      Text('AJKVPN · v${AppStore.appVersion}', style: TextStyle(color: p.mut, fontSize: 13)),
      const SizedBox(height: 14),
      card(const LinearGradient(colors: [Color(0xFF2AABEE), Color(0xFF1E88D6)]), Icons.send, 'Join us on Telegram channel', telegram.isEmpty ? 'News, updates and support' : telegram.replaceFirst('https://', ''), telegram),
      card(null, Icons.public, 'Website', website.isEmpty ? 'Not set' : website.replaceFirst('https://', ''), website),
      GestureDetector(onTap: () { Navigator.pop(c); showSheet(c, (_) => const _DocsSheet()); },
          child: RowCard(child: Row(children: [Icon(Icons.description_outlined, color: p.a), const SizedBox(width: 12),
            Expanded(child: Text(L.t('Subscription docs'), style: TextStyle(color: p.tx, fontSize: 15))), Icon(Icons.chevron_right, color: p.mut)]))),
      const SizedBox(height: 10),
      Text('Flag icons: Twemoji © Twitter and contributors (CC-BY 4.0)', style: TextStyle(color: p.mut, fontSize: 10.5)),
    ]);
  }
}

class _DocsSheet extends StatelessWidget {
  const _DocsSheet();
  @override
  Widget build(BuildContext c) => Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
    sheetTitle(c, 'Subscription docs'),
    FutureBuilder<String>(future: rootBundle.loadString('assets/subscription_docs.txt'),
        builder: (_, s) => SelectableText(s.data ?? L.t('Subscription docs are not available.'), style: TextStyle(color: c.pal.mut, fontSize: 12.5, fontFamily: 'Menlo', height: 1.4))),
    const SizedBox(height: 10),
    GradButton('Copy', () async { Clipboard.setData(ClipboardData(text: await rootBundle.loadString('assets/subscription_docs.txt'))); Toaster.show(c, 'Copied'); }, ghost: true),
  ]);
}

// ====================================================================== subscription
class SubscriptionSheet extends StatefulWidget {
  final AppStore st; final String? initialUrl; final void Function(String msg) onDone;
  const SubscriptionSheet(this.st, this.onDone, {super.key, this.initialUrl});
  @override
  State<SubscriptionSheet> createState() => _SubState();
}

class _SubState extends State<SubscriptionSheet> {
  late final url = TextEditingController(text: widget.initialUrl ?? '');
  bool busy = false, insecure = false, ssl = false; String? err;

  @override
  void initState() {
    super.initState();
    // opened with a URL (panel deep link / clipboard): import right away, like Android
    if ((widget.initialUrl ?? '').trim().isNotEmpty) WidgetsBinding.instance.addPostFrameCallback((_) => _go());
  }

  /// No name to type and no confirm (same as Android): the folder gets the provider's name from the subscription URL
  /// (Profile-Title), else "Subscription".
  Future<void> _go() async {
    if (busy) return;
    final u = url.text.trim();
    if (!Subs.validUrl(u)) { setState(() => err = 'Enter a valid https:// subscription URL (plain http:// is not allowed)'); return; }
    setState(() { busy = true; err = null; });
    final r = await Subs.quickAdd(widget.st, u, insecure: insecure);
    if (!mounted) return;
    if (r.error != null) { setState(() { busy = false; err = r.error; ssl = r.sslTrust; if (r.sslTrust) insecure = true; }); return; }
    Navigator.pop(context);
    widget.onDone(r.summary());
  }

  Future<void> _paste() async {
    String t = '';
    try { t = ((await Clipboard.getData(Clipboard.kTextPlain))?.text ?? '').trim(); } catch (_) {}
    if (!mounted) return;
    final dl = Subs.deepLink(t) ?? Subs.urlIn(t);
    if (dl == null) { Toaster.show(context, 'Clipboard has no https:// URL'); return; }
    url.text = dl;
    _go();                                                    // paste = import right away
  }

  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      sheetTitle(c, 'Import subscription URL'),
      Text(L.t('An https:// URL on your own server that returns the links (one per line: ajk://, vless:// or vmess://). The name comes from the subscription. Updates automatically every hour.'), style: TextStyle(color: p.mut, fontSize: 12.5)),
      Field('Subscription URL', url, hint: 'https://example.com/sub.php?token=…&hwid={hwid}', type: TextInputType.url),
      if (ssl || insecure) ToggleRow('Allow self-signed certificate', 'The first certificate is pinned', insecure, (v) => setState(() => insecure = v)),
      if (err != null) Padding(padding: const EdgeInsets.only(top: 12), child: Text(L.msg(err!), style: const TextStyle(color: Palette.bad, fontSize: 13))),
      const SizedBox(height: 18),
      Row(children: [
        Expanded(child: GradButton('Close', () => Navigator.pop(c), ghost: true)), const SizedBox(width: 10),
        Expanded(child: GradButton('Paste', _paste, ghost: true)), const SizedBox(width: 10),
        Expanded(child: busy ? Center(child: CircularProgressIndicator(color: p.a)) : GradButton('Import', _go)),
      ]),
    ]);
  }
}

class GroupNameSheet extends StatefulWidget {
  final String title, initial; final String? exceptId; final AppStore st; final void Function(String) onOk;
  const GroupNameSheet(this.st, this.title, this.initial, this.onOk, {super.key, this.exceptId});
  @override
  State<GroupNameSheet> createState() => _GroupNameState();
}

class _GroupNameState extends State<GroupNameSheet> {
  late final ctl = TextEditingController(text: widget.initial); String? err;
  @override
  Widget build(BuildContext c) => Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        sheetTitle(c, widget.title),
        Field('Group name (max ${AppStore.maxGroupName} characters)', ctl, hint: 'Work', maxLength: AppStore.maxGroupName),
        if (err != null) Padding(padding: const EdgeInsets.only(top: 10), child: Text(L.msg(err!), style: const TextStyle(color: Palette.bad, fontSize: 13))),
        const SizedBox(height: 16),
        Row(children: [
          Expanded(child: GradButton('Cancel', () => Navigator.pop(c), ghost: true)), const SizedBox(width: 10),
          Expanded(child: GradButton('Save', () {
            final n = AppStore.fitGroupName(ctl.text);
            if (n.isEmpty) { setState(() => err = 'Enter a name'); return; }
            if (widget.st.groupExists(n, widget.exceptId)) { setState(() => err = 'A group with this name exists'); return; }
            Navigator.pop(c); widget.onOk(n);
          })),
        ]),
      ]);
}

class AddToGroupSheet extends StatefulWidget {
  final AppStore st; final ServerGroup group; final void Function(int) onMoved;
  const AddToGroupSheet(this.st, this.group, this.onMoved, {super.key});
  @override
  State<AddToGroupSheet> createState() => _AddToGroupState();
}

class _AddToGroupState extends State<AddToGroupSheet> {
  final sel = <String>{};
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    final cand = widget.st.servers.where((s) => s.groupId != widget.group.id && s.subId == null).toList();
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Row(children: [Expanded(child: sheetTitle(c, 'Add servers to ${widget.group.name}')),
        TextButton(onPressed: () => setState(() { if (sel.length == cand.length) { sel.clear(); } else { sel..clear()..addAll(cand.map((e) => e.id)); } }),
            child: Text(L.t('Select all'), style: TextStyle(color: p.a)))]),
      if (cand.isEmpty) Padding(padding: const EdgeInsets.all(14), child: Text(L.t('No servers to add.'), style: TextStyle(color: p.mut))),
      // the list scrolls by itself: Cancel / Move stay on the screen
      ConstrainedBox(constraints: BoxConstraints(maxHeight: MediaQuery.of(c).size.height * .5), child: SingleChildScrollView(child: Column(children: [
        for (final s in cand) CheckboxListTile(value: sel.contains(s.id), activeColor: p.a, contentPadding: EdgeInsets.zero, dense: true,
            title: FlagText(s.profile.name, maxLines: 1, style: TextStyle(color: p.tx, fontSize: 14.5)), onChanged: (v) => setState(() { v == true ? sel.add(s.id) : sel.remove(s.id); })),
      ]))),
      const SizedBox(height: 14),
      Row(children: [
        Expanded(child: GradButton('Cancel', () => Navigator.pop(c), ghost: true)), const SizedBox(width: 10),
        Expanded(child: GradButton('Move ${sel.length}', () { if (sel.isEmpty) return; widget.st.moveToGroup(sel, widget.group.id); Navigator.pop(c); widget.onMoved(sel.length); })),
      ]),
    ]);
  }
}

// ====================================================================== themed popup menu (long press)
Future<String?> showThemedMenu(BuildContext c, Offset at, List<(String, IconData, String, bool)> items) {
  final p = c.pal;
  final size = MediaQuery.of(c).size;
  at = UiScale.local(c, at);
  return showMenu<String>(
    context: c, color: p.card, elevation: 12, shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
    position: RelativeRect.fromLTRB(at.dx, at.dy, size.width - at.dx, size.height - at.dy),
    items: [for (final i in items) PopupMenuItem<String>(value: i.$1, child: Row(children: [
      Icon(i.$2, size: 19, color: i.$4 ? Palette.bad : p.a), const SizedBox(width: 12),
      if (i.$1.startsWith('g:')) FlagText(i.$3, style: TextStyle(color: p.tx, fontSize: 14.5))
      else Text(L.t(i.$3), style: TextStyle(color: i.$4 ? Palette.bad : p.tx, fontSize: 14.5)),
    ]))],
  );
}

/// Manual paste: used when iOS blocks / hides the clipboard ("Allow Paste" denied, link copied as a URL object, ...).
class PasteImportSheet extends StatefulWidget {
  final void Function(String) onImport;
  const PasteImportSheet(this.onImport, {super.key});
  @override
  State<PasteImportSheet> createState() => _PasteImportState();
}

class _PasteImportState extends State<PasteImportSheet> {
  final ctl = TextEditingController();
  @override
  Widget build(BuildContext c) => Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        sheetTitle(c, 'Paste link'),
        Text(L.t('Long-press the box and choose Paste. Accepts ajk:// links (one per line) or a subscription URL.'), style: TextStyle(color: c.pal.mut, fontSize: 12.5)),
        Field('Link', ctl, hint: 'ajk://...', lines: 6),
        const SizedBox(height: 16),
        Row(children: [
          Expanded(child: GradButton('Cancel', () => Navigator.pop(c), ghost: true)), const SizedBox(width: 10),
          Expanded(child: GradButton('Import', () { final t = ctl.text; Navigator.pop(c); widget.onImport(t); })),
        ]),
      ]);
}

// ====================================================================== Control Center button, widget, Shortcuts: how to add them
class QuickButtonSheet extends StatelessWidget {
  const QuickButtonSheet({super.key});

  @override
  Widget build(BuildContext c) {
    final p = c.pal, v = AppStore.iosVersion;
    Widget block(String title, String steps, IconData icon) => RowCard(child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Icon(icon, size: 22, color: p.a), const SizedBox(width: 12),
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(L.t(title), style: TextStyle(color: p.tx, fontSize: 15, fontWeight: FontWeight.bold)),
            const SizedBox(height: 3),
            Text(L.t(steps), style: TextStyle(color: p.mut, fontSize: 12.5, height: 1.45)),
          ])),
        ]));
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      sheetTitle(c, 'Control Center button'),
      if (v == 0 || v >= 1800) block('Control Center', 'Open Control Center, hold an empty place, Add a Control, search AJKVPN.', Icons.toggle_on_outlined),
      if (v == 0 || v >= 1700) block('Home Screen widget', 'Hold an empty place on the Home Screen, Edit, Add Widget, search AJKVPN.', Icons.widgets_outlined),
      if (v == 0 || v >= 1600) block('Shortcuts and Back Tap', 'In the Shortcuts app add the action "Turn AJKVPN on or off". Back Tap: Settings, Accessibility, Touch.', Icons.touch_app_outlined),
      if (v > 0 && v < 1600) block('Needs a newer iOS', 'Shortcuts need iOS 16, the widget iOS 17, the Control Center button iOS 18.', Icons.info_outline),
      Padding(padding: const EdgeInsets.only(top: 10, left: 4),
          child: Text(L.t('Connect once in the app first. The button uses the server chosen in the app.'), style: TextStyle(color: p.mut, fontSize: 11.5))),
      const SizedBox(height: 16),
      GradButton('OK', () => Navigator.pop(c)),
    ]);
  }
}
