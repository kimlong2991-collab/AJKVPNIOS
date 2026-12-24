import 'dart:async';
import 'dart:math' as math;
import 'dart:ui' as ui;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../err_text.dart';
import '../l10n.dart';
import '../profile.dart';
import '../qr.dart';
import '../store.dart';
import '../theme.dart';
import '../wallpaper.dart';
import 'holiday.dart';
import 'night.dart';
import 'flag_text.dart';
import 'fx.dart';
import 'lang_sheet.dart';
import 'share_sheet.dart';
import 'sheets.dart';
import 'ui_scale.dart';
import 'widgets.dart';

class HomePage extends StatefulWidget {
  final AppStore st; final ValueChanged<String> pickTheme;
  const HomePage(this.st, this.pickTheme, {super.key});
  @override
  State<HomePage> createState() => _HomeState();
}

class _HomeState extends State<HomePage> with WidgetsBindingObserver, TickerProviderStateMixin {
  AppStore get st => widget.st;
  final scaffold = GlobalKey<ScaffoldState>();
  late final AnimationController pulse = AnimationController(vsync: this, duration: const Duration(milliseconds: 1000));
  late final AnimationController drawerAc = AnimationController(vsync: this, duration: const Duration(milliseconds: 400));
  late final AnimationController pop = AnimationController(vsync: this, duration: const Duration(milliseconds: 300), value: 1);
  late final AnimationController shake = AnimationController(vsync: this, duration: const Duration(milliseconds: 380));
  late final AnimationController wave = AnimationController(vsync: this, duration: const Duration(milliseconds: 620));
  int _waveCenter = -1;
  bool _drawerOpen = false;
  String? clip;                  // text in the clipboard that can be imported
  String _listKey = '';
  VpnStatus? _last;
  Timer? _tick;
  final scrollCtl = ScrollController(), chipsCtl = ScrollController();
  final hub = ScrollFxHub();
  List<_Row> _cur = [];

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    st.addListener(_onStore);
    _tick = Timer.periodic(const Duration(seconds: 1), (_) { if (st.status == VpnStatus.connected && mounted) setState(() {}); });
    WidgetsBinding.instance.addPostFrameCallback((_) { _checkClipboard(); _initialLink(); _last ??= st.status; _animateState(st.status, false); });
  }

  @override
  void dispose() { WidgetsBinding.instance.removeObserver(this); st.removeListener(_onStore); _tick?.cancel(); pulse.dispose(); drawerAc.dispose(); pop.dispose(); shake.dispose(); wave.dispose(); scrollCtl.dispose(); chipsCtl.dispose(); super.dispose(); }

  @override
  void didChangeAppLifecycleState(AppLifecycleState s) { if (s == AppLifecycleState.resumed) _checkClipboard(); }

  /// ajk:// links opened from outside the app.
  @override
  Future<bool> didPushRouteInformation(RouteInformation info) async { _openedLink(info.uri.toString()); return true; }
  void _initialLink() { final r = WidgetsBinding.instance.platformDispatcher.defaultRouteName; if (r.toLowerCase().startsWith('ajk:')) _openedLink(r); }
  Future<void> _openedLink(String l) async {
    final dl = Subs.deepLink(l);                              // ajk://sub?url=<https subscription URL> from a panel's Import button / QR
    if (dl != null) { if (mounted) showSheet(context, (_) => SubscriptionSheet(st, _subDone, initialUrl: dl)); return; }
    final r = await st.importText(l);
    if (!mounted) return;
    if (r.added > 0) { _scrollTop(); }
    toast(r.added > 0 ? 'Server imported' : 'No valid ajk, vless or vmess link found');
  }

  void _scrollTop() { if (scrollCtl.hasClients) scrollCtl.jumpTo(0); }

  /// A subscription was added / updated: show it on top (list and folder bar), test its new servers.
  void _subDone(String m) {
    toast(ErrText.clean(m) ?? m); _scrollTop();
    WidgetsBinding.instance.addPostFrameCallback((_) { if (chipsCtl.hasClients) chipsCtl.animateTo(0, duration: const Duration(milliseconds: 300), curve: Curves.easeOut); });
    for (final e in List.of(st.servers)) { if (e.subId != null && e.pingMs == ServerEntry.pingNone) st.ping(e); }
  }

  /// Subscription URL of a clipboard text: a panel deep link, or a plain https:// URL when the text holds no server link.
  String? _subUrlOf(String? t) {
    if (t == null) return null;
    return Subs.deepLink(t) ?? (st.extractLinks(t).isEmpty ? Subs.urlIn(t) : null);
  }

  Future<void> _updateSub(Subscription sub) async {
    if (st.updating.contains(sub.id)) return;
    toast('Updating subscription…');
    final r = await st.updateSub(sub);
    if (!mounted) return;
    toast(ErrText.clean(r.error) ?? r.summary());
    if (r.error == null) { for (final e in List.of(st.servers)) { if (e.subId == sub.id && e.pingMs == ServerEntry.pingNone) st.ping(e); } }
  }

  void _onStore() {
    if (!mounted) return;
    if (_last != st.status) {
      final prev = _last; _last = st.status;
      _animateState(st.status, prev != null);
      if (prev != null) {
        if (st.status == VpnStatus.connected && prev == VpnStatus.connecting) toast('Connected');
        else if (st.status == VpnStatus.idle && (prev == VpnStatus.connected || prev == VpnStatus.connecting)) toast('Disconnected');
        else if (st.status == VpnStatus.error) toast(ErrText.clean(st.error) ?? 'Connection failed');
      }
    }
    setState(() {});
  }

  /// Ring behind the power button: alternates like the Android pulse (550 ms connecting, 1000 ms connected).
  void _animateState(VpnStatus s, bool popIt) {
    pulse.stop();
    if (s == VpnStatus.connecting) { pulse.duration = const Duration(milliseconds: 550); pulse.repeat(reverse: true); }
    else if (s == VpnStatus.connected) { pulse.duration = const Duration(milliseconds: 1000); pulse.repeat(reverse: true); }
    else { pulse.animateTo(0, duration: const Duration(milliseconds: 200)); }
    if (popIt) pop.forward(from: 0);
    if (s == VpnStatus.error) shake.forward(from: 0);
  }

  void toast(String m, {String? action, VoidCallback? onAction}) => Toaster.show(context, m, action: action, onAction: onAction);

  // ------------------------------------------------------------------ clipboard
  /// Reads the clipboard without gating on hasStrings(): on iOS it is false for links copied as URL objects
  /// and for some apps (Telegram, Safari), although the text is readable.
  Future<String> _readClip() async {
    try { return AppStore.cleanText((await Clipboard.getData(Clipboard.kTextPlain))?.text ?? ''); } catch (_) { return ''; }
  }

  Future<void> _checkClipboard() async {
    try {
      final t = await _readClip();
      if (t.trim().isEmpty) { if (clip != null && mounted) setState(() => clip = null); return; }
      final sub = _subUrlOf(t);
      final newSub = sub != null && !st.subs.any((x) => Subs.sameUrl(st, x.url, sub));
      final ok = newSub || await st.hasNewLinks(t);
      if (mounted) setState(() => clip = ok ? t : null);
    } catch (_) {}
  }

  Future<void> importFromClipboard() async {
    final t = await _readClip();
    if (t.trim().isEmpty) {                                   // empty or iOS paste denied: let the user paste by hand
      toast('Clipboard unreadable - paste the link here');
      showSheet(context, (_) => PasteImportSheet((x) => _importText(x)));
      return;
    }
    await _importText(t);
  }

  Future<void> _importText(String t, {bool fromQr = false}) async {
    t = AppStore.cleanText(t).trim();
    final sub = _subUrlOf(t);
    if (sub != null) { setState(() => clip = null); showSheet(context, (_) => SubscriptionSheet(st, _subDone, initialUrl: sub)); return; }
    final r = await st.importText(t);
    if (!mounted) return;
    setState(() => clip = null);
    if (r.added > 0) {
      toast(r.added == 1 ? 'Server imported' : '${r.added} servers imported');
      _scrollTop();                                                // new servers are on top: show them
      for (final id in r.newIds) { final e = st.find(id); if (e != null) st.ping(e); }
    }
    else if (r.duplicates > 0) { toast('Already in your list'); }
    else if (st.wrongDevice > 0) { toast('This link is locked to another device UUID (yours is in Settings)'); }
    else if (fromQr) { toast('No valid ajk, vless or vmess link found'); }
    else { showSheet(context, (_) => PasteImportSheet((x) => _importText(x))); toast('No valid ajk, vless or vmess link found - paste it here'); }
  }

  // ------------------------------------------------------------------ QR code
  bool _scanning = false;

  /// Header button: opens the scanner directly, then imports like the clipboard does.
  Future<void> scanQr() async {
    if (_scanning) return;
    _scanning = true;
    try {
      final p = context.pal;
      final t = await Qr.scan(p.a.toARGB32(), p.b.toARGB32());
      if (t != null && t.trim().isNotEmpty && mounted) await _importText(t, fromQr: true);
    } catch (_) {
      if (mounted) toast('Could not open the scanner');
    } finally {
      _scanning = false;
    }
  }

  // ------------------------------------------------------------------ actions
  Future<void> power() async {
    if (st.status == VpnStatus.connected || st.status == VpnStatus.connecting) { await st.disconnect(); return; }
    if (st.selected == null) { toast(st.servers.isEmpty ? 'Add a server first' : 'No server selected'); return; }
    await st.connect();
  }

  void deleteServer(ServerEntry e) {
    if (st.noDelete(e)) return;                                    // encrypted subscription: delete the whole subscription instead
    if (st.status == VpnStatus.connected && st.connectedId == e.id) { toast('Disconnect before deleting this server'); return; }
    final idx = st.servers.indexOf(e);
    st.remove(e.id);
    toast('Deleted ${e.profile.name}', action: 'Undo', onAction: () { st.servers.insert(idx.clamp(0, st.servers.length), e); st.selectedId ??= e.id; st.changed(); });
  }

  void shareServer(ServerEntry e) => showSheet(context, (_) => ShareServerSheet(e.profile));

  Future<void> share(ServerEntry e) async {
    Clipboard.setData(ClipboardData(text: await e.profile.toShareLink()));
    toast('Copied to clipboard');
  }

  Future<void> cardMenu(ServerEntry e, Offset at) async {
    final inSub = e.subId != null;
    final r = await showThemedMenu(context, at, [
      ('test', Icons.bolt, 'Test latency', false),
      if (!e.profile.lock) ('copy', Icons.link, 'Copy link', false),
      if (!e.profile.lock) ('dup', Icons.copy, 'Duplicate', false),
      if (!inSub) ('move', Icons.folder_outlined, 'Move to group', false),
      if (!st.noDelete(e)) ('del', Icons.delete_outline, 'Delete', true),
    ]);
    switch (r) {
      case 'test': st.pingOne(e);
      case 'copy': share(e);
      case 'dup': final d = e.profile.copy()..name = st.uniqueName(e.profile.name); st.add(d, at: st.servers.indexOf(e) + 1); toast('Duplicated');       // right under the original
      case 'move': moveMenu(e, at);
      case 'del': deleteServer(e);
    }
  }

  Future<void> moveMenu(ServerEntry e, Offset at) async {
    if (e.subId != null) { toast('Subscription servers cannot be moved'); return; }
    final opts = <(String, IconData, String, bool)>[
      for (final g in st.groups) if (!st.isSubGroup(g.id) && g.id != e.groupId) ('g:${g.id}', Icons.folder_outlined, g.name, false),
      if (e.groupId != null) ('none', Icons.folder_off_outlined, 'Remove from group', false),
    ];
    if (opts.isEmpty) { toast('Create a group first'); return; }
    final r = await showThemedMenu(context, at, opts);
    if (r == null) return;
    final before = e.groupId;
    final gid = r == 'none' ? null : r.substring(2);
    st.moveToGroup([e.id], gid);
    toast(gid != null ? 'Moved to ${st.group(gid)?.name}' : 'Removed from group', action: 'Undo', onAction: () => st.moveToGroup([e.id], before));
  }

  void testAll() {
    if (st.servers.isEmpty) { toast('No servers yet'); return; }
    if (st.testingAll) return;
    toast('Testing latency…');
    st.pingListed([for (final r in _cur) if (r.e != null && !r.e!.profile.notice) r.e!.id]);
  }
  void newGroup() => showSheet(context, (_) => GroupNameSheet(st, 'New group', '', (n) { final g = st.addGroup(n); st.setGroup(g.id); toast('Group ${g.name} created'); }));

  Future<void> chipMenu(ServerGroup g, Offset at) async {
    final sub = st.subs.where((s) => s.groupId == g.id).firstOrNull;
    final r = await showThemedMenu(context, at, [
      if (sub != null) ('upd', Icons.refresh, 'Update subscription', false),
      if (sub == null) ('add', Icons.add, 'Add servers', false),
      ('ren', Icons.edit_outlined, 'Rename', false),
      ('del', Icons.delete_outline, sub != null ? 'Delete subscription' : 'Delete group', true),
    ]);
    switch (r) {
      case 'upd': _updateSub(sub!);
      case 'add': showSheet(context, (_) => AddToGroupSheet(st, g, (n) => toast(n == 1 ? '1 server moved to ${g.name}' : '$n servers moved to ${g.name}')));
      case 'ren': showSheet(context, (_) => GroupNameSheet(st, 'Rename group', g.name, (n) => st.renameGroup(g.id, n), exceptId: g.id));
      case 'del':
        if (sub != null) {
          if (st.status == VpnStatus.connected && st.find(st.connectedId)?.subId == sub.id) { toast('Disconnect first'); return; }
          if (await confirmDialog(context, 'Delete subscription?', 'The subscription and its servers will be removed.', ok: 'Delete', danger: true)) { Subs.removeSub(st, sub); toast('Subscription deleted'); }
        } else {
          final idx = st.groups.indexOf(g); final ids = st.servers.where((s) => s.groupId == g.id).map((s) => s.id).toList();
          st.removeGroup(g.id);
          toast('Deleted group ${g.name}', action: 'Undo', onAction: () => st.restoreGroup(g, idx, ids));
        }
    }
  }

  // ------------------------------------------------------------------ build
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    final rows = _rows();
    _cur = rows;
    final key = st.currentGroup ?? 'all';
    final waterfall = key != _listKey; _listKey = key;
    // the footer: 12 + 74 (power button) + 12 + the home indicator; the holiday scene stands on it
    final pad = MediaQuery.of(c).padding;
    return Stack(fit: StackFit.expand, children: [
      HolidayBackdrop(p: p, effects: st.holidayFx, footer: 98 + pad.bottom, top: pad.top, mood: Night.mood(st.status)),
      Scaffold(
      key: scaffold, backgroundColor: Colors.transparent, drawer: _drawer(c), drawerScrimColor: Colors.black54,
      onDrawerChanged: (open) { _drawerOpen = open; open ? drawerAc.forward() : drawerAc.reverse(); },
      body: SafeArea(bottom: false, child: Column(children: [
        _header(c),
        if (clip != null) _banner(c),
        if (st.groups.isNotEmpty) _chips(c),
        _subBar(c),
        Expanded(child: rows.isEmpty ? _empty(c) : NotificationListener<ScrollNotification>(onNotification: hub.onNotification, child: ListView.builder(
          key: ValueKey(key), controller: scrollCtl, cacheExtent: 40, padding: const EdgeInsets.fromLTRB(8, 6, 8, 150), itemCount: rows.length,
          itemBuilder: (_, i) => ScrollFx(key: ValueKey(rows[i].id), hub: hub, child: _Appear(index: i, play: waterfall || i < 12,
              child: _Wave(ctl: wave, center: _waveCenter, index: i, child: _row(c, rows[i]))))))),
      ])),
      bottomNavigationBar: _footer(c),
    )]);
  }

  /// The list. In the All view every subscription is ONE container (its name, then its servers under it, on one soft panel);
  /// the container sits where the subscription's first server is. Other servers follow in order.
  List<_Row> _rows() {
    final vis = st.visible();
    if (st.currentGroup != null || st.subs.isEmpty) return [for (final e in vis) _Row.server(e)];
    final out = <_Row>[];
    final done = <String>{};
    for (final e in vis) {
      final sub = e.subId == null ? null : st.subs.where((x) => x.id == e.subId).firstOrNull;
      if (sub == null) { out.add(_Row.server(e)); continue; }
      if (!done.add(sub.id)) continue;
      final members = vis.where((m) => m.subId == sub.id).toList();
      final open = !sub.collapsed && members.isNotEmpty;
      out.add(_Row.header(sub, members.length, slice: open ? 1 : 0));
      if (open) { for (var i = 0; i < members.length; i++) { out.add(_Row.server(members[i], inBox: true, slice: i == members.length - 1 ? 3 : 2)); } }
    }
    return out;
  }

  Widget _row(BuildContext c, _Row r) {
    final p = c.pal;
    final w = r.sub != null ? _subHeader(c, r) : _card(c, r.e!, inBox: r.inBox);
    if (r.slice == 0) return Padding(padding: const EdgeInsets.symmetric(horizontal: 8), child: w);
    final top = r.slice == 1 ? 6.0 : 0.0, bottom = r.slice == 3 ? 12.0 : 0.0;
    return PanelSlice(p: p, slice: r.slice, child: Padding(padding: EdgeInsets.fromLTRB(r.inBox ? 16 : 8, top, 8, bottom), child: w));
  }

  /// Container header: name, "SUB · n servers", expiry, Update button (spins while downloading), arrow (expand / hide).
  Widget _subHeader(BuildContext c, _Row r) {
    final p = c.pal, sub = r.sub!;
    final expired = sub.expired || (sub.expire > 0 && DateTime.now().millisecondsSinceEpoch ~/ 1000 >= sub.expire);
    final ex = sub.expire > 0 ? _expLine(sub, expired) : '';
    final upd = st.updating.contains(sub.id);
    return GestureDetector(
      onTap: () { sub.collapsed = !sub.collapsed; st.changed(); },
      onLongPressStart: (d) { final g = st.group(sub.groupId); if (g != null) chipMenu(g, d.globalPosition); },
      child: Container(margin: const EdgeInsets.only(top: 4, bottom: 8),
        decoration: Night.card(p, 16),
        child: DecoratedBox(
          decoration: BoxDecoration(borderRadius: BorderRadius.circular(16),
              gradient: LinearGradient(begin: Alignment.topLeft, end: Alignment.bottomRight, colors: [p.a.withOpacity(.22), p.b.withOpacity(.10)])),
          child: Padding(padding: const EdgeInsets.fromLTRB(12, 11, 4, 11), child: Row(children: [
            Container(width: 40, height: 40, decoration: BoxDecoration(borderRadius: BorderRadius.circular(12), gradient: p.grad),
                child: Icon(Icons.inbox_outlined, color: p.onGrad, size: 20)),
            const SizedBox(width: 12),
            Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              FlagText(sub.name, maxLines: 1, style: TextStyle(color: p.tx, fontSize: 16, fontWeight: FontWeight.w700)),
              Padding(padding: const EdgeInsets.only(top: 1), child: FitText('SUB · ${L.servers(r.count)}', style: TextStyle(color: p.mut, fontSize: 12))),
              if (ex.isNotEmpty) Padding(padding: const EdgeInsets.only(top: 2), child: FitText(ex,
                  style: TextStyle(color: expired ? Palette.bad : p.a, fontSize: 12, fontWeight: FontWeight.w700))),
            ])),
            GestureDetector(behavior: HitTestBehavior.opaque, onTap: upd ? null : () => _updateSub(sub),
                child: SizedBox(width: 40, height: 40, child: Center(child: SpinIcon(icon: Icons.refresh_rounded, size: 21, color: p.a, spinning: upd)))),
            SizedBox(width: 34, height: 40, child: Center(child: AnimatedRotation(turns: sub.collapsed ? -0.25 : 0, duration: const Duration(milliseconds: 220),
                curve: Curves.decelerate, child: Icon(Icons.expand_more_rounded, color: p.mut, size: 24)))),
          ])))));
  }

  String _expLine(Subscription sub, bool expired) =>
      L.f(expired ? 'Expired %s · %s' : 'Expires %s · %s', [L.date(Subs.fmtDate(sub.expire)), L.msg(Subs.relative(sub.expire))]);

  /// Open subscription folder: "SUB · n servers", expiry date and the Update button.
  Widget _subBar(BuildContext c) {
    final gid = st.currentGroup;
    final sub = gid == null ? null : st.subs.where((s) => s.groupId == gid).firstOrNull;
    if (sub == null) return const SizedBox.shrink();
    final p = c.pal, n = st.count(gid);
    var text = 'SUB · ${L.servers(n)}';
    var col = p.mut;
    if (sub.expire > 0) {
      final expired = sub.expired || DateTime.now().millisecondsSinceEpoch ~/ 1000 >= sub.expire;
      text += '\n${_expLine(sub, expired)}';
      if (expired) col = Palette.bad;
    }
    final upd = st.updating.contains(sub.id);
    return Padding(padding: const EdgeInsets.fromLTRB(20, 0, 16, 6), child: Row(children: [
      Expanded(child: Text(text, maxLines: 2, overflow: TextOverflow.ellipsis, style: TextStyle(color: col, fontSize: 12.5))),
      const SizedBox(width: 8),
      GestureDetector(behavior: HitTestBehavior.opaque, onTap: upd ? null : () => _updateSub(sub),
        child: AnimatedOpacity(duration: const Duration(milliseconds: 150), opacity: upd ? .55 : 1, child: SizedBox(height: 34, child: Padding(padding: const EdgeInsets.fromLTRB(10, 0, 12, 0),
          child: Row(children: [
            SpinIcon(icon: Icons.refresh_rounded, size: 18, color: p.a, spinning: upd),
            const SizedBox(width: 6),
            Text(L.t(upd ? 'Updating…' : 'Update'), style: TextStyle(color: p.mut, fontSize: 13, fontWeight: FontWeight.w700)),
          ]))))),
    ]));
  }

  Widget _header(BuildContext c) {
    final p = c.pal;
    final sub = switch (st.status) {
      VpnStatus.idle => 'Not connected', VpnStatus.connecting => 'Connecting…', VpnStatus.connected => 'Connected', VpnStatus.error => 'Connection failed' };
    final col = st.status == VpnStatus.connected ? Palette.ok : st.status == VpnStatus.error ? Palette.bad : Night.on(p) ? Night.orb1[Night.mood(st.status)] : p.mut;
    return Padding(padding: const EdgeInsets.fromLTRB(8, 8, 10, 8), child: Row(children: [
      GestureDetector(behavior: HitTestBehavior.opaque, onTap: () => scaffold.currentState?.openDrawer(),
        child: Container(width: 38, height: Night.on(p) ? 38 : 40, decoration: Night.on(p) ? Night.tile : null, child: Center(child: AnimatedBuilder(animation: drawerAc,
          builder: (_, __) => CustomPaint(size: const Size(18, 14), painter: _BarsPainter(p.tx, Curves.easeOut.transform(drawerAc.value))))))),
      const SizedBox(width: 6),
      AnimLogo(size: 40, angry: st.status == VpnStatus.error),
      const SizedBox(width: 10),
      Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        ShaderMask(shaderCallback: (r) => (Night.on(p) ? const LinearGradient(colors: [Night.gold, Night.gold]) : p.grad).createShader(r), child: const Text('AJKVPN', maxLines: 1, softWrap: false, style: TextStyle(fontSize: 18, fontWeight: FontWeight.w800, letterSpacing: .3, color: Colors.white))),
        AnimatedSwitcher(duration: const Duration(milliseconds: 220), child: FitText(L.t(sub), key: ValueKey(sub), style: TextStyle(color: col, fontSize: 12, fontWeight: FontWeight.w600))),
      ])),
      const SizedBox(width: 4),
      _hd('Test all latency', testAll, st.testingAll
          ? SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2.4, color: p.a, backgroundColor: p.a.withOpacity(.2)))
          : Icon(Icons.bolt_rounded, color: p.a, size: 24)),
      _hd('Scan QR code', scanQr, Icon(Icons.qr_code_scanner_rounded, color: p.a, size: 22)),
      _hd('New group', newGroup, Icon(Icons.create_new_folder_outlined, color: p.a, size: 22)),
    ]));
  }

  /// Header button: 38 x 38, icon in the accent colour (same as Android).
  Widget _hd(String tip, VoidCallback f, Widget icon) => Tooltip(message: L.t(tip), child: InkResponse(onTap: f, radius: 22,
      child: Container(width: 38, height: 38, margin: Night.on(context.pal) ? const EdgeInsets.only(left: 4) : null,
          decoration: Night.on(context.pal) ? Night.tile : null, child: Center(child: icon))));

  /// assets/logo.png (the same icon as the Android app).
  Widget _logo(double size, {double radius = 12, bool shadow = false}) => Container(width: size, height: size,
      decoration: BoxDecoration(borderRadius: BorderRadius.circular(radius),
          boxShadow: shadow ? const [BoxShadow(color: Color(0x33000000), blurRadius: 8, offset: Offset(0, 3))] : null),
      child: ClipRRect(borderRadius: BorderRadius.circular(radius), child: Image.asset('assets/logo.png', width: size, height: size, fit: BoxFit.contain,
          errorBuilder: (_, __, ___) => Container(decoration: BoxDecoration(gradient: context.pal.grad), child: const Icon(Icons.shield_outlined, color: Colors.white)))));

  Widget _banner(BuildContext c) {
    final p = c.pal;
    final isSub = _subUrlOf(clip) != null;
    return Container(margin: const EdgeInsets.fromLTRB(16, 0, 16, 10), padding: const EdgeInsets.fromLTRB(14, 8, 8, 8),
      decoration: BoxDecoration(color: p.card, borderRadius: BorderRadius.circular(16), border: Border.all(color: p.a.withOpacity(.35))),
      child: Row(children: [
        Icon(Icons.content_paste, color: p.a, size: 20), const SizedBox(width: 10),
        Expanded(child: Text(L.t(isSub ? 'Subscription URL found in clipboard' : 'ajk:// link found in clipboard'), style: TextStyle(color: p.tx, fontSize: 13.5))),
        TextButton(onPressed: () => _importText(clip!), child: Text(L.t('Import'), style: TextStyle(color: p.a, fontWeight: FontWeight.bold))),
        IconButton(onPressed: () => setState(() => clip = null), icon: Icon(Icons.close, size: 18, color: p.mut)),
      ]));
  }

  Widget _chips(BuildContext c) {
    final p = c.pal;
    Widget chip(String label, String? id, int n, [ServerGroup? g]) {
      final on = st.currentGroup == id;
      return Padding(padding: const EdgeInsets.only(right: 8), child: GestureDetector(
        onTap: () => st.setGroup(id),
        onLongPressStart: g == null ? null : (d) => chipMenu(g, d.globalPosition),
        child: AnimatedContainer(duration: const Duration(milliseconds: 220), padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
          decoration: BoxDecoration(borderRadius: BorderRadius.circular(20), gradient: on ? p.grad : null, color: on ? null : p.card),
          child: Row(children: [
            if (g != null) Padding(padding: const EdgeInsets.only(right: 6), child: Icon(st.isSubGroup(g.id) ? Icons.cloud_outlined : Icons.folder_outlined, size: 15, color: on ? p.onGrad : p.a)),
            FlagText(label, style: TextStyle(color: on ? p.onGrad : p.tx, fontSize: 13.5, fontWeight: FontWeight.w600)),
            const SizedBox(width: 6),
            Text('$n', style: TextStyle(color: on ? p.onGrad.withOpacity(.7) : p.mut, fontSize: 12)),
          ]))));
    }
    return SizedBox(height: 42, child: ListView(controller: chipsCtl, scrollDirection: Axis.horizontal, padding: const EdgeInsets.symmetric(horizontal: 16), children: [
      chip(L.t('All'), null, st.servers.length), for (final g in st.groups) chip(g.name, g.id, st.count(g.id), g),
    ]));
  }

  Widget _empty(BuildContext c) {
    final p = c.pal;
    final g = st.group(st.currentGroup);
    return Center(child: Padding(padding: const EdgeInsets.all(30), child: Column(mainAxisSize: MainAxisSize.min, children: [
      Icon(Icons.inbox_outlined, size: 54, color: p.mut),
      const SizedBox(height: 12),
      FlagText(g != null ? L.f('%s is empty', [g.name]) : L.t('No servers yet'), textAlign: TextAlign.center, style: TextStyle(color: p.tx, fontSize: 17, fontWeight: FontWeight.bold)),
      const SizedBox(height: 6),
      Text(L.t(g != null ? 'Pick servers to move into this group.' : 'Copy an ajk:// link and tap Paste, or add a server by hand.'), textAlign: TextAlign.center, style: TextStyle(color: p.mut, fontSize: 13.5)),
      const SizedBox(height: 18),
      SizedBox(width: 220, child: GradButton(g != null ? 'Add servers' : 'Import from clipboard', () {
        if (g != null) { showSheet(context, (_) => AddToGroupSheet(st, g, (n) => toast('$n servers moved to ${g.name}'))); } else { importFromClipboard(); }
      })),
    ])));
  }

  Widget _card(BuildContext c, ServerEntry e, {bool inBox = false}) {
    final p = c.pal;
    final pr = e.profile;
    final sel = e.id == st.selectedId;
    final active = st.status == VpnStatus.connected && st.connectedId == e.id;
    final gname = st.currentGroup == null && !inBox ? st.group(e.groupId)?.name : null;
    final fromSub = e.subId != null && !pr.notice;
    final noDel = st.noDelete(e);
    final loading = st.waiting(e.id) || e.pingMs == ServerEntry.pingTesting;
    final pingText = e.pingMs == ServerEntry.pingFailed ? L.t('Timeout') : e.pingMs >= 0 ? '${e.pingMs} ms' : L.t('Test');
    final pingCol = e.pingMs >= 0 ? (e.pingMs < 400 ? Palette.ok : e.pingMs < 1000 ? Palette.warn : Palette.bad) : e.pingMs == ServerEntry.pingFailed ? Palette.bad : p.mut;
    Widget tag(String t, Color fg) => Container(padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
        decoration: BoxDecoration(borderRadius: BorderRadius.circular(8), color: p.card2),
        child: Text(t, maxLines: 1, softWrap: false, style: TextStyle(color: fg, fontSize: 10, fontWeight: FontWeight.w700)));
    final shortG = gname == null ? null : (gname.runes.length <= 5 ? gname : '${String.fromCharCodes(gname.runes.take(5))}...');
    final card = GestureDetector(
      onTap: () { if (pr.notice) { toast('Renew it, then update the subscription'); } else { st.select(e.id); _waveCenter = _cur.indexWhere((x) => x.e == e); wave.forward(from: 0); } },
      onLongPressStart: (d) => cardMenu(e, d.globalPosition),
      child: Container(margin: const EdgeInsets.only(bottom: 7),
        decoration: Night.card(p, 14),
        child: Stack(children: [
          if (sel) Positioned.fill(child: DecoratedBox(decoration: BoxDecoration(borderRadius: BorderRadius.circular(14),
              gradient: LinearGradient(begin: Alignment.topLeft, end: Alignment.bottomRight, colors: [p.a.withOpacity(.18), p.b.withOpacity(.11)]))))
          else if (fromSub) Positioned.fill(child: DecoratedBox(decoration: BoxDecoration(borderRadius: BorderRadius.circular(14),      // faint accent tint, like a container
              gradient: LinearGradient(begin: Alignment.topLeft, end: Alignment.bottomRight, colors: [p.a.withOpacity(.07), p.b.withOpacity(.03)])))),
          Positioned(left: 0, top: 0, bottom: 0, child: Center(child: TweenAnimationBuilder<double>(
              key: ValueKey('bar${e.id}$sel'), tween: Tween(begin: sel ? 0 : 1, end: sel ? 1 : 0), duration: const Duration(milliseconds: 380), curve: Curves.elasticOut,
              builder: (_, v, __) => sel ? Transform.scale(scaleY: v, child: Container(width: 4, height: 24,
                  decoration: BoxDecoration(borderRadius: const BorderRadius.horizontal(right: Radius.circular(4)),
                      gradient: LinearGradient(begin: Alignment.topCenter, end: Alignment.bottomCenter, colors: [p.a, p.b])))) : const SizedBox.shrink()))),
          Padding(padding: const EdgeInsets.fromLTRB(14, 8, 6, 8), child: Row(children: [
            Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              // both rows have a fixed height: every card is equally tall, whatever its name, language or tags
              SizedBox(height: 24, child: Row(children: [
                Expanded(child: FlagText(pr.notice ? L.msg(pr.name) : pr.name, maxLines: 1, style: TextStyle(color: pr.notice ? Palette.bad : p.tx, fontSize: 14, fontWeight: FontWeight.w700))),
                if (fromSub && !inBox) Container(margin: const EdgeInsets.only(left: 8), padding: const EdgeInsets.fromLTRB(7, 2, 8, 2),
                    decoration: BoxDecoration(borderRadius: BorderRadius.circular(99), gradient: LinearGradient(colors: [p.a.withOpacity(.20), p.b.withOpacity(.12)])),
                    child: Row(mainAxisSize: MainAxisSize.min, children: [
                      Icon(Icons.inbox_outlined, size: 11, color: p.a), const SizedBox(width: 4),
                      Text('SUB', style: TextStyle(color: p.a, fontSize: 10, fontWeight: FontWeight.w800)),
                    ])),
              ])),
              if (pr.notice) Padding(padding: const EdgeInsets.only(top: 2), child: Text(L.t('Renew it, then update the subscription'), maxLines: 1, overflow: TextOverflow.ellipsis, style: TextStyle(color: p.mut, fontSize: 13))),
              const SizedBox(height: 1),
              SizedBox(height: 22, child: Row(children: [
                if (!pr.lock && !pr.notice) tag(pr.typeTag, p.mut),
                if (shortG != null) ...[const SizedBox(width: 8), Icon(Icons.folder_outlined, size: 11, color: p.a), const SizedBox(width: 5),
                  FlagText(shortG, maxLines: 1, style: TextStyle(color: p.mut, fontSize: 11))],
                if (active) ...[const SizedBox(width: 5), tag(L.t('on'), Palette.ok)],
                if (!pr.notice) Flexible(child: GestureDetector(onTap: () => st.pingOne(e), behavior: HitTestBehavior.opaque,
                    child: Padding(padding: const EdgeInsets.fromLTRB(9, 3, 4, 3), child: FittedBox(fit: BoxFit.scaleDown, alignment: Alignment.centerLeft,
                        child: PingLabel(loading: loading, text: pingText, color: pingCol, spin: p.a))))),
              ])),
            ])),
            if (!pr.lock && !pr.notice) ...[
              _ic(p, Icons.edit_outlined, () => showSheet(context, (_) => EditServerSheet(st, e, () => setState(() {})))),
              _ic(p, Icons.ios_share, () => shareServer(e)),
            ],
            if (!noDel) _ic(p, Icons.delete_outline, () => deleteServer(e)),
          ])),
        ])));
    return Dismissible(key: ValueKey('d${e.id}'), direction: noDel ? DismissDirection.none : DismissDirection.endToStart,
        confirmDismiss: (_) async { if (st.status == VpnStatus.connected && st.connectedId == e.id) { toast('Disconnect before deleting this server'); return false; } return true; },
        onDismissed: (_) => deleteServer(e), background: Container(margin: const EdgeInsets.only(bottom: 7), decoration: BoxDecoration(color: Palette.bad.withOpacity(.2), borderRadius: BorderRadius.circular(14)), alignment: Alignment.centerRight, padding: const EdgeInsets.only(right: 22), child: const Icon(Icons.delete_outline, color: Palette.bad)), child: card);
  }

  Widget _ic(Palette p, IconData i, VoidCallback f) =>
      GestureDetector(onTap: f, behavior: HitTestBehavior.opaque, child: SizedBox(width: 34, height: 38, child: Icon(i, size: 19, color: p.mut)));

  String _fmt(int b) => b < 1024 ? '$b B' : b < 1048576 ? '${(b / 1024).toStringAsFixed(0)} KB' : b < 1073741824 ? '${(b / 1048576).toStringAsFixed(1)} MB' : '${(b / 1073741824).toStringAsFixed(2)} GB';

  Widget _footer(BuildContext c) {
    final p = c.pal;
    final sel = st.find(st.connectedId) ?? st.selected;
    String meta;
    switch (st.status) {
      case VpnStatus.idle: meta = st.servers.isEmpty ? 'Import a server to start' : 'Tap a server, then connect';
      case VpnStatus.connecting: meta = st.picking ? 'Finding the fastest server…' : 'Handshaking with server';
      case VpnStatus.connected:
        final d = st.connectedAt == null ? Duration.zero : DateTime.now().difference(st.connectedAt!);
        String two(int n) => n.toString().padLeft(2, '0');
        meta = '↓ ${_fmt(st.downBytes)}  ·  ↑ ${_fmt(st.upBytes)}  ·  ${two(d.inHours)}:${two(d.inMinutes % 60)}:${two(d.inSeconds % 60)}';
      case VpnStatus.error: meta = st.error ?? '';
    }
    final on = st.status == VpnStatus.connected, busy = st.status == VpnStatus.connecting;
    // AnajakVPN theme: glossy button, red = off, amber = connecting, green = on
    final night = Night.on(p), m = Night.mood(st.status);
    final glow = night ? Night.orb1[m] : on ? Palette.ok : p.a;
    final face = night ? LinearGradient(begin: Alignment.topLeft, end: Alignment.bottomRight, colors: [Night.orb1[m], Night.orb2[m]])
        : on ? const LinearGradient(colors: [Palette.ok, Palette.ok2]) : p.grad;
    final ink = night || on ? Colors.white : p.onGrad;
    return Container(
      padding: EdgeInsets.fromLTRB(18, 12, 14, MediaQuery.of(c).padding.bottom + 12),
      decoration: night ? Night.sheet(const BorderRadius.vertical(top: Radius.circular(26))) : BoxDecoration(color: p.card, borderRadius: const BorderRadius.vertical(top: Radius.circular(26)),
          boxShadow: const [BoxShadow(color: Color(0x22000000), blurRadius: 20, offset: Offset(0, -4))]),
      child: Row(children: [
        Expanded(child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
          FlagText(sel == null ? L.t('No server selected') : sel.profile.notice ? L.msg(sel.profile.name) : sel.profile.name, maxLines: 1, style: TextStyle(color: p.tx, fontSize: 15, fontWeight: FontWeight.w700)),
          const SizedBox(height: 3),
          FitText(L.msg(meta), maxLines: 2, style: TextStyle(color: st.status == VpnStatus.error ? Palette.bad : p.mut, fontSize: 12)),
        ])),
        const SizedBox(width: 12),
        GestureDetector(onTap: power, child: AnimatedBuilder(animation: Listenable.merge([pulse, pop, shake]), builder: (_, __) {
          final ease = Curves.easeInOut.transform(pulse.value);
          final ringScale = 1.19 + 0.20 * ease;                                   // 1.19 -> 1.39 like the Android ring
          final startA = st.status == VpnStatus.connecting ? .18 : .14;
          final ringA = (on || busy) ? startA * (1 - .5 * ease) : 0.0;
          final popScale = 0.9 + 0.1 * Curves.easeOutBack.transform(pop.value);   // quick overshoot pop on state change
          final dx = shake.isAnimating ? math.sin(shake.value * math.pi * 6) * 14 * (1 - shake.value) : 0.0;
          return SizedBox(width: 74, height: 74, child: Stack(alignment: Alignment.center, clipBehavior: Clip.none, children: [
            Container(width: 60 * ringScale, height: 60 * ringScale, decoration: BoxDecoration(shape: BoxShape.circle, color: glow.withOpacity(ringA))),
            Transform.translate(offset: Offset(dx, 0), child: Transform.scale(scale: popScale, child: AnimatedOpacity(duration: const Duration(milliseconds: 200), opacity: busy && !night ? .6 : 1,
              child: Container(width: 60, height: 60, decoration: BoxDecoration(shape: BoxShape.circle, gradient: face,
                  boxShadow: [BoxShadow(color: glow.withOpacity(.45), blurRadius: 16, offset: const Offset(0, 6))]),
                child: CustomPaint(painter: night ? const OrbShine() : null,
                    child: Center(child: busy ? SizedBox(width: 24, height: 24, child: CircularProgressIndicator(strokeWidth: 3, color: ink)) : Icon(Icons.power_settings_new_rounded, color: ink, size: 30))))))),
          ]));
        })),
      ]),
    );
  }

  Widget _drawer(BuildContext c) {
    final p = c.pal;
    Widget section(String t) => Padding(padding: const EdgeInsets.fromLTRB(16, 18, 16, 6), child: Text(L.t(t).toUpperCase(), style: TextStyle(color: p.mut, fontSize: 11, letterSpacing: L.isKm ? 0 : .9)));
    Widget item(IconData i, String t, VoidCallback f) => InkWell(borderRadius: BorderRadius.circular(14), onTap: () { Navigator.pop(c); f(); },
        child: Padding(padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 13), child: Row(children: [_menuIcon(p, i), const SizedBox(width: 14), Expanded(child: Text(L.t(t), style: TextStyle(color: p.tx, fontSize: 15)))])));
    return Drawer(backgroundColor: p.card, shape: const RoundedRectangleBorder(borderRadius: BorderRadius.horizontal(right: Radius.circular(26))),
      child: Ink(decoration: Night.on(p) ? Night.sheet(const BorderRadius.horizontal(right: Radius.circular(26))) : null, child: SafeArea(child: ListView(padding: const EdgeInsets.symmetric(horizontal: 8), children: _stagger([
        Padding(padding: const EdgeInsets.fromLTRB(16, 18, 16, 4), child: Row(children: [
          _logo(46, radius: 14, shadow: true),
          const SizedBox(width: 12),
          Column(crossAxisAlignment: CrossAxisAlignment.start, children: [Text('AJKVPN', style: TextStyle(color: p.tx, fontSize: 18, fontWeight: FontWeight.w800)), Text(L.t('Fast · Clean · Private'), style: TextStyle(color: p.mut, fontSize: 12))]),
        ])),
        section('Servers'),
        item(Icons.content_paste, 'Import from clipboard', importFromClipboard),
        item(Icons.inbox_outlined, 'Import subscription URL', () => showSheet(context, (_) => SubscriptionSheet(st, _subDone))),
        item(Icons.add, 'Add server manually', () => showSheet(context, (_) => EditServerSheet(st, null, () => setState(() {})))),
        section('Device'),
        _HwidCard(st.deviceUuid, () { Navigator.pop(c); Clipboard.setData(ClipboardData(text: st.deviceUuid)); toast('HWID copied'); }),
        section('App'),
        item(Icons.palette_outlined, 'Theme', () => showSheet(context, (_) => ThemeSheet(st, widget.pickTheme))),
        item(Icons.tune, 'Settings', () => showSheet(context, (_) => SettingsSheet(st, () => toast('Saved · reconnect to apply')))),
        item(Icons.info_outline, 'About', () => showSheet(context, (_) => const AboutSheet())),
        LangRow(onTap: () { Navigator.pop(c); showSheet(context, (_) => LanguageSheet(st.setLang)); }),
      ])))));
  }

  /// AnajakVPN theme: every menu entry has a tile in its own colour.
  Widget _menuIcon(Palette p, IconData i) {
    final col = Night.icon(p, i);
    if (!Night.on(p)) return Icon(i, color: col, size: 22);
    return Container(width: 34, height: 34, decoration: BoxDecoration(color: col.withOpacity(.18), borderRadius: BorderRadius.circular(10)), child: Icon(i, color: col, size: 19));
  }

  /// Drawer rows drop in one after another from the upper left (Android waterfall: 100 ms delay, 40 ms step, 430 ms).
  List<Widget> _stagger(List<Widget> rows) => [for (var i = 0; i < rows.length; i++) _DrawerIn(index: i, child: rows[i])];
}

/// Menu card for the device ID: small "HWID" caption, the ID on one line and a copy icon. A tap copies it.
class _HwidCard extends StatelessWidget {
  final String id; final VoidCallback onTap;
  const _HwidCard(this.id, this.onTap);
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    return Padding(padding: const EdgeInsets.fromLTRB(8, 2, 8, 2), child: Material(color: p.card2, borderRadius: BorderRadius.circular(12),
        child: InkWell(borderRadius: BorderRadius.circular(12), onTap: onTap, child: Padding(padding: const EdgeInsets.fromLTRB(12, 8, 12, 8), child: Row(children: [
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text('HWID', style: TextStyle(color: p.a, fontSize: 10, fontWeight: FontWeight.w800)),
            FitText(id, style: TextStyle(color: p.tx, fontSize: 11.5, fontFamily: 'Menlo')),
          ])),
          const SizedBox(width: 10),
          Icon(Icons.copy_rounded, size: 16, color: p.mut),
        ])))));
  }
}

/// The "ms" of a card: a small spinner while it is checked, then the value pops in.
class PingLabel extends StatelessWidget {
  final bool loading; final String text; final Color color, spin;
  const PingLabel({super.key, required this.loading, required this.text, required this.color, required this.spin});
  @override
  Widget build(BuildContext c) => AnimatedSwitcher(
        duration: const Duration(milliseconds: 260),
        reverseDuration: Duration.zero,
        layoutBuilder: (cur, old) => Stack(alignment: Alignment.centerLeft, children: [...old, if (cur != null) cur]),
        transitionBuilder: (child, a) => FadeTransition(opacity: a,
            child: ScaleTransition(scale: Tween(begin: .6, end: 1.0).animate(CurvedAnimation(parent: a, curve: Curves.easeOutBack)), child: child)),
        child: loading
            ? SizedBox(key: const ValueKey('load'), width: 12, height: 12,
                child: CircularProgressIndicator(strokeWidth: 1.8, color: spin, backgroundColor: spin.withOpacity(.2)))
            : Text(text, key: ValueKey(text), style: TextStyle(color: color, fontSize: 11, fontWeight: FontWeight.w700)),
      );
}

/// Entrance animation: fade + 8 px rise, 30 ms stagger (first screenful / folder change).
class _Appear extends StatelessWidget {
  final int index; final bool play; final Widget child;
  const _Appear({required this.index, required this.play, required this.child});
  @override
  Widget build(BuildContext c) {
    if (!play) return child;
    return TweenAnimationBuilder<double>(
      tween: Tween(begin: 0, end: 1), duration: Duration(milliseconds: 250 + index.clamp(0, 12) * 30), curve: Curves.easeOutCubic,
      builder: (_, v, ch) => Opacity(opacity: v, child: Transform.translate(offset: Offset(0, 14 * (1 - v)), child: ch)), child: child);
  }
}

/// Hamburger that relaxes into equal bars while the drawer is open (BarsView in Android: 0.68 -> 1, 0.84 -> 1).
class _BarsPainter extends CustomPainter {
  final Color c; final double spread;
  _BarsPainter(this.c, this.spread);
  @override
  void paint(Canvas cv, Size sz) {
    final paint = Paint()..color = c..isAntiAlias = true;
    void bar(double y, double f) => cv.drawRRect(RRect.fromRectAndRadius(Rect.fromLTWH(0, y, sz.width * f, 2), const Radius.circular(1)), paint);
    bar(0, 1); bar(6, .68 + .32 * spread); bar(12, .84 + .16 * spread);
  }
  @override
  bool shouldRepaint(_BarsPainter o) => o.c != c || o.spread != spread;
}

/// Ripple through the list when a card is picked: the picked card pulses, the others dip and spring back,
/// the further away the later (same keyframes as Anim.wave on Android).
class _Wave extends StatelessWidget {
  final AnimationController ctl; final int center, index; final Widget child;
  const _Wave({required this.ctl, required this.center, required this.index, required this.child});
  @override
  Widget build(BuildContext c) {
    final d = (index - center).abs();
    return AnimatedBuilder(animation: ctl, child: child, builder: (_, ch) {
      final t = ctl.value;
      var m = Matrix4.identity();
      if (center >= 0 && d <= 8 && (ctl.isAnimating || t < 1)) {
        if (d == 0) {
          final k = t < .25 ? 1 - .035 * Curves.decelerate.transform(t / .25) : .965 + .035 * Curves.easeOutBack.transform((t - .25) / .75);
          m = Matrix4.diagonal3Values(k, k, 1);
        } else {
          final delay = d * 40 / 620.0;
          final u = ((t - delay) / (1 - delay)).clamp(0.0, 1.0);
          final amp = 8 * (1 - d * .09);
          final y = u < .3 ? amp * Curves.decelerate.transform(u / .3) : amp * (1 - Curves.easeOutBack.transform((u - .3) / .7));
          m = Matrix4.translationValues(0, y, 0);
        }
      }
      return Transform(alignment: Alignment.center, transform: m, child: ch);   // one stable wrapper: the card never remounts
    });
  }
}

/// Drawer row entrance: drops in from the upper left, fading, 100 ms + 40 ms per row.
class _DrawerIn extends StatelessWidget {
  final int index; final Widget child;
  const _DrawerIn({required this.index, required this.child});
  @override
  Widget build(BuildContext c) {
    final delay = 100 + index.clamp(0, 14) * 40, dur = 430;
    return TweenAnimationBuilder<double>(
      tween: Tween(begin: 0, end: 1), duration: Duration(milliseconds: delay + dur),
      builder: (_, v, ch) {
        final u = ((v * (delay + dur) - delay) / dur).clamp(0.0, 1.0);
        final e = const Cubic(.2, .9, .3, 1).transform(u);
        return Opacity(opacity: e, child: Transform.translate(offset: Offset(-16 * (1 - e), -12 * (1 - e)), child: ch));
      }, child: child);
  }
}

/// One line of the server list: a server, or (All view) a subscription container header.
/// [slice] is the part of the soft panel the line sits on: 0 none, 1 top (the header), 2 middle, 3 bottom.
class _Row {
  final ServerEntry? e; final Subscription? sub; final int count, slice; final bool inBox;
  const _Row.server(this.e, {this.inBox = false, this.slice = 0}) : sub = null, count = 0;
  const _Row.header(this.sub, this.count, {this.slice = 0}) : e = null, inBox = false;
  String get id => e != null ? 'e${e!.id}' : 'h${sub!.id}';
}
