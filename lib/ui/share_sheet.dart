import 'dart:typed_data';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../l10n.dart';
import '../profile.dart';
import '../qr.dart';
import '../theme.dart';
import 'flag_text.dart';
import 'widgets.dart';

/// "Share server" (same as Android ShareSheet): QR code, link, Lock / UUID lock / Expire date.
class ShareServerSheet extends StatefulWidget {
  final Profile profile;
  const ShareServerSheet(this.profile, {super.key});
  @override
  State<ShareServerSheet> createState() => _ShareServerState();
}

class _ShareServerState extends State<ShareServerSheet> {
  static const unitSecs = [60, 3600, 86400, 30 * 86400];          // min, hour, day, month
  bool lockOn = false, uuidOn = false, expOn = false;
  int unit = 2;
  final uuid = TextEditingController(), amount = TextEditingController(text: '30');
  String link = '';
  Uint8List? png;
  bool busy = true;
  int _seq = 0;
  Future<void> _job = Future.value();

  @override
  void initState() {
    super.initState();
    _job = _make(widget.profile.copy(), ++_seq);                   // first the server as it is
  }

  @override
  void dispose() { uuid.dispose(); amount.dispose(); super.dispose(); }

  /// A switch or field changed: new link, then its QR code.
  void _change([VoidCallback? f]) {
    final q = widget.profile.copy();
    setState(() {
      f?.call();
      busy = true;
    });
    q.lock = lockOn;
    final u = uuid.text.trim().toUpperCase();
    q.bind = lockOn && uuidOn && RegExp(r'^AJK(-[A-Z2-9]{4}){4}$').hasMatch(u) ? u : '';       // off = any device can import
    final n = (int.tryParse(amount.text.trim()) ?? 0).clamp(0, 100000).toInt();
    q.exp = expOn && n > 0 ? DateTime.now().millisecondsSinceEpoch ~/ 1000 + n * unitSecs[unit] : 0;
    _job = _make(q, ++_seq);
  }

  Future<void> _make(Profile q, int seq) async {
    var l = '';
    Uint8List? img;
    try { l = await q.toShareLink(); } catch (_) {}               // locked = encrypted ajk://L1.…
    if (l.isNotEmpty) {
      try { img = await Qr.render(l); } catch (_) {}
    }
    if (!mounted || seq != _seq) return;                           // a newer change is on the way
    setState(() { link = l; png = img; busy = false; });
  }

  /// Copy / Share wait for the newest link, so a just switched Lock is never left out.
  Future<bool> _ready() async {
    Future<void> j;
    do { j = _job; await j; } while (!identical(j, _job));
    if (!mounted) return false;
    if (link.isEmpty) { Toaster.show(context, 'Could not make the link'); return false; }
    return true;
  }

  Future<void> _copy() async {
    if (!await _ready()) return;
    await Clipboard.setData(ClipboardData(text: link));
    if (mounted) Toaster.show(context, 'Copied to clipboard');
  }

  Future<void> _shareLink() async {
    if (await _ready()) await Qr.shareText(link);
  }

  Future<void> _shareImage() async {
    if (!await _ready()) return;
    final img = png;
    if (img != null) await Qr.sharePng(img);
  }

  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    final side = (MediaQuery.of(c).size.width - 96).clamp(160.0, 260.0).toDouble();
    final name = widget.profile.name;
    final tooLong = !busy && png == null && link.isNotEmpty;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      sheetTitle(c, 'Share server'),
      const SizedBox(height: 8),
      if (!tooLong) ...[
        // always white: a QR code needs it, also in dark themes
        Center(child: Container(
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(color: Colors.white, borderRadius: BorderRadius.circular(22)),
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            SizedBox(width: side, height: side, child: busy || png == null
                ? Center(child: CircularProgressIndicator(color: p.a))
                : Image.memory(png!, filterQuality: FilterQuality.medium, semanticLabel: L.t('QR code of this server'))),
            if (name.trim().isNotEmpty) SizedBox(width: side, child: FlagText(name, maxLines: 1, textAlign: TextAlign.center,
                style: const TextStyle(color: Color(0xFF07124A), fontSize: 13, fontWeight: FontWeight.bold))),
          ]),
        )),
        const SizedBox(height: 10),
        Center(child: SizedBox(width: 180, child: GradButton('Share QR image', _shareImage, ghost: true))),
      ],
      if (tooLong) Text(L.t('This link is too long for a QR code. Use Copy link.'), style: TextStyle(color: p.mut, fontSize: 12)),
      const SizedBox(height: 14),
      Container(width: double.infinity, padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(color: p.card2, borderRadius: BorderRadius.circular(14)),
          child: Text(link, maxLines: 3, overflow: TextOverflow.ellipsis, style: TextStyle(color: p.mut, fontSize: 12, fontFamily: 'Menlo'))),
      const SizedBox(height: 4),
      ToggleRow('Lock', 'Receiver sees only name, expiry date and UID', lockOn, (v) => _change(() => lockOn = v)),
      if (lockOn) ToggleRow('UUID lock', 'Only this device UUID can import (off = any device)', uuidOn, (v) => _change(() => uuidOn = v)),
      if (lockOn && uuidOn) Field('Device UUID', uuid, hint: 'AJK-XXXX-XXXX-XXXX-XXXX', onChanged: (_) => _change()),
      ToggleRow('Expire date', 'Link stops working after the time you set', expOn, (v) => _change(() => expOn = v)),
      if (expOn) ...[
        SizedBox(width: 140, child: Field('Amount', amount, hint: '30', type: TextInputType.number, onChanged: (_) => _change())),
        const SizedBox(height: 8),
        SingleChildScrollView(scrollDirection: Axis.horizontal,
            child: Segmented(items: const ['Min', 'Hour', 'Day', 'Month'], sel: unit, onChanged: (i) => _change(() => unit = i))),
      ],
      const SizedBox(height: 18),
      Row(children: [
        Expanded(child: GradButton('Close', () => Navigator.pop(c), ghost: true)),
        const SizedBox(width: 10),
        Expanded(child: GradButton('Copy link', _copy)),
        const SizedBox(width: 10),
        Expanded(child: GradButton('Share…', _shareLink)),
      ]),
    ]);
  }
}
