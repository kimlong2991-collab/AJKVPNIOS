import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../l10n.dart';
import '../theme.dart';
import 'flag_text.dart';
import 'night.dart';
import 'ui_scale.dart';

/// Pill toast (with optional action) shown above the footer.
class Toaster {
  static OverlayEntry? _e;
  static void show(BuildContext c, String msg, {String? action, VoidCallback? onAction}) {
    _e?.remove();
    final ov = Overlay.of(c, rootOverlay: true);
    final p = c.pal;
    late OverlayEntry e;
    e = OverlayEntry(builder: (_) => Positioned(
          left: 20, right: 20, bottom: MediaQuery.of(c).padding.bottom + 110,
          child: Material(color: Colors.transparent, child: TweenAnimationBuilder<double>(
            tween: Tween(begin: 0, end: 1), duration: const Duration(milliseconds: 220),
            builder: (_, v, ch) => Opacity(opacity: v, child: Transform.translate(offset: Offset(0, 12 * (1 - v)), child: ch)),
            child: Center(child: Container(
              padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 12),
              decoration: BoxDecoration(color: p.dark ? p.card2 : const Color(0xFF1B2133), borderRadius: BorderRadius.circular(22),
                  boxShadow: const [BoxShadow(color: Color(0x55000000), blurRadius: 18, offset: Offset(0, 6))]),
              child: Row(mainAxisSize: MainAxisSize.min, children: [
                Flexible(child: FlagText(L.msg(msg), style: TextStyle(color: p.dark ? p.tx : Colors.white, fontSize: 13.5))),
                if (action != null) ...[
                  const SizedBox(width: 14),
                  GestureDetector(onTap: () { e.remove(); if (_e == e) _e = null; onAction?.call(); },
                      child: Text(L.t(action), style: TextStyle(color: p.b, fontWeight: FontWeight.bold, fontSize: 13.5))),
                ],
              ]),
            )),
          )),
        ));
    _e = e;
    ov.insert(e);
    Future.delayed(Duration(milliseconds: action != null ? 5000 : 2600), () { if (_e == e) { e.remove(); _e = null; } });
  }
}

/// Animated switch (50x30) like SwitchView.
class AjkSwitch extends StatelessWidget {
  final bool value; final ValueChanged<bool> onChanged;
  const AjkSwitch({super.key, required this.value, required this.onChanged});
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    return GestureDetector(
      onTap: () => onChanged(!value),
      child: AnimatedContainer(duration: const Duration(milliseconds: 220), curve: Curves.easeOut, width: 50, height: 30,
        padding: const EdgeInsets.all(3),
        decoration: BoxDecoration(borderRadius: BorderRadius.circular(15), gradient: value ? p.grad : null, color: value ? null : p.card2),
        alignment: value ? Alignment.centerRight : Alignment.centerLeft,
        child: Container(width: 24, height: 24, decoration: BoxDecoration(color: Colors.white, shape: BoxShape.circle,
            boxShadow: const [BoxShadow(color: Color(0x33000000), blurRadius: 3, offset: Offset(0, 1))]))),
    );
  }
}

class Segmented extends StatelessWidget {
  final List<String> items; final int sel; final ValueChanged<int> onChanged;
  const Segmented({super.key, required this.items, required this.sel, required this.onChanged});
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    return Container(
      padding: const EdgeInsets.all(3), decoration: BoxDecoration(color: p.card2, borderRadius: BorderRadius.circular(14)),
      child: Row(mainAxisSize: MainAxisSize.min, children: [
        for (var i = 0; i < items.length; i++)
          GestureDetector(onTap: () => onChanged(i), child: AnimatedContainer(
            duration: const Duration(milliseconds: 200), padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 9),
            decoration: BoxDecoration(borderRadius: BorderRadius.circular(11), gradient: i == sel ? p.grad : null),
            child: Text(L.t(items[i]), style: TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600, color: i == sel ? p.onGrad : p.mut)))),
      ]),
    );
  }
}

/// Dropdown like SpinnerSelect (bottom-anchored popup list).
class SelectField extends StatelessWidget {
  final List<String> items; final int sel; final ValueChanged<int> onChanged;
  const SelectField({super.key, required this.items, required this.sel, required this.onChanged});
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    return GestureDetector(
      onTap: () async {
        final r = await showModalBottomSheet<int>(context: c, backgroundColor: p.card, shape: const RoundedRectangleBorder(borderRadius: BorderRadius.vertical(top: Radius.circular(22))),
          builder: (_) => SafeArea(child: Column(mainAxisSize: MainAxisSize.min, children: [
            const SizedBox(height: 8),
            for (var i = 0; i < items.length; i++)
              ListTile(title: Text(L.t(items[i]), style: TextStyle(color: i == sel ? p.a : p.tx, fontWeight: i == sel ? FontWeight.bold : FontWeight.normal)),
                  trailing: i == sel ? Icon(Icons.check, color: p.a) : null, onTap: () => Navigator.pop(c, i)),
            const SizedBox(height: 8),
          ])));
        if (r != null) onChanged(r);
      },
      child: Container(
        padding: const EdgeInsets.fromLTRB(12, 12, 8, 12), decoration: BoxDecoration(color: p.card2, borderRadius: BorderRadius.circular(14)),
        child: Row(children: [Expanded(child: FitText(L.t(items[sel]), style: TextStyle(color: p.tx, fontSize: 14))), Icon(Icons.keyboard_arrow_down, color: p.mut, size: 20)]),
      ),
    );
  }
}

class Field extends StatelessWidget {
  final String label; final TextEditingController ctl; final String hint; final TextInputType? type; final bool obscure;
  final ValueChanged<String>? onChanged; final int lines; final int? maxLength;
  const Field(this.label, this.ctl, {super.key, this.hint = '', this.type, this.obscure = false, this.onChanged, this.lines = 1, this.maxLength});
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    return Padding(padding: const EdgeInsets.only(top: 10), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Padding(padding: const EdgeInsets.only(bottom: 4), child: Text(L.msg(label), style: TextStyle(color: p.mut, fontSize: 12))),
      TextField(controller: ctl, keyboardType: type, obscureText: obscure, onChanged: onChanged, minLines: 1, maxLines: lines, maxLength: maxLength, maxLengthEnforcement: MaxLengthEnforcement.enforced,
          autocorrect: false, enableSuggestions: false, style: TextStyle(color: p.tx, fontSize: 15),
          decoration: InputDecoration(counterText: '', hintText: L.t(hint), hintStyle: TextStyle(color: p.mut.withOpacity(.6)), filled: true, fillColor: p.card2, isDense: true,
              contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
              border: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: BorderSide.none))),
    ]));
  }
}

class RowCard extends StatelessWidget {
  final Widget child; final EdgeInsets margin; final VoidCallback? onTap;
  const RowCard({super.key, required this.child, this.margin = const EdgeInsets.only(top: 10), this.onTap});
  @override
  Widget build(BuildContext c) => Container(margin: margin, decoration: BoxDecoration(color: c.pal.card2, borderRadius: BorderRadius.circular(16), border: Night.on(c.pal) ? Border.all(color: Night.line) : null),
      child: Material(color: Colors.transparent, child: InkWell(borderRadius: BorderRadius.circular(16), onTap: onTap,
          child: Padding(padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12), child: child))));
}

class ToggleRow extends StatelessWidget {
  final String title, sub; final bool value; final ValueChanged<bool> onChanged;
  /// false: shown greyed out and cannot be switched (e.g. not supported on this iOS version)
  final bool enabled;
  const ToggleRow(this.title, this.sub, this.value, this.onChanged, {super.key, this.enabled = true});
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    final row = RowCard(child: Row(children: [
      Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text(L.t(title), style: TextStyle(color: p.tx, fontSize: 15, fontWeight: FontWeight.bold)),
        if (sub.isNotEmpty) Text(L.t(sub), style: TextStyle(color: p.mut, fontSize: 12)),
      ])),
      AjkSwitch(value: value, onChanged: onChanged),
    ]));
    if (enabled) return row;
    return IgnorePointer(child: Opacity(opacity: 0.45, child: row));
  }
}

class GradButton extends StatelessWidget {
  final String text; final VoidCallback onTap; final bool ghost;
  const GradButton(this.text, this.onTap, {super.key, this.ghost = false});
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    return GestureDetector(onTap: onTap, child: Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 12), alignment: Alignment.center,
      decoration: BoxDecoration(borderRadius: BorderRadius.circular(14), gradient: ghost ? null : p.grad, color: ghost ? p.card2 : null),
      child: FitText(L.msg(text), maxLines: 2, textAlign: TextAlign.center, style: TextStyle(color: ghost ? p.tx : p.onGrad, fontSize: 14.5, fontWeight: FontWeight.bold))));
  }
}

/// Themed bottom sheet.
Future<T?> showSheet<T>(BuildContext c, WidgetBuilder b) {
  final p = c.pal, night = Night.on(p);
  return showModalBottomSheet<T>(context: c, isScrollControlled: true, backgroundColor: night ? Colors.transparent : p.card, elevation: night ? 0 : null, useSafeArea: true,
      shape: const RoundedRectangleBorder(borderRadius: BorderRadius.vertical(top: Radius.circular(26))),
      builder: (ctx) => PaletteScope(p: p, child: Container(
          decoration: night ? Night.sheet(const BorderRadius.vertical(top: Radius.circular(26))) : null,
          padding: EdgeInsets.fromLTRB(18, 14, 18, MediaQuery.of(ctx).viewInsets.bottom + 22),
          child: SingleChildScrollView(child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
            Center(child: Container(width: 38, height: 4, margin: const EdgeInsets.only(bottom: 14), decoration: BoxDecoration(color: p.mut.withOpacity(.35), borderRadius: BorderRadius.circular(2)))),
            b(ctx),
          ])))));
}

Widget sheetTitle(BuildContext c, String t) => Padding(padding: const EdgeInsets.only(bottom: 6),
    child: FlagText(L.msg(t), style: TextStyle(color: c.pal.tx, fontSize: 17.5, fontWeight: FontWeight.bold)));

Future<bool> confirmDialog(BuildContext c, String title, String body, {String ok = 'OK', bool danger = false}) async {
  final p = c.pal;
  final r = await showDialog<bool>(context: c, builder: (_) => PaletteScope(p: p, child: AlertDialog(
    backgroundColor: p.card, shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(22)),
    title: Text(L.t(title), style: TextStyle(color: p.tx, fontWeight: FontWeight.bold, fontSize: 17)),
    content: Text(L.t(body), style: TextStyle(color: p.mut, fontSize: 14, height: 1.4)),
    actions: [
      TextButton(onPressed: () => Navigator.pop(c, false), child: Text(L.t('Cancel'), style: TextStyle(color: p.mut))),
      TextButton(onPressed: () => Navigator.pop(c, true), child: Text(L.t(ok), style: TextStyle(color: danger ? Palette.bad : p.a, fontWeight: FontWeight.bold))),
    ])));
  return r ?? false;
}


/// Settings row with the current choice in an accent pill (name + chevron) and its description under the title.
/// Tap: a compact themed picker under the pill, one row per option (title + description), a check on the current one.
class ChoiceRow extends StatelessWidget {
  final String title;
  final List<(String, String)> options;
  final int sel;
  final ValueChanged<int> onChanged;
  final EdgeInsets margin;
  const ChoiceRow({super.key, required this.title, required this.options, required this.sel, required this.onChanged,
      this.margin = const EdgeInsets.only(top: 10)});

  Future<void> _pick(BuildContext c, GlobalKey pill) async {
    final p = c.pal;
    final box = pill.currentContext?.findRenderObject() as RenderBox?;
    if (box == null) return;
    final size = MediaQuery.of(c).size;
    final br = UiScale.local(c, box.localToGlobal(Offset(box.size.width, box.size.height + 6)));
    final r = await showMenu<int>(
      context: c, color: p.card, elevation: 12,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(18), side: BorderSide(color: p.tx.withOpacity(p.dark ? .10 : .07))),
      constraints: const BoxConstraints(minWidth: 250, maxWidth: 300),
      position: RelativeRect.fromLTRB(br.dx - 250, br.dy, size.width - br.dx, size.height - br.dy),
      items: [
        for (var i = 0; i < options.length; i++)
          PopupMenuItem<int>(
            value: i, height: 0, padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
            child: Container(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
              decoration: i == sel ? BoxDecoration(color: p.a.withOpacity(p.dark ? .22 : .12), borderRadius: BorderRadius.circular(12)) : null,
              child: Row(children: [
                Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Text(L.t(options[i].$1), style: TextStyle(color: i == sel ? p.a : p.tx, fontSize: 14.5, fontWeight: FontWeight.bold)),
                  Text(L.t(options[i].$2), style: TextStyle(color: p.mut, fontSize: 11.5)),
                ])),
                SizedBox(width: 26, child: i == sel ? Icon(Icons.check_rounded, size: 19, color: p.a) : null),
              ]),
            ),
          ),
      ],
    );
    if (r != null && r != sel) onChanged(r);
  }

  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    final pill = GlobalKey();
    final cur = options[sel.clamp(0, options.length - 1)];
    return RowCard(margin: margin, onTap: () => _pick(c, pill), child: Row(children: [
      Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text(L.t(title), style: TextStyle(color: p.tx, fontSize: 15, fontWeight: FontWeight.bold)),
        Text(L.t(cur.$2), style: TextStyle(color: p.mut, fontSize: 12)),
      ])),
      const SizedBox(width: 10),
      Container(
        key: pill, height: 34, padding: const EdgeInsets.only(left: 14, right: 8),
        decoration: BoxDecoration(color: p.a.withOpacity(p.dark ? .22 : .12), borderRadius: BorderRadius.circular(17)),
        child: Row(mainAxisSize: MainAxisSize.min, children: [
          Text(L.t(cur.$1), style: TextStyle(color: p.a, fontSize: 14, fontWeight: FontWeight.bold)),
          const SizedBox(width: 4),
          Icon(Icons.keyboard_arrow_down_rounded, size: 20, color: p.a),
        ]),
      ),
    ]));
  }
}
