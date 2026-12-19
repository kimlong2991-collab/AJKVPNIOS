import 'package:flutter/material.dart';
import '../l10n.dart';
import '../theme.dart';
import 'widgets.dart';

const _langs = [(L.km, 'kh', 'ខ្មែរ'), (L.en, 'gb', 'English')];

Widget _flag(String code, double w, double h, double r) => ClipRRect(borderRadius: BorderRadius.circular(r),
    child: Image.asset('assets/flags/$code.webp', width: w, height: h, fit: BoxFit.cover, filterQuality: FilterQuality.medium));

/// Menu row: only the current language (flag + name). A tap opens [LanguageSheet].
class LangRow extends StatelessWidget {
  final VoidCallback onTap;
  const LangRow({super.key, required this.onTap});
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    final cur = _langs.firstWhere((l) => l.$1 == L.lang);
    return InkWell(borderRadius: BorderRadius.circular(14), onTap: onTap,
        child: Padding(padding: const EdgeInsets.fromLTRB(10, 8, 12, 8), child: Row(children: [
          Container(width: 34, height: 34, alignment: Alignment.center, decoration: BoxDecoration(color: p.card2, borderRadius: BorderRadius.circular(11)),
              child: _flag(cur.$2, 21, 14, 3)),
          const SizedBox(width: 12),
          Expanded(child: Text(cur.$3, style: TextStyle(color: p.tx, fontSize: 14.5))),
          Text('›', style: TextStyle(color: p.mut, fontSize: 20)),
        ])));
  }
}

/// Choose the app language: both choices on one soft surface, the chosen one tinted and ticked. No borders.
class LanguageSheet extends StatelessWidget {
  final ValueChanged<String> onPick;
  const LanguageSheet(this.onPick, {super.key});
  @override
  Widget build(BuildContext c) {
    final p = c.pal;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      sheetTitle(c, 'Language'),
      const SizedBox(height: 8),
      Container(padding: const EdgeInsets.all(4), decoration: BoxDecoration(color: p.card2, borderRadius: BorderRadius.circular(16)),
        child: Column(children: [
          for (final (code, flag, name) in _langs)
            GestureDetector(behavior: HitTestBehavior.opaque, onTap: () { Navigator.pop(c); if (code != L.lang) onPick(code); },
              child: Container(height: 50, padding: const EdgeInsets.symmetric(horizontal: 14),
                decoration: BoxDecoration(borderRadius: BorderRadius.circular(12),
                    gradient: code == L.lang ? LinearGradient(colors: [p.a.withOpacity(.16), p.b.withOpacity(.09)]) : null),
                child: Row(children: [
                  _flag(flag, 30, 20, 4), const SizedBox(width: 14),
                  Expanded(child: Text(name, style: TextStyle(color: p.tx, fontSize: 14.5, fontWeight: code == L.lang ? FontWeight.bold : FontWeight.normal))),
                  if (code == L.lang) Container(width: 20, height: 20, decoration: BoxDecoration(shape: BoxShape.circle, gradient: p.grad),
                      child: const Icon(Icons.check_rounded, size: 14, color: Colors.white)),
                ]))),
        ])),
    ]);
  }
}
