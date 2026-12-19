import 'package:flutter/material.dart';

/// Text in which every flag emoji is drawn as a flat rounded flag picture (assets/flags/<code>.webp, Twemoji, CC-BY 4.0).
/// Only what is drawn changes: the server name itself keeps the emoji.
class FlagText extends StatelessWidget {
  final String text;
  final TextStyle style;
  final int? maxLines;
  final TextAlign? textAlign;
  const FlagText(this.text, {super.key, required this.style, this.maxLines, this.textAlign});

  /// (start, end, code) of every flag: two regional indicator letters, or a tag sequence (England, Scotland, Wales).
  static List<(int, int, String)> find(String s) {
    final runes = s.runes.toList();
    final out = <(int, int, String)>[];
    var pos = 0;                                   // UTF-16 position of runes[i]
    int width(int r) => r > 0xFFFF ? 2 : 1;
    bool letter(int r) => r >= 0x1F1E6 && r <= 0x1F1FF;
    for (var i = 0; i < runes.length; i++) {
      final r = runes[i];
      var last = i;
      String? code;
      if (letter(r) && i + 1 < runes.length && letter(runes[i + 1])) {
        code = String.fromCharCodes([r - 0x1F1E6 + 0x61, runes[i + 1] - 0x1F1E6 + 0x61]);
        last = i + 1;
      } else if (r == 0x1F3F4) {
        final tag = <int>[];
        for (var j = i + 1; j < runes.length; j++) {
          if (runes[j] == 0xE007F) { code = String.fromCharCodes(tag); last = j; break; }
          if (runes[j] < 0xE0061 || runes[j] > 0xE007A) break;
          tag.add(runes[j] - 0xE0000);
        }
      }
      var len = 0;
      for (var j = i; j <= last; j++) { len += width(runes[j]); }
      if (code != null) out.add((pos, pos + len, code));
      pos += len;
      i = last;
    }
    return out;
  }

  @override
  Widget build(BuildContext c) {
    final flags = find(text);
    if (flags.isEmpty) return Text(text, maxLines: maxLines, textAlign: textAlign, overflow: maxLines == null ? null : TextOverflow.ellipsis, style: style);
    final h = (style.fontSize ?? 14) * 0.92;
    final spans = <InlineSpan>[];
    var at = 0;
    for (final (start, end, code) in flags) {
      if (start > at) spans.add(TextSpan(text: text.substring(at, start)));
      spans.add(WidgetSpan(alignment: PlaceholderAlignment.middle, child: Padding(padding: const EdgeInsets.only(right: 1),
          child: Image.asset('assets/flags/$code.webp', height: h, width: h * 108 / 78, filterQuality: FilterQuality.medium,
              errorBuilder: (_, __, ___) => Text(text.substring(start, end), style: style)))));   // no picture: the emoji stays
      at = end;
    }
    if (at < text.length) spans.add(TextSpan(text: text.substring(at)));
    return Text.rich(TextSpan(children: spans), maxLines: maxLines, textAlign: textAlign, overflow: maxLines == null ? null : TextOverflow.ellipsis, style: style);
  }
}
