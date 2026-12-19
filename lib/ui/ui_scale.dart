import 'package:flutter/material.dart';

/// Keeps the app the same compact size on every iPhone (same idea as UiScale.kt on Android).
///  - Screen narrower than [designWidth] points (Display Zoom, iPhone SE): everything is laid out [designWidth] wide and
///    drawn a little smaller (at most by 25%).
///  - "Larger Text" in iOS settings: limited to the normal size. A smaller text size chosen by the user is kept.
/// It wraps the Navigator, so sheets, dialogs, menus and toasts follow too. Wide iPhones with normal text are not changed.
class UiScale extends StatelessWidget {
  final Widget child;
  const UiScale({super.key, required this.child});

  static const double designWidth = 360, minRatio = .75, maxText = 1;

  /// How much smaller the app is drawn; 1 = unchanged.
  static double ratio(double shortestSide) =>
      shortestSide <= 0 || shortestSide >= designWidth ? 1 : (shortestSide / designWidth).clamp(minRatio, 1.0).toDouble();

  @override
  Widget build(BuildContext c) {
    final m = MediaQuery.of(c);
    final r = ratio(m.size.shortestSide);
    final size = m.size / r;
    // always the same widgets, also for r == 1: the Navigator below never loses its state
    return MediaQuery(
      data: m.copyWith(
        size: size,
        devicePixelRatio: m.devicePixelRatio * r,
        textScaler: m.textScaler.clamp(maxScaleFactor: maxText),
        padding: m.padding / r,
        viewPadding: m.viewPadding / r,
        viewInsets: m.viewInsets / r,
        systemGestureInsets: m.systemGestureInsets / r,
      ),
      child: FittedBox(fit: BoxFit.fill, child: SizedBox(width: size.width, height: size.height, child: child)),
    );
  }

  /// A finger position on the screen -> the position inside the (scaled) app, for menus opened at the finger.
  static Offset local(BuildContext c, Offset global) {
    final box = Navigator.of(c).overlay?.context.findRenderObject();
    return box is RenderBox ? box.globalToLocal(global) : global;
  }
}

/// One line of text that shrinks a little (down to [min]) when space is short; still too long: "…" or up to [maxLines].
/// Not for places that ask for intrinsic sizes (popup menus, alert dialogs).
class FitText extends StatelessWidget {
  final String text;
  final TextStyle style;
  final int maxLines;
  final TextAlign? textAlign;
  final double min;
  const FitText(this.text, {super.key, required this.style, this.maxLines = 1, this.textAlign, this.min = .72});

  @override
  Widget build(BuildContext c) => LayoutBuilder(builder: (c, box) {
        final full = DefaultTextStyle.of(c).style.merge(style);
        var k = 1.0;
        if (box.hasBoundedWidth && text.isNotEmpty) {
          final tp = TextPainter(text: TextSpan(text: text, style: full), maxLines: 1,
              textDirection: Directionality.of(c), textScaler: MediaQuery.textScalerOf(c))..layout();
          final need = tp.width + 1;
          tp.dispose();
          if (need > box.maxWidth) k = (box.maxWidth / need).clamp(min, 1.0).toDouble();
        }
        return Text(text, maxLines: maxLines, overflow: TextOverflow.ellipsis, textAlign: textAlign,
            style: full.copyWith(fontSize: (full.fontSize ?? 14) * k));
      });
}
