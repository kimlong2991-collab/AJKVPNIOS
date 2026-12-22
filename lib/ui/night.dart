import 'dart:ui' as ui;
import 'package:flutter/material.dart';
import '../store.dart';
import '../theme.dart';

/// The parts of the "AnajakVPN" theme that are more than colours (port of Android's NightLook.kt): glass cards, night
/// sheets, coloured menu icons, the glossy power button and its font. Every other theme is left as it is.
class Night {
  static bool on(Palette p) => p.id == anajakId;

  static const gold = Color(0xFFFFD600), line = Color(0xFF232A38);

  /// Power button: red = off, amber = connecting, green = on.
  static const orb1 = [Color(0xFFEF4444), Color(0xFFF59E0B), Color(0xFF44E286)];
  static const orb2 = [Color(0xFFFF6B6B), Color(0xFFFFD54A), Color(0xFF2FCB6F)];

  /// 0 = off, 1 = connecting, 2 = on.
  static int mood(VpnStatus s) => s == VpnStatus.connected ? 2 : s == VpnStatus.connecting ? 1 : 0;

  /// Dangrek, Khmer + Latin (assets/fonts/anajak.ttf, SIL Open Font License); null = the system font.
  static String? font(Palette p) => on(p) ? 'Dangrek' : null;

  /// A card: glass in this theme, a plain rounded box in the others.
  static Decoration card(Palette p, double r) =>
      on(p) ? GlassDecoration(p.card.opacity, r) : BoxDecoration(borderRadius: BorderRadius.circular(r), color: p.card);

  /// Small header buttons: a soft sheen with a hairline.
  static final BoxDecoration tile = BoxDecoration(borderRadius: BorderRadius.circular(12),
      gradient: const LinearGradient(begin: Alignment.topCenter, end: Alignment.bottomCenter, colors: [Color(0x24FFFFFF), Color(0x0AFFFFFF)]),
      border: Border.all(color: const Color(0x2EFFFFFF)));

  /// Bottom sheets, the footer and the side menu.
  static BoxDecoration sheet(BorderRadius r) => BoxDecoration(borderRadius: r, border: Border.all(color: line),
      gradient: const LinearGradient(begin: Alignment.topCenter, end: Alignment.bottomCenter, colors: [Color(0xFF0B0E14), Color(0xFF161B25)]));

  /// Each menu entry has its own colour.
  static Color icon(Palette p, IconData i) {
    if (!on(p)) return p.a;
    if (i == Icons.content_paste) return const Color(0xFF38BDF8);
    if (i == Icons.inbox_outlined) return const Color(0xFF2DD4BF);
    if (i == Icons.add) return const Color(0xFF22D3EE);
    if (i == Icons.palette_outlined) return const Color(0xFFC084FC);
    if (i == Icons.tune) return const Color(0xFFF3B94D);
    return const Color(0xFF5B8CFF);
  }
}

/// Dark glass: a light edge from the upper left that fades out, and a reflection along the top.
class GlassDecoration extends Decoration {
  final double alpha, radius;
  const GlassDecoration(this.alpha, this.radius);

  @override
  BoxPainter createBoxPainter([VoidCallback? onChanged]) => _GlassPainter(this);

  @override
  Path getClipPath(Rect rect, TextDirection textDirection) => Path()..addRRect(RRect.fromRectAndRadius(rect, Radius.circular(radius)));

  @override
  bool operator ==(Object other) => other is GlassDecoration && other.alpha == alpha && other.radius == radius;
  @override
  int get hashCode => Object.hash(alpha, radius);
}

class _GlassPainter extends BoxPainter {
  final GlassDecoration d;
  _GlassPainter(this.d);

  @override
  void paint(Canvas canvas, Offset offset, ImageConfiguration configuration) {
    final size = configuration.size;
    if (size == null || size.isEmpty) return;
    final r = offset & size;
    canvas.drawRRect(RRect.fromRectAndRadius(r, Radius.circular(d.radius)), Paint()
      ..shader = ui.Gradient.linear(r.topLeft, r.bottomRight, [const Color(0xFF101218).withOpacity(d.alpha), const Color(0xFF1A1C24).withOpacity(d.alpha)]));
    canvas.drawRRect(RRect.fromRectAndRadius(r.deflate(.5), Radius.circular(d.radius - .5)), Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1
      ..shader = ui.Gradient.linear(r.topLeft, r.bottomRight,
          const [Color(0x66FFFFFF), Color(0x1CFFFFFF), Color(0x10FFFFFF), Color(0x3DFFFFFF)], const [0.0, .35, .65, 1.0]));
    final a = Offset(r.left + r.width * .08, r.top + .5), b = Offset(r.left + r.width * .92, r.top + .5);
    canvas.drawLine(a, b, Paint()
      ..strokeWidth = 1
      ..shader = ui.Gradient.linear(a, b, const [Color(0x00FFFFFF), Color(0x59FFFFFF), Color(0x00FFFFFF)], const [0.0, .5, 1.0]));
  }
}

/// Light at the upper left and a shade along the bottom of the round power button.
class OrbShine extends CustomPainter {
  const OrbShine();
  @override
  void paint(Canvas cv, Size s) {
    final c = Offset(s.width / 2, s.height / 2), r = s.shortestSide / 2;
    cv.drawCircle(c, r, Paint()..shader = ui.Gradient.radial(Offset(s.width * .32, s.height * .25), s.width * .41, const [Color(0x73FFFFFF), Color(0x00FFFFFF)]));
    cv.drawCircle(c, r, Paint()..shader = ui.Gradient.linear(Offset(0, s.height * .6), Offset(0, s.height), const [Color(0x00000000), Color(0x4D000000)]));
  }
  @override
  bool shouldRepaint(OrbShine old) => false;
}
