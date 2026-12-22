import 'dart:math' as math;
import 'dart:ui' as ui;
import 'package:flutter/painting.dart';

/// The pictures of the holiday themes, drawn in code (port of Android's HolidayArt.kt): sky, a scene standing on the ground
/// line, a garland along the top edge and moving things in between (snow / fireworks / sky lanterns / flowers).
///
/// The scene and the garland never change, so they are drawn once into two images; a frame only draws those and the moving
/// things. Every position is worked out from the time alone, so there is no state to update.
enum Holiday { christmas, newYear, chinese, khmer }

/// The scene that belongs to a theme id, or null for an ordinary colour theme.
Holiday? holidayOf(String themeId) => switch (themeId) {
      'christmas' => Holiday.christmas,
      'newyear' => Holiday.newYear,
      'chinese' => Holiday.chinese,
      'khmer' => Holiday.khmer,
      _ => null,
    };

const double _tau = math.pi * 2;

/// The same "random" number 0..1 for the same input.
double _rnd(int i, int k) {
  final double v = math.sin(i * 127.1 + k * 311.7) * 43758.5453;
  return v - v.floorToDouble();
}

double _wrap(double v, double m) => v - (v / m).floorToDouble() * m;
Color _fade(Color c, double a) => c.withOpacity(a.clamp(0.0, 1.0));

const List<Color> _lights = [Color(0xFFFF5A6E), Color(0xFFFFD36B), Color(0xFF58C79A), Color(0xFF7CC8F2)];
const List<Color> _flags = [Color(0xFF1F4FA8), Color(0xFFD8323C), Color(0xFFF3A81C), Color(0xFF2E9A6B)];
const List<Color> _burst = [Color(0xFFFFD36B), Color(0xFFFF7AB8), Color(0xFF7CC8F2), Color(0xFF9BE07A), Color(0xFFFF9A5A), Color(0xFFB79CFF)];
const Color _white = Color(0xFFFFFFFF);
const Color _gold = Color(0xFFF3BE55);

class HolidayArt {
  final Holiday kind;
  HolidayArt(this.kind);

  static const double sceneH = 210;
  static const double topH = 40;
  static const double lift = 11; // the garland hangs a little into the status bar, clear of the title

  double w = 0;
  double h = 0;
  double dpr = 0;
  ui.Image? scene;
  ui.Image? top;
  final List<ui.Image> sprites = [];
  final Paint f = Paint();
  final Paint s = Paint();
  final Paint img = Paint();

  /// Makes the images for this screen width; the height can change freely.
  void size(double nw, double nh, double nd) {
    h = nh;
    if (nw == w && nd == dpr && scene != null) return;
    w = nw;
    dpr = nd;
    s.style = PaintingStyle.stroke;
    s.strokeCap = StrokeCap.round;
    s.strokeJoin = StrokeJoin.round;
    img.filterQuality = FilterQuality.medium;
    free();
    scene = shot(w, sceneH, drawScene);
    top = shot(w, topH, drawTop);
    makeSprites();
  }

  void free() {
    scene?.dispose();
    top?.dispose();
    scene = null;
    top = null;
    for (final x in sprites) {
      x.dispose();
    }
    sprites.clear();
  }

  ui.Image shot(double wd, double ht, void Function(Canvas) paint) {
    final ui.PictureRecorder rec = ui.PictureRecorder();
    final Canvas cv = Canvas(rec);
    cv.scale(dpr, dpr);
    paint(cv);
    final ui.Picture pic = rec.endRecording();
    final ui.Image out = pic.toImageSync(math.max(1, (wd * dpr).ceil()), math.max(1, (ht * dpr).ceil()));
    pic.dispose();
    return out;
  }

  List<Color> skyColors() {
    if (kind == Holiday.christmas) return const [Color(0xFF071521), Color(0xFF0E2A3A), Color(0xFF1D4759)];
    if (kind == Holiday.newYear) return const [Color(0xFF070818), Color(0xFF12143A), Color(0xFF3A2560)];
    if (kind == Holiday.chinese) return const [Color(0xFF2A060C), Color(0xFF4A0C15), Color(0xFF7D1A1C)];
    return const [Color(0xFFFFF3D2), Color(0xFFFFEBC2), Color(0xFFFFD79A)];
  }

  Color groundColor() {
    if (kind == Holiday.christmas) return const Color(0xFFE3F0F4);
    if (kind == Holiday.newYear) return const Color(0xFF33265F);
    if (kind == Holiday.chinese) return const Color(0xFF8C1A1E);
    return const Color(0xFF3F9FB0);
  }

  /// One frame. [topPad] = height of the status bar, [ground] = where the scene stands (top of the footer), [t] = seconds,
  /// [backdrop] = false over a wallpaper: only the garland and the moving things are drawn then.
  void draw(Canvas cv, double topPad, double ground, double t, bool backdrop, bool moving) {
    final ui.Image? sc = scene;
    final ui.Image? tp = top;
    if (sc == null || tp == null) return;
    if (backdrop) {
      f.shader = ui.Gradient.linear(const Offset(0, 0), Offset(0, h), skyColors(), const [0.0, 0.5, 1.0]);
      f.color = _white;
      cv.drawRect(Rect.fromLTRB(0, 0, w, h), f);
      f.shader = null;
      behind(cv, ground, t);
      picture(cv, sc, ground - sceneH, sceneH);
      f.color = groundColor(); // behind the footer's round corners
      box(cv, 0, ground - 1, w, ground + 40, 0);
    }
    if (moving) {
      if (kind == Holiday.christmas) snow(cv, t);
      if (kind == Holiday.newYear) {
        fireworks(cv, t, ground);
        confetti(cv, t);
      }
      if (kind == Holiday.chinese) {
        lanterns(cv, t);
        fall(cv, t, 14);
      }
      if (kind == Holiday.khmer) fall(cv, t, 22);
    }
    picture(cv, tp, topPad - lift, topH);
    cv.save();
    cv.translate(0, topPad - lift);
    twinkle(cv, t);
    cv.restore();
  }

  void picture(Canvas cv, ui.Image im, double y, double ht) {
    img.color = _white;
    cv.drawImageRect(im, Rect.fromLTRB(0, 0, im.width.toDouble(), im.height.toDouble()), Rect.fromLTRB(0, y, im.width / dpr, y + im.height / dpr), img);
  }

  // ---------------------------------------------------------------- helpers
  void oval(Canvas cv, double x, double y, double rx, double ry) {
    cv.drawOval(Rect.fromLTRB(x - rx, y - ry, x + rx, y + ry), f);
  }

  void dot(Canvas cv, double x, double y, double r) {
    cv.drawCircle(Offset(x, y), r, f);
  }

  void box(Canvas cv, double x, double y, double x2, double y2, double r) {
    if (r > 0) {
      cv.drawRRect(RRect.fromRectAndRadius(Rect.fromLTRB(x, y, x2, y2), Radius.circular(r)), f);
    } else {
      cv.drawRect(Rect.fromLTRB(x, y, x2, y2), f);
    }
  }

  void line(Canvas cv, double x, double y, double x2, double y2) {
    cv.drawLine(Offset(x, y), Offset(x2, y2), s);
  }

  void shape(Canvas cv, Color color, void Function(Path) build) {
    final Path p = Path();
    build(p);
    p.close();
    f.color = color;
    cv.drawPath(p, f);
  }

  void stroke(Canvas cv, Color color, double width, void Function(Path) build) {
    final Path p = Path();
    build(p);
    s.color = color;
    s.strokeWidth = width;
    cv.drawPath(p, s);
  }

  void disc(Canvas cv, double x, double y, double r, List<Color> colors, List<double> stops) {
    f.shader = ui.Gradient.radial(Offset(x, y), r, colors, stops);
    f.color = _white;
    dot(cv, x, y, r);
    f.shader = null;
  }

  /// A smooth land line that repeats every 400 points, so iPads and landscape get a full ground too.
  void land(Canvas cv, Color color, double y, double amp, double shift) {
    shape(cv, color, (Path p) {
      p.moveTo(0, sceneH);
      double x = 0;
      while (x <= w + 8) {
        p.lineTo(x, y + amp * math.sin((x + shift) / 400 * _tau) + amp * .45 * math.sin((x + shift) / 200 * _tau + 1));
        x += 8;
      }
      p.lineTo(w + 8, sceneH);
    });
  }

  /// Runs [paint] once per 400 points of width (once, centred, on an iPhone).
  void tiles(Canvas cv, void Function() paint) {
    final int n = math.max(1, (w / 400).round());
    final double from = (w - n * 400.0) / 2;
    for (int i = 0; i < n; i++) {
      cv.save();
      cv.translate(from + i * 400.0, 0);
      paint();
      cv.restore();
    }
  }

  // ---------------------------------------------------------------- scenes (once)
  void drawScene(Canvas cv) {
    if (kind == Holiday.christmas) christmas(cv);
    if (kind == Holiday.newYear) city(cv);
    if (kind == Holiday.chinese) pagoda(cv);
    if (kind == Holiday.khmer) angkor(cv);
  }

  void pine(Canvas cv, double x, double y, double ht, Color color, bool snowy) {
    f.color = const Color(0xFF4A2C22);
    box(cv, x - ht * .035, y - 4, x + ht * .035, y + ht * .07, 0);
    const List<double> ks = [1, .74, .48];
    const List<double> tiers = [.5, .4, .34];
    for (int i = 0; i < 3; i++) {
      final double b = y - ht * (1 - ks[i]) * .92;
      final double ww = ht * .3 * (.45 + .55 * ks[i]);
      final double q = ht * tiers[i];
      final double tp = b - q;
      shape(cv, color, (Path p) {
        p.moveTo(x, tp);
        p.lineTo(x + ww, b);
        p.quadraticBezierTo(x, b + ht * .06, x - ww, b);
      });
      if (snowy) {
        shape(cv, const Color(0xFFDCEBF0), (Path p) {
          p.moveTo(x, tp);
          p.lineTo(x + ww * .42, b - q * .58);
          p.quadraticBezierTo(x + ww * .1, b - q * .4, x - ww * .05, b - q * .6);
          p.quadraticBezierTo(x - ww * .2, b - q * .44, x - ww * .42, b - q * .58);
        });
      }
    }
  }

  void star(Canvas cv, double x, double y, double r, Color color) {
    shape(cv, color, (Path p) {
      for (int i = 0; i < 10; i++) {
        final double a = -math.pi / 2 + i * _tau / 10;
        final double q = i % 2 == 0 ? r : r * .45;
        if (i == 0) {
          p.moveTo(x + math.cos(a) * q, y + math.sin(a) * q);
        } else {
          p.lineTo(x + math.cos(a) * q, y + math.sin(a) * q);
        }
      }
    });
  }

  void cabin(Canvas cv) {
    f.color = const Color(0xFF6D5248);
    box(cv, 43, -22, 52, 0, 0);
    f.color = const Color(0xFFDCEBF0);
    box(cv, 41, -25, 54, -20, 2);
    disc(cv, 32, 30, 46, const [Color(0x55FFCF70), Color(0x00FFCF70)], const [0.0, 1.0]);
    f.color = const Color(0xFF6A3728);
    box(cv, 4, 12, 60, 46, 0);
    s.color = const Color(0x33000000);
    s.strokeWidth = 1.4;
    line(cv, 4, 23, 60, 23);
    line(cv, 4, 34, 60, 34);
    shape(cv, const Color(0xFFDCEBF0), (Path p) {
      p.moveTo(-8, 15);
      p.lineTo(32, -21);
      p.lineTo(72, 15);
      p.quadraticBezierTo(65, 19, 58, 13);
      p.lineTo(32, -9);
      p.lineTo(6, 13);
      p.quadraticBezierTo(0, 19, -8, 15);
    });
    f.color = const Color(0xFFFFD978);
    box(cv, 11, 22, 23, 33, 1);
    box(cv, 41, 22, 53, 33, 1);
    s.color = const Color(0xFF5A2D20);
    s.strokeWidth = 1.3;
    line(cv, 17, 22, 17, 33);
    line(cv, 11, 27.5, 23, 27.5);
    line(cv, 47, 22, 47, 33);
    line(cv, 41, 27.5, 53, 27.5);
    f.color = const Color(0xFFB51E35);
    box(cv, 27, 24, 37, 46, 1);
    s.color = const Color(0xFF7FD0A4);
    s.strokeWidth = 1.6;
    cv.drawCircle(const Offset(32, 31), 2.6, s);
  }

  void christmas(Canvas cv) {
    land(cv, const Color(0xFF1C4152), 122, 9, 60);
    tiles(cv, () {
      for (int i = 0; i < 15; i++) {
        pine(cv, i * 27.0 + _rnd(i, 1) * 14, 124 + _rnd(i, 2) * 8, 24 + _rnd(i, 3) * 18, const Color(0xFF17414B), false);
      }
    });
    land(cv, const Color(0xFF2C5C6D), 160, 7, 210);
    tiles(cv, () {
      cv.save();
      cv.translate(264, 128);
      cabin(cv);
      cv.restore();
      pine(cv, 30, 176, 84, const Color(0xFF0E4A3C), true);
      pine(cv, 72, 184, 58, const Color(0xFF15604D), true);
      pine(cv, 362, 178, 92, const Color(0xFF0E4A3C), true);
      pine(cv, 394, 186, 58, const Color(0xFF15604D), true);
      pine(cv, 160, 184, 112, const Color(0xFF17694F), true); // the big tree, with lights
      for (int i = 0; i < 15; i++) {
        final double k = i / 15;
        f.color = _lights[i % 4];
        dot(cv, 160 + math.sin(i * 2.4) * 25 * (1 - k * .84), 178 - k * 76, 2.3);
      }
      star(cv, 160, 90, 8, const Color(0xFFFFD36B));
    });
    land(cv, const Color(0xFFE3F0F4), 188, 5, 130);
  }

  /// January to June: this year; later: the year that is coming.
  static int yearShown() {
    final DateTime n = DateTime.now();
    return n.month >= 7 ? n.year + 1 : n.year;
  }

  void yearText(Canvas cv) {
    final TextPainter tp = TextPainter(
      textDirection: TextDirection.ltr,
      text: TextSpan(
        text: '${yearShown()}',
        style: TextStyle(
          fontSize: 58,
          height: 1,
          fontWeight: FontWeight.w800,
          foreground: Paint()..shader = ui.Gradient.linear(const Offset(0, 8), const Offset(0, 60), const [Color(0xFFFFF0C2), Color(0xFFF2B33D)]),
        ),
      ),
    )..layout();
    tp.paint(cv, Offset(200 - tp.width / 2, 8));
    tp.dispose();
  }

  void city(Canvas cv) {
    tiles(cv, () {
      yearText(cv);
    });
    for (int layer = 0; layer < 2; layer++) {
      final Color body = layer == 0 ? const Color(0xFF2C2358) : const Color(0xFF141433);
      double x = -6;
      int i = layer * 100;
      while (x < w) {
        final double bw = 22 + _rnd(i, 1) * 20;
        final double bh = layer == 0 ? 62 + _rnd(i, 2) * 52 : 34 + _rnd(i, 2) * 52;
        final double x0 = x;
        final double y0 = 178 - bh;
        f.color = body;
        box(cv, x0, y0, x0 + bw, 182, 0);
        final int roofKind = (_rnd(i, 3) * 4).floor();
        if (roofKind == 0) {
          box(cv, x0 + bw / 2 - 1, y0 - 14, x0 + bw / 2 + 1, y0, 0);
          f.color = const Color(0xFFFF6B8B);
          dot(cv, x0 + bw / 2, y0 - 14, 1.6);
        }
        if (roofKind == 1) box(cv, x0 + bw * .22, y0 - 7, x0 + bw * .78, y0, 0);
        if (roofKind == 2) {
          shape(cv, body, (Path p) {
            p.moveTo(x0, y0 + 1);
            p.lineTo(x0 + bw / 2, y0 - 12);
            p.lineTo(x0 + bw, y0 + 1);
          });
        }
        if (layer == 1) windows(cv, i, x0, y0, bw);
        x += layer == 0 ? bw + 1 : bw + 3 + _rnd(i, 4) * 6;
        i++;
      }
    }
    // river with the lights in it
    f.shader = ui.Gradient.linear(const Offset(0, 178), const Offset(0, sceneH), const [Color(0xFF1B1A45), Color(0xFF33265F)]);
    f.color = _white;
    box(cv, 0, 178, w, sceneH, 0);
    f.shader = null;
    final int n = (w / 9).floor();
    for (int i = 0; i < n; i++) {
      f.color = _fade(i % 3 == 0 ? const Color(0xFFFF8FC0) : const Color(0xFFFFD36B), .2 + _rnd(i, 8) * .35);
      final double y = 183 + _rnd(i, 7) * 22;
      final double x = i * 9.0 + _rnd(i, 6) * 8;
      box(cv, x, y, x + 5 + _rnd(i, 9) * 11, y + 1.3, .6);
    }
  }

  void windows(Canvas cv, int i, double x, double y0, double bw) {
    double wy = y0 + 6;
    int n = 0;
    while (wy < 172) {
      double wx = x + 4;
      while (wx < x + bw - 5) {
        if (_rnd(i * 31 + n, 5) > .5) {
          f.color = _rnd(n, i) > .3 ? const Color(0xCCFFD983) : const Color(0xAA8FB8FF);
          box(cv, wx, wy, wx + 3, wy + 4, .6);
        }
        wx += 6.5;
        n++;
      }
      wy += 8;
    }
  }

  /// Curved temple roof: [half] width at the eaves, [ht] high, ends turned up.
  void roof(Canvas cv, double y, double half, double ht) {
    shape(cv, const Color(0xFF8E1B1F), (Path p) {
      p.moveTo(-half - 6, y - 5);
      p.quadraticBezierTo(-half * .55, y - 1, -half * .42, y - ht);
      p.lineTo(half * .42, y - ht);
      p.quadraticBezierTo(half * .55, y - 1, half + 6, y - 5);
      p.quadraticBezierTo(half, y + 2, half - 4, y + 2);
      p.lineTo(-half + 4, y + 2);
      p.quadraticBezierTo(-half, y + 2, -half - 6, y - 5);
    });
    stroke(cv, _gold, 1.5, (Path p) {
      p.moveTo(-half - 6, y - 5);
      p.quadraticBezierTo(-half, y + 2, -half + 4, y + 2);
      p.lineTo(half - 4, y + 2);
      p.quadraticBezierTo(half, y + 2, half + 6, y - 5);
    });
  }

  void tower(Canvas cv, double x, double k) {
    cv.save();
    cv.translate(x, 184);
    cv.scale(k, k);
    double y = 0;
    for (int i = 0; i < 5; i++) {
      final double half = 31 - i * 4.4;
      final double wall = 15 - i * .8;
      f.color = const Color(0xFF5E1015);
      box(cv, -half * .74, y - wall, half * .74, y + 1, 0);
      f.color = const Color(0xFFFFCB62);
      for (int q = -1; q < 2; q++) {
        box(cv, q * half * .44 - 2.6, y - wall + 4, q * half * .44 + 2.6, y - 2, 1.4);
      }
      y -= wall;
      roof(cv, y, half, 9);
      y -= 8;
    }
    f.color = const Color(0xFF8E1B1F);
    box(cv, -1.2, y - 15, 1.2, y, 0);
    dot(cv, 0, y - 6, 3);
    dot(cv, 0, y - 15, 1.9);
    cv.restore();
  }

  void pagoda(Canvas cv) {
    tiles(cv, () {
      disc(cv, 200, 84, 96, const [Color(0xFFFFC95E), Color(0xFFF39A35), Color(0x00F39A35)], const [0.0, 0.6, 0.62]);
    });
    land(cv, const Color(0xFF6B1418), 134, 15, 20);
    land(cv, const Color(0xFF551016), 156, 10, 190);
    tiles(cv, () {
      tower(cv, 62, .56);
      tower(cv, 338, .56);
      tower(cv, 200, 1);
    });
    // waves of lucky clouds
    const List<double> rings = [17, 12.6, 8.2, 3.8];
    for (int row = 0; row < 3; row++) {
      double x = row % 2 == 0 ? 0.0 : 17.0;
      while (x < w + 34) {
        for (int q = 0; q < 4; q++) {
          f.color = q % 2 == 0 ? const Color(0xFFF0B64E) : const Color(0xFF8C1A1E);
          dot(cv, x, 194 + row * 11.0, rings[q]);
        }
        x += 34;
      }
    }
    // plum branch from the right edge
    cv.save();
    cv.translate(w, 24);
    stroke(cv, const Color(0xFF2B0709), 4, (Path p) {
      p.moveTo(6, -6);
      p.quadraticBezierTo(-30, 10, -58, 4);
    });
    stroke(cv, const Color(0xFF2B0709), 2.4, (Path p) {
      p.moveTo(-30, 6);
      p.quadraticBezierTo(-46, 22, -70, 26);
      p.moveTo(-58, 4);
      p.quadraticBezierTo(-76, -2, -88, 6);
    });
    const List<List<double>> plum = [[-24, 2, 6.5], [-46, 17, 5.5], [-60, 2, 7], [-70, 26, 5], [-88, 6, 5], [-36, -4, 4.6]];
    for (final q in plum) {
      flower(cv, q[0], q[1], q[2]);
    }
    cv.restore();
  }

  /// Plum flower: five round petals around a golden heart.
  void flower(Canvas cv, double x, double y, double r) {
    f.color = const Color(0xFFFFB3BE);
    for (int i = 0; i < 5; i++) {
      final double a = i * _tau / 5 - math.pi / 2;
      dot(cv, x + math.cos(a) * r * .62, y + math.sin(a) * r * .62, r * .62);
    }
    f.color = const Color(0xFFFFD36B);
    dot(cv, x, y, r * .3);
  }

  /// One tower of Angkor Wat: a lotus bud built from ledges.
  void prasat(Canvas cv, double x, double base, double half, double ht) {
    final double step = ht / 9;
    for (int i = 0; i < 9; i++) {
      final double k = i / 9;
      final double hw = half * (1 - math.pow(k, 2.1).toDouble()) * (i == 0 ? .92 : 1.0);
      final double y = base - ht * k;
      box(cv, x - hw, y - step * .62, x + hw, y + .6, 1);
      box(cv, x - hw * .88, y - step - .4, x + hw * .88, y - step * .5, 0);
    }
    shape(cv, f.color, (Path p) {
      p.moveTo(x - 3, base - ht);
      p.quadraticBezierTo(x, base - ht - 4, x, base - ht - 13);
      p.quadraticBezierTo(x, base - ht - 4, x + 3, base - ht);
    });
  }

  void temple(Canvas cv, Color color, Color dark) {
    f.color = color;
    prasat(cv, 200, 118, 17, 66);
    prasat(cv, 158, 124, 12.5, 47);
    prasat(cv, 242, 124, 12.5, 47);
    prasat(cv, 112, 132, 10.5, 37);
    prasat(cv, 288, 132, 10.5, 37);
    box(cv, 176, 114, 224, 134, 0);
    box(cv, 142, 122, 258, 138, 0);
    box(cv, 96, 131, 304, 146, 0);
    box(cv, 60, 139, 340, 150, 0);
    f.color = dark; // gallery openings and the gate
    double x = 68;
    while (x < 334) {
      if ((x - 197.5).abs() > 16) box(cv, x, 142, x + 4, 150, 1.6);
      x += 9;
    }
    x = 104;
    while (x < 296) {
      if ((x - 198).abs() > 18) box(cv, x, 133.5, x + 3.4, 138.5, 1.4);
      x += 9;
    }
    box(cv, 194, 130, 206, 150, 5);
  }

  void palm(Canvas cv, double x, double y, double ht) {
    stroke(cv, const Color(0xFF7A4A22), 3, (Path p) {
      p.moveTo(x, y);
      p.quadraticBezierTo(x + 3, y - ht * .5, x, y - ht);
    });
    final double leaf = ht * .3;
    for (int i = 0; i < 13; i++) {
      final double a = -math.pi * (1.17 - i / 12 * 1.34);
      final double ca = math.cos(a);
      final double sa = math.sin(a);
      final double ex = x + ca * leaf;
      final double ey = y - ht + sa * leaf;
      shape(cv, i % 2 == 0 ? const Color(0xFF4C8B3F) : const Color(0xFF3B7534), (Path p) {
        p.moveTo(x, y - ht);
        p.lineTo(ex + sa * 4.4, ey - ca * 4.4);
        p.lineTo(ex + ca * 4, ey + sa * 4);
        p.lineTo(ex - sa * 4.4, ey + ca * 4.4);
      });
    }
  }

  void lotus(Canvas cv, double x, double y, double k) {
    cv.save();
    cv.translate(x, y);
    cv.scale(k, k);
    f.color = const Color(0xFF3F8F5A);
    oval(cv, 0, 5, 19, 4.4);
    const List<double> turns = [-1.08, 1.08, -.6, .6, 0];
    const List<Color> cols = [Color(0xFFE9729F), Color(0xFFE9729F), Color(0xFFF394B7), Color(0xFFF394B7), Color(0xFFFFBDD3)];
    for (int i = 0; i < 5; i++) {
      cv.save();
      cv.translate(0, 4);
      cv.rotate(turns[i]);
      shape(cv, cols[i], (Path p) {
        p.moveTo(0, 1);
        p.quadraticBezierTo(-7.5, -8, 0, -20);
        p.quadraticBezierTo(7.5, -8, 0, 1);
      });
      cv.restore();
    }
    cv.restore();
  }

  void angkor(Canvas cv) {
    tiles(cv, () {
      disc(cv, 200, 92, 100, const [Color(0xFFFFB648), Color(0xFFFFC565), Color(0x00FFC565)], const [0.0, 0.58, 0.6]);
    });
    land(cv, const Color(0xFFF0C77C), 140, 4, 0);
    tiles(cv, () {
      temple(cv, const Color(0xFFB9702F), const Color(0xFF7D4318));
      f.color = const Color(0xFF6FA34E);
      for (int i = 0; i < 26; i++) {
        final double x = i * 16.0;
        if ((x - 200).abs() > 26) oval(cv, x, 150, 11, 4 + _rnd(i, 2) * 4);
      }
      palm(cv, 26, 156, 92);
      palm(cv, 50, 156, 66);
      palm(cv, 366, 156, 80);
      palm(cv, 390, 156, 104);
    });
    // pond: water, the temple upside down in it, lotus flowers
    f.shader = ui.Gradient.linear(const Offset(0, 153), const Offset(0, sceneH), const [Color(0xFF8ED0CF), Color(0xFF3F9FB0)]);
    f.color = _white;
    box(cv, 0, 153, w, sceneH, 0);
    f.shader = null;
    tiles(cv, () {
      cv.save();
      cv.clipRect(const Rect.fromLTRB(0, 153, 400, sceneH));
      cv.translate(0, 306);
      cv.scale(1, -1);
      temple(cv, const Color(0xFF7DAFA2), const Color(0xFF6A9F98));
      cv.restore();
    });
    final int n = (w / 12).floor();
    for (int i = 0; i < n; i++) {
      f.color = _fade(_white, .18 + _rnd(i, 3) * .3);
      final double x = _rnd(i, 4) * w;
      final double y = 157 + _rnd(i, 5) * 48;
      box(cv, x, y, x + 10 + _rnd(i, 6) * 22, y + 1.2, .6);
    }
    tiles(cv, () {
      lotus(cv, 52, 184, 1);
      lotus(cv, 96, 196, .72);
      lotus(cv, 318, 190, 1.05);
      lotus(cv, 362, 176, .66);
      lotus(cv, 214, 199, .6);
    });
  }

  // ---------------------------------------------------------------- garland (once)
  int swags() => math.max(3, (w / 92).round());
  double ropeY(double q) => 3 + 34 * q * (1 - q);

  void drawTop(Canvas cv) {
    final int n = swags();
    final double seg = w / n;
    Color rope = const Color(0xFF3F7A66);
    if (kind == Holiday.newYear) rope = const Color(0xFF6A5FA8);
    if (kind == Holiday.chinese) rope = const Color(0xFFD9A441);
    if (kind == Holiday.khmer) rope = const Color(0xFFB9803A);
    stroke(cv, rope, 1.3, (Path p) {
      p.moveTo(0, 3);
      for (int i = 0; i < n; i++) {
        p.quadraticBezierTo((i + .5) * seg, 20, (i + 1) * seg, 3);
      }
    });
    for (int i = 0; i < n * 3; i++) {
      final double q = (i % 3 + .5) / 3;
      cv.save();
      cv.translate(((i / 3).floor() + q) * seg, ropeY(q));
      cv.rotate((.5 - q) * .7);
      if (kind == Holiday.christmas) {
        f.color = const Color(0xFF3F7A66);
        box(cv, -1.8, -1, 1.8, 2.4, .8);
        f.color = _lights[i % 4];
        oval(cv, 0, 6, 3.4, 4.8);
      }
      if (kind == Holiday.newYear) {
        f.color = const Color(0xFFFFE6A6);
        if (i % 3 == 1) {
          star(cv, 0, 7, 6, const Color(0xFFFFD36B));
        } else {
          dot(cv, 0, 4, 2.6);
        }
      }
      if (kind == Holiday.chinese) {
        f.color = _gold;
        if (i % 3 == 1) {
          lantern(cv, 0, 7, .5);
        } else {
          dot(cv, 0, 2.5, 1.9);
        }
      }
      if (kind == Holiday.khmer) {
        shape(cv, _flags[i % 4], (Path p) {
          p.moveTo(-7, -.6);
          p.lineTo(7, -.6);
          p.lineTo(0, 11);
        });
      }
      cv.restore();
    }
  }

  void lantern(Canvas cv, double x, double y, double k) {
    cv.save();
    cv.translate(x, y);
    cv.scale(k, k);
    f.color = const Color(0xFFE2352F);
    oval(cv, 0, 0, 11, 9);
    s.color = const Color(0x99FFC95E);
    s.strokeWidth = 1;
    cv.drawOval(const Rect.fromLTRB(-6, -9, 6, 9), s);
    line(cv, 0, -9, 0, 9);
    f.color = _gold;
    box(cv, -5.5, -11, 5.5, -8, 1);
    box(cv, -5.5, 8, 5.5, 11, 1);
    s.color = _gold;
    s.strokeWidth = 1.2;
    for (int q = -1; q < 2; q++) {
      line(cv, q * 2.4, 11, q * 2.4, 18);
    }
    cv.restore();
  }

  // ---------------------------------------------------------------- moving things (every frame)
  /// Small pictures, 24 x 24 points each: the first one is what falls most, see [fall], [snow] and [lanterns].
  void makeSprites() {
    if (kind == Holiday.christmas) {
      add((Canvas cv) {
        disc(cv, 0, 0, 12, const [_white, Color(0xF2FFFFFF), Color(0x00FFFFFF)], const [0.0, 0.35, 1.0]);
      });
      add((Canvas cv) {
        s.color = _white;
        s.strokeWidth = 1.5;
        for (int i = 0; i < 6; i++) {
          cv.rotate(_tau / 6);
          line(cv, 0, 0, 0, 10);
          line(cv, -3, 8.5, 0, 5.5);
          line(cv, 3, 8.5, 0, 5.5);
        }
      });
    }
    if (kind == Holiday.chinese) {
      add((Canvas cv) {
        flower(cv, 0, 0, 8);
      });
      add((Canvas cv) {
        f.color = const Color(0xFFFF96A6);
        oval(cv, 0, 0, 3.6, 6);
      });
      add((Canvas cv) {
        lantern(cv, 0, -2, .8);
      });
    }
    if (kind == Holiday.khmer) {
      // rumdul, the national flower
      add((Canvas cv) {
        f.color = const Color(0xFFE8B93A);
        for (int i = 0; i < 3; i++) {
          cv.save();
          cv.rotate(i * _tau / 3);
          oval(cv, 0, -5.5, 4.6, 5.5);
          cv.restore();
        }
        f.color = const Color(0xFFFFE08A);
        dot(cv, 0, 0, 4.4);
        f.color = const Color(0xFFC98A1C);
        dot(cv, 0, 0, 1.7);
      });
      // champey (frangipani)
      add((Canvas cv) {
        for (int i = 0; i < 5; i++) {
          cv.save();
          cv.rotate(i * _tau / 5);
          f.color = _white;
          oval(cv, 0, -5.6, 3.7, 5.6);
          f.color = const Color(0xFFFFC93C);
          oval(cv, 0, -2.4, 1.9, 2.8);
          cv.restore();
        }
      });
      add((Canvas cv) {
        f.color = const Color(0xFFF07CA6);
        oval(cv, 0, 0, 3.8, 6.5);
      });
    }
  }

  void add(void Function(Canvas) paint) {
    sprites.add(shot(24, 24, (Canvas cv) {
      cv.translate(12, 12);
      paint(cv);
    }));
  }

  void sprite(Canvas cv, int n, double x, double y, double size, double rot, double alpha) {
    final ui.Image im = sprites[n];
    cv.save();
    cv.translate(x, y);
    cv.rotate(rot);
    img.color = _fade(_white, alpha);
    cv.drawImageRect(im, Rect.fromLTRB(0, 0, im.width.toDouble(), im.height.toDouble()), Rect.fromLTRB(-size / 2, -size / 2, size / 2, size / 2), img);
    cv.restore();
  }

  /// Stars and the moon behind the scene.
  void behind(Canvas cv, double ground, double t) {
    if (kind == Holiday.khmer || kind == Holiday.chinese) return;
    for (int i = 0; i < 34; i++) {
      f.color = _fade(_white, .22 + .5 * math.sin(t * (.4 + _rnd(i, 3)) + i).abs());
      dot(cv, _rnd(i, 1) * w, _rnd(i, 2) * math.max(80.0, ground - 120), .6 + _rnd(i, 4) * .8);
    }
    if (kind == Holiday.christmas) {
      sprite(cv, 0, w - 62, ground - 236, 130, 0, .2);
      f.color = const Color(0xFFFBEFC6);
      dot(cv, w - 62, ground - 236, 21);
    }
  }

  void snow(Canvas cv, double t) {
    final int n = math.min(70, (w * h / 5600).floor());
    for (int i = 0; i < n; i++) {
      final double z = _rnd(i, 1);
      final double y = _wrap(_rnd(i, 2) * (h + 30) + t * (20 + z * 40), h + 30) - 15;
      final double x = _wrap(_rnd(i, 3) * (w + 30) + math.sin(t * (.35 + _rnd(i, 4) * .6) + i) * (7 + z * 9) + t * 3, w + 30) - 15;
      if (z > .74) {
        sprite(cv, 1, x, y, 9 + z * 6, t * .42 + i, .9);
      } else {
        sprite(cv, 0, x, y, 3.5 + z * 6, 0, .55 + z * .4);
      }
    }
  }

  void fall(Canvas cv, double t, int n) {
    final int kinds = kind == Holiday.chinese ? 2 : 3;
    for (int i = 0; i < n; i++) {
      final double z = _rnd(i, 1);
      final double y = _wrap(_rnd(i, 2) * (h + 40) + t * (16 + z * 22), h + 40) - 20;
      final double x = _rnd(i, 3) * w + math.sin(t * (.5 + _rnd(i, 4) * .5) + i * 2) * (14 + z * 14);
      sprite(cv, i % kinds, x, y, 13 + z * 9, math.sin(t * .7 + i) * 1.2 + i, .8 + z * .2);
    }
  }

  /// Sky lanterns drifting up, with a warm flicker.
  void lanterns(Canvas cv, double t) {
    for (int i = 0; i < 7; i++) {
      final double z = .45 + _rnd(i, 1) * .55;
      final double y = h + 30 - _wrap(_rnd(i, 2) * (h + 70) + t * (9 + z * 12), h + 70);
      final double x = (i + .5) / 7 * w + math.sin(t * .4 + i * 2.1) * 12;
      f.color = _fade(const Color(0xFFFFB04A), .13 + .05 * math.sin(t * 3 + i * 1.7));
      dot(cv, x, y, 20 * z);
      sprite(cv, 2, x, y, 34 * z, math.sin(t * .8 + i) * .09, .95);
    }
  }

  void fireworks(Canvas cv, double t, double ground) {
    for (int slot = 0; slot < 4; slot++) {
      final double q = t / (3.4 + slot * .37) + slot * .27;
      final int shotNo = q.floor() * 7 + slot;
      final double k = q - q.floorToDouble();
      final double x = w * (.12 + .76 * _rnd(shotNo, 1));
      // every other one in the open sky right above the city, the rest anywhere (seen between the cards)
      final double y = slot % 2 == 0 ? ground - 175 - 95 * _rnd(shotNo, 2) : h * (.12 + .5 * _rnd(shotNo, 2));
      final Color col = _burst[(_rnd(shotNo, 3) * 6).floor()];
      if (k < .28) {
        final double e = k / .28; // rocket
        final double from = h * .82;
        final double ry = from + (y - from) * (1 - (1 - e) * (1 - e));
        s.color = _fade(const Color(0xFFFFE6A6), .75 * (1 - e * .5));
        s.strokeWidth = 1.6;
        line(cv, x, ry, x, ry + 16 * (1 - e) + 3);
        continue;
      }
      final double e = (k - .28) / .72;
      final double left = 1 - e;
      final double rad = (38 + 34 * _rnd(shotNo, 4)) * (1 - left * left * left);
      final double drop = 22 * e * e;
      f.color = _fade(col, .3 * left * left * left * left);
      dot(cv, x, y, rad * .8 + 8);
      s.strokeWidth = 2.2;
      for (int ring = 0; ring < 2; ring++) {
        final double rr = ring == 0 ? rad : rad * .58;
        final int n = ring == 0 ? 20 : 12;
        final double inner = rr * (.72 + e * .14);
        s.color = _fade(ring == 0 ? col : const Color(0xFFFFF0C2), left);
        for (int i = 0; i < n; i++) {
          final double a = i * _tau / n + ring * .2;
          final double cx = math.cos(a);
          final double cy = math.sin(a);
          line(cv, x + cx * inner, y + cy * inner + drop * .8, x + cx * rr, y + cy * rr + drop);
        }
      }
    }
  }

  void confetti(Canvas cv, double t) {
    for (int i = 0; i < 16; i++) {
      final double y = _wrap(_rnd(i, 2) * (h + 20) + t * (22 + _rnd(i, 1) * 26), h + 20) - 10;
      cv.save();
      cv.translate(_rnd(i, 3) * w + math.sin(t + i) * 12, y);
      cv.rotate(t + i * .7);
      cv.scale(1, math.cos(t * 2.4 + i));
      f.color = _fade(_burst[i % 6], .75);
      box(cv, -2, -3.5, 2, 3.5, 1);
      cv.restore();
    }
  }

  /// The bulbs of the garland glow one after the other.
  void twinkle(Canvas cv, double t) {
    if (kind != Holiday.christmas && kind != Holiday.newYear) return;
    final int n = swags();
    final double seg = w / n;
    for (int i = 0; i < n * 3; i++) {
      final double q = (i % 3 + .5) / 3;
      final double a = .5 + .5 * math.sin(t * 2 + i * 1.9);
      f.color = _fade(kind == Holiday.christmas ? _lights[i % 4] : const Color(0xFFFFD36B), .34 * a);
      dot(cv, ((i / 3).floor() + q) * seg, ropeY(q) + 6, 9);
    }
  }
}
