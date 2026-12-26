import 'dart:math' as math;
import 'dart:ui' as ui;
import 'package:flutter/painting.dart';

/// The pictures of the holiday themes, drawn in code (port of Android's HolidayArt.kt): sky, a scene standing on the ground
/// line, a garland along the top edge and moving things in between (snow / fireworks / sky lanterns / flowers).
///
/// The scene and the garland never change, so they are drawn once into two images; a frame only draws those and the moving
/// things. Every position is worked out from the time alone, so there is no state to update.
/// [night] is the backdrop of the AnajakVPN theme: only stars. [day] and [moon] are the Day and Night themes of the website
/// and the Android app.
enum Holiday { christmas, newYear, chinese, khmer, water, night, day, moon }

/// The scene that belongs to a theme id, or null for an ordinary colour theme.
Holiday? holidayOf(String themeId) => switch (themeId) {
      'christmas' => Holiday.christmas,
      'newyear' => Holiday.newYear,
      'chinese' => Holiday.chinese,
      'khmer' => Holiday.khmer,
      'waterfest' => Holiday.water,
      'anajak' => Holiday.night,
      'day' => Holiday.day,
      'night' => Holiday.moon,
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
const List<Color> _paper = [Color(0xFFFF8A5C), Color(0xFF4FD2E8), Color(0xFFFFC857), Color(0xFFF07CB0)];
const List<Color> _petals = [Color(0xFFFF8FB1), Color(0xFFFFC93C), Color(0xFF8FB8FF)];
const List<Color> _blooms = [Color(0xFFFF8FB1), Color(0xFFFFD24A), Color(0xFFFFFFFF), Color(0xFFB79CFF)];
const List<Color> _wings = [Color(0xFFFF9D42), Color(0xFF5B8DF0), Color(0xFFF277A6), Color(0xFFFFCF3F)];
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
  final List<ui.Image> boats = [];
  final List<ui.Image> airs = []; // Day / Night: a cloud, then two hot-air balloons
  final Paint f = Paint();
  final Paint s = Paint();
  final Paint img = Paint();

  /// Makes the images for this screen width; the height can change freely.
  void size(double nw, double nh, double nd) {
    h = nh;
    if (nw == w && nd == dpr && (scene != null || kind == Holiday.night)) return;
    w = nw;
    dpr = nd;
    s.style = PaintingStyle.stroke;
    s.strokeCap = StrokeCap.round;
    s.strokeJoin = StrokeJoin.round;
    img.filterQuality = FilterQuality.medium;
    free();
    if (kind == Holiday.night) return; // nothing to prepare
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
    for (final x in boats) {
      x.dispose();
    }
    boats.clear();
    for (final x in airs) {
      x.dispose();
    }
    airs.clear();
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
    if (kind == Holiday.water) return const [Color(0xFF04101F), Color(0xFF08274A), Color(0xFF1B5A86)];
    if (kind == Holiday.day) return const [Color(0xFFA9DCFF), Color(0xFFD6EFFF), Color(0xFFFFF3D9)];
    if (kind == Holiday.moon) return const [Color(0xFF0A0720), Color(0xFF1B1448), Color(0xFF46307C)];
    return const [Color(0xFFFFF3D2), Color(0xFFFFEBC2), Color(0xFFFFD79A)];
  }

  Color groundColor() {
    if (kind == Holiday.christmas) return const Color(0xFFE3F0F4);
    if (kind == Holiday.newYear) return const Color(0xFF33265F);
    if (kind == Holiday.chinese) return const Color(0xFF8C1A1E);
    if (kind == Holiday.water) return const Color(0xFF0A3558);
    if (kind == Holiday.day) return const Color(0xFF5FAE5C);
    if (kind == Holiday.moon) return const Color(0xFF1A1444);
    return const Color(0xFF3F9FB0);
  }

  /// One frame. [topPad] = height of the status bar, [ground] = where the scene stands (top of the footer), [t] = seconds,
  /// [backdrop] = false over a wallpaper: only the garland and the moving things are drawn then.
  void draw(Canvas cv, double topPad, double ground, double t, bool backdrop, bool moving) {
    if (kind == Holiday.night) {
      night(cv, t, backdrop);
      return;
    }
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
      if (kind == Holiday.water) fireworks(cv, t, ground - 40);
      if (kind == Holiday.day) {
        birds(cv, t);
        drift(cv, t);
        butterflies(cv, t, ground);
      }
      if (kind == Holiday.moon) {
        shootingStar(cv, t);
        fireflies(cv, t, ground);
      }
    }
    if (backdrop && kind == Holiday.water) river(cv, moving ? t : 4, ground - sceneH);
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
    if (kind == Holiday.water) palace(cv);
    if (kind == Holiday.day) field(cv);
    if (kind == Holiday.moon) lake(cv);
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

  void palm(Canvas cv, double x, double y, double ht,
      [Color trunk = const Color(0xFF7A4A22), Color leaf1 = const Color(0xFF4C8B3F), Color leaf2 = const Color(0xFF3B7534)]) {
    stroke(cv, trunk, 3, (Path p) {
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
      shape(cv, i % 2 == 0 ? leaf1 : leaf2, (Path p) {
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
    if (kind == Holiday.water) rope = const Color(0xFF2F6E9C);
    if (kind == Holiday.day) rope = const Color(0xFF5F9F57);
    if (kind == Holiday.moon) rope = const Color(0xFF6F5FAE);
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
      if (kind == Holiday.water) {
        if (i % 3 == 1) {
          f.color = const Color(0xFFFFE6A6);
          dot(cv, 0, 3, 2.2);
        } else {
          paper(cv, _paper[i % 4]);
        }
      }
      if (kind == Holiday.day) {
        // two leaves, a flower in every bow
        shape(cv, const Color(0xFF6DB463), (Path p) {
          p.moveTo(0, 0);
          p.quadraticBezierTo(-9, -3, -12, 5);
          p.quadraticBezierTo(-4, 7, 0, 0);
        });
        shape(cv, const Color(0xFF8CCB74), (Path p) {
          p.moveTo(0, 0);
          p.quadraticBezierTo(9, -3, 12, 5);
          p.quadraticBezierTo(4, 7, 0, 0);
        });
        if (i % 3 == 1) blossom(cv, 0, 7, 5.6, _petals[(i / 3).floor() % 3], const Color(0xFFFFF6CF));
      }
      if (kind == Holiday.moon) {
        if (i % 3 == 1) {
          crescent(cv, 2, 6, 5.6, const Color(0xFFFFE3A3));
        } else {
          star(cv, 0, 5, 4, i % 2 == 0 ? const Color(0xFFFFF0C8) : const Color(0xFFCBB8FF));
        }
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
    if (kind == Holiday.day) {
      add((Canvas cv) {
        f.color = const Color(0xFFFFB3C7);
        oval(cv, 0, 0, 3.6, 6.2);
      });
      add((Canvas cv) {
        f.color = _white;
        oval(cv, 0, 0, 3, 5.4);
      });
      airs.add(cloud(_white, const Color(0xFFE6F4FF)));
      airs.add(balloon(const Color(0xFFFF7D6B), const Color(0xFFFFD45E)));
      airs.add(balloon(const Color(0xFF4D9BF0), _white));
    }
    if (kind == Holiday.moon) {
      // firefly
      add((Canvas cv) {
        disc(cv, 0, 0, 11, const [Color(0xFFFFFBD0), Color(0xFFFFE98A), Color(0x66D9F07A), Color(0x00D9F07A)], const [0.0, 0.16, 0.3, 1.0]);
      });
      // moonlight
      add((Canvas cv) {
        disc(cv, 0, 0, 12, const [_white, Color(0xF2FFFFFF), Color(0x00FFFFFF)], const [0.0, 0.35, 1.0]);
      });
      airs.add(cloud(const Color(0xFF8A78D8), const Color(0xFF5A479C)));
    }
    if (kind == Holiday.water) {
      add((Canvas cv) {
        disc(cv, 0, 0, 12, const [_white, Color(0xF2FFFFFF), Color(0x00FFFFFF)], const [0.0, 0.35, 1.0]);
      });
      boats.add(boat(false));
      boats.add(boat(true));
    }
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
    if (kind == Holiday.day) {
      sun(cv, ground, t);
      clouds(cv, t, ground, .95);
      balloonsFly(cv, t, ground);
      return;
    }
    if (kind == Holiday.moon) {
      moonSky(cv, ground, t);
      clouds(cv, t, ground, .22);
      return;
    }
    for (int i = 0; i < 34; i++) {
      f.color = _fade(_white, .22 + .5 * math.sin(t * (.4 + _rnd(i, 3)) + i).abs());
      dot(cv, _rnd(i, 1) * w, _rnd(i, 2) * math.max(80.0, ground - 120), .6 + _rnd(i, 4) * .8);
    }
    if (kind == Holiday.water) {
      // the festival is always at full moon
      final double mx = w * .76;
      final double my = math.max(52.0, ground - 262);
      sprite(cv, 0, mx, my, 170, 0, .3);
      f.color = const Color(0xFFFFF3CF);
      dot(cv, mx, my, 27);
      f.color = const Color(0x22B99B5A);
      dot(cv, mx - 8, my - 6, 6);
      dot(cv, mx + 9, my + 6, 8);
      dot(cv, mx - 4, my + 12, 4);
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
    final int slots = kind == Holiday.water ? 2 : 4;
    for (int slot = 0; slot < slots; slot++) {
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
    if (kind != Holiday.christmas && kind != Holiday.newYear && kind != Holiday.water && kind != Holiday.moon) return;
    final int n = swags();
    final double seg = w / n;
    for (int i = 0; i < n * 3; i++) {
      final double q = (i % 3 + .5) / 3;
      final double a = .5 + .5 * math.sin(t * 2 + i * 1.9);
      Color bulb = const Color(0xFFFFD36B);
      if (kind == Holiday.christmas) bulb = _lights[i % 4];
      if (kind == Holiday.water && i % 3 != 1) bulb = _paper[i % 4];
      f.color = _fade(bulb, (kind == Holiday.moon ? .2 : .34) * a);
      dot(cv, ((i / 3).floor() + q) * seg, ropeY(q) + 6, 9);
    }
  }

  // ---------------------------------------------------------------- Water Festival: Royal Palace, racing boats, floating lights
  /// Round paper lantern of the garland.
  void paper(Canvas cv, Color color) {
    f.color = color;
    oval(cv, 0, 6.5, 5, 5.6);
    f.color = const Color(0x66FFFFFF);
    oval(cv, -1.4, 5, 1.4, 2.6);
    f.color = const Color(0xFFFFD98A);
    box(cv, -2.2, .2, 2.2, 1.6, .6);
    box(cv, -2.2, 11.4, 2.2, 12.8, .6);
  }

  /// One roof of the palace: steep, in layers, with turned-up golden ends.
  void gable(Canvas cv, double x, double y, double half, double ht) {
    shape(cv, const Color(0xFFC9791F), (Path p) {
      p.moveTo(x - half - 5, y);
      p.quadraticBezierTo(x - half * .42, y - ht * .28, x, y - ht);
      p.quadraticBezierTo(x + half * .42, y - ht * .28, x + half + 5, y);
    });
    shape(cv, const Color(0xFFE9A93A), (Path p) {
      p.moveTo(x - half * .66, y - 1);
      p.quadraticBezierTo(x - half * .28, y - ht * .3, x, y - ht * .84);
      p.quadraticBezierTo(x + half * .28, y - ht * .3, x + half * .66, y - 1);
    });
    shape(cv, const Color(0xFF1F6B57), (Path p) {
      p.moveTo(x - half * .4, y - 1);
      p.quadraticBezierTo(x - half * .16, y - ht * .26, x, y - ht * .6);
      p.quadraticBezierTo(x + half * .16, y - ht * .26, x + half * .4, y - 1);
    });
    stroke(cv, const Color(0xFFFFDE8C), 1.2, (Path p) {
      p.moveTo(x - half - 8, y - 6);
      p.quadraticBezierTo(x - half - 5, y, x - half - 1, y - 1);
      p.quadraticBezierTo(x - half * .4, y - ht * .3, x, y - ht);
      p.quadraticBezierTo(x + half * .4, y - ht * .3, x + half + 1, y - 1);
      p.quadraticBezierTo(x + half + 5, y, x + half + 8, y - 6);
      p.moveTo(x, y - ht);
      p.quadraticBezierTo(x + 1, y - ht - 4, x - 2, y - ht - 7);
    });
  }

  /// Golden spire: rings that get smaller, then a needle.
  void spire(Canvas cv, double x, double y, double half, double ht) {
    f.color = const Color(0xFFE9A93A);
    for (int i = 0; i < 5; i++) {
      final double k = 1 - i * .19;
      box(cv, x - half * k, y - ht * (.09 * (i + 1)), x + half * k, y - ht * .09 * i, 1);
    }
    shape(cv, const Color(0xFFFFD36B), (Path p) {
      p.moveTo(x - half * .24, y - ht * .44);
      p.quadraticBezierTo(x - .8, y - ht * .6, x, y - ht);
      p.quadraticBezierTo(x + .8, y - ht * .6, x + half * .24, y - ht * .44);
    });
  }

  void hall(Canvas cv, double x, double base, double half, double ht, int doors) {
    f.color = const Color(0xFFF7DFA8);
    box(cv, x - half, base - ht, x + half, base, 0);
    f.color = const Color(0xFFD9A85A);
    box(cv, x - half - 3, base - 3, x + half + 3, base + 1, 0);
    box(cv, x - half - 2, base - ht, x + half + 2, base - ht + 2, 0);
    final double step = half * 2 / doors;
    for (int i = 0; i < doors; i++) {
      f.color = const Color(0xFFFF9E3D);
      box(cv, x - half + step * (i + .24), base - ht * .68, x - half + step * (i + .76), base - 3, 2);
      f.color = const Color(0xFFFFE9A8);
      box(cv, x - half + step * (i + .38), base - ht * .5, x - half + step * (i + .62), base - 3, 1);
    }
  }

  void royal(Canvas cv) {
    // side halls, then the throne hall with the great spire
    for (int d = -1; d < 2; d += 2) {
      final double x = 200 + d * 118.0;
      hall(cv, x, 142, 36, 17, 6);
      gable(cv, x, 126, 38, 22);
      gable(cv, x, 116, 22, 17);
      spire(cv, x, 101, 4.5, 26);
    }
    hall(cv, 200, 142, 62, 24, 9);
    gable(cv, 200, 119, 66, 28);
    gable(cv, 200, 106, 46, 25);
    gable(cv, 200, 92, 28, 21);
    spire(cv, 200, 76, 9, 60);
    // the long wall
    f.color = const Color(0xFFF2C871);
    box(cv, -10, 140, 410, 150, 0);
    f.color = const Color(0xFFB9702F);
    box(cv, -10, 139, 410, 141, 0);
    f.color = const Color(0xFFFFE9A8);
    double x = -6;
    while (x < 410) {
      box(cv, x, 143, x + 5, 150, 2);
      x += 13;
    }
  }

  void palace(Canvas cv) {
    land(cv, const Color(0xFF0E3355), 122, 7, 80);
    tiles(cv, () {
      disc(cv, 200, 128, 124, const [Color(0x66FFB648), Color(0x00FFB648)], const [0.0, 1.0]);
      royal(cv);
      nightPalm(cv, 12, 150, 52);
      nightPalm(cv, 40, 150, 64);
      nightPalm(cv, 360, 150, 52);
      nightPalm(cv, 388, 150, 64);
    });
    f.color = const Color(0xFF1A3E5C); // quay
    box(cv, 0, 149, w, 155, 0);
    f.shader = ui.Gradient.linear(const Offset(0, 155), const Offset(0, sceneH), const [Color(0xFF10507C), Color(0xFF0A3558)]);
    f.color = _white;
    box(cv, 0, 155, w, sceneH, 0);
    f.shader = null;
    // the palace lights in the water
    tiles(cv, () {
      for (int i = 0; i < 46; i++) {
        final double near = 1 - (i - 23).abs() / 23;
        f.color = _fade(const Color(0xFFFFC45A), .12 + near * .4 * _rnd(i, 3));
        final double y = 158 + _rnd(i, 5) * 44;
        final double x = i * 8.7 + _rnd(i, 4) * 8;
        box(cv, x, y, x + 6 + _rnd(i, 6) * 16, y + 1.4, .7);
      }
    });
    final int lamps = (w / 22).floor() + 1;
    for (int i = 0; i < lamps; i++) {
      final double x = i * 22.0 + 4;
      s.color = const Color(0xFF0B2239);
      s.strokeWidth = 1;
      line(cv, x, 154, x, 145);
      f.color = const Color(0x55FFD983);
      dot(cv, x, 144, 4);
      f.color = const Color(0xFFFFF0C2);
      dot(cv, x, 144, 1.5);
    }
  }

  void nightPalm(Canvas cv, double x, double y, double ht) {
    stroke(cv, const Color(0xFF0B2A3C), 2.6, (Path p) {
      p.moveTo(x, y);
      p.quadraticBezierTo(x + 3, y - ht * .5, x, y - ht);
    });
    final double leaf = ht * .34;
    for (int i = 0; i < 11; i++) {
      final double a = -math.pi * (1.15 - i / 10 * 1.3);
      final double ca = math.cos(a);
      final double sa = math.sin(a);
      final double ex = x + ca * leaf;
      final double ey = y - ht + sa * leaf;
      shape(cv, i % 2 == 0 ? const Color(0xFF14505A) : const Color(0xFF0F3F4C), (Path p) {
        p.moveTo(x, y - ht);
        p.lineTo(ex + sa * 4, ey - ca * 4);
        p.lineTo(ex + ca * 4, ey + sa * 4);
        p.lineTo(ex - sa * 4, ey + ca * 4);
      });
    }
  }

  /// A long racing boat with its crew, heading right; [back] = the paddles are at the end of the stroke.
  ui.Image boat(bool back) {
    return shot(170, 34, (Canvas cv) {
      final double lean = back ? -1.6 : 3.4;
      for (int i = 0; i < 13; i++) {
        final double x = 24 + i * 9.2;
        stroke(cv, const Color(0xFFE9C07A), 1.3, (Path p) {
          p.moveTo(x + lean * .6, 15);
          p.lineTo(x + lean * 2 + 1, 29);
        });
        stroke(cv, i % 2 == 0 ? const Color(0xFFE23B3B) : _white, 4, (Path p) {
          p.moveTo(x, 21);
          p.lineTo(x + lean, 14);
        });
        f.color = const Color(0xFFB9794A);
        dot(cv, x + lean * 1.3, 9.6, 2.5);
        f.color = const Color(0xFFFFD36B);
        box(cv, x + lean * 1.3 - 2.5, 7, x + lean * 1.3 + 2.5, 8.6, .6);
      }
      shape(cv, const Color(0xFF8E1F1F), (Path p) {
        p.moveTo(3, 9);
        p.quadraticBezierTo(12, 21, 30, 21);
        p.lineTo(142, 21);
        p.quadraticBezierTo(158, 20, 167, 6);
        p.quadraticBezierTo(163, 28, 140, 28.5);
        p.lineTo(28, 28.5);
        p.quadraticBezierTo(8, 27, 3, 9);
      });
      stroke(cv, const Color(0xFFFFCB62), 1.4, (Path p) {
        p.moveTo(5, 13);
        p.quadraticBezierTo(14, 23, 30, 23.4);
        p.lineTo(141, 23.4);
        p.quadraticBezierTo(157, 22, 165, 11);
      });
      f.color = _white; // the eye every boat has
      dot(cv, 157, 20, 1.9);
      f.color = const Color(0xFF1A1A1A);
      dot(cv, 157.5, 20, 1);
      f.color = const Color(0xFFFFCB62);
      for (int i = 0; i < 9; i++) {
        dot(cv, 36 + i * 12.0, 26, .9);
      }
    });
  }

  /// The river: lotus floats with a candle drift to the left, two crews race to the right. [y0] = top edge of the scene.
  void river(Canvas cv, double t, double y0) {
    final int floats = math.max(7, (w / 52).floor());
    for (int i = 0; i < floats; i++) {
      final double z = _rnd(i, 11);
      final double x = w + 20 - _wrap(_rnd(i, 12) * (w + 40) + t * (5 + z * 5), w + 40);
      final double y = y0 + 163 + z * 36 + math.sin(t * 1.3 + i) * 1.1;
      final double k = .55 + z * .5;
      f.color = _fade(const Color(0xFFFFB648), .2 + .07 * math.sin(t * 6 + i * 2));
      dot(cv, x, y - 5 * k, 11 * k);
      f.color = _fade(const Color(0xFFFFC45A), .35);
      box(cv, x - 5 * k, y + 5 * k, x + 5 * k, y + 6.4 * k, .6);
      for (int q = -2; q < 3; q++) {
        cv.save();
        cv.translate(x, y + 3 * k);
        cv.rotate(q * .593);
        f.color = q % 2 == 0 ? const Color(0xFFF394B7) : const Color(0xFFE9729F);
        oval(cv, 0, -5 * k, 2.4 * k, 5.4 * k);
        cv.restore();
      }
      f.color = const Color(0xFFFFF0C2);
      oval(cv, x, y - 8.5 * k, 1.3 * k, (2.6 + .5 * math.sin(t * 9 + i)) * k);
    }
    if (boats.length < 2) return;
    for (int i = 0; i < 2; i++) {
      final double speed = i == 0 ? 26 : 30;
      final double span = w + 260;
      final double x = _wrap(t * speed + i * span * .46 + w * .25, span) - 200 + math.sin(t * 2.6 + i) * 3;
      final double y = y0 + (i == 0 ? 146 : 171) + math.sin(t * 2.2 + i * 2) * .9;
      final ui.Image im = boats[math.sin(t * 5.2 + i * 1.3) > 0 ? 1 : 0];
      f.color = const Color(0x44FFFFFF);
      oval(cv, x + 82, y + 28.5, 74, 1.6);
      f.color = const Color(0x66FFFFFF);
      oval(cv, x + 158, y + 27.5, 9, 1.5);
      img.color = _white;
      cv.drawImageRect(im, Rect.fromLTRB(0, 0, im.width.toDouble(), im.height.toDouble()), Rect.fromLTRB(x, y, x + 170, y + 34), img);
    }
  }

  // ---------------------------------------------------------------- Day: hills, sugar palms, a house on stilts, a flower field
  /// Five round petals in [petal] around a [heart].
  void blossom(Canvas cv, double x, double y, double r, Color petal, Color heart) {
    f.color = petal;
    for (int i = 0; i < 5; i++) {
      final double a = i * _tau / 5 - math.pi / 2;
      dot(cv, x + math.cos(a) * r * .62, y + math.sin(a) * r * .62, r * .5);
    }
    f.color = heart;
    dot(cv, x, y, r * .34);
  }

  void house(Canvas cv, double x, double y, double k, Color wall, Color tiled, Color leg, Color window) {
    cv.save();
    cv.translate(x, y);
    cv.scale(k, k);
    s.color = leg;
    s.strokeWidth = 2.4;
    line(cv, -17, 0, -17, -16);
    line(cv, -6, 0, -6, -16);
    line(cv, 6, 0, 6, -16);
    line(cv, 17, 0, 17, -16);
    s.strokeWidth = 1.8;
    line(cv, 22, 0, 15, -16);
    line(cv, 25, -4, 18, -4);
    line(cv, 22.5, -10, 16.5, -10);
    f.color = wall;
    box(cv, -20, -34, 20, -15, 0);
    shape(cv, tiled, (Path p) {
      p.moveTo(-27, -32);
      p.lineTo(-15, -50);
      p.lineTo(15, -50);
      p.lineTo(27, -32);
    });
    f.color = window;
    box(cv, -13, -30, -5, -22, 1);
    box(cv, 5, -30, 13, -22, 1);
    f.color = leg;
    box(cv, -21, -16.5, 21, -14.5, 0);
    cv.restore();
  }

  void field(Canvas cv) {
    land(cv, const Color(0xFFB9E0E4), 92, 13, 60);
    land(cv, const Color(0xFFA3D8BD), 112, 11, 240);
    land(cv, const Color(0xFF8CCD95), 132, 8, 20);
    tiles(cv, () {
      f.color = const Color(0xFF74BD7C);
      for (int i = 0; i < 20; i++) {
        oval(cv, i * 21.0 + _rnd(i, 1) * 8, 137 + 4 * math.sin(i), 9 + _rnd(i, 2) * 7, 6 + _rnd(i, 3) * 5);
      }
      palm(cv, 40, 150, 74);
      palm(cv, 64, 152, 54);
      palm(cv, 318, 150, 66);
      palm(cv, 362, 152, 88);
      palm(cv, 384, 152, 60);
      house(cv, 118, 154, 1, const Color(0xFFD79A5B), const Color(0xFFB4532F), const Color(0xFF7A4A22), const Color(0xFFFFF3CF));
    });
    f.shader = ui.Gradient.linear(const Offset(0, 150), const Offset(0, sceneH), const [Color(0xFFA6D977), Color(0xFF5FAE5C)]);
    f.color = _white;
    box(cv, 0, 150, w, sceneH, 0);
    f.shader = null;
    for (int row = 0; row < 4; row++) {
      stroke(cv, const Color(0x667CC062), 1.4 + row * .5, (Path p) {
        double x = 0;
        while (x <= w + 16) {
          final double y = 158 + row * row * 3.4 + row * 6 + 1.6 * math.sin(x / 60 + row);
          if (x == 0) {
            p.moveTo(x, y);
          } else {
            p.lineTo(x, y);
          }
          x += 16;
        }
      });
    }
    final int n = (w / 11).floor() + 1;
    for (int i = 0; i < n; i++) {
      final double x = i * 11.0 + _rnd(i, 1) * 9;
      final double y = 186 + _rnd(i, 2) * 20;
      final double ht = 6 + _rnd(i, 3) * 6;
      stroke(cv, const Color(0xFF4B9A4E), 1.5, (Path p) {
        p.moveTo(x, y);
        p.quadraticBezierTo(x - 1, y - ht * .6, x - 3, y - ht);
        p.moveTo(x, y);
        p.quadraticBezierTo(x + 1, y - ht * .6, x + 3.5, y - ht * .9);
      });
      if (i % 3 == 0) blossom(cv, x, y - ht - 1, 3.7, _blooms[(_rnd(i, 4) * 4).floor()], const Color(0xFFF59A1B));
    }
  }

  ui.Image cloud(Color a, Color b) {
    return shot(150, 64, (Canvas cv) {
      f.shader = ui.Gradient.linear(const Offset(0, 6), const Offset(0, 58), [a, b]);
      f.color = _white;
      dot(cv, 38, 40, 18);
      dot(cv, 62, 27, 22);
      dot(cv, 92, 30, 20);
      dot(cv, 114, 42, 15);
      box(cv, 26, 38, 124, 58, 10);
      f.shader = null;
    });
  }

  ui.Image balloon(Color a, Color b) {
    return shot(60, 88, (Canvas cv) {
      s.color = const Color(0xFF8A6A45);
      s.strokeWidth = 1.2;
      line(cv, 22, 52, 25, 72);
      line(cv, 38, 52, 35, 72);
      f.color = const Color(0xFFA8713A);
      box(cv, 23, 71, 37, 81, 3);
      shape(cv, a, (Path p) {
        p.moveTo(30, 3);
        p.cubicTo(52, 3, 57, 24, 50, 38);
        p.cubicTo(46, 46, 40, 51, 37, 56);
        p.lineTo(23, 56);
        p.cubicTo(20, 51, 14, 46, 10, 38);
        p.cubicTo(3, 24, 8, 3, 30, 3);
      });
      shape(cv, b, (Path p) {
        p.moveTo(30, 3);
        p.cubicTo(39, 6, 42, 38, 35, 56);
        p.lineTo(25, 56);
        p.cubicTo(18, 38, 21, 6, 30, 3);
      });
      shape(cv, const Color(0x55FFFFFF), (Path p) {
        p.moveTo(13, 14);
        p.quadraticBezierTo(9, 24, 14, 34);
        p.quadraticBezierTo(12, 22, 17, 12);
      });
    });
  }

  /// Height at which the sun and the moon stand.
  double lightY(double ground) => math.max(58.0, ground - 268);

  void sun(Canvas cv, double ground, double t) {
    final double x = w * .77;
    final double y = lightY(ground);
    f.color = const Color(0x33FFD45E);
    dot(cv, x, y, 56 + 2 * math.sin(t * 1.4));
    f.color = const Color(0x40FFD45E);
    dot(cv, x, y, 45);
    s.color = const Color(0xFFFFB020);
    s.strokeWidth = 4;
    for (int i = 0; i < 16; i++) {
      final double a = i * _tau / 16 + t * .13;
      final double far = i % 2 == 0 ? 50 : 45;
      final double ca = math.cos(a);
      final double sa = math.sin(a);
      line(cv, x + ca * 37, y + sa * 37, x + ca * far, y + sa * far);
    }
    f.color = const Color(0xFFFFC233);
    dot(cv, x, y, 30);
    f.color = const Color(0xFFFFD45E);
    dot(cv, x, y, 24);
  }

  void air(Canvas cv, int n, double x, double y, double bw, double bh, double alpha) {
    final ui.Image im = airs[n];
    img.color = _fade(_white, alpha);
    cv.drawImageRect(im, Rect.fromLTRB(0, 0, im.width.toDouble(), im.height.toDouble()), Rect.fromLTRB(x, y, x + bw, y + bh), img);
  }

  void clouds(Canvas cv, double t, double ground, double alpha) {
    final int n = w > 700 ? 8 : 5;
    for (int i = 0; i < n; i++) {
      final double z = .5 + _rnd(i, 1) * .6;
      final double cw = 150 * z;
      final double x = _wrap((i + _rnd(i, 2) * .5) / n * (w + cw) + t * (4 + z * 7), w + cw) - cw;
      air(cv, 0, x, ground * (.1 + .5 * _wrap(i * .382 + .1, 1)), cw, 64 * z, alpha);
    }
  }

  void balloonsFly(Canvas cv, double t, double ground) {
    for (int i = 0; i < 2; i++) {
      final double z = i == 0 ? .86 : .68;
      final double x = w * (i == 0 ? .3 : .56) + math.sin(t * .13 + i * 2) * w * .06;
      final double y = ground * (i == 0 ? .26 : .5) + math.sin(t * .4 + i * 1.7) * 12;
      air(cv, i + 1, x - 30 * z, y, 60 * z, 88 * z, .96);
    }
  }

  void birds(Canvas cv, double t) {
    final double x0 = _wrap(t * 24 + 120, w + 260) - 80;
    final double y0 = h * .2 + math.sin(t * .5) * 14;
    stroke(cv, const Color(0xBF4A6D92), 1.7, (Path p) {
      for (int i = 0; i < 5; i++) {
        final double x = x0 - (i - 2).abs() * 17.0 - (i > 2 ? 6.0 : 0.0);
        final double y = y0 + (i - 2) * 13.0;
        final double q = math.sin(t * 7 + i * .9) * 4;
        p.moveTo(x - 7, y - q);
        p.quadraticBezierTo(x - 3, y - 3, x, y);
        p.quadraticBezierTo(x + 3, y - 3, x + 7, y - q);
      }
    });
  }

  /// Loose petals in the wind.
  void drift(Canvas cv, double t) {
    final int n = math.min(18, (w / 42).round());
    for (int i = 0; i < n; i++) {
      final double z = _rnd(i, 1);
      final double y = _wrap(_rnd(i, 2) * (h + 40) + t * (13 + z * 16), h + 40) - 20;
      final double x = _wrap(_rnd(i, 3) * w + t * 7 + math.sin(t * .6 + i * 2) * 18, w + 30) - 15;
      sprite(cv, i % 2, x, y, 15 + z * 9, math.sin(t * .8 + i) * 1.3 + i, .88);
    }
  }

  void butterflies(Canvas cv, double t, double ground) {
    for (int i = 0; i < 4; i++) {
      final double x = _wrap(_rnd(i, 1) * w + t * (9 + i * 2) + math.sin(t * .9 + i) * 26, w + 30) - 15;
      final double y = ground - 45 - 60 * _rnd(i, 2) + math.sin(t * 1.3 + i * 2) * 18;
      final double q = .25 + .75 * math.sin(t * 8 + i).abs();
      cv.save();
      cv.translate(x, y);
      cv.rotate(.35 * math.sin(t + i));
      f.color = _wings[i];
      oval(cv, -4.2 * q, -2.6, 4.2 * q, 4);
      oval(cv, 4.2 * q, -2.6, 4.2 * q, 4);
      oval(cv, -3 * q, 3, 3 * q, 2.9);
      oval(cv, 3 * q, 3, 3 * q, 2.9);
      f.color = const Color(0xFF43332A);
      box(cv, -.7, -4, .7, 4, .7);
      cv.restore();
    }
  }

  // ---------------------------------------------------------------- Night: a lake between dark hills, houses with their lights on
  /// Moon crescent, open to the upper right.
  void crescent(Canvas cv, double x, double y, double r, Color color) {
    cv.save();
    cv.translate(x, y);
    cv.rotate(-.49);
    cv.scale(r, r);
    // outer circle from horn to horn, back along a smaller circle
    shape(cv, color, (Path p) {
      p.arcTo(const Rect.fromLTRB(-1, -1, 1, 1), math.pi * 5 / 18, math.pi * 26 / 18, true);
      p.arcTo(const Rect.fromLTRB(-.1232, -.766, 1.4088, .766), math.pi * 1.5, -math.pi, false);
    });
    cv.restore();
  }

  void glowDisc(Canvas cv, double x, double y, double r, int alpha) {
    disc(cv, x, y, r, [const Color(0xFFFFCF70).withAlpha(alpha), const Color(0x00FFCF70)], const [0.0, 1.0]);
  }

  void litHouse(Canvas cv, double x, double k) {
    const Color dark = Color(0xFF0F0A2B);
    glowDisc(cv, x, 150 - 26 * k, 36 * k, 0x55);
    house(cv, x, 151, k, const Color(0xFF1C1545), dark, dark, const Color(0xFFFFD36B));
    f.color = const Color(0x52FFD36B); // the windows in the water
    for (int q = -9; q < 10; q += 18) {
      for (int i = 0; i < 4; i++) {
        box(cv, x + q * k - 4 + i * .6, 157 + i * 6.0, x + q * k + 4 - i * .6, 158.6 + i * 6, .8);
      }
    }
  }

  void lake(Canvas cv) {
    land(cv, const Color(0xFF3B2C78), 84, 15, 130);
    land(cv, const Color(0xFF2B2162), 108, 12, 300);
    land(cv, const Color(0xFF211A50), 130, 8, 40);
    f.shader = ui.Gradient.linear(const Offset(0, 146), const Offset(0, sceneH), const [Color(0xFF4A3A90), Color(0xFF1A1444)]);
    f.color = _white;
    box(cv, 0, 146, w, sceneH, 0);
    f.shader = null;
    final int n = (w / 10).floor();
    for (int i = 0; i < n; i++) {
      f.color = _fade(i % 4 == 0 ? const Color(0xFFFFE3A3) : const Color(0xFFCBB8FF), .1 + _rnd(i, 3) * .22);
      final double x = _rnd(i, 4) * w;
      final double y = 151 + _rnd(i, 5) * 54;
      box(cv, x, y, x + 8 + _rnd(i, 6) * 24, y + 1.2, .6);
    }
    const Color dark = Color(0xFF0F0A2B);
    const Color leaf = Color(0xFF18123F);
    const Color leaf2 = Color(0xFF130E36);
    tiles(cv, () {
      f.color = const Color(0xFF150F3A);
      oval(cv, 70, 150, 120, 9);
      oval(cv, 372, 150, 86, 8);
      palm(cv, 16, 150, 84, dark, leaf, leaf2);
      palm(cv, 40, 150, 58, dark, leaf, leaf2);
      palm(cv, 352, 150, 70, dark, leaf, leaf2);
      palm(cv, 388, 150, 96, dark, leaf, leaf2);
      litHouse(cv, 92, 1);
      litHouse(cv, 146, .78);
      litHouse(cv, 318, .8);
      // a small boat with a lamp
      shape(cv, dark, (Path p) {
        p.moveTo(214, 178);
        p.quadraticBezierTo(238, 187, 264, 178);
        p.quadraticBezierTo(260, 189, 250, 189);
        p.lineTo(228, 189);
        p.quadraticBezierTo(218, 189, 214, 178);
      });
      s.color = dark;
      s.strokeWidth = 1.6;
      line(cv, 240, 180, 240, 164);
      glowDisc(cv, 240, 163, 15, 0x88);
      f.color = const Color(0xFFFFE3A3);
      dot(cv, 240, 163, 2.6);
    });
    final int reeds = (w / 7).floor() + 1;
    for (int i = 0; i < reeds; i++) {
      final double x = i * 7.0 + _rnd(i, 1) * 6;
      final double ht = 8 + _rnd(i, 2) * 15;
      stroke(cv, const Color(0xFF120D33), 1.7, (Path p) {
        p.moveTo(x, sceneH);
        p.quadraticBezierTo(x, sceneH - ht * .6, x + (_rnd(i, 3) - .5) * 8, sceneH - ht);
      });
    }
  }

  void moonSky(Canvas cv, double ground, double t) {
    final int n = math.min(90, (w * h / 4600).floor());
    for (int i = 0; i < n; i++) {
      final double z = _rnd(i, 4);
      f.color = _fade(_white, .25 + .6 * math.sin(t * (.35 + _rnd(i, 3) * .7) + i).abs());
      dot(cv, _rnd(i, 1) * w, _rnd(i, 2) * math.max(80.0, ground - 110), .5 + z * z * z * 1.5);
    }
    final double x = w * .77;
    final double y = lightY(ground);
    sprite(cv, 1, x, y, 190 + 8 * math.sin(t * 1.4), 0, .2);
    crescent(cv, x, y, 32, const Color(0xFFFFE3A3));
    f.color = const Color(0x66D9A94F);
    dot(cv, x - 18, y - 2, 4);
    dot(cv, x - 11, y + 16, 5);
    dot(cv, x - 21, y + 10, 2.4);
    // stars on strings, swinging
    const List<double> strings = [19, 25, 12];
    for (int i = 0; i < 3; i++) {
      cv.save();
      cv.translate(x + 4 + i * 11, y - 27 + i * 5);
      cv.rotate(.09 * math.sin(t * 1.5 + i * 1.3));
      s.color = const Color(0xAACBB8FF);
      s.strokeWidth = 1;
      line(cv, 0, 0, 0, strings[i]);
      star(cv, 0, strings[i] + 4, 5.4 - i * .8, i == 1 ? const Color(0xFFCBB8FF) : const Color(0xFFFFD36B));
      cv.restore();
    }
  }

  void shootingStar(Canvas cv, double t) {
    final double q = t / 6.5;
    final int no = q.floor();
    final double k = (q - no) * 6.5 / 1.1;
    if (k > 1) return;
    final double x = w * (.35 + .6 * _rnd(no, 1)) - k * 230;
    final double y = h * (.1 + .25 * _rnd(no, 2)) + k * 105;
    s.strokeWidth = 2;
    for (int i = 0; i < 8; i++) {
      s.color = _fade(i < 2 ? _white : const Color(0xFFCBB8FF), math.sin(k * math.pi) * (1 - i / 8)); // the tail fades out in steps
      line(cv, x + i * 11, y - i * 5, x + (i + 1) * 11, y - (i + 1) * 5);
    }
  }

  void fireflies(Canvas cv, double t, double ground) {
    final int n = math.min(26, (w / 24).round());
    for (int i = 0; i < n; i++) {
      final double a = math.sin(t * (.8 + _rnd(i, 6)) + i * 1.9);
      if (a < .02) continue;
      final double x = _rnd(i, 1) * w + math.sin(t * (.3 + _rnd(i, 4) * .4) + i * 2) * 30;
      final double y = ground - 16 - _rnd(i, 2) * 190 + math.sin(t * (.5 + _rnd(i, 3) * .5) + i) * 20;
      sprite(cv, 0, x, y, 13 + _rnd(i, 5) * 12, 0, math.sqrt(a));
    }
  }

  // ---------------------------------------------------------------- AnajakVPN: black sky, stars that drift up
  /// 0 = off, 1 = connecting, 2 = on: speed of the stars.
  int mood = 0;
  double travel = 0;
  double lastT = 0;

  void night(Canvas cv, double t, bool backdrop) {
    final double dt = (t - lastT).clamp(0.0, 0.1).toDouble();
    lastT = t;
    travel += dt * (mood == 1 ? 6.0 : mood == 2 ? 1.6 : 1.0);
    if (backdrop) {
      f.color = const Color(0xFF050507);
      box(cv, 0, 0, w, h, 0);
    }
    for (int i = 0; i < 60; i++) {
      final double y = h - _wrap(_rnd(i, 2) * h + travel * (2 + _rnd(i, 5) * 9), h);
      f.color = _fade(_white, .25 + .45 * math.sin(t * 1.2 + _rnd(i, 3) * 6.28).abs());
      dot(cv, _rnd(i, 1) * w, y, .4 + _rnd(i, 4) * 1.4);
    }
  }

  /// Picture for the theme picker: stars, two glass cards and the bottom bar with its red button.
  void nightThumb(Canvas cv) {
    night(cv, 3, true);
    for (int i = 0; i < 3; i++) {
      final double y = i < 2 ? h * (.12 + i * .26) : h * .7;
      final double x = i < 2 ? w * .08 : -8;
      final double y2 = i < 2 ? y + h * .21 : h + 40;
      final Rect r = Rect.fromLTRB(x, y, w - x, y2);
      final RRect rr = RRect.fromRectAndRadius(r, Radius.circular(i < 2 ? 9 : 22));
      f.color = const Color(0xFF15171E);
      cv.drawRRect(rr, f);
      s.color = const Color(0x33FFFFFF);
      s.strokeWidth = 1;
      cv.drawRRect(rr, s);
    }
    final double x = w * .83;
    final double y = h * .855;
    final double q = h * .105;
    f.shader = ui.Gradient.linear(Offset(x - q, y - q), Offset(x + q, y + q), const [Color(0xFFFF8A8A), Color(0xFFEF4444)]);
    f.color = _white;
    dot(cv, x, y, q);
    f.shader = null;
    stroke(cv, _white, q * .15, (Path p) {
      for (int i = 0; i < 13; i++) {
        final double a = -.96 + i / 12 * 5.06;
        if (i == 0) {
          p.moveTo(x + math.cos(a) * q * .4, y + q * .06 + math.sin(a) * q * .4);
        } else {
          p.lineTo(x + math.cos(a) * q * .4, y + q * .06 + math.sin(a) * q * .4);
        }
      }
      p.moveTo(x, y - q * .5);
      p.lineTo(x, y - q * .02);
    });
    f.color = const Color(0xFFFFD600);
    box(cv, w * .08, h * .8, w * .42, h * .845, 4);
    f.color = const Color(0x66FFFFFF);
    box(cv, w * .08, h * .885, w * .3, h * .915, 3);
  }
}
