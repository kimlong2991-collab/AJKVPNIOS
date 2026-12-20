import 'dart:typed_data';
import 'dart:ui' as ui;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'theme.dart';

/// Theme > Wallpaper (like the Android app): the user's own picture behind the app, a dim layer in the theme's
/// background colour over it (0 - 80 %), and the "Smart" theme made from the picture's colours. With a wallpaper,
/// cards, panels and sheets are 80 % opaque so the picture shows through a little.
///
/// The picture itself is picked, scaled and stored by Swift (QrBridge.swift, WallpaperPicker).
class Wallpaper {
  static const _m = MethodChannel('ajk/qr');
  static const cardOpacity = 0.80;
  static const defaultDim = 0.35;

  static Uint8List? bytes;
  static double dim = defaultDim;
  /// Bumped when the picture or the dim changes: the root repaints.
  static final ValueNotifier<int> rev = ValueNotifier(0);

  static bool get has => bytes != null;

  /// At start: the saved picture (null = none).
  static Future<void> load() async {
    try { bytes = await _m.invokeMethod<Uint8List>('wallpaperLoad'); } catch (_) { bytes = null; }
  }

  /// Opens the photo picker. Returns false when nothing was chosen.
  static Future<bool> pick() async {
    final b = await _m.invokeMethod<Uint8List>('wallpaperPick');
    if (b == null || b.isEmpty) return false;
    bytes = b;
    rev.value++;
    return true;
  }

  static Future<void> clear() async {
    try { await _m.invokeMethod('wallpaperClear'); } catch (_) {}
    bytes = null;
    rev.value++;
  }

  static void setDim(double v) {
    dim = v.clamp(0.0, 0.8);
    rev.value++;
  }

  /// The palette as shown: cards 80 % opaque over a wallpaper.
  static Palette see(Palette p) => !has ? p : Palette(p.id, p.name, p.bg, p.card.withOpacity(cardOpacity),
      p.card2.withOpacity(cardOpacity), p.tx, p.mut, p.a, p.b, p.dark);

  // ------------------------------------------------------------------ Smart theme (same steps as Wallpaper.kt)

  /// Light or dark from the picture's brightness; background and cards tinted with its main colour; the two accents
  /// from its two strongest colours (or a neighbouring hue when it has one colour, or a complement when it is grey).
  static Future<Palette?> smartPalette(Uint8List b) async {
    try {
      final codec = await ui.instantiateImageCodec(b, targetWidth: 48, targetHeight: 48);
      final img = (await codec.getNextFrame()).image;
      final data = await img.toByteData(format: ui.ImageByteFormat.rawRgba);
      img.dispose();
      if (data == null) return null;
      final bins = List<double>.filled(36, 0);
      double lum = 0, r0 = 0, g0 = 0, b0 = 0;
      final n = data.lengthInBytes ~/ 4;
      for (var i = 0; i < n; i++) {
        final r = data.getUint8(i * 4), g = data.getUint8(i * 4 + 1), bl = data.getUint8(i * 4 + 2);
        lum += (0.2126 * r + 0.7152 * g + 0.0722 * bl) / 255;
        r0 += r; g0 += g; b0 += bl;
        final hsv = HSVColor.fromColor(Color.fromARGB(255, r, g, bl));
        if (hsv.saturation < 0.18 || hsv.value < 0.18) continue;
        bins[(hsv.hue / 10).floor().clamp(0, 35)] += hsv.saturation * hsv.value * hsv.value;
      }
      final dark = lum / n < 0.42;
      final dom = HSVColor.fromColor(Color.fromARGB(255, (r0 / n).round(), (g0 / n).round(), (b0 / n).round())).hue;
      final sm = List<double>.generate(36, (i) => bins[(i + 35) % 36] * .5 + bins[i] + bins[(i + 1) % 36] * .5);
      var first = 0;
      for (var i = 1; i < 36; i++) { if (sm[i] > sm[first]) first = i; }
      final hasColour = sm[first] > 0.5;
      int? second;
      for (var i = 0; i < 36; i++) {
        final d = ((i - first).abs() * 10);
        if ((d < 360 - d ? d : 360 - d) < 40) continue;
        if (second == null || sm[i] > sm[second]) second = i;
      }
      final h1 = hasColour ? first * 10.0 + 5 : (dom + 230) % 360;
      final h2 = (hasColour && second != null && sm[second] > sm[first] * 0.05) ? second * 10.0 + 5 : (h1 + 325) % 360;
      final t = hasColour ? h1 : dom;
      Color c(double h, double s, double v) => HSVColor.fromAHSV(1, h % 360, s, v).toColor();
      return dark
          ? Palette(smartId, 'Smart', c(t, .35, .07), c(t, .30, .12), c(t, .28, .17), c(t, .05, .97), c(t, .18, .68), c(h1, .70, .98), c(h2, .70, .98), true)
          : Palette(smartId, 'Smart', c(t, .07, .97), const Color(0xFFFFFFFF), c(t, .06, .96), c(t, .45, .15), c(t, .20, .48), c(h1, .70, .88), c(h2, .70, .88), false);
    } catch (_) {
      return null;
    }
  }

  /// Saved form: "dark,bg,card,card2,tx,mut,a,b" (ARGB ints).
  static String encode(Palette p) => [p.dark ? 1 : 0, for (final x in [p.bg, p.card, p.card2, p.tx, p.mut, p.a, p.b]) x.toARGB32()].join(',');

  static Palette? decode(String? s) {
    if (s == null || s.isEmpty) return null;
    final v = s.split(',').map(int.tryParse).toList();
    if (v.length != 8 || v.contains(null)) return null;
    Color k(int i) => Color(v[i]!);
    return Palette(smartId, 'Smart', k(1), k(2), k(3), k(4), k(5), k(6), k(7), v[0] == 1);
  }
}
