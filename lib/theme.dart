import 'package:flutter/material.dart';

/// One colour theme (same fields as Theme.kt: bg, card, card2, tx, mut, a, b).
class Palette {
  final String id, name;
  final Color bg, card, card2, tx, mut, a, b;
  final bool dark;
  const Palette(this.id, this.name, this.bg, this.card, this.card2, this.tx, this.mut, this.a, this.b, this.dark);

  static Palette lerp(Palette x, Palette y, double t) => Palette(
        y.id, y.name, Color.lerp(x.bg, y.bg, t)!, Color.lerp(x.card, y.card, t)!, Color.lerp(x.card2, y.card2, t)!,
        Color.lerp(x.tx, y.tx, t)!, Color.lerp(x.mut, y.mut, t)!, Color.lerp(x.a, y.a, t)!, Color.lerp(x.b, y.b, t)!, y.dark);

  LinearGradient get grad => LinearGradient(colors: [a, b], begin: Alignment.topLeft, end: Alignment.bottomRight);
  /// Text and icons on the gradient: dark on the bright gold of New Year / Chinese New Year / AnajakVPN, else white.
  Color get onGrad => id == 'newyear' || id == 'chinese' || id == anajakId ? const Color(0xFF3A1408) : const Color(0xFFFFFFFF);
  static const ok = Color(0xFF2EE6A6), ok2 = Color(0xFF19C98F), bad = Color(0xFFFF5D7A), warn = Color(0xFFFFC857);
}

Color _c(String h) => Color(int.parse('FF${h.substring(1)}', radix: 16));
Palette _p(String id, String n, String bg, String card, String card2, String tx, String mut, String a, String b, bool dark) =>
    Palette(id, n, _c(bg), _c(card), _c(card2), _c(tx), _c(mut), _c(a), _c(b), dark);

final List<Palette> themes = [
  _p('midnight', 'Midnight', '#0b0f1a', '#141a2b', '#1a2238', '#eef1fb', '#8791b1', '#7c5cff', '#22d3ee', true),
  _p('ocean', 'Ocean', '#08141f', '#0f2233', '#15304a', '#e9f5ff', '#7fa3bd', '#0ea5e9', '#2dd4bf', true),
  _p('sunset', 'Sunset', '#1a0f14', '#261820', '#33202b', '#fff1ec', '#b98d94', '#ff6b6b', '#ffb347', true),
  _p('forest', 'Forest', '#0a1410', '#11211a', '#183027', '#ecfaf2', '#82a894', '#22c55e', '#84cc16', true),
  _p('rose', 'Rose', '#190d17', '#251425', '#331c33', '#ffeef8', '#b48aa8', '#ec4899', '#fb7185', true),
  _p('aurora', 'Aurora', '#0a1020', '#121a33', '#1a2447', '#eef2ff', '#8b98c9', '#10b981', '#6366f1', true),
  _p('lavender', 'Lavender', '#14111f', '#1e1930', '#292242', '#f3efff', '#9d92c4', '#a78bfa', '#e879f9', true),
  _p('amoled', 'AMOLED', '#000000', '#0e0e10', '#17171a', '#ffffff', '#8a8a93', '#8b5cf6', '#06b6d4', true),
  _p('slate', 'Slate', '#0f1115', '#181b21', '#21252d', '#eceff4', '#8c94a3', '#5b6b85', '#7b93b8', true),
  _p('light', 'Light', '#f2f4fb', '#ffffff', '#eef1fb', '#141a2b', '#6b7597', '#7c5cff', '#22d3ee', false),
  _p('cloud', 'Cloud', '#eef6ff', '#ffffff', '#e3effd', '#0f2a43', '#607b96', '#2563eb', '#06b6d4', false),
  _p('peach', 'Peach', '#fff4ee', '#ffffff', '#ffe9de', '#3b1f14', '#94705f', '#ff7a45', '#ff4d8d', false),
  _p('mint', 'Mint', '#eefaf4', '#ffffff', '#def5e9', '#12332a', '#5f8a78', '#10b981', '#06b6d4', false),
];

/// "AnajakVPN": the look of the AnajakVPN app, also glass cards, its power button and font (ui/night.dart).
const anajakId = 'anajak';

/// Special and holiday themes: a colour theme plus a living scene behind the main screen (holiday_art.dart, ui/holiday.dart).
final List<Palette> holidayThemes = [
  _p('day', 'Day', '#d6efff', '#ffffff', '#e8f3fd', '#12294a', '#486482', '#1d5be0', '#1a8fe0', false),
  _p('night', 'Night', '#0d0926', '#1e1746', '#2a2160', '#f5f1ff', '#b0a6d8', '#8a63ff', '#b45cf5', true),
  _p(anajakId, 'AnajakVPN', '#050507', '#14151b', '#1a202b', '#f2f5fa', '#8c95a8', '#f3b94d', '#ffd54a', true),
  _p('christmas', 'Christmas', '#0b1f2c', '#14323f', '#1c4353', '#f2f8fa', '#a3bec8', '#f0485d', '#f4694f', true),
  _p('newyear', 'New Year', '#0c0e26', '#191b40', '#252857', '#f6f3ff', '#a9a6d0', '#ffd36b', '#ff7ab8', true),
  _p('chinese', 'Chinese New Year', '#3a0a11', '#58131b', '#701c24', '#fff3e0', '#e0ad9d', '#ffc64d', '#ff8f45', true),
  _p('khmer', 'Khmer New Year', '#fff0cf', '#ffffff', '#fff1d6', '#43210c', '#855f3f', '#d9541e', '#d63a7a', false),
  _p('waterfest', 'Water Festival', '#071c33', '#0f2c4a', '#173b5f', '#eff8ff', '#9dbdd8', '#1c9fd2', '#2f6fe8', true),
];

const defaultThemeId = 'light';

/// "Smart": made from the wallpaper's colours (wallpaper.dart). Null without a wallpaper.
const smartId = 'smart';
Palette? smartTheme;

/// The plain colour themes to choose from: Smart first when there is one.
List<Palette> get colourThemes => [if (smartTheme != null) smartTheme!, ...themes];
List<Palette> get allThemes => [...colourThemes, ...holidayThemes];

Palette themeById(String? id) => allThemes.firstWhere((t) => t.id == id, orElse: () => themes.firstWhere((t) => t.id == defaultThemeId));

/// Provides the (animated) palette to the tree.
class PaletteScope extends InheritedWidget {
  final Palette p;
  const PaletteScope({super.key, required this.p, required super.child});
  static Palette of(BuildContext c) => c.dependOnInheritedWidgetOfExactType<PaletteScope>()!.p;
  @override
  bool updateShouldNotify(PaletteScope old) => old.p != p;
}

extension PaletteCtx on BuildContext {
  Palette get pal => PaletteScope.of(this);
}
