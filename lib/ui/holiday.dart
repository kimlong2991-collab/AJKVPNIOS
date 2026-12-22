import 'dart:ui' as ui;
import 'package:flutter/material.dart';
import 'package:flutter/scheduler.dart';
import '../holiday_art.dart';
import '../theme.dart';
import '../wallpaper.dart';

/// Background of the main screen: the theme's colour, and with a holiday theme its living scene ([HolidayArt]).
/// The scene moves only while the app is in the foreground, "Moving effects" (Theme) is on and iOS "Reduce Motion" is off.
class HolidayBackdrop extends StatelessWidget {
  final Palette p; final bool effects;
  /// Height of the footer (the scene stands on it) and of the status bar.
  final double footer, top;
  /// AnajakVPN theme: 0 = off, 1 = connecting (the stars fly), 2 = on.
  final int mood;
  const HolidayBackdrop({super.key, required this.p, required this.effects, required this.footer, required this.top, this.mood = 0});

  @override
  Widget build(BuildContext context) {
    final kind = holidayOf(p.id);
    return ColoredBox(
      color: Wallpaper.has ? Colors.transparent : p.bg,
      child: kind == null
          ? const SizedBox.expand()
          : TweenAnimationBuilder<double>(
              key: ValueKey(kind), tween: Tween(begin: 0, end: 1), duration: const Duration(milliseconds: 450), curve: Curves.easeOut,
              builder: (_, v, child) => Opacity(opacity: v, child: child),
              child: _Scene(kind: kind, effects: effects, footer: footer, top: top, mood: mood)),
    );
  }
}

class _Scene extends StatefulWidget {
  final Holiday kind; final bool effects; final double footer, top; final int mood;
  const _Scene({required this.kind, required this.effects, required this.footer, required this.top, required this.mood});
  @override
  State<_Scene> createState() => _SceneState();
}

class _SceneState extends State<_Scene> with SingleTickerProviderStateMixin, WidgetsBindingObserver {
  late final HolidayArt _art = HolidayArt(widget.kind);
  late final Ticker _ticker = createTicker(_tick);
  final ValueNotifier<double> _time = ValueNotifier(0);
  double _base = 0;                       // seconds shown before the ticker was last started
  bool _fg = true, _reduce = false;

  bool get _moving => widget.effects && !_reduce;

  void _tick(Duration d) => _time.value = _base + d.inMicroseconds / 1e6;

  void _sync() {
    final run = _moving && _fg;
    if (run && !_ticker.isActive) { _base = _time.value; _ticker.start(); }
    if (!run && _ticker.isActive) _ticker.stop();
  }

  @override
  void initState() { super.initState(); WidgetsBinding.instance.addObserver(this); }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _reduce = MediaQuery.maybeOf(context)?.disableAnimations ?? false;
    _sync();
  }

  @override
  void didUpdateWidget(_Scene old) { super.didUpdateWidget(old); _sync(); }

  @override
  void didChangeAppLifecycleState(AppLifecycleState s) { _fg = s == AppLifecycleState.resumed; _sync(); }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _ticker.dispose(); _time.dispose(); _art.free();
    super.dispose();
  }

  // its own layer: a new frame of the scene never repaints the list and the cards
  @override
  Widget build(BuildContext context) {
    _art.mood = widget.mood;
    return IgnorePointer(child: ExcludeSemantics(child: RepaintBoundary(child: CustomPaint(
      size: Size.infinite,
      painter: _ScenePainter(_art, _time, MediaQuery.of(context).devicePixelRatio, widget.footer, widget.top, !Wallpaper.has, _moving)))));
  }
}

class _ScenePainter extends CustomPainter {
  final HolidayArt art; final ValueNotifier<double> time; final double dpr, footer, top; final bool backdrop, moving;
  _ScenePainter(this.art, this.time, this.dpr, this.footer, this.top, this.backdrop, this.moving) : super(repaint: time);

  @override
  void paint(Canvas canvas, Size size) {
    if (size.isEmpty) return;
    art.size(size.width, size.height, dpr);
    canvas.save();
    canvas.clipRect(Offset.zero & size);
    art.draw(canvas, top, size.height - footer + 3, time.value, backdrop, moving);
    canvas.restore();
  }

  @override
  bool shouldRepaint(_ScenePainter o) => o.art != art || o.dpr != dpr || o.footer != footer || o.top != top || o.backdrop != backdrop || o.moving != moving;
}

/// Small still picture of a holiday theme for the theme picker, drawn once.
class HolidayThumb extends StatefulWidget {
  final Holiday kind;
  const HolidayThumb(this.kind, {super.key});
  @override
  State<HolidayThumb> createState() => _HolidayThumbState();
}

class _HolidayThumbState extends State<HolidayThumb> {
  static const _scale = .42;
  ui.Image? _img;
  Size _size = Size.zero;

  ui.Image _make(Size s, double dpr) {
    final art = HolidayArt(widget.kind);
    final w = s.width / _scale, h = s.height / _scale;
    art.size(w, h, dpr * _scale);
    final out = art.shot(w, h, (cv) => widget.kind == Holiday.night ? art.nightThumb(cv) : art.draw(cv, 0, h, 5.2, true, true));
    art.free();
    return out;
  }

  @override
  void dispose() { _img?.dispose(); super.dispose(); }

  @override
  Widget build(BuildContext context) => LayoutBuilder(builder: (c, box) {
        final s = box.biggest;
        if (s.isEmpty || !s.isFinite) return const SizedBox();
        if (_img == null || _size != s) {
          _img?.dispose();
          _img = _make(s, MediaQuery.of(c).devicePixelRatio);
          _size = s;
        }
        return RawImage(image: _img, fit: BoxFit.fill, width: s.width, height: s.height);
      });
}
