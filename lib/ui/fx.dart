import 'dart:math' as math;
import 'package:flutter/material.dart';
import 'package:flutter/scheduler.dart';
import '../theme.dart';

// ====================================================================== animated header logo + mood
/// Header logo (port of the Android logo_anim + LogoMood).
///  * Normal: the neon eye-glow loop, 9 small WebP frames played forward then back (eyes open, glow, close); only the OLD frame
///    fades out (110 ms) on top of the new, fully opaque one, so the picture never gets lighter between frames.
///  * [angry] (connect failed): the loop stops on the eyes-open frame, the picture turns red (300 ms), the logo shakes once,
///    a red ring glows and an anime anger mark pops in at the top-right corner and keeps throbbing.
///  * Runs only while the app is in the foreground; with "reduce motion" on, a still frame (angry look still, no motion).
class AnimLogo extends StatefulWidget {
  final double size; final bool angry;
  const AnimLogo({super.key, this.size = 42, required this.angry});
  @override
  State<AnimLogo> createState() => _AnimLogoState();
}

class _AnimLogoState extends State<AnimLogo> with TickerProviderStateMixin, WidgetsBindingObserver {
  /// (frame, ms): forward 0..8 then back 7..1, same schedule as drawable/logo_anim.xml.
  static const _sched = <(int, int)>[
    (0, 420), (1, 110), (2, 110), (3, 110), (4, 110), (5, 110), (6, 110), (7, 110), (8, 1100),
    (7, 95), (6, 95), (5, 95), (4, 95), (3, 95), (2, 95), (1, 95),
  ];
  static const _fadeMs = 110, _eyesOpen = 8;
  static final _total = _sched.fold<int>(0, (a, e) => a + e.$2);
  static const _red = Color(0xFFFF2B4E);

  late final Ticker _ticker = createTicker(_onTick);
  final ValueNotifier<int> _clock = ValueNotifier(0);            // ms inside the loop, drives the frame / cross-fade
  late final AnimationController _tint = AnimationController(vsync: this, duration: const Duration(milliseconds: 300));
  late final AnimationController _shake = AnimationController(vsync: this, duration: const Duration(milliseconds: 520));
  late final AnimationController _appear = AnimationController(vsync: this, duration: const Duration(milliseconds: 500), reverseDuration: const Duration(milliseconds: 220));
  late final AnimationController _throb = AnimationController(vsync: this, duration: const Duration(milliseconds: 420));
  bool _fg = true, _reduce = false, _precached = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _appear.addStatusListener((s) { if (s == AnimationStatus.completed) _startThrob(); });
    if (widget.angry) { _tint.value = 1; _appear.value = 1; }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _reduce = MediaQuery.maybeOf(context)?.disableAnimations ?? false;
    if (!_precached) {
      _precached = true;
      for (var i = 0; i < 9; i++) { precacheImage(AssetImage(_path(i)), context); }
    }
    _sync();
    if (widget.angry && !_reduce && _appear.isCompleted) _startThrob();
  }

  static String _path(int i) => 'assets/logo_anim/logo_anim_$i.webp';

  @override
  void didUpdateWidget(AnimLogo old) {
    super.didUpdateWidget(old);
    if (old.angry == widget.angry) return;
    if (widget.angry) {
      if (_reduce) { _tint.value = 1; _appear.value = 1; _sync(); return; }
      _tint.forward();
      _shake.forward(from: 0);
      _appear.forward(from: 0);
    } else {
      _throb.stop(); _throb.value = 0;
      _shake.stop(); _shake.value = 0;
      if (_reduce) { _tint.value = 0; _appear.value = 0; } else { _tint.reverse(); _appear.reverse(); }
    }
    _sync();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState s) {
    _fg = s == AppLifecycleState.resumed;
    if (!_fg) { _throb.stop(); } else if (widget.angry && !_reduce && _appear.isCompleted) { _startThrob(); }
    _sync();
  }

  void _startThrob() { if (widget.angry && _fg && !_reduce) _throb.repeat(reverse: true); }

  /// The eye loop runs only in the foreground, not angry, and with motion allowed.
  void _sync() {
    final run = _fg && !widget.angry && !_reduce;
    if (run && !_ticker.isActive) { _clock.value = 0; _ticker.start(); }
    else if (!run && _ticker.isActive) { _ticker.stop(); _clock.value = -1; }
  }

  void _onTick(Duration d) { _clock.value = d.inMilliseconds % _total; }


  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _ticker.dispose(); _clock.dispose(); _tint.dispose(); _shake.dispose(); _appear.dispose(); _throb.dispose();
    super.dispose();
  }

  Widget _frame(int i) => Image.asset(_path(i), fit: BoxFit.cover, gaplessPlayback: true, filterQuality: FilterQuality.medium,
      errorBuilder: (_, __, ___) => Image.asset('assets/logo.png', fit: BoxFit.cover));

  /// Eyes-open frame when still (angry / reduce motion / background), else the loop frame with the old one fading out on top.
  Widget _loop(int t) {
    if (!_ticker.isActive) return _frame(_eyesOpen);
    var acc = 0, idx = 0;
    for (var i = 0; i < _sched.length; i++) { if (t < acc + _sched[i].$2) { idx = i; break; } acc += _sched[i].$2; idx = i; }
    final since = t - acc;
    final cur = _sched[idx].$1, prev = _sched[(idx + _sched.length - 1) % _sched.length].$1;
    if (since >= _fadeMs || prev == cur) return _frame(cur);
    return Stack(fit: StackFit.expand, children: [_frame(cur), Opacity(opacity: 1 - since / _fadeMs, child: _frame(prev))]);
  }

  static const _id = <double>[1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0];
  static const _redM = <double>[0.50, 0.55, 0.45, 0, 40, 0.05, 0.10, 0.08, 0, 0, 0.06, 0.10, 0.10, 0, 0, 0, 0, 0, 1, 0];

  /// Blends the logo from its own colours (t = 0) into a deep angry red (t = 1), keeping all the detail.
  ColorFilter? _filter(double t) {
    if (t <= 0) return null;
    return ColorFilter.matrix([for (var i = 0; i < 20; i++) _id[i] + (_redM[i] - _id[i]) * t]);
  }

  /// Quick left-right "grr" that fades out (keyframes of LogoMood.shake, 4 dp).
  double _dx(double t) {
    const d = 4.0;
    const k = <double>[0, -d, d, -d * .8, d * .8, -d * .5, d * .5, -d * .2, 0];
    if (t <= 0 || t >= 1) return 0;
    final x = t * (k.length - 1), i = x.floor();
    return k[i] + (k[i + 1] - k[i]) * (x - i);
  }

  static double _over(double x) { final t = x - 1; return t * t * (4 * t + 3) + 1; }     // OvershootInterpolator(3)

  @override
  Widget build(BuildContext context) {
    final p = context.pal, s = widget.size;
    return AnimatedBuilder(
      animation: Listenable.merge([_tint, _shake, _appear, _throb]),
      builder: (_, __) {
        final u = ((_appear.value * 500 - 120) / 380).clamp(0.0, 1.0);          // mark: starts 120 ms in, 380 ms long
        final ringA = (_appear.value * 500 / 260).clamp(0.0, 1.0);
        final th = Curves.easeInOut.transform(_throb.value);
        final markScale = (0.2 + 0.8 * _over(u)) * (1 + 0.22 * th);
        final show = _appear.value > 0;
        return SizedBox(width: s, height: s, child: Transform.translate(offset: Offset(_dx(_shake.value), 0), child: Stack(clipBehavior: Clip.none, children: [
          Container(width: s, height: s, padding: const EdgeInsets.all(3),
              decoration: BoxDecoration(shape: BoxShape.circle, gradient: p.grad,
                  boxShadow: const [BoxShadow(color: Color(0x33000000), blurRadius: 8, offset: Offset(0, 3))]),
              child: ClipOval(child: ColorFiltered(
                  colorFilter: _filter(_tint.value) ?? const ColorFilter.mode(Colors.transparent, BlendMode.dst),
                  child: ValueListenableBuilder<int>(valueListenable: _clock, builder: (_, t, __) => _loop(t))))),
          if (show) Positioned.fill(child: IgnorePointer(child: Opacity(opacity: ringA * (1 - 0.55 * th),
              child: Container(decoration: BoxDecoration(shape: BoxShape.circle, border: Border.all(color: _red, width: 2.5)))))),
          if (show) Positioned(top: -6, right: -7, width: 20, height: 20, child: IgnorePointer(child: Opacity(opacity: u,
              child: Transform.rotate(angle: -25 * math.pi / 180 * (1 - u), child: Transform.scale(scale: markScale, child: const _AngerMark()))))),
        ])));
      },
    );
  }
}

/// Anime anger mark (the "vein" pop): four curved strokes, white outline under a red line (drawable/ic_anger.xml).
class _AngerMark extends StatelessWidget {
  const _AngerMark();
  @override
  Widget build(BuildContext context) => const CustomPaint(painter: _AngerPainter());
}

class _AngerPainter extends CustomPainter {
  const _AngerPainter();
  @override
  void paint(Canvas c, Size s) {
    c.scale(s.width / 24, s.height / 24);
    final path = Path()
      ..moveTo(10, 3)..quadraticBezierTo(10.4, 10, 3, 10.2)
      ..moveTo(14, 3)..quadraticBezierTo(13.6, 10, 21, 10.2)
      ..moveTo(10, 21)..quadraticBezierTo(10.4, 14, 3, 13.8)
      ..moveTo(14, 21)..quadraticBezierTo(13.6, 14, 21, 13.8);
    Paint stroke(Color col, double w) => Paint()..style = PaintingStyle.stroke..strokeCap = StrokeCap.round..strokeWidth = w..color = col..isAntiAlias = true;
    c.drawPath(path, stroke(Colors.white, 5));
    c.drawPath(path, stroke(const Color(0xFFFF2B4E), 2.8));
  }
  @override
  bool shouldRepaint(_AngerPainter o) => false;
}

// ====================================================================== spinning refresh icon
/// Icon that turns once per second while [spinning] (the Update buttons while a subscription downloads).
class SpinIcon extends StatefulWidget {
  final IconData icon; final double size; final Color color; final bool spinning;
  const SpinIcon({super.key, required this.icon, required this.size, required this.color, required this.spinning});
  @override
  State<SpinIcon> createState() => _SpinIconState();
}

class _SpinIconState extends State<SpinIcon> with SingleTickerProviderStateMixin {
  late final AnimationController _c = AnimationController(vsync: this, duration: const Duration(seconds: 1));
  @override
  void initState() { super.initState(); if (widget.spinning) _c.repeat(); }
  @override
  void didUpdateWidget(SpinIcon o) {
    super.didUpdateWidget(o);
    if (widget.spinning && !_c.isAnimating) { _c.repeat(); }
    else if (!widget.spinning && _c.isAnimating) { _c.stop(); _c.value = 0; }
  }
  @override
  void dispose() { _c.dispose(); super.dispose(); }
  @override
  Widget build(BuildContext context) => RotationTransition(turns: _c, child: Icon(widget.icon, size: widget.size, color: widget.color));
}

// ====================================================================== scroll fade in / out
/// Shared state of the list's scroll: set by a NotificationListener around the ListView, read by every [ScrollFx].
class ScrollFxHub {
  int dir = 0;              // +1 scrolling down, -1 scrolling up
  bool active = false;      // the user is dragging / flinging (not a programmatic jump)
  bool onNotification(ScrollNotification n) {
    if (n.depth != 0) return false;
    if (n is ScrollStartNotification) { active = true; }
    else if (n is ScrollUpdateNotification) { final d = n.scrollDelta ?? 0; if (d != 0) dir = d > 0 ? 1 : -1; }
    else if (n is ScrollEndNotification) { active = false; }
    return false;
  }
}

/// Server list scroll motion (port of Android ScrollMotion), both directions:
///  * a card that comes into view while you scroll glides in from the side you scroll towards (rises from below when scrolling
///    down, drops from above when scrolling up), fading and scaling up (340 ms, soft ease-out);
///  * cards that leave at the top / bottom edge fade and shrink with the scroll position (no timer, so no lag on a fling).
/// With "reduce motion" only the edge fade stays.
class ScrollFx extends StatefulWidget {
  final ScrollFxHub hub; final Widget child;
  const ScrollFx({super.key, required this.hub, required this.child});
  @override
  State<ScrollFx> createState() => _ScrollFxState();
}

class _ScrollFxState extends State<ScrollFx> with SingleTickerProviderStateMixin {
  static const _enterEase = Cubic(0.22, 1, 0.36, 1), _edgeEase = Cubic(0.33, 0, 0.2, 1);
  late final AnimationController _in = AnimationController(vsync: this, duration: const Duration(milliseconds: 340), value: 1);
  int _from = 0;

  @override
  void initState() {
    super.initState();
    final h = widget.hub;
    if (h.active && h.dir != 0) { _from = h.dir; _in.forward(from: 0); }
    WidgetsBinding.instance.addPostFrameCallback((_) { if (mounted) setState(() {}); });      // first real edge value, once laid out
  }

  @override
  void dispose() { _in.dispose(); super.dispose(); }

  double _edge() {
    final sc = Scrollable.maybeOf(context);
    final vp = sc?.context.findRenderObject(), me = context.findRenderObject();
    if (vp is! RenderBox || me is! RenderBox || !vp.hasSize || !me.attached || !me.hasSize || !vp.attached) return 1;
    try {
      final top = me.localToGlobal(Offset.zero, ancestor: vp).dy;
      final h = math.max(1.0, me.size.height);
      final inTop = ((top + h) / h).clamp(0.0, 1.0), inBottom = ((vp.size.height - top) / h).clamp(0.0, 1.0);
      return _edgeEase.transform(math.min(inTop, inBottom));
    } catch (_) { return 1; }
  }

  @override
  Widget build(BuildContext context) {
    final pos = Scrollable.maybeOf(context)?.position;
    return AnimatedBuilder(
      animation: Listenable.merge([_in, if (pos != null) pos]),
      child: widget.child,
      builder: (_, ch) {
        final n = _enterEase.transform(_in.value), e = _edge();
        if (n >= 1 && e >= 1) return Opacity(opacity: 1, child: Transform(transform: Matrix4.identity(), child: ch));   // same wrapper always: no remount of the card
        final sc = (0.92 + 0.08 * e) * (0.94 + 0.06 * n);
        return Opacity(opacity: ((0.12 + 0.88 * e) * n).clamp(0.0, 1.0), child: Transform(alignment: Alignment.center,
            transform: Matrix4.identity()..translate(0.0, (1 - n) * _from * 26.0)..scale(sc), child: ch));
      },
    );
  }
}

// ====================================================================== subscription panel
/// One slice of the soft rounded panel behind a subscription container and its servers (Android SubBoxDecoration).
/// [slice]: 1 = top (the header), 2 = middle, 3 = bottom. Consecutive slices join into one panel.
class PanelSlice extends StatelessWidget {
  final Palette p; final int slice; final Widget child;
  const PanelSlice({super.key, required this.p, required this.slice, required this.child});
  @override
  Widget build(BuildContext context) => CustomPaint(painter: _PanelPainter(p, slice), child: child);
}

class _PanelPainter extends CustomPainter {
  final Palette p; final int slice;
  _PanelPainter(this.p, this.slice);
  @override
  void paint(Canvas c, Size s) {
    const r = 20.0;
    c.save();
    c.clipRect(Offset.zero & s);
    final rect = Rect.fromLTRB(0.5, slice == 1 ? 0.5 : -r * 2, s.width - 0.5, slice == 3 ? s.height - 0.5 : s.height + r * 2);
    final rr = RRect.fromRectAndRadius(rect, const Radius.circular(r));
    c.drawRRect(rr, Paint()..color = Color.lerp(p.a, p.b, .5)!.withOpacity(.11));
    c.drawRRect(rr, Paint()..style = PaintingStyle.stroke..strokeWidth = 1..color = p.a.withOpacity(.28));
    c.restore();
  }
  @override
  bool shouldRepaint(_PanelPainter o) => o.slice != slice || o.p.a != p.a || o.p.b != p.b;
}
