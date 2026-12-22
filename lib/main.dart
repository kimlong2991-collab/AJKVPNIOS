import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'l10n.dart';
import 'store.dart';
import 'theme.dart';
import 'wallpaper.dart';
import 'ui/home.dart';
import 'ui/night.dart';
import 'ui/ui_scale.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  FlutterError.onError = (d) { FlutterError.presentError(d); debugPrint('AJK error: ${d.exception}'); };
  runZonedGuarded(() => runApp(const Boot()), (e, s) => debugPrint('AJK zone error: $e\n$s'));
}

class Boot extends StatefulWidget {
  const Boot({super.key});
  @override
  State<Boot> createState() => _BootState();
}

class _BootState extends State<Boot> {
  AppStore? st;
  Object? err;

  @override
  void initState() { super.initState(); _start(); }

  Future<void> _start() async {
    setState(() { err = null; });
    try {
      final s = AppStore();
      await s.init().timeout(const Duration(seconds: 15));
      if (mounted) setState(() => st = s);
    } catch (e, trace) {
      debugPrint('AJK init failed: $e\n$trace');
      if (mounted) setState(() => err = e);
    }
  }

  @override
  Widget build(BuildContext context) {
    final s = st;
    if (s != null) return AjkApp(s);
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      home: Scaffold(
        backgroundColor: Colors.white,
        body: Center(
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            Image.asset('assets/logo.png', width: 150, height: 150, errorBuilder: (_, __, ___) => const Icon(Icons.vpn_key, size: 96, color: Color(0xFF1E5BFF))),
            const SizedBox(height: 24),
            if (err == null) const SizedBox(width: 26, height: 26, child: CircularProgressIndicator(strokeWidth: 3))
            else ...[
              Padding(padding: const EdgeInsets.symmetric(horizontal: 32), child: Text('Startup failed:\n$err', textAlign: TextAlign.center, style: const TextStyle(color: Colors.black54))),
              const SizedBox(height: 12),
              FilledButton(onPressed: _start, child: Text(L.t('Retry'))),
            ],
          ]),
        ),
      ),
    );
  }
}

/// Root: animates between palettes (350 ms fade) and hands the current one to the tree.
class AjkApp extends StatefulWidget {
  final AppStore st;
  const AjkApp(this.st, {super.key});
  @override
  State<AjkApp> createState() => _AjkAppState();
}

class _AjkAppState extends State<AjkApp> with SingleTickerProviderStateMixin {
  late Palette from, to;
  late final AnimationController ac = AnimationController(vsync: this, duration: const Duration(milliseconds: 350));

  @override
  void initState() {
    super.initState();
    from = to = themeById(widget.st.themeId);
    ac.value = 1;
    Wallpaper.rev.addListener(_wall);
  }

  void _wall() { if (mounted) setState(() {}); }

  void pickTheme(String id) {
    final cur = Palette.lerp(from, to, Curves.easeOut.transform(ac.value));
    from = cur; to = themeById(id);
    widget.st.themeId = id; widget.st.changed();
    ac.forward(from: 0);
  }

  @override
  Widget build(BuildContext context) => AnimatedBuilder(
        animation: ac,
        builder: (_, __) {
          final base = Palette.lerp(from, to, Curves.easeOut.transform(ac.value));
          final p = Wallpaper.see(base);              // cards 80 % opaque over a wallpaper
          final wall = Wallpaper.bytes;
          SystemChrome.setSystemUIOverlayStyle(p.dark ? SystemUiOverlayStyle.light : SystemUiOverlayStyle.dark);
          return PaletteScope(p: p, child: MaterialApp(
            debugShowCheckedModeBanner: false, title: 'AJKVPN',
            theme: ThemeData(fontFamily: Night.font(p), brightness: p.dark ? Brightness.dark : Brightness.light, scaffoldBackgroundColor: wall != null ? Colors.transparent : p.bg, useMaterial3: true,
                colorScheme: ColorScheme.fromSeed(seedColor: p.a, brightness: p.dark ? Brightness.dark : Brightness.light)),
            // same compact size on every iPhone; the wallpaper with the dim layer behind everything
            builder: (_, child) => wall == null ? UiScale(child: child!) : Stack(fit: StackFit.expand, children: [
              Image.memory(wall, fit: BoxFit.cover, gaplessPlayback: true),
              ColoredBox(color: p.bg.withOpacity(Wallpaper.dim)),
              UiScale(child: child!),
            ]),
            home: HomePage(widget.st, pickTheme),
          ));
        },
      );

  @override
  void dispose() { Wallpaper.rev.removeListener(_wall); ac.dispose(); super.dispose(); }
}
