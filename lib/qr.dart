import 'dart:typed_data';
import 'package:flutter/services.dart';
import 'l10n.dart';

/// Bridge to the Swift QR code (ios/Runner/QrBridge.swift): scanner, QR picture, share menu.
class Qr {
  static const _m = MethodChannel('ajk/qr');

  /// Opens the full screen scanner. [a] and [b] are the theme colours (ARGB). Null = closed without a code.
  static const _scanTexts = ['Scan QR code', 'Put the QR code inside the square', 'Open app settings', 'Choose image', 'Light', 'Light on',
      'Camera permission is off.\nYou can still choose a QR image.', 'The camera could not be opened.\nChoose a QR image instead.',
      'Reading image…', 'No QR code found in that image'];

  static Future<String?> scan(int a, int b) =>
      _m.invokeMethod<String>('scan', {'a': a, 'b': b, 'tr': {if (L.isKm) for (final s in _scanTexts) s: s == 'Light' ? 'ភ្លើង' : L.t(s)}});

  /// PNG of the QR code with the app icon in the middle. Null = the text is too long for a QR code.
  static Future<Uint8List?> render(String text) async {
    final logo = await rootBundle.load('assets/logo.png');
    return _m.invokeMethod<Uint8List>('render', {'text': text, 'logo': logo.buffer.asUint8List(logo.offsetInBytes, logo.lengthInBytes)});
  }

  static Future<void> sharePng(Uint8List png) => _m.invokeMethod('sharePng', {'png': png});

  static Future<void> shareText(String text) => _m.invokeMethod('shareText', {'text': text});
}
