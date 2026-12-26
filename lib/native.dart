import 'dart:async';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// Bridge to the Swift side (ios/Runner/VpnBridge.swift).
class Native {
  static const _m = MethodChannel('ajk/vpn');
  static const _e = EventChannel('ajk/vpn/events');

  static Stream<Map<dynamic, dynamic>> events() =>
      kIsWeb ? const Stream<Map<dynamic, dynamic>>.empty() : _e.receiveBroadcastStream().cast<Map<dynamic, dynamic>>();

  static Future<void> connect(String configJson, String name, {bool exact = false}) async =>
      _m.invokeMethod('connect', {'config': configJson, 'name': name, 'exact': exact});

  /// Another server while the VPN is on, without taking it down. The answer is the id of the server in use then, '' = not possible like this:
  /// disconnect and connect instead. Throws PlatformException(message) when the new server does not work (the VPN ends then).
  static Future<String> switchServer(String configJson) async => (await _m.invokeMethod<String>('switch', {'config': configJson})) ?? '';

  /// The chosen server goes into the saved VPN configuration: the Control Center button, the widget and Shortcuts use it.
  static Future<void> prepare(String configJson, String name) async {
    if (kIsWeb) return;
    try { await _m.invokeMethod('prepare', {'config': configJson, 'name': name}); } catch (_) {}
  }

  static Future<void> disconnect() async => _m.invokeMethod('disconnect');

  /// Latency like a speed test shows it (one round trip on an open connection, after an end-to-end check), in ms.
  /// [viaTunnel]: the VPN is connected, run the test inside the extension. Throws PlatformException(message) on failure.
  static Future<int> ping(String profileJson, String deviceId, String deviceName, {int timeoutMs = 6000, bool viaTunnel = false}) async =>
      (await _m.invokeMethod<int>('ping', {'profile': profileJson, 'deviceId': deviceId, 'deviceName': deviceName, 'timeoutMs': timeoutMs, 'viaTunnel': viaTunnel}))!;

  static Future<Map<String, String>> deviceInfo() async {
    if (kIsWeb) return {};
    return (await _m.invokeMapMethod<String, String>('deviceInfo')) ?? {};
  }

  static Future<String> l1Encrypt(String plain, String seed, String aad) async =>
      (await _m.invokeMethod<String>('l1Encrypt', {'plain': plain, 'seed': seed, 'aad': aad}))!;

  static Future<String?> l1Decrypt(String blob, String seed, String aad) async {
    try { return await _m.invokeMethod<String>('l1Decrypt', {'blob': blob, 'seed': seed, 'aad': aad}); } catch (_) { return null; }
  }

  static Future<String?> l2Decrypt(String blob) async {
    try { return await _m.invokeMethod<String>('l2Decrypt', {'blob': blob}); } catch (_) { return null; }
  }
}
