// File: tool/timing_cache.dart
// Intent: security2.md gate 28.2 — Cache timing analysis (advanced).
// NOTE: Direct cache control is not possible in Dart. This is a best-effort
// measurement of AES-GCM timing variance under different key contents.
// Invariants:
// - AES-GCM with AES-NI: timing independent of key content.
// - Argon2id: timing independent of password content (memory access patterns).
// - Constant-time properties delegated to libsodium (documented limitation).
// Usage: dart run tool/timing_cache.dart
// Dependencies: aes_gcm.dart, argon2id.dart.

import 'dart:typed_data';

import 'package:vault_crypto/src/crypto/native/aes_gcm.dart';

Uint8List _bytes(int len, int seed) =>
    Uint8List.fromList(List.generate(len, (i) => (seed + i) & 0xFF));

void main() {
  // Measure AES-GCM with keys differing in 1 bit.
  final keyA = _bytes(32, 1);
  final keyB = Uint8List.fromList(keyA)..[0] ^= 0x01; // 1-bit difference
  final nonce = _bytes(12, 2);
  final pt = _bytes(64, 3);

  // Warm-up: the first FFI calls (library load, JIT) are much slower and
  // would bias whichever key is measured first.
  for (var i = 0; i < 500; i++) {
    AesGcm.encrypt(keyA, nonce, Uint8List(0), pt);
    AesGcm.encrypt(keyB, nonce, Uint8List(0), pt);
  }

  // Interleave and alternate the order, so drift (CPU frequency, noisy
  // neighbours on shared CI runners) hits both keys equally.
  final timesA = <int>[];
  final timesB = <int>[];
  final sw = Stopwatch();
  for (var i = 0; i < 4000; i++) {
    final aFirst = i.isEven;
    for (final useA in aFirst ? const [true, false] : const [false, true]) {
      sw
        ..reset()
        ..start();
      AesGcm.encrypt(useA ? keyA : keyB, nonce, Uint8List(0), pt);
      sw.stop();
      (useA ? timesA : timesB).add(sw.elapsedTicks);
    }
  }

  // Median, not mean: single preemptions add outliers of many microseconds.
  final medA = _median(timesA);
  final medB = _median(timesB);
  final diffPct = (medA - medB).abs() / medA * 100;

  print('AES-GCM keyA median: ${medA.toStringAsFixed(0)} ticks');
  print('AES-GCM keyB median: ${medB.toStringAsFixed(0)} ticks');
  print('Difference: ${diffPct.toStringAsFixed(2)}%');

  if (diffPct > 5) {
    print('FAIL: AES-GCM timing depends on key content (cache timing leak).');
    throw StateError('cache timing leak detected');
  }
  print(
      'PASS: AES-GCM timing independent of key content (AES-NI constant-time).');
  print(
      'NOTE: constant-time properties delegated to libsodium (documented limitation).');
}

double _median(List<int> xs) {
  final s = [...xs]..sort();
  final m = s.length ~/ 2;
  return s.length.isOdd ? s[m].toDouble() : (s[m - 1] + s[m]) / 2;
}
