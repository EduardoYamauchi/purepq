import 'dart:math';
import 'dart:typed_data';

final Random _secureRandom = Random.secure();

/// Returns [length] bytes drawn from the cryptographic random number
/// generator of the platform, `Random.secure()`.
///
/// Throws [UnsupportedError] on platforms that cannot provide one.
Uint8List secureRandomBytes(int length) {
  final bytes = Uint8List(length);
  for (var i = 0; i < length; i++) {
    bytes[i] = _secureRandom.nextInt(256);
  }
  return bytes;
}

/// Compares two byte sequences without returning early on the first
/// difference.
///
/// The running time depends only on the lengths, which are assumed to be
/// public. Dart gives no hard timing guarantees, so treat this as best effort.
bool constantTimeEquals(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var difference = 0;
  for (var i = 0; i < a.length; i++) {
    difference |= a[i] ^ b[i];
  }
  return difference == 0;
}

/// Joins [parts] into a single freshly allocated byte list.
Uint8List concatBytes(List<List<int>> parts) {
  var length = 0;
  for (final part in parts) {
    length += part.length;
  }
  final result = Uint8List(length);
  var offset = 0;
  for (final part in parts) {
    result.setRange(offset, offset + part.length, part);
    offset += part.length;
  }
  return result;
}
