/// base64url without padding that does not look up tables with secret
/// indexes.
///
/// A private JSON Web Key carries the seed of the key in base64url. The codec
/// of `dart:convert` maps characters through a table, so which table entries
/// it touches depends on the seed. The functions here compute the mapping
/// with arithmetic instead, the same way for every input.
///
/// The two directions use the forms of the package `cnsa`, which its timing
/// check measured on x64 runners: the encoder multiplies by 0 or 1 and the
/// decoder selects with masks. On AMD processors the other forms made the
/// time depend on the key (risk R-15 of `cnsa`).
library;

import 'dart:typed_data';

/// Encodes [bytes] as base64url without padding (RFC 7515, section 2).
String base64UrlEncode(Uint8List bytes) {
  final length = bytes.length;
  final output = Uint8List((length * 4 + 2) ~/ 3);
  var position = 0;
  for (var i = 0; i < length; i += 3) {
    // How many bytes the group has depends only on the length.
    final remaining = length - i;
    final b0 = bytes[i];
    final b1 = remaining > 1 ? bytes[i + 1] : 0;
    final b2 = remaining > 2 ? bytes[i + 2] : 0;
    output[position++] = _encodeSextet(b0 >> 2);
    output[position++] = _encodeSextet(((b0 & 0x03) << 4) | (b1 >> 4));
    if (remaining > 1) {
      output[position++] = _encodeSextet(((b1 & 0x0f) << 2) | (b2 >> 6));
    }
    if (remaining > 2) output[position++] = _encodeSextet(b2 & 0x3f);
  }
  return String.fromCharCodes(output);
}

/// Decodes base64url without padding, or returns `null`.
///
/// Padding, characters of the other base64 alphabet and an encoding whose
/// unused trailing bits are not zero are all rejected, so every byte string
/// has exactly one accepted spelling. The result does not say where the
/// text is invalid.
Uint8List? base64UrlDecode(String text) {
  final length = text.length;
  // A text of 4n + 1 characters encodes no byte string.
  if (length & 3 == 1) return null;

  final output = Uint8List((length * 3) >> 2);
  var invalid = 0;
  var position = 0;
  for (var i = 0; i < length; i += 4) {
    // How many characters the group has depends only on the length.
    final count = length - i < 4 ? length - i : 4;
    var group = 0;
    for (var j = 0; j < 4; j++) {
      var sextet = 0;
      if (j < count) {
        final unit = text.codeUnitAt(i + j);
        // Units above 127 are never valid. Masking keeps the arithmetic of
        // _decodeSextet in range.
        invalid |= unit >> 7;
        final decoded = _decodeSextet(unit & 0x7f);
        invalid |= decoded >> 6;
        sextet = decoded & 0x3f;
      }
      group = (group << 6) | sextet;
    }
    output[position++] = group >> 16;
    if (count > 2) output[position++] = (group >> 8) & 0xff;
    if (count > 3) output[position++] = group & 0xff;
    // Bits of a short last group that belong to no byte must be zero.
    invalid |= group & (count == 2 ? 0xffff : (count == 3 ? 0xff : 0));
  }
  return invalid == 0 ? output : null;
}

/// The base64url character of a value from 0 to 63.
///
/// Each boundary adds or subtracts its offset times a 0 or 1.
int _encodeSextet(int value) {
  // Start in the range of 'A' and move to the next alphabet range each time
  // the value passes a boundary: 'a' at 26, '0' at 52, '-' at 62, '_' at 63.
  var character = value + 0x41;
  character += _atLeast(value, 26) * 6;
  character -= _atLeast(value, 52) * 75;
  character -= _atLeast(value, 62) * 13;
  character += _atLeast(value, 63) * 49;
  return character;
}

/// The value of the base64url character [unit], below 128, or 64 if it is
/// not part of the alphabet.
///
/// Each range of the alphabet gets a mask of 0xff or 0, and the masks select
/// the value.
int _decodeSextet(int unit) {
  final upper = _rangeMask(unit, 0x41, 0x5a);
  final lower = _rangeMask(unit, 0x61, 0x7a);
  final digit = _rangeMask(unit, 0x30, 0x39);
  final minus = _rangeMask(unit, 0x2d, 0x2d);
  final underscore = _rangeMask(unit, 0x5f, 0x5f);
  final value =
      (upper & (unit - 0x41)) |
      (lower & (unit - 0x61 + 26)) |
      (digit & (unit - 0x30 + 52)) |
      (minus & 62) |
      (underscore & 63);
  final valid = (upper | lower | digit | minus | underscore) & 1;
  return value | ((valid ^ 1) << 6);
}

/// 0xff if [low] <= [value] <= [high], else 0, for values from 0 to 255.
int _rangeMask(int value, int low, int high) {
  final bit = _inRange(value, low, high);
  return (bit << 8) - bit;
}

/// 1 if [value] is at least [bound], else 0, for values from 0 to 255.
int _atLeast(int value, int bound) => (value + 256 - bound) >> 8;

/// 1 if [low] <= [value] <= [high], else 0, for values from 0 to 255.
int _inRange(int value, int low, int high) =>
    _atLeast(value, low) & _atLeast(high, value);
