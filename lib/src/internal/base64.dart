/// Base64 that does not look up tables with secret indexes.
///
/// PEM files of private keys are Base64 text. The codec of `dart:convert`
/// maps characters through a table, so which table entries it touches
/// depends on the key. The functions here compute the mapping with
/// arithmetic instead, the same way for every input.
///
/// The code is that of the package `cnsa` 1.4.0, whose timing check measured
/// it on x64 runners. On AMD processors other forms of the same mapping made
/// the time depend on the key (risk R-15 of `cnsa`).
library;

import 'dart:typed_data';

const int _padding = 0x3d;

/// Encodes [bytes] as Base64 with padding (RFC 4648, section 4).
String base64Encode(Uint8List bytes) {
  final output = Uint8List(((bytes.length + 2) ~/ 3) << 2);
  var position = 0;
  for (var i = 0; i < bytes.length; i += 3) {
    final remaining = bytes.length - i;
    final b0 = bytes[i];
    final b1 = remaining > 1 ? bytes[i + 1] : 0;
    final b2 = remaining > 2 ? bytes[i + 2] : 0;
    output[position++] = _encodeSextet(b0 >> 2);
    output[position++] = _encodeSextet(((b0 & 0x03) << 4) | (b1 >> 4));
    output[position++] = remaining > 1
        ? _encodeSextet(((b1 & 0x0f) << 2) | (b2 >> 6))
        : _padding;
    output[position++] = remaining > 2 ? _encodeSextet(b2 & 0x3f) : _padding;
  }
  return String.fromCharCodes(output);
}

/// Decodes Base64 [text], which must not contain whitespace.
///
/// The decoder is strict: the length must be a multiple of four, padding may
/// only appear at the end, and the unused bits before the padding must be
/// zero.
///
/// Throws [FormatException] if the text is not valid Base64. The message
/// does not say where the problem is, so it reveals nothing about the data.
Uint8List base64Decode(String text) {
  final length = text.length;
  if (length & 3 != 0) {
    throw const FormatException('The Base64 text has an incomplete group');
  }
  if (length == 0) return Uint8List(0);

  // The amount of padding depends only on the length of the data.
  var paddingCount = 0;
  if (text.codeUnitAt(length - 1) == _padding) paddingCount++;
  if (text.codeUnitAt(length - 2) == _padding) paddingCount++;
  final characterCount = length - paddingCount;

  final output = Uint8List((length >> 2) * 3 - paddingCount);
  var invalid = 0;
  var position = 0;
  for (var i = 0; i < length; i += 4) {
    var group = 0;
    for (var j = 0; j < 4; j++) {
      var sextet = 0;
      if (i + j < characterCount) {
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
    if (position < output.length) output[position++] = group >> 16;
    if (position < output.length) output[position++] = (group >> 8) & 0xff;
    if (position < output.length) {
      output[position++] = group & 0xff;
    } else {
      // Bits of the last group that do not belong to any byte must be zero.
      invalid |= group & (paddingCount == 2 ? 0xffff : 0xff);
    }
  }
  if (invalid != 0) {
    throw const FormatException('The Base64 text is not valid');
  }
  return output;
}

/// The Base64 character of a value from 0 to 63.
///
/// Each boundary adds or subtracts its offset times a 0 or 1. Selecting the
/// offsets with masks, as the decoder does, made the time of encoding a key
/// depend on the key on two AMD processor models in `cnsa`.
int _encodeSextet(int value) {
  // Start in the range of 'A' and move to the next alphabet range each time
  // the value passes a boundary.
  var character = value + 0x41;
  character += _atLeast(value, 26) * 6;
  character -= _atLeast(value, 52) * 75;
  character -= _atLeast(value, 62) * 15;
  character += _atLeast(value, 63) * 3;
  return character;
}

/// The value of the Base64 character [unit], below 128, or 64 if it is not
/// part of the alphabet.
///
/// Each range of the alphabet gets a mask of 0xff or 0, and the masks select
/// the value. Multiplying each value by 0 or 1 instead made the time of
/// decoding a key file depend on the key on three x64 processor models in
/// `cnsa`.
int _decodeSextet(int unit) {
  final upper = _rangeMask(unit, 0x41, 0x5a);
  final lower = _rangeMask(unit, 0x61, 0x7a);
  final digit = _rangeMask(unit, 0x30, 0x39);
  final plus = _rangeMask(unit, 0x2b, 0x2b);
  final slash = _rangeMask(unit, 0x2f, 0x2f);
  final value =
      (upper & (unit - 0x41)) |
      (lower & (unit - 0x61 + 26)) |
      (digit & (unit - 0x30 + 52)) |
      (plus & 62) |
      (slash & 63);
  final valid = (upper | lower | digit | plus | slash) & 1;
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
