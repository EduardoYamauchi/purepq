// Compares the base64url codec of the JOSE layer with the one of
// dart:convert, which looks up tables, on every length up to 100 bytes and
// on every single character.

import 'dart:convert' as convert;
import 'dart:math';
import 'dart:typed_data';

import 'package:purepq/src/internal/base64url.dart';
import 'package:test/test.dart';

/// base64url without padding, as dart:convert writes it.
String reference(Uint8List bytes) =>
    convert.base64Url.encode(bytes).replaceAll('=', '');

/// The strict decoder the JOSE layer had up to version 1.1.1, built on
/// dart:convert: the alphabet is checked first, and a text with the wrong
/// length or unused bits that are not zero is rejected.
Uint8List? referenceDecode(String text) {
  if (!RegExp(r'^[A-Za-z0-9_-]*$').hasMatch(text)) return null;
  try {
    return convert.base64Url.decode(text.padRight((text.length + 3) & ~3, '='));
  } on FormatException {
    return null;
  }
}

void main() {
  final random = Random(20261206);
  Uint8List randomBytes(int length) => Uint8List.fromList([
    for (var i = 0; i < length; i++) random.nextInt(256),
  ]);

  test('encodes like dart:convert, for every length up to 100 bytes', () {
    for (var length = 0; length <= 100; length++) {
      for (final bytes in [
        Uint8List(length),
        Uint8List(length)..fillRange(0, length, 0xff),
        randomBytes(length),
        randomBytes(length),
      ]) {
        expect(base64UrlEncode(bytes), reference(bytes), reason: '$bytes');
      }
    }
  });

  test('encodes every value of a sextet to its character', () {
    const alphabet =
        'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    for (var value = 0; value < 64; value++) {
      // Three bytes whose first sextet is value and the others are zero.
      final bytes = Uint8List.fromList([value << 2, 0, 0]);
      expect(base64UrlEncode(bytes)[0], alphabet[value]);
    }
  });

  test('decodes what it encodes, for every length up to 100 bytes', () {
    for (var length = 0; length <= 100; length++) {
      final bytes = randomBytes(length);
      expect(base64UrlDecode(base64UrlEncode(bytes)), bytes);
    }
  });

  test('accepts and rejects each character as dart:convert does', () {
    for (var unit = 0; unit < 0x180; unit++) {
      // In the first place of a full group the unused bits question does
      // not arise, so only the alphabet decides.
      final text = '${String.fromCharCode(unit)}AAA';
      expect(base64UrlDecode(text), referenceDecode(text), reason: '$unit');
    }
    for (final unit in [0x100, 0x141, 0x1ff, 0xffff]) {
      expect(base64UrlDecode('${String.fromCharCode(unit)}AAA'), isNull);
    }
  });

  test('rejects padding, the other alphabet and impossible lengths', () {
    for (final text in ['AA==', 'AAA=', 'A', 'AAAAA', '+AAA', '/AAA', 'A A']) {
      expect(base64UrlDecode(text), isNull, reason: text);
    }
    expect(base64UrlDecode(''), isEmpty);
  });

  test('rejects unused trailing bits that are not zero', () {
    // One byte: the second character carries four unused bits.
    expect(base64UrlDecode('AA'), [0]);
    for (final text in ['AB', 'AP', 'A_']) {
      expect(base64UrlDecode(text), isNull, reason: text);
    }
    // Two bytes: the third character carries two unused bits.
    expect(base64UrlDecode('AAA'), [0, 0]);
    for (final text in ['AAB', 'AAD']) {
      expect(base64UrlDecode(text), isNull, reason: text);
    }
  });

  test('agrees with dart:convert on damaged texts', () {
    const alphabet =
        'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+/=. ';
    for (var round = 0; round < 3000; round++) {
      final bytes = randomBytes(random.nextInt(48));
      final units = base64UrlEncode(bytes).codeUnits.toList();
      if (units.isEmpty || random.nextBool()) {
        units.add(alphabet.codeUnitAt(random.nextInt(alphabet.length)));
      } else {
        units[random.nextInt(units.length)] = alphabet.codeUnitAt(
          random.nextInt(alphabet.length),
        );
      }
      final text = String.fromCharCodes(units);
      expect(base64UrlDecode(text), referenceDecode(text), reason: text);
    }
  });
}
