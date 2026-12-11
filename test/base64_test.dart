// Base64 and PEM without tables indexed by the data. The code and these
// tests come from the package cnsa 1.4.0.

import 'dart:convert' as convert;
import 'dart:typed_data';

import 'package:purepq/src/internal/base64.dart';
import 'package:purepq/src/internal/pem.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

void main() {
  group('Base64 without tables', () {
    test('uses the standard alphabet for all 64 values', () {
      // Three bytes per group, built so that the groups walk through every
      // six-bit value.
      final bytes = Uint8List(48);
      for (var i = 0; i < 16; i++) {
        final a = 4 * i;
        bytes[3 * i] = (a << 2) | ((a + 1) >> 4);
        bytes[3 * i + 1] = (((a + 1) & 0x0f) << 4) | ((a + 2) >> 2);
        bytes[3 * i + 2] = (((a + 2) & 0x03) << 6) | (a + 3);
      }
      expect(
        base64Encode(bytes),
        'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/',
      );
    });

    test('agrees with dart:convert for every length up to 200', () {
      for (var length = 0; length <= 200; length++) {
        final bytes = pattern(length, length + 7);
        final text = base64Encode(bytes);
        expect(text, convert.base64.encode(bytes), reason: 'length $length');
        expect(base64Decode(text), bytes, reason: 'length $length');
      }
    });

    test('decodes every byte value', () {
      final bytes = Uint8List.fromList([for (var i = 0; i < 256; i++) i]);
      expect(base64Decode(convert.base64.encode(bytes)), bytes);
    });

    test('rejects every character outside the alphabet', () {
      const alphabet =
          'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
      for (var unit = 0; unit < 0x300; unit++) {
        final character = String.fromCharCode(unit);
        final text = 'AA${character}A';
        if (alphabet.contains(character)) {
          expect(base64Decode(text), hasLength(3), reason: 'unit $unit');
        } else {
          expect(
            () => base64Decode(text),
            throwsFormatException,
            reason: 'unit $unit',
          );
        }
      }
    });

    test('rejects malformed padding and length', () {
      for (final text in [
        'A',
        'AA',
        'AAA',
        'AAAAA',
        '=AAA',
        'A=AA',
        'AA=A',
        'A===',
        '====',
        'AAAA====',
        // Unused bits before the padding that are not zero.
        'AB==',
        'AAB=',
        // URL-safe alphabet.
        'AA-_',
      ]) {
        expect(() => base64Decode(text), throwsFormatException, reason: text);
      }
      expect(base64Decode(''), isEmpty);
      expect(base64Decode('AA=='), [0]);
      expect(base64Decode('AAA='), [0, 0]);
    });
  });

  group('PEM', () {
    test('wraps lines at 64 characters', () {
      final pem = pemEncode('PUBLIC KEY', pattern(100, 3));
      final lines = pem.trimRight().split('\n');
      expect(lines.first, '-----BEGIN PUBLIC KEY-----');
      expect(lines.last, '-----END PUBLIC KEY-----');
      expect(lines[1], hasLength(64));
      expect(lines[2], hasLength(64));
      expect(lines[3].length, lessThan(64));
      expect(pem, endsWith('-----END PUBLIC KEY-----\n'));
      expect(pemDecode('PUBLIC KEY', pem), pattern(100, 3));
    });

    test('accepts other line endings and surrounding whitespace', () {
      final pem = pemEncode('PRIVATE KEY', pattern(70, 4));
      expect(
        pemDecode('PRIVATE KEY', '\n  ${pem.replaceAll('\n', '\r\n')}  \n'),
        pattern(70, 4),
      );
    });

    test('rejects another label, extra text and a missing end', () {
      final pem = pemEncode('PUBLIC KEY', pattern(10, 5));
      for (final text in [
        pem.replaceAll('PUBLIC', 'PRIVATE'),
        'Subject: someone\n$pem',
        '$pem$pem',
        pem.replaceAll('-----END PUBLIC KEY-----', ''),
        '-----BEGIN PUBLIC KEY-----',
        '',
      ]) {
        expect(
          () => pemDecode('PUBLIC KEY', text),
          throwsFormatException,
          reason: text,
        );
      }
    });
  });
}
