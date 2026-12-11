// The DER encoder and reader behind the key files.

import 'dart:typed_data';

import 'package:purepq/src/internal/der.dart';
import 'package:test/test.dart';

void main() {
  group('derEncode', () {
    test('writes each length in its shortest form', () {
      expect(derEncode(derOctetString, [Uint8List(0x7f)]).sublist(0, 2), [
        0x04,
        0x7f,
      ]);
      expect(derEncode(derOctetString, [Uint8List(0x80)]).sublist(0, 3), [
        0x04,
        0x81,
        0x80,
      ]);
      expect(derEncode(derOctetString, [Uint8List(0xff)]).sublist(0, 3), [
        0x04,
        0x81,
        0xff,
      ]);
      expect(derEncode(derOctetString, [Uint8List(0x100)]).sublist(0, 4), [
        0x04,
        0x82,
        0x01,
        0x00,
      ]);
      expect(derEncode(derOctetString, [Uint8List(0xffff)]).length, 0xffff + 4);
    });

    test('refuses content of 64 KiB or more', () {
      expect(
        () => derEncode(derOctetString, [Uint8List(0x10000)]),
        throwsArgumentError,
      );
    });
  });

  group('DerReader', () {
    test('reads what derEncode writes', () {
      for (final length in [0, 1, 0x7f, 0x80, 0xff, 0x100, 0x1234]) {
        final content = Uint8List(length)..fillRange(0, length, 7);
        final reader = DerReader(derEncode(derOctetString, [content]));
        expect(reader.nextTag, derOctetString);
        expect(reader.read(derOctetString, 'value'), content);
        expect(reader.isAtEnd, isTrue);
        expect(reader.nextTag, isNull);
        reader.expectEnd('value');
      }
    });

    void rejects(List<int> bytes, String message) => expect(
      () => DerReader(Uint8List.fromList(bytes)).read(derOctetString, 'X'),
      throwsA(
        isA<FormatException>().having((e) => e.message, 'message', message),
      ),
    );

    test('rejects malformed lengths', () {
      rejects([], 'X is missing');
      rejects([0x02, 0x00], 'X has an unexpected type');
      rejects([0x04], 'X is cut short');
      rejects([0x04, 0x02, 0x00], 'X is longer than the data');
      rejects([0x04, 0x80], 'X has an unsupported length encoding');
      rejects([0x04, 0x83, 0, 0, 1], 'X has an unsupported length encoding');
      rejects([0x04, 0x82, 0x01], 'X is cut short');
      rejects([0x04, 0x81, 0x7f], 'X has a length that is not in DER form');
      rejects([
        0x04,
        0x82,
        0x00,
        0xff,
      ], 'X has a length that is not in DER form');
    });

    test('expectEnd fails on trailing data', () {
      final reader = DerReader(Uint8List.fromList([0x04, 0x00, 0x00]))
        ..read(derOctetString, 'X');
      expect(() => reader.expectEnd('X'), throwsFormatException);
    });
  });
}
