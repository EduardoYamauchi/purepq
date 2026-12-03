import 'dart:typed_data';

import 'package:purepq/src/internal/bytes.dart';
import 'package:test/test.dart';

void main() {
  group('constantTimeEquals', () {
    test('accepts equal sequences', () {
      expect(constantTimeEquals(const [], const []), isTrue);
      expect(constantTimeEquals(const [1, 2, 3], const [1, 2, 3]), isTrue);
    });

    test('rejects a difference in any position', () {
      final reference = Uint8List.fromList(List<int>.generate(64, (i) => i));
      for (var i = 0; i < reference.length; i++) {
        for (var bit = 0; bit < 8; bit++) {
          final other = Uint8List.fromList(reference)..[i] ^= 1 << bit;
          expect(
            constantTimeEquals(reference, other),
            isFalse,
            reason: 'byte $i, bit $bit',
          );
        }
      }
    });

    test('rejects sequences of different lengths', () {
      expect(constantTimeEquals(const [1, 2], const [1, 2, 3]), isFalse);
      expect(constantTimeEquals(const [1], const []), isFalse);
    });
  });

  group('concatBytes', () {
    test('joins the parts in order', () {
      expect(
        concatBytes(const [
          [1, 2],
          [],
          [3],
          [4, 5, 6],
        ]),
        [1, 2, 3, 4, 5, 6],
      );
      expect(concatBytes(const []), isEmpty);
    });

    test('returns a fresh list', () {
      final part = Uint8List.fromList(const [1, 2, 3]);
      final joined = concatBytes([part]);
      joined[0] = 9;
      expect(part[0], 1);
    });
  });

  group('secureRandomBytes', () {
    test('returns the requested number of bytes', () {
      expect(secureRandomBytes(0), isEmpty);
      expect(secureRandomBytes(32), hasLength(32));
    });

    test('does not repeat itself', () {
      expect(secureRandomBytes(32), isNot(secureRandomBytes(32)));
    });
  });
}
