import 'package:purepq/src/internal/keccak.dart';
import 'package:test/test.dart';

import 'support/hex.dart';
import 'support/reference_vectors.dart';

void main() {
  group('SHA-3', () {
    test('SHA3-256 of the empty message matches FIPS 202', () {
      expect(
        hexEncode(sha3Hash256(const [])),
        'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a',
      );
    });

    test('SHA3-256 matches an independent implementation', () {
      for (final MapEntry(key: length, value: expected)
          in sha3With256Vectors.entries) {
        expect(
          hexEncode(sha3Hash256([pattern(length, 7)])),
          expected,
          reason: 'input length $length',
        );
      }
    });

    test('SHA3-512 matches an independent implementation', () {
      for (final MapEntry(key: length, value: expected)
          in sha3With512Vectors.entries) {
        expect(
          hexEncode(sha3Hash512([pattern(length, 7)])),
          expected,
          reason: 'input length $length',
        );
      }
    });
  });

  group('SHAKE', () {
    test('SHAKE128 matches an independent implementation', () {
      for (final MapEntry(key: length, value: expected)
          in shake128Vectors.entries) {
        final sponge = KeccakSponge.shake128()..absorb(pattern(length, 7));
        expect(
          hexEncode(sponge.squeeze(xofOutputLength)),
          expected,
          reason: 'input length $length',
        );
      }
    });

    test('SHAKE256 matches an independent implementation', () {
      for (final MapEntry(key: length, value: expected)
          in shake256Vectors.entries) {
        expect(
          hexEncode(shake256([pattern(length, 7)], xofOutputLength)),
          expected,
          reason: 'input length $length',
        );
      }
    });

    test('squeezing in pieces continues the same output stream', () {
      final expected = hexDecode(shake128Vectors[1000]!);
      final sponge = KeccakSponge.shake128()..absorb(pattern(1000, 7));
      final pieces = <int>[
        ...sponge.squeeze(1),
        ...sponge.squeeze(167),
        ...sponge.squeeze(0),
        ...sponge.squeeze(232),
      ];
      expect(pieces, expected);
    });

    test('absorbing in pieces equals absorbing at once', () {
      final message = pattern(1000, 7);
      final sponge = KeccakSponge.shake256()
        ..absorb(message.sublist(0, 135))
        ..absorb(message.sublist(135, 137))
        ..absorb(message.sublist(137));
      expect(hexEncode(sponge.squeeze(xofOutputLength)), shake256Vectors[1000]);
    });

    test('rejects absorbing after squeezing', () {
      final sponge = KeccakSponge.shake256()..squeeze(1);
      expect(() => sponge.absorb(const [1]), throwsStateError);
    });
  });
}
