import 'dart:typed_data';

import 'package:purepq/purepq.dart';
import 'package:purepq/src/internal/keccak.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

/// Sizes in bytes from FIPS 203, table 3: encapsulation key, decapsulation
/// key and ciphertext.
const _sizes = {
  'ML-KEM-512': (800, 1632, 768),
  'ML-KEM-768': (1184, 2400, 1088),
  'ML-KEM-1024': (1568, 3168, 1568),
};

void main() {
  test('the three parameter sets of FIPS 203 are offered', () {
    expect(MlKem.values, [MlKem.mlKem512, MlKem.mlKem768, MlKem.mlKem1024]);
    expect(MlKem.values.map((kem) => kem.name), _sizes.keys);
    expect(MlKem.mlKem768.toString(), 'ML-KEM-768');
    expect(MlKem.seedLength, 64);
    expect(MlKem.sharedSecretLength, 32);
  });

  for (final kem in MlKem.values) {
    final (keyLength, privateLength, ciphertextLength) = _sizes[kem.name]!;
    final keyPair = kem.keyPairFromSeed(pattern(64, 21));
    final rejectsKey = throwsA(isA<InvalidKeyException>());

    group('${kem.name} sizes', () {
      test('match FIPS 203 table 3', () {
        expect(kem.encapsulationKeyLength, keyLength);
        expect(kem.decapsulationKeyLength, privateLength);
        expect(kem.ciphertextLength, ciphertextLength);
      });

      test('are respected by the outputs', () {
        final sent = kem.encapsulate(keyPair.encapsulationKey);
        expect(keyPair.encapsulationKey, hasLength(keyLength));
        expect(keyPair.decapsulationKey, hasLength(privateLength));
        expect(sent.ciphertext, hasLength(ciphertextLength));
        expect(sent.sharedSecret, hasLength(32));
      });
    });

    group('${kem.name} key exchange', () {
      test('both sides derive the same secret', () {
        for (var i = 0; i < 5; i++) {
          final receiver = kem.generateKeyPair();
          expect(receiver.parameterSet, same(kem));
          expect(receiver.seed, hasLength(64));
          final sent = kem.encapsulate(receiver.encapsulationKey);
          final received = kem.decapsulate(
            receiver.decapsulationKey,
            sent.ciphertext,
          );
          expect(received, sent.sharedSecret);
        }
      });

      test('every encapsulation is fresh', () {
        final first = kem.encapsulate(keyPair.encapsulationKey);
        final second = kem.encapsulate(keyPair.encapsulationKey);
        expect(first.ciphertext, isNot(second.ciphertext));
        expect(first.sharedSecret, isNot(second.sharedSecret));
      });

      test('generated key pairs are distinct', () {
        expect(
          kem.generateKeyPair().encapsulationKey,
          isNot(kem.generateKeyPair().encapsulationKey),
        );
      });
    });

    group('${kem.name} seeds', () {
      test('the same seed gives the same key pair', () {
        final again = kem.keyPairFromSeed(pattern(64, 21));
        expect(again.encapsulationKey, keyPair.encapsulationKey);
        expect(again.decapsulationKey, keyPair.decapsulationKey);
        expect(again.seed, pattern(64, 21));
      });

      test('the key pair keeps its own copy of the seed', () {
        final seed = pattern(64, 21);
        final pair = kem.keyPairFromSeed(seed);
        seed[0] ^= 1;
        expect(pair.seed, pattern(64, 21));
      });

      test('each half of the seed matters', () {
        final seed = pattern(64, 21);
        final changedD = Uint8List.fromList(seed)..[0] ^= 1;
        final changedZ = Uint8List.fromList(seed)..[63] ^= 1;
        expect(
          kem.keyPairFromSeed(changedD).encapsulationKey,
          isNot(keyPair.encapsulationKey),
        );
        // z only feeds implicit rejection, so the public key is unchanged.
        final withOtherZ = kem.keyPairFromSeed(changedZ);
        expect(withOtherZ.encapsulationKey, keyPair.encapsulationKey);
        expect(withOtherZ.decapsulationKey, isNot(keyPair.decapsulationKey));
      });

      test('a seed of the wrong length is rejected', () {
        for (final length in [0, 32, 63, 65]) {
          expect(
            () => kem.keyPairFromSeed(Uint8List(length)),
            throwsArgumentError,
            reason: 'seed length $length',
          );
        }
      });

      test('the same seed gives another key under another parameter set', () {
        for (final other in MlKem.values) {
          if (identical(other, kem)) continue;
          final otherKey = other.keyPairFromSeed(pattern(64, 21));
          expect(
            otherKey.encapsulationKey.sublist(0, 32),
            isNot(keyPair.encapsulationKey.sublist(0, 32)),
          );
        }
      });
    });

    group('${kem.name} implicit rejection', () {
      final sent = kem.encapsulate(keyPair.encapsulationKey);

      test('a modified ciphertext yields a different secret, not an error', () {
        // The first byte, the last byte of the vector u, the first byte of
        // the polynomial v and the last byte.
        final vStart =
            ciphertextLength - (kem.name == 'ML-KEM-1024' ? 160 : 128);
        for (final position in [0, vStart - 1, vStart, ciphertextLength - 1]) {
          final tampered = Uint8List.fromList(sent.ciphertext)..[position] ^= 1;
          final secret = kem.decapsulate(keyPair.decapsulationKey, tampered);
          expect(secret, hasLength(32));
          expect(secret, isNot(sent.sharedSecret), reason: 'byte $position');
        }
      });

      test('the rejection secret is stable for a given ciphertext', () {
        final tampered = Uint8List.fromList(sent.ciphertext)..[5] ^= 0x80;
        expect(
          kem.decapsulate(keyPair.decapsulationKey, tampered),
          kem.decapsulate(keyPair.decapsulationKey, tampered),
        );
      });

      test('the rejection secret depends on z', () {
        final tampered = Uint8List.fromList(sent.ciphertext)..[5] ^= 0x80;
        final otherZ = kem.keyPairFromSeed(pattern(64, 21)..[63] ^= 1);
        expect(
          kem.decapsulate(otherZ.decapsulationKey, sent.ciphertext),
          sent.sharedSecret,
        );
        expect(
          kem.decapsulate(otherZ.decapsulationKey, tampered),
          isNot(kem.decapsulate(keyPair.decapsulationKey, tampered)),
        );
      });
    });

    group('${kem.name} input validation', () {
      final sent = kem.encapsulate(keyPair.encapsulationKey);

      test('encapsulate rejects keys of the wrong length', () {
        final lengths = {0, 800, 1184, 1568, keyLength - 1, keyLength + 1}
          ..remove(keyLength);
        for (final length in lengths) {
          expect(
            () => kem.encapsulate(Uint8List(length)),
            rejectsKey,
            reason: 'key length $length',
          );
        }
      });

      test('encapsulate rejects a coefficient that is not reduced', () {
        // Force the first 12-bit coefficient to 4095, which is above q.
        final invalid = Uint8List.fromList(keyPair.encapsulationKey)
          ..[0] = 0xff
          ..[1] |= 0x0f;
        expect(() => kem.encapsulate(invalid), rejectsKey);
        // Exactly q is rejected too, and q - 1 is accepted.
        final equalToQ = Uint8List.fromList(keyPair.encapsulationKey)
          ..[0] = 3329 & 0xff
          ..[1] = (keyPair.encapsulationKey[1] & 0xf0) | (3329 >> 8);
        expect(() => kem.encapsulate(equalToQ), rejectsKey);
        final belowQ = Uint8List.fromList(equalToQ)..[0] = 3328 & 0xff;
        expect(kem.encapsulate(belowQ).ciphertext, hasLength(ciphertextLength));
      });

      test('encapsulate rejects an unreduced coefficient in the last '
          'polynomial', () {
        // The last coefficient ends right before the 32-byte seed.
        final invalid = Uint8List.fromList(keyPair.encapsulationKey)
          ..[keyLength - 33] = 0xff
          ..[keyLength - 34] |= 0xf0;
        expect(() => kem.encapsulate(invalid), rejectsKey);
      });

      test('decapsulate rejects keys of the wrong length', () {
        final lengths = {
          0,
          1632,
          2400,
          3168,
          privateLength - 1,
          privateLength + 1,
        }..remove(privateLength);
        for (final length in lengths) {
          expect(
            () => kem.decapsulate(Uint8List(length), sent.ciphertext),
            rejectsKey,
            reason: 'key length $length',
          );
        }
      });

      test('decapsulate rejects a corrupted key', () {
        // A byte inside the embedded encapsulation key, so the stored hash
        // no longer matches.
        final corrupted = Uint8List.fromList(keyPair.decapsulationKey)
          ..[privateLength - 100] ^= 1;
        expect(() => kem.decapsulate(corrupted, sent.ciphertext), rejectsKey);
        // A byte of the stored hash itself.
        final corruptedHash = Uint8List.fromList(keyPair.decapsulationKey)
          ..[privateLength - 40] ^= 1;
        expect(
          () => kem.decapsulate(corruptedHash, sent.ciphertext),
          rejectsKey,
        );
      });

      test('decapsulate rejects ciphertexts of the wrong length', () {
        final lengths = {
          0,
          768,
          1088,
          1568,
          ciphertextLength - 1,
          ciphertextLength + 1,
        }..remove(ciphertextLength);
        for (final length in lengths) {
          expect(
            () => kem.decapsulate(keyPair.decapsulationKey, Uint8List(length)),
            throwsA(isA<InvalidCiphertextException>()),
            reason: 'ciphertext length $length',
          );
        }
      });

      test('exceptions describe the problem without leaking data', () {
        try {
          kem.decapsulate(keyPair.decapsulationKey, Uint8List(3));
          fail('expected an exception');
        } on InvalidCiphertextException catch (error) {
          expect(error.message, contains('$ciphertextLength'));
          expect(error.message, contains(kem.name));
          expect(error.toString(), startsWith('InvalidCiphertextException: '));
        }
      });

      test('keys of another parameter set are rejected', () {
        for (final other in MlKem.values) {
          if (identical(other, kem)) continue;
          final otherPair = other.keyPairFromSeed(pattern(64, 21));
          expect(() => kem.encapsulate(otherPair.encapsulationKey), rejectsKey);
          expect(
            () => kem.decapsulate(otherPair.decapsulationKey, sent.ciphertext),
            rejectsKey,
          );
        }
      });
    });

    group('${kem.name} key pair from a decapsulation key', () {
      test('recovers the encapsulation key', () {
        final rebuilt = kem.keyPairFromDecapsulationKey(
          keyPair.decapsulationKey,
        );
        expect(rebuilt.encapsulationKey, keyPair.encapsulationKey);
        expect(rebuilt.decapsulationKey, keyPair.decapsulationKey);
        expect(rebuilt.seed, isNull);
        expect(rebuilt.parameterSet, same(kem));
      });

      test('copies its input', () {
        final input = Uint8List.fromList(keyPair.decapsulationKey);
        final rebuilt = kem.keyPairFromDecapsulationKey(input);
        input[0] ^= 1;
        expect(rebuilt.decapsulationKey, keyPair.decapsulationKey);
      });

      test('rejects a wrong length and a wrong hash', () {
        expect(
          () => kem.keyPairFromDecapsulationKey(Uint8List(privateLength - 1)),
          rejectsKey,
        );
        final corrupted = Uint8List.fromList(keyPair.decapsulationKey)
          ..[privateLength - 40] ^= 1;
        expect(() => kem.keyPairFromDecapsulationKey(corrupted), rejectsKey);
      });

      test('rejects an embedded encapsulation key that is not reduced', () {
        // Put 4095 in the first coefficient of the embedded key and fix the
        // stored hash, so only the modulus check can catch it.
        final other = Uint8List.fromList(keyPair.encapsulationKey)
          ..[0] = 0xff
          ..[1] |= 0x0f;
        final forged = _withEmbeddedKey(kem, keyPair.decapsulationKey, other);
        expect(() => kem.keyPairFromDecapsulationKey(forged), rejectsKey);
      });

      test('rejects halves that do not belong together', () {
        // The secret vector of one key with the encapsulation key of another,
        // and a matching hash.
        final other = kem.keyPairFromSeed(pattern(64, 22));
        final forged = _withEmbeddedKey(
          kem,
          keyPair.decapsulationKey,
          other.encapsulationKey,
        );
        expect(
          () => kem.keyPairFromDecapsulationKey(forged),
          throwsA(
            isA<InvalidKeyException>().having(
              (error) => error.message,
              'message',
              contains('do not belong together'),
            ),
          ),
        );
      });
    });
  }
}

/// Replaces the encapsulation key inside [decapsulationKey] and recomputes
/// the hash that follows it, so the result passes the hash check.
Uint8List _withEmbeddedKey(
  MlKem kem,
  Uint8List decapsulationKey,
  Uint8List encapsulationKey,
) {
  final start = kem.decapsulationKeyLength - 64 - kem.encapsulationKeyLength;
  final forged = Uint8List.fromList(decapsulationKey)
    ..setAll(start, encapsulationKey);
  return forged
    ..setAll(kem.decapsulationKeyLength - 64, sha3Hash256([encapsulationKey]));
}
