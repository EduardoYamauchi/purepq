import 'dart:convert';
import 'dart:typed_data';

import 'package:purepq/purepq.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

/// Sizes in bytes from FIPS 204, table 2: public key, private key and
/// signature. The fourth value is the length of the commitment hash at the
/// start of a signature, lambda / 4.
const _sizes = {
  'ML-DSA-44': (1312, 2560, 2420, 32),
  'ML-DSA-65': (1952, 4032, 3309, 48),
  'ML-DSA-87': (2592, 4896, 4627, 64),
};

/// Bits per packed coefficient of the secret vectors, bitlen(2 * eta).
const _etaBits = {'ML-DSA-44': 3, 'ML-DSA-65': 4, 'ML-DSA-87': 3};

/// Length in bytes of the hint section, omega + k.
const _hintLength = {'ML-DSA-44': 84, 'ML-DSA-65': 61, 'ML-DSA-87': 83};

void main() {
  final message = Uint8List.fromList(utf8.encode('firmware v2.4.1'));

  test('the three parameter sets of FIPS 204 are offered', () {
    expect(MlDsa.values, [MlDsa.mlDsa44, MlDsa.mlDsa65, MlDsa.mlDsa87]);
    expect(MlDsa.values.map((dsa) => dsa.name), _sizes.keys);
    expect(MlDsa.mlDsa65.toString(), 'ML-DSA-65');
    expect(MlDsa.seedLength, 32);
    expect(MlDsa.maxContextLength, 255);
  });

  for (final dsa in MlDsa.values) {
    final (publicLength, privateLength, signatureLength, hashLength) =
        _sizes[dsa.name]!;
    final keyPair = dsa.keyPairFromSeed(pattern(32, 31));
    final rejectsKey = throwsA(isA<InvalidKeyException>());

    group('${dsa.name} sizes', () {
      test('match FIPS 204 table 2', () {
        expect(dsa.publicKeyLength, publicLength);
        expect(dsa.privateKeyLength, privateLength);
        expect(dsa.signatureLength, signatureLength);
      });

      test('are respected by the outputs', () {
        expect(keyPair.publicKey, hasLength(publicLength));
        expect(keyPair.privateKey, hasLength(privateLength));
        expect(
          dsa.sign(keyPair.privateKey, message),
          hasLength(signatureLength),
        );
      });
    });

    group('${dsa.name} signing', () {
      test('a signature verifies under the matching public key', () {
        final fresh = dsa.generateKeyPair();
        expect(fresh.parameterSet, same(dsa));
        expect(fresh.seed, hasLength(32));
        final signature = dsa.sign(fresh.privateKey, message);
        expect(dsa.verify(fresh.publicKey, message, signature), isTrue);
      });

      test('generated key pairs are distinct', () {
        expect(
          dsa.generateKeyPair().publicKey,
          isNot(dsa.generateKeyPair().publicKey),
        );
      });

      test('messages of any length can be signed', () {
        for (final length in [0, 1, 64, 5000]) {
          final data = pattern(length, 3);
          final signature = dsa.sign(keyPair.privateKey, data);
          expect(
            dsa.verify(keyPair.publicKey, data, signature),
            isTrue,
            reason: 'message length $length',
          );
        }
      });

      test('signing is hedged by default: signatures differ but all '
          'verify', () {
        final first = dsa.sign(keyPair.privateKey, message);
        final second = dsa.sign(keyPair.privateKey, message);
        expect(first, isNot(second));
        expect(dsa.verify(keyPair.publicKey, message, first), isTrue);
        expect(dsa.verify(keyPair.publicKey, message, second), isTrue);
      });

      test('deterministic signatures repeat and differ from hedged ones', () {
        final first = dsa.sign(
          keyPair.privateKey,
          message,
          deterministic: true,
        );
        final second = dsa.sign(
          keyPair.privateKey,
          message,
          deterministic: true,
        );
        expect(first, second);
        expect(dsa.verify(keyPair.publicKey, message, first), isTrue);
        expect(dsa.sign(keyPair.privateKey, message), isNot(first));
      });

      test('a signature of another parameter set does not verify', () {
        for (final other in MlDsa.values) {
          if (identical(other, dsa)) continue;
          final otherPair = other.keyPairFromSeed(pattern(32, 31));
          final signature = other.sign(otherPair.privateKey, message);
          expect(dsa.verify(keyPair.publicKey, message, signature), isFalse);
          expect(dsa.verify(otherPair.publicKey, message, signature), isFalse);
        }
      });
    });

    group('${dsa.name} context', () {
      final context = Uint8List.fromList(utf8.encode('example.com/release'));

      test('a signature verifies only under its own context', () {
        final signature = dsa.sign(
          keyPair.privateKey,
          message,
          context: context,
        );
        expect(
          dsa.verify(keyPair.publicKey, message, signature, context: context),
          isTrue,
        );
        expect(dsa.verify(keyPair.publicKey, message, signature), isFalse);
        expect(
          dsa.verify(
            keyPair.publicKey,
            message,
            signature,
            context: Uint8List.fromList(utf8.encode('example.com/other')),
          ),
          isFalse,
        );
      });

      test('no context and an empty context are the same', () {
        final signature = dsa.sign(keyPair.privateKey, message);
        expect(
          dsa.verify(
            keyPair.publicKey,
            message,
            signature,
            context: Uint8List(0),
          ),
          isTrue,
        );
        expect(
          dsa.sign(
            keyPair.privateKey,
            message,
            context: Uint8List(0),
            deterministic: true,
          ),
          dsa.sign(keyPair.privateKey, message, deterministic: true),
        );
      });

      test('the context is not confused with the start of the message', () {
        // Moving a byte from the message into the context changes the
        // length byte in front of the context, so the signature differs.
        final signature = dsa.sign(
          keyPair.privateKey,
          Uint8List.fromList([1, 2, 3]),
          context: Uint8List.fromList([9]),
        );
        expect(
          dsa.verify(
            keyPair.publicKey,
            Uint8List.fromList([2, 3]),
            signature,
            context: Uint8List.fromList([9, 1]),
          ),
          isFalse,
        );
      });

      test('a 255-byte context is accepted', () {
        final longest = pattern(255, 1);
        final signature = dsa.sign(
          keyPair.privateKey,
          message,
          context: longest,
        );
        expect(
          dsa.verify(keyPair.publicKey, message, signature, context: longest),
          isTrue,
        );
      });

      test('a 256-byte context makes sign throw and verify return false', () {
        final tooLong = pattern(256, 1);
        expect(
          () => dsa.sign(keyPair.privateKey, message, context: tooLong),
          throwsArgumentError,
        );
        final signature = dsa.sign(keyPair.privateKey, message);
        expect(
          dsa.verify(keyPair.publicKey, message, signature, context: tooLong),
          isFalse,
        );
      });
    });

    group('${dsa.name} verification failures', () {
      final signature = dsa.sign(keyPair.privateKey, message);
      final zEnd = signatureLength - _hintLength[dsa.name]!;

      test('a different message is rejected', () {
        final other = Uint8List.fromList(message)..[0] ^= 1;
        expect(dsa.verify(keyPair.publicKey, other, signature), isFalse);
      });

      test('a different public key is rejected', () {
        final other = dsa.keyPairFromSeed(pattern(32, 32));
        expect(dsa.verify(other.publicKey, message, signature), isFalse);
      });

      test('a bit flip in the public key is rejected', () {
        for (final position in [0, 31, 32, publicLength - 1]) {
          final tampered = Uint8List.fromList(keyPair.publicKey)
            ..[position] ^= 1;
          expect(
            dsa.verify(tampered, message, signature),
            isFalse,
            reason: 'byte $position',
          );
        }
      });

      test('a bit flip anywhere in the signature is rejected', () {
        // Positions cover the commitment hash, the response vector and the
        // hint section.
        for (final position in [
          0,
          hashLength - 1,
          hashLength,
          signatureLength >> 1,
          zEnd - 1,
          zEnd,
          signatureLength - 1,
        ]) {
          final tampered = Uint8List.fromList(signature)..[position] ^= 1;
          expect(
            dsa.verify(keyPair.publicKey, message, tampered),
            isFalse,
            reason: 'byte $position',
          );
        }
      });

      test('a signature of the wrong length is rejected without throwing', () {
        final lengths = {
          0,
          2420,
          3309,
          4627,
          signatureLength - 1,
          signatureLength + 1,
        }..remove(signatureLength);
        for (final length in lengths) {
          expect(
            dsa.verify(keyPair.publicKey, message, Uint8List(length)),
            isFalse,
            reason: 'signature length $length',
          );
        }
        // A valid signature followed by one more byte.
        expect(
          dsa.verify(
            keyPair.publicKey,
            message,
            Uint8List(signatureLength + 1)..setAll(0, signature),
          ),
          isFalse,
        );
      });

      test('a public key of the wrong length is rejected without '
          'throwing', () {
        final lengths = {
          0,
          1312,
          1952,
          2592,
          publicLength - 1,
          publicLength + 1,
        }..remove(publicLength);
        for (final length in lengths) {
          expect(
            dsa.verify(Uint8List(length), message, signature),
            isFalse,
            reason: 'key length $length',
          );
        }
        expect(
          dsa.verify(
            Uint8List(publicLength + 1)..setAll(0, keyPair.publicKey),
            message,
            signature,
          ),
          isFalse,
        );
      });

      test('all-zero inputs of the right length are rejected without '
          'throwing', () {
        expect(
          dsa.verify(Uint8List(publicLength), message, signature),
          isFalse,
        );
        expect(
          dsa.verify(keyPair.publicKey, message, Uint8List(signatureLength)),
          isFalse,
        );
        expect(
          dsa.verify(
            Uint8List(publicLength),
            Uint8List(0),
            Uint8List(signatureLength),
          ),
          isFalse,
        );
      });

      test('hint sections that are not canonical are rejected', () {
        // Every byte of the hint section set to 0xff: the counts exceed
        // omega.
        final allOnes = Uint8List.fromList(signature)
          ..fillRange(zEnd, signatureLength, 0xff);
        expect(dsa.verify(keyPair.publicKey, message, allOnes), isFalse);

        // No hints at all, but a non-zero byte in the unused positions.
        final padded = Uint8List.fromList(signature)
          ..fillRange(zEnd, signatureLength, 0)
          ..[zEnd] = 1;
        expect(dsa.verify(keyPair.publicKey, message, padded), isFalse);

        // Two hints for the first polynomial in decreasing order, then the
        // same two in equal positions.
        for (final positions in [
          [7, 3],
          [7, 7],
        ]) {
          final unordered = Uint8List.fromList(signature)
            ..fillRange(zEnd, signatureLength, 0);
          unordered[zEnd] = positions[0];
          unordered[zEnd + 1] = positions[1];
          // The counts follow the omega position bytes, one per polynomial.
          final countsStart = _countsStart(dsa, signatureLength);
          unordered.fillRange(countsStart, signatureLength, 2);
          expect(
            dsa.verify(keyPair.publicKey, message, unordered),
            isFalse,
            reason: 'positions $positions',
          );
        }

        // Counts that go backwards.
        final backwards = Uint8List.fromList(signature)
          ..fillRange(zEnd, signatureLength, 0);
        final countsStart = _countsStart(dsa, signatureLength);
        backwards[zEnd] = 1;
        backwards[countsStart] = 1;
        expect(dsa.verify(keyPair.publicKey, message, backwards), isFalse);
      });

      test('a response coefficient at the bound is rejected', () {
        // Setting every bit of the response vector decodes each coefficient
        // to gamma1 minus the largest raw value, which is far outside the
        // bound gamma1 - beta in absolute value.
        final tampered = Uint8List.fromList(signature)
          ..fillRange(hashLength, zEnd, 0xff);
        expect(dsa.verify(keyPair.publicKey, message, tampered), isFalse);
      });
    });

    group('${dsa.name} seeds', () {
      test('the same seed gives the same key pair', () {
        final again = dsa.keyPairFromSeed(pattern(32, 31));
        expect(again.publicKey, keyPair.publicKey);
        expect(again.privateKey, keyPair.privateKey);
        expect(again.seed, pattern(32, 31));
      });

      test('the key pair keeps its own copy of the seed', () {
        final seed = pattern(32, 31);
        final pair = dsa.keyPairFromSeed(seed);
        seed[0] ^= 1;
        expect(pair.seed, pattern(32, 31));
      });

      test('a seed of the wrong length is rejected', () {
        for (final length in [0, 31, 33, 64]) {
          expect(
            () => dsa.keyPairFromSeed(Uint8List(length)),
            throwsArgumentError,
            reason: 'seed length $length',
          );
        }
      });

      test('the same seed gives another key under another parameter set', () {
        for (final other in MlDsa.values) {
          if (identical(other, dsa)) continue;
          expect(
            other.keyPairFromSeed(pattern(32, 31)).publicKey.sublist(0, 32),
            isNot(keyPair.publicKey.sublist(0, 32)),
          );
        }
      });
    });

    group('${dsa.name} key validation', () {
      test('sign rejects private keys of the wrong length', () {
        final lengths = {
          0,
          2560,
          4032,
          4896,
          privateLength - 1,
          privateLength + 1,
        }..remove(privateLength);
        for (final length in lengths) {
          expect(
            () => dsa.sign(Uint8List(length), message),
            rejectsKey,
            reason: 'key length $length',
          );
        }
      });

      test('sign rejects a private key with an out-of-range secret', () {
        // Byte 128 starts the packed secret vector s1. With every bit set
        // the first coefficient is 7 or 15, above the largest valid value
        // 2 * eta, which is 4 or 8.
        final malformed = Uint8List.fromList(keyPair.privateKey)..[128] = 0xff;
        expect(() => dsa.sign(malformed, message), rejectsKey);
        // The last coefficient of s2, right before the vector t0.
        final secretsEnd = privateLength - _rows(dsa) * 416;
        final malformedLast = Uint8List.fromList(keyPair.privateKey)
          ..[secretsEnd - 1] = 0xff;
        expect(() => dsa.sign(malformedLast, message), rejectsKey);
      });

      test('the largest valid secret value is accepted and the next one is '
          'rejected', () {
        final bits = _etaBits[dsa.name]!;
        final largest = bits == 3 ? 4 : 8;
        final mask = (1 << bits) - 1;
        final atLimit = Uint8List.fromList(keyPair.privateKey);
        atLimit[128] = (atLimit[128] & ~mask) | largest;
        expect(dsa.sign(atLimit, message), hasLength(signatureLength));
        final above = Uint8List.fromList(atLimit);
        above[128] = (above[128] & ~mask) | (largest + 1);
        expect(() => dsa.sign(above, message), rejectsKey);
      });

      test('exceptions name the parameter set without leaking data', () {
        try {
          dsa.sign(Uint8List(5), message);
          fail('expected an exception');
        } on InvalidKeyException catch (error) {
          expect(error.message, contains(dsa.name));
          expect(error.message, contains('$privateLength'));
          expect(error.toString(), startsWith('InvalidKeyException: '));
        }
      });
    });

    group('${dsa.name} key pair from a private key', () {
      test('recovers the public key', () {
        final rebuilt = dsa.keyPairFromPrivateKey(keyPair.privateKey);
        expect(rebuilt.publicKey, keyPair.publicKey);
        expect(rebuilt.privateKey, keyPair.privateKey);
        expect(rebuilt.seed, isNull);
        expect(rebuilt.parameterSet, same(dsa));
      });

      test('copies its input', () {
        final input = Uint8List.fromList(keyPair.privateKey);
        final rebuilt = dsa.keyPairFromPrivateKey(input);
        input[0] ^= 1;
        expect(rebuilt.privateKey, keyPair.privateKey);
      });

      test('rejects a wrong length and an out-of-range secret', () {
        expect(
          () => dsa.keyPairFromPrivateKey(Uint8List(privateLength - 1)),
          rejectsKey,
        );
        final malformed = Uint8List.fromList(keyPair.privateKey)..[128] = 0xff;
        expect(() => dsa.keyPairFromPrivateKey(malformed), rejectsKey);
      });

      test('rejects parts that do not belong together', () {
        final mismatch = throwsA(
          isA<InvalidKeyException>().having(
            (error) => error.message,
            'message',
            contains('do not belong together'),
          ),
        );
        // The seed of the matrix, the stored public key hash and the last
        // byte, which is part of the vector t0.
        for (final position in [0, 64, privateLength - 1]) {
          final tampered = Uint8List.fromList(keyPair.privateKey)
            ..[position] ^= 1;
          expect(
            () => dsa.keyPairFromPrivateKey(tampered),
            mismatch,
            reason: 'byte $position',
          );
        }
      });

      test('accepts a change of the signing seed, which no check covers', () {
        final tampered = Uint8List.fromList(keyPair.privateKey)..[32] ^= 1;
        expect(
          dsa.keyPairFromPrivateKey(tampered).publicKey,
          keyPair.publicKey,
        );
      });
    });
  }
}

/// The number `k` of rows of the matrix, which is also the number of
/// polynomials in `s2`, in `t0` and in the hint.
int _rows(MlDsa dsa) => switch (dsa.name) {
  'ML-DSA-44' => 4,
  'ML-DSA-65' => 6,
  _ => 8,
};

/// Offset of the per-polynomial hint counts, the last `k` bytes.
int _countsStart(MlDsa dsa, int signatureLength) =>
    signatureLength - _rows(dsa);
