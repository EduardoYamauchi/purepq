// Fuzzing of every function of the package that decodes outside data.
//
// Each test starts from a valid input, damages it with a random generator
// of fixed seed and feeds the result to a decoder. A decoder may react in
// two ways only: return a value, or throw the exception its documentation
// names. A RangeError, a TypeError, a hang or a forged acceptance fails the
// test.
//
// Where the test can decide by itself whether an input is well formed, it
// does, with code written here and not taken from the library, and it
// compares the verdict with the reaction of the decoder.
//
// The default run feeds about 9,000 inputs and takes a few seconds. A
// longer one multiplies every count:
//
//   dart -Dpurepq.fuzzScale=50 test/fuzz/decoder_fuzz_test.dart

import 'dart:typed_data';

import 'package:purepq/purepq.dart';
import 'package:purepq/src/p384/ecdh.dart';
import 'package:test/test.dart';

import '../support/fuzz.dart';
import '../support/hex.dart';
import '../support/p384_reference.dart';

bool _isInvalidKey(Object error) => error is InvalidKeyException;

bool _sameBytes(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// The rank k of each ML-KEM parameter set (FIPS 203, table 2), written out
/// here so that the test does not take the layout of a key from the
/// library.
const Map<String, int> _kemRank = {
  'ML-KEM-512': 2,
  'ML-KEM-768': 3,
  'ML-KEM-1024': 4,
};

/// Whether [key] has the length of an encapsulation key of rank [k] and
/// every 12-bit coefficient in it is below the modulus 3329 (FIPS 203,
/// section 7.2).
bool _isReducedEncapsulationKey(Uint8List key, int k) {
  if (key.length != 384 * k + 32) return false;
  for (var i = 0; i < 384 * k; i += 3) {
    final low = key[i] | ((key[i + 1] & 0x0f) << 8);
    final high = (key[i + 1] >> 4) | (key[i + 2] << 4);
    if (low >= 3329 || high >= 3329) return false;
  }
  return true;
}

/// The shape of an ML-DSA parameter set (FIPS 204, table 1): the dimensions
/// k and l, the bound eta of a secret coefficient and the largest number
/// omega of hints.
typedef _DsaShape = ({int k, int l, int eta, int omega});

const Map<String, _DsaShape> _dsaShape = {
  'ML-DSA-44': (k: 4, l: 4, eta: 2, omega: 80),
  'ML-DSA-65': (k: 6, l: 5, eta: 4, omega: 55),
  'ML-DSA-87': (k: 8, l: 7, eta: 2, omega: 75),
};

/// Whether every coefficient of the secret vectors of [privateKey] is in
/// `[-eta, eta]` (FIPS 204, algorithm 25).
///
/// The secret polynomials start after the 128 bytes of seeds and hash. A
/// coefficient is `eta - coefficient` in 3 bits when eta is 2 and in 4 bits
/// when eta is 4.
bool _hasSecretsInRange(Uint8List privateKey, _DsaShape shape) {
  final bits = shape.eta == 2 ? 3 : 4;
  final coefficients = (shape.k + shape.l) * 256;
  var bitOffset = 128 * 8;
  for (var i = 0; i < coefficients; i++) {
    var value = 0;
    for (var bit = 0; bit < bits; bit++) {
      final at = bitOffset + bit;
      value |= ((privateKey[at >> 3] >> (at & 7)) & 1) << bit;
    }
    if (value > 2 * shape.eta) return false;
    bitOffset += bits;
  }
  return true;
}

/// A random hint section of an ML-DSA signature: omega positions followed
/// by one running total for each of the k polynomials (FIPS 204,
/// algorithm 20).
///
/// Mutating a real signature rarely gets past the first checks of the
/// decoder, because the unused positions are zero. This generator writes
/// sections that look right instead: increasing runs of positions, totals
/// that are consistent, off by a little or far too large, and ramps that
/// keep increasing across the whole section. One section in four is the
/// [real] one with two positions of a polynomial exchanged, which names the
/// same hints in an order the standard forbids.
Uint8List _randomHints(FuzzRandom random, Uint8List real, _DsaShape shape) {
  final omega = shape.omega;
  final k = shape.k;
  final hints = Uint8List(omega + k);
  if (random.oneIn(4)) {
    hints.setAll(0, real);
    final polynomial = random.below(k);
    final start = polynomial == 0 ? 0 : real[omega - 1 + polynomial];
    final count = real[omega + polynomial] - start;
    if (count >= 2) {
      final first = start + random.below(count - 1);
      final second = first + 1 + random.below(start + count - first - 1);
      hints[first] = real[second];
      hints[second] = real[first];
    }
    return hints;
  }
  if (random.oneIn(4)) {
    var value = random.below(4);
    for (var i = 0; i < hints.length; i++) {
      hints[i] = value & 0xff;
      value += 1 + random.below(3);
    }
    return hints;
  }
  var used = 0;
  for (var polynomial = 0; polynomial < k; polynomial++) {
    final count = random.below(random.oneIn(3) ? 30 : 12);
    var position = random.below(8);
    for (var i = 0; i < count && used < omega; i++) {
      hints[used++] = position & 0xff;
      position += random.oneIn(16) ? 0 : 1 + random.below(12);
    }
    hints[omega + polynomial] = switch (random.below(12)) {
      0 => used + 1,
      1 => (used - 1) & 0xff,
      2 => omega + 1 + random.below(180),
      _ => used,
    };
  }
  if (random.oneIn(6)) {
    hints[used + random.below(omega + k - used)] = random.below(256);
  }
  return hints;
}

/// Whether [key] is the uncompressed encoding of a point of P-384, decided
/// with `BigInt` arithmetic (RFC 9846, section 4.3.8.2).
bool _isPointOnCurve(Uint8List key) {
  if (key.length != 97 || key[0] != 4) return false;
  final x = bytesToBig(key.sublist(1, 49));
  final y = bytesToBig(key.sublist(49));
  if (x >= referenceP || y >= referenceP) return false;
  return referenceIsOnCurve((x: x, y: y));
}

/// A damaged copy of the P-384 public key [valid].
///
/// A random edit almost never lands on the curve again, so one input in
/// four is another point of the curve, written in a way that is valid or
/// nearly so: the opposite point, a multiple of the base point, a
/// coordinate with p added, or a different prefix byte.
Uint8List _mutatePoint(FuzzRandom random, Uint8List valid) {
  if (!random.oneIn(4)) return mutateBytes(random, valid, focusLength: 1);
  final x = bytesToBig(valid.sublist(1, 49));
  final y = bytesToBig(valid.sublist(49));
  switch (random.below(4)) {
    case 0:
      return referenceEncode(referenceNegate((x: x, y: y)));
    case 1:
      final scalar = BigInt.from(2 + random.below(1000));
      return referenceEncode(referenceMultiply(scalar, referenceG)!);
    case 2:
      // x is below 2^384 - p only with negligible probability, so the sum
      // does not fit in 48 bytes and the low bytes are kept: an x that is
      // not on the curve.
      final sum = (x + referenceP) % (BigInt.one << 384);
      return Uint8List.fromList([4, ...bigToBytes(sum), ...valid.sublist(49)]);
    default:
      return Uint8List.fromList(valid)..[0] = 2 + random.below(2);
  }
}

void main() {
  void expectAcceptedAndRejected(FuzzTally tally) {
    expect(tally.accepted, greaterThan(0), reason: 'No input was accepted');
    expect(tally.rejected, greaterThan(0), reason: 'No input was rejected');
  }

  group('the generator', () {
    test('gives the same sequence everywhere', () {
      final random = FuzzRandom(1);
      expect(
        [for (var i = 0; i < 4; i++) random.nextUint32()],
        [270369, 67634689, 2647435461, 307599695],
      );
    });

    test('never returns the input unchanged', () {
      final random = FuzzRandom(7);
      final valid = pattern(48, 3);
      for (var i = 0; i < 2000; i++) {
        expect(mutateBytes(random, valid), isNot(valid));
      }
      expect(mutateBytes(random, Uint8List(0)), isNotEmpty);
    });

    test('rejects a zero seed', () {
      expect(() => FuzzRandom(0), throwsArgumentError);
    });
  });

  for (final (index, kem) in MlKem.values.indexed) {
    final k = _kemRank[kem.name]!;
    // The decapsulation key is the secret vector, the encapsulation key,
    // its hash and the implicit rejection value (FIPS 203, algorithm 16).
    final embeddedKeyStart = 384 * k;
    final rejectionValueStart = 768 * k + 64;

    group('${kem.name} keys and ciphertexts', () {
      final keyPair = kem.keyPairFromSeed(pattern(64, 1 + index));
      final sent = kem.encapsulate(keyPair.encapsulationKey);

      test('the layout written in this test matches the key', () {
        expect(keyPair.decapsulationKey, hasLength(rejectionValueStart + 32));
        expect(
          keyPair.decapsulationKey.sublist(
            embeddedKeyStart,
            embeddedKeyStart + 384 * k + 32,
          ),
          keyPair.encapsulationKey,
        );
      });

      fuzzTest(
        'key pair from a decapsulation key',
        seed: 0x4b450001 + (index << 8),
        rounds: 300,
        round: (random, tally) {
          // The last 32 bytes are the implicit rejection value, which no
          // check can tell from another one. Damage there is accepted, and
          // damage anywhere else must not be.
          final input = mutateBytes(
            random,
            keyPair.decapsulationKey,
            focusStart: rejectionValueStart,
            focusLength: 32,
          );
          final rebuilt = tally.run(
            input,
            () => kem.keyPairFromDecapsulationKey(input),
            _isInvalidKey,
          );
          if (rebuilt != null) {
            expect(
              input.sublist(0, rejectionValueStart),
              keyPair.decapsulationKey.sublist(0, rejectionValueStart),
              reason: describeFuzzInput(input),
            );
            expect(rebuilt.decapsulationKey, input);
            expect(rebuilt.encapsulationKey, keyPair.encapsulationKey);
          }
        },
        check: expectAcceptedAndRejected,
      );

      fuzzTest(
        'encapsulation to a damaged key',
        seed: 0x4b450002 + (index << 8),
        rounds: 400,
        round: (random, tally) {
          final input = mutateBytes(random, keyPair.encapsulationKey);
          final result = tally.run(
            input,
            () => kem.encapsulate(input),
            _isInvalidKey,
          );
          expect(
            result != null,
            _isReducedEncapsulationKey(input, k),
            reason: describeFuzzInput(input),
          );
          if (result != null) {
            expect(result.ciphertext, hasLength(kem.ciphertextLength));
            expect(result.sharedSecret, hasLength(32));
          }
        },
        check: expectAcceptedAndRejected,
      );

      fuzzTest(
        'decapsulation with a damaged key',
        seed: 0x4b450003 + (index << 8),
        rounds: 300,
        round: (random, tally) {
          final input = mutateBytes(random, keyPair.decapsulationKey);
          final secret = tally.run(
            input,
            () => kem.decapsulate(input, sent.ciphertext),
            _isInvalidKey,
          );
          // FIPS 203, section 7.3: the key carries a hash of the
          // encapsulation key inside it. Decapsulation checks the length
          // and that hash, and nothing else can be checked without the
          // seed.
          expect(
            secret != null,
            input.length == keyPair.decapsulationKey.length &&
                _sameBytes(
                  input.sublist(embeddedKeyStart, rejectionValueStart),
                  keyPair.decapsulationKey.sublist(
                    embeddedKeyStart,
                    rejectionValueStart,
                  ),
                ),
            reason: describeFuzzInput(input),
          );
          if (secret != null) expect(secret, hasLength(32));
        },
        check: expectAcceptedAndRejected,
      );

      fuzzTest(
        'decapsulation of a damaged ciphertext',
        seed: 0x4b450004 + (index << 8),
        rounds: 400,
        round: (random, tally) {
          final input = mutateBytes(random, sent.ciphertext);
          final secret = tally.run(
            input,
            () => kem.decapsulate(keyPair.decapsulationKey, input),
            (error) => error is InvalidCiphertextException,
          );
          // Only the length is checked. A ciphertext that was not made for
          // this key yields a secret unrelated to the real one (FIPS 203,
          // algorithm 18).
          expect(
            secret != null,
            input.length == kem.ciphertextLength,
            reason: describeFuzzInput(input),
          );
          if (secret != null) {
            expect(secret, hasLength(32));
            expect(secret, isNot(sent.sharedSecret));
          }
        },
        check: expectAcceptedAndRejected,
      );
    });
  }

  for (final (index, dsa) in MlDsa.values.indexed) {
    final shape = _dsaShape[dsa.name]!;
    final hintLength = shape.omega + shape.k;

    group('${dsa.name} keys and signatures', () {
      final keyPair = dsa.keyPairFromSeed(pattern(32, 2 + index));
      final message = pattern(57, 9);
      final signature = dsa.sign(
        keyPair.privateKey,
        message,
        deterministic: true,
      );

      test('the signature under test verifies', () {
        expect(dsa.verify(keyPair.publicKey, message, signature), isTrue);
      });

      fuzzTest(
        'verification of a damaged signature is false',
        seed: 0x44530001 + (index << 8),
        rounds: 400,
        round: (random, tally) {
          final input = mutateBytes(
            random,
            signature,
            focusStart: signature.length - hintLength,
            focusLength: hintLength,
          );
          final isValid = tally.run<bool>(
            input,
            () => dsa.verify(keyPair.publicKey, message, input),
            (_) => false,
          );
          expect(isValid, isFalse, reason: describeFuzzInput(input));
        },
      );

      fuzzTest(
        'verification of a signature with generated hints is false',
        seed: 0x44530002 + (index << 8),
        rounds: 300,
        round: (random, tally) {
          final hintOffset = signature.length - hintLength;
          final input = Uint8List.fromList(signature)
            ..setAll(
              hintOffset,
              _randomHints(random, signature.sublist(hintOffset), shape),
            );
          final isValid = tally.run<bool>(
            input,
            () => dsa.verify(keyPair.publicKey, message, input),
            (_) => false,
          );
          // The generator returns the real hints when the polynomial it
          // picked has fewer than two of them.
          expect(
            isValid,
            equals(_sameBytes(input, signature)),
            reason: describeFuzzInput(input),
          );
        },
      );

      fuzzTest(
        'verification under a damaged public key is false',
        seed: 0x44530003 + (index << 8),
        rounds: 200,
        round: (random, tally) {
          final input = mutateBytes(random, keyPair.publicKey);
          final isValid = tally.run<bool>(
            input,
            () => dsa.verify(input, message, signature),
            (_) => false,
          );
          expect(isValid, isFalse, reason: describeFuzzInput(input));
        },
      );

      fuzzTest(
        'key pair from a private key',
        seed: 0x44530004 + (index << 8),
        rounds: 150,
        round: (random, tally) {
          // Bytes 32 to 63 are the signing seed, which no check can tell
          // from another one. Damage there is accepted, and damage anywhere
          // else must not be.
          final input = mutateBytes(
            random,
            keyPair.privateKey,
            focusStart: 32,
            focusLength: 32,
          );
          final rebuilt = tally.run(
            input,
            () => dsa.keyPairFromPrivateKey(input),
            _isInvalidKey,
          );
          if (rebuilt != null) {
            expect(input.sublist(0, 32), keyPair.privateKey.sublist(0, 32));
            expect(
              input.sublist(64),
              keyPair.privateKey.sublist(64),
              reason: describeFuzzInput(input),
            );
            expect(rebuilt.privateKey, input);
            expect(rebuilt.publicKey, keyPair.publicKey);
          }
        },
        check: expectAcceptedAndRejected,
      );

      fuzzTest(
        'signing with a damaged private key',
        seed: 0x44530005 + (index << 8),
        rounds: 60,
        round: (random, tally) {
          final input = mutateBytes(random, keyPair.privateKey);
          final signed = tally.run(
            input,
            () => dsa.sign(input, message, deterministic: true),
            _isInvalidKey,
          );
          // Signing does not recompute the public key. It refuses a key of
          // the wrong length or with a secret coefficient out of range.
          expect(
            signed != null,
            input.length == dsa.privateKeyLength &&
                _hasSecretsInRange(input, shape),
            reason: describeFuzzInput(input),
          );
          if (signed != null) expect(signed, hasLength(dsa.signatureLength));
        },
        check: expectAcceptedAndRejected,
      );
    });
  }

  group('P-384 public keys', () {
    final privateKey = pattern(48, 5);
    final publicKey = P384.publicKey(privateKey);

    test('the key under test is valid', () {
      expect(P384.isValidPrivateKey(privateKey), isTrue);
      expect(P384.isValidPublicKey(publicKey), isTrue);
      expect(_isPointOnCurve(publicKey), isTrue);
    });

    fuzzTest(
      'the validity check agrees with BigInt arithmetic',
      seed: 0x50330001,
      rounds: 1500,
      round: (random, tally) {
        final input = _mutatePoint(random, publicKey);
        final isValid = tally.run<bool>(
          input,
          () => P384.isValidPublicKey(input),
          (_) => false,
        );
        expect(
          isValid,
          _isPointOnCurve(input),
          reason: describeFuzzInput(input),
        );
      },
    );

    fuzzTest(
      'a shared secret is computed with points of the curve only',
      seed: 0x50330002,
      rounds: 120,
      round: (random, tally) {
        final input = _mutatePoint(random, publicKey);
        final secret = tally.run(
          input,
          () => P384.sharedSecret(privateKey, input),
          _isInvalidKey,
        );
        expect(
          secret != null,
          _isPointOnCurve(input),
          reason: describeFuzzInput(input),
        );
        if (secret != null) expect(secret, hasLength(48));
      },
      check: expectAcceptedAndRejected,
    );
  });

  group('SecP384r1MLKEM1024 shares', () {
    final clientKey = SecP384r1MlKem1024.generateClientKey();
    final response = SecP384r1MlKem1024.respond(clientKey.share);

    test('the exchange under test agrees', () {
      expect(
        SecP384r1MlKem1024.finish(clientKey, response.share),
        response.sharedSecret,
      );
    });

    /// A damaged share. Half of the inputs keep the ML-KEM part and damage
    /// the point, so that the checks of both halves are reached.
    Uint8List mutateShare(FuzzRandom random, Uint8List share) {
      if (random.oneIn(2)) return mutateBytes(random, share, focusLength: 97);
      return Uint8List.fromList([
        ..._mutatePoint(random, share.sublist(0, 97)),
        ...share.sublist(97),
      ]);
    }

    fuzzTest(
      'the server answers well-formed client shares only',
      seed: 0x48590001,
      rounds: 120,
      round: (random, tally) {
        final input = mutateShare(random, clientKey.share);
        final answer = tally.run(
          input,
          () => SecP384r1MlKem1024.respond(input),
          _isInvalidKey,
        );
        // RFC 10024, section 4.3: the share is the point followed by the
        // ML-KEM-1024 encapsulation key.
        expect(
          answer != null,
          input.length == 1665 &&
              _isPointOnCurve(input.sublist(0, 97)) &&
              _isReducedEncapsulationKey(input.sublist(97), 4),
          reason: describeFuzzInput(input),
        );
        if (answer != null) {
          expect(answer.share, hasLength(1665));
          expect(answer.sharedSecret, hasLength(80));
        }
      },
      check: expectAcceptedAndRejected,
    );

    fuzzTest(
      'the client finishes with well-formed server shares only',
      seed: 0x48590002,
      rounds: 120,
      round: (random, tally) {
        final input = mutateShare(random, response.share);
        final secret = tally.run(
          input,
          () => SecP384r1MlKem1024.finish(clientKey, input),
          (error) =>
              error is InvalidKeyException ||
              error is InvalidCiphertextException,
        );
        expect(
          secret != null,
          input.length == 1665 && _isPointOnCurve(input.sublist(0, 97)),
          reason: describeFuzzInput(input),
        );
        if (secret != null) {
          expect(secret, hasLength(80));
          // The opposite point has the same x-coordinate, so the ECDH half
          // of the secret is the same. Any other accepted share gives a
          // different secret.
          final point = input.sublist(0, 97);
          final real = response.share.sublist(0, 97);
          final isOpposite =
              _sameBytes(point.sublist(0, 49), real.sublist(0, 49)) &&
              _sameBytes(input.sublist(97), response.share.sublist(97));
          expect(
            _sameBytes(secret, response.sharedSecret),
            isOpposite,
            reason: describeFuzzInput(input),
          );
        }
      },
      check: expectAcceptedAndRejected,
    );
  });

  for (final (name, kem, dsa) in [
    ('ML-KEM-512', MlKem.mlKem512, null),
    ('ML-DSA-44', null, MlDsa.mlDsa44),
  ]) {
    group('$name key files', () {
      // The key of the public key file is its last bytes, after a header
      // that depends only on the parameter set.
      final Uint8List publicKey;
      final Uint8List publicFile;
      final Uint8List seedFile;
      final Uint8List expandedFile;
      final String privatePem;
      if (kem != null) {
        final pair = kem.keyPairFromSeed(pattern(64, 21));
        publicKey = pair.encapsulationKey;
        publicFile = kem.publicKeyToDer(publicKey);
        seedFile = kem.privateKeyToDer(pair);
        expandedFile = kem.privateKeyToDer(
          kem.keyPairFromDecapsulationKey(pair.decapsulationKey),
        );
        privatePem = kem.privateKeyToPem(pair);
      } else {
        final pair = dsa!.keyPairFromSeed(pattern(32, 21));
        publicKey = pair.publicKey;
        publicFile = dsa.publicKeyToDer(publicKey);
        seedFile = dsa.privateKeyToDer(pair);
        expandedFile = dsa.privateKeyToDer(
          dsa.keyPairFromPrivateKey(pair.privateKey),
        );
        privatePem = dsa.privateKeyToPem(pair);
      }
      final header = publicFile.length - publicKey.length;

      Uint8List readPublic(Uint8List der) =>
          kem?.publicKeyFromDer(der) ?? dsa!.publicKeyFromDer(der);

      Uint8List rewritePrivate(Uint8List der) => kem != null
          ? kem.privateKeyToDer(kem.privateKeyFromDer(der))
          : dsa!.privateKeyToDer(dsa.privateKeyFromDer(der));

      fuzzTest(
        'a public key file is accepted only with its header and a valid key',
        seed: 0x4b450001 + name.length,
        rounds: 400,
        round: (random, tally) {
          final input = mutateBytes(random, publicFile, focusLength: header);
          final key = tally.run(input, () => readPublic(input), _isInvalidKey);
          final keyBytes = Uint8List.sublistView(
            input,
            input.length < publicKey.length
                ? 0
                : input.length - publicKey.length,
          );
          final expected =
              input.length == publicFile.length &&
              _sameBytes(
                Uint8List.sublistView(input, 0, header),
                Uint8List.sublistView(publicFile, 0, header),
              ) &&
              (kem == null ||
                  _isReducedEncapsulationKey(keyBytes, _kemRank[kem.name]!));
          expect(key != null, expected, reason: describeFuzzInput(input));
          if (key != null) expect(key, keyBytes);
        },
        check: expectAcceptedAndRejected,
      );

      for (final (form, file, rounds) in [
        ('seed', seedFile, 400),
        ('expanded key', expandedFile, 60),
      ]) {
        fuzzTest(
          'a private key file with the $form is accepted only in DER form',
          seed: 0x4b450010 + name.length + rounds,
          rounds: rounds,
          round: (random, tally) {
            final input = mutateBytes(
              random,
              file,
              focusLength: file.length - (form == 'seed' ? 32 : 0),
            );
            final rewritten = tally.run(
              input,
              () => rewritePrivate(input),
              _isInvalidKey,
            );
            // Every file the decoder accepts is written back unchanged:
            // a length, a tag or a form that DER does not allow is refused.
            if (rewritten != null) {
              expect(rewritten, input, reason: describeFuzzInput(input));
            }
          },
        );
      }

      fuzzTest(
        'a private key in PEM is accepted or refused as documented',
        seed: 0x4b450020 + name.length,
        rounds: 300,
        round: (random, tally) {
          final units = mutateBytes(
            random,
            Uint8List.fromList(privatePem.codeUnits),
          );
          final input = String.fromCharCodes(units);
          tally.run(
            input,
            () => kem != null
                ? kem.privateKeyFromPem(input).decapsulationKey
                : dsa!.privateKeyFromPem(input).privateKey,
            _isInvalidKey,
          );
          tally.run(
            input,
            () => kem != null
                ? MlKem.parameterSetOfPem(input)
                : MlDsa.parameterSetOfPem(input),
            _isInvalidKey,
          );
        },
        check: (tally) => expect(tally.rejected, greaterThan(0)),
      );

      fuzzTest(
        'the parameter set of a damaged file is found or refused',
        seed: 0x4b450030 + name.length,
        rounds: 400,
        round: (random, tally) {
          final input = mutateBytes(
            random,
            random.oneIn(2) ? publicFile : seedFile,
            focusLength: 24,
          );
          tally.run(
            input,
            () => kem != null
                ? MlKem.parameterSetOfDer(input)
                : MlDsa.parameterSetOfDer(input),
            _isInvalidKey,
          );
        },
        check: expectAcceptedAndRejected,
      );
    });
  }
}
