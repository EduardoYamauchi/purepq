// Project Wycheproof vectors for ML-KEM, for every parameter set.
//
// Like the ACVP test, this one runs on the Dart VM, compiled to JavaScript
// and compiled to WebAssembly.

import 'package:purepq/purepq.dart';
import 'package:purepq/src/mlkem/ml_kem_internal.dart';
import 'package:purepq/src/mlkem/params.dart';
import 'package:test/test.dart';

import '../support/hex.dart';
import '../support/vectors.dart';

/// The number of cases and of cases marked invalid that each file holds, so
/// that a truncated or replaced file fails the test.
const _expected = {
  'ML-KEM-512': (
    file: '512',
    decapsulation: (200, 40),
    encapsulation: (261, 128),
  ),
  'ML-KEM-768': (
    file: '768',
    decapsulation: (201, 40),
    encapsulation: (265, 132),
  ),
  'ML-KEM-1024': (
    file: '1024',
    decapsulation: (202, 40),
    encapsulation: (269, 136),
  ),
};

String _reason(VectorCase testCase) =>
    'tcId ${testCase['tcId']} (${testCase['comment'] ?? testCase['flags']})';

void main() {
  for (var i = 0; i < MlKem.values.length; i++) {
    final kem = MlKem.values[i];
    final parameters = KemParameters.values[i];
    final expected = _expected[kem.name]!;
    final file = expected.file;

    final decapsulation = loadWycheproofGroups('mlkem_${file}_test.json');
    final encapsulation = loadWycheproofGroups(
      'mlkem_${file}_encaps_test.json',
    );
    final keyGeneration = loadWycheproofGroups(
      'mlkem_${file}_keygen_seed_test.json',
    );
    final expandedKey = loadWycheproofGroups(
      'mlkem_${file}_semi_expanded_decaps_test.json',
    );

    group(
      'Wycheproof ${kem.name}',
      () {
        test('the files are for this parameter set', () {
          expect(parameters.name, kem.name);
          for (final groups in [
            decapsulation!,
            encapsulation!,
            keyGeneration!,
            expandedKey!,
          ]) {
            for (final group in groups) {
              expect(group['parameterSet'], kem.name);
            }
          }
        });

        test('key generation from a seed', () {
          final cases = keyGeneration!.expand(casesOf).toList();
          expect(cases, hasLength(100));
          for (final testCase in cases) {
            expect(testCase['result'], 'valid', reason: _reason(testCase));
            final keyPair = kem.keyPairFromSeed(
              hexDecode(testCase['seed']! as String),
            );
            expect(
              hexEncode(keyPair.encapsulationKey),
              testCase['ek'],
              reason: _reason(testCase),
            );
            expect(
              hexEncode(keyPair.decapsulationKey),
              testCase['dk'],
              reason: _reason(testCase),
            );
          }
        });

        test('decapsulation with a key given as a seed', () {
          final cases = decapsulation!.expand(casesOf).toList();
          expect(cases, hasLength(expected.decapsulation.$1));
          var rejected = 0;

          for (final testCase in cases) {
            final reason = _reason(testCase);
            final seed = hexDecode(testCase['seed']! as String);
            final ciphertext = hexDecode(testCase['c']! as String);

            if (testCase['result'] == 'invalid') {
              rejected++;
              if (seed.length != MlKem.seedLength) {
                expect(
                  () => kem.keyPairFromSeed(seed),
                  throwsArgumentError,
                  reason: reason,
                );
              } else {
                final keyPair = kem.keyPairFromSeed(seed);
                expect(
                  () => kem.decapsulate(keyPair.decapsulationKey, ciphertext),
                  throwsA(isA<InvalidCiphertextException>()),
                  reason: reason,
                );
              }
              continue;
            }

            expect(testCase['result'], 'valid', reason: reason);
            final keyPair = kem.keyPairFromSeed(seed);
            if (testCase['ek'] case final String encapsulationKey) {
              expect(
                hexEncode(keyPair.encapsulationKey),
                encapsulationKey,
                reason: reason,
              );
            }
            expect(
              hexEncode(kem.decapsulate(keyPair.decapsulationKey, ciphertext)),
              testCase['K'],
              reason: reason,
            );
          }
          expect(rejected, expected.decapsulation.$2);
        });

        test('encapsulation and encapsulation key validation', () {
          final cases = encapsulation!.expand(casesOf).toList();
          expect(cases, hasLength(expected.encapsulation.$1));
          var rejected = 0;

          for (final testCase in cases) {
            final reason = _reason(testCase);
            final encapsulationKey = hexDecode(testCase['ek']! as String);

            if (testCase['result'] == 'invalid') {
              rejected++;
              expect(
                () => kem.encapsulate(encapsulationKey),
                throwsA(isA<InvalidKeyException>()),
                reason: reason,
              );
              continue;
            }

            expect(testCase['result'], 'valid', reason: reason);
            expect(
              MlKemInternal.isValidEncapsulationKey(
                parameters,
                encapsulationKey,
              ),
              isTrue,
              reason: reason,
            );
            final (sharedSecret, ciphertext) = MlKemInternal.encapsulate(
              parameters,
              encapsulationKey,
              hexDecode(testCase['m']! as String),
            );
            expect(hexEncode(ciphertext), testCase['c'], reason: reason);
            expect(hexEncode(sharedSecret), testCase['K'], reason: reason);
          }
          expect(rejected, expected.encapsulation.$2);
        });

        test('decapsulation with an expanded key', () {
          final cases = expandedKey!.expand(casesOf).toList();
          expect(cases, hasLength(9));
          var rejected = 0;

          for (final testCase in cases) {
            final reason = _reason(testCase);
            final decapsulationKey = hexDecode(testCase['dk']! as String);
            final ciphertext = hexDecode(testCase['c']! as String);

            if (testCase['result'] == 'invalid') {
              rejected++;
              expect(
                () => kem.decapsulate(decapsulationKey, ciphertext),
                throwsA(isA<PurePqException>()),
                reason: reason,
              );
              continue;
            }

            expect(testCase['result'], 'valid', reason: reason);
            expect(
              hexEncode(kem.decapsulate(decapsulationKey, ciphertext)),
              testCase['K'],
              reason: reason,
            );
          }
          expect(rejected, 6);
        });
      },
      skip: decapsulation == null ? missingWycheproofVectors : null,
    );
  }
}
