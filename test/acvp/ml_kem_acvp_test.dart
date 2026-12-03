// NIST ACVP conformance of ML-KEM, for every parameter set.
//
// The test reads its vectors through `support/vectors.dart`, from disk on
// the Dart VM and over HTTP from the test runner in a browser, so the same
// cases run on the VM, compiled to JavaScript and compiled to WebAssembly.

import 'package:purepq/src/mlkem/ml_kem_internal.dart';
import 'package:purepq/src/mlkem/params.dart';
import 'package:test/test.dart';

import '../support/hex.dart';
import '../support/vectors.dart';

void main() {
  final keyGeneration = loadAcvpGroups('ml_kem_keygen.json');
  final encapDecap = loadAcvpGroups('ml_kem_encap_decap.json');

  for (final parameters in KemParameters.values) {
    List<VectorCase> casesFor(String function) => [
      for (final group in groupsFor(encapDecap!, parameters.name))
        if (group['function'] == function) ...casesOf(group),
    ];

    group('NIST ACVP ${parameters.name}', () {
      test('key generation', () {
        final cases = groupsFor(
          keyGeneration!,
          parameters.name,
        ).expand(casesOf).toList();
        expect(cases, hasLength(25));
        for (final testCase in cases) {
          final (
            encapsulationKey,
            decapsulationKey,
          ) = MlKemInternal.generateKeyPair(
            parameters,
            hexDecode(testCase['d']! as String),
            hexDecode(testCase['z']! as String),
          );
          final reason = 'tcId ${testCase['tcId']}';
          expect(
            hexEncode(encapsulationKey),
            (testCase['ek']! as String).toLowerCase(),
            reason: reason,
          );
          expect(
            hexEncode(decapsulationKey),
            (testCase['dk']! as String).toLowerCase(),
            reason: reason,
          );
        }
      }, skip: keyGeneration == null ? missingVectors : null);

      test('encapsulation', () {
        final cases = casesFor('encapsulation');
        expect(cases, hasLength(25));
        for (final testCase in cases) {
          final encapsulationKey = hexDecode(testCase['ek']! as String);
          expect(
            MlKemInternal.isValidEncapsulationKey(parameters, encapsulationKey),
            isTrue,
          );
          final (sharedSecret, ciphertext) = MlKemInternal.encapsulate(
            parameters,
            encapsulationKey,
            hexDecode(testCase['m']! as String),
          );
          final reason = 'tcId ${testCase['tcId']}';
          expect(
            hexEncode(ciphertext),
            (testCase['c']! as String).toLowerCase(),
            reason: reason,
          );
          expect(
            hexEncode(sharedSecret),
            (testCase['k']! as String).toLowerCase(),
            reason: reason,
          );
        }
      }, skip: encapDecap == null ? missingVectors : null);

      test(
        'decapsulation, including implicit rejection',
        () {
          final cases = casesFor('decapsulation');
          expect(cases, hasLength(10));
          expect(
            cases.where((testCase) => testCase['testPassed'] == false),
            isNotEmpty,
            reason: 'the suite should contain modified ciphertexts',
          );
          for (final testCase in cases) {
            final decapsulationKey = hexDecode(testCase['dk']! as String);
            expect(
              MlKemInternal.isValidDecapsulationKey(
                parameters,
                decapsulationKey,
              ),
              isTrue,
            );
            final sharedSecret = MlKemInternal.decapsulate(
              parameters,
              decapsulationKey,
              hexDecode(testCase['c']! as String),
            );
            expect(
              hexEncode(sharedSecret),
              (testCase['k']! as String).toLowerCase(),
              reason: 'tcId ${testCase['tcId']} (${testCase['reason']})',
            );
          }
        },
        skip: encapDecap == null ? missingVectors : null,
      );

      test('encapsulation key check', () {
        final cases = casesFor('encapsulationKeyCheck');
        expect(cases, hasLength(10));
        expect(cases.map((testCase) => testCase['testPassed']).toSet(), {
          true,
          false,
        });
        for (final testCase in cases) {
          expect(
            MlKemInternal.isValidEncapsulationKey(
              parameters,
              hexDecode(testCase['ek']! as String),
            ),
            testCase['testPassed'],
            reason: 'tcId ${testCase['tcId']} (${testCase['reason']})',
          );
        }
      }, skip: encapDecap == null ? missingVectors : null);

      test('decapsulation key check', () {
        final cases = casesFor('decapsulationKeyCheck');
        expect(cases, hasLength(10));
        expect(cases.map((testCase) => testCase['testPassed']).toSet(), {
          true,
          false,
        });
        for (final testCase in cases) {
          expect(
            MlKemInternal.isValidDecapsulationKey(
              parameters,
              hexDecode(testCase['dk']! as String),
            ),
            testCase['testPassed'],
            reason: 'tcId ${testCase['tcId']} (${testCase['reason']})',
          );
        }
      }, skip: encapDecap == null ? missingVectors : null);
    });
  }
}
