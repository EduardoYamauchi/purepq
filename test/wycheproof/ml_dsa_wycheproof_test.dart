// Project Wycheproof vectors for ML-DSA, for every parameter set.
//
// Like the ACVP test, this one runs on the Dart VM, compiled to JavaScript
// and compiled to WebAssembly.

import 'dart:typed_data';

import 'package:purepq/purepq.dart';
import 'package:purepq/src/mldsa/codec.dart';
import 'package:purepq/src/mldsa/ml_dsa_internal.dart';
import 'package:purepq/src/mldsa/params.dart';
import 'package:test/test.dart';

import '../support/hex.dart';
import '../support/vectors.dart';

/// The number of cases and of cases marked invalid that each file holds, so
/// that a truncated or replaced file fails the test.
const _expected = {
  'ML-DSA-44': (
    file: '44',
    signWithSeed: (86, 4),
    signWithKey: (73, 5),
    verification: (180, 103),
  ),
  'ML-DSA-65': (
    file: '65',
    signWithSeed: (105, 4),
    signWithKey: (78, 5),
    verification: (210, 131),
  ),
  'ML-DSA-87': (
    file: '87',
    signWithSeed: (96, 4),
    signWithKey: (69, 5),
    verification: (241, 170),
  ),
};

String _reason(VectorCase testCase) =>
    'tcId ${testCase['tcId']} (${testCase['comment']})';

Uint8List? _optionalHex(VectorCase testCase, String field) =>
    switch (testCase[field]) {
      final String value => hexDecode(value),
      _ => null,
    };

/// Runs the signing cases of one group against [privateKey].
///
/// Returns the number of cases that the vectors mark as invalid.
int _checkSigning(
  MlDsa dsa,
  DsaParameters parameters,
  VectorGroup group,
  Uint8List publicKey,
  Uint8List privateKey,
) {
  // Null for a key whose secret vectors are out of range.
  final key = DsaPrivateKey.tryDecode(parameters, privateKey);
  final publicKeyHash = MlDsaInternal.publicKeyHash(publicKey);
  var rejected = 0;

  for (final testCase in casesOf(group)) {
    final reason = _reason(testCase);
    final message = _optionalHex(testCase, 'msg');
    final context = _optionalHex(testCase, 'ctx');
    final expectedMu = _optionalHex(testCase, 'mu');
    final randomizer = _optionalHex(testCase, 'rnd');

    if (testCase['result'] == 'invalid') {
      rejected++;
      expect(
        () => dsa.sign(
          privateKey,
          message!,
          context: context,
          deterministic: true,
        ),
        key == null ? throwsA(isA<InvalidKeyException>()) : throwsArgumentError,
        reason: reason,
      );
      continue;
    }
    expect(testCase['result'], 'valid', reason: reason);

    // A case without a message supplies the message representative itself,
    // for the internal signing function.
    final Uint8List mu;
    if (message == null) {
      mu = expectedMu!;
    } else {
      final usedContext = context ?? Uint8List(0);
      mu = MlDsaInternal.messageRepresentative(publicKeyHash, [
        [0, usedContext.length],
        usedContext,
        message,
      ]);
      if (expectedMu != null) expect(mu, expectedMu, reason: reason);
    }

    final signature = MlDsaInternal.sign(
      parameters,
      key!,
      mu,
      randomizer ?? Uint8List(MlDsa.seedLength),
    );
    expect(hexEncode(signature), testCase['sig'], reason: reason);
    expect(
      MlDsaInternal.verify(parameters, publicKey, mu, signature),
      isTrue,
      reason: reason,
    );

    // The public API must agree whenever the case can be expressed with it.
    if (message != null && randomizer == null) {
      expect(
        hexEncode(
          dsa.sign(privateKey, message, context: context, deterministic: true),
        ),
        testCase['sig'],
        reason: reason,
      );
    }
  }
  return rejected;
}

void main() {
  for (var i = 0; i < MlDsa.values.length; i++) {
    final dsa = MlDsa.values[i];
    final parameters = DsaParameters.values[i];
    final expected = _expected[dsa.name]!;
    final file = expected.file;

    final signWithSeed = loadWycheproofGroups(
      'mldsa_${file}_sign_seed_test.json',
    );
    final signWithKey = loadWycheproofGroups(
      'mldsa_${file}_sign_noseed_test.json',
    );
    final verification = loadWycheproofGroups('mldsa_${file}_verify_test.json');

    group(
      'Wycheproof ${dsa.name}',
      () {
        test('the parameter sets line up', () {
          expect(parameters.name, dsa.name);
        });

        test('signing with a key given as a seed', () {
          expect(
            signWithSeed!.expand(casesOf),
            hasLength(expected.signWithSeed.$1),
          );
          var rejected = 0;
          for (final group in signWithSeed) {
            final seed = hexDecode(group['privateSeed']! as String);
            if (seed.length != MlDsa.seedLength) {
              for (final testCase in casesOf(group)) {
                expect(
                  testCase['result'],
                  'invalid',
                  reason: _reason(testCase),
                );
                rejected++;
              }
              expect(() => dsa.keyPairFromSeed(seed), throwsArgumentError);
              continue;
            }
            final keyPair = dsa.keyPairFromSeed(seed);
            expect(hexEncode(keyPair.publicKey), group['publicKey']);
            rejected += _checkSigning(
              dsa,
              parameters,
              group,
              keyPair.publicKey,
              keyPair.privateKey,
            );
          }
          expect(rejected, expected.signWithSeed.$2);
        });

        test('signing with an expanded key', () {
          expect(
            signWithKey!.expand(casesOf),
            hasLength(expected.signWithKey.$1),
          );
          var rejected = 0;
          for (final group in signWithKey) {
            final privateKey = hexDecode(group['privateKey']! as String);
            if (privateKey.length != dsa.privateKeyLength) {
              for (final testCase in casesOf(group)) {
                expect(
                  testCase['result'],
                  'invalid',
                  reason: _reason(testCase),
                );
                rejected++;
                expect(
                  () => dsa.sign(
                    privateKey,
                    hexDecode(testCase['msg']! as String),
                    deterministic: true,
                  ),
                  throwsA(isA<InvalidKeyException>()),
                  reason: _reason(testCase),
                );
              }
              continue;
            }
            final publicKey = hexDecode(group['publicKey']! as String);
            rejected += _checkSigning(
              dsa,
              parameters,
              group,
              publicKey,
              privateKey,
            );
          }
          expect(rejected, expected.signWithKey.$2);
        });

        test('verification', () {
          final cases = verification!.expand(casesOf).toList();
          expect(cases, hasLength(expected.verification.$1));
          var rejected = 0;

          for (final group in verification) {
            final publicKey = hexDecode(group['publicKey']! as String);
            for (final testCase in casesOf(group)) {
              final reason = _reason(testCase);
              final isValid = testCase['result'] == 'valid';
              if (!isValid) {
                expect(testCase['result'], 'invalid', reason: reason);
                rejected++;
              }
              // Every bad input, a key or a context of an impossible length
              // included, is reported as a failed check and never as an
              // exception.
              expect(
                dsa.verify(
                  publicKey,
                  hexDecode(testCase['msg']! as String),
                  hexDecode(testCase['sig']! as String),
                  context: _optionalHex(testCase, 'ctx'),
                ),
                isValid,
                reason: reason,
              );
            }
          }
          expect(rejected, expected.verification.$2);
        });
      },
      skip: signWithSeed == null ? missingWycheproofVectors : null,
    );
  }
}
