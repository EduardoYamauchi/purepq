// NIST ACVP conformance of ML-DSA, for every parameter set.
//
// The test reads its vectors through `support/vectors.dart`, from disk on
// the Dart VM and over HTTP from the test runner in a browser, so the same
// cases run on the VM, compiled to JavaScript and compiled to WebAssembly.

import 'dart:typed_data';

import 'package:purepq/src/mldsa/codec.dart';
import 'package:purepq/src/mldsa/ml_dsa_internal.dart';
import 'package:purepq/src/mldsa/params.dart';
import 'package:test/test.dart';

import '../support/hex.dart';
import '../support/vectors.dart';

/// Builds the message representative `mu` the way each ACVP group defines it.
///
/// With `externalMu` the vector supplies `mu` directly. The `internal`
/// interface hashes the message as given. The `external` interface is the
/// public API of FIPS 204 and prepends a zero byte, the context length and
/// the context.
Uint8List _messageRepresentative(
  VectorGroup group,
  VectorCase testCase,
  Uint8List publicKeyHash,
) {
  if (group['externalMu'] == true) {
    return hexDecode(testCase['mu']! as String);
  }
  final message = hexDecode(testCase['message']! as String);
  if (group['signatureInterface'] == 'internal') {
    return MlDsaInternal.messageRepresentative(publicKeyHash, [message]);
  }
  final context = hexDecode(testCase['context']! as String);
  return MlDsaInternal.messageRepresentative(publicKeyHash, [
    [0, context.length],
    context,
    message,
  ]);
}

void main() {
  final keyGeneration = loadAcvpGroups('ml_dsa_keygen.json');
  final signatureGeneration = loadAcvpGroups('ml_dsa_siggen.json');
  final signatureVerification = loadAcvpGroups('ml_dsa_sigver.json');

  for (final parameters in DsaParameters.values) {
    group('NIST ACVP ${parameters.name}', () {
      test('key generation', () {
        final cases = groupsFor(
          keyGeneration!,
          parameters.name,
        ).expand(casesOf).toList();
        expect(cases, hasLength(25));
        for (final testCase in cases) {
          final (publicKey, privateKey) = MlDsaInternal.generateKeyPair(
            parameters,
            hexDecode(testCase['seed']! as String),
          );
          final reason = 'tcId ${testCase['tcId']}';
          expect(
            hexEncode(publicKey),
            (testCase['pk']! as String).toLowerCase(),
            reason: reason,
          );
          expect(
            hexEncode(privateKey),
            (testCase['sk']! as String).toLowerCase(),
            reason: reason,
          );
        }
      }, skip: keyGeneration == null ? missingVectors : null);

      test(
        'signature generation',
        () {
          var count = 0;
          var hedged = 0;
          for (final group in groupsFor(
            signatureGeneration!,
            parameters.name,
          )) {
            for (final testCase in casesOf(group)) {
              final key = DsaPrivateKey.tryDecode(
                parameters,
                hexDecode(testCase['sk']! as String),
              )!;
              // Deterministic groups use an all-zero randomizer.
              final Uint8List randomizer;
              if (group['deterministic'] == true) {
                randomizer = Uint8List(32);
              } else {
                randomizer = hexDecode(testCase['rnd']! as String);
                hedged++;
              }
              final signature = MlDsaInternal.sign(
                parameters,
                key,
                _messageRepresentative(group, testCase, key.publicKeyHash),
                randomizer,
              );
              expect(
                hexEncode(signature),
                (testCase['signature']! as String).toLowerCase(),
                reason: 'tgId ${group['tgId']}, tcId ${testCase['tcId']}',
              );
              count++;
            }
          }
          expect(count, 90);
          expect(hedged, 45);
        },
        skip: signatureGeneration == null ? missingVectors : null,
      );

      test(
        'signature verification',
        () {
          var accepted = 0;
          var rejected = 0;
          for (final group in groupsFor(
            signatureVerification!,
            parameters.name,
          )) {
            for (final testCase in casesOf(group)) {
              final publicKey = hexDecode(testCase['pk']! as String);
              final isValid = MlDsaInternal.verify(
                parameters,
                publicKey,
                _messageRepresentative(
                  group,
                  testCase,
                  MlDsaInternal.publicKeyHash(publicKey),
                ),
                hexDecode(testCase['signature']! as String),
              );
              expect(
                isValid,
                testCase['testPassed'],
                reason:
                    'tgId ${group['tgId']}, tcId ${testCase['tcId']} '
                    '(${testCase['reason']})',
              );
              isValid ? accepted++ : rejected++;
            }
          }
          expect(accepted + rejected, 45);
          expect(accepted, greaterThan(0));
          expect(rejected, greaterThan(0));
        },
        skip: signatureVerification == null ? missingVectors : null,
      );
    });
  }
}
