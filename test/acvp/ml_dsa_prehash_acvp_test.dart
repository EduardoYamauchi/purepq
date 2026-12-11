// NIST ACVP conformance of HashML-DSA and of the external mu interface,
// through the public API, for every parameter set.
//
// Deterministic cases run through `MlDsa.signPreHashed` and `MlDsa.signMu`.
// The hedged cases fix the randomness, which the public API draws itself,
// so they run through the internal signing function with a message
// representative built here from FIPS 204, algorithm 4. That repeats the
// formula of the package independently, and the deterministic cases check
// the package's own.

import 'dart:typed_data';

import 'package:purepq/purepq.dart';
import 'package:purepq/src/mldsa/codec.dart';
import 'package:purepq/src/mldsa/ml_dsa_internal.dart';
import 'package:purepq/src/mldsa/params.dart';
import 'package:test/test.dart';

import '../support/hex.dart';
import '../support/vectors.dart';

/// The function each ACVP name stands for.
const Map<String, MlDsaPreHash> _functions = {
  'SHA2-224': MlDsaPreHash.sha224,
  'SHA2-256': MlDsaPreHash.sha256,
  'SHA2-384': MlDsaPreHash.sha384,
  'SHA2-512': MlDsaPreHash.sha512,
  'SHA2-512/224': MlDsaPreHash.sha512224,
  'SHA2-512/256': MlDsaPreHash.sha512256,
  'SHA3-224': MlDsaPreHash.sha3224,
  'SHA3-256': MlDsaPreHash.sha3256,
  'SHA3-384': MlDsaPreHash.sha3384,
  'SHA3-512': MlDsaPreHash.sha3512,
  'SHAKE-128': MlDsaPreHash.shake128,
  'SHAKE-256': MlDsaPreHash.shake256,
};

/// The last arc of the object identifier 2.16.840.1.101.3.4.2.x of each
/// function, from the NIST registry of algorithm identifiers.
const Map<MlDsaPreHash, int> _identifierLeaf = {
  MlDsaPreHash.sha256: 1,
  MlDsaPreHash.sha384: 2,
  MlDsaPreHash.sha512: 3,
  MlDsaPreHash.sha224: 4,
  MlDsaPreHash.sha512224: 5,
  MlDsaPreHash.sha512256: 6,
  MlDsaPreHash.sha3224: 7,
  MlDsaPreHash.sha3256: 8,
  MlDsaPreHash.sha3384: 9,
  MlDsaPreHash.sha3512: 10,
  MlDsaPreHash.shake128: 11,
  MlDsaPreHash.shake256: 12,
};

/// M' of FIPS 204, algorithm 4, line 23.
List<int> _hashedMessage(
  Uint8List context,
  MlDsaPreHash preHash,
  Uint8List digest,
) => [
  1,
  context.length,
  ...context,
  0x06,
  0x09,
  0x60,
  0x86,
  0x48,
  0x01,
  0x65,
  0x03,
  0x04,
  0x02,
  _identifierLeaf[preHash]!,
  ...digest,
];

MlDsaPreHash _preHashOf(VectorCase testCase) =>
    _functions[testCase['hashAlg']! as String]!;

void main() {
  final preHashGeneration = loadAcvpGroups('ml_dsa_prehash_siggen.json');
  final preHashVerification = loadAcvpGroups('ml_dsa_prehash_sigver.json');
  final pureGeneration = loadAcvpGroups('ml_dsa_siggen.json');
  final pureVerification = loadAcvpGroups('ml_dsa_sigver.json');

  test('every function of the vectors has an identifier', () {
    expect(_identifierLeaf.keys.toSet(), MlDsaPreHash.values.toSet());
  });

  for (final dsa in MlDsa.values) {
    final parameters = DsaParameters.values.firstWhere(
      (p) => p.name == dsa.name,
    );

    group('NIST ACVP HashML-DSA ${dsa.name}', () {
      test(
        'signature generation',
        () {
          var deterministic = 0;
          var hedged = 0;
          final functions = <MlDsaPreHash>{};
          for (final group in groupsFor(preHashGeneration!, dsa.name)) {
            for (final testCase in casesOf(group)) {
              final privateKey = hexDecode(testCase['sk']! as String);
              final message = hexDecode(testCase['message']! as String);
              final context = hexDecode(testCase['context']! as String);
              final preHash = _preHashOf(testCase);
              functions.add(preHash);
              final digest = preHash.digest(message);
              expect(digest, hasLength(preHash.digestLength));
              final Uint8List signature;
              if (group['deterministic'] == true) {
                signature = dsa.signPreHashed(
                  privateKey,
                  digest,
                  preHash,
                  context: context,
                  deterministic: true,
                );
                deterministic++;
              } else {
                final key = DsaPrivateKey.tryDecode(parameters, privateKey)!;
                signature = MlDsaInternal.sign(
                  parameters,
                  key,
                  MlDsaInternal.messageRepresentative(key.publicKeyHash, [
                    _hashedMessage(context, preHash, digest),
                  ]),
                  hexDecode(testCase['rnd']! as String),
                );
                hedged++;
              }
              expect(
                hexEncode(signature),
                (testCase['signature']! as String).toLowerCase(),
                reason: 'tgId ${group['tgId']}, tcId ${testCase['tcId']}',
              );
            }
          }
          expect(deterministic + hedged, 30);
          expect(deterministic, greaterThan(0));
          expect(hedged, greaterThan(0));
          expect(functions, hasLength(12));
        },
        skip: preHashGeneration == null ? missingVectors : null,
      );

      test(
        'signature verification',
        () {
          var accepted = 0;
          var rejected = 0;
          for (final group in groupsFor(preHashVerification!, dsa.name)) {
            for (final testCase in casesOf(group)) {
              final preHash = _preHashOf(testCase);
              final isValid = dsa.verifyPreHashed(
                hexDecode(testCase['pk']! as String),
                preHash.digest(hexDecode(testCase['message']! as String)),
                preHash,
                hexDecode(testCase['signature']! as String),
                context: hexDecode(testCase['context']! as String),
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
          expect(accepted + rejected, 15);
          expect(accepted, greaterThan(0));
          expect(rejected, greaterThan(0));
        },
        skip: preHashVerification == null ? missingVectors : null,
      );
    });

    group('NIST ACVP external mu ${dsa.name}', () {
      test('signature generation', () {
        var count = 0;
        for (final group in groupsFor(pureGeneration!, dsa.name)) {
          if (group['externalMu'] != true) continue;
          if (group['deterministic'] != true) continue;
          for (final testCase in casesOf(group)) {
            final signature = dsa.signMu(
              hexDecode(testCase['sk']! as String),
              hexDecode(testCase['mu']! as String),
              deterministic: true,
            );
            expect(
              hexEncode(signature),
              (testCase['signature']! as String).toLowerCase(),
              reason: 'tgId ${group['tgId']}, tcId ${testCase['tcId']}',
            );
            count++;
          }
        }
        expect(count, greaterThan(0));
      }, skip: pureGeneration == null ? missingVectors : null);

      test(
        'signature verification',
        () {
          var accepted = 0;
          var rejected = 0;
          for (final group in groupsFor(pureVerification!, dsa.name)) {
            if (group['externalMu'] != true) continue;
            for (final testCase in casesOf(group)) {
              final isValid = dsa.verifyMu(
                hexDecode(testCase['pk']! as String),
                hexDecode(testCase['mu']! as String),
                hexDecode(testCase['signature']! as String),
              );
              expect(isValid, testCase['testPassed']);
              isValid ? accepted++ : rejected++;
            }
          }
          expect(accepted, greaterThan(0));
          expect(rejected, greaterThan(0));
        },
        skip: pureVerification == null ? missingVectors : null,
      );

      test(
        'computeMu gives the mu of the external interface',
        () {
          var count = 0;
          for (final group in groupsFor(pureVerification!, dsa.name)) {
            if (group['externalMu'] == true) continue;
            if (group['signatureInterface'] != 'external') continue;
            for (final testCase in casesOf(group)) {
              final publicKey = hexDecode(testCase['pk']! as String);
              final mu = dsa.computeMu(
                publicKey,
                hexDecode(testCase['message']! as String),
                context: hexDecode(testCase['context']! as String),
              );
              expect(
                dsa.verifyMu(
                  publicKey,
                  mu,
                  hexDecode(testCase['signature']! as String),
                ),
                testCase['testPassed'],
              );
              count++;
            }
          }
          expect(count, greaterThan(0));
        },
        skip: pureVerification == null ? missingVectors : null,
      );
    });
  }
}
