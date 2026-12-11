// HashML-DSA and the external mu interface: how they relate to pure ML-DSA
// and how they treat inputs of the wrong size. The NIST vectors are in
// test/acvp/ml_dsa_prehash_acvp_test.dart.

import 'dart:convert';
import 'dart:typed_data';

import 'package:purepq/purepq.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

void main() {
  final message = Uint8List.fromList(utf8.encode('a message to sign'));
  final context = Uint8List.fromList(utf8.encode('context'));

  group('MlDsaPreHash', () {
    test('digests of "abc" from FIPS 180-4 and FIPS 202 examples', () {
      final abc = Uint8List.fromList(utf8.encode('abc'));
      const expected = {
        MlDsaPreHash.sha224:
            '23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7',
        MlDsaPreHash.sha256:
            'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
        MlDsaPreHash.sha512224:
            '4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa',
        MlDsaPreHash.sha512256:
            '53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23',
        MlDsaPreHash.sha3224:
            'e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf',
        MlDsaPreHash.sha3384:
            'ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2'
            '98d88cea927ac7f539f1edf228376d25',
      };
      for (final MapEntry(key: preHash, value: digest) in expected.entries) {
        expect(hexEncode(preHash.digest(abc)), digest, reason: '$preHash');
      }
    });

    test('every function gives a digest of its length', () {
      for (final preHash in MlDsaPreHash.values) {
        expect(preHash.digest(message), hasLength(preHash.digestLength));
        expect(preHash.toString(), preHash.algorithmName);
      }
    });
  });

  for (final dsa in MlDsa.values) {
    group(dsa.name, () {
      final keyPair = dsa.keyPairFromSeed(pattern(32, dsa.name.length));
      final other = dsa.keyPairFromSeed(pattern(32, 77));

      group('HashML-DSA', () {
        for (final preHash in MlDsaPreHash.values) {
          test('round trip with $preHash', () {
            final digest = preHash.digest(message);
            final signature = dsa.signPreHashed(
              keyPair.privateKey,
              digest,
              preHash,
              context: context,
            );
            expect(
              dsa.verifyPreHashed(
                keyPair.publicKey,
                digest,
                preHash,
                signature,
                context: context,
              ),
              isTrue,
            );
          });
        }

        test('a signature binds the function, the context and the key', () {
          const preHash = MlDsaPreHash.sha512;
          final digest = preHash.digest(message);
          final signature = dsa.signPreHashed(
            keyPair.privateKey,
            digest,
            preHash,
            deterministic: true,
          );
          expect(
            dsa.verifyPreHashed(keyPair.publicKey, digest, preHash, signature),
            isTrue,
          );
          // Same length, other function.
          expect(
            dsa.verifyPreHashed(
              keyPair.publicKey,
              digest,
              MlDsaPreHash.sha3512,
              signature,
            ),
            isFalse,
          );
          expect(
            dsa.verifyPreHashed(
              keyPair.publicKey,
              digest,
              preHash,
              signature,
              context: context,
            ),
            isFalse,
          );
          expect(
            dsa.verifyPreHashed(other.publicKey, digest, preHash, signature),
            isFalse,
          );
          // Not a pure ML-DSA signature of the message or of the digest.
          expect(dsa.verify(keyPair.publicKey, message, signature), isFalse);
          expect(dsa.verify(keyPair.publicKey, digest, signature), isFalse);
        });

        test('deterministic signing repeats, hedged signing does not', () {
          final digest = MlDsaPreHash.sha256.digest(message);
          Uint8List sign({required bool deterministic}) => dsa.signPreHashed(
            keyPair.privateKey,
            digest,
            MlDsaPreHash.sha256,
            deterministic: deterministic,
          );
          expect(sign(deterministic: true), sign(deterministic: true));
          expect(sign(deterministic: false), isNot(sign(deterministic: false)));
        });

        test('rejects a digest of the wrong length when signing', () {
          expect(
            () => dsa.signPreHashed(
              keyPair.privateKey,
              Uint8List(31),
              MlDsaPreHash.sha256,
            ),
            throwsArgumentError,
          );
          expect(
            () => dsa.signPreHashed(
              keyPair.privateKey,
              Uint8List(32),
              MlDsaPreHash.sha256,
              context: Uint8List(256),
            ),
            throwsArgumentError,
          );
          expect(
            () => dsa.signPreHashed(
              Uint8List(10),
              Uint8List(32),
              MlDsaPreHash.sha256,
            ),
            throwsA(isA<InvalidKeyException>()),
          );
        });

        test('reports inputs of the wrong size as not valid', () {
          final digest = MlDsaPreHash.sha256.digest(message);
          final signature = dsa.signPreHashed(
            keyPair.privateKey,
            digest,
            MlDsaPreHash.sha256,
          );
          bool verify({
            Uint8List? publicKey,
            Uint8List? digestValue,
            Uint8List? signatureValue,
            Uint8List? contextValue,
          }) => dsa.verifyPreHashed(
            publicKey ?? keyPair.publicKey,
            digestValue ?? digest,
            MlDsaPreHash.sha256,
            signatureValue ?? signature,
            context: contextValue,
          );
          expect(verify(), isTrue);
          expect(verify(digestValue: Uint8List(33)), isFalse);
          expect(verify(publicKey: Uint8List(1)), isFalse);
          expect(verify(signatureValue: Uint8List(1)), isFalse);
          expect(verify(contextValue: Uint8List(256)), isFalse);
        });
      });

      group('external mu', () {
        test('computeMu and signMu make a signature verify accepts', () {
          final mu = dsa.computeMu(
            keyPair.publicKey,
            message,
            context: context,
          );
          expect(mu, hasLength(MlDsa.muLength));
          final signature = dsa.signMu(keyPair.privateKey, mu);
          expect(
            dsa.verify(keyPair.publicKey, message, signature, context: context),
            isTrue,
          );
          expect(dsa.verifyMu(keyPair.publicKey, mu, signature), isTrue);
        });

        test('signMu repeats sign when both are deterministic', () {
          final mu = dsa.computeMu(keyPair.publicKey, message);
          expect(
            dsa.signMu(keyPair.privateKey, mu, deterministic: true),
            dsa.sign(keyPair.privateKey, message, deterministic: true),
          );
        });

        test('verifyMu accepts what sign makes', () {
          final signature = dsa.sign(
            keyPair.privateKey,
            message,
            context: context,
          );
          final mu = dsa.computeMu(
            keyPair.publicKey,
            message,
            context: context,
          );
          expect(dsa.verifyMu(keyPair.publicKey, mu, signature), isTrue);
          final otherMu = dsa.computeMu(keyPair.publicKey, message);
          expect(dsa.verifyMu(keyPair.publicKey, otherMu, signature), isFalse);
        });

        test('a mu of another public key does not verify', () {
          final mu = dsa.computeMu(other.publicKey, message);
          final signature = dsa.signMu(keyPair.privateKey, mu);
          expect(dsa.verify(keyPair.publicKey, message, signature), isFalse);
        });

        test('rejects inputs of the wrong size', () {
          expect(
            () => dsa.computeMu(Uint8List(5), message),
            throwsA(isA<InvalidKeyException>()),
          );
          expect(
            () => dsa.computeMu(
              keyPair.publicKey,
              message,
              context: Uint8List(256),
            ),
            throwsArgumentError,
          );
          expect(
            () => dsa.signMu(keyPair.privateKey, Uint8List(63)),
            throwsArgumentError,
          );
          expect(
            () => dsa.signMu(Uint8List(3), Uint8List(64)),
            throwsA(isA<InvalidKeyException>()),
          );
          final mu = dsa.computeMu(keyPair.publicKey, message);
          final signature = dsa.signMu(keyPair.privateKey, mu);
          expect(
            dsa.verifyMu(keyPair.publicKey, Uint8List(65), signature),
            isFalse,
          );
          expect(dsa.verifyMu(Uint8List(1), mu, signature), isFalse);
          expect(dsa.verifyMu(keyPair.publicKey, mu, Uint8List(1)), isFalse);
        });
      });
    });
  }
}
