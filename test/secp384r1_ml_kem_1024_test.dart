// The hybrid key agreement SecP384r1MLKEM1024 of RFC 10024.
//
// The RFC has no test vectors. These tests check the sizes and the order of
// the parts against its sections 4.1 to 4.3, and that the parts are the
// outputs of the ECDH and ML-KEM code, which have vectors of their own.

import 'dart:typed_data';

import 'package:purepq/purepq.dart';
import 'package:purepq/src/hybrid/secp384r1_ml_kem_1024_internal.dart';
import 'package:purepq/src/mlkem/ml_kem_internal.dart';
import 'package:purepq/src/mlkem/params.dart';
import 'package:purepq/src/p384/ecdh.dart';
import 'package:test/test.dart';

import 'support/hex.dart';
import 'support/p384_reference.dart';

void main() {
  // Fixed inputs for the deterministic functions.
  final clientScalar = bigToBytes(bytesToBig(pattern(48, 21)) % referenceN);
  final serverScalar = bigToBytes(bytesToBig(pattern(48, 22)) % referenceN);
  final d = pattern(32, 23);
  final z = pattern(32, 24);
  final m = pattern(32, 25);

  group('SecP384r1MlKem1024 constants', () {
    test('match RFC 10024', () {
      // Section 7.3.
      expect(SecP384r1MlKem1024.name, 'SecP384r1MLKEM1024');
      expect(SecP384r1MlKem1024.tlsSupportedGroup, 4589);
      expect(SecP384r1MlKem1024.tlsSupportedGroup, 0x11ed);
      // Section 4.1: 97 bytes for the secp384r1 part and 1568 for ML-KEM.
      expect(SecP384r1MlKem1024.clientShareLength, 1665);
      expect(
        SecP384r1MlKem1024.clientShareLength,
        P384.publicKeyLength + MlKem.mlKem1024.encapsulationKeyLength,
      );
      // Section 4.2: 1568 bytes for the ML-KEM part and 97 for secp384r1.
      expect(SecP384r1MlKem1024.serverShareLength, 1665);
      expect(
        SecP384r1MlKem1024.serverShareLength,
        P384.publicKeyLength + MlKem.mlKem1024.ciphertextLength,
      );
      // Section 4.3: 48 bytes for the ECDHE part and 32 for the ML-KEM part.
      expect(SecP384r1MlKem1024.sharedSecretLength, 80);
      expect(
        SecP384r1MlKem1024.sharedSecretLength,
        P384.sharedSecretLength + MlKem.sharedSecretLength,
      );
    });
  });

  group('SecP384r1MlKem1024 exchange', () {
    test('both sides get the same secret', () {
      final clientKey = SecP384r1MlKem1024.generateClientKey();
      expect(clientKey.share, hasLength(1665));

      final response = SecP384r1MlKem1024.respond(clientKey.share);
      expect(response.share, hasLength(1665));
      expect(response.sharedSecret, hasLength(80));

      final sharedSecret = SecP384r1MlKem1024.finish(clientKey, response.share);
      expect(sharedSecret, response.sharedSecret);
      // Finishing is deterministic.
      expect(
        SecP384r1MlKem1024.finish(clientKey, response.share),
        sharedSecret,
      );
    });

    test('every key and every answer is fresh', () {
      final first = SecP384r1MlKem1024.generateClientKey();
      final second = SecP384r1MlKem1024.generateClientKey();
      expect(first.share.sublist(0, 97), isNot(second.share.sublist(0, 97)));
      expect(first.share.sublist(97), isNot(second.share.sublist(97)));

      final a = SecP384r1MlKem1024.respond(first.share);
      final b = SecP384r1MlKem1024.respond(first.share);
      expect(a.share.sublist(0, 97), isNot(b.share.sublist(0, 97)));
      expect(a.share.sublist(97), isNot(b.share.sublist(97)));
      expect(
        a.sharedSecret.sublist(0, 48),
        isNot(b.sharedSecret.sublist(0, 48)),
      );
      expect(a.sharedSecret.sublist(48), isNot(b.sharedSecret.sublist(48)));
      expect(SecP384r1MlKem1024.finish(first, a.share), a.sharedSecret);
      expect(SecP384r1MlKem1024.finish(first, b.share), b.sharedSecret);
    });

    test('a client key of another exchange gives another secret', () {
      final first = SecP384r1MlKem1024.generateClientKey();
      final second = SecP384r1MlKem1024.generateClientKey();
      final response = SecP384r1MlKem1024.respond(first.share);
      final wrong = SecP384r1MlKem1024.finish(second, response.share);
      expect(wrong.sublist(0, 48), isNot(response.sharedSecret.sublist(0, 48)));
      expect(wrong.sublist(48), isNot(response.sharedSecret.sublist(48)));
    });
  });

  group('SecP384r1MlKem1024 layout', () {
    final (clientShare, decapsulationKey) =
        SecP384r1MlKem1024Internal.clientKey(clientScalar, d, z);
    final (serverShare, serverSecret) = SecP384r1MlKem1024Internal.respond(
      clientShare,
      serverScalar,
      m,
    );
    final kemKeyPair = MlKem.mlKem1024.keyPairFromSeed(
      Uint8List.fromList([...d, ...z]),
    );

    test('the client share is the ECDH share, then the encapsulation key', () {
      expect(clientShare, hasLength(1665));
      expect(clientShare[0], 4);
      expect(clientShare.sublist(0, 97), P384.publicKey(clientScalar));
      expect(clientShare.sublist(97), kemKeyPair.encapsulationKey);
      expect(decapsulationKey, kemKeyPair.decapsulationKey);
    });

    test('the server share is the ECDH share, then the ciphertext', () {
      final (_, ciphertext) = MlKemInternal.encapsulate(
        KemParameters.mlKem1024,
        kemKeyPair.encapsulationKey,
        m,
      );
      expect(serverShare, hasLength(1665));
      expect(serverShare[0], 4);
      expect(serverShare.sublist(0, 97), P384.publicKey(serverScalar));
      expect(serverShare.sublist(97), ciphertext);
    });

    test('the shared secret is the ECDH secret, then the ML-KEM secret', () {
      final (kemSecret, _) = MlKemInternal.encapsulate(
        KemParameters.mlKem1024,
        kemKeyPair.encapsulationKey,
        m,
      );
      final ecdhSecret = P384.sharedSecret(
        serverScalar,
        P384.publicKey(clientScalar),
      );
      expect(serverSecret, hasLength(80));
      expect(serverSecret.sublist(0, 48), ecdhSecret);
      expect(serverSecret.sublist(48), kemSecret);

      // The ECDH part is the x-coordinate of the shared point.
      final point = referenceMultiply(
        bytesToBig(clientScalar),
        referenceMultiply(bytesToBig(serverScalar), referenceG),
      )!;
      expect(serverSecret.sublist(0, 48), bigToBytes(point.x));

      // The client computes the same 80 bytes, and the ML-KEM part is
      // what the public API decapsulates.
      expect(
        SecP384r1MlKem1024Internal.finish(
          clientScalar,
          decapsulationKey,
          serverShare,
        ),
        serverSecret,
      );
      expect(
        MlKem.mlKem1024.decapsulate(
          kemKeyPair.decapsulationKey,
          serverShare.sublist(97),
        ),
        serverSecret.sublist(48),
      );
    });

    test('the same inputs give the same outputs', () {
      final (share, key) = SecP384r1MlKem1024Internal.clientKey(
        clientScalar,
        d,
        z,
      );
      expect(share, clientShare);
      expect(key, decapsulationKey);
      final (again, secret) = SecP384r1MlKem1024Internal.respond(
        clientShare,
        serverScalar,
        m,
      );
      expect(again, serverShare);
      expect(secret, serverSecret);
    });
  });

  group('SecP384r1MlKem1024.respond', () {
    final clientShare = SecP384r1MlKem1024.generateClientKey().share;

    test('rejects a client share of the wrong length', () {
      for (final share in [
        Uint8List(0),
        clientShare.sublist(0, 1664),
        Uint8List.fromList([...clientShare, 0]),
        // The share of SecP256r1MLKEM768 is 1249 bytes long.
        Uint8List(1249),
      ]) {
        expect(
          () => SecP384r1MlKem1024.respond(share),
          throwsA(isA<InvalidKeyException>()),
        );
      }
    });

    test('rejects an ECDH share that is not a point of the curve', () {
      for (final change in <void Function(Uint8List)>[
        (share) => share[0] = 2,
        (share) => share[0] = 0,
        (share) => share[1] ^= 1,
        (share) => share[96] ^= 0x80,
        (share) => share.fillRange(1, 97, 0),
        (share) => share.fillRange(1, 97, 0xff),
      ]) {
        final share = Uint8List.fromList(clientShare);
        change(share);
        expect(
          () => SecP384r1MlKem1024.respond(share),
          throwsA(isA<InvalidKeyException>()),
        );
      }
    });

    test('rejects an encapsulation key with a coefficient out of range', () {
      // The modulus check of FIPS 203, section 7.2: set the first
      // coefficient to 4095.
      final share = Uint8List.fromList(clientShare);
      share[97] = 0xff;
      share[98] |= 0x0f;
      expect(
        () => SecP384r1MlKem1024.respond(share),
        throwsA(
          isA<InvalidKeyException>().having(
            (e) => e.message,
            'message',
            contains('ML-KEM-1024'),
          ),
        ),
      );
    });
  });

  group('SecP384r1MlKem1024.finish', () {
    final clientKey = SecP384r1MlKem1024.generateClientKey();
    final response = SecP384r1MlKem1024.respond(clientKey.share);

    test('rejects a server share of the wrong length', () {
      for (final share in [
        Uint8List(0),
        response.share.sublist(0, 1664),
        Uint8List.fromList([...response.share, 0]),
        // The share of SecP256r1MLKEM768 is 1153 bytes long.
        Uint8List(1153),
      ]) {
        expect(
          () => SecP384r1MlKem1024.finish(clientKey, share),
          throwsA(isA<InvalidCiphertextException>()),
        );
      }
    });

    test('rejects an ECDH share that is not a point of the curve', () {
      for (final change in <void Function(Uint8List)>[
        (share) => share[0] = 3,
        (share) => share[50] ^= 1,
        (share) => share.fillRange(1, 97, 0),
      ]) {
        final share = Uint8List.fromList(response.share);
        change(share);
        expect(
          () => SecP384r1MlKem1024.finish(clientKey, share),
          throwsA(isA<InvalidKeyException>()),
        );
      }
    });

    test('a changed ciphertext changes the ML-KEM part only', () {
      for (final position in [97, 900, 1664]) {
        final share = Uint8List.fromList(response.share)..[position] ^= 1;
        final secret = SecP384r1MlKem1024.finish(clientKey, share);
        expect(secret, hasLength(80));
        expect(secret.sublist(0, 48), response.sharedSecret.sublist(0, 48));
        expect(secret.sublist(48), isNot(response.sharedSecret.sublist(48)));
      }
    });
  });
}
