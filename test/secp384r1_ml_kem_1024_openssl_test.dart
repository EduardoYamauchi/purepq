// Known answers for the hybrid SecP384r1MLKEM1024 from OpenSSL, an
// implementation written independently of this package. RFC 10024 has no
// test vectors.
//
// `tool/generate_hybrid_vectors.py` recorded the exchanges. Every shared
// secret in them was computed by OpenSSL, so a test passes only if this
// package derives the same 80 bytes from the same shares.

import 'package:purepq/src/hybrid/secp384r1_ml_kem_1024_internal.dart';
import 'package:test/test.dart';

import 'support/hex.dart';
import 'support/hybrid_openssl_vectors.dart';

void main() {
  group('SecP384r1MLKEM1024 against $hybridOpensslVersion', () {
    test('the vector file holds exchanges in both directions', () {
      expect(opensslAsServer, hasLength(3));
      expect(opensslAsClient, hasLength(3));
    });

    for (final (index, vector) in opensslAsServer.indexed) {
      test('client side, OpenSSL as server, exchange $index', () {
        final ecdhPrivateKey = hexDecode(vector.ecdhPrivateKey);
        final (share, decapsulationKey) = SecP384r1MlKem1024Internal.clientKey(
          ecdhPrivateKey,
          hexDecode(vector.d),
          hexDecode(vector.z),
        );
        // The share OpenSSL was given.
        expect(hexEncode(share), vector.clientShare);

        final sharedSecret = SecP384r1MlKem1024Internal.finish(
          ecdhPrivateKey,
          decapsulationKey,
          hexDecode(vector.serverShare),
        );
        expect(hexEncode(sharedSecret), vector.sharedSecret);
      });
    }

    for (final (index, vector) in opensslAsClient.indexed) {
      test('server side, OpenSSL as client, exchange $index', () {
        final (share, sharedSecret) = SecP384r1MlKem1024Internal.respond(
          hexDecode(vector.clientShare),
          hexDecode(vector.ecdhPrivateKey),
          hexDecode(vector.m),
        );
        // The share OpenSSL was given.
        expect(hexEncode(share), vector.serverShare);
        expect(hexEncode(sharedSecret), vector.sharedSecret);
      });
    }

    test('a changed server share gives another secret', () {
      final vector = opensslAsServer.first;
      final ecdhPrivateKey = hexDecode(vector.ecdhPrivateKey);
      final (_, decapsulationKey) = SecP384r1MlKem1024Internal.clientKey(
        ecdhPrivateKey,
        hexDecode(vector.d),
        hexDecode(vector.z),
      );
      final serverShare = hexDecode(vector.serverShare);
      serverShare[serverShare.length - 1] ^= 0x01;

      final sharedSecret = SecP384r1MlKem1024Internal.finish(
        ecdhPrivateKey,
        decapsulationKey,
        serverShare,
      );
      expect(hexEncode(sharedSecret), isNot(vector.sharedSecret));
      // The ECDH half is untouched, the ML-KEM half is the rejection value.
      expect(
        hexEncode(sharedSecret).substring(0, 96),
        vector.sharedSecret.substring(0, 96),
      );
    });
  });
}
