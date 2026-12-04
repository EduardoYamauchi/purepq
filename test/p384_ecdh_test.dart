// ECDH on P-384: key validation, key generation and the shared secret.

import 'dart:typed_data';

import 'package:purepq/purepq.dart';
import 'package:purepq/src/p384/ecdh.dart';
import 'package:test/test.dart';

import 'support/hex.dart';
import 'support/p384_reference.dart';

void main() {
  final generator = referenceEncode(referenceG);

  group('P-384 ECDH sizes', () {
    test('match RFC 9846', () {
      // Section 4.3.8.2: the byte 4 and two coordinates of 48 octets.
      expect(P384.publicKeyLength, 97);
      // Section 7.4.2: the x-coordinate, with its leading zeros.
      expect(P384.sharedSecretLength, 48);
      expect(P384.privateKeyLength, 48);
    });
  });

  group('P384.isValidPrivateKey', () {
    test('accepts the interval [1, n - 1]', () {
      expect(P384.isValidPrivateKey(bigToBytes(BigInt.one)), isTrue);
      expect(P384.isValidPrivateKey(bigToBytes(BigInt.two)), isTrue);
      expect(
        P384.isValidPrivateKey(bigToBytes(referenceN - BigInt.one)),
        isTrue,
      );
      expect(
        P384.isValidPrivateKey(bigToBytes(referenceN - BigInt.two)),
        isTrue,
      );
      expect(P384.isValidPrivateKey(bigToBytes(BigInt.one << 383)), isTrue);
    });

    test('rejects zero, n and everything above', () {
      expect(P384.isValidPrivateKey(Uint8List(48)), isFalse);
      expect(P384.isValidPrivateKey(bigToBytes(referenceN)), isFalse);
      expect(
        P384.isValidPrivateKey(bigToBytes(referenceN + BigInt.one)),
        isFalse,
      );
      expect(
        P384.isValidPrivateKey(Uint8List(48)..fillRange(0, 48, 0xff)),
        isFalse,
      );
      // Differs from n in one byte, at each position.
      final order = bigToBytes(referenceN);
      for (var i = 0; i < 48; i++) {
        if (order[i] == 0xff) continue;
        final above = Uint8List.fromList(order)..[i] += 1;
        expect(P384.isValidPrivateKey(above), isFalse, reason: 'byte $i');
      }
      for (var i = 0; i < 48; i++) {
        final below = Uint8List.fromList(order)..[i] -= 1;
        expect(P384.isValidPrivateKey(below), isTrue, reason: 'byte $i');
      }
    });

    test('rejects other lengths', () {
      expect(P384.isValidPrivateKey(Uint8List(0)), isFalse);
      expect(P384.isValidPrivateKey(Uint8List(47)..[46] = 1), isFalse);
      expect(P384.isValidPrivateKey(Uint8List(49)..[48] = 1), isFalse);
    });
  });

  group('P384.isValidPublicKey', () {
    test('accepts points of the curve', () {
      expect(P384.isValidPublicKey(generator), isTrue);
      expect(
        P384.isValidPublicKey(referenceEncode(referenceNegate(referenceG))),
        isTrue,
      );
    });

    test('rejects other lengths', () {
      expect(P384.isValidPublicKey(Uint8List(0)), isFalse);
      expect(P384.isValidPublicKey(generator.sublist(0, 96)), isFalse);
      expect(
        P384.isValidPublicKey(Uint8List.fromList([...generator, 0])),
        isFalse,
      );
      // A compressed point is 49 bytes long.
      expect(
        P384.isValidPublicKey(
          Uint8List.fromList([2, ...generator.sublist(1, 49)]),
        ),
        isFalse,
      );
    });

    test('rejects every first byte other than 4', () {
      for (var first = 0; first < 256; first++) {
        final key = Uint8List.fromList(generator)..[0] = first;
        expect(P384.isValidPublicKey(key), first == 4, reason: '$first');
      }
    });

    test('rejects coordinates that are not below p', () {
      // The point (0, y) is on the curve. Writing its x as p must not be
      // read as x = 0. p is 3 mod 4, so the square root of b is a power.
      expect(referenceP % BigInt.from(4), BigInt.from(3));
      final y = referenceB.modPow((referenceP + BigInt.one) >> 2, referenceP);
      final onCurve = (x: BigInt.zero, y: y);
      expect(referenceIsOnCurve(onCurve), isTrue);
      expect(P384.isValidPublicKey(referenceEncode(onCurve)), isTrue);
      expect(
        P384.isValidPublicKey(
          Uint8List.fromList([4, ...bigToBytes(referenceP), ...bigToBytes(y)]),
        ),
        isFalse,
      );

      // Coordinates of p and of 2^384 - 1 next to a valid one.
      final small = referenceMultiply(BigInt.from(7), referenceG)!;
      expect(
        P384.isValidPublicKey(
          Uint8List.fromList([
            4,
            ...bigToBytes(small.x),
            ...bigToBytes(referenceP),
          ]),
        ),
        isFalse,
      );
      expect(
        P384.isValidPublicKey(
          Uint8List.fromList([
            4,
            ...Uint8List(48)..fillRange(0, 48, 0xff),
            ...bigToBytes(small.y),
          ]),
        ),
        isFalse,
      );
    });

    test('rejects points that are not on the curve', () {
      expect(P384.isValidPublicKey(Uint8List(97)..[0] = 4), isFalse);
      for (final position in [1, 20, 48, 49, 70, 96]) {
        final key = Uint8List.fromList(generator)..[position] ^= 1;
        expect(P384.isValidPublicKey(key), isFalse, reason: '$position');
      }
    });
  });

  group('P384.generatePrivateKey', () {
    test('returns valid keys that differ', () {
      final first = P384.generatePrivateKey();
      final second = P384.generatePrivateKey();
      expect(first, hasLength(48));
      expect(P384.isValidPrivateKey(first), isTrue);
      expect(P384.isValidPrivateKey(second), isTrue);
      expect(first, isNot(second));
    });

    test('tries again until a candidate is in range', () {
      final valid = bigToBytes(referenceN - BigInt.one);
      final candidates = [
        Uint8List(48)..fillRange(0, 48, 0xff),
        Uint8List(48),
        bigToBytes(referenceN),
        valid,
        bigToBytes(BigInt.one),
      ];
      var calls = 0;
      final key = P384.generatePrivateKey((length) {
        expect(length, 48);
        return candidates[calls++];
      });
      expect(key, valid);
      expect(calls, 4);
    });
  });

  group('P384.publicKey', () {
    test('of 1 is the base point', () {
      expect(P384.publicKey(bigToBytes(BigInt.one)), generator);
    });

    test('agrees with the reference', () {
      for (final scalar in [
        BigInt.two,
        BigInt.from(0x10001),
        referenceN - BigInt.one,
        BigInt.one << 383,
      ]) {
        final key = P384.publicKey(bigToBytes(scalar));
        expect(key, referenceEncode(referenceMultiply(scalar, referenceG)!));
        expect(P384.isValidPublicKey(key), isTrue);
      }
    });
  });

  group('P384.sharedSecret', () {
    test('is the same on both sides', () {
      for (var i = 0; i < 3; i++) {
        final a = P384.generatePrivateKey();
        final b = P384.generatePrivateKey();
        final secret = P384.sharedSecret(a, P384.publicKey(b));
        expect(secret, hasLength(48));
        expect(P384.sharedSecret(b, P384.publicKey(a)), secret);
        final expected = referenceMultiply(
          bytesToBig(a),
          referenceMultiply(bytesToBig(b), referenceG),
        )!;
        expect(secret, bigToBytes(expected.x));
      }
    });

    test('RFC 5903, section 8.2', () {
      final i = hexDecode(
        '099f3c7034d4a2c699884d73a375a67f7624ef7c6b3c0f16'
        '0647b67414dce655e35b538041e649ee3faef896783ab194',
      );
      final r = hexDecode(
        '41cb0779b4bdb85d47846725fbec3c9430fab46cc8dc5060'
        '855cc9bda0aa2942e0308312916b8ed2960e4bd55a7448fc',
      );
      const shared =
          '11187331c279962d93d604243fd592cb9d0a926f422e4718'
          '7521287e7156c5c4d603135569b9e9d09cf5d4a270f59746';
      expect(hexEncode(P384.sharedSecret(i, P384.publicKey(r))), shared);
      expect(hexEncode(P384.sharedSecret(r, P384.publicKey(i))), shared);
    });

    test('rejects an invalid public key', () {
      final key = P384.generatePrivateKey();
      for (final peer in [
        Uint8List(0),
        Uint8List(97)..[0] = 4,
        Uint8List.fromList(generator)..[0] = 2,
        Uint8List.fromList(generator)..[96] ^= 1,
        generator.sublist(0, 96),
      ]) {
        expect(
          () => P384.sharedSecret(key, peer),
          throwsA(isA<InvalidKeyException>()),
        );
      }
    });

    test('reports a product at infinity', () {
      // Only a scalar outside [1, n - 1] gets here, which the callers
      // rule out before they call.
      for (final scalar in [BigInt.zero, referenceN]) {
        expect(
          () => P384.sharedSecret(bigToBytes(scalar), generator),
          throwsA(
            isA<InvalidKeyException>().having(
              (e) => e.message,
              'message',
              contains('infinity'),
            ),
          ),
        );
      }
    });
  });
}
