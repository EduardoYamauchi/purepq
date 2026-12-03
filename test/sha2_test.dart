import 'dart:convert';
import 'dart:typed_data';

import 'package:purepq/src/internal/sha2.dart';
import 'package:test/test.dart';

import 'support/hex.dart';
import 'support/reference_vectors.dart';

void main() {
  group('Sha384', () {
    test('matches the FIPS 180-4 example for "abc"', () {
      expect(
        hexEncode(Sha384.hash(ascii.encode('abc'))),
        'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed'
        '8086072ba1e7cc2358baeca134c825a7',
      );
    });

    test('matches the digest of the empty message', () {
      expect(
        hexEncode(Sha384.hash(const [])),
        '38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da'
        '274edebfe76f65fbd51ad2f14898b95b',
      );
    });

    test('matches an independent implementation across block boundaries', () {
      for (final MapEntry(key: length, value: expected)
          in sha384Vectors.entries) {
        expect(
          hexEncode(Sha384.hash(pattern(length, 7))),
          expected,
          reason: 'input length $length',
        );
      }
    });

    test('returns a 48-byte digest that owns its buffer', () {
      final digest = Sha384.hash(const [1, 2, 3]);
      expect(digest, hasLength(Sha384.length));
      expect(digest.buffer.lengthInBytes, Sha384.length);
    });
  });

  group('Sha512', () {
    test('matches the FIPS 180-4 example for "abc"', () {
      expect(
        hexEncode(Sha512.hash(ascii.encode('abc'))),
        'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a'
        '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
      );
    });

    test('matches the FIPS 180-4 two-block example', () {
      final message = ascii.encode(
        'abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn'
        'hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu',
      );
      expect(
        hexEncode(Sha512.hash(message)),
        '8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018'
        '501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909',
      );
    });

    test('matches an independent implementation across block boundaries', () {
      for (final MapEntry(key: length, value: expected)
          in sha512Vectors.entries) {
        expect(
          hexEncode(Sha512.hash(pattern(length, 7))),
          expected,
          reason: 'input length $length',
        );
      }
    });

    test('hashes one million repetitions of "a"', () {
      final hasher = Sha512();
      final chunk = Uint8List(1000)..fillRange(0, 1000, 0x61);
      for (var i = 0; i < 1000; i++) {
        hasher.update(chunk);
      }
      expect(
        hexEncode(hasher.digest()),
        'e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb'
        'de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b',
      );
    });
  });

  group('incremental hashing', () {
    test('gives the same digest for any split of the input', () {
      final message = pattern(1000, 7);
      for (final split in [0, 1, 127, 128, 129, 500, 999, 1000]) {
        final hasher = Sha512()
          ..update(Uint8List.sublistView(message, 0, split))
          ..update(Uint8List.sublistView(message, split));
        expect(hasher.digest(), Sha512.hash(message), reason: 'split $split');
      }
    });

    test('exposes the digest length', () {
      expect(Sha384().digestLength, 48);
      expect(Sha512().digestLength, 64);
    });

    test('rejects use after digest()', () {
      final hasher = Sha384()..update(const [1]);
      hasher.digest();
      expect(() => hasher.update(const [2]), throwsStateError);
      expect(hasher.digest, throwsStateError);
    });
  });
}
