import 'dart:convert';
import 'dart:typed_data';

import 'package:purepq/src/internal/sha256.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

/// Digests of the bytes 0, 1, 2, ... of each length, from Python's
/// `hashlib.sha256`. The lengths sit around the block and padding limits.
const _byLength = {
  55: '463eb28e72f82e0a96c0a4cc53690c571281131f672aa229e0d45ae59b598b59',
  56: 'da2ae4d6b36748f2a318f23e7ab1dfdf45acdc9d049bd80e59de82a60895f562',
  63: '29af2686fd53374a36b0846694cc342177e428d1647515f078784d69cdb9e488',
  64: 'fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108',
  65: '4bfd2c8b6f1eec7a2afeb48b934ee4b2694182027e6d0fc075074f2fabb31781',
  119: 'da18797ed7c3a777f0847f429724a2d8cd5138e6ed2895c3fa1a6d39d18f7ec6',
  120: 'f52b23db1fbb6ded89ef42a23ce0c8922c45f25c50b568a93bf1c075420bbb7c',
  1000: 'a8af099bf2e878609558dbf69d8f88f4a31040a8cf84b549a0cfa912f12ffc3f',
};

void main() {
  test('matches the FIPS 180-4 example for "abc"', () {
    expect(
      hexEncode(sha256(ascii.encode('abc'))),
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });

  test('matches the digest of the empty message', () {
    expect(
      hexEncode(sha256(const [])),
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(sha256Length, 32);
  });

  test('matches the FIPS 180-4 example of two blocks', () {
    expect(
      hexEncode(
        sha256(
          ascii.encode(
            'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
          ),
        ),
      ),
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    );
  });

  test('matches the FIPS 180-4 example of one million letters', () {
    final message = Uint8List(1000000)..fillRange(0, 1000000, 0x61);
    expect(
      hexEncode(sha256(message)),
      'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0',
    );
  });

  for (final MapEntry(key: length, value: digest) in _byLength.entries) {
    test('matches hashlib for $length bytes', () {
      final message = Uint8List.fromList([
        for (var i = 0; i < length; i++) i & 0xff,
      ]);
      expect(hexEncode(sha256(message)), digest);
    });
  }
}
