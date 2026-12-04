// Project Wycheproof vectors for ECDH on P-384, the traditional half of
// the hybrid key agreement.
//
// Like the other vector tests, this one runs on the Dart VM, compiled to
// JavaScript and compiled to WebAssembly.

import 'dart:typed_data';

import 'package:purepq/purepq.dart';
import 'package:purepq/src/p384/ecdh.dart';
import 'package:test/test.dart';

import '../support/hex.dart';
import '../support/vectors.dart';

/// The SubjectPublicKeyInfo header of an uncompressed P-384 point with the
/// curve given by name. The 97 bytes of the point follow it.
const _spkiHeader = '3076301006072a8648ce3d020106052b81040022036200';

/// A private key of the vectors as 48 bytes. The vectors write it as an
/// integer, sometimes with a leading zero byte and sometimes shorter.
Uint8List _privateKey(String hex) {
  var digits = hex;
  while (digits.length > 96 && digits.startsWith('00')) {
    digits = digits.substring(2);
  }
  return hexDecode(digits.padLeft(96, '0'));
}

String _reason(VectorCase testCase) =>
    'tcId ${testCase['tcId']} (${testCase['comment']})';

/// What the package answered for a private key and an encoded point: the
/// shared secret in hexadecimal, or `null` when it rejected the point.
///
/// The two files hold the same exchanges in two encodings, and a scalar
/// multiplication in pure Dart is slow, so each distinct input is computed
/// once.
final Map<String, String?> _answers = {};

String? _sharedSecret(Uint8List privateKey, Uint8List publicKey) => _answers
    .putIfAbsent('${hexEncode(privateKey)} ${hexEncode(publicKey)}', () {
      try {
        return hexEncode(P384.sharedSecret(privateKey, publicKey));
      } on InvalidKeyException {
        return null;
      }
    });

/// Runs one case whose public key is an encoded point and returns whether
/// the key was accepted.
bool _run(VectorCase testCase, Uint8List publicKey) {
  final reason = _reason(testCase);
  final privateKey = _privateKey(testCase['private']! as String);
  expect(P384.isValidPrivateKey(privateKey), isTrue, reason: reason);

  final shared = _sharedSecret(privateKey, publicKey);
  if (shared == null) {
    expect(testCase['result'], isNot('valid'), reason: reason);
    return false;
  }
  expect(testCase['result'], isNot('invalid'), reason: reason);
  expect(shared, testCase['shared'], reason: reason);
  return true;
}

void main() {
  final points = loadWycheproofGroups('ecdh_secp384r1_ecpoint_test.json');
  final keys = loadWycheproofGroups('ecdh_secp384r1_test.json');

  group(
    'Wycheproof ECDH P-384',
    () {
      test('the files are for this curve', () {
        for (final group in [...points!, ...keys!]) {
          expect(group['curve'], 'secp384r1');
        }
        expect(points.single['encoding'], 'ecpoint');
        expect(keys.single['encoding'], 'asn');
      });

      test('public keys as encoded points', () {
        var valid = 0;
        var invalid = 0;
        var compressed = 0;
        for (final testCase in casesOf(points!.single)) {
          final publicKey = hexDecode(testCase['public']! as String);
          final accepted = _run(testCase, publicKey);
          switch (testCase['result']) {
            case 'valid':
              expect(accepted, isTrue, reason: _reason(testCase));
              valid++;
            case 'invalid':
              invalid++;
            default:
              // The only acceptable case is a compressed point. TLS 1.3
              // uses the uncompressed form only, so it is rejected here.
              expect(
                testCase['flags'],
                contains('CompressedPoint'),
                reason: _reason(testCase),
              );
              expect(accepted, isFalse, reason: _reason(testCase));
              compressed++;
          }
        }
        expect(valid, 771);
        expect(invalid, 18);
        expect(compressed, 1);
      });

      test('public keys as SubjectPublicKeyInfo', () {
        // The package takes encoded points and has no ASN.1 reader. A case
        // is run when its key is the plain encoding of an uncompressed
        // point on the named curve, which every valid case uses. The other
        // encodings are counted and not run.
        var valid = 0;
        var rejected = 0;
        var acceptedOther = 0;
        var notRun = 0;
        for (final testCase in casesOf(keys!.single)) {
          final encoded = testCase['public']! as String;
          final isPlain =
              encoded.length == _spkiHeader.length + 2 * P384.publicKeyLength &&
              encoded.startsWith(_spkiHeader);
          if (!isPlain) {
            expect(
              testCase['result'],
              isNot('valid'),
              reason: _reason(testCase),
            );
            notRun++;
            continue;
          }
          final accepted = _run(
            testCase,
            hexDecode(encoded.substring(_spkiHeader.length)),
          );
          if (testCase['result'] == 'valid') {
            expect(accepted, isTrue, reason: _reason(testCase));
            valid++;
          } else if (accepted) {
            acceptedOther++;
          } else {
            rejected++;
          }
        }
        expect(valid, 771);
        expect(rejected, 19);
        expect(acceptedOther, 0);
        expect(notRun, 257);
      });
    },
    // 790 scalar multiplications are slow when compiled to JavaScript.
    timeout: const Timeout.factor(4),
    skip: points == null || keys == null ? missingWycheproofVectors : null,
  );
}
