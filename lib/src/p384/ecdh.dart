import 'dart:typed_data';

import '../errors.dart';
import '../internal/bytes.dart';
import 'curve.dart';
import 'field.dart';

/// Elliptic curve Diffie-Hellman on curve P-384, also called secp384r1.
///
/// This is internal. The package offers it only as the traditional half of
/// a hybrid key agreement.
///
/// Key generation and the shared secret follow the sections of NIST
/// SP 800-56A revision 3 that RFC 9846 names for these curves in its
/// section 7.4.2: key pairs by testing candidates (section 5.6.1.2.2) and
/// the cofactor Diffie-Hellman primitive (section 5.7.1.2). The cofactor of
/// P-384 is 1. Public keys get the validation RFC 9846 requires in its
/// section 4.3.8.2.
abstract final class P384 {
  /// Length in bytes of a private key, a big-endian integer.
  static const int privateKeyLength = p384ScalarLength;

  /// Length in bytes of a public key: the byte 4 followed by the two
  /// coordinates, 48 bytes each (RFC 9846, section 4.3.8.2).
  static const int publicKeyLength = 1 + 2 * p384FieldLength;

  /// Length in bytes of a shared secret, the x-coordinate of the shared
  /// point with its leading zeros (RFC 9846, section 7.4.2).
  static const int sharedSecretLength = p384FieldLength;

  static const int _uncompressed = 4;

  /// Whether [privateKey] is 48 bytes long and encodes an integer in the
  /// interval `[1, n - 1]`.
  ///
  /// The comparison with n does not stop at the first difference.
  static bool isValidPrivateKey(Uint8List privateKey) {
    if (privateKey.length != privateKeyLength) return false;
    final order = p384Order;
    var borrow = 0;
    var bits = 0;
    for (var i = privateKeyLength - 1; i >= 0; i--) {
      // The offset of 256 keeps the value positive.
      borrow = 1 - ((privateKey[i] + 256 - order[i] - borrow) >> 8);
      bits |= privateKey[i];
    }
    // The subtraction of n borrows exactly when the key is below n.
    return (borrow & ((bits + 0xff) >> 8)) == 1;
  }

  /// Whether [publicKey] is the uncompressed encoding of a point of the
  /// curve.
  ///
  /// These are the three steps of RFC 9846, section 4.3.8.2. The encoding
  /// cannot express the point at infinity, both coordinates must be below
  /// p, and they must satisfy the curve equation. The RFC states that
  /// membership in the subgroup does not need to be verified for this
  /// curve.
  static bool isValidPublicKey(Uint8List publicKey) {
    if (publicKey.length != publicKeyLength) return false;
    if (publicKey[0] != _uncompressed) return false;
    final x = p384FromBytes(publicKey, 1);
    final y = p384FromBytes(publicKey, 1 + p384FieldLength);
    if (!p384IsBelowModulus(x) || !p384IsBelowModulus(y)) return false;
    return p384IsOnCurve(x, y);
  }

  /// Draws a private key uniformly from `[1, n - 1]`.
  ///
  /// It takes 48 bytes from [randomBytes] and tries again until they encode
  /// an integer in that interval, which is equivalent to key pair
  /// generation by testing candidates. A candidate is rejected with a
  /// probability below 2^-190. [randomBytes] exists for the tests.
  static Uint8List generatePrivateKey([
    Uint8List Function(int length) randomBytes = secureRandomBytes,
  ]) {
    while (true) {
      final candidate = randomBytes(privateKeyLength);
      if (isValidPrivateKey(candidate)) return candidate;
    }
  }

  /// The public key of [privateKey], which the caller must have checked
  /// with [isValidPrivateKey].
  static Uint8List publicKey(Uint8List privateKey) =>
      _encode(p384ScalarMultiply(privateKey, p384Generator));

  /// The shared secret of [privateKey] and [peerPublicKey]: the
  /// x-coordinate of their product as 48 bytes.
  ///
  /// The caller must have checked [privateKey] with [isValidPrivateKey].
  ///
  /// Throws [InvalidKeyException] if [peerPublicKey] fails
  /// [isValidPublicKey], or if the product is the point at infinity. The
  /// second cannot happen with a valid private key, because the group has
  /// prime order.
  static Uint8List sharedSecret(Uint8List privateKey, Uint8List peerPublicKey) {
    if (!isValidPublicKey(peerPublicKey)) {
      throw const InvalidKeyException('Not a valid P-384 public key.');
    }
    final peer = P384Point.fromAffine(
      p384FromBytes(peerPublicKey, 1),
      p384FromBytes(peerPublicKey, 1 + p384FieldLength),
    );
    final product = p384ScalarMultiply(privateKey, peer);
    if (product.isInfinity == 1) {
      throw const InvalidKeyException(
        'The P-384 shared point is the point at infinity.',
      );
    }
    return Uint8List.sublistView(_encode(product), 1, 1 + p384FieldLength);
  }

  static Uint8List _encode(P384Point point) {
    final encoded = Uint8List(publicKeyLength)..[0] = _uncompressed;
    point.writeAffine(encoded, 1);
    return encoded;
  }
}
