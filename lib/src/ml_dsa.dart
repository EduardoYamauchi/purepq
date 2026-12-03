import 'dart:typed_data';

import 'errors.dart';
import 'internal/bytes.dart';
import 'mldsa/codec.dart';
import 'mldsa/ml_dsa_internal.dart';
import 'mldsa/params.dart';

/// ML-DSA, the module-lattice digital signature algorithm of FIPS 204.
///
/// A signature shows that the holder of a private key approved a message
/// and that the message has not changed since. ML-DSA is the NIST standard
/// that replaces RSA and ECDSA signatures, and it is designed to resist
/// attacks by quantum computers.
///
/// Pick one of the three parameter sets of the standard: [mlDsa44],
/// [mlDsa65] or [mlDsa87]. The signer and the verifier must use the same
/// one.
///
/// ```dart
/// const dsa = MlDsa.mlDsa65;
///
/// final keyPair = dsa.generateKeyPair();
///
/// final signature = dsa.sign(keyPair.privateKey, message);
///
/// final isValid = dsa.verify(keyPair.publicKey, message, signature);
/// ```
///
/// This is the pure variant of ML-DSA, which signs the message itself. The
/// pre-hash variant HashML-DSA is not provided.
final class MlDsa {
  const MlDsa._(this._parameters);

  /// ML-DSA-44, which FIPS 204 places in security category 2.
  static const MlDsa mlDsa44 = MlDsa._(DsaParameters.mlDsa44);

  /// ML-DSA-65, which FIPS 204 places in security category 3.
  static const MlDsa mlDsa65 = MlDsa._(DsaParameters.mlDsa65);

  /// ML-DSA-87, which FIPS 204 places in security category 5.
  static const MlDsa mlDsa87 = MlDsa._(DsaParameters.mlDsa87);

  /// The three parameter sets, smallest first.
  static const List<MlDsa> values = [mlDsa44, mlDsa65, mlDsa87];

  /// Length in bytes of a key generation seed.
  static const int seedLength = dsaSeedLength;

  /// Maximum length in bytes of the optional context string.
  static const int maxContextLength = 255;

  final DsaParameters _parameters;

  /// The name FIPS 204 gives to this parameter set, such as `ML-DSA-65`.
  String get name => _parameters.name;

  /// Length in bytes of a public key: 1312, 1952 or 2592.
  int get publicKeyLength => _parameters.publicKeyLength;

  /// Length in bytes of a private key: 2560, 4032 or 4896.
  int get privateKeyLength => _parameters.privateKeyLength;

  /// Length in bytes of a signature: 2420, 3309 or 4627.
  int get signatureLength => _parameters.signatureLength;

  /// Generates a fresh key pair from the random number generator of the
  /// platform, `Random.secure()` (FIPS 204, algorithm 1).
  MlDsaKeyPair generateKeyPair() =>
      keyPairFromSeed(secureRandomBytes(seedLength));

  /// Rebuilds the key pair that a 32-byte [seed] determines.
  ///
  /// Storing the seed instead of the private key is a compact way to keep a
  /// signing key. The seed is as sensitive as the private key itself and
  /// must come from a cryptographic random number generator.
  ///
  /// The same seed gives a different key pair for each parameter set.
  ///
  /// Throws [ArgumentError] if the seed is not exactly 32 bytes long.
  MlDsaKeyPair keyPairFromSeed(Uint8List seed) {
    if (seed.length != seedLength) {
      throw ArgumentError.value(
        seed.length,
        'seed.length',
        'The seed must be exactly $seedLength bytes long',
      );
    }
    final (publicKey, privateKey) = MlDsaInternal.generateKeyPair(
      _parameters,
      seed,
    );
    return MlDsaKeyPair._(
      this,
      publicKey,
      privateKey,
      Uint8List.fromList(seed),
    );
  }

  /// Rebuilds a key pair from a [privateKey] alone.
  ///
  /// The public key is recomputed from the secret vectors inside the private
  /// key. Use this for keys that were stored or received in expanded form.
  /// The result has no [MlDsaKeyPair.seed].
  ///
  /// The key is checked before it is accepted: the length, the range of the
  /// secret vectors, and that the other fields of the key agree with the
  /// public key those vectors determine. FIPS 204 does not define these
  /// checks. They are a precaution of this package.
  ///
  /// Throws [InvalidKeyException] if any check fails.
  MlDsaKeyPair keyPairFromPrivateKey(Uint8List privateKey) {
    final copy = Uint8List.fromList(privateKey);
    final key = _decodePrivateKey(copy);
    final publicKey = MlDsaInternal.publicKeyOf(_parameters, key);
    if (publicKey == null) {
      throw InvalidKeyException(
        'The parts of the $name private key do not belong together.',
      );
    }
    return MlDsaKeyPair._(this, publicKey, copy, null);
  }

  /// Signs [message] with [privateKey] and returns the signature
  /// (FIPS 204, algorithm 2).
  ///
  /// The optional [context] is a domain separation label of at most 255
  /// bytes. A signature only verifies under the same context, which stops a
  /// signature made for one purpose from being accepted for another. Both
  /// sides must agree on it in advance. No context is the same as an empty
  /// one.
  ///
  /// By default signing is hedged: it mixes 32 fresh random bytes into every
  /// signature, so signing the same message twice gives different signatures
  /// that both verify. FIPS 204 makes this the default because the
  /// randomness helps against fault and side-channel attacks. Set
  /// [deterministic] to `true` only if you need the same input to always
  /// produce the same signature.
  ///
  /// Throws [InvalidKeyException] if the private key has the wrong length or
  /// holds a secret coefficient outside its range.
  ///
  /// Throws [ArgumentError] if the context is longer than 255 bytes.
  Uint8List sign(
    Uint8List privateKey,
    Uint8List message, {
    Uint8List? context,
    bool deterministic = false,
  }) {
    final contextLength = context?.length ?? 0;
    if (contextLength > maxContextLength) {
      throw ArgumentError.value(
        contextLength,
        'context.length',
        'The context must be at most $maxContextLength bytes long',
      );
    }
    final key = _decodePrivateKey(privateKey);
    final mu = MlDsaInternal.messageRepresentative(key.publicKeyHash, [
      _messagePrefix(context),
      message,
    ]);
    final randomizer = deterministic
        ? Uint8List(dsaSeedLength)
        : secureRandomBytes(dsaSeedLength);
    return MlDsaInternal.sign(_parameters, key, mu, randomizer);
  }

  /// Returns whether [signature] is a valid signature of [message] under
  /// [publicKey] (FIPS 204, algorithm 3).
  ///
  /// Pass the same [context] that was used for signing, if any.
  ///
  /// This method never throws on its inputs. A public key or a signature of
  /// the wrong length, a signature with a malformed hint and a context longer
  /// than 255 bytes are all reported as `false`.
  bool verify(
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) {
    if ((context?.length ?? 0) > maxContextLength) return false;
    if (publicKey.length != publicKeyLength) return false;
    if (signature.length != signatureLength) return false;
    final mu = MlDsaInternal.messageRepresentative(
      MlDsaInternal.publicKeyHash(publicKey),
      [_messagePrefix(context), message],
    );
    return MlDsaInternal.verify(_parameters, publicKey, mu, signature);
  }

  @override
  String toString() => name;

  DsaPrivateKey _decodePrivateKey(Uint8List privateKey) {
    if (privateKey.length != privateKeyLength) {
      throw InvalidKeyException(
        'A $name private key is $privateKeyLength bytes long, '
        'got ${privateKey.length} bytes.',
      );
    }
    final key = DsaPrivateKey.tryDecode(_parameters, privateKey);
    if (key == null) {
      throw InvalidKeyException('Malformed $name private key.');
    }
    return key;
  }

  /// Builds the header that pure ML-DSA puts in front of the message: a zero
  /// byte, the context length and the context itself (FIPS 204, algorithm 2,
  /// line 10).
  static Uint8List _messagePrefix(Uint8List? context) {
    final contextLength = context?.length ?? 0;
    final prefix = Uint8List(2 + contextLength)..[1] = contextLength;
    if (context != null) prefix.setAll(2, context);
    return prefix;
  }
}

/// An ML-DSA key pair.
final class MlDsaKeyPair {
  MlDsaKeyPair._(this.parameterSet, this.publicKey, this.privateKey, this.seed);

  /// The parameter set the pair belongs to.
  final MlDsa parameterSet;

  /// The verification key. It can be published.
  final Uint8List publicKey;

  /// The signing key. Keep it secret.
  final Uint8List privateKey;

  /// The 32-byte seed the pair was derived from, or `null` when the pair was
  /// rebuilt from a private key alone.
  ///
  /// The seed is the most compact form of the private key. Keep it secret.
  final Uint8List? seed;
}
