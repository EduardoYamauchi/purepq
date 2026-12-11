import 'dart:typed_data';

import 'errors.dart';
import 'internal/bytes.dart';
import 'internal/keccak.dart' as keccak;
import 'internal/key_codec.dart';
import 'internal/pem.dart';
import 'internal/sha2.dart';
import 'internal/sha256.dart' as sha256_family;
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
/// [sign] and [verify] are pure ML-DSA, which signs the message itself.
/// [signPreHashed] and [verifyPreHashed] are HashML-DSA, which signs a
/// digest of the message. [computeMu], [signMu] and [verifyMu] split pure
/// ML-DSA in two, so that the message can be hashed in one place and signed
/// in another, for example in a hardware module.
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

  /// The length of the message representative mu in bytes.
  static const int muLength = 64;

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
    _checkContext(context);
    final key = _decodePrivateKey(privateKey);
    final mu = MlDsaInternal.messageRepresentative(key.publicKeyHash, [
      _messagePrefix(context),
      message,
    ]);
    return MlDsaInternal.sign(_parameters, key, mu, _randomizer(deterministic));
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

  /// Signs the [digest] of a message with [privateKey] (HashML-DSA,
  /// FIPS 204, algorithm 4).
  ///
  /// HashML-DSA signs a digest that [preHash] computed, instead of the
  /// message itself. Use it when the message is too large to pass in one
  /// piece or is hashed elsewhere, and when the verifier expects HashML-DSA.
  /// Compute the digest with [MlDsaPreHash.digest] or with any other
  /// implementation of the same function. The identifier of [preHash] is
  /// part of what is signed, so a signature only verifies with the same
  /// function. A HashML-DSA signature is not a valid pure ML-DSA signature,
  /// and the reverse.
  ///
  /// FIPS 204 asks for a function at least as strong as the parameter set,
  /// for example SHA-512 or SHAKE256 for ML-DSA-87. This method does not
  /// enforce it.
  ///
  /// [context] and [deterministic] work as in [sign].
  ///
  /// Throws [InvalidKeyException] if the private key has the wrong length or
  /// holds a secret coefficient outside its range.
  ///
  /// Throws [ArgumentError] if the digest does not have the length of
  /// [preHash] or the context is longer than 255 bytes.
  Uint8List signPreHashed(
    Uint8List privateKey,
    Uint8List digest,
    MlDsaPreHash preHash, {
    Uint8List? context,
    bool deterministic = false,
  }) {
    if (digest.length != preHash.digestLength) {
      throw ArgumentError.value(
        digest.length,
        'digest.length',
        'A ${preHash.algorithmName} digest is ${preHash.digestLength} bytes '
            'long',
      );
    }
    _checkContext(context);
    final key = _decodePrivateKey(privateKey);
    final mu = MlDsaInternal.messageRepresentative(key.publicKeyHash, [
      _preHashPrefix(context, preHash),
      digest,
    ]);
    return MlDsaInternal.sign(_parameters, key, mu, _randomizer(deterministic));
  }

  /// Returns whether [signature] is a valid HashML-DSA signature of the
  /// message whose [digest] [preHash] computed (FIPS 204, algorithm 5).
  ///
  /// Pass the same [context] that was used for signing, if any.
  ///
  /// This method never throws on its inputs. A digest, a public key or a
  /// signature of the wrong length, a signature with a malformed hint and a
  /// context longer than 255 bytes are all reported as `false`.
  bool verifyPreHashed(
    Uint8List publicKey,
    Uint8List digest,
    MlDsaPreHash preHash,
    Uint8List signature, {
    Uint8List? context,
  }) {
    if ((context?.length ?? 0) > maxContextLength) return false;
    if (digest.length != preHash.digestLength) return false;
    if (publicKey.length != publicKeyLength) return false;
    if (signature.length != signatureLength) return false;
    final mu = MlDsaInternal.messageRepresentative(
      MlDsaInternal.publicKeyHash(publicKey),
      [_preHashPrefix(context, preHash), digest],
    );
    return MlDsaInternal.verify(_parameters, publicKey, mu, signature);
  }

  /// Computes the 64-byte message representative mu of pure ML-DSA for
  /// [message] under [publicKey] (FIPS 204, algorithm 7, line 6).
  ///
  /// mu is what [sign] and [verify] actually sign and check. Computing it
  /// apart lets the message be hashed where it is, and only the 64 bytes
  /// travel to the holder of the private key, which signs them with
  /// [signMu]. The result of [signMu] is an ordinary signature that
  /// [verify] accepts. mu is public: it reveals nothing about the private
  /// key.
  ///
  /// Pass the [context] the signature is for, if any.
  ///
  /// Throws [InvalidKeyException] if the public key does not have the
  /// length of this parameter set.
  ///
  /// Throws [ArgumentError] if the context is longer than 255 bytes.
  Uint8List computeMu(
    Uint8List publicKey,
    Uint8List message, {
    Uint8List? context,
  }) {
    _checkContext(context);
    return MlDsaInternal.messageRepresentative(
      MlDsaInternal.publicKeyHash(_checkedPublicKey(publicKey)),
      [_messagePrefix(context), message],
    );
  }

  /// Signs a message representative [mu] with [privateKey], the second
  /// half of [sign] (FIPS 204, algorithm 7 from line 7 on).
  ///
  /// [mu] comes from [computeMu] with the public key of the same pair. A mu
  /// computed with another public key gives a signature that does not
  /// verify. [deterministic] works as in [sign].
  ///
  /// Throws [InvalidKeyException] if the private key has the wrong length or
  /// holds a secret coefficient outside its range.
  ///
  /// Throws [ArgumentError] if mu is not 64 bytes long.
  Uint8List signMu(
    Uint8List privateKey,
    Uint8List mu, {
    bool deterministic = false,
  }) {
    if (mu.length != muLength) {
      throw ArgumentError.value(
        mu.length,
        'mu.length',
        'mu must be exactly $muLength bytes long',
      );
    }
    final key = _decodePrivateKey(privateKey);
    return MlDsaInternal.sign(_parameters, key, mu, _randomizer(deterministic));
  }

  /// Returns whether [signature] is valid for the message representative
  /// [mu] under [publicKey] (FIPS 204, algorithm 8 from line 7 on).
  ///
  /// The result is the same as that of [verify] with the message and the
  /// context [mu] was computed from.
  ///
  /// This method never throws on its inputs. A mu, a public key or a
  /// signature of the wrong length and a signature with a malformed hint are
  /// all reported as `false`.
  bool verifyMu(Uint8List publicKey, Uint8List mu, Uint8List signature) {
    if (mu.length != muLength) return false;
    if (publicKey.length != publicKeyLength) return false;
    if (signature.length != signatureLength) return false;
    return MlDsaInternal.verify(_parameters, publicKey, mu, signature);
  }

  /// Encodes [publicKey] as a public key file in DER: a
  /// SubjectPublicKeyInfo of RFC 5280 with the identifier of this parameter
  /// set, as RFC 9881 specifies.
  ///
  /// Throws [InvalidKeyException] if the key does not have the length of
  /// this parameter set.
  Uint8List publicKeyToDer(Uint8List publicKey) =>
      _codec.encodePublicKey(_checkedPublicKey(publicKey));

  /// Encodes [publicKey] as a public key file in PEM, with the label
  /// `PUBLIC KEY`.
  ///
  /// Throws [InvalidKeyException] if the key does not have the length of
  /// this parameter set.
  String publicKeyToPem(Uint8List publicKey) =>
      pemEncode(publicKeyLabel, publicKeyToDer(publicKey));

  /// Reads the public key from a public key file in DER.
  ///
  /// The file must name this parameter set.
  ///
  /// Throws [InvalidKeyException] if the file is malformed, names another
  /// algorithm or holds a key of the wrong length.
  Uint8List publicKeyFromDer(Uint8List der) =>
      _checkedPublicKey(_codec.decodePublicKey(der));

  /// Reads the public key from a public key file in PEM.
  ///
  /// Throws [InvalidKeyException] if the text is not one PEM block with the
  /// label `PUBLIC KEY` or [publicKeyFromDer] rejects its content.
  Uint8List publicKeyFromPem(String pem) =>
      publicKeyFromDer(_codec.decodePem(publicKeyLabel, pem));

  /// Encodes [keyPair] as a private key file in DER: a OneAsymmetricKey of
  /// RFC 5958 (PKCS #8), as RFC 9881 specifies.
  ///
  /// The file holds only the 32-byte seed when the pair has one, the form
  /// the RFC recommends, and the expanded private key otherwise. The file is
  /// as secret as the key.
  ///
  /// Throws [ArgumentError] if the pair belongs to another parameter set.
  Uint8List privateKeyToDer(MlDsaKeyPair keyPair) {
    if (!identical(keyPair.parameterSet, this)) {
      throw ArgumentError.value(
        keyPair.parameterSet.name,
        'keyPair.parameterSet',
        'Expected a $name key pair',
      );
    }
    return _codec.encodePrivateKey(
      seed: keyPair.seed,
      expandedKey: keyPair.privateKey,
    );
  }

  /// Encodes [keyPair] as a private key file in PEM, with the label
  /// `PRIVATE KEY`.
  ///
  /// The PEM text is computed without tables indexed by the key.
  ///
  /// Throws [ArgumentError] if the pair belongs to another parameter set.
  String privateKeyToPem(MlDsaKeyPair keyPair) =>
      pemEncode(privateKeyLabel, privateKeyToDer(keyPair));

  /// Reads a key pair from a private key file in DER.
  ///
  /// The three forms of RFC 9881 are accepted: the seed, the expanded
  /// private key, and both. A seed is expanded with [keyPairFromSeed]. An
  /// expanded key alone is checked as [keyPairFromPrivateKey] checks it.
  /// When the file holds both, the expanded key must be the one the seed
  /// gives.
  ///
  /// Throws [InvalidKeyException] if the file is malformed, names another
  /// algorithm or holds an invalid or inconsistent key.
  MlDsaKeyPair privateKeyFromDer(Uint8List der) {
    final (seed, expandedKey) = _codec.decodePrivateKey(der);
    if (seed == null) return keyPairFromPrivateKey(expandedKey!);
    final keyPair = keyPairFromSeed(seed);
    _codec.checkConsistency(keyPair.privateKey, expandedKey);
    return keyPair;
  }

  /// Reads a key pair from a private key file in PEM.
  ///
  /// The Base64 text is decoded without tables indexed by the key.
  ///
  /// Throws [InvalidKeyException] if the text is not one PEM block with the
  /// label `PRIVATE KEY` or [privateKeyFromDer] rejects its content.
  MlDsaKeyPair privateKeyFromPem(String pem) =>
      privateKeyFromDer(_codec.decodePem(privateKeyLabel, pem));

  /// The parameter set a key file in DER, public or private, names.
  ///
  /// Use it to pick the instance whose methods read the file. Only the
  /// identifier of the algorithm is read here.
  ///
  /// Throws [InvalidKeyException] if the file is malformed or names an
  /// algorithm other than ML-DSA. The identifiers of HashML-DSA in RFC 9881
  /// are not recognized.
  static MlDsa parameterSetOfDer(Uint8List der) {
    final algorithm = keyFileAlgorithm(der);
    for (final parameterSet in values) {
      if (parameterSet._codec.matches(algorithm)) return parameterSet;
    }
    throw const InvalidKeyException('The key file is not an ML-DSA key.');
  }

  /// The parameter set a key file in PEM, public or private, names.
  ///
  /// Throws [InvalidKeyException] if the text is not one PEM block with the
  /// label `PUBLIC KEY` or `PRIVATE KEY`, or [parameterSetOfDer] rejects its
  /// content.
  static MlDsa parameterSetOfPem(String pem) =>
      parameterSetOfDer(keyFilePem(pem).$1);

  KeyCodec get _codec => switch (_parameters) {
    DsaParameters.mlDsa44 => _codec44,
    DsaParameters.mlDsa65 => _codec65,
    _ => _codec87,
  };

  Uint8List _checkedPublicKey(Uint8List publicKey) {
    if (publicKey.length != publicKeyLength) {
      throw InvalidKeyException(
        'An $name public key is $publicKeyLength bytes long, '
        'got ${publicKey.length} bytes.',
      );
    }
    return publicKey;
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
  static void _checkContext(Uint8List? context) {
    final contextLength = context?.length ?? 0;
    if (contextLength > maxContextLength) {
      throw ArgumentError.value(
        contextLength,
        'context.length',
        'The context must be at most $maxContextLength bytes long',
      );
    }
  }

  static Uint8List _randomizer(bool deterministic) => deterministic
      ? Uint8List(dsaSeedLength)
      : secureRandomBytes(dsaSeedLength);

  /// The bytes before the digest in HashML-DSA: 1, the context length, the
  /// context and the DER encoding of the identifier of [preHash]
  /// (FIPS 204, algorithm 4, line 23).
  static Uint8List _preHashPrefix(Uint8List? context, MlDsaPreHash preHash) {
    final prefix = _messagePrefix(context);
    prefix[0] = 1;
    return concatBytes([prefix, preHash._encodedIdentifier]);
  }

  static Uint8List _messagePrefix(Uint8List? context) {
    final contextLength = context?.length ?? 0;
    final prefix = Uint8List(2 + contextLength)..[1] = contextLength;
    if (context != null) prefix.setAll(2, context);
    return prefix;
  }
}

final KeyCodec _codec44 = _dsaCodec(DsaParameters.mlDsa44, 17);
final KeyCodec _codec65 = _dsaCodec(DsaParameters.mlDsa65, 18);
final KeyCodec _codec87 = _dsaCodec(DsaParameters.mlDsa87, 19);

/// The codec of an ML-DSA parameter set, whose object identifier is
/// 2.16.840.1.101.3.4.3.[leaf] (RFC 9881).
KeyCodec _dsaCodec(DsaParameters parameters, int leaf) => KeyCodec(
  name: parameters.name,
  objectIdentifier: nistObjectIdentifier(3, leaf),
  seedLength: MlDsa.seedLength,
  expandedKeyLength: parameters.privateKeyLength,
);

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

/// A hash function that HashML-DSA applies to the message before signing
/// (FIPS 204, section 5.4).
///
/// The functions are those FIPS 204 names in its examples and that NIST
/// tests in its validation program: SHA-2 (FIPS 180-4), SHA-3 and SHAKE
/// (FIPS 202). SHAKE128 gives 32 bytes and SHAKE256 64, as FIPS 204
/// specifies for HashML-DSA.
enum MlDsaPreHash {
  /// SHA-224, 28 bytes.
  sha224('SHA-224', 4, 28),

  /// SHA-256, 32 bytes.
  sha256('SHA-256', 1, 32),

  /// SHA-384, 48 bytes.
  sha384('SHA-384', 2, 48),

  /// SHA-512, 64 bytes.
  sha512('SHA-512', 3, 64),

  /// SHA-512/224, 28 bytes.
  sha512224('SHA-512/224', 5, 28),

  /// SHA-512/256, 32 bytes.
  sha512256('SHA-512/256', 6, 32),

  /// SHA3-224, 28 bytes.
  sha3224('SHA3-224', 7, 28),

  /// SHA3-256, 32 bytes.
  sha3256('SHA3-256', 8, 32),

  /// SHA3-384, 48 bytes.
  sha3384('SHA3-384', 9, 48),

  /// SHA3-512, 64 bytes.
  sha3512('SHA3-512', 10, 64),

  /// SHAKE128 with 32 bytes of output.
  shake128('SHAKE128', 11, 32),

  /// SHAKE256 with 64 bytes of output.
  shake256('SHAKE256', 12, 64);

  const MlDsaPreHash(
    this.algorithmName,
    this._identifierLeaf,
    this.digestLength,
  );

  /// The name of the function in its standard, for example `SHA3-256`.
  final String algorithmName;

  /// The length of the digest in bytes.
  final int digestLength;

  /// The last arc of the object identifier 2.16.840.1.101.3.4.2.x.
  final int _identifierLeaf;

  /// Computes the digest of [message] with this function.
  Uint8List digest(Uint8List message) => switch (this) {
    sha224 => sha256_family.sha224(message),
    sha256 => sha256_family.sha256(message),
    sha384 => Sha384.hash(message),
    sha512 => Sha512.hash(message),
    sha512224 => sha512t224(message),
    sha512256 => sha512t256(message),
    sha3224 => keccak.sha3Hash224([message]),
    sha3256 => keccak.sha3Hash256([message]),
    sha3384 => keccak.sha3Hash384([message]),
    sha3512 => keccak.sha3Hash512([message]),
    shake128 => (keccak.KeccakSponge.shake128()..absorb(message)).squeeze(32),
    shake256 => keccak.shake256([message], 64),
  };

  /// The DER encoding of the object identifier, tag and length included.
  Uint8List get _encodedIdentifier => Uint8List.fromList([
    0x06,
    0x09,
    ...nistObjectIdentifier(2, _identifierLeaf),
  ]);

  @override
  String toString() => algorithmName;
}
