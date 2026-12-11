import 'dart:typed_data';

import 'errors.dart';
import 'internal/bytes.dart';
import 'internal/key_codec.dart';
import 'internal/pem.dart';
import 'mlkem/ml_kem_internal.dart';
import 'mlkem/params.dart';

/// ML-KEM, the module-lattice key-encapsulation mechanism of FIPS 203.
///
/// A KEM lets two parties agree on a shared secret over a channel that an
/// attacker can read. ML-KEM is the NIST standard that replaces
/// Diffie-Hellman and RSA key transport, and it is designed to resist attacks
/// by quantum computers.
///
/// Pick one of the three parameter sets of the standard: [mlKem512],
/// [mlKem768] or [mlKem1024]. FIPS 203 recommends ML-KEM-768 as the default.
/// Both sides must use the same one.
///
/// The exchange has three steps:
///
/// ```dart
/// const kem = MlKem.mlKem768;
///
/// // 1. The receiver creates a key pair and publishes the encapsulation key.
/// final receiver = kem.generateKeyPair();
///
/// // 2. The sender encapsulates to that key. It keeps the shared secret and
/// //    sends the ciphertext.
/// final sent = kem.encapsulate(receiver.encapsulationKey);
///
/// // 3. The receiver decapsulates the ciphertext and gets the same secret.
/// final sharedSecret = kem.decapsulate(
///   receiver.decapsulationKey,
///   sent.ciphertext,
/// );
/// ```
///
/// ML-KEM does not authenticate anyone. Sign the encapsulation key or the
/// transcript, for example with `MlDsa`, if you need to know who you are
/// talking to.
final class MlKem {
  const MlKem._(this._parameters);

  /// ML-KEM-512, which FIPS 203 places in security category 1.
  static const MlKem mlKem512 = MlKem._(KemParameters.mlKem512);

  /// ML-KEM-768, which FIPS 203 places in security category 3.
  static const MlKem mlKem768 = MlKem._(KemParameters.mlKem768);

  /// ML-KEM-1024, which FIPS 203 places in security category 5.
  static const MlKem mlKem1024 = MlKem._(KemParameters.mlKem1024);

  /// The three parameter sets, smallest first.
  static const List<MlKem> values = [mlKem512, mlKem768, mlKem1024];

  /// Length in bytes of a key generation seed.
  static const int seedLength = 64;

  /// Length in bytes of the shared secret.
  static const int sharedSecretLength = kemSymmetricLength;

  final KemParameters _parameters;

  /// The name FIPS 203 gives to this parameter set, such as `ML-KEM-768`.
  String get name => _parameters.name;

  /// Length in bytes of an encapsulation (public) key: 800, 1184 or 1568.
  int get encapsulationKeyLength => _parameters.encapsulationKeyLength;

  /// Length in bytes of a decapsulation (private) key: 1632, 2400 or 3168.
  int get decapsulationKeyLength => _parameters.decapsulationKeyLength;

  /// Length in bytes of a ciphertext: 768, 1088 or 1568.
  int get ciphertextLength => _parameters.ciphertextLength;

  /// Generates a fresh key pair from the random number generator of the
  /// platform, `Random.secure()` (FIPS 203, algorithm 19).
  MlKemKeyPair generateKeyPair() =>
      keyPairFromSeed(secureRandomBytes(seedLength));

  /// Rebuilds the key pair that a 64-byte [seed] determines.
  ///
  /// The seed is the concatenation `d || z` of FIPS 203. Storing the seed
  /// instead of the decapsulation key is a compact way to keep a private
  /// key. The seed is as sensitive as the private key itself and must come
  /// from a cryptographic random number generator.
  ///
  /// The same seed gives a different key pair for each parameter set.
  ///
  /// Throws [ArgumentError] if the seed is not exactly 64 bytes long.
  MlKemKeyPair keyPairFromSeed(Uint8List seed) {
    if (seed.length != seedLength) {
      throw ArgumentError.value(
        seed.length,
        'seed.length',
        'The seed must be exactly $seedLength bytes long',
      );
    }
    final (encapsulationKey, decapsulationKey) = MlKemInternal.generateKeyPair(
      _parameters,
      Uint8List.sublistView(seed, 0, 32),
      Uint8List.sublistView(seed, 32),
    );
    return MlKemKeyPair._(
      this,
      encapsulationKey,
      decapsulationKey,
      Uint8List.fromList(seed),
    );
  }

  /// Rebuilds a key pair from a [decapsulationKey] alone.
  ///
  /// The decapsulation key of FIPS 203 embeds its encapsulation key, so the
  /// pair can be recovered without the seed. Use this for keys that were
  /// stored or received in expanded form. The result has no
  /// [MlKemKeyPair.seed].
  ///
  /// The key is checked before it is accepted, with the checks FIPS 203
  /// lists in section 7.1 for a key pair that has no seed: the length, the
  /// hash stored inside it, the embedded encapsulation key, and that a secret
  /// encapsulated to that key decapsulates to the same value. As the standard
  /// notes, these checks do not prove that the key was generated properly.
  ///
  /// Throws [InvalidKeyException] if any check fails.
  MlKemKeyPair keyPairFromDecapsulationKey(Uint8List decapsulationKey) {
    if (!MlKemInternal.isValidDecapsulationKey(_parameters, decapsulationKey)) {
      throw InvalidKeyException('Not a valid $name decapsulation key.');
    }
    final key = Uint8List.fromList(decapsulationKey);
    final encapsulationKey = key.sublist(
      _parameters.pkeDecryptionKeyLength,
      _parameters.pkeDecryptionKeyLength + _parameters.encapsulationKeyLength,
    );
    if (!MlKemInternal.isValidEncapsulationKey(_parameters, encapsulationKey)) {
      throw InvalidKeyException(
        'The $name decapsulation key embeds an invalid encapsulation key.',
      );
    }
    final (sharedSecret, ciphertext) = MlKemInternal.encapsulate(
      _parameters,
      encapsulationKey,
      secureRandomBytes(kemSymmetricLength),
    );
    final recovered = MlKemInternal.decapsulate(_parameters, key, ciphertext);
    if (!constantTimeEquals(recovered, sharedSecret)) {
      throw InvalidKeyException(
        'The two halves of the $name decapsulation key do not belong '
        'together.',
      );
    }
    return MlKemKeyPair._(this, encapsulationKey, key, null);
  }

  /// Creates a shared secret and the ciphertext that carries it to the owner
  /// of [encapsulationKey] (FIPS 203, algorithm 20).
  ///
  /// The key is checked first, as section 7.2 of the standard requires for
  /// keys that come from another party: its length, and that every
  /// coefficient it encodes is below the modulus.
  ///
  /// Throws [InvalidKeyException] if the key fails either check.
  MlKemEncapsulation encapsulate(Uint8List encapsulationKey) {
    if (!MlKemInternal.isValidEncapsulationKey(_parameters, encapsulationKey)) {
      throw InvalidKeyException('Not a valid $name encapsulation key.');
    }
    final (sharedSecret, ciphertext) = MlKemInternal.encapsulate(
      _parameters,
      encapsulationKey,
      secureRandomBytes(kemSymmetricLength),
    );
    return MlKemEncapsulation._(ciphertext, sharedSecret);
  }

  /// Recovers the shared secret from [ciphertext] with [decapsulationKey]
  /// (FIPS 203, algorithm 21).
  ///
  /// A ciphertext that was tampered with does not cause an error. It yields a
  /// different, unpredictable secret, so the two sides simply fail to
  /// communicate. The standard calls this implicit rejection. Confirm the
  /// key, for example by checking a message authentication code computed with
  /// it, before trusting the session.
  ///
  /// The inputs are checked first, as section 7.3 of the standard requires:
  /// the length of the ciphertext, the length of the key, and the hash of the
  /// encapsulation key stored inside the key.
  ///
  /// Throws [InvalidKeyException] if the decapsulation key has the wrong
  /// length or fails the hash check.
  ///
  /// Throws [InvalidCiphertextException] if the ciphertext has the wrong
  /// length.
  Uint8List decapsulate(Uint8List decapsulationKey, Uint8List ciphertext) {
    if (!MlKemInternal.isValidDecapsulationKey(_parameters, decapsulationKey)) {
      throw InvalidKeyException('Not a valid $name decapsulation key.');
    }
    if (ciphertext.length != ciphertextLength) {
      throw InvalidCiphertextException(
        'A $name ciphertext is $ciphertextLength bytes long, '
        'got ${ciphertext.length} bytes.',
      );
    }
    return MlKemInternal.decapsulate(_parameters, decapsulationKey, ciphertext);
  }

  /// Encodes [encapsulationKey] as a public key file in DER: a
  /// SubjectPublicKeyInfo of RFC 5280 with the identifier of this parameter
  /// set, as RFC 9935 specifies.
  ///
  /// Throws [InvalidKeyException] if the key is not a valid encapsulation
  /// key of this parameter set.
  Uint8List publicKeyToDer(Uint8List encapsulationKey) =>
      _codec.encodePublicKey(_checkedEncapsulationKey(encapsulationKey));

  /// Encodes [encapsulationKey] as a public key file in PEM, with the label
  /// `PUBLIC KEY`.
  ///
  /// Throws [InvalidKeyException] if the key is not a valid encapsulation
  /// key of this parameter set.
  String publicKeyToPem(Uint8List encapsulationKey) =>
      pemEncode(publicKeyLabel, publicKeyToDer(encapsulationKey));

  /// Reads the encapsulation key from a public key file in DER.
  ///
  /// The file must name this parameter set. The key is checked as
  /// [encapsulate] checks it.
  ///
  /// Throws [InvalidKeyException] if the file is malformed, names another
  /// algorithm or holds an invalid key.
  Uint8List publicKeyFromDer(Uint8List der) =>
      _checkedEncapsulationKey(_codec.decodePublicKey(der));

  /// Reads the encapsulation key from a public key file in PEM.
  ///
  /// Throws [InvalidKeyException] if the text is not one PEM block with the
  /// label `PUBLIC KEY` or [publicKeyFromDer] rejects its content.
  Uint8List publicKeyFromPem(String pem) =>
      publicKeyFromDer(_codec.decodePem(publicKeyLabel, pem));

  /// Encodes [keyPair] as a private key file in DER: a OneAsymmetricKey of
  /// RFC 5958 (PKCS #8), as RFC 9935 specifies.
  ///
  /// The file holds only the 64-byte seed when the pair has one, the form
  /// the RFC recommends, and the decapsulation key otherwise. The file is as
  /// secret as the key.
  ///
  /// Throws [ArgumentError] if the pair belongs to another parameter set.
  Uint8List privateKeyToDer(MlKemKeyPair keyPair) {
    if (!identical(keyPair.parameterSet, this)) {
      throw ArgumentError.value(
        keyPair.parameterSet.name,
        'keyPair.parameterSet',
        'Expected a $name key pair',
      );
    }
    return _codec.encodePrivateKey(
      seed: keyPair.seed,
      expandedKey: keyPair.decapsulationKey,
    );
  }

  /// Encodes [keyPair] as a private key file in PEM, with the label
  /// `PRIVATE KEY`.
  ///
  /// The PEM text is computed without tables indexed by the key.
  ///
  /// Throws [ArgumentError] if the pair belongs to another parameter set.
  String privateKeyToPem(MlKemKeyPair keyPair) =>
      pemEncode(privateKeyLabel, privateKeyToDer(keyPair));

  /// Reads a key pair from a private key file in DER.
  ///
  /// The three forms of RFC 9935 are accepted: the seed, the decapsulation
  /// key, and both. A seed is expanded with [keyPairFromSeed]. A
  /// decapsulation key alone is checked as [keyPairFromDecapsulationKey]
  /// checks it. When the file holds both, the decapsulation key must be the
  /// one the seed gives.
  ///
  /// Throws [InvalidKeyException] if the file is malformed, names another
  /// algorithm or holds an invalid or inconsistent key.
  MlKemKeyPair privateKeyFromDer(Uint8List der) {
    final (seed, expandedKey) = _codec.decodePrivateKey(der);
    if (seed == null) return keyPairFromDecapsulationKey(expandedKey!);
    final keyPair = keyPairFromSeed(seed);
    _codec.checkConsistency(keyPair.decapsulationKey, expandedKey);
    return keyPair;
  }

  /// Reads a key pair from a private key file in PEM.
  ///
  /// The Base64 text is decoded without tables indexed by the key.
  ///
  /// Throws [InvalidKeyException] if the text is not one PEM block with the
  /// label `PRIVATE KEY` or [privateKeyFromDer] rejects its content.
  MlKemKeyPair privateKeyFromPem(String pem) =>
      privateKeyFromDer(_codec.decodePem(privateKeyLabel, pem));

  /// The parameter set a key file in DER, public or private, names.
  ///
  /// Use it to pick the instance whose methods read the file. Only the
  /// identifier of the algorithm is read here.
  ///
  /// Throws [InvalidKeyException] if the file is malformed or names an
  /// algorithm other than ML-KEM.
  static MlKem parameterSetOfDer(Uint8List der) {
    final algorithm = keyFileAlgorithm(der);
    for (final parameterSet in values) {
      if (parameterSet._codec.matches(algorithm)) return parameterSet;
    }
    throw const InvalidKeyException('The key file is not an ML-KEM key.');
  }

  /// The parameter set a key file in PEM, public or private, names.
  ///
  /// Throws [InvalidKeyException] if the text is not one PEM block with the
  /// label `PUBLIC KEY` or `PRIVATE KEY`, or [parameterSetOfDer] rejects its
  /// content.
  static MlKem parameterSetOfPem(String pem) =>
      parameterSetOfDer(keyFilePem(pem).$1);

  KeyCodec get _codec => switch (_parameters) {
    KemParameters.mlKem512 => _codec512,
    KemParameters.mlKem768 => _codec768,
    _ => _codec1024,
  };

  Uint8List _checkedEncapsulationKey(Uint8List encapsulationKey) {
    if (!MlKemInternal.isValidEncapsulationKey(_parameters, encapsulationKey)) {
      throw InvalidKeyException('Not a valid $name encapsulation key.');
    }
    return encapsulationKey;
  }

  @override
  String toString() => name;
}

final KeyCodec _codec512 = _kemCodec(KemParameters.mlKem512, 1);
final KeyCodec _codec768 = _kemCodec(KemParameters.mlKem768, 2);
final KeyCodec _codec1024 = _kemCodec(KemParameters.mlKem1024, 3);

/// The codec of an ML-KEM parameter set, whose object identifier is
/// 2.16.840.1.101.3.4.4.[leaf] (RFC 9935).
KeyCodec _kemCodec(KemParameters parameters, int leaf) => KeyCodec(
  name: parameters.name,
  objectIdentifier: nistObjectIdentifier(4, leaf),
  seedLength: MlKem.seedLength,
  expandedKeyLength: parameters.decapsulationKeyLength,
);

/// An ML-KEM key pair.
final class MlKemKeyPair {
  MlKemKeyPair._(
    this.parameterSet,
    this.encapsulationKey,
    this.decapsulationKey,
    this.seed,
  );

  /// The parameter set the pair belongs to.
  final MlKem parameterSet;

  /// The public key. It can be published.
  final Uint8List encapsulationKey;

  /// The private key. Keep it secret.
  final Uint8List decapsulationKey;

  /// The 64-byte seed the pair was derived from, or `null` when the pair was
  /// rebuilt from a decapsulation key alone.
  ///
  /// The seed is the most compact form of the private key. Keep it secret.
  final Uint8List? seed;
}

/// The result of [MlKem.encapsulate].
final class MlKemEncapsulation {
  MlKemEncapsulation._(this.ciphertext, this.sharedSecret);

  /// The value to send to the owner of the encapsulation key.
  final Uint8List ciphertext;

  /// The 32-byte secret shared with the owner of the encapsulation key. Keep
  /// it secret.
  final Uint8List sharedSecret;
}
