import 'dart:typed_data';

import '../errors.dart';
import '../internal/bytes.dart';
import '../mlkem/ml_kem_internal.dart';
import '../mlkem/params.dart';
import '../p384/ecdh.dart';

/// The hybrid key agreement SecP384r1MLKEM1024 of RFC 10024 with the
/// randomness supplied by the caller, which makes it deterministic.
///
/// The public class draws the randomness and calls these functions. The
/// tests call them directly.
abstract final class SecP384r1MlKem1024Internal {
  static const KemParameters _kem = KemParameters.mlKem1024;

  /// Length in bytes of a client share: a P-384 public key followed by an
  /// ML-KEM-1024 encapsulation key (RFC 10024, section 4.1).
  static const int clientShareLength = 1665;

  /// Length in bytes of a server share: a P-384 public key followed by an
  /// ML-KEM-1024 ciphertext (RFC 10024, section 4.2).
  static const int serverShareLength = 1665;

  /// Length in bytes of the shared secret: the ECDH shared secret followed
  /// by the ML-KEM shared secret (RFC 10024, section 4.3).
  static const int sharedSecretLength = 80;

  /// Builds the client share and the ML-KEM decapsulation key from a P-384
  /// private key and the two ML-KEM seeds `d` and `z`.
  ///
  /// The caller must have checked [ecdhPrivateKey] with
  /// [P384.isValidPrivateKey].
  static (Uint8List share, Uint8List decapsulationKey) clientKey(
    Uint8List ecdhPrivateKey,
    Uint8List d,
    Uint8List z,
  ) {
    final (encapsulationKey, decapsulationKey) = MlKemInternal.generateKeyPair(
      _kem,
      d,
      z,
    );
    final share = concatBytes([
      P384.publicKey(ecdhPrivateKey),
      encapsulationKey,
    ]);
    return (share, decapsulationKey);
  }

  /// The server side: answers [clientShare] with a P-384 private key and
  /// the ML-KEM encapsulation randomness [m], and returns the server share
  /// and the shared secret.
  ///
  /// The caller must have checked [ecdhPrivateKey] with
  /// [P384.isValidPrivateKey].
  ///
  /// Throws [InvalidKeyException] if the client share has the wrong
  /// length, if its P-384 public key is not a point of the curve, or if
  /// its encapsulation key fails the check of FIPS 203, section 7.2.
  static (Uint8List share, Uint8List sharedSecret) respond(
    Uint8List clientShare,
    Uint8List ecdhPrivateKey,
    Uint8List m,
  ) {
    if (clientShare.length != clientShareLength) {
      throw const InvalidKeyException(
        'A SecP384r1MLKEM1024 client share is $clientShareLength bytes long.',
      );
    }
    final clientPoint = Uint8List.sublistView(
      clientShare,
      0,
      P384.publicKeyLength,
    );
    final encapsulationKey = Uint8List.sublistView(
      clientShare,
      P384.publicKeyLength,
    );
    if (!MlKemInternal.isValidEncapsulationKey(_kem, encapsulationKey)) {
      throw const InvalidKeyException(
        'The client share does not hold a valid ML-KEM-1024 encapsulation '
        'key.',
      );
    }
    final ecdhSecret = P384.sharedSecret(ecdhPrivateKey, clientPoint);
    final (kemSecret, ciphertext) = MlKemInternal.encapsulate(
      _kem,
      encapsulationKey,
      m,
    );
    return (
      concatBytes([P384.publicKey(ecdhPrivateKey), ciphertext]),
      concatBytes([ecdhSecret, kemSecret]),
    );
  }

  /// The client side: computes the shared secret from [serverShare] with
  /// the private halves of the client key.
  ///
  /// The caller must have checked [ecdhPrivateKey] with
  /// [P384.isValidPrivateKey], and [decapsulationKey] must be the one
  /// [clientKey] returned.
  ///
  /// Throws [InvalidCiphertextException] if the server share has the wrong
  /// length, and [InvalidKeyException] if its P-384 public key is not a
  /// point of the curve.
  static Uint8List finish(
    Uint8List ecdhPrivateKey,
    Uint8List decapsulationKey,
    Uint8List serverShare,
  ) {
    if (serverShare.length != serverShareLength) {
      throw const InvalidCiphertextException(
        'A SecP384r1MLKEM1024 server share is $serverShareLength bytes long.',
      );
    }
    final serverPoint = Uint8List.sublistView(
      serverShare,
      0,
      P384.publicKeyLength,
    );
    final ciphertext = Uint8List.sublistView(serverShare, P384.publicKeyLength);
    final ecdhSecret = P384.sharedSecret(ecdhPrivateKey, serverPoint);
    final kemSecret = MlKemInternal.decapsulate(
      _kem,
      decapsulationKey,
      ciphertext,
    );
    return concatBytes([ecdhSecret, kemSecret]);
  }
}
