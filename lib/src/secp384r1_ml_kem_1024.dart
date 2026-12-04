import 'dart:typed_data';

import 'errors.dart';
import 'hybrid/secp384r1_ml_kem_1024_internal.dart';
import 'internal/bytes.dart';
import 'p384/ecdh.dart';

/// **Experimental.** SecP384r1MLKEM1024, the hybrid key agreement of
/// RFC 10024 that combines ECDH on curve P-384 with ML-KEM-1024.
///
/// This class and the two classes it returns may change or be removed in
/// any release, including a patch release.
///
/// A hybrid key agreement runs a traditional exchange and a post-quantum
/// one side by side and concatenates their outputs. RFC 10024 defines this
/// one as a key exchange group of TLS 1.3:
///
/// ```dart
/// // 1. The client creates a key and sends its share.
/// final clientKey = SecP384r1MlKem1024.generateClientKey();
///
/// // 2. The server answers the share. It sends its own share and keeps
/// //    the shared secret.
/// final response = SecP384r1MlKem1024.respond(clientKey.share);
///
/// // 3. The client computes the same shared secret from the server share.
/// final sharedSecret = SecP384r1MlKem1024.finish(clientKey, response.share);
/// ```
///
/// What this class does and does not do:
///
/// * It produces and consumes the `key_exchange` values of the group and
///   the shared secret, byte for byte as sections 4.1 to 4.3 of RFC 10024
///   lay them out. It is not a TLS implementation.
/// * The shared secret is the plain concatenation of the two secrets. It
///   is an input to the TLS 1.3 key schedule and must not be used as a key
///   directly. RFC 10024 says in its section 6 that the security analysis
///   relies on the TLS 1.3 message transcript, and that the same
///   combination cannot be assumed to hold up in other protocols.
/// * It does not authenticate anyone.
/// * The ECDH half is not post-quantum. The ML-KEM half is.
/// * RFC 10024 contains no test vectors. The two halves are tested against
///   published vectors separately, and the whole against exchanges with
///   OpenSSL in both roles, in which OpenSSL computed the shared secret.
///
/// A share from the other side that fails a check raises a
/// [PurePqException]. RFC 10024 tells a TLS endpoint to abort the
/// handshake with an `illegal_parameter` alert in those cases. Sending the
/// alert is up to the caller.
abstract final class SecP384r1MlKem1024 {
  /// The name of the group in the TLS Supported Groups registry.
  static const String name = 'SecP384r1MLKEM1024';

  /// The value of the group in the TLS Supported Groups registry, 4589
  /// (RFC 10024, section 7.3).
  static const int tlsSupportedGroup = 0x11ed;

  /// Length in bytes of a client share: 97 bytes of P-384 public key
  /// followed by 1568 bytes of ML-KEM-1024 encapsulation key.
  static const int clientShareLength =
      SecP384r1MlKem1024Internal.clientShareLength;

  /// Length in bytes of a server share: 97 bytes of P-384 public key
  /// followed by 1568 bytes of ML-KEM-1024 ciphertext.
  static const int serverShareLength =
      SecP384r1MlKem1024Internal.serverShareLength;

  /// Length in bytes of the shared secret: 48 bytes from ECDH followed by
  /// 32 bytes from ML-KEM.
  static const int sharedSecretLength =
      SecP384r1MlKem1024Internal.sharedSecretLength;

  /// The client's first step: creates a one-time key from the random
  /// number generator of the platform, `Random.secure()`.
  ///
  /// Send [SecP384r1MlKem1024ClientKey.share] to the server and keep the
  /// object for [finish]. Use it for one exchange only.
  static SecP384r1MlKem1024ClientKey generateClientKey() {
    final ecdhPrivateKey = P384.generatePrivateKey();
    final (share, decapsulationKey) = SecP384r1MlKem1024Internal.clientKey(
      ecdhPrivateKey,
      secureRandomBytes(32),
      secureRandomBytes(32),
    );
    return SecP384r1MlKem1024ClientKey._(
      share,
      ecdhPrivateKey,
      decapsulationKey,
    );
  }

  /// The server's step: answers a [clientShare] and returns the server
  /// share together with the shared secret.
  ///
  /// The server's P-384 key and the ML-KEM randomness are fresh for every
  /// call.
  ///
  /// Throws [InvalidKeyException] if the client share is not 1665 bytes
  /// long, if its P-384 public key is not the uncompressed encoding of a
  /// point of the curve, or if its ML-KEM encapsulation key fails the
  /// check of FIPS 203, section 7.2.
  static SecP384r1MlKem1024Response respond(Uint8List clientShare) {
    final (share, sharedSecret) = SecP384r1MlKem1024Internal.respond(
      clientShare,
      P384.generatePrivateKey(),
      secureRandomBytes(32),
    );
    return SecP384r1MlKem1024Response._(share, sharedSecret);
  }

  /// The client's last step: computes the shared secret from the
  /// [serverShare] and the [clientKey] of this exchange.
  ///
  /// A server share whose ML-KEM ciphertext was changed on the way does
  /// not make this throw. ML-KEM answers it with a different secret, so
  /// the two sides end up with different shared secrets.
  ///
  /// Throws [InvalidCiphertextException] if the server share is not 1665
  /// bytes long, and [InvalidKeyException] if its P-384 public key is not
  /// the uncompressed encoding of a point of the curve.
  static Uint8List finish(
    SecP384r1MlKem1024ClientKey clientKey,
    Uint8List serverShare,
  ) => SecP384r1MlKem1024Internal.finish(
    clientKey._ecdhPrivateKey,
    clientKey._decapsulationKey,
    serverShare,
  );
}

/// **Experimental.** The client's one-time key of a
/// [SecP384r1MlKem1024] exchange.
///
/// The private halves stay inside the object. Dart cannot erase them from
/// memory, so drop every reference to the object when the exchange is
/// over.
final class SecP384r1MlKem1024ClientKey {
  SecP384r1MlKem1024ClientKey._(
    this.share,
    this._ecdhPrivateKey,
    this._decapsulationKey,
  );

  /// The client share to send to the server, 1665 bytes.
  final Uint8List share;

  final Uint8List _ecdhPrivateKey;
  final Uint8List _decapsulationKey;
}

/// **Experimental.** What the server gets from
/// [SecP384r1MlKem1024.respond].
final class SecP384r1MlKem1024Response {
  SecP384r1MlKem1024Response._(this.share, this.sharedSecret);

  /// The server share to send to the client, 1665 bytes.
  final Uint8List share;

  /// The shared secret, 80 bytes. Keep it private.
  final Uint8List sharedSecret;
}
