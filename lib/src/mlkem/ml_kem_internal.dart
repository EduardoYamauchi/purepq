import 'dart:typed_data';

import '../internal/bytes.dart';
import '../internal/keccak.dart';
import 'codec.dart';
import 'k_pke.dart';
import 'params.dart';

/// The deterministic core of ML-KEM (FIPS 203, section 6).
///
/// Every function here takes its randomness as an argument. That makes the
/// algorithms testable against known answers. Applications must use the
/// public `MlKem` API, which supplies fresh randomness from the platform.
abstract final class MlKemInternal {
  /// Derives a key pair from the seeds [d] and [z], 32 bytes each
  /// (FIPS 203, algorithm 16).
  ///
  /// Returns the encapsulation key and the decapsulation key.
  static (Uint8List, Uint8List) generateKeyPair(
    KemParameters parameters,
    Uint8List d,
    Uint8List z,
  ) {
    final (encapsulationKey, pkeDecryptionKey) = KPke.generateKeyPair(
      parameters,
      d,
    );
    final decapsulationKey = concatBytes([
      pkeDecryptionKey,
      encapsulationKey,
      sha3Hash256([encapsulationKey]),
      z,
    ]);
    return (encapsulationKey, decapsulationKey);
  }

  /// Encapsulates to [encapsulationKey] using the 32-byte [message] as the
  /// only randomness (FIPS 203, algorithm 17).
  ///
  /// Returns the shared secret and the ciphertext. The caller must have
  /// validated [encapsulationKey] with [isValidEncapsulationKey].
  static (Uint8List, Uint8List) encapsulate(
    KemParameters parameters,
    Uint8List encapsulationKey,
    Uint8List message,
  ) {
    final derived = sha3Hash512([
      message,
      sha3Hash256([encapsulationKey]),
    ]);
    final sharedSecret = derived.sublist(0, 32);
    final randomness = Uint8List.sublistView(derived, 32, 64);
    final ciphertext = KPke.encrypt(
      parameters,
      encapsulationKey,
      message,
      randomness,
    );
    return (sharedSecret, ciphertext);
  }

  /// Recovers the shared secret from [ciphertext] (FIPS 203, algorithm 18).
  ///
  /// The caller must have validated the lengths of both inputs and the
  /// integrity of [decapsulationKey] with [isValidDecapsulationKey].
  ///
  /// When the ciphertext is not one that encapsulation could have produced,
  /// the result is a pseudorandom value derived from the secret `z`. FIPS 203
  /// calls this implicit rejection, and it means decapsulation never reports
  /// failure.
  static Uint8List decapsulate(
    KemParameters parameters,
    Uint8List decapsulationKey,
    Uint8List ciphertext,
  ) {
    final pkeEnd = parameters.pkeDecryptionKeyLength;
    final keyEnd = pkeEnd + parameters.encapsulationKeyLength;
    final pkeDecryptionKey = Uint8List.sublistView(decapsulationKey, 0, pkeEnd);
    final encapsulationKey = Uint8List.sublistView(
      decapsulationKey,
      pkeEnd,
      keyEnd,
    );
    final keyHash = Uint8List.sublistView(
      decapsulationKey,
      keyEnd,
      keyEnd + 32,
    );
    final z = Uint8List.sublistView(decapsulationKey, keyEnd + 32);

    final message = KPke.decrypt(parameters, pkeDecryptionKey, ciphertext);
    final derived = sha3Hash512([message, keyHash]);
    final candidate = Uint8List.sublistView(derived, 0, 32);
    final randomness = Uint8List.sublistView(derived, 32, 64);
    final rejection = shake256([z, ciphertext], 32);

    // Re-encrypt and compare. Select between the two secrets without
    // branching on the outcome.
    final reencrypted = KPke.encrypt(
      parameters,
      encapsulationKey,
      message,
      randomness,
    );
    var difference = 0;
    for (var i = 0; i < ciphertext.length; i++) {
      difference |= ciphertext[i] ^ reencrypted[i];
    }
    // 0xff when the ciphertexts differ and 0x00 when they are equal. The
    // mask is built with a shift and a subtraction, not a multiplication.
    final differs = (difference + 0xff) >> 8;
    final mask = (differs << 8) - differs;
    final sharedSecret = Uint8List(kemSymmetricLength);
    for (var i = 0; i < kemSymmetricLength; i++) {
      sharedSecret[i] = candidate[i] ^ (mask & (candidate[i] ^ rejection[i]));
    }
    return sharedSecret;
  }

  /// Checks an encapsulation key received from someone else
  /// (FIPS 203, section 7.2).
  ///
  /// The key must have the right length (type check) and every encoded
  /// coefficient must be below q (modulus check).
  static bool isValidEncapsulationKey(
    KemParameters parameters,
    Uint8List encapsulationKey,
  ) {
    if (encapsulationKey.length != parameters.encapsulationKeyLength) {
      return false;
    }
    for (var i = 0; i < parameters.k; i++) {
      final coefficients = kemByteDecode(
        encapsulationKey,
        i * kemPolynomialLength,
        12,
      );
      for (final coefficient in coefficients) {
        if (coefficient >= kemQ) return false;
      }
    }
    return true;
  }

  /// Checks a decapsulation key (FIPS 203, section 7.3).
  ///
  /// The key must have the right length (type check) and the hash stored
  /// inside it must match the encapsulation key it embeds (hash check).
  static bool isValidDecapsulationKey(
    KemParameters parameters,
    Uint8List decapsulationKey,
  ) {
    if (decapsulationKey.length != parameters.decapsulationKeyLength) {
      return false;
    }
    final pkeEnd = parameters.pkeDecryptionKeyLength;
    final keyEnd = pkeEnd + parameters.encapsulationKeyLength;
    final expected = sha3Hash256([
      Uint8List.sublistView(decapsulationKey, pkeEnd, keyEnd),
    ]);
    final stored = Uint8List.sublistView(decapsulationKey, keyEnd, keyEnd + 32);
    return constantTimeEquals(expected, stored);
  }
}
