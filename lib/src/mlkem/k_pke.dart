import 'dart:typed_data';

import '../internal/keccak.dart';
import 'codec.dart';
import 'field.dart';
import 'ntt.dart';
import 'params.dart';

/// K-PKE, the public-key encryption scheme inside ML-KEM (FIPS 203,
/// section 5).
///
/// FIPS 203 does not approve K-PKE for use on its own. It only resists
/// passive attackers and must never be exposed directly. ML-KEM wraps it to
/// obtain a KEM that also resists chosen-ciphertext attacks.
abstract final class KPke {
  /// Derives a key pair from the 32-byte seed [d] (FIPS 203, algorithm 13).
  ///
  /// Returns the encryption key and the decryption key.
  static (Uint8List, Uint8List) generateKeyPair(
    KemParameters parameters,
    Uint8List d,
  ) {
    final k = parameters.k;
    final expanded = sha3Hash512([
      d,
      [k],
    ]);
    final rho = Uint8List.sublistView(expanded, 0, 32);
    final sigma = Uint8List.sublistView(expanded, 32, 64);

    final matrix = _sampleMatrix(k, rho);
    final secret = <KemPolynomial>[
      for (var i = 0; i < k; i++)
        _toNtt(_sampleNoise(sigma, i, parameters.eta1)),
    ];
    final error = <KemPolynomial>[
      for (var i = 0; i < k; i++)
        _toNtt(_sampleNoise(sigma, k + i, parameters.eta1)),
    ];

    // t = A * s + e, computed entirely in the NTT domain.
    final encryptionKey = Uint8List(parameters.encapsulationKeyLength);
    final decryptionKey = Uint8List(parameters.pkeDecryptionKeyLength);
    for (var i = 0; i < k; i++) {
      final t = error[i];
      for (var j = 0; j < k; j++) {
        kemMultiplyAndAdd(t, matrix[i * k + j], secret[j]);
      }
      kemByteEncode(t, 12, encryptionKey, i * kemPolynomialLength);
      kemByteEncode(secret[i], 12, decryptionKey, i * kemPolynomialLength);
    }
    encryptionKey.setRange(
      parameters.pkeDecryptionKeyLength,
      encryptionKey.length,
      rho,
    );
    return (encryptionKey, decryptionKey);
  }

  /// Encrypts the 32-byte [message] under [encryptionKey] using the 32 bytes
  /// of [randomness] (FIPS 203, algorithm 14).
  ///
  /// The caller must have validated [encryptionKey].
  static Uint8List encrypt(
    KemParameters parameters,
    Uint8List encryptionKey,
    Uint8List message,
    Uint8List randomness,
  ) {
    final k = parameters.k;
    final du = parameters.du;
    final dv = parameters.dv;
    final uLength = parameters.compressedULength;

    final t = <KemPolynomial>[
      for (var i = 0; i < k; i++)
        _decodeReduced(encryptionKey, i * kemPolynomialLength),
    ];
    final rho = Uint8List.sublistView(
      encryptionKey,
      parameters.pkeDecryptionKeyLength,
    );
    final matrix = _sampleMatrix(k, rho);

    final y = <KemPolynomial>[
      for (var i = 0; i < k; i++)
        _toNtt(_sampleNoise(randomness, i, parameters.eta1)),
    ];

    final ciphertext = Uint8List(parameters.ciphertextLength);

    // u = A^T * y + e1
    for (var i = 0; i < k; i++) {
      final u = KemPolynomial(kemN);
      for (var j = 0; j < k; j++) {
        kemMultiplyAndAdd(u, matrix[j * k + i], y[j]);
      }
      kemInverseNtt(u);
      kemAdd(u, _sampleNoise(randomness, k + i, kemEta2));
      kemCompress(u, du);
      kemByteEncode(u, du, ciphertext, i * uLength);
    }

    // v = t^T * y + e2 + Decompress(message)
    final v = KemPolynomial(kemN);
    for (var j = 0; j < k; j++) {
      kemMultiplyAndAdd(v, t[j], y[j]);
    }
    kemInverseNtt(v);
    kemAdd(v, _sampleNoise(randomness, 2 * k, kemEta2));
    final mu = kemByteDecode(message, 0, 1);
    kemDecompressMessage(mu);
    kemAdd(v, mu);
    kemCompress(v, dv);
    kemByteEncode(v, dv, ciphertext, k * uLength);

    return ciphertext;
  }

  /// Decrypts [ciphertext] with [decryptionKey] and returns the 32-byte
  /// message (FIPS 203, algorithm 15).
  static Uint8List decrypt(
    KemParameters parameters,
    Uint8List decryptionKey,
    Uint8List ciphertext,
  ) {
    final k = parameters.k;
    final du = parameters.du;
    final dv = parameters.dv;
    final uLength = parameters.compressedULength;

    // w = v - s^T * u
    final product = KemPolynomial(kemN);
    for (var i = 0; i < k; i++) {
      final u = kemByteDecode(ciphertext, i * uLength, du);
      kemDecompress(u, du);
      kemNtt(u);
      final s = _decodeReduced(decryptionKey, i * kemPolynomialLength);
      kemMultiplyAndAdd(product, s, u);
    }
    kemInverseNtt(product);

    final w = kemByteDecode(ciphertext, k * uLength, dv);
    kemDecompress(w, dv);
    kemSubtract(w, product);
    kemCompress(w, 1);

    final message = Uint8List(kemSymmetricLength);
    kemByteEncode(w, 1, message, 0);
    return message;
  }

  /// Expands the seed [rho] into the public `k` by `k` matrix, already in the
  /// NTT domain.
  ///
  /// The entry in row `i` and column `j` is stored at index `i * k + j`.
  static List<KemPolynomial> _sampleMatrix(int k, Uint8List rho) => [
    for (var i = 0; i < k; i++)
      for (var j = 0; j < k; j++) _sampleUniform(rho, j, i),
  ];

  /// Samples a uniformly random polynomial in the NTT domain by rejection
  /// sampling from SHAKE128 (FIPS 203, algorithm 7).
  static KemPolynomial _sampleUniform(Uint8List rho, int j, int i) {
    final xof = KeccakSponge.shake128()
      ..absorb(rho)
      ..absorb([j, i]);
    final f = KemPolynomial(kemN);
    var count = 0;
    while (count < kemN) {
      // One SHAKE128 block holds 56 candidate triples.
      final block = xof.squeeze(168);
      for (var offset = 0; offset < 168 && count < kemN; offset += 3) {
        final d1 = block[offset] | ((block[offset + 1] & 0x0f) << 8);
        final d2 = (block[offset + 1] >> 4) | (block[offset + 2] << 4);
        if (d1 < kemQ) f[count++] = d1;
        if (d2 < kemQ && count < kemN) f[count++] = d2;
      }
    }
    return f;
  }

  /// Samples a polynomial with small coefficients from the centered binomial
  /// distribution of width [eta], using `PRF(seed, nonce)` as the source of
  /// randomness (FIPS 203, algorithm 8 and equation 4.3).
  ///
  /// Coefficient `i` is the sum of [eta] bits minus the sum of the next
  /// [eta] bits. The bit positions depend only on `i` and [eta], which are
  /// public.
  static KemPolynomial _sampleNoise(Uint8List seed, int nonce, int eta) {
    final bytes = shake256([
      seed,
      [nonce],
    ], 64 * eta);
    final f = KemPolynomial(kemN);
    var position = 0;
    for (var i = 0; i < kemN; i++) {
      var x = 0;
      for (var j = 0; j < eta; j++, position++) {
        x += (bytes[position >> 3] >> (position & 7)) & 1;
      }
      var y = 0;
      for (var j = 0; j < eta; j++, position++) {
        y += (bytes[position >> 3] >> (position & 7)) & 1;
      }
      f[i] = kemNormalize(x - y + kemQ);
    }
    return f;
  }

  /// Applies the forward NTT to [f] in place and returns it.
  static KemPolynomial _toNtt(KemPolynomial f) {
    kemNtt(f);
    return f;
  }

  /// Decodes a polynomial stored with 12 bits per coefficient and reduces
  /// every coefficient modulo q, as FIPS 203 specifies for `ByteDecode_12`.
  static KemPolynomial _decodeReduced(Uint8List input, int offset) {
    final f = kemByteDecode(input, offset, 12);
    for (var i = 0; i < kemN; i++) {
      f[i] = kemNormalize(f[i]);
    }
    return f;
  }
}
