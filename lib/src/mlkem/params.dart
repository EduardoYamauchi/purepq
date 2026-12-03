/// Parameters of ML-KEM (FIPS 203, section 8).
library;

/// Number of coefficients in a polynomial.
const int kemN = 256;

/// The prime modulus of the coefficient field.
const int kemQ = 3329;

/// Width of the centered binomial distribution for the noise `e1` and `e2`
/// of encryption.
///
/// Table 2 of FIPS 203 gives the same value to every parameter set.
const int kemEta2 = 2;

/// Length in bytes of a seed, a message and a shared secret.
const int kemSymmetricLength = 32;

/// Length in bytes of one polynomial encoded with 12 bits per coefficient.
const int kemPolynomialLength = 384;

/// One of the parameter sets that FIPS 203 approves (table 2).
///
/// The algorithms take the parameter set as an argument, so the three
/// strengths share one implementation.
final class KemParameters {
  const KemParameters._(this.name, this.k, this.eta1, this.du, this.dv);

  /// ML-KEM-512, security category 1.
  static const KemParameters mlKem512 = KemParameters._(
    'ML-KEM-512',
    2,
    3,
    10,
    4,
  );

  /// ML-KEM-768, security category 3.
  static const KemParameters mlKem768 = KemParameters._(
    'ML-KEM-768',
    3,
    2,
    10,
    4,
  );

  /// ML-KEM-1024, security category 5.
  static const KemParameters mlKem1024 = KemParameters._(
    'ML-KEM-1024',
    4,
    2,
    11,
    5,
  );

  /// The three parameter sets, weakest first.
  static const List<KemParameters> values = [mlKem512, mlKem768, mlKem1024];

  /// The name FIPS 203 gives to the parameter set.
  final String name;

  /// Dimension of the module, which is the number of polynomials in a vector.
  final int k;

  /// Width of the centered binomial distribution for the secret `s`, the
  /// noise `e` of key generation and the vector `y` of encryption.
  final int eta1;

  /// Bits kept per coefficient when compressing the vector `u`.
  final int du;

  /// Bits kept per coefficient when compressing the polynomial `v`.
  final int dv;

  /// Length in bytes of the K-PKE decryption key inside a decapsulation key,
  /// `384 * k`.
  int get pkeDecryptionKeyLength => kemPolynomialLength * k;

  /// Length in bytes of an encapsulation key, `384 * k + 32`.
  int get encapsulationKeyLength => pkeDecryptionKeyLength + kemSymmetricLength;

  /// Length in bytes of a decapsulation key, `768 * k + 96`.
  int get decapsulationKeyLength =>
      pkeDecryptionKeyLength + encapsulationKeyLength + 2 * kemSymmetricLength;

  /// Length in bytes of one compressed polynomial of the vector `u`.
  int get compressedULength => (kemN * du) >> 3;

  /// Length in bytes of the compressed polynomial `v`.
  int get compressedVLength => (kemN * dv) >> 3;

  /// Length in bytes of a ciphertext, `32 * (du * k + dv)`.
  int get ciphertextLength => compressedULength * k + compressedVLength;
}
