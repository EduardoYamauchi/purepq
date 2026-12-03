/// Parameters of ML-DSA (FIPS 204, section 4).
library;

/// Number of coefficients in a polynomial.
const int dsaN = 256;

/// The prime modulus of the coefficient field, `2^23 - 2^13 + 1`.
const int dsaQ = 8380417;

/// Number of low-order bits dropped from the public vector `t`.
const int dsaD = 13;

/// Length in bytes of the seeds and of the randomizer `rnd`.
const int dsaSeedLength = 32;

/// Length in bytes of the public key hash `tr`, of the message representative
/// `mu` and of the private random seed.
const int dsaDigestLength = 64;

/// Bits per coefficient of the public vector `t1`, `bitlen(q - 1) - d`.
const int dsaT1Bits = 10;

/// One of the parameter sets that FIPS 204 approves (table 1).
///
/// The algorithms take the parameter set as an argument, so the three
/// strengths share one implementation. The fields hold the values of the
/// table. The getters hold what the standard derives from them.
final class DsaParameters {
  const DsaParameters._({
    required this.name,
    required this.k,
    required this.l,
    required this.eta,
    required this.tau,
    required this.lambda,
    required this.gamma1Bits,
    required this.gamma2,
    required this.highPartCount,
    required this.omega,
  });

  /// ML-DSA-44, security category 2.
  static const DsaParameters mlDsa44 = DsaParameters._(
    name: 'ML-DSA-44',
    k: 4,
    l: 4,
    eta: 2,
    tau: 39,
    lambda: 128,
    gamma1Bits: 17,
    gamma2: 95232,
    highPartCount: 44,
    omega: 80,
  );

  /// ML-DSA-65, security category 3.
  static const DsaParameters mlDsa65 = DsaParameters._(
    name: 'ML-DSA-65',
    k: 6,
    l: 5,
    eta: 4,
    tau: 49,
    lambda: 192,
    gamma1Bits: 19,
    gamma2: 261888,
    highPartCount: 16,
    omega: 55,
  );

  /// ML-DSA-87, security category 5.
  static const DsaParameters mlDsa87 = DsaParameters._(
    name: 'ML-DSA-87',
    k: 8,
    l: 7,
    eta: 2,
    tau: 60,
    lambda: 256,
    gamma1Bits: 19,
    gamma2: 261888,
    highPartCount: 16,
    omega: 75,
  );

  /// The three parameter sets, weakest first.
  static const List<DsaParameters> values = [mlDsa44, mlDsa65, mlDsa87];

  /// The name FIPS 204 gives to the parameter set.
  final String name;

  /// Number of rows of the public matrix.
  final int k;

  /// Number of columns of the public matrix.
  final int l;

  /// Bound on the coefficients of the secret vectors, 2 or 4.
  final int eta;

  /// Number of non-zero coefficients in the challenge polynomial.
  final int tau;

  /// Collision strength of the commitment hash in bits.
  final int lambda;

  /// Base-2 logarithm of gamma1, 17 or 19.
  final int gamma1Bits;

  /// Low-order rounding range, `(q - 1) / 88` or `(q - 1) / 32`.
  final int gamma2;

  /// Number of distinct high parts, `(q - 1) / (2 * gamma2)`: 44 or 16.
  final int highPartCount;

  /// Maximum number of hint bits in a signature.
  final int omega;

  /// Length in bytes of the commitment hash, `lambda / 4`.
  int get commitmentHashLength => lambda >> 2;

  /// Coefficient range of the mask vector `y`, `2^17` or `2^19`.
  int get gamma1 => 1 << gamma1Bits;

  /// Bound `tau * eta` on the coefficients of the challenge times a secret.
  int get beta => tau * eta;

  /// Bits per coefficient of the secret vectors `s1` and `s2`,
  /// `bitlen(2 * eta)`: 3 or 4.
  int get etaBits => (2 * eta).bitLength;

  /// Bits per coefficient of the response vector `z`,
  /// `1 + bitlen(gamma1 - 1)`: 18 or 20.
  int get zBits => gamma1Bits + 1;

  /// Bits per coefficient of the commitment `w1`,
  /// `bitlen((q - 1) / (2 * gamma2) - 1)`: 6 or 4.
  int get w1Bits => (highPartCount - 1).bitLength;

  /// Length in bytes of a public key.
  int get publicKeyLength => dsaSeedLength + k * ((dsaN * dsaT1Bits) >> 3);

  /// Length in bytes of a private key.
  int get privateKeyLength =>
      2 * dsaSeedLength +
      dsaDigestLength +
      (l + k) * ((dsaN * etaBits) >> 3) +
      k * ((dsaN * dsaD) >> 3);

  /// Length in bytes of a signature.
  int get signatureLength =>
      commitmentHashLength + l * ((dsaN * zBits) >> 3) + omega + k;
}
