import 'dart:typed_data';

import '../internal/keccak.dart';
import 'codec.dart';
import 'field.dart';
import 'ntt.dart';
import 'params.dart';

/// Expands the seed [rho] into the public matrix, already in the NTT domain
/// (FIPS 204, algorithm 32).
///
/// The entry in row `r` and column `s` is stored at index `r * l + s`.
List<DsaPolynomial> dsaExpandMatrix(DsaParameters parameters, Uint8List rho) =>
    [
      for (var r = 0; r < parameters.k; r++)
        for (var s = 0; s < parameters.l; s++) _sampleUniform(rho, s, r),
    ];

/// Samples a uniformly random polynomial in the NTT domain by rejection
/// sampling from SHAKE128 (FIPS 204, algorithm 30).
DsaPolynomial _sampleUniform(Uint8List rho, int column, int row) {
  final xof = KeccakSponge.shake128()
    ..absorb(rho)
    ..absorb([column, row]);
  final a = DsaPolynomial(dsaN);
  var count = 0;
  while (count < dsaN) {
    // One SHAKE128 block holds 56 candidate triples.
    final block = xof.squeeze(168);
    for (var offset = 0; offset < 168 && count < dsaN; offset += 3) {
      // A 23-bit little-endian integer, accepted when it is below q
      // (FIPS 204, algorithm 14).
      final candidate =
          block[offset] |
          (block[offset + 1] << 8) |
          ((block[offset + 2] & 0x7f) << 16);
      if (candidate < dsaQ) a[count++] = candidate;
    }
  }
  return a;
}

/// Expands the seed [rhoPrime] into the secret vectors `s1` and `s2`, with
/// coefficients in `[-eta, eta]` (FIPS 204, algorithm 33).
(List<DsaPolynomial>, List<DsaPolynomial>) dsaExpandSecrets(
  DsaParameters parameters,
  Uint8List rhoPrime,
) => (
  [
    for (var r = 0; r < parameters.l; r++)
      _sampleBounded(parameters.eta, rhoPrime, r),
  ],
  [
    for (var r = 0; r < parameters.k; r++)
      _sampleBounded(parameters.eta, rhoPrime, parameters.l + r),
  ],
);

/// Samples a polynomial with coefficients in `[-eta, eta]` by rejection
/// sampling from SHAKE256 (FIPS 204, algorithm 31).
DsaPolynomial _sampleBounded(int eta, Uint8List rhoPrime, int nonce) {
  final xof = KeccakSponge.shake256()
    ..absorb(rhoPrime)
    ..absorb([nonce & 0xff, nonce >> 8]);
  // Half bytes at or above this value are rejected (FIPS 204, algorithm 15).
  final limit = eta == 2 ? 15 : 9;
  final a = DsaPolynomial(dsaN);
  var count = 0;
  while (count < dsaN) {
    final block = xof.squeeze(136);
    for (var offset = 0; offset < 136 && count < dsaN; offset++) {
      final low = block[offset] & 0x0f;
      final high = block[offset] >> 4;
      if (low < limit) a[count++] = _coefficientFromHalfByte(eta, low);
      if (high < limit && count < dsaN) {
        a[count++] = _coefficientFromHalfByte(eta, high);
      }
    }
  }
  return a;
}

/// Maps an accepted half byte to a residue (FIPS 204, algorithm 15).
///
/// For eta = 2 the result is `2 - (b mod 5)` with b below 15. For eta = 4 it
/// is `4 - b` with b below 9.
int _coefficientFromHalfByte(int eta, int b) {
  if (eta == 4) return dsaFromSigned(4 - b);
  // (b * 205) >> 10 is floor(b / 5) for every b below 15.
  final remainder = b - ((b * 205) >> 10) * 5;
  return dsaFromSigned(2 - remainder);
}

/// Expands the seed [rho] into the mask vector `y`, with coefficients in
/// `(-gamma1, gamma1]` (FIPS 204, algorithm 34).
///
/// [counter] is the value `kappa` of the signing loop.
List<DsaPolynomial> dsaExpandMask(
  DsaParameters parameters,
  Uint8List rho,
  int counter,
) => [
  for (var r = 0; r < parameters.l; r++)
    dsaDecodeMask(
      parameters,
      shake256([
        rho,
        [(counter + r) & 0xff, (counter + r) >> 8],
      ], (dsaN * parameters.zBits) >> 3),
    ),
];

/// Derives the challenge polynomial from the commitment hash
/// (FIPS 204, algorithm 29).
///
/// The result has exactly `tau` coefficients equal to 1 or -1 and all others
/// equal to 0.
DsaPolynomial dsaSampleInBall(
  DsaParameters parameters,
  Uint8List commitmentHash,
) {
  final tau = parameters.tau;
  final xof = KeccakSponge.shake256()..absorb(commitmentHash);
  final signs = xof.squeeze(8);
  final c = DsaPolynomial(dsaN);
  for (var i = dsaN - tau; i < dsaN; i++) {
    int j;
    do {
      j = xof.squeeze(1)[0];
    } while (j > i);
    c[i] = c[j];
    final signIndex = i + tau - dsaN;
    final negative = (signs[signIndex >> 3] >> (signIndex & 7)) & 1;
    c[j] = negative == 1 ? dsaQ - 1 : 1;
  }
  return c;
}
