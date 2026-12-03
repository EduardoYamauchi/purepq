import 'dart:typed_data';

import 'field.dart';
import 'params.dart';

/// A polynomial with [dsaN] coefficients in the range `[0, q)`.
///
/// Negative values are always stored as their residue modulo q. Products of
/// two residues stay below 2^46, which is exact both in the 64-bit integers
/// of the Dart VM and in the doubles that back integers on the web.
typedef DsaPolynomial = Int32List;

/// Primitive 512th root of unity modulo q (FIPS 204, section 2.5).
const int _rootOfUnity = 1753;

/// `256^-1 mod q`, the scaling factor of the inverse transform.
const int _inverseOf256 = 8347681;

/// Powers `1753^BitRev8(i) mod q` (FIPS 204, appendix B).
final Int32List _zetas = _buildZetas();

Int32List _buildZetas() {
  final powers = Int32List(dsaN);
  var power = 1;
  for (var exponent = 0; exponent < dsaN; exponent++) {
    powers[_reverseBits8(exponent)] = power;
    power = dsaReduce(power * _rootOfUnity);
  }
  return powers;
}

int _reverseBits8(int value) {
  var reversed = 0;
  for (var bit = 0; bit < 8; bit++) {
    reversed |= ((value >> bit) & 1) << (7 - bit);
  }
  return reversed;
}

/// Replaces [w] with its number-theoretic transform (FIPS 204, algorithm 41)
/// and returns it.
DsaPolynomial dsaNtt(DsaPolynomial w) {
  var zetaIndex = 0;
  for (var length = 128; length >= 1; length >>= 1) {
    for (var start = 0; start < dsaN; start += 2 * length) {
      final zeta = _zetas[++zetaIndex];
      for (var j = start; j < start + length; j++) {
        final t = dsaReduce(zeta * w[j + length]);
        w[j + length] = dsaNormalize(w[j] - t + dsaQ);
        w[j] = dsaNormalize(w[j] + t);
      }
    }
  }
  return w;
}

/// Replaces [w] with its inverse transform (FIPS 204, algorithm 42) and
/// returns it.
DsaPolynomial dsaInverseNtt(DsaPolynomial w) {
  var zetaIndex = dsaN;
  for (var length = 1; length < dsaN; length <<= 1) {
    for (var start = 0; start < dsaN; start += 2 * length) {
      final zeta = dsaQ - _zetas[--zetaIndex];
      for (var j = start; j < start + length; j++) {
        final t = w[j];
        w[j] = dsaNormalize(t + w[j + length]);
        w[j + length] = dsaReduce(zeta * (t - w[j + length] + dsaQ));
      }
    }
  }
  for (var i = 0; i < dsaN; i++) {
    w[i] = dsaReduce(w[i] * _inverseOf256);
  }
  return w;
}

/// Adds the coefficient-wise product of [a] and [b], both in the NTT domain,
/// to [accumulator] (FIPS 204, algorithm 45).
void dsaMultiplyAndAdd(
  DsaPolynomial accumulator,
  DsaPolynomial a,
  DsaPolynomial b,
) {
  for (var i = 0; i < dsaN; i++) {
    accumulator[i] = dsaReduce(accumulator[i] + a[i] * b[i]);
  }
}

/// Returns the coefficient-wise product of [a] and [b], both in the NTT
/// domain.
DsaPolynomial dsaMultiply(DsaPolynomial a, DsaPolynomial b) {
  final product = DsaPolynomial(dsaN);
  for (var i = 0; i < dsaN; i++) {
    product[i] = dsaReduce(a[i] * b[i]);
  }
  return product;
}

/// Whether any coefficient of [w] has absolute value [bound] or more, taking
/// each residue as its centered representative.
///
/// Returning at the first such coefficient reveals its position, which is
/// independent of the private key. The comparison does not reveal its sign.
bool dsaExceeds(DsaPolynomial w, int bound) {
  for (var i = 0; i < dsaN; i++) {
    if (dsaMagnitude(w[i]) >= bound) return true;
  }
  return false;
}
