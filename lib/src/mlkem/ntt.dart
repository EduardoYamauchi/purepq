import 'dart:typed_data';

import 'field.dart';
import 'params.dart';

/// A polynomial with [kemN] coefficients in the range `[0, q)`.
typedef KemPolynomial = Uint16List;

/// Primitive 256th root of unity modulo q (FIPS 203, section 4.3).
const int _rootOfUnity = 17;

/// `128^-1 mod q`, the scaling factor of the inverse transform.
const int _inverseOf128 = 3303;

/// Powers `17^BitRev7(i) mod q` used by the forward and inverse transforms.
final Uint16List _zetas = _buildZetas();

/// Powers `17^(2 * BitRev7(i) + 1) mod q` used when multiplying in the NTT
/// domain.
final Uint16List _gammas = Uint16List.fromList([
  for (final zeta in _zetas) kemReduce(kemReduce(zeta * zeta) * _rootOfUnity),
]);

Uint16List _buildZetas() {
  final powers = Uint16List(128);
  var power = 1;
  for (var exponent = 0; exponent < 128; exponent++) {
    powers[_reverseBits7(exponent)] = power;
    power = kemReduce(power * _rootOfUnity);
  }
  return powers;
}

int _reverseBits7(int value) {
  var reversed = 0;
  for (var bit = 0; bit < 7; bit++) {
    reversed |= ((value >> bit) & 1) << (6 - bit);
  }
  return reversed;
}

/// Replaces [f] with its number-theoretic transform (FIPS 203, algorithm 9).
void kemNtt(KemPolynomial f) {
  var zetaIndex = 1;
  for (var length = 128; length >= 2; length >>= 1) {
    for (var start = 0; start < kemN; start += 2 * length) {
      final zeta = _zetas[zetaIndex++];
      for (var j = start; j < start + length; j++) {
        final t = kemReduce(zeta * f[j + length]);
        f[j + length] = kemNormalize(f[j] - t + kemQ);
        f[j] = kemNormalize(f[j] + t);
      }
    }
  }
}

/// Replaces [f] with its inverse transform (FIPS 203, algorithm 10).
void kemInverseNtt(KemPolynomial f) {
  var zetaIndex = 127;
  for (var length = 2; length <= 128; length <<= 1) {
    for (var start = 0; start < kemN; start += 2 * length) {
      final zeta = _zetas[zetaIndex--];
      for (var j = start; j < start + length; j++) {
        final t = f[j];
        f[j] = kemNormalize(t + f[j + length]);
        f[j + length] = kemReduce(zeta * (f[j + length] - t + kemQ));
      }
    }
  }
  for (var i = 0; i < kemN; i++) {
    f[i] = kemReduce(f[i] * _inverseOf128);
  }
}

/// Adds the product of [f] and [g], both in the NTT domain, to [accumulator]
/// (FIPS 203, algorithms 11 and 12).
///
/// In the NTT domain a polynomial is 128 degree-one residues, so the product
/// is 128 independent multiplications modulo `X^2 - gamma`.
void kemMultiplyAndAdd(
  KemPolynomial accumulator,
  KemPolynomial f,
  KemPolynomial g,
) {
  for (var i = 0; i < 128; i++) {
    final a0 = f[2 * i];
    final a1 = f[2 * i + 1];
    final b0 = g[2 * i];
    final b1 = g[2 * i + 1];
    final c0 = kemReduce(a0 * b0 + kemReduce(a1 * b1) * _gammas[i]);
    final c1 = kemReduce(a0 * b1 + a1 * b0);
    accumulator[2 * i] = kemNormalize(accumulator[2 * i] + c0);
    accumulator[2 * i + 1] = kemNormalize(accumulator[2 * i + 1] + c1);
  }
}

/// Adds [g] to [f] coefficient by coefficient, in place.
void kemAdd(KemPolynomial f, KemPolynomial g) {
  for (var i = 0; i < kemN; i++) {
    f[i] = kemNormalize(f[i] + g[i]);
  }
}

/// Subtracts [g] from [f] coefficient by coefficient, in place.
void kemSubtract(KemPolynomial f, KemPolynomial g) {
  for (var i = 0; i < kemN; i++) {
    f[i] = kemNormalize(f[i] - g[i] + kemQ);
  }
}
