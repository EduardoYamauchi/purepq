/// Arithmetic modulo q for ML-KEM that never divides.
///
/// The time a processor takes to divide can depend on the operands, and in
/// ML-KEM the operands are secret. That is the weakness published as
/// KyberSlash. The functions here replace `%` and `~/` with a multiplication
/// by a precomputed constant followed by shifts (Barrett reduction).
///
/// Every intermediate value stays below 2^31, so the shifts behave the same
/// on the Dart VM and on the web, where they only see 32 bits.
library;

import 'params.dart';

/// `floor(2^27 / q)`, the Barrett constant.
const int _barrettMultiplier = 40317;

/// Distance from q to the next power of two, `2^12 - q`.
///
/// Adding it to a value sets bit 12 exactly when the value is q or more.
const int _carryOffset = (1 << 12) - kemQ;

/// Maps [x] from `[0, 2q)` to its residue in `[0, q)`.
///
/// The bit that says whether to subtract q is turned into a mask of all
/// ones or all zeros. It is not multiplied by q.
int kemNormalize(int x) => x - (kemQ & -((x + _carryOffset) >> 12));

/// Returns `floor(x / q)` for [x] in `[0, 2^25)`.
int kemQuotient(int x) {
  // Multiplying the top bits of x by 2^27 / q gives the quotient or one
  // less, so the remainder below lies in [0, 2q).
  final estimate = ((x >> 10) * _barrettMultiplier) >> 17;
  final remainder = x - estimate * kemQ;
  return estimate + ((remainder + _carryOffset) >> 12);
}

/// Returns the residue of [x] modulo q for [x] in `[0, 2^25)`.
///
/// The bound covers every sum of two products of residues, the largest
/// value the algorithms of FIPS 203 produce.
int kemReduce(int x) => x - kemQuotient(x) * kemQ;
