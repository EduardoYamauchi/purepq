/// Arithmetic modulo q for ML-DSA that never divides.
///
/// The time a processor takes to divide can depend on the operands, and in
/// ML-DSA the operands are secret. The functions here replace `%` and `~/`
/// with multiplications, shifts and masks, and they do not branch on the
/// values they handle.
///
/// A product of two residues needs 46 bits. That is more than the 32 bits
/// that shifts see on the web, so the usual integer Barrett reduction is not
/// portable. [dsaReduce] multiplies by the reciprocal of q in double
/// precision instead, which is exact enough because a double represents
/// every integer below 2^53.
library;

import 'params.dart';

/// The reciprocal of q, rounded to the nearest double.
const double _inverseOfQ = 1 / dsaQ;

/// Adding this to a value sets bit 24 exactly when the value is q or more.
const int _carryOffset = (1 << 24) - dsaQ;

/// Adding this to a residue sets bit 23 exactly when the residue is above
/// `(q - 1) / 2`, which is when its centered representative is negative.
const int _negativeOffset = (1 << 23) - ((dsaQ + 1) >> 1);

/// Subtracts q from [x] when [x] is q or more, for [x] in `[0, 2^24)`.
///
/// Here and below, the bit that decides is turned into a mask of all ones
/// or all zeros. It is not multiplied by the value it selects.
int _subtractQOnce(int x) => x - (dsaQ & -((x + _carryOffset) >> 24));

/// Maps [x] from `[0, 2q)` to its residue in `[0, q)`.
int dsaNormalize(int x) => _subtractQOnce(x);

/// Returns the residue of [x] modulo q for [x] in `[0, 2^52)`.
int dsaReduce(int x) {
  // The rounding error of the product is far below one, so the estimate is
  // the true quotient or off by one in either direction. Adding q moves the
  // remainder from [-q, 2q) to [0, 3q), and two conditional subtractions
  // bring it back to [0, q).
  final estimate = (x * _inverseOfQ).floor();
  return _subtractQOnce(_subtractQOnce(x - estimate * dsaQ + dsaQ));
}

/// Maps a signed [value] in `(-q, q)` to its residue in `[0, q)`.
int dsaFromSigned(int value) => _subtractQOnce(value + dsaQ);

/// Maps the residue [value] to its representative in `(-q/2, q/2]`.
int dsaCentered(int value) =>
    value - (dsaQ & -((value + _negativeOffset) >> 23));

/// The absolute value of the centered representative of the residue
/// [value].
int dsaMagnitude(int value) {
  final negative = (value + _negativeOffset) >> 23;
  // Selects q - value when the centered representative is negative.
  return value ^ (-negative & (value ^ (dsaQ - value)));
}
