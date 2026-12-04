/// The group of curve P-384, `y^2 = x^3 - 3x + b` over the field of
/// `field.dart` (NIST SP 800-186, section 3.2.1.4).
///
/// Points are in projective coordinates `(X : Y : Z)`, with the point at
/// infinity as `(0 : 1 : 0)`. One addition law serves every pair of points,
/// including a point with itself and the point at infinity, so the scalar
/// multiplication has no special cases to branch on.
library;

import 'dart:typed_data';

import 'field.dart';

/// Length in bytes of a scalar.
const int p384ScalarLength = 48;

const int _scalarBits = 8 * p384ScalarLength;

/// The order n of the group, big-endian. It is prime and the cofactor is 1.
final Uint8List p384Order = _bytesFromHex(
  'ffffffffffffffffffffffffffffffffffffffffffffffff'
  'c7634d81f4372ddf581a0db248b0a77aecec196accc52973',
);

/// The coefficient b of the curve, in Montgomery form.
final P384Element _b = _montgomeryFromHex(
  'b3312fa7e23ee7e4988e056be3f82d19181d9c6efe814112'
  '0314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef',
);

/// The base point G.
final P384Point p384Generator = P384Point.fromAffine(
  p384FromHex(
    'aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b98'
    '59f741e082542a385502f25dbf55296c3a545e3872760ab7',
  ),
  p384FromHex(
    '3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147c'
    'e9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f',
  ),
);

/// 1 in Montgomery form.
final P384Element _one = _montgomeryFromHex('${'0' * 95}1');

Uint8List _bytesFromHex(String hex) {
  final bytes = Uint8List(p384ScalarLength);
  p384ToBytes(p384FromHex(hex), bytes, 0);
  return bytes;
}

P384Element _montgomeryFromHex(String hex) {
  final value = p384FromHex(hex);
  p384ToMontgomery(value, value);
  return value;
}

/// A point of the curve in projective coordinates. The coordinates are in
/// Montgomery form.
final class P384Point {
  P384Point._(this._x, this._y, this._z);

  /// The point at infinity, the neutral element of the group.
  factory P384Point.infinity() => P384Point._(
    P384Element(p384Limbs),
    P384Element.fromList(_one),
    P384Element(p384Limbs),
  );

  /// The point with the affine coordinates [x] and [y], given as plain
  /// values below p. The caller must have checked that it is on the curve.
  factory P384Point.fromAffine(P384Element x, P384Element y) {
    final point = P384Point._(
      P384Element(p384Limbs),
      P384Element(p384Limbs),
      P384Element.fromList(_one),
    );
    p384ToMontgomery(point._x, x);
    p384ToMontgomery(point._y, y);
    return point;
  }

  final P384Element _x;
  final P384Element _y;
  final P384Element _z;

  /// A copy that shares no storage with this point.
  P384Point copy() => P384Point._(
    P384Element.fromList(_x),
    P384Element.fromList(_y),
    P384Element.fromList(_z),
  );

  /// 1 when this is the point at infinity and 0 otherwise.
  int get isInfinity => p384IsZero(_z);

  /// Writes the affine coordinates x and y as 48 big-endian bytes each at
  /// [offset] of [output]. The point at infinity has no affine coordinates
  /// and gives zeros, so check [isInfinity] first.
  void writeAffine(Uint8List output, int offset) {
    final inverse = P384Element(p384Limbs);
    final value = P384Element(p384Limbs);
    p384Invert(inverse, _z);
    p384Multiply(value, _x, inverse);
    p384FromMontgomery(value, value);
    p384ToBytes(value, output, offset);
    p384Multiply(value, _y, inverse);
    p384FromMontgomery(value, value);
    p384ToBytes(value, output, offset + p384FieldLength);
  }
}

/// Whether the plain values [x] and [y], both below p, satisfy the curve
/// equation. For public values.
bool p384IsOnCurve(P384Element x, P384Element y) {
  final mx = P384Element(p384Limbs);
  final my = P384Element(p384Limbs);
  p384ToMontgomery(mx, x);
  p384ToMontgomery(my, y);

  final left = P384Element(p384Limbs);
  p384Square(left, my);

  // x^3 - 3x + b
  final right = P384Element(p384Limbs);
  p384Square(right, mx);
  p384Multiply(right, right, mx);
  p384Subtract(right, right, mx);
  p384Subtract(right, right, mx);
  p384Subtract(right, right, mx);
  p384Add(right, right, _b);

  p384Subtract(left, left, right);
  return p384IsZero(left) == 1;
}

// Scratch space of the addition. See the note in field.dart.
final P384Element _t0 = P384Element(p384Limbs);
final P384Element _t1 = P384Element(p384Limbs);
final P384Element _a = P384Element(p384Limbs);
final P384Element _bb = P384Element(p384Limbs);
final P384Element _c = P384Element(p384Limbs);
final P384Element _d = P384Element(p384Limbs);
final P384Element _e = P384Element(p384Limbs);
final P384Element _f = P384Element(p384Limbs);
final P384Element _u = P384Element(p384Limbs);
final P384Element _v = P384Element(p384Limbs);
final P384Element _w = P384Element(p384Limbs);
final P384Element _s = P384Element(p384Limbs);

/// Sets [t] to three times [t].
void _triple(P384Element t) {
  p384Add(_t1, t, t);
  p384Add(t, _t1, t);
}

/// Sets [out] to `p + q`. [out] may be [p] or [q], and [p] may be [q].
///
/// This is the complete addition law for prime order curves in short
/// Weierstrass form of Renes, Costello and Batina
/// (<https://eprint.iacr.org/2015/1060>), written out for `a = -3`:
///
/// ```text
/// A = X1 X2            D = X1 Y2 + X2 Y1      U = B + 3 (E - b C)
/// B = Y1 Y2            E = X1 Z2 + X2 Z1      V = B - 3 (E - b C)
/// C = Z1 Z2            F = Y1 Z2 + Y2 Z1      W = 3 (b E - A - 3 C)
///                                             S = 3 (A - C)
/// X3 = D U - F W       Y3 = S W + U V         Z3 = F V + D S
/// ```
///
/// It holds for every pair of points of the group, so there is no branch
/// on whether the points are equal, opposite or at infinity. The tests
/// compare it with the textbook affine formulas in those cases.
void p384PointAdd(P384Point out, P384Point p, P384Point q) {
  p384Multiply(_a, p._x, q._x);
  p384Multiply(_bb, p._y, q._y);
  p384Multiply(_c, p._z, q._z);

  // D = (X1 + Y1)(X2 + Y2) - A - B
  p384Add(_t0, p._x, p._y);
  p384Add(_t1, q._x, q._y);
  p384Multiply(_d, _t0, _t1);
  p384Subtract(_d, _d, _a);
  p384Subtract(_d, _d, _bb);

  // E = (X1 + Z1)(X2 + Z2) - A - C
  p384Add(_t0, p._x, p._z);
  p384Add(_t1, q._x, q._z);
  p384Multiply(_e, _t0, _t1);
  p384Subtract(_e, _e, _a);
  p384Subtract(_e, _e, _c);

  // F = (Y1 + Z1)(Y2 + Z2) - B - C
  p384Add(_t0, p._y, p._z);
  p384Add(_t1, q._y, q._z);
  p384Multiply(_f, _t0, _t1);
  p384Subtract(_f, _f, _bb);
  p384Subtract(_f, _f, _c);

  _finishAddition(out);
}

/// Sets [out] to `p + p`. [out] may be [p].
///
/// The same law as [p384PointAdd] with both points equal, which turns
/// three of its products into squares: `A = X^2`, `B = Y^2`, `C = Z^2`,
/// `D = 2 X Y`, `E = 2 X Z` and `F = 2 Y Z`.
void p384PointDouble(P384Point out, P384Point p) {
  p384Square(_a, p._x);
  p384Square(_bb, p._y);
  p384Square(_c, p._z);

  p384Multiply(_d, p._x, p._y);
  p384Add(_d, _d, _d);
  p384Multiply(_e, p._x, p._z);
  p384Add(_e, _e, _e);
  p384Multiply(_f, p._y, p._z);
  p384Add(_f, _f, _f);

  _finishAddition(out);
}

/// Computes the sum from the values A to F in the scratch space.
void _finishAddition(P384Point out) {
  // W = 3 (b E - A - 3 C)
  p384Multiply(_w, _b, _e);
  p384Subtract(_w, _w, _a);
  p384Subtract(_w, _w, _c);
  p384Subtract(_w, _w, _c);
  p384Subtract(_w, _w, _c);
  _triple(_w);

  // U = B + 3 (E - b C) and V = B - 3 (E - b C)
  p384Multiply(_t0, _b, _c);
  p384Subtract(_t0, _e, _t0);
  _triple(_t0);
  p384Add(_u, _bb, _t0);
  p384Subtract(_v, _bb, _t0);

  // S = 3 (A - C)
  p384Subtract(_s, _a, _c);
  _triple(_s);

  // X3 = D U - F W
  p384Multiply(_t0, _d, _u);
  p384Multiply(_a, _f, _w);
  p384Subtract(out._x, _t0, _a);

  // Y3 = S W + U V
  p384Multiply(_t0, _s, _w);
  p384Multiply(_a, _u, _v);
  p384Add(out._y, _t0, _a);

  // Z3 = F V + D S
  p384Multiply(_t0, _f, _v);
  p384Multiply(_a, _d, _s);
  p384Add(out._z, _t0, _a);
}

/// Returns `scalar * point` for a 48-byte big-endian [scalar].
///
/// This is a Montgomery ladder. Every bit of the scalar, leading zeros
/// included, costs one addition and one doubling, and the bit only decides
/// a masked exchange of the two working points.
P384Point p384ScalarMultiply(Uint8List scalar, P384Point point) {
  final r0 = P384Point.infinity();
  final r1 = point.copy();
  var swap = 0;
  for (var i = _scalarBits - 1; i >= 0; i--) {
    final bit = (scalar[p384ScalarLength - 1 - (i >> 3)] >> (i & 7)) & 1;
    swap ^= bit;
    _conditionalSwap(r0, r1, swap);
    swap = bit;
    p384PointAdd(r1, r0, r1);
    p384PointDouble(r0, r0);
  }
  _conditionalSwap(r0, r1, swap);
  return r0;
}

void _conditionalSwap(P384Point p, P384Point q, int swap) {
  p384ConditionalSwap(p._x, q._x, swap);
  p384ConditionalSwap(p._y, q._y, swap);
  p384ConditionalSwap(p._z, q._z, swap);
}
