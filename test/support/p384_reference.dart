// Textbook arithmetic on curve P-384 with BigInt, for the tests only.
//
// It follows the affine formulas with their special cases and makes no
// attempt to hide anything, which is why it lives under test/. The library
// is compared with it.

import 'dart:typed_data';

import 'hex.dart';

/// The prime p (NIST SP 800-186, section 3.2.1.4).
final BigInt referenceP =
    (BigInt.one << 384) -
    (BigInt.one << 128) -
    (BigInt.one << 96) +
    (BigInt.one << 32) -
    BigInt.one;

/// The order n of the group.
final BigInt referenceN = BigInt.parse(
  'ffffffffffffffffffffffffffffffffffffffffffffffff'
  'c7634d81f4372ddf581a0db248b0a77aecec196accc52973',
  radix: 16,
);

/// The coefficient b.
final BigInt referenceB = BigInt.parse(
  'b3312fa7e23ee7e4988e056be3f82d19181d9c6efe814112'
  '0314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef',
  radix: 16,
);

/// The base point G.
final ReferencePoint referenceG = (
  x: BigInt.parse(
    'aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b98'
    '59f741e082542a385502f25dbf55296c3a545e3872760ab7',
    radix: 16,
  ),
  y: BigInt.parse(
    '3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147c'
    'e9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f',
    radix: 16,
  ),
);

/// An affine point. `null` stands for the point at infinity.
typedef ReferencePoint = ({BigInt x, BigInt y});

/// Whether [point] satisfies `y^2 = x^3 - 3x + b`.
bool referenceIsOnCurve(ReferencePoint point) {
  final left = point.y * point.y % referenceP;
  final right =
      (point.x * point.x * point.x - BigInt.from(3) * point.x + referenceB) %
      referenceP;
  return left == right;
}

/// The opposite of [point].
ReferencePoint referenceNegate(ReferencePoint point) =>
    (x: point.x, y: (referenceP - point.y) % referenceP);

/// The sum of [p] and [q].
ReferencePoint? referenceAdd(ReferencePoint? p, ReferencePoint? q) {
  if (p == null) return q;
  if (q == null) return p;
  final BigInt slope;
  if (p.x == q.x) {
    if ((p.y + q.y) % referenceP == BigInt.zero) return null;
    slope =
        (BigInt.from(3) * p.x * p.x - BigInt.from(3)) *
        (BigInt.two * p.y).modInverse(referenceP) %
        referenceP;
  } else {
    slope = (q.y - p.y) * (q.x - p.x).modInverse(referenceP) % referenceP;
  }
  final x = (slope * slope - p.x - q.x) % referenceP;
  final y = (slope * (p.x - x) - p.y) % referenceP;
  return (x: x, y: y);
}

/// The product of [scalar] and [point], by double and add.
ReferencePoint? referenceMultiply(BigInt scalar, ReferencePoint? point) {
  ReferencePoint? result;
  var addend = point;
  var remaining = scalar;
  while (remaining > BigInt.zero) {
    if (remaining.isOdd) result = referenceAdd(result, addend);
    addend = referenceAdd(addend, addend);
    remaining >>= 1;
  }
  return result;
}

/// [value] as 48 big-endian bytes.
Uint8List bigToBytes(BigInt value) =>
    hexDecode(value.toRadixString(16).padLeft(96, '0'));

/// The big-endian integer in [bytes].
BigInt bytesToBig(List<int> bytes) =>
    bytes.isEmpty ? BigInt.zero : BigInt.parse(hexEncode(bytes), radix: 16);

/// The uncompressed encoding of [point]: the byte 4, x and y.
Uint8List referenceEncode(ReferencePoint point) =>
    Uint8List.fromList([4, ...bigToBytes(point.x), ...bigToBytes(point.y)]);
