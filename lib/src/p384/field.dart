/// Arithmetic modulo the prime of curve P-384,
/// `p = 2^384 - 2^128 - 2^96 + 2^32 - 1` (NIST SP 800-186, section 3.2.1.4).
///
/// A field element is 16 limbs of 24 bits, least significant first. No
/// `BigInt` is used.
///
/// Every intermediate value of a multiplication stays below 2^53, so the
/// code gives the same results in JavaScript, where integers are double
/// precision numbers. Shifts only see 32 bits there, so the part of a value
/// above its low 24 bits is taken with a multiplication by 2^-24 instead.
/// The ML-DSA arithmetic of this package uses double precision in a
/// similar way.
///
/// The functions run on secret values during a scalar multiplication. They
/// have no branch, no array index and no division that depends on the
/// value of an element. The exceptions are named in their documentation
/// and take public values only.
library;

import 'dart:typed_data';

/// Number of limbs of a field element.
const int p384Limbs = 16;

/// Length in bytes of an encoded field element.
const int p384FieldLength = 48;

const int _limbBits = 24;
const int _limbMask = 0xffffff;
const int _limbBase = 0x1000000;

/// 2^-24.
const double _inverseLimbBase = 1 / _limbBase;

/// A field element: [p384Limbs] limbs of 24 bits, least significant first.
typedef P384Element = Int32List;

/// Decodes 96 hexadecimal digits into limbs. Used for the public constants
/// of the curve only.
P384Element p384FromHex(String hex) {
  final bytes = Uint8List(p384FieldLength);
  for (var i = 0; i < p384FieldLength; i++) {
    bytes[i] = int.parse(hex.substring(2 * i, 2 * i + 2), radix: 16);
  }
  return p384FromBytes(bytes, 0);
}

/// The prime p.
final P384Element _p = p384FromHex(
  'ffffffffffffffffffffffffffffffffffffffffffffffff'
  'fffffffffffffffeffffffff0000000000000000ffffffff',
);

/// `R^2 mod p` for `R = 2^384`, the factor that takes a value into
/// Montgomery form. Computed by doubling 1 modulo p 768 times.
final P384Element _rSquared = () {
  final value = P384Element(p384Limbs)..[0] = 1;
  for (var i = 0; i < 2 * p384Limbs * _limbBits; i++) {
    p384Add(value, value, value);
  }
  return value;
}();

final P384Element _one = P384Element(p384Limbs)..[0] = 1;

/// The exponent p - 2 as bits, most significant first. It is public.
final List<int> _inversionExponent = () {
  // p - 2 differs from p in its lowest limb only.
  final limbs = P384Element.fromList(_p)..[0] -= 2;
  return [
    for (var limb = p384Limbs - 1; limb >= 0; limb--)
      for (var bit = _limbBits - 1; bit >= 0; bit--) (limbs[limb] >> bit) & 1,
  ];
}();

// Scratch space. Dart runs one isolate on one thread, and no function here
// calls back into user code, so sharing it is not a race.
final Int32List _factors = Int32List(3 * p384Limbs);
final Int32List _difference = Int32List(p384Limbs);

/// Reads the 48 big-endian bytes at [offset] of [bytes] as limbs.
///
/// The value is not reduced and not checked. Use [p384IsBelowModulus] on
/// values that come from outside.
P384Element p384FromBytes(Uint8List bytes, int offset) {
  final limbs = P384Element(p384Limbs);
  final end = offset + p384FieldLength - 1;
  for (var i = 0; i < p384Limbs; i++) {
    // Three bytes hold one limb.
    limbs[i] =
        bytes[end - 3 * i] |
        (bytes[end - 3 * i - 1] << 8) |
        (bytes[end - 3 * i - 2] << 16);
  }
  return limbs;
}

/// Writes [limbs] as 48 big-endian bytes at [offset] of [output].
void p384ToBytes(P384Element limbs, Uint8List output, int offset) {
  final end = offset + p384FieldLength - 1;
  for (var i = 0; i < p384Limbs; i++) {
    final limb = limbs[i];
    output[end - 3 * i] = limb & 0xff;
    output[end - 3 * i - 1] = (limb >> 8) & 0xff;
    output[end - 3 * i - 2] = limb >> 16;
  }
}

/// Subtracts p from [x] into [_difference] and returns the final borrow:
/// 1 when `x < p` and 0 otherwise.
int _subtractModulus(P384Element x) {
  final p = _p;
  final difference = _difference;
  var borrow = 0;
  for (var i = 0; i < p384Limbs; i++) {
    // The offset of 2^24 keeps the value positive.
    final value = x[i] + (1 << _limbBits) - p[i] - borrow;
    difference[i] = value & _limbMask;
    borrow = 1 - (value >> _limbBits);
  }
  return borrow;
}

/// Whether the limbs hold a value below p. For public values.
bool p384IsBelowModulus(P384Element x) => _subtractModulus(x) == 1;

/// Brings `carry * 2^384 + x`, a value below 2p, into the range `[0, p)`.
void _reduceOnce(P384Element x, int carry) {
  final borrow = _subtractModulus(x);
  // Subtract p when the value has a carry or does not borrow.
  final mask = _limbMask & -(carry | (1 - borrow));
  final difference = _difference;
  for (var i = 0; i < p384Limbs; i++) {
    x[i] ^= mask & (x[i] ^ difference[i]);
  }
}

/// Sets [out] to `a + b mod p`. [out] may be [a] or [b].
void p384Add(P384Element out, P384Element a, P384Element b) {
  var carry = 0;
  for (var i = 0; i < p384Limbs; i++) {
    final value = a[i] + b[i] + carry;
    out[i] = value & _limbMask;
    carry = value >> _limbBits;
  }
  _reduceOnce(out, carry);
}

/// Sets [out] to `a - b mod p`. [out] may be [a] or [b].
void p384Subtract(P384Element out, P384Element a, P384Element b) {
  var borrow = 0;
  for (var i = 0; i < p384Limbs; i++) {
    final value = a[i] + (1 << _limbBits) - b[i] - borrow;
    out[i] = value & _limbMask;
    borrow = 1 - (value >> _limbBits);
  }
  // Add p back when the subtraction borrowed.
  final mask = _limbMask & -borrow;
  final p = _p;
  var carry = 0;
  for (var i = 0; i < p384Limbs; i++) {
    final value = out[i] + (p[i] & mask) + carry;
    out[i] = value & _limbMask;
    carry = value >> _limbBits;
  }
}

/// Whether integers are double precision numbers, which is the case when
/// the code is compiled to JavaScript. There a shift only sees 32 bits.
const bool _integersAreDoubles = identical(0, 0.0);

/// The part of [value] above its low 24 bits, for a value from 0 to 2^53.
///
/// On the Dart VM, in native code and in WebAssembly this is a shift. In
/// JavaScript it is a multiplication by 2^-24, which only changes the
/// exponent of the number and is exact, followed by dropping the fraction.
int _high(int value) => _integersAreDoubles
    ? (value * _inverseLimbBase).toInt()
    : value >> _limbBits;

/// Sets [out] to `a * b / R mod p` for `R = 2^384`, the Montgomery product.
/// [out] may be [a] or [b].
///
/// When both inputs are in Montgomery form, so is the result.
///
/// The product is computed one column at a time, and the Montgomery
/// reduction is folded into the same pass. Column `k` receives the products
/// `a[i] * b[k - i]` and the products `factor[i] * p[k - i]`, where
/// `factor[i]` is the multiple of p that cleared column `i`. That is at
/// most 16 products of the first kind and the equivalent of 13 of the
/// second, each below 2^48, and a carry below 2^30, so a column stays
/// below 2^53.
void p384Multiply(P384Element out, P384Element a, P384Element b) {
  final factors = _factors;
  var column = 0;
  var window = 0;
  for (var k = 0; k < p384Limbs; k++) {
    for (var i = 0; i <= k; i++) {
      column += a[i] * b[k - i];
    }
    window += factors[k + 10] - factors[k];
    column += _reduction(factors, k, window);
    // The lowest limb of p is 2^24 - 1, so the multiple of p that clears
    // the column is the low limb of the column itself. Adding
    // factor * (2^24 - 1) and dropping the low limb leaves carry + factor.
    final carry = _high(column);
    final factor = column - carry * _limbBase;
    factors[k + p384Limbs] = factor;
    column = carry + factor;
  }
  for (var k = p384Limbs; k < 2 * p384Limbs; k++) {
    for (var i = k - p384Limbs + 1; i < p384Limbs; i++) {
      column += a[i] * b[k - i];
    }
    window += factors[k + 10] - factors[k];
    column += _reduction(factors, k, window);
    // Writing here is fine when out is a or b: the columns still to come
    // read limbs above this one only.
    final carry = _high(column);
    out[k - p384Limbs] = column - carry * _limbBase;
    column = carry;
  }
  _reduceOnce(out, column);
}

/// Sets [out] to `a * a / R mod p`, the Montgomery square. [out] may be
/// [a].
///
/// The same as [p384Multiply] with both inputs equal, with each product of
/// two different limbs computed once and doubled.
void p384Square(P384Element out, P384Element a) {
  final factors = _factors;
  var column = 0;
  var window = 0;
  for (var k = 0; k < p384Limbs; k++) {
    var pairs = 0;
    for (var i = 0; i < k - i; i++) {
      pairs += a[i] * a[k - i];
    }
    final middle = a[k >> 1] * a[k >> 1];
    // 1 - (k & 1) is 1 for the even columns, which have a middle term.
    column += 2 * pairs + middle * (1 - (k & 1));
    window += factors[k + 10] - factors[k];
    column += _reduction(factors, k, window);
    final carry = _high(column);
    final factor = column - carry * _limbBase;
    factors[k + p384Limbs] = factor;
    column = carry + factor;
  }
  for (var k = p384Limbs; k < 2 * p384Limbs; k++) {
    var pairs = 0;
    for (var i = k - p384Limbs + 1; i < k - i; i++) {
      pairs += a[i] * a[k - i];
    }
    final middle = a[k >> 1] * a[k >> 1];
    column += 2 * pairs + middle * (1 - (k & 1));
    window += factors[k + 10] - factors[k];
    column += _reduction(factors, k, window);
    final carry = _high(column);
    out[k - p384Limbs] = column - carry * _limbBase;
    column = carry;
  }
  _reduceOnce(out, column);
}

/// The products `factor[i] * p[k - i]` of column [k] for `i < k`.
///
/// Ten limbs of p are 2^24 - 1 next to each other, so their part of the sum
/// is one multiplication of a running total. [factors] holds `factor[i]`
/// at index `i + 16`, with zeros on both sides, which makes every index
/// valid without a branch. [window] is the sum of `factor[k - 6]` to
/// `factor[k - 15]`, kept up to date by the caller.
///
/// ```text
/// limb of p   0         1         2, 3   4         5         6 to 15
/// value       0xffffff  0x0000ff  0      0xffffff  0xfffeff  0xffffff
/// ```
int _reduction(Int32List factors, int k, int window) =>
    _limbMask * (factors[k + 12] + window) +
    0xff * factors[k + 15] +
    0xfffeff * factors[k + 11];

/// Sets [out] to [a] in Montgomery form. [out] may be [a].
void p384ToMontgomery(P384Element out, P384Element a) =>
    p384Multiply(out, a, _rSquared);

/// Sets [out] to the plain value of [a], which is in Montgomery form.
/// [out] may be [a].
void p384FromMontgomery(P384Element out, P384Element a) =>
    p384Multiply(out, a, _one);

/// Sets [out] to the inverse of [a], both in Montgomery form, as
/// `a^(p-2)`. The inverse of zero is zero. [out] may be [a].
///
/// The loop branches on the bits of the exponent, which is public.
void p384Invert(P384Element out, P384Element a) {
  final base = P384Element.fromList(a);
  final result = P384Element(p384Limbs);
  p384ToMontgomery(result, _one);
  for (final bit in _inversionExponent) {
    p384Square(result, result);
    if (bit == 1) p384Multiply(result, result, base);
  }
  out.setAll(0, result);
}

/// 1 when every limb of [a] is zero and 0 otherwise.
int p384IsZero(P384Element a) {
  var bits = 0;
  for (var i = 0; i < p384Limbs; i++) {
    bits |= a[i];
  }
  return 1 - ((bits + _limbMask) >> _limbBits);
}

/// Exchanges [a] and [b] when [swap] is 1 and leaves them when it is 0.
void p384ConditionalSwap(P384Element a, P384Element b, int swap) {
  final mask = _limbMask & -swap;
  for (var i = 0; i < p384Limbs; i++) {
    final difference = mask & (a[i] ^ b[i]);
    a[i] ^= difference;
    b[i] ^= difference;
  }
}
