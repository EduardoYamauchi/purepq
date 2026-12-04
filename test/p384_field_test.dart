// The field arithmetic of P-384 compared with BigInt.

import 'dart:math';
import 'dart:typed_data';

import 'package:purepq/src/p384/field.dart';
import 'package:test/test.dart';

import 'support/p384_reference.dart';

final BigInt _p = referenceP;
final BigInt _r = BigInt.one << 384;

P384Element _element(BigInt value) => p384FromBytes(bigToBytes(value), 0);

BigInt _value(P384Element element) {
  final bytes = Uint8List(p384FieldLength);
  p384ToBytes(element, bytes, 0);
  return bytesToBig(bytes);
}

/// Values that stress the carries: the ends of the range, powers of two
/// around the limb boundaries, and the largest limbs.
List<BigInt> _edges() => [
  BigInt.zero,
  BigInt.one,
  BigInt.two,
  _p - BigInt.one,
  _p - BigInt.two,
  (_p - BigInt.one) >> 1,
  (_p + BigInt.one) >> 1,
  for (final bits in [23, 24, 25, 47, 48, 96, 128, 191, 192, 383])
    BigInt.one << bits,
  for (final bits in [24, 48, 96, 128, 192, 360, 383])
    (BigInt.one << bits) - BigInt.one,
  // Every limb except the top one is 2^24 - 1.
  (BigInt.one << 383) - BigInt.one,
  // 2^384 - 2^129, below p with the top limbs full.
  _r - (BigInt.one << 129),
];

List<BigInt> _samples(int count, int seed) {
  final random = Random(seed);
  return [
    ..._edges(),
    for (var i = 0; i < count; i++)
      bytesToBig([for (var j = 0; j < 48; j++) random.nextInt(256)]) % _p,
  ];
}

void main() {
  group('P-384 field', () {
    test('an element has 16 limbs of 24 bits for 48 bytes', () {
      expect(p384Limbs, 16);
      expect(p384FieldLength, 48);
      expect(p384Limbs * 24, 8 * p384FieldLength);
    });

    test('bytes and limbs convert both ways', () {
      for (final value in _samples(50, 1)) {
        final element = _element(value);
        expect(element, hasLength(p384Limbs));
        expect(element.every((limb) => limb >= 0 && limb < 1 << 24), isTrue);
        expect(_value(element), value);
      }
      // The conversion works at an offset and touches nothing else.
      final buffer = Uint8List(60)..fillRange(0, 60, 0xaa);
      p384ToBytes(_element(_p - BigInt.one), buffer, 7);
      expect(bytesToBig(buffer.sublist(7, 55)), _p - BigInt.one);
      expect(buffer.sublist(0, 7), everyElement(0xaa));
      expect(buffer.sublist(55), everyElement(0xaa));
      expect(_value(p384FromBytes(buffer, 7)), _p - BigInt.one);
    });

    test('p384FromHex reads 96 digits', () {
      expect(_value(p384FromHex('${'0' * 95}1')), BigInt.one);
      expect(
        _value(p384FromHex((_p - BigInt.one).toRadixString(16))),
        _p - BigInt.one,
      );
    });

    test('p384IsBelowModulus draws the line at p', () {
      expect(p384IsBelowModulus(_element(BigInt.zero)), isTrue);
      expect(p384IsBelowModulus(_element(_p - BigInt.one)), isTrue);
      expect(p384IsBelowModulus(_element(_p)), isFalse);
      expect(p384IsBelowModulus(_element(_p + BigInt.one)), isFalse);
      expect(p384IsBelowModulus(_element(_r - BigInt.one)), isFalse);
    });

    test('addition and subtraction agree with BigInt', () {
      final samples = _samples(40, 2);
      final out = P384Element(p384Limbs);
      for (final a in samples) {
        for (final b in samples) {
          p384Add(out, _element(a), _element(b));
          expect(_value(out), (a + b) % _p, reason: '$a + $b');
          p384Subtract(out, _element(a), _element(b));
          expect(_value(out), (a - b) % _p, reason: '$a - $b');
        }
      }
    });

    test('addition and subtraction accept the output as an input', () {
      final a = _p - BigInt.from(5);
      final b = BigInt.from(11);
      var x = _element(a);
      p384Add(x, x, _element(b));
      expect(_value(x), (a + b) % _p);
      x = _element(b);
      p384Add(x, _element(a), x);
      expect(_value(x), (a + b) % _p);
      x = _element(a);
      p384Add(x, x, x);
      expect(_value(x), (a + a) % _p);
      x = _element(b);
      p384Subtract(x, x, _element(a));
      expect(_value(x), (b - a) % _p);
      x = _element(a);
      p384Subtract(x, _element(b), x);
      expect(_value(x), (b - a) % _p);
      x = _element(a);
      p384Subtract(x, x, x);
      expect(_value(x), BigInt.zero);
    });

    test('the Montgomery product is a * b / 2^384 for any inputs below p', () {
      // This runs the raw function on every pair of samples, including the
      // largest values, where the columns of the product are at their
      // largest.
      final samples = _samples(40, 3);
      final out = P384Element(p384Limbs);
      for (final a in samples) {
        for (final b in samples) {
          p384Multiply(out, _element(a), _element(b));
          final result = _value(out);
          expect(result < _p, isTrue);
          expect(result * _r % _p, a * b % _p, reason: '$a * $b');
        }
      }
    });

    test('the Montgomery square agrees with the product', () {
      final product = P384Element(p384Limbs);
      final square = P384Element(p384Limbs);
      for (final a in _samples(300, 4)) {
        final element = _element(a);
        p384Multiply(product, element, element);
        p384Square(square, element);
        expect(square, product, reason: '$a');
        expect(_value(square) * _r % _p, a * a % _p);
      }
    });

    test('multiplication and squaring accept the output as an input', () {
      final a = _p - BigInt.from(7);
      final b = (BigInt.one << 200) + BigInt.from(3);
      final expected = P384Element(p384Limbs);
      p384Multiply(expected, _element(a), _element(b));

      var x = _element(a);
      p384Multiply(x, x, _element(b));
      expect(x, expected);
      x = _element(b);
      p384Multiply(x, _element(a), x);
      expect(x, expected);

      p384Square(expected, _element(a));
      x = _element(a);
      p384Square(x, x);
      expect(x, expected);
      x = _element(a);
      p384Multiply(x, x, x);
      expect(x, expected);
    });

    test('Montgomery form converts both ways and multiplies', () {
      final samples = _samples(30, 5);
      final ma = P384Element(p384Limbs);
      final mb = P384Element(p384Limbs);
      final out = P384Element(p384Limbs);
      for (final a in samples) {
        p384ToMontgomery(ma, _element(a));
        expect(_value(ma), a * _r % _p);
        p384FromMontgomery(out, ma);
        expect(_value(out), a);
        for (final b in samples.take(12)) {
          p384ToMontgomery(mb, _element(b));
          p384Multiply(out, ma, mb);
          p384FromMontgomery(out, out);
          expect(_value(out), a * b % _p);
        }
      }
    });

    test('inversion gives the inverse, and zero for zero', () {
      final m = P384Element(p384Limbs);
      final inverse = P384Element(p384Limbs);
      for (final a in _samples(12, 6)) {
        p384ToMontgomery(m, _element(a));
        p384Invert(inverse, m);
        p384FromMontgomery(inverse, inverse);
        final expected = a == BigInt.zero ? BigInt.zero : a.modInverse(_p);
        expect(_value(inverse), expected, reason: '$a');
      }
      // The output may be the input.
      p384ToMontgomery(m, _element(BigInt.from(3)));
      p384Invert(m, m);
      p384FromMontgomery(m, m);
      expect(_value(m), BigInt.from(3).modInverse(_p));
    });

    test('p384IsZero is 1 for zero only', () {
      expect(p384IsZero(_element(BigInt.zero)), 1);
      for (var limb = 0; limb < p384Limbs; limb++) {
        for (final value in [1, 0x800000, 0xffffff]) {
          final element = P384Element(p384Limbs)..[limb] = value;
          expect(p384IsZero(element), 0);
        }
      }
      expect(p384IsZero(_element(_p - BigInt.one)), 0);
    });

    test('p384ConditionalSwap exchanges on 1 and keeps on 0', () {
      final a = _p - BigInt.from(9);
      final b = BigInt.from(12345);
      final x = _element(a);
      final y = _element(b);
      p384ConditionalSwap(x, y, 0);
      expect(_value(x), a);
      expect(_value(y), b);
      p384ConditionalSwap(x, y, 1);
      expect(_value(x), b);
      expect(_value(y), a);
    });
  });
}
