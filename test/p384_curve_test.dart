// The group law of P-384 compared with textbook affine arithmetic on
// BigInt, including the cases a complete addition law must cover: equal
// points, opposite points and the point at infinity.

import 'dart:math';
import 'dart:typed_data';

import 'package:purepq/src/p384/curve.dart';
import 'package:purepq/src/p384/field.dart';
import 'package:test/test.dart';

import 'support/hex.dart';
import 'support/p384_reference.dart';

P384Point _point(ReferencePoint? point) => point == null
    ? P384Point.infinity()
    : P384Point.fromAffine(
        p384FromBytes(bigToBytes(point.x), 0),
        p384FromBytes(bigToBytes(point.y), 0),
      );

ReferencePoint? _affine(P384Point point) {
  if (point.isInfinity == 1) return null;
  final bytes = Uint8List(2 * p384FieldLength);
  point.writeAffine(bytes, 0);
  return (
    x: bytesToBig(bytes.sublist(0, p384FieldLength)),
    y: bytesToBig(bytes.sublist(p384FieldLength)),
  );
}

ReferencePoint? _add(ReferencePoint? p, ReferencePoint? q) {
  final out = P384Point.infinity();
  p384PointAdd(out, _point(p), _point(q));
  return _affine(out);
}

ReferencePoint? _double(ReferencePoint? p) {
  final out = P384Point.infinity();
  p384PointDouble(out, _point(p));
  return _affine(out);
}

ReferencePoint? _multiply(BigInt scalar, ReferencePoint? point) =>
    _affine(p384ScalarMultiply(bigToBytes(scalar), _point(point)));

void main() {
  final random = Random(384);
  BigInt randomScalar() =>
      bytesToBig([for (var i = 0; i < 48; i++) random.nextInt(256)]);

  // A few points of the curve to combine.
  final points = <ReferencePoint>[
    referenceG,
    referenceNegate(referenceG),
    for (final k in [2, 3, 4, 5, 1000003])
      referenceMultiply(BigInt.from(k), referenceG)!,
    for (var i = 0; i < 4; i++) referenceMultiply(randomScalar(), referenceG)!,
  ];

  group('P-384 constants', () {
    test('the base point is on the curve and has order n', () {
      expect(referenceIsOnCurve(referenceG), isTrue);
      expect(referenceMultiply(referenceN, referenceG), isNull);
      expect(_affine(p384Generator), referenceG);
    });

    test('the order matches the reference', () {
      expect(p384ScalarLength, 48);
      expect(bytesToBig(p384Order), referenceN);
    });

    test('p384IsOnCurve accepts points of the curve only', () {
      P384Element element(BigInt value) => p384FromBytes(bigToBytes(value), 0);
      for (final point in points) {
        expect(p384IsOnCurve(element(point.x), element(point.y)), isTrue);
        expect(
          p384IsOnCurve(
            element(point.x),
            element((point.y + BigInt.one) % referenceP),
          ),
          isFalse,
        );
        expect(
          p384IsOnCurve(
            element((point.x + BigInt.one) % referenceP),
            element(point.y),
          ),
          isFalse,
        );
      }
      expect(
        p384IsOnCurve(element(BigInt.zero), element(BigInt.zero)),
        isFalse,
      );
    });
  });

  group('P-384 addition', () {
    test('agrees with the affine formulas for every pair of points', () {
      for (final p in points) {
        for (final q in points) {
          expect(_add(p, q), referenceAdd(p, q));
        }
      }
    });

    test('adding a point to itself doubles it', () {
      for (final p in points) {
        expect(_add(p, p), referenceAdd(p, p));
        expect(_double(p), referenceAdd(p, p));
      }
    });

    test('opposite points add up to the point at infinity', () {
      for (final p in points) {
        expect(_add(p, referenceNegate(p)), isNull);
        expect(_add(referenceNegate(p), p), isNull);
      }
    });

    test('the point at infinity is neutral', () {
      for (final p in points) {
        expect(_add(p, null), p);
        expect(_add(null, p), p);
      }
      expect(_add(null, null), isNull);
      expect(_double(null), isNull);
    });

    test('works on projective inputs that are not normalized', () {
      // Sums keep their Z coordinate, so chaining exercises inputs with
      // Z different from 1.
      final sum = P384Point.infinity();
      ReferencePoint? expected;
      for (final p in points) {
        p384PointAdd(sum, sum, _point(p));
        expected = referenceAdd(expected, p);
        expect(_affine(sum), expected);
        p384PointDouble(sum, sum);
        expected = referenceAdd(expected, expected);
        expect(_affine(sum), expected);
      }
    });

    test('the output may be either input', () {
      final p = points[2];
      final q = points[5];
      final expected = referenceAdd(p, q);

      var left = _point(p);
      p384PointAdd(left, left, _point(q));
      expect(_affine(left), expected);

      final right = _point(q);
      p384PointAdd(right, _point(p), right);
      expect(_affine(right), expected);

      left = _point(p);
      p384PointAdd(left, left, left);
      expect(_affine(left), referenceAdd(p, p));
    });

    test('a copy shares no storage', () {
      final original = _point(points[3]);
      final copy = original.copy();
      p384PointDouble(copy, copy);
      expect(_affine(original), points[3]);
      expect(_affine(copy), referenceAdd(points[3], points[3]));
    });

    test('the point at infinity writes zeros as affine coordinates', () {
      final bytes = Uint8List(96)..fillRange(0, 96, 0xaa);
      P384Point.infinity().writeAffine(bytes, 0);
      expect(bytes, everyElement(0));
    });
  });

  group('P-384 scalar multiplication', () {
    test('small multiples of the base point', () {
      ReferencePoint? expected;
      for (var k = 0; k <= 20; k++) {
        expect(_multiply(BigInt.from(k), referenceG), expected, reason: '$k');
        expected = referenceAdd(expected, referenceG);
      }
    });

    test('random scalars and points', () {
      for (var i = 0; i < 6; i++) {
        final scalar = randomScalar();
        final point = points[i + 2];
        expect(_multiply(scalar, point), referenceMultiply(scalar, point));
      }
    });

    test('scalars around the order', () {
      final n = referenceN;
      expect(_multiply(n, referenceG), isNull);
      expect(
        _multiply(n - BigInt.one, referenceG),
        referenceNegate(referenceG),
      );
      expect(_multiply(n + BigInt.one, referenceG), referenceG);
      expect(
        _multiply((BigInt.one << 384) - BigInt.one, referenceG),
        referenceMultiply((BigInt.one << 384) - BigInt.one, referenceG),
      );
    });

    test('scalars with a single bit set', () {
      for (final bit in [0, 1, 7, 8, 127, 255, 382, 383]) {
        final scalar = BigInt.one << bit;
        expect(
          _multiply(scalar, referenceG),
          referenceMultiply(scalar, referenceG),
          reason: 'bit $bit',
        );
      }
    });

    test('the point at infinity stays at infinity', () {
      expect(_multiply(BigInt.from(12345), null), isNull);
    });

    test('RFC 5903, section 8.2', () {
      // The test vector of the 384-bit random ECP group.
      final i = bytesToBig(
        hexDecode(
          '099f3c7034d4a2c699884d73a375a67f7624ef7c6b3c0f16'
          '0647b67414dce655e35b538041e649ee3faef896783ab194',
        ),
      );
      final r = bytesToBig(
        hexDecode(
          '41cb0779b4bdb85d47846725fbec3c9430fab46cc8dc5060'
          '855cc9bda0aa2942e0308312916b8ed2960e4bd55a7448fc',
        ),
      );
      final gi = _multiply(i, referenceG)!;
      expect(
        hexEncode(bigToBytes(gi.x)),
        '667842d7d180ac2cde6f74f37551f55755c7645c20ef73e3'
        '1634fe72b4c55ee6de3ac808acb4bdb4c88732aee95f41aa',
      );
      expect(
        hexEncode(bigToBytes(gi.y)),
        '9482ed1fc0eeb9cafc4984625ccfc23f65032149e0e144ad'
        'a024181535a0f38eeb9fcff3c2c947dae69b4c634573a81c',
      );
      final gr = _multiply(r, referenceG)!;
      expect(
        hexEncode(bigToBytes(gr.x)),
        'e558dbef53eecde3d3fccfc1aea08a89a987475d12fd950d'
        '83cfa41732bc509d0d1ac43a0336def96fda41d0774a3571',
      );
      expect(
        hexEncode(bigToBytes(gr.y)),
        'dcfbec7aacf3196472169e838430367f66eebe3c6e70c416'
        'dd5f0c68759dd1fff83fa40142209dff5eaad96db9e6386c',
      );
      final shared = _multiply(i, gr)!;
      expect(shared, _multiply(r, gi));
      expect(
        hexEncode(bigToBytes(shared.x)),
        '11187331c279962d93d604243fd592cb9d0a926f422e4718'
        '7521287e7156c5c4d603135569b9e9d09cf5d4a270f59746',
      );
      expect(
        hexEncode(bigToBytes(shared.y)),
        'a2a9f38ef5cafbe2347cf7ec24bdd5e624bc93bfa82771f4'
        '0d1b65d06256a852c983135d4669f8792f2c1d55718afbb4',
      );
    });
  });
}
