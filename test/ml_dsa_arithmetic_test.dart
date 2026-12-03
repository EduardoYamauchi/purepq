import 'dart:math';
import 'dart:typed_data';

import 'package:purepq/src/mldsa/codec.dart';
import 'package:purepq/src/mldsa/field.dart';
import 'package:purepq/src/mldsa/ntt.dart';
import 'package:purepq/src/mldsa/params.dart';
import 'package:purepq/src/mldsa/rounding.dart';
import 'package:purepq/src/mldsa/sampling.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

/// The division-free arithmetic is compared here with the plain `%` and `~/`
/// operators, which are the definition. The loops count mismatches instead
/// of calling `expect` millions of times.
void main() {
  group('ML-DSA parameters', () {
    test('match FIPS 204 table 1', () {
      expect(
        [
          for (final p in DsaParameters.values)
            (
              p.name,
              p.tau,
              p.lambda,
              p.gamma1,
              p.gamma2,
              (p.k, p.l),
              p.eta,
              p.beta,
              p.omega,
            ),
        ],
        [
          ('ML-DSA-44', 39, 128, 1 << 17, (dsaQ - 1) ~/ 88, (4, 4), 2, 78, 80),
          ('ML-DSA-65', 49, 192, 1 << 19, (dsaQ - 1) ~/ 32, (6, 5), 4, 196, 55),
          ('ML-DSA-87', 60, 256, 1 << 19, (dsaQ - 1) ~/ 32, (8, 7), 2, 120, 75),
        ],
      );
      expect(dsaQ, 8380417);
      expect(dsaQ, (1 << 23) - (1 << 13) + 1);
      expect(dsaD, 13);
      expect((dsaQ - 1) % 88, 0);
      expect((dsaQ - 1) % 32, 0);
    });

    test('derive the widths the standard defines with bitlen', () {
      for (final p in DsaParameters.values) {
        expect(p.highPartCount * 2 * p.gamma2, dsaQ - 1, reason: p.name);
        expect(p.commitmentHashLength * 4, p.lambda, reason: p.name);
        expect(p.etaBits, (2 * p.eta).bitLength, reason: p.name);
        expect(p.zBits, 1 + (p.gamma1 - 1).bitLength, reason: p.name);
        expect(p.w1Bits, (p.highPartCount - 1).bitLength, reason: p.name);
      }
      expect(dsaT1Bits, (dsaQ - 1).bitLength - dsaD);
      expect([for (final p in DsaParameters.values) p.etaBits], [3, 4, 3]);
      expect([for (final p in DsaParameters.values) p.zBits], [18, 20, 20]);
      expect([for (final p in DsaParameters.values) p.w1Bits], [6, 4, 4]);
      expect(
        [for (final p in DsaParameters.values) p.commitmentHashLength],
        [32, 48, 64],
      );
    });

    test('give the sizes of FIPS 204 table 2', () {
      expect(
        [
          for (final p in DsaParameters.values)
            (p.privateKeyLength, p.publicKeyLength, p.signatureLength),
        ],
        [(2560, 1312, 2420), (4032, 1952, 3309), (4896, 2592, 4627)],
      );
    });
  });

  group('ML-DSA arithmetic without division', () {
    test('dsaReduce is exact around every multiple of q', () {
      // The quotient estimate can only be wrong next to a multiple of q, so
      // those are the inputs that matter.
      var mismatches = 0;
      for (var k = 0; k < dsaQ; k++) {
        final multiple = k * dsaQ;
        if (dsaReduce(multiple) != 0) mismatches++;
        if (dsaReduce(multiple + 1) != 1) mismatches++;
        if (dsaReduce(multiple + dsaQ - 1) != dsaQ - 1) mismatches++;
      }
      expect(mismatches, 0);
    });

    test('dsaReduce matches % on random products and on the largest input', () {
      final random = Random(204);
      var mismatches = 0;
      for (var i = 0; i < 2000000; i++) {
        final a = random.nextInt(dsaQ);
        final b = random.nextInt(dsaQ);
        final c = random.nextInt(dsaQ);
        if (dsaReduce(a * b + c) != (a * b + c) % dsaQ) mismatches++;
      }
      expect(mismatches, 0);

      const largest = (dsaQ - 1) * (dsaQ - 1) + (dsaQ - 1);
      expect(dsaReduce(largest), largest % dsaQ);
      expect(dsaReduce(2 * (dsaQ - 1) * (dsaQ - 1)), 2);
    });

    test('dsaNormalize and dsaFromSigned match % on their whole domain', () {
      var mismatches = 0;
      for (var x = 0; x < 2 * dsaQ; x++) {
        if (dsaNormalize(x) != x % dsaQ) mismatches++;
        if (dsaFromSigned(x - dsaQ) != x % dsaQ) mismatches++;
      }
      expect(mismatches, 0);
      expect(dsaFromSigned(-(dsaQ - 1)), 1);
      expect(dsaFromSigned(dsaQ - 1), dsaQ - 1);
    });

    test('dsaCentered and dsaMagnitude match their definition', () {
      var mismatches = 0;
      for (var r = 0; r < dsaQ; r++) {
        final centered = r > (dsaQ - 1) ~/ 2 ? r - dsaQ : r;
        if (dsaCentered(r) != centered) mismatches++;
        if (dsaMagnitude(r) != centered.abs()) mismatches++;
      }
      expect(mismatches, 0);
    });

    // ML-DSA-44 has gamma2 = (q - 1) / 88 and the other two sets have
    // gamma2 = (q - 1) / 32, so two parameter sets cover both.
    for (final parameters in [DsaParameters.mlDsa44, DsaParameters.mlDsa87]) {
      final gamma2 = parameters.gamma2;
      final alpha = 2 * gamma2;
      final m = (dsaQ - 1) ~/ alpha;

      // FIPS 204, algorithm 36, written with the plain operators.
      (int, int) decompose(int r) {
        var low = r % alpha;
        if (low > gamma2) low -= alpha;
        if (r - low == dsaQ - 1) return (0, low - 1);
        return ((r - low) ~/ alpha, low);
      }

      test('high and low bits match FIPS 204 algorithm 36 for every '
          'residue, gamma2 = $gamma2', () {
        var mismatches = 0;
        var largest = 0;
        for (var r = 0; r < dsaQ; r++) {
          final (high, low) = decompose(r);
          if (dsaHighBits(parameters, r) != high) mismatches++;
          if (dsaLowBits(parameters, r) != low) mismatches++;
          if (high > largest) largest = high;
        }
        expect(mismatches, 0);
        expect(largest, m - 1);
        expect(largest, lessThan(1 << parameters.w1Bits));
      });

      test('UseHint matches FIPS 204 algorithm 40 for every residue, '
          'gamma2 = $gamma2', () {
        var mismatches = 0;
        for (var r = 0; r < dsaQ; r++) {
          final (high, low) = decompose(r);
          final adjusted = low > 0 ? (high + 1) % m : (high - 1 + m) % m;
          if (dsaUseHint(parameters, 0, r) != high) mismatches++;
          if (dsaUseHint(parameters, 1, r) != adjusted) mismatches++;
        }
        expect(mismatches, 0);
      });
    }

    test('ML-DSA-65 rounds like ML-DSA-87', () {
      for (final r in [0, 1, 261888, 261889, 523776, 4190208, dsaQ - 1]) {
        expect(
          dsaHighBits(DsaParameters.mlDsa65, r),
          dsaHighBits(DsaParameters.mlDsa87, r),
        );
        expect(
          dsaLowBits(DsaParameters.mlDsa65, r),
          dsaLowBits(DsaParameters.mlDsa87, r),
        );
      }
    });

    test('Power2Round matches FIPS 204 algorithm 35 for every residue', () {
      const modulus = 1 << dsaD;
      var mismatches = 0;
      for (var r = 0; r < dsaQ; r++) {
        var low = r % modulus;
        if (low > modulus ~/ 2) low -= modulus;
        if (dsaPower2RoundLow(r) != low) mismatches++;
        if (dsaPower2RoundHigh(r) != (r - low) ~/ modulus) mismatches++;
      }
      expect(mismatches, 0);
    });
  });

  group('ML-DSA transform', () {
    test('the inverse NTT undoes the NTT', () {
      final f = DsaPolynomial(dsaN);
      for (var i = 0; i < dsaN; i++) {
        f[i] = (i * 1000003 + 5) % dsaQ;
      }
      final transformed = dsaNtt(DsaPolynomial.fromList(f));
      expect(transformed, isNot(f));
      expect(dsaInverseNtt(transformed), f);
    });

    test('multiplying in the NTT domain is multiplication modulo '
        'X^256 + 1', () {
      final a = DsaPolynomial(dsaN);
      final b = DsaPolynomial(dsaN);
      for (var i = 0; i < dsaN; i++) {
        a[i] = (i * 1000003 + 3) % dsaQ;
        b[i] = (i * 777767 + 11) % dsaQ;
      }
      // Schoolbook product with the reduction X^256 = -1.
      final expected = List<int>.filled(dsaN, 0);
      for (var i = 0; i < dsaN; i++) {
        for (var j = 0; j < dsaN; j++) {
          final product = a[i] * b[j] % dsaQ;
          final index = (i + j) % dsaN;
          expected[index] = i + j < dsaN
              ? (expected[index] + product) % dsaQ
              : (expected[index] - product + dsaQ) % dsaQ;
        }
      }
      final aHat = dsaNtt(DsaPolynomial.fromList(a));
      final bHat = dsaNtt(DsaPolynomial.fromList(b));
      expect(dsaInverseNtt(dsaMultiply(aHat, bHat)), expected);

      final accumulator = DsaPolynomial(dsaN);
      dsaMultiplyAndAdd(accumulator, aHat, bHat);
      dsaMultiplyAndAdd(accumulator, aHat, bHat);
      expect(dsaInverseNtt(accumulator), [
        for (final value in expected) 2 * value % dsaQ,
      ]);
    });

    test('dsaExceeds compares the centered absolute value', () {
      final w = DsaPolynomial(dsaN);
      expect(dsaExceeds(w, 1), isFalse);
      w[200] = 5;
      expect(dsaExceeds(w, 6), isFalse);
      expect(dsaExceeds(w, 5), isTrue);
      w[200] = dsaQ - 5;
      expect(dsaExceeds(w, 6), isFalse);
      expect(dsaExceeds(w, 5), isTrue);
    });
  });

  group('ML-DSA sampling', () {
    for (final parameters in DsaParameters.values) {
      test('${parameters.name} challenge has tau coefficients of 1 or '
          '-1', () {
        for (var seed = 0; seed < 20; seed++) {
          final c = dsaSampleInBall(
            parameters,
            pattern(parameters.commitmentHashLength, seed),
          );
          final nonZero = c.where((value) => value != 0).toList();
          expect(nonZero, hasLength(parameters.tau));
          expect(nonZero.toSet().difference({1, dsaQ - 1}), isEmpty);
        }
      });

      test('${parameters.name} secrets lie in [-eta, eta] and use the '
          'whole range', () {
        final (s1, s2) = dsaExpandSecrets(parameters, pattern(64, 9));
        expect(s1, hasLength(parameters.l));
        expect(s2, hasLength(parameters.k));
        final seen = <int>{};
        for (final polynomial in [...s1, ...s2]) {
          for (final value in polynomial) {
            final centered = dsaCentered(value);
            expect(centered.abs(), lessThanOrEqualTo(parameters.eta));
            seen.add(centered);
          }
        }
        expect(seen, hasLength(2 * parameters.eta + 1));
      });

      test('${parameters.name} mask lies in (-gamma1, gamma1]', () {
        final y = dsaExpandMask(parameters, pattern(64, 10), 0);
        expect(y, hasLength(parameters.l));
        var largest = 0;
        for (final polynomial in y) {
          for (final value in polynomial) {
            final centered = dsaCentered(value);
            expect(centered, greaterThan(-parameters.gamma1));
            expect(centered, lessThanOrEqualTo(parameters.gamma1));
            if (centered.abs() > largest) largest = centered.abs();
          }
        }
        // The values fill most of the range.
        expect(largest, greaterThan(parameters.gamma1 - (1 << 12)));
        expect(
          dsaExpandMask(parameters, pattern(64, 10), parameters.l)[0],
          isNot(y[0]),
        );
      });

      test('${parameters.name} matrix has k rows of l polynomials below '
          'q', () {
        final matrix = dsaExpandMatrix(parameters, pattern(32, 11));
        expect(matrix, hasLength(parameters.k * parameters.l));
        for (final polynomial in matrix) {
          expect(polynomial.every((value) => value < dsaQ), isTrue);
        }
        expect(matrix[0], isNot(matrix[1]));
      });
    }
  });

  group('ML-DSA encoding', () {
    for (final parameters in DsaParameters.values) {
      test('${parameters.name} signature round trip keeps z and the '
          'hints', () {
        final bound = parameters.gamma1 - parameters.beta;
        final z = [
          for (var i = 0; i < parameters.l; i++)
            DsaPolynomial.fromList([
              for (var j = 0; j < dsaN; j++)
                dsaFromSigned(
                  ((i * 7919 + j * 104729) % (2 * bound - 1)) - (bound - 1),
                ),
            ]),
        ];
        // The extreme values the encoding must hold.
        z[0][0] = dsaFromSigned(bound - 1);
        z[0][1] = dsaFromSigned(-(bound - 1));
        final hints = [for (var i = 0; i < parameters.k; i++) Uint8List(dsaN)];
        // Use exactly omega hints, with the first and the last coefficient.
        var placed = 0;
        for (var i = 0; placed < parameters.omega; i++) {
          final row = i % parameters.k;
          final column = (i * 37) % dsaN;
          if (hints[row][column] == 0) {
            hints[row][column] = 1;
            placed++;
          }
        }
        hints[0][0] = 1;
        hints[parameters.k - 1][dsaN - 1] = 1;
        final total = hints.fold<int>(
          0,
          (sum, row) => sum + row.where((bit) => bit == 1).length,
        );
        if (total > parameters.omega) {
          // Remove what the two extra positions added.
          var extra = total - parameters.omega;
          for (var j = 1; extra > 0; j++) {
            if (hints[1][j] == 1) {
              hints[1][j] = 0;
              extra--;
            }
          }
        }
        final commitmentHash = pattern(parameters.commitmentHashLength, 12);
        final encoded = dsaEncodeSignature(
          parameters,
          commitmentHash,
          z,
          hints,
        );
        expect(encoded, hasLength(parameters.signatureLength));
        final decoded = DsaSignature.tryDecode(parameters, encoded)!;
        expect(decoded.commitmentHash, commitmentHash);
        expect(decoded.z, z);
        expect(decoded.hints, hints);
      });

      test('${parameters.name} w1 uses the full width of its encoding', () {
        final w1 = [
          for (var i = 0; i < parameters.k; i++)
            DsaPolynomial.fromList([
              for (var j = 0; j < dsaN; j++) parameters.highPartCount - 1,
            ]),
        ];
        final encoded = dsaEncodeW1(parameters, w1);
        expect(encoded, hasLength(parameters.k * 32 * parameters.w1Bits));
        // 43 in six bits is 101011 and 15 in four bits is 1111.
        expect(encoded[0], parameters.highPartCount == 44 ? 0xeb : 0xff);
      });
    }
  });
}
