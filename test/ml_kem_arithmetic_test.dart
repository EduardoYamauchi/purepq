import 'dart:typed_data';

import 'package:purepq/src/mlkem/codec.dart';
import 'package:purepq/src/mlkem/field.dart';
import 'package:purepq/src/mlkem/ntt.dart';
import 'package:purepq/src/mlkem/params.dart';
import 'package:test/test.dart';

/// The division-free arithmetic is compared here with the plain `%` and `~/`
/// operators, which are the definition. The loops count mismatches instead
/// of calling `expect` millions of times.
void main() {
  group('ML-KEM arithmetic without division', () {
    test('kemQuotient and kemReduce match ~/ and % on their whole domain', () {
      var mismatches = 0;
      for (var x = 0; x < 1 << 25; x++) {
        if (kemQuotient(x) != x ~/ kemQ) mismatches++;
        if (kemReduce(x) != x % kemQ) mismatches++;
      }
      expect(mismatches, 0);
    });

    test('the domain of kemReduce covers a sum of two products', () {
      expect(2 * (kemQ - 1) * (kemQ - 1), lessThan(1 << 25));
    });

    test('the domain of kemQuotient covers compression to 11 bits', () {
      expect(((kemQ - 1) << 11) + (kemQ >> 1), lessThan(1 << 25));
    });

    test('kemNormalize matches % on [0, 2q)', () {
      var mismatches = 0;
      for (var x = 0; x < 2 * kemQ; x++) {
        if (kemNormalize(x) != x % kemQ) mismatches++;
      }
      expect(mismatches, 0);
    });

    // Every width that a parameter set of FIPS 203 uses: 1 for the message,
    // 4 and 5 for v, 10 and 11 for u.
    for (final bits in [1, 4, 5, 10, 11]) {
      test('kemCompress to $bits bits matches equation 4.7 for every '
          'coefficient', () {
        final compressed = KemPolynomial(kemN);
        var mismatches = 0;
        for (var start = 0; start < kemQ; start += kemN) {
          for (var i = 0; i < kemN; i++) {
            compressed[i] = (start + i) % kemQ;
          }
          kemCompress(compressed, bits);
          for (var i = 0; i < kemN; i++) {
            final x = (start + i) % kemQ;
            // round(2^bits * x / q) mod 2^bits, with the rounding done on
            // integers: floor((2 * 2^bits * x + q) / (2 * q)).
            final expected =
                ((2 * (x << bits) + kemQ) ~/ (2 * kemQ)) % (1 << bits);
            if (compressed[i] != expected) mismatches++;
          }
        }
        expect(mismatches, 0);
      });

      test('kemDecompress from $bits bits matches equation 4.8 and is '
          'undone by kemCompress', () {
        var mismatches = 0;
        for (var start = 0; start < 1 << bits; start += kemN) {
          final values = KemPolynomial(kemN);
          for (var i = 0; i < kemN; i++) {
            values[i] = (start + i) % (1 << bits);
          }
          final decompressed = KemPolynomial.fromList(values);
          kemDecompress(decompressed, bits);
          for (var i = 0; i < kemN; i++) {
            // round(q * y / 2^bits) = floor((2 * q * y + 2^bits) / 2^(bits+1))
            final expected =
                (2 * kemQ * values[i] + (1 << bits)) ~/ (1 << (bits + 1));
            if (decompressed[i] != expected) mismatches++;
          }
          kemCompress(decompressed, bits);
          for (var i = 0; i < kemN; i++) {
            if (decompressed[i] != values[i]) mismatches++;
          }
        }
        expect(mismatches, 0);
      });
    }

    test('kemDecompressMessage matches kemDecompress with one bit', () {
      final bits = KemPolynomial(kemN);
      for (var i = 0; i < kemN; i++) {
        bits[i] = (i * 7 + (i >> 3)) & 1;
      }
      final expected = KemPolynomial.fromList(bits);
      kemDecompress(expected, 1);
      final actual = KemPolynomial.fromList(bits);
      kemDecompressMessage(actual);
      expect(actual, expected);
      expect(actual.toSet(), {0, 1665});
    });
  });

  group('ML-KEM encoding', () {
    for (final bits in [1, 4, 5, 10, 11, 12]) {
      test('ByteEncode and ByteDecode with $bits bits are inverses', () {
        final f = KemPolynomial(kemN);
        final limit = bits == 12 ? kemQ : 1 << bits;
        for (var i = 0; i < kemN; i++) {
          f[i] = (i * 2731 + 17) % limit;
        }
        f[0] = 0;
        f[1] = limit - 1;
        final encoded = Uint8List(32 * bits + 2);
        kemByteEncode(f, bits, encoded, 1);
        expect(encoded.first, 0);
        expect(encoded.last, 0);
        expect(kemByteDecode(encoded, 1, bits), f);
      });
    }
  });

  group('ML-KEM transform', () {
    test('the inverse NTT undoes the NTT', () {
      final f = KemPolynomial(kemN);
      for (var i = 0; i < kemN; i++) {
        f[i] = (i * 1009 + 5) % kemQ;
      }
      final transformed = KemPolynomial.fromList(f);
      kemNtt(transformed);
      expect(transformed, isNot(f));
      kemInverseNtt(transformed);
      expect(transformed, f);
    });

    test('multiplying in the NTT domain is multiplication modulo '
        'X^256 + 1', () {
      final a = KemPolynomial(kemN);
      final b = KemPolynomial(kemN);
      for (var i = 0; i < kemN; i++) {
        a[i] = (i * 577 + 3) % kemQ;
        b[i] = (i * 811 + 11) % kemQ;
      }
      // Schoolbook product with the reduction X^256 = -1.
      final expected = List<int>.filled(kemN, 0);
      for (var i = 0; i < kemN; i++) {
        for (var j = 0; j < kemN; j++) {
          final product = a[i] * b[j] % kemQ;
          final index = (i + j) % kemN;
          expected[index] = i + j < kemN
              ? (expected[index] + product) % kemQ
              : (expected[index] - product + kemQ) % kemQ;
        }
      }
      kemNtt(a);
      kemNtt(b);
      final product = KemPolynomial(kemN);
      kemMultiplyAndAdd(product, a, b);
      kemInverseNtt(product);
      expect(product, expected);
    });

    test('addition and subtraction are inverses', () {
      final a = KemPolynomial(kemN);
      final b = KemPolynomial(kemN);
      for (var i = 0; i < kemN; i++) {
        a[i] = (i * 577 + 3) % kemQ;
        b[i] = (i * 811 + 11) % kemQ;
      }
      final sum = KemPolynomial.fromList(a);
      kemAdd(sum, b);
      for (var i = 0; i < kemN; i++) {
        expect(sum[i], (a[i] + b[i]) % kemQ);
      }
      kemSubtract(sum, b);
      expect(sum, a);
    });
  });

  group('ML-KEM parameters', () {
    test('match FIPS 203 table 2', () {
      expect(
        [
          for (final p in KemParameters.values)
            (p.name, p.k, p.eta1, kemEta2, p.du, p.dv),
        ],
        [
          ('ML-KEM-512', 2, 3, 2, 10, 4),
          ('ML-KEM-768', 3, 2, 2, 10, 4),
          ('ML-KEM-1024', 4, 2, 2, 11, 5),
        ],
      );
      expect(kemN, 256);
      expect(kemQ, 3329);
    });

    test('give the sizes of FIPS 203 table 3', () {
      expect(
        [
          for (final p in KemParameters.values)
            (
              p.encapsulationKeyLength,
              p.decapsulationKeyLength,
              p.ciphertextLength,
            ),
        ],
        [(800, 1632, 768), (1184, 2400, 1088), (1568, 3168, 1568)],
      );
    });
  });
}
