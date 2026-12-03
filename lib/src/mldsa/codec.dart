import 'dart:typed_data';

import 'field.dart';
import 'ntt.dart';
import 'params.dart';

const int _t1Length = (dsaN * dsaT1Bits) >> 3;
const int _t0Length = (dsaN * dsaD) >> 3;

/// Packs 256 non-negative [values] of [bits] bits each into [output], least
/// significant bit first (FIPS 204, algorithm 16).
void _packBits(Int32List values, int bits, Uint8List output, int offset) {
  var accumulator = 0;
  var pending = 0;
  var position = offset;
  for (var i = 0; i < dsaN; i++) {
    accumulator |= values[i] << pending;
    pending += bits;
    while (pending >= 8) {
      output[position++] = accumulator & 0xff;
      accumulator >>= 8;
      pending -= 8;
    }
  }
}

/// Unpacks 256 values of [bits] bits each from [input]
/// (FIPS 204, algorithm 18).
Int32List _unpackBits(Uint8List input, int offset, int bits) {
  final values = Int32List(dsaN);
  final mask = (1 << bits) - 1;
  var accumulator = 0;
  var pending = 0;
  var position = offset;
  for (var i = 0; i < dsaN; i++) {
    while (pending < bits) {
      accumulator |= input[position++] << pending;
      pending += 8;
    }
    values[i] = accumulator & mask;
    accumulator >>= bits;
    pending -= bits;
  }
  return values;
}

/// Packs a polynomial whose centered coefficients lie in
/// `[-lowerBound, upperBound]`, storing `upperBound - coefficient`
/// (FIPS 204, algorithm 17).
void _packSigned(
  DsaPolynomial w,
  int upperBound,
  int bits,
  Uint8List output,
  int offset,
) {
  final shifted = Int32List(dsaN);
  for (var i = 0; i < dsaN; i++) {
    shifted[i] = upperBound - dsaCentered(w[i]);
  }
  _packBits(shifted, bits, output, offset);
}

/// Reverses [_packSigned] and returns residues modulo q
/// (FIPS 204, algorithm 19).
DsaPolynomial _unpackSigned(
  Uint8List input,
  int offset,
  int upperBound,
  int bits,
) {
  final w = _unpackBits(input, offset, bits);
  for (var i = 0; i < dsaN; i++) {
    w[i] = dsaFromSigned(upperBound - w[i]);
  }
  return w;
}

/// Encodes a public key from the seed [rho] and the vector [t1]
/// (FIPS 204, algorithm 22).
Uint8List dsaEncodePublicKey(
  DsaParameters parameters,
  Uint8List rho,
  List<DsaPolynomial> t1,
) {
  final publicKey = Uint8List(parameters.publicKeyLength)..setAll(0, rho);
  for (var i = 0; i < parameters.k; i++) {
    _packBits(t1[i], dsaT1Bits, publicKey, dsaSeedLength + i * _t1Length);
  }
  return publicKey;
}

/// Decodes polynomial [index] of the vector `t1` from [publicKey]
/// (FIPS 204, algorithm 23).
DsaPolynomial dsaDecodeT1(Uint8List publicKey, int index) =>
    _unpackBits(publicKey, dsaSeedLength + index * _t1Length, dsaT1Bits);

/// Encodes a private key (FIPS 204, algorithm 24).
Uint8List dsaEncodePrivateKey(
  DsaParameters parameters, {
  required Uint8List rho,
  required Uint8List signingSeed,
  required Uint8List publicKeyHash,
  required List<DsaPolynomial> s1,
  required List<DsaPolynomial> s2,
  required List<DsaPolynomial> t0,
}) {
  final etaBits = parameters.etaBits;
  final etaLength = (dsaN * etaBits) >> 3;
  final privateKey = Uint8List(parameters.privateKeyLength);
  var offset = 0;
  for (final part in [rho, signingSeed, publicKeyHash]) {
    privateKey.setAll(offset, part);
    offset += part.length;
  }
  for (final polynomial in [...s1, ...s2]) {
    _packSigned(polynomial, parameters.eta, etaBits, privateKey, offset);
    offset += etaLength;
  }
  for (final polynomial in t0) {
    _packSigned(polynomial, 1 << (dsaD - 1), dsaD, privateKey, offset);
    offset += _t0Length;
  }
  return privateKey;
}

/// The contents of a decoded private key (FIPS 204, algorithm 25).
final class DsaPrivateKey {
  DsaPrivateKey._({
    required this.rho,
    required this.signingSeed,
    required this.publicKeyHash,
    required this.s1,
    required this.s2,
    required this.t0,
  });

  /// Decodes [privateKey], which must be as long as a private key of
  /// [parameters].
  ///
  /// Returns `null` if a coefficient of `s1` or `s2` is outside
  /// `[-eta, eta]`, which cannot happen for a key produced by key generation.
  static DsaPrivateKey? tryDecode(
    DsaParameters parameters,
    Uint8List privateKey,
  ) {
    final eta = parameters.eta;
    final etaBits = parameters.etaBits;
    final etaLength = (dsaN * etaBits) >> 3;
    var offset = 2 * dsaSeedLength + dsaDigestLength;
    final secrets = <DsaPolynomial>[];
    for (var i = 0; i < parameters.l + parameters.k; i++) {
      final raw = _unpackBits(privateKey, offset, etaBits);
      for (var j = 0; j < dsaN; j++) {
        if (raw[j] > 2 * eta) return null;
        raw[j] = dsaFromSigned(eta - raw[j]);
      }
      secrets.add(raw);
      offset += etaLength;
    }
    final t0 = <DsaPolynomial>[];
    for (var i = 0; i < parameters.k; i++) {
      t0.add(_unpackSigned(privateKey, offset, 1 << (dsaD - 1), dsaD));
      offset += _t0Length;
    }
    return DsaPrivateKey._(
      rho: Uint8List.sublistView(privateKey, 0, dsaSeedLength),
      signingSeed: Uint8List.sublistView(
        privateKey,
        dsaSeedLength,
        2 * dsaSeedLength,
      ),
      publicKeyHash: Uint8List.sublistView(
        privateKey,
        2 * dsaSeedLength,
        2 * dsaSeedLength + dsaDigestLength,
      ),
      s1: secrets.sublist(0, parameters.l),
      s2: secrets.sublist(parameters.l),
      t0: t0,
    );
  }

  /// Seed of the public matrix.
  final Uint8List rho;

  /// The secret seed `K` that feeds the signing randomness.
  final Uint8List signingSeed;

  /// The hash `tr` of the public key.
  final Uint8List publicKeyHash;

  /// Secret vector of `l` polynomials.
  final List<DsaPolynomial> s1;

  /// Secret vector of `k` polynomials.
  final List<DsaPolynomial> s2;

  /// Low part of the public vector `t`, `k` polynomials.
  final List<DsaPolynomial> t0;
}

/// Encodes a signature (FIPS 204, algorithm 26).
///
/// [hints] holds one byte per coefficient, 0 or 1, and must contain at most
/// `omega` ones in total.
Uint8List dsaEncodeSignature(
  DsaParameters parameters,
  Uint8List commitmentHash,
  List<DsaPolynomial> z,
  List<Uint8List> hints,
) {
  final zBits = parameters.zBits;
  final zLength = (dsaN * zBits) >> 3;
  final omega = parameters.omega;
  final signature = Uint8List(parameters.signatureLength)
    ..setAll(0, commitmentHash);
  var offset = parameters.commitmentHashLength;
  for (final polynomial in z) {
    _packSigned(polynomial, parameters.gamma1, zBits, signature, offset);
    offset += zLength;
  }
  // Hint encoding (FIPS 204, algorithm 20): the positions of the ones of each
  // polynomial in increasing order, followed by one running total per
  // polynomial.
  var count = 0;
  for (var i = 0; i < parameters.k; i++) {
    for (var j = 0; j < dsaN; j++) {
      if (hints[i][j] != 0) signature[offset + count++] = j;
    }
    signature[offset + omega + i] = count;
  }
  return signature;
}

/// The contents of a decoded signature.
final class DsaSignature {
  DsaSignature._(this.commitmentHash, this.z, this.hints);

  /// Decodes [signature], which must be as long as a signature of
  /// [parameters] (FIPS 204, algorithm 27).
  ///
  /// Returns `null` if the hint section is not the unique encoding of a valid
  /// hint (FIPS 204, algorithm 21).
  static DsaSignature? tryDecode(
    DsaParameters parameters,
    Uint8List signature,
  ) {
    final zBits = parameters.zBits;
    final zLength = (dsaN * zBits) >> 3;
    final omega = parameters.omega;
    var offset = parameters.commitmentHashLength;
    final z = <DsaPolynomial>[];
    for (var i = 0; i < parameters.l; i++) {
      z.add(_unpackSigned(signature, offset, parameters.gamma1, zBits));
      offset += zLength;
    }

    // Hint decoding (FIPS 204, algorithm 21).
    final hints = <Uint8List>[];
    var index = 0;
    for (var i = 0; i < parameters.k; i++) {
      final polynomialHints = Uint8List(dsaN);
      final end = signature[offset + omega + i];
      if (end < index || end > omega) return null;
      final first = index;
      while (index < end) {
        final position = signature[offset + index];
        if (index > first && signature[offset + index - 1] >= position) {
          return null;
        }
        polynomialHints[position] = 1;
        index++;
      }
      hints.add(polynomialHints);
    }
    for (var i = index; i < omega; i++) {
      if (signature[offset + i] != 0) return null;
    }

    return DsaSignature._(
      Uint8List.sublistView(signature, 0, parameters.commitmentHashLength),
      z,
      hints,
    );
  }

  /// The commitment hash `c~`.
  final Uint8List commitmentHash;

  /// The response vector, `l` polynomials.
  final List<DsaPolynomial> z;

  /// Hint bits, one byte per coefficient for each of `k` polynomials.
  final List<Uint8List> hints;
}

/// Encodes the commitment `w1`, whose coefficients are below
/// `(q - 1) / (2 * gamma2)` (FIPS 204, algorithm 28).
Uint8List dsaEncodeW1(DsaParameters parameters, List<DsaPolynomial> w1) {
  final w1Bits = parameters.w1Bits;
  final w1Length = (dsaN * w1Bits) >> 3;
  final output = Uint8List(parameters.k * w1Length);
  for (var i = 0; i < parameters.k; i++) {
    _packBits(w1[i], w1Bits, output, i * w1Length);
  }
  return output;
}

/// Decodes one polynomial of the mask vector `y` from [input]
/// (FIPS 204, algorithm 34, the `BitUnpack` step).
DsaPolynomial dsaDecodeMask(DsaParameters parameters, Uint8List input) =>
    _unpackSigned(input, 0, parameters.gamma1, parameters.zBits);
