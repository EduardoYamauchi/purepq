import 'dart:typed_data';

import 'field.dart';
import 'ntt.dart';
import 'params.dart';

/// Packs the coefficients of [f] into [output] using [bits] bits each, least
/// significant bit first (FIPS 203, algorithm 5).
///
/// Writes `32 * bits` bytes starting at [offset].
void kemByteEncode(KemPolynomial f, int bits, Uint8List output, int offset) {
  var accumulator = 0;
  var pending = 0;
  var position = offset;
  for (var i = 0; i < kemN; i++) {
    accumulator |= f[i] << pending;
    pending += bits;
    while (pending >= 8) {
      output[position++] = accumulator & 0xff;
      accumulator >>= 8;
      pending -= 8;
    }
  }
}

/// Unpacks 256 values of [bits] bits each from [input], starting at [offset]
/// (FIPS 203, algorithm 6).
///
/// The values are returned as stored. For `bits == 12` they may be as large
/// as 4095, so callers must either reduce them or reject values of q and
/// above, depending on where the bytes came from.
KemPolynomial kemByteDecode(Uint8List input, int offset, int bits) {
  final f = KemPolynomial(kemN);
  final mask = (1 << bits) - 1;
  var accumulator = 0;
  var pending = 0;
  var position = offset;
  for (var i = 0; i < kemN; i++) {
    while (pending < bits) {
      accumulator |= input[position++] << pending;
      pending += 8;
    }
    f[i] = accumulator & mask;
    accumulator >>= bits;
    pending -= bits;
  }
  return f;
}

/// Rounds each coefficient of [f] to [bits] bits, in place
/// (FIPS 203, equation 4.7).
///
/// Computes `round(2^bits / q * x) mod 2^bits` with integer arithmetic. The
/// coefficients are secret when a message is being recovered, so the
/// quotient is taken without dividing.
void kemCompress(KemPolynomial f, int bits) {
  final mask = (1 << bits) - 1;
  for (var i = 0; i < kemN; i++) {
    f[i] = kemQuotient((f[i] << bits) + (kemQ >> 1)) & mask;
  }
}

/// Expands each [bits]-bit coefficient of [f] back to the range `[0, q)`,
/// in place (FIPS 203, equation 4.8).
///
/// Computes `round(q / 2^bits * y)` with integer arithmetic.
void kemDecompress(KemPolynomial f, int bits) {
  final half = 1 << (bits - 1);
  for (var i = 0; i < kemN; i++) {
    f[i] = (f[i] * kemQ + half) >> bits;
  }
}

/// `round(q / 2)`, the coefficient that stands for a message bit of 1.
const int _halfQ = (kemQ + 1) >> 1;

/// Expands each message bit of [f] to 0 or `round(q / 2)`, in place.
///
/// Gives the same result as [kemDecompress] with one bit. The bits are the
/// secret message, so each one selects the coefficient through a mask and
/// is not multiplied by q.
void kemDecompressMessage(KemPolynomial f) {
  for (var i = 0; i < kemN; i++) {
    f[i] = _halfQ & -f[i];
  }
}
