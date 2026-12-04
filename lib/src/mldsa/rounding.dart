/// Rounding helpers of ML-DSA (FIPS 204, section 7.4).
///
/// Every function takes a residue in `[0, q)`. Most of them run on secret
/// values while signing, so they use shifts and masks where the standard
/// writes a division, and they do not branch on their input. They do branch
/// on the parameter set, which is public.
library;

import 'params.dart';

/// The high part `t1` of [r] after dropping its [dsaD] low bits
/// (FIPS 204, algorithm 35).
int dsaPower2RoundHigh(int r) => (r - dsaPower2RoundLow(r)) >> dsaD;

/// The low part `t0` of [r], in the range `(-2^(d-1), 2^(d-1)]`
/// (FIPS 204, algorithm 35).
int dsaPower2RoundLow(int r) {
  final low = r & ((1 << dsaD) - 1);
  // 1 when the low bits are above 2^(d-1) and must wrap to a negative value.
  final wraps = (low + (1 << (dsaD - 1)) - 1) >> dsaD;
  return low - (wraps << dsaD);
}

/// The high part of [r] with respect to `2 * gamma2`
/// (FIPS 204, algorithms 36 and 37).
///
/// The top bucket would hold only q - 1. It is merged into bucket 0, so the
/// result is below [DsaParameters.highPartCount].
int dsaHighBits(DsaParameters parameters, int r) {
  final bucket = _nearestBucket(parameters, r);
  return bucket -
      (parameters.highPartCount & -_isTopBucket(parameters, bucket));
}

/// The low part of [r] with respect to `2 * gamma2`, in the range
/// `(-gamma2, gamma2]` (FIPS 204, algorithms 36 and 38).
int dsaLowBits(DsaParameters parameters, int r) {
  final bucket = _nearestBucket(parameters, r);
  // In the merged top bucket the distance is measured to q, not to q - 1.
  return r - bucket * 2 * parameters.gamma2 - _isTopBucket(parameters, bucket);
}

/// Recovers the high part of a value from an approximation [r] of it and the
/// hint bit [hint] (FIPS 204, algorithm 40).
///
/// Only verification calls this, on public values, so it may branch.
int dsaUseHint(DsaParameters parameters, int hint, int r) {
  final high = dsaHighBits(parameters, r);
  if (hint == 0) return high;
  final last = parameters.highPartCount - 1;
  if (dsaLowBits(parameters, r) > 0) return high == last ? 0 : high + 1;
  return high == 0 ? last : high - 1;
}

/// 1 when [bucket] is the top bucket, the one that holds only q - 1, and 0
/// otherwise.
///
/// [bucket] is at most `highPartCount`, which is at most 44, so adding
/// `64 - highPartCount` sets bit 6 exactly for the top bucket.
int _isTopBucket(DsaParameters parameters, int bucket) =>
    (bucket + 64 - parameters.highPartCount) >> 6;

/// The index, from 0 to `highPartCount`, of the multiple of `2 * gamma2`
/// nearest to [r], with a tie going to the lower multiple.
///
/// For `gamma2 = (q - 1) / 32`, `2 * gamma2` is `2^7 * 4092`, and
/// `1025 / 2^22` is just above `1 / 4092`. For `gamma2 = (q - 1) / 88`,
/// `2 * gamma2` is `2^7 * 1488`, and `11275 / 2^24` is just above
/// `1 / 1488`. So the result is `r / 2^7`, rounded up, times that constant,
/// rounded to the nearest integer. This is the computation of the Dilithium
/// reference implementation, and the tests compare it with the definition
/// for every residue and both values of gamma2.
///
/// The largest intermediate value is `65472 * 11275 + 2^23`, below 2^31, so
/// the shifts behave the same on the Dart VM and on the web.
int _nearestBucket(DsaParameters parameters, int r) {
  final scaled = (r + 127) >> 7;
  return parameters.highPartCount == 16
      ? (scaled * 1025 + (1 << 21)) >> 22
      : (scaled * 11275 + (1 << 23)) >> 24;
}
