import 'dart:typed_data';

import 'sha512_constants.dart';

const int _mask32 = 0xffffffff;
const int _twoPow32 = 0x100000000;

/// Initial hash value of SHA-384 (FIPS 180-4, section 5.3.4).
const List<int> _sha384InitialState = [
  0xcbbb9d5d, 0xc1059ed8, 0x629a292a, 0x367cd507, //
  0x9159015a, 0x3070dd17, 0x152fecd8, 0xf70e5939, //
  0x67332667, 0xffc00b31, 0x8eb44a87, 0x68581511, //
  0xdb0c2e0d, 0x64f98fa7, 0x47b5481d, 0xbefa4fa4, //
];

/// Initial hash value of SHA-512 (FIPS 180-4, section 5.3.5).
const List<int> _sha512InitialState = [
  0x6a09e667, 0xf3bcc908, 0xbb67ae85, 0x84caa73b, //
  0x3c6ef372, 0xfe94f82b, 0xa54ff53a, 0x5f1d36f1, //
  0x510e527f, 0xade682d1, 0x9b05688c, 0x2b3e6c1f, //
  0x1f83d9ab, 0xfb41bd6b, 0x5be0cd19, 0x137e2179, //
];

/// Initial hash value of SHA-512/224 (FIPS 180-4, section 5.3.6.1).
const List<int> _sha512t224InitialState = [
  0x8c3d37c8, 0x19544da2, 0x73e19966, 0x89dcd4d6, //
  0x1dfab7ae, 0x32ff9c82, 0x679dd514, 0x582f9fcf, //
  0x0f6d2b69, 0x7bd44da8, 0x77e36f73, 0x04c48942, //
  0x3f9d85a8, 0x6a1d36c8, 0x1112e6ad, 0x91d692a1, //
];

/// Initial hash value of SHA-512/256 (FIPS 180-4, section 5.3.6.2).
const List<int> _sha512t256InitialState = [
  0x22312194, 0xfc2bf72c, 0x9f555fa3, 0xc84c64c2, //
  0x2393b86b, 0x6f53b151, 0x96387719, 0x5940eabd, //
  0x96283ee2, 0xa88effe3, 0xbe5e1e25, 0x53863992, //
  0x2b0199fc, 0x2c85b8aa, 0x0eb72ddc, 0x81c52ca2, //
];

/// SHA-512/224 of [data] (FIPS 180-4), 28 bytes long.
///
/// The package uses it only as a pre-hash function of HashML-DSA.
Uint8List sha512t224(List<int> data) =>
    (_Sha512Truncated(_sha512t224InitialState, 28)..update(data)).digest();

/// SHA-512/256 of [data] (FIPS 180-4), 32 bytes long.
///
/// The package uses it only as a pre-hash function of HashML-DSA.
Uint8List sha512t256(List<int> data) =>
    (_Sha512Truncated(_sha512t256InitialState, 32)..update(data)).digest();

/// Shared engine behind [Sha384], [Sha512] and SHA-512/t (FIPS 180-4).
///
/// The hashes run the same compression function and differ only in their
/// initial state and in how many output bytes they keep.
///
/// Every 64-bit word is held as two 32-bit halves, so results are identical on
/// the Dart VM and when compiled to JavaScript.
sealed class Sha2 {
  Sha2._(List<int> initialState, this.digestLength) {
    _state.setAll(0, initialState);
  }

  /// Number of input bytes consumed by one compression step.
  static const int blockLength = 128;

  /// Length of the digest in bytes.
  final int digestLength;

  final Uint32List _state = Uint32List(16);
  final Uint32List _schedule = Uint32List(160);
  final Uint8List _block = Uint8List(blockLength);

  int _blockOffset = 0;
  int _messageLength = 0;
  bool _finished = false;

  /// Feeds more message bytes into the hash.
  ///
  /// Call it as many times as needed, then call [digest] once.
  ///
  /// Throws [StateError] if [digest] has already been called.
  void update(List<int> data) {
    if (_finished) {
      throw StateError('digest() has already been called on this instance.');
    }
    _messageLength += data.length;
    for (var i = 0; i < data.length; i++) {
      _block[_blockOffset++] = data[i];
      if (_blockOffset == blockLength) {
        _compress();
        _blockOffset = 0;
      }
    }
  }

  /// Finishes the computation and returns the digest.
  ///
  /// The instance cannot be used again afterwards.
  ///
  /// Throws [StateError] if called twice.
  Uint8List digest() {
    if (_finished) {
      throw StateError('digest() has already been called on this instance.');
    }
    _finished = true;

    // Padding: a single 1 bit, zeros, then the message length in bits as a
    // 128-bit big-endian integer.
    _block[_blockOffset++] = 0x80;
    if (_blockOffset > blockLength - 16) {
      _block.fillRange(_blockOffset, blockLength, 0);
      _compress();
      _blockOffset = 0;
    }
    _block.fillRange(_blockOffset, blockLength - 8, 0);
    final view = ByteData.sublistView(_block);
    view.setUint32(blockLength - 8, _messageLength ~/ 0x20000000);
    view.setUint32(blockLength - 4, (_messageLength * 8) & _mask32);
    _compress();

    // Copy into a buffer of exactly the digest size. Returning a view would
    // expose the truncated state words of SHA-384 through `buffer`.
    final words = ByteData(64);
    for (var i = 0; i < 16; i++) {
      words.setUint32(4 * i, _state[i]);
    }
    return Uint8List.fromList(Uint8List.sublistView(words, 0, digestLength));
  }

  /// Runs the SHA-512 compression function on the buffered block.
  void _compress() {
    final w = _schedule;
    final k = sha512RoundConstants;
    final view = ByteData.sublistView(_block);

    for (var i = 0; i < 32; i++) {
      w[i] = view.getUint32(4 * i);
    }
    for (var t = 32; t < 160; t += 2) {
      final h15 = w[t - 30];
      final l15 = w[t - 29];
      final h2 = w[t - 4];
      final l2 = w[t - 3];
      // sigma0 = rotr(1) ^ rotr(8) ^ shr(7)
      final s0High =
          (((h15 >>> 1) | (l15 << 31)) ^
              ((h15 >>> 8) | (l15 << 24)) ^
              (h15 >>> 7)) &
          _mask32;
      final s0Low =
          (((l15 >>> 1) | (h15 << 31)) ^
              ((l15 >>> 8) | (h15 << 24)) ^
              ((l15 >>> 7) | (h15 << 25))) &
          _mask32;
      // sigma1 = rotr(19) ^ rotr(61) ^ shr(6)
      final s1High =
          (((h2 >>> 19) | (l2 << 13)) ^
              ((l2 >>> 29) | (h2 << 3)) ^
              (h2 >>> 6)) &
          _mask32;
      final s1Low =
          (((l2 >>> 19) | (h2 << 13)) ^
              ((h2 >>> 29) | (l2 << 3)) ^
              ((l2 >>> 6) | (h2 << 26))) &
          _mask32;
      final low = s1Low + w[t - 13] + s0Low + w[t - 31];
      w[t + 1] = low;
      w[t] = s1High + w[t - 14] + s0High + w[t - 32] + low ~/ _twoPow32;
    }

    final s = _state;
    var ah = s[0], al = s[1];
    var bh = s[2], bl = s[3];
    var ch = s[4], cl = s[5];
    var dh = s[6], dl = s[7];
    var eh = s[8], el = s[9];
    var fh = s[10], fl = s[11];
    var gh = s[12], gl = s[13];
    var hh = s[14], hl = s[15];

    for (var t = 0; t < 160; t += 2) {
      // Sigma1(e) = rotr(14) ^ rotr(18) ^ rotr(41)
      final sigma1High =
          (((eh >>> 14) | (el << 18)) ^
              ((eh >>> 18) | (el << 14)) ^
              ((el >>> 9) | (eh << 23))) &
          _mask32;
      final sigma1Low =
          (((el >>> 14) | (eh << 18)) ^
              ((el >>> 18) | (eh << 14)) ^
              ((eh >>> 9) | (el << 23))) &
          _mask32;
      final chooseHigh = ((eh & fh) ^ (~eh & gh)) & _mask32;
      final chooseLow = ((el & fl) ^ (~el & gl)) & _mask32;

      var t1Low = hl + sigma1Low + chooseLow + k[t + 1] + w[t + 1];
      final t1High =
          (hh + sigma1High + chooseHigh + k[t] + w[t] + t1Low ~/ _twoPow32) &
          _mask32;
      t1Low &= _mask32;

      // Sigma0(a) = rotr(28) ^ rotr(34) ^ rotr(39)
      final sigma0High =
          (((ah >>> 28) | (al << 4)) ^
              ((al >>> 2) | (ah << 30)) ^
              ((al >>> 7) | (ah << 25))) &
          _mask32;
      final sigma0Low =
          (((al >>> 28) | (ah << 4)) ^
              ((ah >>> 2) | (al << 30)) ^
              ((ah >>> 7) | (al << 25))) &
          _mask32;
      final majorityHigh = (ah & bh) ^ (ah & ch) ^ (bh & ch);
      final majorityLow = (al & bl) ^ (al & cl) ^ (bl & cl);

      var t2Low = sigma0Low + majorityLow;
      final t2High = (sigma0High + majorityHigh + t2Low ~/ _twoPow32) & _mask32;
      t2Low &= _mask32;

      hh = gh;
      hl = gl;
      gh = fh;
      gl = fl;
      fh = eh;
      fl = el;
      el = dl + t1Low;
      eh = (dh + t1High + el ~/ _twoPow32) & _mask32;
      el &= _mask32;
      dh = ch;
      dl = cl;
      ch = bh;
      cl = bl;
      bh = ah;
      bl = al;
      al = t1Low + t2Low;
      ah = (t1High + t2High + al ~/ _twoPow32) & _mask32;
      al &= _mask32;
    }

    _addToState(0, ah, al);
    _addToState(2, bh, bl);
    _addToState(4, ch, cl);
    _addToState(6, dh, dl);
    _addToState(8, eh, el);
    _addToState(10, fh, fl);
    _addToState(12, gh, gl);
    _addToState(14, hh, hl);
  }

  void _addToState(int index, int high, int low) {
    final sum = _state[index + 1] + low;
    _state[index + 1] = sum;
    _state[index] = _state[index] + high + sum ~/ _twoPow32;
  }
}

/// The SHA-384 hash function (FIPS 180-4).
///
/// One-shot use:
///
/// ```dart
/// final digest = Sha384.hash(utf8.encode('message'));
/// ```
///
/// Incremental use:
///
/// ```dart
/// final hasher = Sha384()
///   ..update(header)
///   ..update(body);
/// final digest = hasher.digest();
/// ```
final class Sha384 extends Sha2 {
  /// Creates an empty SHA-384 computation.
  Sha384() : super._(_sha384InitialState, length);

  /// Length of a SHA-384 digest in bytes.
  static const int length = 48;

  /// Returns the SHA-384 digest of [data].
  static Uint8List hash(List<int> data) => (Sha384()..update(data)).digest();
}

/// The SHA-512 hash function (FIPS 180-4).
///
/// One-shot use:
///
/// ```dart
/// final digest = Sha512.hash(utf8.encode('message'));
/// ```
///
/// Incremental use:
///
/// ```dart
/// final hasher = Sha512()
///   ..update(header)
///   ..update(body);
/// final digest = hasher.digest();
/// ```
final class Sha512 extends Sha2 {
  /// Creates an empty SHA-512 computation.
  Sha512() : super._(_sha512InitialState, length);

  /// Length of a SHA-512 digest in bytes.
  static const int length = 64;

  /// Returns the SHA-512 digest of [data].
  static Uint8List hash(List<int> data) => (Sha512()..update(data)).digest();
}

/// SHA-512/t: the compression function of SHA-512 with its own initial
/// state, truncated to the digest length (FIPS 180-4, section 6.7).
final class _Sha512Truncated extends Sha2 {
  _Sha512Truncated(super.initialState, super.digestLength) : super._();
}
