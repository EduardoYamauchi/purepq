import 'dart:typed_data';

const int _mask32 = 0xffffffff;

/// Initial hash value of SHA-256 (FIPS 180-4, section 5.3.3).
const List<int> _initialState = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, //
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19, //
];

/// Round constants of SHA-256 (FIPS 180-4, section 4.2.2).
const List<int> _roundConstants = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, //
  0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, //
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, //
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, //
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, //
  0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, //
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, //
  0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, //
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, //
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, //
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, //
  0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, //
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, //
  0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, //
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, //
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2, //
];

/// Initial hash value of SHA-224 (FIPS 180-4, section 5.3.2).
const List<int> _sha224InitialState = [
  0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, //
  0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4, //
];

/// Length of a SHA-256 digest in bytes.
const int sha256Length = 32;

/// Returns the SHA-256 digest of [data] (FIPS 180-4).
///
/// The package uses this hash for one thing: the thumbprint of a JSON Web
/// Key, which is computed over public data. Every intermediate value stays
/// below 2^53, so the result is the same on the Dart VM and when compiled to
/// JavaScript.
Uint8List sha256(List<int> data) => _hash(data, _initialState, sha256Length);

/// Returns the SHA-224 digest of [data] (FIPS 180-4), 28 bytes long.
///
/// The package uses it only as a pre-hash function of HashML-DSA, over the
/// message to sign.
Uint8List sha224(List<int> data) => _hash(data, _sha224InitialState, 28);

Uint8List _hash(List<int> data, List<int> initialState, int digestLength) {
  final length = data.length;
  // The message, one byte 0x80, zero bytes, then the length in bits as a
  // 64-bit number, filling a whole number of 64-byte blocks.
  final padded = Uint8List(((length + 9 + 63) >> 6) << 6)
    ..setRange(0, length, data);
  padded[length] = 0x80;
  final view = ByteData.sublistView(padded);
  view.setUint32(padded.length - 8, length >>> 29);
  view.setUint32(padded.length - 4, (length << 3) & _mask32);

  final state = Uint32List.fromList(initialState);
  final schedule = Uint32List(64);
  for (var offset = 0; offset < padded.length; offset += 64) {
    for (var t = 0; t < 16; t++) {
      schedule[t] = view.getUint32(offset + 4 * t);
    }
    for (var t = 16; t < 64; t++) {
      final x = schedule[t - 15];
      final y = schedule[t - 2];
      final sigma0 = _rotateRight(x, 7) ^ _rotateRight(x, 18) ^ (x >>> 3);
      final sigma1 = _rotateRight(y, 17) ^ _rotateRight(y, 19) ^ (y >>> 10);
      schedule[t] = schedule[t - 16] + sigma0 + schedule[t - 7] + sigma1;
    }

    var a = state[0];
    var b = state[1];
    var c = state[2];
    var d = state[3];
    var e = state[4];
    var f = state[5];
    var g = state[6];
    var h = state[7];
    for (var t = 0; t < 64; t++) {
      final sum1 =
          _rotateRight(e, 6) ^ _rotateRight(e, 11) ^ _rotateRight(e, 25);
      final choice = (e & f) ^ (~e & _mask32 & g);
      final temp1 =
          (h + sum1 + choice + _roundConstants[t] + schedule[t]) & _mask32;
      final sum0 =
          _rotateRight(a, 2) ^ _rotateRight(a, 13) ^ _rotateRight(a, 22);
      final majority = (a & b) ^ (a & c) ^ (b & c);
      final temp2 = (sum0 + majority) & _mask32;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) & _mask32;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) & _mask32;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
  }

  final words = ByteData(sha256Length);
  for (var i = 0; i < 8; i++) {
    words.setUint32(4 * i, state[i]);
  }
  return Uint8List.fromList(Uint8List.sublistView(words, 0, digestLength));
}

/// Rotates the 32-bit value [x] right by [n] bits.
int _rotateRight(int x, int n) => ((x >>> n) | (x << (32 - n))) & _mask32;
