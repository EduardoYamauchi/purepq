import 'dart:typed_data';

/// Rotation offsets of the rho step (FIPS 202, table 2), indexed by lane
/// `x + 5 * y`.
const List<int> _rhoOffsets = [
  0, 1, 62, 28, 27, //
  36, 44, 6, 55, 20, //
  3, 10, 43, 25, 39, //
  41, 45, 15, 21, 8, //
  18, 2, 61, 56, 14, //
];

/// Destination lane of the pi step: lane `(x, y)` moves to
/// `(y, 2x + 3y mod 5)`.
final List<int> _piTargets = List<int>.generate(25, (lane) {
  final x = lane % 5;
  final y = lane ~/ 5;
  return y + 5 * ((2 * x + 3 * y) % 5);
}, growable: false);

/// Low 32 bits of the iota round constants (FIPS 202, algorithm 5).
const List<int> _roundConstantsLow = [
  0x00000001, 0x00008082, 0x0000808a, 0x80008000, 0x0000808b, 0x80000001, //
  0x80008081, 0x00008009, 0x0000008a, 0x00000088, 0x80008009, 0x8000000a, //
  0x8000808b, 0x0000008b, 0x00008089, 0x00008003, 0x00008002, 0x00000080, //
  0x0000800a, 0x8000000a, 0x80008081, 0x00008080, 0x80000001, 0x80008008, //
];

/// High 32 bits of the iota round constants (FIPS 202, algorithm 5).
const List<int> _roundConstantsHigh = [
  0x00000000, 0x00000000, 0x80000000, 0x80000000, 0x00000000, 0x00000000, //
  0x80000000, 0x80000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, //
  0x00000000, 0x80000000, 0x80000000, 0x80000000, 0x80000000, 0x80000000, //
  0x00000000, 0x80000000, 0x80000000, 0x80000000, 0x00000000, 0x80000000, //
];

/// A Keccak sponge (FIPS 202) over the Keccak-f[1600] permutation.
///
/// This type is internal. The package only uses SHA-3 and SHAKE where
/// FIPS 203 and FIPS 204 require them inside ML-KEM and ML-DSA.
///
/// Each 64-bit lane is held as two 32-bit words (low word first). That keeps
/// every operation inside 32 bits, so the same code is correct on the Dart VM
/// and when compiled to JavaScript, where integers lose precision above 2^53.
final class KeccakSponge {
  KeccakSponge._(this._rate, this._domainSuffix);

  /// A SHAKE128 extendable output function.
  factory KeccakSponge.shake128() => KeccakSponge._(168, 0x1f);

  /// A SHAKE256 extendable output function.
  factory KeccakSponge.shake256() => KeccakSponge._(136, 0x1f);

  factory KeccakSponge._sha3(int digestLength) =>
      KeccakSponge._(200 - 2 * digestLength, 0x06);

  /// Sponge rate in bytes.
  final int _rate;

  /// Domain separation bits merged with the first padding bit.
  final int _domainSuffix;

  final Uint32List _state = Uint32List(50);
  final Uint32List _columnParity = Uint32List(10);
  final Uint32List _scratch = Uint32List(50);

  int _offset = 0;
  bool _squeezing = false;

  /// Absorbs [data] into the sponge.
  ///
  /// Throws [StateError] once [squeeze] has been called.
  void absorb(List<int> data) {
    if (_squeezing) {
      throw StateError('Cannot absorb after squeezing has started.');
    }
    final state = _state;
    var offset = _offset;
    for (var i = 0; i < data.length; i++) {
      state[offset >> 2] ^= (data[i] & 0xff) << ((offset & 3) << 3);
      offset++;
      if (offset == _rate) {
        _permute();
        offset = 0;
      }
    }
    _offset = offset;
  }

  /// Returns the next [length] output bytes.
  ///
  /// The first call pads the input and switches the sponge to squeezing mode.
  /// Later calls continue the same output stream.
  Uint8List squeeze(int length) {
    if (!_squeezing) _finishAbsorbing();
    final output = Uint8List(length);
    final state = _state;
    var offset = _offset;
    for (var i = 0; i < length; i++) {
      if (offset == _rate) {
        _permute();
        offset = 0;
      }
      output[i] = state[offset >> 2] >>> ((offset & 3) << 3);
      offset++;
    }
    _offset = offset;
    return output;
  }

  void _finishAbsorbing() {
    _state[_offset >> 2] ^= _domainSuffix << ((_offset & 3) << 3);
    final last = _rate - 1;
    _state[last >> 2] ^= 0x80 << ((last & 3) << 3);
    _permute();
    _offset = 0;
    _squeezing = true;
  }

  /// Applies the 24 rounds of Keccak-f[1600] to the state.
  void _permute() {
    final s = _state;
    final c = _columnParity;
    final b = _scratch;

    for (var round = 0; round < 24; round++) {
      // Theta: mix each lane with the parity of two neighbouring columns.
      for (var word = 0; word < 10; word++) {
        c[word] =
            s[word] ^ s[word + 10] ^ s[word + 20] ^ s[word + 30] ^ s[word + 40];
      }
      for (var x = 0; x < 5; x++) {
        final previous = ((x + 4) % 5) * 2;
        final next = ((x + 1) % 5) * 2;
        final nextLow = c[next];
        final nextHigh = c[next + 1];
        final dLow = c[previous] ^ ((nextLow << 1) | (nextHigh >>> 31));
        final dHigh = c[previous + 1] ^ ((nextHigh << 1) | (nextLow >>> 31));
        for (var row = 0; row < 50; row += 10) {
          s[row + 2 * x] ^= dLow;
          s[row + 2 * x + 1] ^= dHigh;
        }
      }

      // Rho and pi: rotate each lane and move it to its new position.
      for (var lane = 0; lane < 25; lane++) {
        final low = s[2 * lane];
        final high = s[2 * lane + 1];
        final rotation = _rhoOffsets[lane];
        final target = 2 * _piTargets[lane];
        if (rotation == 0) {
          b[target] = low;
          b[target + 1] = high;
        } else if (rotation < 32) {
          b[target] = (low << rotation) | (high >>> (32 - rotation));
          b[target + 1] = (high << rotation) | (low >>> (32 - rotation));
        } else {
          final r = rotation - 32;
          b[target] = (high << r) | (low >>> (32 - r));
          b[target + 1] = (low << r) | (high >>> (32 - r));
        }
      }

      // Chi: the only non-linear step, applied along each row.
      for (var row = 0; row < 50; row += 10) {
        for (var word = 0; word < 10; word++) {
          s[row + word] =
              b[row + word] ^
              (~b[row + (word + 2) % 10] & b[row + (word + 4) % 10]);
        }
      }

      // Iota: break the symmetry between rounds.
      s[0] ^= _roundConstantsLow[round];
      s[1] ^= _roundConstantsHigh[round];
    }
  }
}

/// SHA3-224 of the concatenation of [parts].
Uint8List sha3Hash224(List<List<int>> parts) => _sha3(28, parts);

/// SHA3-256 of the concatenation of [parts].
Uint8List sha3Hash256(List<List<int>> parts) => _sha3(32, parts);

/// SHA3-384 of the concatenation of [parts].
Uint8List sha3Hash384(List<List<int>> parts) => _sha3(48, parts);

/// SHA3-512 of the concatenation of [parts].
Uint8List sha3Hash512(List<List<int>> parts) => _sha3(64, parts);

/// The first [length] bytes of SHAKE256 over the concatenation of [parts].
Uint8List shake256(List<List<int>> parts, int length) {
  final sponge = KeccakSponge.shake256();
  for (final part in parts) {
    sponge.absorb(part);
  }
  return sponge.squeeze(length);
}

Uint8List _sha3(int digestLength, List<List<int>> parts) {
  final sponge = KeccakSponge._sha3(digestLength);
  for (final part in parts) {
    sponge.absorb(part);
  }
  return sponge.squeeze(digestLength);
}
