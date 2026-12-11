import 'dart:typed_data';

import 'bytes.dart';

/// DER tag of an INTEGER.
const int derInteger = 0x02;

/// DER tag of a BIT STRING.
const int derBitString = 0x03;

/// DER tag of an OCTET STRING.
const int derOctetString = 0x04;

/// DER tag of an OBJECT IDENTIFIER.
const int derObjectIdentifier = 0x06;

/// DER tag of a SEQUENCE.
const int derSequence = 0x30;

/// DER tag of a primitive value with the context-specific tag `[0]`.
const int derContextZero = 0x80;

/// Encodes one DER element with [tag] whose content is the concatenation of
/// [parts].
///
/// The length is written in the shortest form, as DER requires.
Uint8List derEncode(int tag, List<List<int>> parts) {
  final content = concatBytes(parts);
  final length = content.length;
  final header = <int>[tag];
  if (length < 0x80) {
    header.add(length);
  } else if (length < 0x100) {
    header
      ..add(0x81)
      ..add(length);
  } else if (length < 0x10000) {
    header
      ..add(0x82)
      ..add(length >> 8)
      ..add(length & 0xff);
  } else {
    throw ArgumentError.value(length, 'length', 'Too long for this encoder');
  }
  return concatBytes([header, content]);
}

/// Reads DER elements one after another from a byte sequence.
///
/// The reader is strict. It accepts only definite lengths in their shortest
/// form and never reads past the end. Every problem is reported as a
/// [FormatException] whose message describes the structure and never
/// contains the data.
final class DerReader {
  /// Creates a reader over [_data].
  DerReader(this._data);

  final Uint8List _data;
  var _offset = 0;

  /// Whether every byte has been read.
  bool get isAtEnd => _offset == _data.length;

  /// The tag of the next element, or `null` at the end.
  int? get nextTag => isAtEnd ? null : _data[_offset];

  /// Reads the next element, which must have [tag], and returns a view of
  /// its content.
  Uint8List read(int tag, String name) {
    if (isAtEnd) throw FormatException('$name is missing');
    if (_data[_offset] != tag) {
      throw FormatException('$name has an unexpected type');
    }
    final length = _readLength(name);
    if (length > _data.length - _offset) {
      throw FormatException('$name is longer than the data');
    }
    final content = Uint8List.sublistView(_data, _offset, _offset + length);
    _offset += length;
    return content;
  }

  /// Fails unless every byte has been read.
  void expectEnd(String name) {
    if (!isAtEnd) throw FormatException('Unexpected data after $name');
  }

  /// Reads the length that follows the tag at the current offset.
  int _readLength(String name) {
    _offset++;
    if (isAtEnd) throw FormatException('$name is cut short');
    final first = _data[_offset++];
    if (first < 0x80) return first;

    final byteCount = first & 0x7f;
    if (byteCount == 0 || byteCount > 2) {
      throw FormatException('$name has an unsupported length encoding');
    }
    if (byteCount > _data.length - _offset) {
      throw FormatException('$name is cut short');
    }
    var length = 0;
    for (var i = 0; i < byteCount; i++) {
      length = (length << 8) | _data[_offset++];
    }
    // DER allows only the shortest encoding of a length.
    if (length < (byteCount == 1 ? 0x80 : 0x100)) {
      throw FormatException('$name has a length that is not in DER form');
    }
    return length;
  }
}
