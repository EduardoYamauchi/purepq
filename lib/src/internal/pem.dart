import 'dart:typed_data';

import 'base64.dart';

const int _lineLength = 64;

/// Wraps [der] in the textual encoding of RFC 7468 with the given [label],
/// for example `PUBLIC KEY`.
String pemEncode(String label, Uint8List der) {
  final body = base64Encode(der);
  final buffer = StringBuffer('-----BEGIN $label-----\n');
  for (var start = 0; start < body.length; start += _lineLength) {
    final end = start + _lineLength;
    buffer.writeln(
      body.substring(start, end < body.length ? end : body.length),
    );
  }
  buffer.writeln('-----END $label-----');
  return buffer.toString();
}

/// Extracts the bytes of the PEM block [text], which must carry [label].
///
/// The text must hold exactly one block, with nothing but whitespace around
/// it.
///
/// Throws [FormatException] if the text is not such a block.
Uint8List pemDecode(String label, String text) {
  final begin = '-----BEGIN $label-----';
  final end = '-----END $label-----';
  final trimmed = text.trim();
  if (!trimmed.startsWith(begin) || !trimmed.endsWith(end)) {
    throw FormatException('Expected one PEM block with the label "$label"');
  }
  if (trimmed.length < begin.length + end.length) {
    throw const FormatException('The PEM block is cut short');
  }
  final body = trimmed.substring(begin.length, trimmed.length - end.length);

  // Line breaks sit at positions that depend only on the length.
  final compact = StringBuffer();
  for (var i = 0; i < body.length; i++) {
    final unit = body.codeUnitAt(i);
    final isWhitespace =
        unit == 0x20 || unit == 0x09 || unit == 0x0a || unit == 0x0d;
    if (!isWhitespace) compact.writeCharCode(unit);
  }
  return base64Decode(compact.toString());
}
