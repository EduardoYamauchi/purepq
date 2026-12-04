@TestOn('vm')
library;

import 'dart:io';

import 'package:test/test.dart';

/// Guards against the timing weakness of dividing secret values (the
/// KyberSlash class): the lattice code and the elliptic curve code must not
/// contain `%` or `~/` at all.
///
/// Banning the operators outright is stricter than needed, since some
/// operands are public. It keeps the rule simple enough to check by reading.
void main() {
  final divisionOperator = RegExp('%|~/');

  for (final directory in ['lib/src/mlkem', 'lib/src/mldsa', 'lib/src/p384']) {
    test('$directory has no division or remainder operator', () {
      final files = Directory(directory)
          .listSync()
          .whereType<File>()
          .where((file) => file.path.endsWith('.dart'))
          .toList();
      expect(files, isNotEmpty);

      final offences = <String>[];
      for (final file in files) {
        final lines = file.readAsLinesSync();
        for (var i = 0; i < lines.length; i++) {
          final code = lines[i].split('//').first;
          if (divisionOperator.hasMatch(code)) {
            offences.add('${file.path}:${i + 1}: ${lines[i].trim()}');
          }
        }
      }
      expect(offences, isEmpty);
    });
  }
}
