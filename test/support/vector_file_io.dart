import 'dart:io';

/// Reads a file below `test/vectors/`, or returns `null` when it is absent.
///
/// The tests run with the package root as the working directory.
String? readVectorFile(String relativePath) {
  final file = File('test/vectors/$relativePath');
  return file.existsSync() ? file.readAsStringSync() : null;
}
