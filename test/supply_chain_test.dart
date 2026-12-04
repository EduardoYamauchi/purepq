@TestOn('vm')
library;

import 'dart:io';

import 'package:test/test.dart';

/// Checks the properties that keep the package free of a supply chain: no
/// runtime dependency, no native code, no build step.
///
/// The parser below reads only the subset of YAML that `pubspec.yaml` uses:
/// top-level keys and the keys indented under them.
Map<String, List<String>> _topLevelSections(String yaml) {
  final sections = <String, List<String>>{};
  String? current;
  for (final rawLine in yaml.split('\n')) {
    final line = rawLine.split(' #').first.trimRight();
    if (line.trim().isEmpty || line.trimLeft().startsWith('#')) continue;
    final key = RegExp(r'^([A-Za-z_][A-Za-z0-9_]*):').firstMatch(line);
    if (key != null) {
      current = key.group(1)!;
      final entries = sections.putIfAbsent(current, () => <String>[]);
      // An inline value such as `dependencies: {http: any}` counts as an
      // entry of its own.
      final inline = line.substring(key.end).trim();
      if (inline.isNotEmpty) entries.add(inline);
    } else if (current != null) {
      final child = RegExp(r'^  ([A-Za-z_][A-Za-z0-9_]*):').firstMatch(line);
      if (child != null) sections[current]!.add(child.group(1)!);
    }
  }
  return sections;
}

List<File> _dartFiles(String directory) => Directory(directory)
    .listSync(recursive: true)
    .whereType<File>()
    .where((file) => file.path.endsWith('.dart'))
    .toList();

void main() {
  final sections = _topLevelSections(File('pubspec.yaml').readAsStringSync());

  group('pubspec.yaml', () {
    test('the parser sees the sections it guards', () {
      expect(sections['name'], ['purepq']);
      expect(sections['dev_dependencies'], isNotEmpty);
      expect(
        _topLevelSections('dependencies:\n  http: ^1.0.0\n')['dependencies'],
        ['http'],
      );
      expect(_topLevelSections('dependencies: {http: any}\n')['dependencies'], [
        '{http: any}',
      ]);
    });

    test('has no runtime dependency', () {
      expect(sections['dependencies'] ?? const <String>[], isEmpty);
      expect(sections['dependency_overrides'] ?? const <String>[], isEmpty);
    });

    test('has only test and lints as development dependencies', () {
      expect(sections['dev_dependencies']!.toSet(), {'lints', 'test'});
    });

    test('declares no plugin, native asset, hook or executable', () {
      for (final key in ['flutter', 'plugin', 'hooks', 'executables']) {
        expect(sections.containsKey(key), isFalse, reason: key);
      }
    });
  });

  group('lib/', () {
    final files = _dartFiles('lib');

    test('imports only dart:math, dart:typed_data and its own files, '
        'and dart:convert in the JOSE layer', () {
      expect(files, isNotEmpty);
      final directive = RegExp(
        r'''^\s*(?:import|export|part)\s+['"]([^'"]+)['"]''',
      );
      final offences = <String>[];
      for (final file in files) {
        for (final line in file.readAsLinesSync()) {
          final uri = directive.firstMatch(line)?.group(1);
          if (uri == null) continue;
          final allowed =
              uri == 'dart:math' ||
              uri == 'dart:typed_data' ||
              // JSON and base64url exist only at the edge, in the layer
              // that reads and writes JSON Web Tokens.
              (uri == 'dart:convert' &&
                  file.path.replaceAll(r'\', '/') == 'lib/src/jose.dart') ||
              uri.startsWith('package:purepq/') ||
              !uri.contains(':');
          if (!allowed) offences.add('${file.path}: $uri');
        }
      }
      expect(offences, isEmpty);
    });

    test('has no foreign function interface and no generated code', () {
      final forbidden = RegExp(
        r'dart:ffi|dart:io|dart:isolate|dart:mirrors|dart:js|'
        r'@Native|@pragma|\bexternal\b|^\s*part\s',
      );
      final offences = <String>[];
      for (final file in files) {
        if (file.path.endsWith('.g.dart')) offences.add(file.path);
        final lines = file.readAsLinesSync();
        for (var i = 0; i < lines.length; i++) {
          // Comments may use these words. Code may not.
          final code = lines[i].split('//').first;
          if (forbidden.hasMatch(code)) {
            offences.add('${file.path}:${i + 1}: ${lines[i].trim()}');
          }
        }
      }
      expect(offences, isEmpty);
    });

    test('does not use BigInt', () {
      // BigInt arithmetic takes a time that depends on the values, so it
      // must not touch a secret. Keeping it out of lib/ altogether is
      // stricter than needed and simple to check.
      final offences = <String>[];
      for (final file in files) {
        final lines = file.readAsLinesSync();
        for (var i = 0; i < lines.length; i++) {
          final code = lines[i].split('//').first;
          if (code.contains('BigInt')) {
            offences.add('${file.path}:${i + 1}: ${lines[i].trim()}');
          }
        }
      }
      expect(offences, isEmpty);
    });
  });

  group('repository', () {
    test('has no build hook and no code generation configuration', () {
      for (final path in ['hook', 'build.yaml', 'ffigen.yaml', 'native']) {
        expect(
          FileSystemEntity.typeSync(path),
          FileSystemEntityType.notFound,
          reason: path,
        );
      }
    });

    test('has no native source or binary under lib/, bin/ or tool/', () {
      const extensions = [
        '.c', '.cc', '.cpp', '.h', '.m', '.mm', '.rs', '.go', '.swift', //
        '.kt', '.java', '.so', '.dylib', '.dll', '.a', '.o', '.wasm', '.exe',
      ];
      final offences = <String>[];
      for (final directory in ['lib', 'bin', 'tool']) {
        if (!Directory(directory).existsSync()) continue;
        for (final entity in Directory(directory).listSync(recursive: true)) {
          if (extensions.any(entity.path.endsWith)) offences.add(entity.path);
        }
      }
      expect(offences, isEmpty);
    });
  });
}
