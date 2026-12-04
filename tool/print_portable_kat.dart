// Prints the digests pinned by test/portable_kat_test.dart.
//
// Run it on the Dart VM after the ACVP and Wycheproof tests pass, then paste
// the output into the test. The vector files are not part of the published
// package, so this test is what still pins the outputs when the package is
// tested from the pub cache.
//
// Usage: dart run tool/print_portable_kat.dart

import 'dart:io';
import 'dart:typed_data';

import 'package:purepq/purepq.dart';
import 'package:purepq/src/hybrid/secp384r1_ml_kem_1024_internal.dart';
import 'package:purepq/src/internal/sha2.dart';
import 'package:purepq/src/mlkem/ml_kem_internal.dart';
import 'package:purepq/src/mlkem/params.dart';

Uint8List _pattern(int length, int seed) => Uint8List.fromList([
  for (var i = 0; i < length; i++) (i * 131 + seed) & 0xff,
]);

String _digest(List<int> bytes) => [
  for (final byte in Sha384.hash(bytes)) byte.toRadixString(16).padLeft(2, '0'),
].join();

void _print(String name, Map<String, List<int>> values) {
  stdout.writeln("  '$name': {");
  for (final MapEntry(:key, :value) in values.entries) {
    final digest = _digest(value);
    stdout
      ..writeln("    '$key':")
      ..writeln("        '${digest.substring(0, 64)}'")
      ..writeln("        '${digest.substring(64)}',");
  }
  stdout.writeln('  },');
}

void main() {
  stdout.writeln('const _expected = {');
  for (var i = 0; i < MlKem.values.length; i++) {
    final kem = MlKem.values[i];
    final keyPair = kem.keyPairFromSeed(_pattern(64, 11));
    final (sharedSecret, ciphertext) = MlKemInternal.encapsulate(
      KemParameters.values[i],
      keyPair.encapsulationKey,
      _pattern(32, 12),
    );
    _print(kem.name, {
      'encapsulationKey': keyPair.encapsulationKey,
      'decapsulationKey': keyPair.decapsulationKey,
      'ciphertext': ciphertext,
      'sharedSecret': sharedSecret,
    });
  }
  for (final dsa in MlDsa.values) {
    final keyPair = dsa.keyPairFromSeed(_pattern(32, 13));
    _print(dsa.name, {
      'publicKey': keyPair.publicKey,
      'privateKey': keyPair.privateKey,
      'signature': dsa.sign(
        keyPair.privateKey,
        _pattern(100, 14),
        context: _pattern(10, 15),
        deterministic: true,
      ),
    });
  }
  final (clientShare, decapsulationKey) = SecP384r1MlKem1024Internal.clientKey(
    _pattern(48, 16),
    _pattern(32, 17),
    _pattern(32, 18),
  );
  final (serverShare, sharedSecret) = SecP384r1MlKem1024Internal.respond(
    clientShare,
    _pattern(48, 19),
    _pattern(32, 20),
  );
  _print(SecP384r1MlKem1024.name, {
    'clientShare': clientShare,
    'decapsulationKey': decapsulationKey,
    'serverShare': serverShare,
    'sharedSecret': sharedSecret,
  });
  stdout.writeln('};');
}
