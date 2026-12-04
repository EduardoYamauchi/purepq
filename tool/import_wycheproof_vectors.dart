// Imports the Project Wycheproof test vectors that apply to this package.
//
// Wycheproof collects inputs that have broken real implementations: edge
// cases, malformed encodings and known attacks. This tool copies the files
// for every parameter set of ML-KEM and ML-DSA and for ECDH on P-384
// unchanged.
//
// Usage:
//
//   dart run tool/import_wycheproof_vectors.dart <testvectors_v1-dir> <commit>
//
// where <testvectors_v1-dir> is that directory of a checkout of
// https://github.com/C2SP/wycheproof and <commit> is its commit hash. The
// output goes to test/vectors/wycheproof/.

import 'dart:io';

final _copied = [
  for (final set in ['512', '768', '1024']) ...[
    'mlkem_${set}_test.json',
    'mlkem_${set}_encaps_test.json',
    'mlkem_${set}_keygen_seed_test.json',
    'mlkem_${set}_semi_expanded_decaps_test.json',
  ],
  for (final set in ['44', '65', '87']) ...[
    'mldsa_${set}_sign_seed_test.json',
    'mldsa_${set}_sign_noseed_test.json',
    'mldsa_${set}_verify_test.json',
  ],
  'ecdh_secp384r1_test.json',
  'ecdh_secp384r1_ecpoint_test.json',
];

void main(List<String> arguments) {
  if (arguments.length != 2) {
    stderr.writeln(
      'Usage: dart run tool/import_wycheproof_vectors.dart '
      '<testvectors_v1-dir> <commit>',
    );
    exitCode = 64;
    return;
  }
  final inputDirectory = arguments[0];
  final commit = arguments[1];
  final outputDirectory = Directory('test/vectors/wycheproof')
    ..createSync(recursive: true);

  for (final name in _copied) {
    File('$inputDirectory/$name').copySync('${outputDirectory.path}/$name');
    stdout.writeln('$name: copied');
  }
  File('${outputDirectory.path}/COMMIT').writeAsStringSync('$commit\n');
}
