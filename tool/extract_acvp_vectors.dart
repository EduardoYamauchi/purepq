// Extracts the NIST ACVP test vectors this package uses.
//
// The ACVP-Server repository publishes vectors for ML-KEM and ML-DSA. This
// tool keeps every parameter set and every test group of pure ML-DSA and
// ML-KEM. The groups of the pre-hash variant HashML-DSA go to files of their
// own. Within each case only the fields the tests read are kept, and no value
// is edited.
//
// Usage:
//
//   dart run tool/extract_acvp_vectors.dart <json-files-dir> <commit>
//
// where <json-files-dir> is a checkout of
// https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files
// and <commit> is the commit hash of that checkout. The output goes to
// test/vectors/.

import 'dart:convert';
import 'dart:io';

const _source = 'https://github.com/usnistgov/ACVP-Server';

void main(List<String> arguments) {
  if (arguments.length != 2) {
    stderr.writeln(
      'Usage: dart run tool/extract_acvp_vectors.dart '
      '<json-files-dir> <commit>',
    );
    exitCode = 64;
    return;
  }
  final inputDirectory = arguments[0];
  final commit = arguments[1];

  _extract(
    inputDirectory: inputDirectory,
    commit: commit,
    suite: 'ML-KEM-keyGen-FIPS203',
    output: 'ml_kem_keygen.json',
    testFields: const ['tcId', 'd', 'z', 'ek', 'dk'],
  );
  _extract(
    inputDirectory: inputDirectory,
    commit: commit,
    suite: 'ML-KEM-encapDecap-FIPS203',
    output: 'ml_kem_encap_decap.json',
    groupFields: const ['function'],
    testFields: const [
      'tcId',
      'ek',
      'dk',
      'c',
      'k',
      'm',
      'testPassed',
      'reason',
    ],
  );
  _extract(
    inputDirectory: inputDirectory,
    commit: commit,
    suite: 'ML-DSA-keyGen-FIPS204',
    output: 'ml_dsa_keygen.json',
    testFields: const ['tcId', 'seed', 'pk', 'sk'],
  );
  _extract(
    inputDirectory: inputDirectory,
    commit: commit,
    suite: 'ML-DSA-sigGen-FIPS204',
    output: 'ml_dsa_siggen.json',
    groupFields: const ['deterministic', 'signatureInterface', 'externalMu'],
    testFields: const [
      'tcId',
      'sk',
      'message',
      'mu',
      'context',
      'rnd',
      'signature',
    ],
    keepGroup: _isPureMlDsa,
  );
  _extract(
    inputDirectory: inputDirectory,
    commit: commit,
    suite: 'ML-DSA-sigVer-FIPS204',
    output: 'ml_dsa_sigver.json',
    groupFields: const ['signatureInterface', 'externalMu'],
    testFields: const [
      'tcId',
      'pk',
      'message',
      'mu',
      'context',
      'signature',
      'testPassed',
      'reason',
    ],
    keepGroup: _isPureMlDsa,
  );
  _extract(
    inputDirectory: inputDirectory,
    commit: commit,
    suite: 'ML-DSA-sigGen-FIPS204',
    output: 'ml_dsa_prehash_siggen.json',
    groupFields: const ['deterministic'],
    testFields: const [
      'tcId',
      'sk',
      'message',
      'context',
      'hashAlg',
      'rnd',
      'signature',
    ],
    keepGroup: _isHashMlDsa,
  );
  _extract(
    inputDirectory: inputDirectory,
    commit: commit,
    suite: 'ML-DSA-sigVer-FIPS204',
    output: 'ml_dsa_prehash_sigver.json',
    testFields: const [
      'tcId',
      'pk',
      'message',
      'context',
      'hashAlg',
      'signature',
      'testPassed',
      'reason',
    ],
    keepGroup: _isHashMlDsa,
  );
}

bool _isPureMlDsa(Map<String, Object?> group) => group['preHash'] != 'preHash';

bool _isHashMlDsa(Map<String, Object?> group) => !_isPureMlDsa(group);

void _extract({
  required String inputDirectory,
  required String commit,
  required String suite,
  required String output,
  required List<String> testFields,
  List<String> groupFields = const [],
  bool Function(Map<String, Object?> group)? keepGroup,
}) {
  final input = File('$inputDirectory/$suite/internalProjection.json');
  final document = jsonDecode(input.readAsStringSync()) as Map<String, Object?>;
  final groups = <Map<String, Object?>>[];
  final counts = <String, int>{};

  for (final group
      in (document['testGroups']! as List<Object?>)
          .cast<Map<String, Object?>>()) {
    if (keepGroup != null && !keepGroup(group)) continue;
    final tests = [
      for (final test
          in (group['tests']! as List<Object?>).cast<Map<String, Object?>>())
        {
          for (final field in testFields)
            if (test.containsKey(field)) field: test[field],
        },
    ];
    final parameterSet = group['parameterSet']! as String;
    counts[parameterSet] = (counts[parameterSet] ?? 0) + tests.length;
    groups.add({
      'tgId': group['tgId'],
      'parameterSet': parameterSet,
      for (final field in groupFields) field: group[field],
      'tests': tests,
    });
  }

  final result = {
    'source': _source,
    'commit': commit,
    'suite': suite,
    'testGroups': groups,
  };
  File('test/vectors/$output').writeAsStringSync('${jsonEncode(result)}\n');
  stdout.writeln('$output: $counts in ${groups.length} groups');
}
