import 'dart:convert';

import 'vector_file_web.dart' if (dart.library.io) 'vector_file_io.dart';

/// One group of test cases together with the settings its cases share.
typedef VectorGroup = Map<String, Object?>;

/// One test case.
typedef VectorCase = Map<String, Object?>;

List<VectorGroup>? _loadGroups(String relativePath) {
  final text = readVectorFile(relativePath);
  if (text == null) return null;
  final document = jsonDecode(text) as Map<String, Object?>;
  return (document['testGroups']! as List<Object?>).cast<VectorGroup>();
}

/// Loads the groups of a NIST ACVP vector file from `test/vectors/`.
///
/// Returns `null` when the file is absent. The vectors live in the source
/// repository but are left out of the published package to keep it small, so
/// the conformance tests skip themselves when run from the pub cache.
List<VectorGroup>? loadAcvpGroups(String fileName) => _loadGroups(fileName);

/// Loads the test groups of a Project Wycheproof file from
/// `test/vectors/wycheproof/`, or `null` when the file is absent.
List<VectorGroup>? loadWycheproofGroups(String fileName) =>
    _loadGroups('wycheproof/$fileName');

/// The test cases of [group].
List<VectorCase> casesOf(VectorGroup group) =>
    (group['tests']! as List<Object?>).cast<VectorCase>();

/// The groups of [groups] that belong to the parameter set [name].
List<VectorGroup> groupsFor(List<VectorGroup> groups, String name) => [
  for (final group in groups)
    if (group['parameterSet'] == name) group,
];

/// Reason passed to `skip:` when the ACVP files are not present.
const String missingVectors =
    'ACVP vectors not found. Run the tests from a checkout of the repository.';

/// Reason passed to `skip:` when the Wycheproof files are not present.
const String missingWycheproofVectors =
    'Wycheproof vectors not found. '
    'Run the tests from a checkout of the repository.';
