// Key files exchanged with OpenSSL in both directions, in PEM, for every
// parameter set of ML-KEM and ML-DSA.
//
// OpenSSL generates keys and writes them in each form of a private key;
// this package reads them. This package writes keys; OpenSSL reads them and
// derives the public key, which must be the one this package wrote. The
// keys are fresh in every run, unlike the fixed seeds of
// test/key_files_test.dart.
//
// The tests need the `openssl` command line tool at version 3.5 or later
// and skip themselves when it is not available.

@TestOn('vm')
library;

import 'dart:io';

import 'package:purepq/purepq.dart';
import 'package:test/test.dart';

bool _supports(String algorithm) {
  try {
    return Process.runSync('openssl', [
          'genpkey',
          '-algorithm',
          algorithm,
        ]).exitCode ==
        0;
  } on ProcessException {
    return false;
  }
}

void main() {
  final skipReason = _supports('ML-KEM-512') && _supports('ML-DSA-44')
      ? null
      : 'needs the openssl command line tool, version 3.5 or later';

  late Directory workspace;

  setUp(() => workspace = Directory.systemTemp.createTempSync('purepq_keys'));
  tearDown(() => workspace.deleteSync(recursive: true));

  String path(String name) => '${workspace.path}/$name';

  String openssl(List<String> arguments) {
    final result = Process.runSync(
      'openssl',
      arguments,
      workingDirectory: workspace.path,
    );
    expect(result.exitCode, 0, reason: '${result.stderr}');
    return result.stdout as String;
  }

  final sets = <(String, String)>[
    for (final kem in MlKem.values) (kem.name, 'ml-kem'),
    for (final dsa in MlDsa.values) (dsa.name, 'ml-dsa'),
  ];

  for (final (name, family) in sets) {
    group(name, () {
      final kem = family == 'ml-kem'
          ? MlKem.values.firstWhere((k) => k.name == name)
          : null;
      final dsa = family == 'ml-dsa'
          ? MlDsa.values.firstWhere((d) => d.name == name)
          : null;

      test('reads each form of a private key OpenSSL writes', () {
        openssl(['genpkey', '-algorithm', name, '-out', 'key.pem']);
        final publicPem = openssl(['pkey', '-in', 'key.pem', '-pubout']);
        for (final form in ['seed-only', 'priv-only', 'seed-priv']) {
          final pem = openssl([
            'pkey',
            '-in',
            'key.pem',
            '-provparam',
            '$family.output_formats=$form',
          ]);
          if (kem != null) {
            expect(MlKem.parameterSetOfPem(pem), same(kem));
            final pair = kem.privateKeyFromPem(pem);
            expect(pair.seed == null, form == 'priv-only');
            expect(kem.publicKeyToPem(pair.encapsulationKey), publicPem);
            expect(kem.publicKeyFromPem(publicPem), pair.encapsulationKey);
          } else {
            expect(MlDsa.parameterSetOfPem(pem), same(dsa));
            final pair = dsa!.privateKeyFromPem(pem);
            expect(pair.seed == null, form == 'priv-only');
            expect(dsa.publicKeyToPem(pair.publicKey), publicPem);
            expect(dsa.publicKeyFromPem(publicPem), pair.publicKey);
          }
        }
      });

      test('OpenSSL reads the private key files this package writes', () {
        final String seedPem;
        final String expandedPem;
        final String publicPem;
        if (kem != null) {
          final pair = kem.generateKeyPair();
          seedPem = kem.privateKeyToPem(pair);
          expandedPem = kem.privateKeyToPem(
            kem.keyPairFromDecapsulationKey(pair.decapsulationKey),
          );
          publicPem = kem.publicKeyToPem(pair.encapsulationKey);
        } else {
          final pair = dsa!.generateKeyPair();
          seedPem = dsa.privateKeyToPem(pair);
          expandedPem = dsa.privateKeyToPem(
            dsa.keyPairFromPrivateKey(pair.privateKey),
          );
          publicPem = dsa.publicKeyToPem(pair.publicKey);
        }
        for (final (file, pem) in [
          ('seed.pem', seedPem),
          ('expanded.pem', expandedPem),
        ]) {
          File(path(file)).writeAsStringSync(pem);
          expect(openssl(['pkey', '-in', file, '-pubout']), publicPem);
        }
        File(path('public.pem')).writeAsStringSync(publicPem);
        expect(
          openssl(['pkey', '-pubin', '-in', 'public.pem', '-pubout']),
          publicPem,
        );
      });
    }, skip: skipReason);
  }
}
