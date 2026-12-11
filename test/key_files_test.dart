// Key files of RFC 9935 (ML-KEM) and RFC 9881 (ML-DSA): SubjectPublicKeyInfo
// and PKCS #8, in DER and in PEM.
//
// The files this package writes are compared with files that OpenSSL wrote
// from the same seeds, through the digests in support/openssl_key_files.dart.
// The other tests cover the three forms of a private key and the rejection
// of malformed files.

import 'dart:convert';
import 'dart:typed_data';

import 'package:purepq/purepq.dart';
import 'package:purepq/src/internal/der.dart';
import 'package:purepq/src/internal/sha256.dart';
import 'package:test/test.dart';

import 'support/hex.dart';
import 'support/openssl_key_files.dart';

/// One parameter set with the operations the tests need.
final class _Set {
  _Set.kem(MlKem kem)
    : name = kem.name,
      seedLength = MlKem.seedLength,
      expandedKeyLength = kem.decapsulationKeyLength,
      publicKeyLength = kem.encapsulationKeyLength,
      fromSeed = ((seed) => _Pair.kem(kem.keyPairFromSeed(seed))),
      fromExpanded = ((key) => _Pair.kem(kem.keyPairFromDecapsulationKey(key))),
      publicKeyToDer = kem.publicKeyToDer,
      publicKeyToPem = kem.publicKeyToPem,
      publicKeyFromDer = kem.publicKeyFromDer,
      publicKeyFromPem = kem.publicKeyFromPem,
      privateKeyToDer = ((pair) => kem.privateKeyToDer(pair.kem!)),
      privateKeyToPem = ((pair) => kem.privateKeyToPem(pair.kem!)),
      privateKeyFromDer = ((der) => _Pair.kem(kem.privateKeyFromDer(der))),
      privateKeyFromPem = ((pem) => _Pair.kem(kem.privateKeyFromPem(pem))),
      parameterSetOfDer = ((der) => MlKem.parameterSetOfDer(der).name),
      parameterSetOfPem = ((pem) => MlKem.parameterSetOfPem(pem).name);

  _Set.dsa(MlDsa dsa)
    : name = dsa.name,
      seedLength = MlDsa.seedLength,
      expandedKeyLength = dsa.privateKeyLength,
      publicKeyLength = dsa.publicKeyLength,
      fromSeed = ((seed) => _Pair.dsa(dsa.keyPairFromSeed(seed))),
      fromExpanded = ((key) => _Pair.dsa(dsa.keyPairFromPrivateKey(key))),
      publicKeyToDer = dsa.publicKeyToDer,
      publicKeyToPem = dsa.publicKeyToPem,
      publicKeyFromDer = dsa.publicKeyFromDer,
      publicKeyFromPem = dsa.publicKeyFromPem,
      privateKeyToDer = ((pair) => dsa.privateKeyToDer(pair.dsa!)),
      privateKeyToPem = ((pair) => dsa.privateKeyToPem(pair.dsa!)),
      privateKeyFromDer = ((der) => _Pair.dsa(dsa.privateKeyFromDer(der))),
      privateKeyFromPem = ((pem) => _Pair.dsa(dsa.privateKeyFromPem(pem))),
      parameterSetOfDer = ((der) => MlDsa.parameterSetOfDer(der).name),
      parameterSetOfPem = ((pem) => MlDsa.parameterSetOfPem(pem).name);

  final String name;
  final int seedLength;
  final int expandedKeyLength;
  final int publicKeyLength;
  final _Pair Function(Uint8List) fromSeed;
  final _Pair Function(Uint8List) fromExpanded;
  final Uint8List Function(Uint8List) publicKeyToDer;
  final String Function(Uint8List) publicKeyToPem;
  final Uint8List Function(Uint8List) publicKeyFromDer;
  final Uint8List Function(String) publicKeyFromPem;
  final Uint8List Function(_Pair) privateKeyToDer;
  final String Function(_Pair) privateKeyToPem;
  final _Pair Function(Uint8List) privateKeyFromDer;
  final _Pair Function(String) privateKeyFromPem;
  final String Function(Uint8List) parameterSetOfDer;
  final String Function(String) parameterSetOfPem;
}

/// A key pair of either algorithm.
final class _Pair {
  _Pair.kem(MlKemKeyPair this.kem)
    : dsa = null,
      publicKey = kem.encapsulationKey,
      expandedKey = kem.decapsulationKey,
      seed = kem.seed;

  _Pair.dsa(MlDsaKeyPair this.dsa)
    : kem = null,
      publicKey = dsa.publicKey,
      expandedKey = dsa.privateKey,
      seed = dsa.seed;

  final MlKemKeyPair? kem;
  final MlDsaKeyPair? dsa;
  final Uint8List publicKey;
  final Uint8List expandedKey;
  final Uint8List? seed;
}

final List<_Set> _sets = [
  for (final kem in MlKem.values) _Set.kem(kem),
  for (final dsa in MlDsa.values) _Set.dsa(dsa),
];

/// The private key file that holds both the seed and the expanded key.
///
/// The package reads this form but does not write it.
Uint8List _bothForm(Uint8List seedOnly, Uint8List seed, Uint8List expanded) {
  // The algorithm identifier is the same in every form: copy it.
  final reader = DerReader(seedOnly);
  final body = DerReader(reader.read(derSequence, 'key'));
  body.read(derInteger, 'version');
  final identifier = body.read(derSequence, 'algorithm');
  return derEncode(derSequence, [
    derEncode(derInteger, [
      const [0],
    ]),
    derEncode(derSequence, [identifier]),
    derEncode(derOctetString, [
      derEncode(derSequence, [
        derEncode(derOctetString, [seed]),
        derEncode(derOctetString, [expanded]),
      ]),
    ]),
  ]);
}

/// The expanded-key form of a private key file.
Uint8List _expandedForm(_Set set, _Pair pair) =>
    set.privateKeyToDer(set.fromExpanded(pair.expandedKey));

String _digest(List<int> bytes) => hexEncode(sha256(bytes));

/// Replaces the bytes of [der] from [offset] on with [replacement].
Uint8List _patched(Uint8List der, int offset, List<int> replacement) =>
    Uint8List.fromList(der)
      ..setRange(offset, offset + replacement.length, [...replacement]);

void main() {
  group(
    'files written by ${keyFileOpensslVersion.split(' ').take(2).join(' ')}',
    () {
      test('cover every parameter set', () {
        expect(opensslKeyFiles.map((v) => v.name), _sets.map((s) => s.name));
      });

      for (final (index, vector) in opensslKeyFiles.indexed) {
        final set = _sets[index];
        group(vector.name, () {
          final seed = hexDecode(vector.seed);
          final pair = set.fromSeed(seed);
          final seedOnly = set.privateKeyToDer(pair);

          test('public key file', () {
            expect(
              _digest(set.publicKeyToDer(pair.publicKey)),
              vector.publicKeyDer,
            );
          });

          test('private key file with the seed', () {
            expect(_digest(seedOnly), vector.seedOnly);
          });

          test('private key file with the expanded key', () {
            expect(_digest(_expandedForm(set, pair)), vector.expandedOnly);
          });

          test('private key file with both', () {
            expect(
              _digest(_bothForm(seedOnly, seed, pair.expandedKey)),
              vector.both,
            );
          });

          test('private key in PEM', () {
            expect(
              _digest(utf8.encode(set.privateKeyToPem(pair))),
              vector.seedOnlyPem,
            );
          });
        });
      }
    },
  );

  for (final set in _sets) {
    group(set.name, () {
      final seed = pattern(set.seedLength, set.name.hashCode & 0xff);
      final pair = set.fromSeed(seed);
      final publicDer = set.publicKeyToDer(pair.publicKey);
      final seedOnly = set.privateKeyToDer(pair);
      final expandedOnly = _expandedForm(set, pair);
      final both = _bothForm(seedOnly, seed, pair.expandedKey);

      test('public key round trip in DER and PEM', () {
        expect(set.publicKeyFromDer(publicDer), pair.publicKey);
        final pem = set.publicKeyToPem(pair.publicKey);
        expect(pem, startsWith('-----BEGIN PUBLIC KEY-----\n'));
        expect(pem, endsWith('-----END PUBLIC KEY-----\n'));
        expect(set.publicKeyFromPem(pem), pair.publicKey);
      });

      test('reads the three forms of a private key', () {
        final fromSeed = set.privateKeyFromDer(seedOnly);
        expect(fromSeed.seed, seed);
        expect(fromSeed.expandedKey, pair.expandedKey);

        final fromExpanded = set.privateKeyFromDer(expandedOnly);
        expect(fromExpanded.seed, isNull);
        expect(fromExpanded.expandedKey, pair.expandedKey);
        expect(fromExpanded.publicKey, pair.publicKey);

        final fromBoth = set.privateKeyFromDer(both);
        expect(fromBoth.seed, seed);
        expect(fromBoth.expandedKey, pair.expandedKey);
      });

      test('writes the seed form when the pair has a seed', () {
        expect(seedOnly.length, lessThan(set.seedLength + 32));
        expect(expandedOnly.length, greaterThan(set.expandedKeyLength));
      });

      test('private key round trip in PEM', () {
        final pem = set.privateKeyToPem(pair);
        expect(pem, startsWith('-----BEGIN PRIVATE KEY-----\n'));
        expect(pem.split('\n').every((line) => line.length <= 64), isTrue);
        final read = set.privateKeyFromPem('\n  $pem\n');
        expect(read.seed, seed);
      });

      test('names its parameter set', () {
        expect(set.parameterSetOfDer(publicDer), set.name);
        expect(set.parameterSetOfDer(seedOnly), set.name);
        expect(set.parameterSetOfDer(expandedOnly), set.name);
        expect(
          set.parameterSetOfPem(set.publicKeyToPem(pair.publicKey)),
          set.name,
        );
        expect(set.parameterSetOfPem(set.privateKeyToPem(pair)), set.name);
      });

      group('rejects', () {
        void rejects(void Function() read) =>
            expect(read, throwsA(isA<InvalidKeyException>()));

        test('a public key of the wrong length', () {
          rejects(() => set.publicKeyToDer(Uint8List(set.publicKeyLength - 1)));
          final short = derEncode(derSequence, [
            DerReader(DerReader(publicDer).read(derSequence, 'key'))
                .read(derSequence, 'algorithm')
                .let((identifier) => derEncode(derSequence, [identifier])),
            derEncode(derBitString, [
              const [0],
              Uint8List(set.publicKeyLength - 1),
            ]),
          ]);
          rejects(() => set.publicKeyFromDer(short));
        });

        test('trailing data', () {
          rejects(
            () => set.publicKeyFromDer(Uint8List.fromList([...publicDer, 0])),
          );
          rejects(
            () => set.privateKeyFromDer(Uint8List.fromList([...seedOnly, 0])),
          );
        });

        test('a file cut short', () {
          rejects(
            () => set.publicKeyFromDer(
              Uint8List.sublistView(publicDer, 0, publicDer.length - 1),
            ),
          );
          rejects(
            () => set.privateKeyFromDer(
              Uint8List.sublistView(seedOnly, 0, seedOnly.length - 1),
            ),
          );
          rejects(() => set.privateKeyFromDer(Uint8List(0)));
        });

        test('a public key with unused bits', () {
          final offset = publicDer.length - set.publicKeyLength - 1;
          expect(publicDer[offset], 0);
          rejects(() => set.publicKeyFromDer(_patched(publicDer, offset, [1])));
        });

        test('parameters in the algorithm identifier', () {
          // SEQUENCE { OID, NULL } instead of SEQUENCE { OID }.
          final body = DerReader(DerReader(publicDer).read(derSequence, 'key'));
          final oid = DerReader(
            body.read(derSequence, 'algorithm'),
          ).read(derObjectIdentifier, 'oid');
          final key = body.read(derBitString, 'key');
          final withNull = derEncode(derSequence, [
            derEncode(derSequence, [
              derEncode(derObjectIdentifier, [oid]),
              const [0x05, 0x00],
            ]),
            derEncode(derBitString, [key]),
          ]);
          rejects(() => set.publicKeyFromDer(withNull));
        });

        test('a private key with a version other than 0', () {
          // SEQUENCE, length, INTEGER 0 at a fixed place after the header.
          final offset = seedOnly.indexOf(derInteger) + 2;
          expect(seedOnly[offset], 0);
          rejects(() => set.privateKeyFromDer(_patched(seedOnly, offset, [1])));
        });

        test('a seed of the wrong length', () {
          final body = DerReader(DerReader(seedOnly).read(derSequence, 'key'))
            ..read(derInteger, 'version');
          final identifier = body.read(derSequence, 'algorithm');
          final wrong = derEncode(derSequence, [
            derEncode(derInteger, [
              const [0],
            ]),
            derEncode(derSequence, [identifier]),
            derEncode(derOctetString, [
              derEncode(derContextZero, [Uint8List(set.seedLength - 1)]),
            ]),
          ]);
          rejects(() => set.privateKeyFromDer(wrong));
        });

        test('a seed and an expanded key that do not match', () {
          final other = set.fromSeed(pattern(set.seedLength, 99));
          rejects(
            () => set.privateKeyFromDer(
              _bothForm(seedOnly, seed, other.expandedKey),
            ),
          );
        });

        test('an expanded key that fails its checks', () {
          final damaged = Uint8List.fromList(pair.expandedKey);
          damaged[damaged.length - 70] ^= 1;
          rejects(
            () => set.privateKeyFromDer(
              set
                  .privateKeyToDer(set.fromExpanded(pair.expandedKey))
                  .let(
                    (der) =>
                        _patched(der, der.length - damaged.length, damaged),
                  ),
            ),
          );
        });

        test('a PEM block with another label or other text', () {
          final pem = set.privateKeyToPem(pair);
          rejects(() => set.publicKeyFromPem(pem));
          rejects(
            () =>
                set.privateKeyFromPem(pem.replaceAll('PRIVATE', 'RSA PRIVATE')),
          );
          rejects(() => set.privateKeyFromPem('$pem$pem'));
          rejects(() => set.privateKeyFromPem(pem.replaceFirst('M', '*')));
          rejects(() => set.parameterSetOfPem('not a key'));
        });
      });

      test('a key of another parameter set', () {
        for (final other in _sets.where((s) => s.name != set.name)) {
          final otherPair = other.fromSeed(pattern(other.seedLength, 5));
          expect(
            () =>
                set.publicKeyFromDer(other.publicKeyToDer(otherPair.publicKey)),
            throwsA(isA<InvalidKeyException>()),
          );
          expect(
            () => set.privateKeyFromDer(other.privateKeyToDer(otherPair)),
            throwsA(isA<InvalidKeyException>()),
          );
        }
      });
    });
  }

  test('a key pair of another parameter set is refused when writing', () {
    final pair = MlKem.mlKem512.generateKeyPair();
    expect(() => MlKem.mlKem768.privateKeyToDer(pair), throwsArgumentError);
    final dsaPair = MlDsa.mlDsa44.generateKeyPair();
    expect(() => MlDsa.mlDsa87.privateKeyToPem(dsaPair), throwsArgumentError);
  });

  test('parameterSetOf rejects the other algorithm', () {
    final kemFile = MlKem.mlKem768.publicKeyToDer(
      MlKem.mlKem768.generateKeyPair().encapsulationKey,
    );
    final dsaFile = MlDsa.mlDsa65.publicKeyToDer(
      MlDsa.mlDsa65.generateKeyPair().publicKey,
    );
    expect(MlKem.parameterSetOfDer(kemFile), same(MlKem.mlKem768));
    expect(MlDsa.parameterSetOfDer(dsaFile), same(MlDsa.mlDsa65));
    expect(
      () => MlKem.parameterSetOfDer(dsaFile),
      throwsA(isA<InvalidKeyException>()),
    );
    expect(
      () => MlDsa.parameterSetOfDer(kemFile),
      throwsA(isA<InvalidKeyException>()),
    );
    expect(
      () => MlDsa.parameterSetOfDer(Uint8List.fromList([0x30, 0x00])),
      throwsA(isA<InvalidKeyException>()),
    );
  });
}

extension<T> on T {
  R let<R>(R Function(T) transform) => transform(this);
}
