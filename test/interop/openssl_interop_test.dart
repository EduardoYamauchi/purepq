// Interoperability with OpenSSL, an implementation written independently of
// this package, for every parameter set of ML-KEM and ML-DSA.
//
// The tests run each operation on one side and its counterpart on the
// other: keys made by OpenSSL are used by this package and the reverse.
// They also check that both sides derive the same key pair from a seed,
// that they agree on the secret of a damaged ciphertext, and that their
// deterministic signatures are the same bytes.
//
// The tests need the `openssl` command line tool at version 3.5 or later,
// the first release with ML-KEM and ML-DSA, and skip themselves when it is
// not available.
//
// The package has no ASN.1 reader. The tests take a raw key from the end
// of the DER file that OpenSSL writes, where it is the last field, and
// build a public key file from the header of one that OpenSSL wrote.

@TestOn('vm')
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:purepq/purepq.dart';
import 'package:test/test.dart';

import '../support/hex.dart';

/// Whether the local `openssl` can generate keys for [algorithm].
bool _supports(String algorithm) {
  try {
    final result = Process.runSync('openssl', [
      'genpkey',
      '-algorithm',
      algorithm,
    ]);
    return result.exitCode == 0;
  } on ProcessException {
    return false;
  }
}

void main() {
  final skipReason = _supports('ML-KEM-512') && _supports('ML-DSA-44')
      ? null
      : 'needs the openssl command line tool, version 3.5 or later';

  late Directory workspace;

  String path(String name) => '${workspace.path}/$name';

  Uint8List read(String name) => File(path(name)).readAsBytesSync();

  void write(String name, List<int> bytes) =>
      File(path(name)).writeAsBytesSync(bytes);

  /// The last [length] bytes of a file.
  Uint8List tail(String name, int length) {
    final bytes = read(name);
    return bytes.sublist(bytes.length - length);
  }

  /// Runs `openssl` in the workspace and returns whether it succeeded.
  bool openssl(List<String> arguments) {
    final result = Process.runSync(
      'openssl',
      arguments,
      workingDirectory: workspace.path,
    );
    return result.exitCode == 0;
  }

  /// Generates an OpenSSL key pair in `<name>.der`, stored as its seed,
  /// and writes the public key to `<name>_public.der`.
  ///
  /// [family] is `ml-kem` or `ml-dsa`.
  void generateWithOpenssl(String algorithm, String family, String name) {
    expect(
      openssl([
        'genpkey',
        '-algorithm',
        algorithm,
        '-provparam',
        '$family.output_formats=seed-only',
        '-outform',
        'DER',
        '-out',
        '$name.der',
      ]),
      isTrue,
    );
    expect(
      openssl([
        'pkey',
        '-in',
        '$name.der',
        '-inform',
        'DER',
        '-pubout',
        '-outform',
        'DER',
        '-out',
        '${name}_public.der',
      ]),
      isTrue,
    );
  }

  /// Rewrites the key of `<name>.der` in its expanded form and returns the
  /// last [length] bytes, which are the expanded private key.
  Uint8List expandedKey(String family, String name, int length) {
    expect(
      openssl([
        'pkey',
        '-in',
        '$name.der',
        '-inform',
        'DER',
        '-provparam',
        '$family.output_formats=priv-only',
        '-outform',
        'DER',
        '-out',
        '${name}_expanded.der',
      ]),
      isTrue,
    );
    return tail('${name}_expanded.der', length);
  }

  /// Writes [publicKey] as a public key file, with the header of a file
  /// that OpenSSL wrote for the same parameter set.
  void writePublicKey(String name, String template, Uint8List publicKey) {
    final der = read(template);
    write(name, [
      ...der.sublist(0, der.length - publicKey.length),
      ...publicKey,
    ]);
  }

  setUp(() {
    workspace = Directory.systemTemp.createTempSync('purepq_interop_');
  });

  tearDown(() {
    workspace.deleteSync(recursive: true);
  });

  for (final kem in MlKem.values) {
    group('OpenSSL and ${kem.name}', () {
      List<String> decapsulate(String ciphertext, String secret) => [
        'pkeyutl',
        '-decap',
        '-inkey',
        'kem.der',
        '-keyform',
        'DER',
        '-in',
        ciphertext,
        '-secret',
        secret,
      ];

      test('both derive the same key pair from a seed', () {
        generateWithOpenssl(kem.name, 'ml-kem', 'kem');
        final keyPair = kem.keyPairFromSeed(tail('kem.der', MlKem.seedLength));

        expect(
          keyPair.encapsulationKey,
          tail('kem_public.der', kem.encapsulationKeyLength),
        );
        expect(
          keyPair.decapsulationKey,
          expandedKey('ml-kem', 'kem', kem.decapsulationKeyLength),
        );
      });

      test('OpenSSL decapsulates what this package encapsulates', () {
        generateWithOpenssl(kem.name, 'ml-kem', 'kem');
        final sent = kem.encapsulate(
          tail('kem_public.der', kem.encapsulationKeyLength),
        );
        write('ciphertext.bin', sent.ciphertext);

        expect(openssl(decapsulate('ciphertext.bin', 'secret.bin')), isTrue);
        expect(read('secret.bin'), sent.sharedSecret);
      });

      test('this package decapsulates what OpenSSL encapsulates', () {
        generateWithOpenssl(kem.name, 'ml-kem', 'kem');
        final keyPair = kem.generateKeyPair();
        writePublicKey('ours.der', 'kem_public.der', keyPair.encapsulationKey);

        expect(
          openssl([
            'pkeyutl',
            '-encap',
            '-pubin',
            '-inkey',
            'ours.der',
            '-keyform',
            'DER',
            '-out',
            'ciphertext.bin',
            '-secret',
            'secret.bin',
          ]),
          isTrue,
        );
        expect(
          kem.decapsulate(keyPair.decapsulationKey, read('ciphertext.bin')),
          read('secret.bin'),
        );
      });

      test('both give the same secret for a damaged ciphertext', () {
        generateWithOpenssl(kem.name, 'ml-kem', 'kem');
        final keyPair = kem.keyPairFromSeed(tail('kem.der', MlKem.seedLength));
        final sent = kem.encapsulate(keyPair.encapsulationKey);
        final damaged = Uint8List.fromList(sent.ciphertext);
        damaged[damaged.length ~/ 2] ^= 0x01;
        write('damaged.bin', damaged);

        expect(openssl(decapsulate('damaged.bin', 'secret.bin')), isTrue);
        final secret = kem.decapsulate(keyPair.decapsulationKey, damaged);
        expect(secret, read('secret.bin'));
        expect(secret, isNot(sent.sharedSecret));
      });
    }, skip: skipReason);
  }

  for (final dsa in MlDsa.values) {
    group('OpenSSL and ${dsa.name}', () {
      final message = pattern(300, 41);
      final context = pattern(12, 42);
      final contextOption = [
        '-pkeyopt',
        'hexcontext-string:${hexEncode(context)}',
      ];

      List<String> sign(String signature, [List<String> extra = const []]) => [
        'pkeyutl',
        '-sign',
        '-inkey',
        'dsa.der',
        '-keyform',
        'DER',
        '-in',
        'message.bin',
        '-out',
        signature,
        ...extra,
      ];

      test('both derive the same key pair from a seed', () {
        generateWithOpenssl(dsa.name, 'ml-dsa', 'dsa');
        final keyPair = dsa.keyPairFromSeed(tail('dsa.der', MlDsa.seedLength));

        expect(keyPair.publicKey, tail('dsa_public.der', dsa.publicKeyLength));
        expect(
          keyPair.privateKey,
          expandedKey('ml-dsa', 'dsa', dsa.privateKeyLength),
        );
      });

      test('this package verifies what OpenSSL signs', () {
        generateWithOpenssl(dsa.name, 'ml-dsa', 'dsa');
        final publicKey = tail('dsa_public.der', dsa.publicKeyLength);
        write('message.bin', message);

        expect(openssl(sign('plain.sig')), isTrue);
        expect(openssl(sign('context.sig', contextOption)), isTrue);

        final plain = read('plain.sig');
        final withContext = read('context.sig');
        expect(dsa.verify(publicKey, message, plain), isTrue);
        expect(
          dsa.verify(publicKey, message, withContext, context: context),
          isTrue,
        );
        expect(dsa.verify(publicKey, message, withContext), isFalse);
        expect(
          dsa.verify(publicKey, message, plain, context: context),
          isFalse,
        );
      });

      test('OpenSSL verifies what this package signs', () {
        generateWithOpenssl(dsa.name, 'ml-dsa', 'dsa');
        final keyPair = dsa.generateKeyPair();
        writePublicKey('ours.der', 'dsa_public.der', keyPair.publicKey);
        write('message.bin', message);
        write('plain.sig', dsa.sign(keyPair.privateKey, message));
        write(
          'context.sig',
          dsa.sign(keyPair.privateKey, message, context: context),
        );

        List<String> verify(
          String signature, [
          List<String> extra = const [],
        ]) => [
          'pkeyutl',
          '-verify',
          '-pubin',
          '-inkey',
          'ours.der',
          '-keyform',
          'DER',
          '-in',
          'message.bin',
          '-sigfile',
          signature,
          ...extra,
        ];

        expect(openssl(verify('plain.sig')), isTrue);
        expect(openssl(verify('context.sig', contextOption)), isTrue);
        expect(openssl(verify('context.sig')), isFalse);
        expect(openssl(verify('plain.sig', contextOption)), isFalse);
      });

      test('both produce the same deterministic signature', () {
        generateWithOpenssl(dsa.name, 'ml-dsa', 'dsa');
        final keyPair = dsa.keyPairFromSeed(tail('dsa.der', MlDsa.seedLength));
        write('message.bin', message);
        const deterministic = ['-pkeyopt', 'deterministic:1'];

        expect(openssl(sign('plain.sig', deterministic)), isTrue);
        expect(
          openssl(sign('context.sig', [...deterministic, ...contextOption])),
          isTrue,
        );

        expect(
          dsa.sign(keyPair.privateKey, message, deterministic: true),
          read('plain.sig'),
        );
        expect(
          dsa.sign(
            keyPair.privateKey,
            message,
            context: context,
            deterministic: true,
          ),
          read('context.sig'),
        );
      });
    }, skip: skipReason);
  }
}
