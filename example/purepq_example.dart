// A signed key exchange with both algorithms of the package.
//
// Alice wants a shared secret with Bob. Bob has a long-term ML-DSA-65
// signing key, whose public key file in PEM Alice already trusts.
//
//   1. Bob creates a one-time ML-KEM-768 key pair and signs its public half.
//   2. Alice checks the signature and encapsulates a shared secret.
//   3. Bob decapsulates the ciphertext and holds the same secret.
//
// Run with: dart run example/purepq_example.dart

import 'dart:convert';
import 'dart:typed_data';

import 'package:purepq/purepq.dart';

const MlKem kem = MlKem.mlKem768;
const MlDsa dsa = MlDsa.mlDsa65;

/// Domain separation label, so these signatures are useless anywhere else.
final Uint8List context = utf8.encode('purepq-example/key-exchange/v1');

void main() {
  // Bob's long-term identity. He published the public key as a PEM file
  // (RFC 9881), and Alice obtained it earlier through a channel she trusts.
  final bobIdentity = dsa.generateKeyPair();
  final bobPublicKeyPem = dsa.publicKeyToPem(bobIdentity.publicKey);

  // 1. Bob: create a fresh KEM key pair and sign the encapsulation key.
  final bobKem = kem.generateKeyPair();
  final keySignature = dsa.sign(
    bobIdentity.privateKey,
    bobKem.encapsulationKey,
    context: context,
  );

  // 2. Alice: refuse to continue unless the key really comes from Bob.
  final bobPublicKey = dsa.publicKeyFromPem(bobPublicKeyPem);
  final isFromBob = dsa.verify(
    bobPublicKey,
    bobKem.encapsulationKey,
    keySignature,
    context: context,
  );
  if (!isFromBob) {
    throw StateError('The encapsulation key is not signed by Bob.');
  }
  final sent = kem.encapsulate(bobKem.encapsulationKey);

  // Alice sends sent.ciphertext to Bob and keeps sent.sharedSecret.

  // 3. Bob: recover the secret. A ciphertext that was changed on the way
  // does not make this throw. It gives Bob a different secret, and the two
  // sides find out when the first message protected by it fails to decrypt.
  final sharedSecret = kem.decapsulate(
    bobKem.decapsulationKey,
    sent.ciphertext,
  );

  print('Alice: ${_hex(sent.sharedSecret)}');
  print('Bob:   ${_hex(sharedSecret)}');
  print('');
  print('Sizes in bytes');
  for (final set in MlKem.values) {
    print(
      '  ${set.name.padRight(12)}'
      'encapsulation key ${set.encapsulationKeyLength}, '
      'ciphertext ${set.ciphertextLength}',
    );
  }
  for (final set in MlDsa.values) {
    print(
      '  ${set.name.padRight(12)}'
      'public key ${set.publicKeyLength}, '
      'signature ${set.signatureLength}',
    );
  }
}

String _hex(List<int> bytes) =>
    bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
