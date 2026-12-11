/// The key file formats of RFC 9935 (ML-KEM) and RFC 9881 (ML-DSA).
///
/// A public key is a SubjectPublicKeyInfo of RFC 5280 and a private key a
/// OneAsymmetricKey of RFC 5958 (PKCS #8), both in DER and optionally
/// wrapped in PEM. The algorithm identifier carries the object identifier of
/// the parameter set and no parameters.
library;

import 'dart:typed_data';

import '../errors.dart';
import 'bytes.dart';
import 'der.dart';
import 'pem.dart';

/// The PEM label of a public key.
const String publicKeyLabel = 'PUBLIC KEY';

/// The PEM label of a private key.
const String privateKeyLabel = 'PRIVATE KEY';

/// The DER content of the object identifier 2.16.840.1.101.3.4.[arc].[leaf],
/// the NIST arc for algorithms.
Uint8List nistObjectIdentifier(int arc, int leaf) =>
    Uint8List.fromList([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, arc, leaf]);

/// Reads the object identifier of the algorithm of a key file in DER, public
/// or private, without checking the rest of the file.
///
/// Throws [InvalidKeyException] if the file does not start like either
/// structure.
Uint8List keyFileAlgorithm(Uint8List der) => _decode('key file', () {
  final outer = DerReader(der);
  final body = DerReader(outer.read(derSequence, 'The key'));
  if (body.nextTag == derInteger) body.read(derInteger, 'The version');
  final identifier = DerReader(body.read(derSequence, 'The algorithm'));
  return identifier.read(derObjectIdentifier, 'The algorithm');
});

/// Extracts the DER bytes of a key file in PEM, public or private.
///
/// Returns the bytes and whether the label says it is a private key.
///
/// Throws [InvalidKeyException] if the text is not one PEM block with
/// either label.
(Uint8List, bool) keyFilePem(String pem) {
  final isPrivate = pem.trimLeft().startsWith('-----BEGIN $privateKeyLabel');
  final label = isPrivate ? privateKeyLabel : publicKeyLabel;
  return (_decode('PEM text', () => pemDecode(label, pem)), isPrivate);
}

/// Encodes and decodes the key files of one parameter set.
final class KeyCodec {
  /// Creates the codec of the parameter set [name], whose object identifier
  /// has the DER content [objectIdentifier].
  KeyCodec({
    required this.name,
    required this.objectIdentifier,
    required this.seedLength,
    required this.expandedKeyLength,
  });

  /// The name of the parameter set, for messages.
  final String name;

  /// The DER content of the object identifier of the parameter set.
  final Uint8List objectIdentifier;

  /// The length of the seed form of a private key.
  final int seedLength;

  /// The length of the expanded form of a private key.
  final int expandedKeyLength;

  Uint8List get _identifier => derEncode(derSequence, [
    derEncode(derObjectIdentifier, [objectIdentifier]),
  ]);

  /// Whether [algorithm], read by [keyFileAlgorithm], is this parameter set.
  bool matches(Uint8List algorithm) =>
      algorithm.length == objectIdentifier.length &&
      constantTimeEquals(algorithm, objectIdentifier);

  /// The SubjectPublicKeyInfo of [key].
  Uint8List encodePublicKey(Uint8List key) => derEncode(derSequence, [
    _identifier,
    // The leading zero says that no bits of the last byte are unused.
    derEncode(derBitString, [
      const [0],
      key,
    ]),
  ]);

  /// The key inside the SubjectPublicKeyInfo [der].
  ///
  /// Throws [InvalidKeyException] if the structure is malformed or names
  /// another algorithm. The length of the key is not checked.
  Uint8List decodePublicKey(Uint8List der) => _decode('$name public key', () {
    final outer = DerReader(der);
    final body = DerReader(outer.read(derSequence, 'The key'));
    outer.expectEnd('the key');
    _readIdentifier(body);
    final bits = body.read(derBitString, 'The public key');
    body.expectEnd('the public key');
    if (bits.isEmpty || bits[0] != 0) {
      throw const FormatException(
        'The public key is not a whole number of bytes',
      );
    }
    return Uint8List.fromList(Uint8List.sublistView(bits, 1));
  });

  /// The OneAsymmetricKey of a private key.
  ///
  /// It holds only the [seed] when there is one, the form RFC 9935 and
  /// RFC 9881 recommend, and otherwise the [expandedKey].
  Uint8List encodePrivateKey({
    required Uint8List? seed,
    required Uint8List expandedKey,
  }) => derEncode(derSequence, [
    derEncode(derInteger, [
      const [0],
    ]),
    _identifier,
    derEncode(derOctetString, [
      seed != null
          ? derEncode(derContextZero, [seed])
          : derEncode(derOctetString, [expandedKey]),
    ]),
  ]);

  /// The seed and the expanded key inside the OneAsymmetricKey [der]. At
  /// least one of them is not `null`.
  ///
  /// All three forms of the private key are accepted: the seed, the
  /// expanded key, and both. Their lengths are checked.
  ///
  /// Throws [InvalidKeyException] if the structure is malformed or names
  /// another algorithm.
  (Uint8List?, Uint8List?) decodePrivateKey(Uint8List der) =>
      _decode('$name private key', () {
        final outer = DerReader(der);
        final body = DerReader(outer.read(derSequence, 'The key'));
        outer.expectEnd('the key');
        final version = body.read(derInteger, 'The version');
        if (version.length != 1 || version[0] != 0) {
          throw const FormatException('Only version 0 is supported');
        }
        _readIdentifier(body);
        final choice = DerReader(body.read(derOctetString, 'The private key'));
        body.expectEnd('the private key');

        Uint8List? seed;
        Uint8List? expandedKey;
        switch (choice.nextTag) {
          case derContextZero:
            seed = choice.read(derContextZero, 'The seed');
          case derOctetString:
            expandedKey = choice.read(derOctetString, 'The expanded key');
          default:
            final both = DerReader(choice.read(derSequence, 'The private key'));
            seed = both.read(derOctetString, 'The seed');
            expandedKey = both.read(derOctetString, 'The expanded key');
            both.expectEnd('the expanded key');
        }
        choice.expectEnd('the private key');

        if (seed != null && seed.length != seedLength) {
          throw const FormatException('The seed has the wrong length');
        }
        if (expandedKey != null && expandedKey.length != expandedKeyLength) {
          throw const FormatException('The expanded key has the wrong length');
        }
        return (
          seed == null ? null : Uint8List.fromList(seed),
          expandedKey == null ? null : Uint8List.fromList(expandedKey),
        );
      });

  /// The DER bytes of the PEM block [pem] with [label].
  ///
  /// Throws [InvalidKeyException] if the text is not one such block.
  Uint8List decodePem(String label, String pem) =>
      _decode('$name PEM text', () => pemDecode(label, pem));

  /// Fails unless the expanded key [stored] in a file, if any, is the one
  /// [derived] from the seed in the same file.
  ///
  /// Throws [InvalidKeyException] if they differ.
  void checkConsistency(Uint8List derived, Uint8List? stored) {
    if (stored != null && !constantTimeEquals(derived, stored)) {
      throw InvalidKeyException(
        'The seed and the expanded key of the $name private key do not '
        'describe the same key.',
      );
    }
  }

  void _readIdentifier(DerReader body) {
    final identifier = DerReader(body.read(derSequence, 'The algorithm'));
    final found = identifier.read(derObjectIdentifier, 'The algorithm');
    if (!matches(found)) {
      throw FormatException('The key is not an $name key');
    }
    // RFC 9935 and RFC 9881: the parameters must be absent.
    identifier.expectEnd('the algorithm');
  }
}

T _decode<T>(String what, T Function() read) {
  try {
    return read();
  } on FormatException catch (error) {
    throw InvalidKeyException('Malformed $what: ${error.message}.');
  }
}
