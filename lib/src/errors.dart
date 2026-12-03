/// Base type of every exception this package throws for bad input data.
///
/// These exceptions describe data that failed a check of its standard, such
/// as a malformed key received from a peer. Misuse of the API by the caller,
/// for example a seed of the wrong length, is reported with [ArgumentError]
/// instead.
sealed class PurePqException implements Exception {
  const PurePqException(this.message);

  /// Human readable description of what was rejected.
  ///
  /// The text never contains key material.
  final String message;

  @override
  String toString() => '$_name: $message';

  /// The name of the class, written out because a minified web build
  /// renames classes and `runtimeType` would print the short name.
  String get _name => switch (this) {
    InvalidKeyException() => 'InvalidKeyException',
    InvalidCiphertextException() => 'InvalidCiphertextException',
  };
}

/// Thrown when a key has the wrong length or fails the validity checks of its
/// standard.
final class InvalidKeyException extends PurePqException {
  /// Creates an exception describing why a key was rejected.
  const InvalidKeyException(super.message);
}

/// Thrown when a KEM ciphertext has the wrong length for its parameter set.
final class InvalidCiphertextException extends PurePqException {
  /// Creates an exception describing why a ciphertext was rejected.
  const InvalidCiphertextException(super.message);
}
