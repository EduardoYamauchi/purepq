/// Post-quantum cryptography in pure Dart.
///
/// The library implements the two lattice standards NIST published in 2024,
/// each in all of its parameter sets:
///
/// * [MlKem] for key establishment (FIPS 203): [MlKem.mlKem512],
///   [MlKem.mlKem768] and [MlKem.mlKem1024].
/// * [MlDsa] for digital signatures (FIPS 204): [MlDsa.mlDsa44],
///   [MlDsa.mlDsa65] and [MlDsa.mlDsa87].
///
/// Each algorithm has one implementation that takes the parameter set as
/// data, so the three strengths share every line of code.
///
/// [SecP384r1MlKem1024] is an experimental hybrid key agreement that
/// combines ECDH on curve P-384 with ML-KEM-1024, as RFC 10024 defines it
/// for TLS 1.3.
///
/// [MlDsaJwt] and [MlDsaJws] sign and verify JSON Web Tokens with ML-DSA,
/// and [MlDsaJwk] reads and writes the keys as JSON Web Keys, as RFC 9964
/// defines them.
///
/// All byte inputs and outputs are `Uint8List`. Keys, ciphertexts and
/// signatures are the raw byte strings the standards define. The package
/// does not read or write PEM or DER files.
///
/// Data that fails a cryptographic check raises a [PurePqException]. Misuse
/// of the API, such as a seed of the wrong length, raises an [ArgumentError].
/// [MlDsa.verify] is the exception: it reports every malformed input as
/// `false`.
///
/// This library is not FIPS 140-3 validated. Read the limitations in the
/// README before relying on it.
library;

export 'src/errors.dart';
export 'src/jose.dart';
export 'src/ml_dsa.dart';
export 'src/ml_kem.dart';
export 'src/secp384r1_ml_kem_1024.dart';
