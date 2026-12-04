import 'dart:convert';
import 'dart:typed_data';

import 'errors.dart';
import 'internal/bytes.dart';
import 'internal/sha256.dart';
import 'ml_dsa.dart';

/// The key type RFC 9964 registers for ML-DSA keys: Algorithm Key Pair.
const String _keyType = 'AKP';

final RegExp _base64UrlAlphabet = RegExp(r'^[A-Za-z0-9_-]*$');

/// Encodes [bytes] as base64url without padding (RFC 7515, section 2).
String _encode(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

/// Decodes base64url without padding, or returns `null`.
///
/// Padding, characters of the other base64 alphabet and an encoding whose
/// unused trailing bits are not zero are all rejected, so every byte string
/// has exactly one accepted spelling.
Uint8List? _decode(String text) {
  if (!_base64UrlAlphabet.hasMatch(text)) return null;
  try {
    return base64Url.decode(text.padRight((text.length + 3) & ~3, '='));
  } on FormatException {
    // The length is not one a byte string encodes to, or the unused
    // trailing bits of the last character are not zero.
    return null;
  }
}

/// Parses [bytes] as UTF-8 JSON and returns it if it is an object.
Map<String, Object?>? _jsonObject(Uint8List bytes) {
  try {
    final value = jsonDecode(utf8.decode(bytes));
    return value is Map<String, Object?> ? value : null;
  } on FormatException {
    return null;
  }
}

MlDsa? _parameterSetNamed(Object? name) {
  for (final parameterSet in MlDsa.values) {
    if (parameterSet.name == name) return parameterSet;
  }
  return null;
}

/// An ML-DSA key as a JSON Web Key of type `AKP` (RFC 9964).
///
/// A public key has the members `kty`, `alg` and `pub`. A private key adds
/// `priv`, which RFC 9964 defines as the 32-byte seed and never as the
/// expanded private key.
///
/// ```dart
/// final keyPair = MlDsa.mlDsa65.generateKeyPair();
/// final jwk = MlDsaJwk.fromKeyPair(keyPair);
/// final published = jsonEncode(jwk.toJson());
///
/// final received = MlDsaJwk.fromJson(
///   jsonDecode(published) as Map<String, Object?>,
/// );
/// ```
final class MlDsaJwk {
  MlDsaJwk._(this.parameterSet, this.publicKey, this.keyPair);

  /// Wraps a [publicKey] of [parameterSet].
  ///
  /// Throws [InvalidKeyException] if the key has the wrong length.
  factory MlDsaJwk.fromPublicKey(MlDsa parameterSet, Uint8List publicKey) {
    if (publicKey.length != parameterSet.publicKeyLength) {
      throw InvalidKeyException(
        'A ${parameterSet.name} public key must be '
        '${parameterSet.publicKeyLength} bytes long.',
      );
    }
    return MlDsaJwk._(parameterSet, Uint8List.fromList(publicKey), null);
  }

  /// Wraps a [keyPair] that was made from a seed.
  ///
  /// Throws [ArgumentError] if the key pair has no seed, because the seed is
  /// the only private key form RFC 9964 allows.
  factory MlDsaJwk.fromKeyPair(MlDsaKeyPair keyPair) {
    if (keyPair.seed == null) {
      throw ArgumentError.value(
        keyPair,
        'keyPair',
        'The key pair must have a seed to be written as a JSON Web Key',
      );
    }
    return MlDsaJwk._(keyPair.parameterSet, keyPair.publicKey, keyPair);
  }

  /// Reads a JSON Web Key that was already parsed from JSON.
  ///
  /// When the key has a private part, the key pair is rebuilt from the seed
  /// and its public key is compared with `pub`, so a key whose two parts
  /// were swapped or tampered with is rejected (RFC 9964, section 7.4).
  /// Members this class does not know, such as `kid` and `use`, are ignored.
  ///
  /// Throws [InvalidKeyException] if `kty` is not `AKP`, if `alg` is not an
  /// ML-DSA parameter set, or if `pub` or `priv` is missing its base64url
  /// form, has the wrong length or does not match the other.
  factory MlDsaJwk.fromJson(Map<String, Object?> json) {
    if (json['kty'] != _keyType) {
      throw const InvalidKeyException('The key type is not AKP.');
    }
    final parameterSet = _parameterSetNamed(json['alg']);
    if (parameterSet == null) {
      throw const InvalidKeyException(
        'The algorithm of the key is not an ML-DSA parameter set.',
      );
    }
    final pub = json['pub'];
    final publicKey = pub is String ? _decode(pub) : null;
    if (publicKey == null || publicKey.length != parameterSet.publicKeyLength) {
      throw InvalidKeyException(
        'The public part is not base64url of '
        '${parameterSet.publicKeyLength} bytes.',
      );
    }
    if (!json.containsKey('priv')) {
      return MlDsaJwk._(parameterSet, publicKey, null);
    }
    final priv = json['priv'];
    final seed = priv is String ? _decode(priv) : null;
    if (seed == null || seed.length != MlDsa.seedLength) {
      throw const InvalidKeyException(
        'The private part is not base64url of a 32-byte seed.',
      );
    }
    final keyPair = parameterSet.keyPairFromSeed(seed);
    if (!constantTimeEquals(keyPair.publicKey, publicKey)) {
      throw const InvalidKeyException(
        'The public and the private part do not belong together.',
      );
    }
    return MlDsaJwk._(parameterSet, publicKey, keyPair);
  }

  /// The parameter set of the key, which is the `alg` member.
  final MlDsa parameterSet;

  /// The public key in the encoding of FIPS 204, which is the `pub` member.
  final Uint8List publicKey;

  /// The key pair when this is a private key, otherwise `null`.
  final MlDsaKeyPair? keyPair;

  /// The JWK Thumbprint of the key with SHA-256, in base64url
  /// (RFC 7638 and RFC 9964, section 6).
  ///
  /// It depends on the public key and the parameter set only, so both
  /// sides compute the same value. It is a common choice for `kid`.
  String get thumbprint => _encode(
    sha256(
      utf8.encode(
        '{"alg":"${parameterSet.name}","kty":"$_keyType",'
        '"pub":"${_encode(publicKey)}"}',
      ),
    ),
  );

  /// Returns the key as a JSON object, with [thumbprint] as its `kid`.
  ///
  /// The private seed is left out unless [includePrivateKey] is `true`.
  /// A JSON Web Key with `priv` is as sensitive as the seed itself.
  ///
  /// Throws [ArgumentError] if [includePrivateKey] is `true` and this is a
  /// public key.
  Map<String, Object?> toJson({bool includePrivateKey = false}) {
    final seed = keyPair?.seed;
    if (includePrivateKey && seed == null) {
      throw ArgumentError.value(
        includePrivateKey,
        'includePrivateKey',
        'This key has no private part',
      );
    }
    return {
      'kid': thumbprint,
      'kty': _keyType,
      'alg': parameterSet.name,
      'pub': _encode(publicKey),
      if (includePrivateKey) 'priv': _encode(seed!),
    };
  }
}

/// JSON Web Signatures made with ML-DSA, in the compact serialization
/// (RFC 7515 and RFC 9964).
///
/// A token is three base64url parts joined by dots: the header, the payload
/// and the signature. The `alg` header is `ML-DSA-44`, `ML-DSA-65` or
/// `ML-DSA-87`, and the signature is pure ML-DSA with an empty context.
abstract final class MlDsaJws {
  /// Signs [payload] with [keyPair] and returns the compact token.
  ///
  /// [keyId] becomes the `kid` header and [type] the `typ` header. Signing
  /// is hedged unless [deterministic] is `true`, as in [MlDsa.sign].
  static String sign(
    MlDsaKeyPair keyPair,
    Uint8List payload, {
    String? keyId,
    String? type,
    bool deterministic = false,
  }) {
    final header = jsonEncode({
      'alg': keyPair.parameterSet.name,
      'typ': ?type,
      'kid': ?keyId,
    });
    final signingInput = '${_encode(utf8.encode(header))}.${_encode(payload)}';
    final signature = keyPair.parameterSet.sign(
      keyPair.privateKey,
      ascii.encode(signingInput),
      deterministic: deterministic,
    );
    return '$signingInput.${_encode(signature)}';
  }

  /// Verifies [token] under [publicKey] and returns its header and payload,
  /// or `null` if the token is not accepted.
  ///
  /// The caller chooses the [parameterSet]. A token is rejected when its
  /// `alg` header names anything else, so the token cannot pick its own
  /// algorithm. A token is also rejected when it does not have exactly
  /// three parts, when a part is not base64url without padding, when the
  /// header is not a JSON object, when the header has a `crit` member, and
  /// when the signature does not verify.
  ///
  /// This method never throws on its inputs.
  static MlDsaJwsContent? verify(
    String token,
    MlDsa parameterSet,
    Uint8List publicKey,
  ) {
    final parts = token.split('.');
    if (parts.length != 3) return null;
    final headerBytes = _decode(parts[0]);
    final payload = _decode(parts[1]);
    final signature = _decode(parts[2]);
    if (headerBytes == null || payload == null || signature == null) {
      return null;
    }
    final header = _jsonObject(headerBytes);
    if (header == null) return null;
    if (header['alg'] != parameterSet.name) return null;
    // No extension is understood, so none may be marked critical.
    if (header.containsKey('crit')) return null;
    final signingInput = ascii.encode('${parts[0]}.${parts[1]}');
    if (!parameterSet.verify(publicKey, signingInput, signature)) return null;
    return MlDsaJwsContent._(header, payload);
  }
}

/// The header and payload of a JSON Web Signature that verified.
final class MlDsaJwsContent {
  MlDsaJwsContent._(this.header, this.payload);

  /// The protected header, as parsed from JSON.
  final Map<String, Object?> header;

  /// The signed payload.
  final Uint8List payload;
}

/// Why [MlDsaJwt.verify] rejected a token.
enum MlDsaJwtFailure {
  /// The token is not a JSON Web Signature that verifies under the key:
  /// it is malformed, names another algorithm or has a wrong signature.
  invalid,

  /// The signature is right, but the payload is not a JSON object, `exp`
  /// is missing, or `exp` or `nbf` is not a number.
  malformedClaims,

  /// The time in `exp` has been reached.
  expired,

  /// The time in `nbf` has not been reached.
  notYetValid,

  /// `iss` is not the expected issuer.
  wrongIssuer,

  /// `aud` does not name the expected audience, or the token has an `aud`
  /// and the caller named none.
  wrongAudience,
}

/// The outcome of [MlDsaJwt.verify].
final class MlDsaJwtResult {
  MlDsaJwtResult._(this.failure, this.claims);

  /// The reason the token was rejected, or `null` if it was accepted.
  final MlDsaJwtFailure? failure;

  /// The claims of an accepted token, otherwise `null`.
  final Map<String, Object?>? claims;

  /// Whether the token was accepted.
  bool get isValid => failure == null;
}

/// JSON Web Tokens signed with ML-DSA (RFC 7519 and RFC 9964).
///
/// ```dart
/// final keyPair = MlDsa.mlDsa65.generateKeyPair();
/// final token = MlDsaJwt.sign(keyPair, {
///   'iss': 'https://login.example.com',
///   'sub': 'user-42',
///   'exp': 1796472000,
/// });
///
/// final result = MlDsaJwt.verify(
///   token,
///   MlDsa.mlDsa65,
///   keyPair.publicKey,
///   now: DateTime.now(),
///   issuer: 'https://login.example.com',
/// );
/// if (result.isValid) print(result.claims!['sub']);
/// ```
abstract final class MlDsaJwt {
  /// Signs [claims] with [keyPair] and returns the token.
  ///
  /// The header has `typ` set to `JWT`, and [keyId] as `kid` when given.
  /// Times such as `exp` are numbers of seconds since 1970-01-01 UTC.
  ///
  /// Throws [JsonUnsupportedObjectError] if a claim cannot be written as
  /// JSON.
  static String sign(
    MlDsaKeyPair keyPair,
    Map<String, Object?> claims, {
    String? keyId,
    bool deterministic = false,
  }) => MlDsaJws.sign(
    keyPair,
    utf8.encode(jsonEncode(claims)),
    keyId: keyId,
    type: 'JWT',
    deterministic: deterministic,
  );

  /// Verifies [token] under [publicKey] and checks its claims at the time
  /// [now].
  ///
  /// The signature is checked first, with the rules of [MlDsaJws.verify].
  /// Then, in this order:
  ///
  /// * `exp` must be present and later than [now]. A token without an
  ///   expiry time is rejected.
  /// * `nbf`, when present, must not be later than [now].
  /// * `iss` must equal [issuer], when [issuer] is given.
  /// * `aud` must equal [audience] or be a list that contains it, when
  ///   [audience] is given. A token that has an `aud` is rejected when no
  ///   [audience] is given, as RFC 7519 requires.
  ///
  /// [leeway] is added to both time checks to absorb clock differences.
  ///
  /// This method never throws on its inputs.
  static MlDsaJwtResult verify(
    String token,
    MlDsa parameterSet,
    Uint8List publicKey, {
    required DateTime now,
    Duration leeway = Duration.zero,
    String? issuer,
    String? audience,
  }) {
    final content = MlDsaJws.verify(token, parameterSet, publicKey);
    if (content == null) return _rejected(MlDsaJwtFailure.invalid);
    final claims = _jsonObject(content.payload);
    if (claims == null) return _rejected(MlDsaJwtFailure.malformedClaims);

    final expiry = claims['exp'];
    final notBefore = claims['nbf'];
    if (expiry is! num || (notBefore != null && notBefore is! num)) {
      return _rejected(MlDsaJwtFailure.malformedClaims);
    }
    final nowMs = now.millisecondsSinceEpoch;
    final leewayMs = leeway.inMilliseconds;
    if (nowMs - leewayMs >= expiry * 1000) {
      return _rejected(MlDsaJwtFailure.expired);
    }
    if (notBefore is num && nowMs + leewayMs < notBefore * 1000) {
      return _rejected(MlDsaJwtFailure.notYetValid);
    }

    if (issuer != null && claims['iss'] != issuer) {
      return _rejected(MlDsaJwtFailure.wrongIssuer);
    }
    final tokenAudience = claims['aud'];
    final audienceMatches = audience == null
        ? tokenAudience == null
        : tokenAudience == audience ||
              (tokenAudience is List && tokenAudience.contains(audience));
    if (!audienceMatches) return _rejected(MlDsaJwtFailure.wrongAudience);

    return MlDsaJwtResult._(null, claims);
  }

  static MlDsaJwtResult _rejected(MlDsaJwtFailure failure) =>
      MlDsaJwtResult._(failure, null);
}
