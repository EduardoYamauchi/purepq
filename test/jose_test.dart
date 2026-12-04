import 'dart:convert';
import 'dart:typed_data';

import 'package:purepq/purepq.dart';
import 'package:test/test.dart';

import 'support/hex.dart';
import 'support/rfc9964_examples.dart';

String _encode(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

Uint8List _decode(String text) => base64Url.decode(base64Url.normalize(text));

Uint8List _text(String text) => Uint8List.fromList(utf8.encode(text));

/// Signs a token whose header is the given JSON text, so the tests can make
/// tokens that [MlDsaJws.sign] would never write.
String _craft(MlDsaKeyPair keyPair, String header, List<int> payload) {
  final signingInput = '${_encode(utf8.encode(header))}.${_encode(payload)}';
  final signature = keyPair.parameterSet.sign(
    keyPair.privateKey,
    Uint8List.fromList(ascii.encode(signingInput)),
  );
  return '$signingInput.${_encode(signature)}';
}

void main() {
  final rejectsKey = throwsA(isA<InvalidKeyException>());

  group('RFC 9964, appendix A.1', () {
    for (final example in rfc9964Examples) {
      final dsa = MlDsa.values.singleWhere(
        (dsa) => dsa.name == example.algorithm,
      );
      final jwkJson = {
        'kid': example.keyId,
        'kty': 'AKP',
        'alg': example.algorithm,
        'pub': example.publicKey,
        'priv': example.privateKey,
      };

      test('${dsa.name}: the seed gives the public key of the example', () {
        final keyPair = dsa.keyPairFromSeed(hexDecode(example.seedHex));
        expect(keyPair.publicKey, _decode(example.publicKey));
        expect(_decode(example.privateKey), hexDecode(example.seedHex));
      });

      test('${dsa.name}: the key is read, and written back unchanged', () {
        final jwk = MlDsaJwk.fromJson(jwkJson);
        expect(jwk.parameterSet, dsa);
        expect(jwk.publicKey, _decode(example.publicKey));
        expect(jwk.keyPair!.seed, hexDecode(example.seedHex));
        expect(jwk.thumbprint, example.keyId);
        expect(jwk.toJson(includePrivateKey: true), jwkJson);
        expect(jsonEncode(jwk.toJson()), isNot(contains('priv')));
      });

      test('${dsa.name}: the signature of the example verifies', () {
        final content = MlDsaJws.verify(
          example.jws,
          dsa,
          _decode(example.publicKey),
        )!;
        expect(utf8.decode(content.payload), rfc9964Payload);
        expect(content.header, {'alg': dsa.name, 'kid': example.keyId});
      });

      test('${dsa.name}: the example fails under another parameter set', () {
        for (final other in MlDsa.values.where((other) => other != dsa)) {
          final otherKey = other.keyPairFromSeed(Uint8List(32)).publicKey;
          expect(MlDsaJws.verify(example.jws, other, otherKey), isNull);
        }
      });
    }
  });

  group('MlDsaJwk', () {
    const dsa = MlDsa.mlDsa44;
    final keyPair = dsa.keyPairFromSeed(pattern(32, 7));
    final json = MlDsaJwk.fromKeyPair(keyPair).toJson(includePrivateKey: true);

    Map<String, Object?> changed(String member, Object? value) => {
      ...json,
      member: value,
    };

    test('a public key has no private part', () {
      final jwk = MlDsaJwk.fromPublicKey(dsa, keyPair.publicKey);
      expect(jwk.keyPair, isNull);
      expect(jwk.toJson().keys, ['kid', 'kty', 'alg', 'pub']);
      expect(() => jwk.toJson(includePrivateKey: true), throwsArgumentError);
      final read = MlDsaJwk.fromJson(jwk.toJson());
      expect(read.keyPair, isNull);
      expect(read.publicKey, keyPair.publicKey);
      expect(read.thumbprint, jwk.thumbprint);
    });

    test('the public key is copied', () {
      final bytes = Uint8List.fromList(keyPair.publicKey);
      final jwk = MlDsaJwk.fromPublicKey(dsa, bytes);
      bytes[0] ^= 1;
      expect(jwk.publicKey, keyPair.publicKey);
    });

    test('the thumbprint depends on the parameter set and the key', () {
      final other = dsa.keyPairFromSeed(pattern(32, 8));
      expect(
        MlDsaJwk.fromKeyPair(other).thumbprint,
        isNot(MlDsaJwk.fromKeyPair(keyPair).thumbprint),
      );
      expect(MlDsaJwk.fromKeyPair(keyPair).thumbprint, hasLength(43));
    });

    test('a public key of the wrong length is rejected', () {
      expect(
        () => MlDsaJwk.fromPublicKey(MlDsa.mlDsa65, keyPair.publicKey),
        rejectsKey,
      );
    });

    test('a key pair without a seed cannot be written', () {
      final expanded = dsa.keyPairFromPrivateKey(keyPair.privateKey);
      expect(() => MlDsaJwk.fromKeyPair(expanded), throwsArgumentError);
    });

    test('a private key round trips', () {
      final read = MlDsaJwk.fromJson(json);
      expect(read.keyPair!.privateKey, keyPair.privateKey);
      expect(read.keyPair!.seed, keyPair.seed);
    });

    test('unknown members are ignored', () {
      final read = MlDsaJwk.fromJson(changed('use', 'sig'));
      expect(read.publicKey, keyPair.publicKey);
    });

    test('another key type or algorithm is rejected', () {
      expect(() => MlDsaJwk.fromJson(changed('kty', 'OKP')), rejectsKey);
      expect(() => MlDsaJwk.fromJson({...json}..remove('kty')), rejectsKey);
      expect(() => MlDsaJwk.fromJson(changed('alg', 'EdDSA')), rejectsKey);
      expect(() => MlDsaJwk.fromJson(changed('alg', 44)), rejectsKey);
      expect(() => MlDsaJwk.fromJson({...json}..remove('alg')), rejectsKey);
    });

    test('a malformed public part is rejected', () {
      final pub = json['pub']! as String;
      for (final value in [
        null,
        42,
        '',
        '$pub=',
        pub.substring(4),
        pub.replaceRange(0, 1, '+'),
        pub.replaceRange(0, 1, '*'),
      ]) {
        expect(() => MlDsaJwk.fromJson(changed('pub', value)), rejectsKey);
      }
      // The parameter set decides the length.
      expect(() => MlDsaJwk.fromJson(changed('alg', 'ML-DSA-65')), rejectsKey);
    });

    test('a malformed private part is rejected', () {
      final priv = json['priv']! as String;
      for (final value in [
        null,
        42,
        '',
        '$priv=',
        priv.substring(4),
        // 31 and 33 bytes.
        _encode(Uint8List(31)),
        _encode(Uint8List(33)),
        // One character too many for any whole number of bytes.
        '${priv}A',
      ]) {
        expect(() => MlDsaJwk.fromJson(changed('priv', value)), rejectsKey);
      }
    });

    test('a private part with unused bits set is rejected', () {
      // 32 bytes end in a character that carries four bits of data and two
      // unused bits. "B" sets one of the unused bits.
      final priv = json['priv']! as String;
      final last = priv.substring(priv.length - 1);
      expect('AEIMQUYcgkosw048'.contains(last), isTrue);
      final nonCanonical = priv.substring(0, priv.length - 1) + _next(last);
      expect(
        () => MlDsaJwk.fromJson(changed('priv', nonCanonical)),
        rejectsKey,
      );
    });

    test('parts that do not belong together are rejected', () {
      final other = dsa.keyPairFromSeed(pattern(32, 8));
      expect(
        () => MlDsaJwk.fromJson(changed('priv', _encode(other.seed!))),
        rejectsKey,
      );
      expect(
        () => MlDsaJwk.fromJson(changed('pub', _encode(other.publicKey))),
        rejectsKey,
      );
    });
  });

  group('MlDsaJws', () {
    final payload = _text('{"hello":"world"}');

    for (final dsa in MlDsa.values) {
      final keyPair = dsa.keyPairFromSeed(pattern(32, 21));

      test('${dsa.name}: a signed token verifies', () {
        final token = MlDsaJws.sign(keyPair, payload);
        final parts = token.split('.');
        expect(parts, hasLength(3));
        expect(utf8.decode(_decode(parts[0])), '{"alg":"${dsa.name}"}');
        expect(_decode(parts[2]), hasLength(dsa.signatureLength));
        final content = MlDsaJws.verify(token, dsa, keyPair.publicKey)!;
        expect(content.payload, payload);
        expect(content.header, {'alg': dsa.name});
      });

      test('${dsa.name}: the header carries the type and the key id', () {
        final token = MlDsaJws.sign(
          keyPair,
          payload,
          keyId: 'key-1',
          type: 'example+jws',
        );
        final content = MlDsaJws.verify(token, dsa, keyPair.publicKey)!;
        expect(content.header, {
          'alg': dsa.name,
          'typ': 'example+jws',
          'kid': 'key-1',
        });
      });
    }

    const dsa = MlDsa.mlDsa44;
    final keyPair = dsa.keyPairFromSeed(pattern(32, 21));
    final token = MlDsaJws.sign(keyPair, payload, deterministic: true);
    final parts = token.split('.');

    bool accepts(String token) =>
        MlDsaJws.verify(token, dsa, keyPair.publicKey) != null;

    test('signing is hedged unless asked otherwise', () {
      expect(MlDsaJws.sign(keyPair, payload, deterministic: true), token);
      final hedged = MlDsaJws.sign(keyPair, payload);
      expect(hedged, isNot(token));
      expect(accepts(hedged), isTrue);
    });

    test('an empty payload is signed and verified', () {
      final empty = MlDsaJws.sign(keyPair, Uint8List(0));
      expect(empty.split('.')[1], isEmpty);
      expect(MlDsaJws.verify(empty, dsa, keyPair.publicKey)!.payload, isEmpty);
    });

    test('another key is rejected', () {
      final other = dsa.keyPairFromSeed(pattern(32, 22));
      expect(MlDsaJws.verify(token, dsa, other.publicKey), isNull);
      expect(MlDsaJws.verify(token, dsa, Uint8List(5)), isNull);
    });

    test('a token of another parameter set is rejected', () {
      final other = MlDsa.mlDsa65.keyPairFromSeed(pattern(32, 21));
      expect(MlDsaJws.verify(token, MlDsa.mlDsa65, other.publicKey), isNull);
    });

    test('a changed payload, header or signature is rejected', () {
      final otherPayload = _encode(utf8.encode('{"hello":"there"}'));
      expect(accepts('${parts[0]}.$otherPayload.${parts[2]}'), isFalse);
      final otherHeader = _encode(utf8.encode('{"alg":"ML-DSA-44","kid":"x"}'));
      expect(accepts('$otherHeader.${parts[1]}.${parts[2]}'), isFalse);
      final signature = _decode(parts[2]);
      signature[100] ^= 1;
      expect(accepts('${parts[0]}.${parts[1]}.${_encode(signature)}'), isFalse);
      expect(accepts('${parts[0]}.${parts[1]}.'), isFalse);
    });

    test('a token without exactly three parts is rejected', () {
      expect(accepts(''), isFalse);
      expect(accepts('${parts[0]}.${parts[1]}'), isFalse);
      expect(accepts('$token.'), isFalse);
      expect(accepts('$token.${parts[2]}'), isFalse);
    });

    test('a part that is not base64url without padding is rejected', () {
      for (var i = 0; i < 3; i++) {
        for (final bad in [
          '${parts[i]}=',
          '${parts[i]}A',
          parts[i].replaceRange(1, 2, '+'),
          parts[i].replaceRange(1, 2, '/'),
          parts[i].replaceRange(1, 2, ' '),
          ' ${parts[i]}',
        ]) {
          final changed = [...parts]..[i] = bad;
          expect(accepts(changed.join('.')), isFalse, reason: 'part $i: $bad');
        }
      }
    });

    test('a signature with unused bits set is rejected', () {
      // 2420 bytes end in a character that carries four bits of data.
      final last = parts[2].substring(parts[2].length - 1);
      final changed = parts[2].substring(0, parts[2].length - 1) + _next(last);
      expect(accepts('${parts[0]}.${parts[1]}.$changed'), isFalse);
    });

    test('a header that is not a JSON object is rejected', () {
      for (final header in [
        '',
        'not json',
        '["ML-DSA-44"]',
        '"ML-DSA-44"',
        '{"alg":"ML-DSA-44"',
      ]) {
        expect(accepts(_craft(keyPair, header, payload)), isFalse);
      }
      // Bytes that are not UTF-8.
      final signingInput = '${_encode([0xff, 0xfe])}.${parts[1]}';
      final signature = dsa.sign(
        keyPair.privateKey,
        Uint8List.fromList(ascii.encode(signingInput)),
      );
      expect(accepts('$signingInput.${_encode(signature)}'), isFalse);
    });

    test('a header that names another algorithm is rejected', () {
      for (final header in [
        '{}',
        '{"alg":"none"}',
        '{"alg":"ML-DSA-65"}',
        '{"alg":"ml-dsa-44"}',
        '{"alg":["ML-DSA-44"]}',
        '{"alg":null}',
      ]) {
        expect(accepts(_craft(keyPair, header, payload)), isFalse);
      }
      expect(accepts(_craft(keyPair, '{"alg":"ML-DSA-44"}', payload)), isTrue);
    });

    test('a header with a critical extension is rejected', () {
      for (final header in [
        '{"alg":"ML-DSA-44","crit":["b64"],"b64":false}',
        '{"alg":"ML-DSA-44","crit":[]}',
        '{"alg":"ML-DSA-44","crit":null}',
      ]) {
        expect(accepts(_craft(keyPair, header, payload)), isFalse);
      }
    });
  });

  group('MlDsaJwt', () {
    const dsa = MlDsa.mlDsa65;
    final keyPair = dsa.keyPairFromSeed(pattern(32, 33));
    final now = DateTime.utc(2026, 12, 4, 12);
    final nowSeconds = now.millisecondsSinceEpoch ~/ 1000;

    MlDsaJwtResult check(
      Map<String, Object?> claims, {
      Duration leeway = Duration.zero,
      String? issuer,
      String? audience,
    }) => MlDsaJwt.verify(
      MlDsaJwt.sign(keyPair, claims),
      dsa,
      keyPair.publicKey,
      now: now,
      leeway: leeway,
      issuer: issuer,
      audience: audience,
    );

    test('a token is signed with the JWT type and verified', () {
      final claims = {
        'iss': 'https://login.example.com',
        'sub': 'user-42',
        'exp': nowSeconds + 300,
        'nbf': nowSeconds,
        'roles': ['admin', 'editor'],
      };
      final token = MlDsaJwt.sign(keyPair, claims, keyId: 'key-1');
      final content = MlDsaJws.verify(token, dsa, keyPair.publicKey)!;
      expect(content.header, {'alg': dsa.name, 'typ': 'JWT', 'kid': 'key-1'});

      final result = MlDsaJwt.verify(
        token,
        dsa,
        keyPair.publicKey,
        now: now,
        issuer: 'https://login.example.com',
      );
      expect(result.isValid, isTrue);
      expect(result.failure, isNull);
      expect(result.claims, claims);
    });

    test('signing can be deterministic', () {
      final claims = {'exp': nowSeconds + 1};
      expect(
        MlDsaJwt.sign(keyPair, claims, deterministic: true),
        MlDsaJwt.sign(keyPair, claims, deterministic: true),
      );
    });

    test('a claim that is not JSON cannot be signed', () {
      expect(
        () => MlDsaJwt.sign(keyPair, {'exp': now}),
        throwsA(isA<JsonUnsupportedObjectError>()),
      );
    });

    test('a token that does not verify is invalid', () {
      final token = MlDsaJwt.sign(keyPair, {'exp': nowSeconds + 300});
      final other = dsa.keyPairFromSeed(pattern(32, 34));
      for (final result in [
        MlDsaJwt.verify(token, dsa, other.publicKey, now: now),
        MlDsaJwt.verify(token, MlDsa.mlDsa87, keyPair.publicKey, now: now),
        MlDsaJwt.verify('a.b.c', dsa, keyPair.publicKey, now: now),
      ]) {
        expect(result.failure, MlDsaJwtFailure.invalid);
        expect(result.isValid, isFalse);
        expect(result.claims, isNull);
      }
    });

    test('a payload that is not a JSON object is rejected', () {
      for (final payload in ['', 'text', '[1]', '{"exp":']) {
        final token = MlDsaJws.sign(keyPair, _text(payload), type: 'JWT');
        final result = MlDsaJwt.verify(token, dsa, keyPair.publicKey, now: now);
        expect(result.failure, MlDsaJwtFailure.malformedClaims);
      }
    });

    test('a missing or malformed time is rejected', () {
      for (final claims in <Map<String, Object?>>[
        {},
        {'sub': 'user-42'},
        {'exp': '${nowSeconds + 300}'},
        {'exp': null},
        {'exp': nowSeconds + 300, 'nbf': 'now'},
        {
          'exp': nowSeconds + 300,
          'nbf': [nowSeconds],
        },
      ]) {
        expect(check(claims).failure, MlDsaJwtFailure.malformedClaims);
      }
    });

    test('the expiry time is enforced', () {
      expect(check({'exp': nowSeconds + 1}).isValid, isTrue);
      expect(check({'exp': nowSeconds + 0.5}).isValid, isTrue);
      expect(check({'exp': nowSeconds}).failure, MlDsaJwtFailure.expired);
      expect(check({'exp': nowSeconds - 1}).failure, MlDsaJwtFailure.expired);
      expect(check({'exp': 0}).failure, MlDsaJwtFailure.expired);
    });

    test('the leeway extends the expiry time', () {
      const leeway = Duration(seconds: 30);
      expect(check({'exp': nowSeconds - 29}, leeway: leeway).isValid, isTrue);
      expect(
        check({'exp': nowSeconds - 30}, leeway: leeway).failure,
        MlDsaJwtFailure.expired,
      );
    });

    test('the not-before time is enforced', () {
      final exp = nowSeconds + 300;
      expect(check({'exp': exp, 'nbf': nowSeconds}).isValid, isTrue);
      expect(
        check({'exp': exp, 'nbf': nowSeconds + 1}).failure,
        MlDsaJwtFailure.notYetValid,
      );
      const leeway = Duration(seconds: 30);
      expect(
        check({'exp': exp, 'nbf': nowSeconds + 30}, leeway: leeway).isValid,
        isTrue,
      );
      expect(
        check({'exp': exp, 'nbf': nowSeconds + 31}, leeway: leeway).failure,
        MlDsaJwtFailure.notYetValid,
      );
    });

    test('an expired token is reported as expired before anything else', () {
      expect(
        check({
          'exp': nowSeconds - 1,
          'nbf': nowSeconds + 60,
          'iss': 'other',
        }, issuer: 'expected').failure,
        MlDsaJwtFailure.expired,
      );
    });

    test('the issuer is checked when one is expected', () {
      final exp = nowSeconds + 300;
      expect(check({'exp': exp, 'iss': 'a'}).isValid, isTrue);
      expect(check({'exp': exp, 'iss': 'a'}, issuer: 'a').isValid, isTrue);
      for (final claims in <Map<String, Object?>>[
        {'exp': exp, 'iss': 'b'},
        {'exp': exp},
        {
          'exp': exp,
          'iss': ['a'],
        },
      ]) {
        expect(check(claims, issuer: 'a').failure, MlDsaJwtFailure.wrongIssuer);
      }
    });

    test('the audience is checked', () {
      final exp = nowSeconds + 300;
      expect(
        check({'exp': exp, 'aud': 'api'}, audience: 'api').isValid,
        isTrue,
      );
      expect(
        check({
          'exp': exp,
          'aud': ['web', 'api'],
        }, audience: 'api').isValid,
        isTrue,
      );
      for (final claims in <Map<String, Object?>>[
        {'exp': exp},
        {'exp': exp, 'aud': 'web'},
        {
          'exp': exp,
          'aud': ['web', 7],
        },
        {'exp': exp, 'aud': <Object?>[]},
        {
          'exp': exp,
          'aud': {'api': true},
        },
      ]) {
        expect(
          check(claims, audience: 'api').failure,
          MlDsaJwtFailure.wrongAudience,
        );
      }
    });

    test('a token for an audience is rejected when none is expected', () {
      expect(
        check({'exp': nowSeconds + 300, 'aud': 'api'}).failure,
        MlDsaJwtFailure.wrongAudience,
      );
    });
  });
}

/// The base64url character after [character], which differs from it in the
/// lowest bit.
String _next(String character) {
  const alphabet =
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  return alphabet[alphabet.indexOf(character) + 1];
}
