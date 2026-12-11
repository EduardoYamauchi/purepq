# purepq

Post-quantum cryptography in pure Dart: ML-KEM (FIPS 203) and ML-DSA
(FIPS 204) in every parameter set, with no dependencies.

[![pub.dev](https://img.shields.io/pub/v/purepq?logo=dart&label=pub.dev&include_prereleases)](https://pub.dev/packages/purepq)
[![pub points](https://img.shields.io/pub/points/purepq?logo=dart&label=pub%20points)](https://pub.dev/packages/purepq/score)
[![CI](https://github.com/EduardoYamauchi/purepq/actions/workflows/ci.yml/badge.svg)](https://github.com/EduardoYamauchi/purepq/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/EduardoYamauchi/purepq/badge)](https://securityscorecards.dev/viewer/?uri=github.com/EduardoYamauchi/purepq)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

- **Both lattice standards, all six parameter sets.** ML-KEM-512, ML-KEM-768
  and ML-KEM-1024 for key establishment. ML-DSA-44, ML-DSA-65 and ML-DSA-87
  for signatures.
- **One implementation per algorithm.** The parameter set is data, so the
  three strengths of an algorithm run the same code.
- **Nothing else in your build.** No runtime dependencies, no FFI, no native
  code, no build hooks and no code generation. A test fails if any of them
  appears.
- **Runs where Dart runs.** The same tests pass on the Dart VM, compiled to
  JavaScript and compiled to WebAssembly.
- **Checked against published vectors.** 720 NIST ACVP cases and 2863
  Project Wycheproof cases pass for the two lattice algorithms.
- **JSON Web Tokens with ML-DSA.** Tokens, signatures and keys as RFC 9964
  defines them, checked against the examples of that RFC.
- **One experimental hybrid.** SecP384r1MLKEM1024 from RFC 10024, which
  combines ECDH on P-384 with ML-KEM-1024.

This package is not FIPS 140-3 validated. Read
[What is not covered](#what-is-not-covered) and
[Security notes](#security-notes) before you rely on it.

## Quick start

```sh
dart pub add purepq
```

```dart
import 'dart:convert';

import 'package:purepq/purepq.dart';

void main() {
  // Key establishment.
  const kem = MlKem.mlKem768;
  final receiver = kem.generateKeyPair();
  final sent = kem.encapsulate(receiver.encapsulationKey);
  final sharedSecret = kem.decapsulate(
    receiver.decapsulationKey,
    sent.ciphertext,
  );
  // sharedSecret and sent.sharedSecret hold the same 32 bytes.

  // Signatures.
  const dsa = MlDsa.mlDsa65;
  final signer = dsa.generateKeyPair();
  final message = utf8.encode('release 1.2.3');
  final signature = dsa.sign(signer.privateKey, message);
  final isValid = dsa.verify(signer.publicKey, message, signature);
}
```

[`example/purepq_example.dart`](example/purepq_example.dart) combines the
two in a signed key exchange.

## What purepq is

NIST published two lattice standards in 2024 to replace RSA and elliptic
curves where quantum computers are a concern. `purepq` implements both in
every parameter set, so you can match the strength a peer or a protocol
asks for:

| Purpose | Algorithm | Standard | API |
| --- | --- | --- | --- |
| Key establishment | ML-KEM-512, ML-KEM-768, ML-KEM-1024 | FIPS 203 | `MlKem` |
| Digital signatures | ML-DSA-44, ML-DSA-65, ML-DSA-87 | FIPS 204 | `MlDsa` |
| Signed tokens | JSON Web Tokens with ML-DSA | RFC 9964 | `MlDsaJwt` |
| Hybrid key agreement, experimental | SecP384r1MLKEM1024 | RFC 10024 | `SecP384r1MlKem1024` |

To follow CNSA 2.0, use only ML-KEM-1024 and ML-DSA-87, or use `cnsa`,
which offers nothing else.

## Related packages

| Package | Use it for |
| --- | --- |
| [`cnsa`](https://pub.dev/packages/cnsa) | The CNSA 2.0 suite only: ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384, SHA-512 |
| **`purepq`** (this one) | ML-KEM and ML-DSA at every level, and JSON Web Tokens signed with ML-DSA |
| [`http_pq`](https://pub.dev/packages/http_pq) | Signed and sealed HTTP requests and responses over ordinary HTTPS |

None of them brings in third-party code: `cnsa` and `purepq` have no
dependencies, and `http_pq` depends only on `cnsa`. Every package in a
dependency tree is one more way in for a poisoned release, so a test in
each repository fails if a new dependency appears.

## Usage

### ML-KEM shared secrets

`MlKem.mlKem512`, `MlKem.mlKem768` and `MlKem.mlKem1024` are the three
parameter sets of FIPS 203. The standard recommends ML-KEM-768 as the
default. Both sides must use the same one.

```dart
const kem = MlKem.mlKem1024;

// The receiver creates a key pair and publishes the encapsulation key.
final receiver = kem.generateKeyPair();

// The sender derives a shared secret and a ciphertext from that key.
final sent = kem.encapsulate(receiver.encapsulationKey);

// The receiver recovers the same secret from the ciphertext.
final sharedSecret = kem.decapsulate(
  receiver.decapsulationKey,
  sent.ciphertext,
);
```

`encapsulate` runs the checks of FIPS 203 section 7.2 on the key it is
given and throws `InvalidKeyException` when they fail. `decapsulate` runs
the checks of section 7.3 and throws `InvalidKeyException` or
`InvalidCiphertextException`. A ciphertext of the right length that was
changed on the way does not throw. Decapsulation returns a different
secret for it, which FIPS 203 calls implicit rejection.

ML-KEM does not authenticate anyone. Sign the encapsulation key or the
transcript if you need to know who you are talking to.

### ML-DSA signatures

`MlDsa.mlDsa44`, `MlDsa.mlDsa65` and `MlDsa.mlDsa87` are the three
parameter sets of FIPS 204.

```dart
const dsa = MlDsa.mlDsa87;
final keyPair = dsa.generateKeyPair();

final context = utf8.encode('example.com/firmware/v1');
final signature = dsa.sign(keyPair.privateKey, message, context: context);

final isValid = dsa.verify(
  keyPair.publicKey,
  message,
  signature,
  context: context,
);
```

The context is a label of at most 255 bytes that both sides agree on. A
signature only verifies under the context it was made with.

Signing is hedged by default, which is the default of FIPS 204: 32 fresh
random bytes go into every signature. Pass `deterministic: true` to get
the same signature for the same input.

`verify` never throws on its inputs. A public key or signature of the wrong
length, a malformed signature and a context that is too long all give
`false`.

This is pure ML-DSA, which signs the message itself. The pre-hash variant
HashML-DSA and the external mu interface are not provided.

### JSON Web Tokens with ML-DSA

`MlDsaJwt` signs and verifies JSON Web Tokens with the `alg` values
`ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` that RFC 9964 registers.

```dart
final keyPair = MlDsa.mlDsa65.generateKeyPair();
final jwk = MlDsaJwk.fromKeyPair(keyPair);

final token = MlDsaJwt.sign(keyPair, {
  'iss': 'https://login.example.com',
  'sub': 'user-42',
  'aud': 'api',
  'exp': 1796472000,
}, keyId: jwk.thumbprint);

final result = MlDsaJwt.verify(
  token,
  MlDsa.mlDsa65,
  keyPair.publicKey,
  now: DateTime.now(),
  issuer: 'https://login.example.com',
  audience: 'api',
);
if (result.isValid) {
  print(result.claims!['sub']);
} else {
  print(result.failure); // MlDsaJwtFailure.expired, for example
}
```

The verifier chooses the parameter set, and a token whose header names
another algorithm is rejected. A token must have an `exp` claim. `nbf`,
`iss` and `aud` are checked as RFC 7519 describes. `verify` never throws
on its inputs.

`MlDsaJws` signs and verifies any payload in the compact serialization of
RFC 7515. `MlDsaJwk` reads and writes keys as JSON Web Keys of type `AKP`
and computes the RFC 7638 thumbprint, a common choice for `kid`. The
private part of such a key is the 32-byte seed.

```dart
final published = jsonEncode(jwk.toJson()); // the public key only
final received = MlDsaJwk.fromJson(
  jsonDecode(published) as Map<String, Object?>,
);
```

The signature takes 3,227, 4,412 or 6,170 characters of a token, depending
on the parameter set. That matters where a server limits the size of
request headers.

Not provided: JSON Web Encryption, the JSON serializations of JWS,
detached payloads, key sets and fetching keys over the network.

### Hybrid key agreement (experimental)

`SecP384r1MlKem1024` is the hybrid key agreement SecP384r1MLKEM1024 that
[RFC 10024](https://www.rfc-editor.org/info/rfc10024) defines for
TLS 1.3. It runs ECDH on curve P-384 and ML-KEM-1024 side by side and
concatenates the results. The API is experimental and may change or be
removed in any release.

```dart
// The client creates a one-time key and sends its share, 1665 bytes.
final clientKey = SecP384r1MlKem1024.generateClientKey();

// The server answers with its own share, 1665 bytes, and keeps the secret.
final response = SecP384r1MlKem1024.respond(clientKey.share);

// The client computes the same 80 bytes from the server share.
final sharedSecret = SecP384r1MlKem1024.finish(clientKey, response.share);
```

The shares and the shared secret have the layout of sections 4.1 to 4.3 of
the RFC: the P-384 part first, then the ML-KEM part. `respond` checks the
client's P-384 point and runs the encapsulation key check of FIPS 203
section 7.2. `finish` checks the length of the server share and the
server's P-384 point.

Read this before using it:

- The package is not a TLS implementation. It produces the `key_exchange`
  values and the shared secret, and nothing else of the handshake.
- The shared secret is the plain concatenation of the two secrets. It is
  an input to the TLS 1.3 key schedule, not a key. RFC 10024 says its
  security analysis relies on the TLS 1.3 transcript and that the same
  combination cannot be assumed to hold up in other protocols.
- The RFC has no test vectors. The known answers of the tests are
  exchanges with OpenSSL. See [What is tested](#what-is-tested).
- ECDH on P-384 is internal. The package does not offer it as an API of its
  own, and it does not implement the other two groups of the RFC.

### Keys from seeds

FIPS 203 and FIPS 204 derive a key pair from a seed, 64 bytes for ML-KEM and
32 bytes for ML-DSA. Keeping the seed is a compact way to keep a private
key.

```dart
final keyPair = MlKem.mlKem768.generateKeyPair();
final seed = keyPair.seed!;

final again = MlKem.mlKem768.keyPairFromSeed(seed);
// again.decapsulationKey equals keyPair.decapsulationKey.
```

`keyPairFromDecapsulationKey` and `keyPairFromPrivateKey` rebuild a pair
from the expanded private key and check it first. ML-KEM runs the checks
of FIPS 203 section 7.1 that apply to a key without its seed. ML-DSA
checks the range of the secret vectors and that the other fields of the
key agree with the public key those vectors determine. FIPS 204 does not
define checks for an imported private key, so these are a precaution of
this package.

### Errors

| Type | When |
| --- | --- |
| `InvalidKeyException` | A key has the wrong length or fails a check of the standard. In the hybrid: a client share of the wrong length, or a P-384 point that is not on the curve. A JSON Web Key that is malformed or whose two parts do not belong together |
| `InvalidCiphertextException` | An ML-KEM ciphertext has the wrong length. In the hybrid: a server share of the wrong length |
| `ArgumentError` | A seed has the wrong length, or a signing context is longer than 255 bytes. A key pair without a seed is written as a JSON Web Key |

Both exceptions extend the sealed class `PurePqException`.

### Sizes

Sizes in bytes, from table 3 of FIPS 203 and table 2 of FIPS 204.

| Parameter set | Public key | Private key | Ciphertext or signature |
| --- | --- | --- | --- |
| ML-KEM-512 | 800 | 1632 | 768 |
| ML-KEM-768 | 1184 | 2400 | 1088 |
| ML-KEM-1024 | 1568 | 3168 | 1568 |
| ML-DSA-44 | 1312 | 2560 | 2420 |
| ML-DSA-65 | 1952 | 4032 | 3309 |
| ML-DSA-87 | 2592 | 4896 | 4627 |

An ML-KEM shared secret is 32 bytes in every parameter set.

![Bar chart of sizes in bytes on a linear scale. ML-KEM encapsulation key 800, 1,184 and 1,568. ML-KEM ciphertext 768, 1,088 and 1,568. ML-DSA public key 1,312, 1,952 and 2,592. ML-DSA signature 2,420, 3,309 and 4,627. Each share of the hybrid 1,665.](https://raw.githubusercontent.com/EduardoYamauchi/purepq/main/doc/images/sizes-dark.png)

A share of the hybrid is 1665 bytes in both directions: a P-384 point of
97 bytes followed by the ML-KEM-1024 encapsulation key or ciphertext of
1568 bytes.

## What is tested

Every count below is a case that runs and passes on the Dart VM, compiled to
JavaScript and compiled to WebAssembly. The last two run in Chrome.

### NIST ACVP

| Parameter set | Key generation | Other cases | Total |
| --- | --- | --- | --- |
| ML-KEM-512, ML-KEM-768, ML-KEM-1024 | 25 each | 55 each: 25 encapsulation, 10 decapsulation, 10 encapsulation key checks, 10 decapsulation key checks | 80 each |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | 25 each | 135 each: 90 signing (45 deterministic, 45 hedged), 45 verification | 160 each |

That is 720 cases. The hedged signing cases supply the random value, so
the signature is compared byte for byte in those as well. The cases that
sign through the external mu interface are run against the internal
signing function. The HashML-DSA groups are left out because the package
does not implement the pre-hash variant.

### Project Wycheproof

| Parameter set | Cases | What they cover |
| --- | --- | --- |
| ML-KEM-512 | 570 | 200 decapsulation from a seed, 261 encapsulation and key validation, 100 key generation, 9 decapsulation with an expanded key |
| ML-KEM-768 | 575 | 201, 265, 100 and 9 of the same kinds |
| ML-KEM-1024 | 580 | 202, 269, 100 and 9 of the same kinds |
| ML-DSA-44 | 339 | 86 signing from a seed, 73 signing with an expanded key, 180 verification |
| ML-DSA-65 | 393 | 105, 78 and 210 of the same kinds |
| ML-DSA-87 | 406 | 96, 69 and 241 of the same kinds |

That is 2863 cases. Many of them are inputs a correct implementation must
reject: keys with coefficients out of range, signatures with malformed
hints, values of the wrong length.

### ECDH on P-384 and the hybrid

| Check | Cases | Result |
| --- | --- | --- |
| Wycheproof `ecdh_secp384r1_ecpoint_test.json`, public key as an encoded point | 790 | 771 valid cases give the expected secret. 18 invalid keys and 1 compressed point are rejected |
| Wycheproof `ecdh_secp384r1_test.json`, public key as SubjectPublicKeyInfo | 1047 | 790 run: 771 valid cases give the expected secret and 19 keys are rejected. 257 are not run |
| RFC 5903 section 8.2 | 1 | Both public keys and the shared secret match |

The package takes encoded points and has no ASN.1 reader. A case of the
second file is run when its key is the plain encoding of an uncompressed
point on the named curve, which is true of every valid case. The 257
cases that are not run use other encodings of the key, and none of them
is marked valid. The package accepts uncompressed points only, as TLS 1.3
does, so it rejects the compressed point that Wycheproof marks as
acceptable.

The field arithmetic and the group law are also compared with textbook
arithmetic on `BigInt` in the tests: every operation on edge values and
random values, and the addition law on equal points, opposite points and
the point at infinity.

RFC 10024 has no test vectors, so the known answers for the hybrid are
six exchanges with OpenSSL 3.6.5, recorded in
[`test/support/hybrid_openssl_vectors.dart`](test/support/hybrid_openssl_vectors.dart).
In three of them OpenSSL played the server and answered a client share of
this package. In the other three it played the client and opened the
answer of this package. OpenSSL computed every shared secret in the file,
and the tests derive the same 80 bytes on the Dart VM, in JavaScript and
in WebAssembly.
[`tool/generate_hybrid_vectors.py`](tool/generate_hybrid_vectors.py)
records such exchanges through the `libcrypto` of OpenSSL.

The tests also check the sizes and the order of the parts against the
RFC, and that each part is the output of the ECDH or ML-KEM code tested
above.

### Exchange with OpenSSL

The tests exchange keys, ciphertexts and signatures with the `openssl`
command line tool for every parameter set of ML-KEM and ML-DSA. OpenSSL
was written independently of this package. The run on the test machine
used OpenSSL 3.6.5.

- Both sides derive the same public key and the same private key from a
  seed.
- OpenSSL decapsulates what the package encapsulates, and the package
  decapsulates what OpenSSL encapsulates.
- Both sides return the same secret for a damaged ciphertext.
- The package verifies what OpenSSL signs and OpenSSL verifies what the
  package signs, with and without a context. A signature checked with the
  wrong context fails on both sides.
- Deterministic signatures of the same key and message are the same bytes
  on both sides.

That is 24 tests, four for each parameter set. They need OpenSSL 3.5 or
later, the first release with these algorithms, and skip themselves
without it. CI runs them on Linux with the OpenSSL of its runner and logs
the version.

### JSON Web Tokens

- The three JOSE examples of
  [RFC 9964](https://www.rfc-editor.org/info/rfc9964), appendix A.1, one
  for each parameter set: the seed gives the public key of the example,
  the thumbprint equals its `kid`, the key is read and written back
  unchanged, and the signature verifies.
- Tokens that must be rejected: a wrong number of parts, base64url with
  padding, with the other alphabet or with unused bits set, a header that
  is not a JSON object, another algorithm including `none`, a `crit`
  header, and a changed header, payload or signature.
- The claims: `exp` with and without leeway, a missing `exp`, `nbf`, `iss`,
  and `aud` as a string and as a list.
- SHA-256, which the thumbprint uses, against the examples of FIPS 180-4
  and against Python's `hashlib` at eight lengths around the block limits.

### Other tests

- Known answers for SHA-3, SHAKE, SHA-384 and SHA-512 from Python's
  `hashlib`, at 25 input lengths each.
- The arithmetic of both algorithms compared with `%` and `~/`: every input
  of the ML-KEM reduction, values around every multiple of q for the ML-DSA
  reduction, and every residue for the ML-DSA rounding functions of both
  values of gamma2.
- The parameter tables of FIPS 203 and FIPS 204, checked against the values
  the code derives.
- Input validation of every public method, and tampering with ciphertexts,
  signatures and keys.
- A test that scans the lattice code and the elliptic curve code for the
  division operators `%` and `~/` and fails if one appears. Another fails
  if `BigInt` appears anywhere under `lib/`.
- A test that parses `pubspec.yaml` and the sources and fails if a runtime
  dependency, a native interface or a build hook appears.
- A known-answer test that needs no vector files. It pins the SHA-384
  digest of every key, ciphertext, signature and hybrid share for fixed
  inputs, so the package is still checked on every platform when it is
  tested without the vectors. For the hybrid these digests come from this
  package and guard against change. They are not an independent answer.
- Fuzzing of every function that decodes outside data: keys, ciphertexts
  and signatures of each parameter set, P-384 points and the two shares of
  the hybrid. About 9,400 damaged inputs per run, from a generator of
  fixed seed. A function may return a value or throw its documented
  exception, and where the test can decide by itself whether an input is
  well formed, the two verdicts must agree.
- A snapshot of the public API,
  [`doc/public_api.txt`](doc/public_api.txt), with the full signature of
  every public class, method and constant. A test and a CI step fail when
  the source and the snapshot disagree, so the API cannot change by
  accident.

The suite has 558 tests on the Dart VM and 512 on each web target. Of the
46 that run on the VM only, 22 read the source tree and 24 call OpenSSL.
Line coverage of
`lib/` is 99.9% on the VM, and CI fails below 99%. The one line the VM
does not reach is the JavaScript branch of the P-384 multiplication, which
the JavaScript run executes.

```sh
dart test                          # Dart VM
dart test -p chrome                # JavaScript
dart test -p chrome -c dart2wasm   # WebAssembly
```

The vector files are about 31 MB. They live in the repository and are left
out of the published package. The tests that need them skip themselves when
the files are missing.
[`test/vectors/README.md`](test/vectors/README.md) lists where each file
comes from, the commit it was taken at and its SHA-256 digest.

## What is not covered

- **Independent review.** Nobody outside the project has reviewed the code.
- **FIPS 140-3 validation.** The package is not a validated module.
- **A TLS handshake.** ML-KEM and ML-DSA exchange keys and signatures
  with OpenSSL in the tests. The hybrid has not completed a handshake with
  a TLS stack.
- **Other hybrids and curves.** X25519MLKEM768 and SecP256r1MLKEM768 are
  not implemented, and neither are X25519, Ed25519 or P-256.
- **Constant-time execution.** Dart cannot guarantee it. The source avoids
  the known leaks. A timing measurement on one machine found no dependence
  on secrets in 21 of 22 operations, which is evidence and not proof, and
  it flagged the ML-KEM reduction in one run of three. See
  [Security notes](#security-notes).
- **ML-DSA signing time.** The rejection loop of FIPS 204 runs a different
  number of times for each signature by design, so signing time varies.
- **HashML-DSA and external mu.** Only pure ML-DSA is provided.
- **Key files.** No PEM, DER, PKCS #8 or SubjectPublicKeyInfo. Keys are the
  raw bytes of the standards, or JSON Web Keys for ML-DSA.
- **Tokens from another implementation.** The JSON Web Token layer was
  checked against the three examples of RFC 9964. No token was exchanged
  with another library or with an identity provider.
- **Erasing keys from memory.** Dart has no way to guarantee it.
- **Coverage-guided fuzzing.** The decoders are fed damaged inputs from a
  generator that knows the formats. No fuzzer searches for inputs that
  reach new code.
- **Phones, other browsers and Node.js.** The tests ran on macOS on an
  Apple M2 Max and in Chrome, and CI runs them on Linux on x64 with Chrome,
  with Dart 3.10.0 and with the current stable SDK. Nothing was run on a
  phone, in another browser or under Node.js.
- **Speed of a native library.** OpenSSL was 5 to 18 times faster on the
  test machine. The P-384 scalar multiplication is a plain Montgomery
  ladder, and a hybrid exchange needs four of them. See [Speed](#speed).

## Security notes

What can be shown today is that the output matches the standards on every
vector the package was given, and that a timing measurement on one machine
found no dependence on secrets in 21 of 22 operations and flagged one in
one run of three. Neither is a guarantee. The
[risk register](doc/SECURITY_REVIEW.md) lists the known weaknesses with
their status.

![Summary card. Checked: 720 NIST ACVP cases, 2,863 Wycheproof cases, 99.9% line coverage, 0 runtime dependencies, all six parameter sets, the same tests on the Dart VM, JavaScript and WebAssembly, agreement with OpenSSL 3.6 on every parameter set and on the hybrid, ECDH on P-384 against Wycheproof and RFC 5903, timing measured on 24 operations, decoders fuzzed with 9,400 inputs, no division on secrets. Not yet: independent review, FIPS 140-3 validation, a TLS handshake with the hybrid, two open timing findings, timing in JavaScript and WebAssembly, phones, other browsers and a second maintainer.](https://raw.githubusercontent.com/EduardoYamauchi/purepq/main/doc/images/evidence-dark.png)

### Timing

Dart offers no way to guarantee constant-time execution, because the
compiler and the garbage collector decide what really runs. The source
avoids the leaks that are known for these algorithms:

- ML-KEM and ML-DSA never divide a secret value. This is the weakness
  published as KyberSlash. A test fails if a division operator comes back.
- No array is indexed by a secret.
- ML-KEM selects between the real secret and the rejection secret with a
  mask.
- Byte strings are compared without stopping at the first difference.
- P-384 uses fixed-width limbs and no `BigInt`. The scalar multiplication
  is a Montgomery ladder over a complete addition law, so every bit of the
  private key costs the same operations.

[`tool/timing_check.dart`](tool/timing_check.dart) measures this with a
statistical test in the style of [dudect](https://eprint.iacr.org/2016/1123).
It times an operation on two classes of input that differ only in secret
data and compares them with Welch's t-test. A case is flagged at |t| of
4.5 or more.

Three runs of an ahead-of-time build with Dart 3.12 on an Apple M2 Max
gave this:

- 21 of the 22 secret-dependent cases stayed below the threshold in every
  run. The largest value among them was 2.05.
- **One case was flagged in one run.** The ML-KEM reduction modulo q, timed
  alone on all-zero against random inputs, gave -2.92, -3.86 and -4.93. The
  difference was below 0.1%. Seven other runs of that case were not
  flagged, and all ten had the same sign, so a small real difference is
  likely. Its cause is not identified. The
  [risk register](doc/SECURITY_REVIEW.md#the-flagged-case) has the
  numbers. This is open.
- The control with an early exit was far above the threshold in every run.

The machine was running other work during the measurement.

For 1.2.0 the check ran three more times on the same machine on
2026-12-11, with other programs open and a load average between 2.4 and
2.8. None of the 24 secret-dependent cases, which now include the base64url
codec of private JSON Web Keys, reached the threshold. The largest value
was 3.05, on the comparison of byte strings. The ML-KEM reduction stayed at
1.26 or below.

CI runs the same check on shared x64 runners. In the eight runs after the
change to masks listed in the changelog, the ML-KEM reduction was not
flagged. The P-384 field multiplication was flagged twice, once at a t of
38.12 with a difference of 0.5% and once at 6.58 with 0.003%. Fifteen
repeated measurements of each case on two processor models were not
flagged. No cause is identified, and both findings are open. The
[risk register](doc/SECURITY_REVIEW.md#measurements-on-ci-runners) has
the numbers.

![Dot plot of the t statistic of the timing check in eight CI runs. The secret-dependent cases stay below the threshold of 4.5, except the P-384 field multiplication, which is above it in two runs, at 6.58 and 38.12. The four cases on public data reach 286. The control with an early exit is between 1,200 and 20,000.](https://raw.githubusercontent.com/EduardoYamauchi/purepq/main/doc/images/timing-dark.png)

The chart shows the eight CI runs. The table below is the measurement on
the M2.

| Operation | Classes | Result |
| --- | --- | --- |
| Decapsulation, each ML-KEM set | valid against tampered ciphertext | no difference found |
| Decryption with the secret key, each ML-KEM set | one fixed key against random keys | no difference found |
| Encryption of a secret message, each ML-KEM set | one fixed message and randomness against random ones | no difference found |
| ML-KEM reduction | zero against random | flagged in one run of three, open |
| ML-KEM NTT | small against uniform coefficients | no difference found |
| ML-DSA reduction and NTT | zero or small against random | no difference found |
| ML-DSA rounding, each ML-DSA set | zero against random residues | no difference found |
| P-384 field arithmetic | zero against random elements | no difference found on the M2. The multiplication was flagged in two of eight CI runs, open |
| P-384 ECDH shared secret | one fixed key against random keys, and the key 1 against random keys | no difference found |
| P-384 private key range check | first byte against last byte different from n | no difference found |
| Comparison of byte strings | first byte wrong against last byte wrong | no difference found |
| Control: comparison with early exit | same classes | flagged, as it must be |

The limits of this evidence:

- The table is one processor, one operating system and one compiler. The
  CI runs are shared machines, which are noisy. Nothing was measured
  under the JIT, in a browser or on a phone.
- Passing does not prove constant time. It says this number of samples
  could not tell the classes apart.
- ML-DSA signing as a whole, key generation and the hash functions have no
  case.
- For P-384 only native code was measured. In JavaScript the
  multiplication uses double precision where native code uses a shift.

If an attacker can measure how long your private key operations take, treat
this package as best effort.

### Memory and randomness

Dart cannot reliably erase memory. Keys may stay in the heap until the
garbage collector reuses the space.

Keys, encapsulation randomness and signing randomness come from
`Random.secure()`. The package is only as good as the random number
generator of the platform.

### Supply chain

The package has no runtime dependencies, and its only development
dependencies are `test` and `lints`.
[`test/supply_chain_test.dart`](test/supply_chain_test.dart) fails if
`pubspec.yaml` gains a runtime dependency, if a source file under `lib/`
imports anything other than `dart:math`, `dart:typed_data` and the package
itself, or if a build hook, native source or binary appears. One file is
allowed one more import: `lib/src/jose.dart` uses `dart:convert` for JSON
and UTF-8. The GitHub
Actions used by CI are pinned to commit hashes. The
[OpenSSF Scorecard](https://securityscorecards.dev/viewer/?uri=github.com/EduardoYamauchi/purepq)
checks run on the repository every week and on every push.

## Speed

Measured on an Apple M2 Max with macOS 27.2.1 and Dart 3.12.0, compiled
ahead of time, on 2026-12-11 for 1.2.0. Each operation is timed call by
call for about one second. Lower is better. Other programs were open
during the measurement. The arithmetic is the same as in 1.1.2, whose
numbers, measured on a quieter machine on 2026-12-04, were 4% to 13%
lower.

![Dot plot of time per operation on a log scale for every parameter set of ML-KEM and ML-DSA and for the three steps of the hybrid. The same numbers are in the tables below.](https://raw.githubusercontent.com/EduardoYamauchi/purepq/main/doc/images/speed-dark.png)

| Operation | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
| --- | --- | --- | --- |
| Key generation | 0.21 ms | 0.34 ms | 0.53 ms |
| Encapsulate | 0.21 ms | 0.35 ms | 0.55 ms |
| Decapsulate | 0.27 ms | 0.43 ms | 0.65 ms |

| Operation | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- |
| Key generation | 0.79 ms | 1.43 ms | 2.38 ms |
| Sign, median | 1.68 ms | 2.80 ms | 3.95 ms |
| Sign, 5th to 95th percentile | 1.01 to 5.01 ms | 1.62 to 7.48 ms | 2.71 to 7.81 ms |
| Verify | 0.85 ms | 1.41 ms | 2.39 ms |

| SecP384r1MLKEM1024 | Median |
| --- | --- |
| Client key share | 5.74 ms |
| Server response | 11.1 ms |
| Client finish | 5.87 ms |

The values are medians. Outside signing, the 5th and the 95th percentile
are within 10% of the median. ML-DSA signing has a wide spread because the
algorithm retries until a candidate signature is safe to publish.

The hybrid is slower than ML-KEM-1024 alone, which takes 0.5 to 0.7 ms
per step. The client runs one P-384 scalar multiplication in each of its
two steps and the server runs two.

A native library is much faster. OpenSSL 3.6.5 on the same machine,
measured with `openssl speed` for one second per operation:

| Operation | OpenSSL 3.6.5 | This package | Ratio |
| --- | --- | --- | --- |
| ML-KEM-512 key generation, encapsulate, decapsulate | 0.019, 0.014, 0.023 ms | 0.21, 0.21, 0.27 ms | 11 to 15 |
| ML-KEM-768 | 0.033, 0.021, 0.032 ms | 0.34, 0.35, 0.43 ms | 10 to 17 |
| ML-KEM-1024 | 0.047, 0.028, 0.043 ms | 0.53, 0.55, 0.65 ms | 11 to 20 |
| ML-DSA-44 key generation, sign, verify | 0.061, 0.33, 0.065 ms | 0.79, 1.68, 0.85 ms | 5 to 13 |
| ML-DSA-65 | 0.11, 0.53, 0.10 ms | 1.43, 2.80, 1.41 ms | 5 to 14 |
| ML-DSA-87 | 0.15, 0.64, 0.16 ms | 2.38, 3.95, 2.39 ms | 6 to 16 |

OpenSSL reports a mean and this package a median, so the ratios are
approximate.

Run it yourself:

```sh
dart compile exe tool/benchmark.dart -o /tmp/purepq_benchmark
/tmp/purepq_benchmark          # add --json for machine-readable output
```

## Design notes

- The code follows the FIPS documents and names the algorithm number each
  function implements.
- Arithmetic stays below 53 bits and uses 32-bit shifts, so it gives the
  same results where integers are doubles.
- ML-KEM reduces with an integer Barrett reduction. ML-DSA multiplies by
  the reciprocal of q in double precision and corrects the result with
  integer arithmetic. The ML-DSA rounding functions use the shift and
  multiply form of the Dilithium reference implementation.
- P-384 field elements are 16 limbs of 24 bits in Montgomery form. Points
  are projective, and one addition law covers every pair of points.
  Private keys are drawn by testing candidates, and public keys get the
  three checks RFC 9846 lists in section 4.3.8.2.
- SHA-3 and SHAKE are internal. They exist because the two algorithms are
  built on them.

## References

- [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203), Module-Lattice-Based
  Key-Encapsulation Mechanism Standard
- [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204), Module-Lattice-Based
  Digital Signature Standard
- [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202), SHA-3 Standard
- [RFC 9964](https://www.rfc-editor.org/info/rfc9964), ML-DSA for JOSE
  and COSE
- [RFC 7515](https://www.rfc-editor.org/info/rfc7515),
  [RFC 7519](https://www.rfc-editor.org/info/rfc7519) and
  [RFC 7638](https://www.rfc-editor.org/info/rfc7638): JSON Web Signature,
  JSON Web Token and JSON Web Key Thumbprint
- [RFC 10024](https://www.rfc-editor.org/info/rfc10024), Post-Quantum
  Traditional Hybrid Key Agreement Mechanisms for TLS 1.3
- [RFC 9846](https://www.rfc-editor.org/info/rfc9846), TLS 1.3,
  sections 4.3.8.2 and 7.4.2 for ECDHE
- [NIST SP 800-56A revision 3](https://doi.org/10.6028/NIST.SP.800-56Ar3),
  sections 5.6.1.2.2 and 5.7.1.2
- [NIST SP 800-186](https://doi.org/10.6028/NIST.SP.800-186), section
  3.2.1.4 for the parameters of P-384
- [RFC 5903](https://www.rfc-editor.org/rfc/rfc5903.txt), section 8.2 for
  a P-384 test vector
- [Complete addition formulas for prime order elliptic curves](https://eprint.iacr.org/2015/1060),
  Renes, Costello and Batina, 2015
- [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server), source of
  the ACVP vectors
- [Project Wycheproof](https://github.com/C2SP/wycheproof)
- [dudect](https://eprint.iacr.org/2016/1123), Reparaz, Balasch and
  Verbauwhede, 2016

## API stability

The package follows semantic versioning. Since 1.0.0 a breaking change
needs a new major version, and the changelog says so when it happens.

[`doc/public_api.txt`](doc/public_api.txt) lists every public class,
method and constant with its signature. CI compares it with the source on
every commit, so the API cannot change without an edit of that file
showing up in review.

These decisions hold from 1.0.0 on:

- Keys, ciphertexts and signatures are `Uint8List` values in the encodings
  of FIPS 203 and FIPS 204. That is what the standards define, what the
  test vectors use and what protocols put on the wire.
- A parameter set is a value, such as `MlKem.mlKem768` or `MlDsa.mlDsa65`,
  and the operations are its methods. A new parameter set would be a new
  constant.
- A key pair keeps its seed when it was made from one.
- Signing is hedged unless the caller asks for `deterministic: true`.
- There are no key files. A format is an addition at the edge and does
  not change these classes. `MlDsaJwk` is such an addition.
- `PurePqException` is `sealed`, so callers can switch over every
  exception. A new exception type would be a breaking change.

`SecP384r1MlKem1024` and the two classes it returns are outside this
promise while they are marked experimental.

No independent review has looked at the package yet. If one asks for a
change that breaks the API, that change will come as a new major version.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems as
described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
