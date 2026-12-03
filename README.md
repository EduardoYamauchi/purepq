# purepq

Post-quantum cryptography in pure Dart: ML-KEM (FIPS 203) and ML-DSA
(FIPS 204) in every parameter set, with no dependencies.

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
  Project Wycheproof cases pass.

This package has not been reviewed by an independent party and is not
FIPS 140-3 validated. Read [What is not covered](#what-is-not-covered) and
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
| `InvalidKeyException` | A key has the wrong length or fails a check of the standard |
| `InvalidCiphertextException` | An ML-KEM ciphertext has the wrong length |
| `ArgumentError` | A seed has the wrong length, or a signing context is longer than 255 bytes |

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
- A test that scans the lattice code for the division operators `%` and
  `~/` and fails if one appears.
- A test that parses `pubspec.yaml` and the sources and fails if a runtime
  dependency, a native interface or a build hook appears.
- A known-answer test that needs no vector files. It pins the SHA-384
  digest of every key, ciphertext and signature for fixed inputs, so the
  package is still checked on every platform when it is tested without the
  vectors.

The suite has 340 tests on the Dart VM and 330 on each web target. The ten
that run on the VM only read the source tree. Line coverage of `lib/` is
100%, and CI fails below 99%.

```sh
dart test                          # Dart VM
dart test -p chrome                # JavaScript
dart test -p chrome -c dart2wasm   # WebAssembly
```

The vector files are about 29 MB. They live in the repository and are left
out of the published package. The tests that need them skip themselves when
the files are missing.
[`test/vectors/README.md`](test/vectors/README.md) lists where each file
comes from, the commit it was taken at and its SHA-256 digest.

## What is not covered

- **Independent review.** Nobody outside the project has reviewed the code.
- **FIPS 140-3 validation.** The package is not a validated module.
- **Interoperability with another implementation.** The tests compare the
  package with published vectors. They do not exchange keys or signatures
  with another library.
- **Constant-time execution.** Dart cannot guarantee it. The source avoids
  the known leaks and a timing measurement on one machine found no
  dependence on secrets, which is evidence and not proof. See
  [Security notes](#security-notes).
- **ML-DSA signing time.** The rejection loop of FIPS 204 runs a different
  number of times for each signature by design, so signing time varies.
- **HashML-DSA and external mu.** Only pure ML-DSA is provided.
- **Key files.** No PEM, DER, PKCS #8 or SubjectPublicKeyInfo. Keys are the
  raw bytes of the standards.
- **Erasing keys from memory.** Dart has no way to guarantee it.
- **Fuzzing.** The decoders are tested with vectors and hand-written
  malformed inputs. There is no fuzzer.
- **Phones and Node.js.** The tests ran on macOS on an Apple M2 Max and in
  Chrome. Nothing was run on a phone, on another processor or under
  Node.js.
- **The oldest supported SDK.** The package declares Dart 3.9 as its minimum
  and CI is set up to test it. Locally the tests ran with Dart 3.12 only.
- **Speed.** There are no benchmark numbers yet. A pure Dart implementation
  is slower than a native library.

## Security notes

What can be shown today is that the output matches the standards on every
vector the package was given, and that a timing measurement on one machine
found no dependence on secrets. Neither is a guarantee. The
[risk register](doc/SECURITY_REVIEW.md) lists the known weaknesses with
their status.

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

[`tool/timing_check.dart`](tool/timing_check.dart) measures this with a
statistical test in the style of [dudect](https://eprint.iacr.org/2016/1123).
It times an operation on two classes of input that differ only in secret
data and compares them with Welch's t-test. In three runs of an
ahead-of-time build with Dart 3.12 on an Apple M2 Max, the 17
secret-dependent cases stayed below the threshold of |t| = 4.5 and the
control with an early exit was above 2000. The largest value was 3.29. The
machine was running other test suites during the measurement.

| Operation | Classes | Result |
| --- | --- | --- |
| Decapsulation, each ML-KEM set | valid against tampered ciphertext | no difference found |
| Decryption with the secret key, each ML-KEM set | one fixed key against random keys | no difference found |
| Encryption of a secret message, each ML-KEM set | one fixed message and randomness against random ones | no difference found |
| ML-KEM reduction and NTT | zero or small against random | no difference found |
| ML-DSA reduction and NTT | zero or small against random | no difference found |
| ML-DSA rounding, each ML-DSA set | zero against random residues | no difference found |
| Comparison of byte strings | first byte wrong against last byte wrong | no difference found |
| Control: comparison with early exit | same classes | flagged, as it must be |

The limits of this evidence:

- It is one processor, one operating system and one compiler. Nothing was
  measured under the JIT, in a browser or on a phone.
- Passing does not prove constant time. It says this number of samples
  could not tell the classes apart.
- ML-DSA signing as a whole, key generation and the hash functions have no
  case.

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
itself, or if a build hook, native source or binary appears. The GitHub
Actions used by CI are pinned to commit hashes.

## Design notes

- The code follows the FIPS documents and names the algorithm number each
  function implements.
- Arithmetic stays below 53 bits and uses 32-bit shifts, so it gives the
  same results where integers are doubles.
- ML-KEM reduces with an integer Barrett reduction. ML-DSA multiplies by
  the reciprocal of q in double precision and corrects the result with
  integer arithmetic. The ML-DSA rounding functions use the shift and
  multiply form of the Dilithium reference implementation.
- SHA-3 and SHAKE are internal. They exist because the two algorithms are
  built on them.

## References

- [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203), Module-Lattice-Based
  Key-Encapsulation Mechanism Standard
- [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204), Module-Lattice-Based
  Digital Signature Standard
- [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202), SHA-3 Standard
- [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server), source of
  the ACVP vectors
- [Project Wycheproof](https://github.com/C2SP/wycheproof)
- [dudect](https://eprint.iacr.org/2016/1123), Reparaz, Balasch and
  Verbauwhede, 2016

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems as
described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
