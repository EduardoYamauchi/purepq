# Changelog

## 1.3.0

New, all additions to the public API:

- Key files of RFC 9935 (ML-KEM) and RFC 9881 (ML-DSA). `MlKem` and `MlDsa`
  write and read public keys as SubjectPublicKeyInfo and private keys as
  PKCS #8, in DER and in PEM: `publicKeyToDer`, `publicKeyToPem`,
  `publicKeyFromDer`, `publicKeyFromPem`, `privateKeyToDer`,
  `privateKeyToPem`, `privateKeyFromDer` and `privateKeyFromPem`. A private
  key is written as its seed when the pair has one and read in all three
  forms of the RFCs. `parameterSetOfDer` and `parameterSetOfPem` tell which
  parameter set a file holds. The files match those of OpenSSL 3.6.5 byte
  for byte for every parameter set.
- HashML-DSA (FIPS 204, algorithms 4 and 5): `MlDsa.signPreHashed`,
  `MlDsa.verifyPreHashed` and the enum `MlDsaPreHash` with the twelve hash
  functions of the NIST validation program.
- External mu: `MlDsa.computeMu`, `MlDsa.signMu`, `MlDsa.verifyMu` and
  `MlDsa.muLength`.

Tests:

- The NIST ACVP HashML-DSA groups, 135 cases, from the same commit as the
  other vectors. The external mu cases now also run through the public API.
- Key files against OpenSSL: 30 file digests on every platform and 12 live
  exchanges on the VM. The fuzzer feeds damaged key files in DER and PEM.
- The timing check has two more cases: the Base64 of a PEM file, encoding
  and decoding a seed.

Security:

- Risk R-15 covers the key file reader. The reader and its Base64 come
  from the package `cnsa` 1.4.0.
- Six runs of the timing check on the Apple M2 Max. The ML-KEM reduction,
  an open finding, was flagged in two. The P-384 shared secret with the
  private key 1 was faster in every run since 1.2.0 and crossed the
  threshold once. It is a new open finding, in code this version does not
  change. See the risk register.

Documentation:

- One benchmark run of 1.3.0 matched the 1.2.0 numbers within 2%, except
  signing, whose time varies by design and was no slower, so the speed
  tables are those of 1.2.0.

## 1.2.0

No change to the public API.

Compatibility:

- The minimum Dart SDK is now 3.10.0, and CI tests 3.10.0 next to the
  current stable SDK. Projects on Dart 3.9 keep resolving to 1.1.2.

Documentation:

- Speed, the comparison with OpenSSL and the charts are measured again for
  1.2.0, with three more runs of the timing check, none of them flagged.

## 1.1.2

No change to the public API.

Security:

- The JSON Web Token layer reads and writes base64url with its own codec
  instead of the one of `dart:convert`, which maps characters through a
  table. That matters for the seed of a private JSON Web Key. The codec
  computes the mapping with arithmetic and accepts exactly what the old
  one accepted: a test compares the two on every length up to 100 bytes,
  on every character and on 3000 damaged texts. Risk R-14 is updated.
- The timing check has two more cases: encoding and decoding the seed of a
  private JSON Web Key, all-zero against random seeds.

Documentation:

- The register has eight more CI runs of the two open timing findings and
  a run of each on the Apple M2 Max with nothing else running. Neither
  finding repeated within a job, and both stay open. The P-384 private
  key range check was flagged once on an AMD EPYC 7763, for the first
  time, and is recorded next to them.

Tooling:

- The timing check writes a table of its results and the processor model
  to the summary of the CI run, with flagged cases in bold, so they show on
  the page of the run and not only in the log.
- `./timing_check --diagnose`, which repeats the cases with an open
  finding, writes its table to the summary as well.

## 1.1.1

Documentation only. The code is that of 1.1.0.

- After Quick start, the README has a section that says what the
  package offers, in a table, and a short section on the related
  packages, `cnsa`, `purepq` and `http_pq`, and why none of them takes
  third-party code.

## 1.1.0

Adds JSON Web Tokens signed with ML-DSA. The API of 1.0.0 is unchanged.

- `MlDsaJwt`, `MlDsaJws` and `MlDsaJwk`: JSON Web Tokens, JSON Web
  Signatures and JSON Web Keys with ML-DSA, as RFC 9964 defines them. They
  are checked against the three JOSE examples of that RFC. No token was
  exchanged with another implementation.
- `lib/src/jose.dart` imports `dart:convert` for JSON and base64url. Every
  other file under `lib/` still imports only `dart:math` and
  `dart:typed_data`, and the test that guards this names the one exception.
- SHA-256 was added for the key thumbprint. It is internal.
- No existing class changed.
- The risk register in `doc/SECURITY_REVIEW.md` gains R-14 for the new
  layer. Every other risk keeps the status it had in 1.0.0.

## 1.0.0

First stable release. The code is that of 0.1.0-dev.2. Nothing was added
or removed.

- From this version the public API listed in `doc/public_api.txt` follows
  semantic versioning: a breaking change needs a new major version.
- `SecP384r1MlKem1024` and the two classes it returns stay experimental
  and outside that promise. They were checked against OpenSSL, but no TLS
  handshake was run with them and one timing finding concerns P-384.
- The version number is a promise about the API. The risk register in
  `doc/SECURITY_REVIEW.md` is unchanged, and every risk in it keeps the
  status it had in 0.1.0-dev.2.

## 0.1.0-dev.2

Second development release. The public API of 0.1.0-dev.1 is unchanged,
and the API may still change before 0.1.0.

- The README has an API stability section that says what 1.0.0 will
  promise. The hybrid stays outside that promise while it is experimental.
- CI logs the version of OpenSSL that the interoperability tests run
  against.
- Known answers for the hybrid SecP384r1MLKEM1024 from OpenSSL 3.6.5: six
  recorded exchanges, three with OpenSSL as the server and three with
  OpenSSL as the client, in which OpenSSL computed the shared secret. The
  tests derive the same secret on the Dart VM, in JavaScript and in
  WebAssembly. `tool/generate_hybrid_vectors.py` records the exchanges.
- Tests that exchange keys, ciphertexts and signatures with OpenSSL for
  every parameter set of ML-KEM and ML-DSA, in
  `test/interop/openssl_interop_test.dart`. Both sides also derive the
  same key pair from a seed and produce the same deterministic signature.
  All 24 pass with OpenSSL 3.6.5. They skip themselves without OpenSSL
  3.5 or later.
- `tool/benchmark.dart` times every public operation at every parameter
  set. The README has a Speed section with the numbers of an Apple M2 Max
  and the same operations in OpenSSL 3.6.5 for scale.
- The README shows four charts: sizes, speed, the timing check of eight CI
  runs and a summary of what is checked and what is not.
  `tool/build_charts.py` draws them, and the published package leaves the
  images out.
- The OpenSSF Scorecard checks run on the repository every week and on
  every push to `main`, and the README shows the result.
- The informational timing job of CI logs the processor of the runner and
  reports a flagged case as a warning on the run. Before, a flagged case
  showed the job as failed while the run stayed green.
- Fuzzing of every function that decodes outside data, in
  `test/fuzz/decoder_fuzz_test.dart`: about 9,400 damaged inputs per run
  on the Dart VM, JavaScript and WebAssembly. A run of 469,500 inputs
  found no defect.
- `doc/public_api.txt` lists the public API with full signatures.
  `tool/api_snapshot.dart` writes it, and a test and a CI step fail when
  the source and the snapshot disagree. The API of a development release
  may still change. The snapshot makes each change a visible edit.

Security:

- A bit that depends on a secret is no longer multiplied by the value it
  selects. It becomes a mask through a negation, or a shift and a
  subtraction. This covers the choice of the shared secret in ML-KEM
  decapsulation, the expansion of the message bits in ML-KEM encryption,
  the conditional subtraction of q in ML-KEM and ML-DSA, the centered
  representative, the absolute value and the high bits in ML-DSA, and the
  conditional operations on P-384 field elements. This is a precaution
  that follows risk R-15 of the cnsa package. No measurement of purepq
  showed a difference at these places. Results are unchanged.
- `tool/timing_check.dart --diagnose` measures the two cases that a run
  has flagged five times each, next to a null case and other variations,
  and the timing job of CI runs it. The risk register has the results of
  nine CI runs: the ML-KEM reduction was not flagged there, and the P-384
  field multiplication was flagged in two of eight runs, at 0.5% and at
  0.003%. None of 105 repeated measurements was flagged. No cause is
  identified. Both findings are open.

## 0.1.0-dev.1

First development release. The API may change before 0.1.0.

- ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203): key generation, key
  pairs from a seed or from a decapsulation key, encapsulation and
  decapsulation with implicit rejection, with the input checks of
  section 7.
- ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204): key generation, key pairs
  from a seed or from a private key, hedged and deterministic signing with
  a context of up to 255 bytes, and verification that reports malformed
  input as `false`.
- Experimental: `SecP384r1MlKem1024`, the hybrid key agreement
  SecP384r1MLKEM1024 of RFC 10024, which combines ECDH on P-384 with
  ML-KEM-1024. Its API may change or be removed in any release.
- Tests against the NIST ACVP and Project Wycheproof vectors for every
  parameter set, and against the Wycheproof ECDH vectors for P-384, on the
  Dart VM, JavaScript and WebAssembly.
- A statistical timing check, `tool/timing_check.dart`, and a risk register,
  `doc/SECURITY_REVIEW.md`.
