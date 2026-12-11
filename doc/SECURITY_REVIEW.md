# Security self-assessment and risk register

This document is written and maintained by the project. It is **not** an
independent audit. Its purpose is to say plainly what was checked, what is
known to be weak and what is open, so that a reviewer can start from the
real picture.

Last updated: 2026-12-11, for version 1.3.0.

Version 1.0.0 promises a stable API and nothing else. It was released
with every risk below in the state the table shows.

Version 1.1.0 adds the JSON Web Token layer, which R-14 covers. No other
risk changed. Version 1.1.1 changes the documentation only.

## What was checked

| Area | Check | Result |
| --- | --- | --- |
| ML-KEM correctness | 80 NIST ACVP cases and 570, 575 and 580 Wycheproof cases for ML-KEM-512, ML-KEM-768 and ML-KEM-1024: key generation, encapsulation, decapsulation, key checks, malformed inputs | All pass |
| ML-DSA correctness | 160 NIST ACVP cases and 339, 393 and 406 Wycheproof cases for ML-DSA-44, ML-DSA-65 and ML-DSA-87: key generation, hedged and deterministic signing, verification, malformed inputs. 45 more NIST ACVP cases for HashML-DSA in each parameter set, over twelve hash functions. The cases of the external mu interface through `signMu` and `verifyMu` | All pass |
| ECDH on P-384 correctness | Wycheproof: 790 cases with the key as an encoded point, and the 790 of 1047 SubjectPublicKeyInfo cases whose key is a plain uncompressed point. The RFC 5903 test vector. Field arithmetic and group law compared with textbook arithmetic on `BigInt`, including equal points, opposite points and the point at infinity | All pass. 257 SubjectPublicKeyInfo cases with other encodings are not run |
| Hybrid SecP384r1MLKEM1024 | Six exchanges with OpenSSL 3.6.5, three in each role, in which OpenSSL computed the shared secret. Sizes and order of the parts against RFC 10024 sections 4.1 to 4.3, each part against the ECDH and ML-KEM code, validation of both shares | All pass. See R-12 |
| Exchange with OpenSSL | 36 tests against the `openssl` command line tool, run with OpenSSL 3.6.5: the key pair from a seed, encapsulation and decapsulation in both directions, the secret of a damaged ciphertext, signatures in both directions with and without a context, deterministic signatures byte for byte, and key files in PEM in both directions, for every parameter set of ML-KEM and ML-DSA | All pass. The tests skip themselves without OpenSSL 3.5 or later |
| Key files | For a fixed seed of each parameter set, the SHA-256 of the five files OpenSSL 3.6.5 wrote: the public key, the private key with the seed, with the expanded key and with both, and the private key in PEM. Round trips in the three forms, and rejection of a wrong algorithm, a wrong parameter set, parameters in the identifier, unused bits, trailing data, a wrong version, wrong lengths, a seed and an expanded key that disagree, and PEM text with another label | All 30 digests match. All rejected. See R-15 |
| SHA-3, SHAKE, SHA-384 and SHA-512 correctness | 25 input lengths each against Python's `hashlib`, and the vectors above, which exercise SHA-3 and SHAKE throughout. SHA-224, SHA-512/224, SHA-512/256, SHA3-224 and SHA3-384, added for HashML-DSA, against the examples of FIPS 180-4 and FIPS 202 and the HashML-DSA vectors | All pass |
| Platform equivalence | The same tests and vectors on the Dart VM, JavaScript and WebAssembly | All pass |
| Input validation | Wrong lengths, unreduced ML-KEM coefficients, corrupted decapsulation keys, out-of-range ML-DSA secrets, non-canonical hint encodings, inconsistent private keys | Rejected |
| Tampering | Sampled changes to ML-DSA signatures and ML-KEM ciphertexts | Rejected or implicitly rejected |
| Fuzzing | About 12,500 damaged inputs per run on the Dart VM, JavaScript and WebAssembly: keys, ciphertexts and signatures of every parameter set, P-384 points, both shares of the hybrid, and key files in DER and PEM. One run of 469,500 on the VM before the key files existed | No defect found. See [Fuzzing](#fuzzing) |
| Division-free arithmetic | Compared with `%` and `~/` on every input of the ML-KEM reduction, around every multiple of q for the ML-DSA reduction, and on every residue for the ML-DSA rounding functions with both values of gamma2. A test scans the lattice code and the elliptic curve code for both operators, and another scans `lib/` for `BigInt` | All pass |
| Timing | A statistical test in the style of dudect on 22 secret-dependent operations, three runs, ahead-of-time build, Apple M2 Max | 21 not flagged in any run. The ML-KEM reduction was flagged in one run of three. See [Timing measurement](#timing-measurement) After the change to masks, nine runs on shared x64 runners of CI: the ML-KEM reduction was not flagged, and the P-384 field multiplication was flagged in two. See [Measurements on CI runners](#measurements-on-ci-runners) |
| Supply chain | A test parses `pubspec.yaml` and the sources and fails on a runtime dependency, a native interface, a build hook or generated code | Passes |
| Line coverage | `lib/` on the Dart VM | 99.9%, CI fails below 99%. The one line not reached is the JavaScript branch of the P-384 multiplication, which the JavaScript test run executes |

## Fuzzing

[`test/fuzz/decoder_fuzz_test.dart`](../test/fuzz/decoder_fuzz_test.dart)
damages valid inputs with a random generator of fixed seed and feeds them
to every function that decodes outside data. A function may return a
value or throw the exception its documentation names. Anything else fails
the test: a `RangeError`, a `TypeError`, a hang or an acceptance the test
can show to be wrong.

| Input | Function | What an accepted input must satisfy |
| --- | --- | --- |
| ML-KEM decapsulation key, each parameter set | `keyPairFromDecapsulationKey` | Only the implicit rejection value differs from the real key |
| ML-KEM encapsulation key | `encapsulate` | Right length and every coefficient below q, decided by code in the test |
| ML-KEM decapsulation key | `decapsulate` | Right length, and the embedded encapsulation key and its hash unchanged |
| ML-KEM ciphertext | `decapsulate` | Right length. The secret differs from the real one |
| ML-DSA signature, each parameter set | `verify` | Nothing is accepted. One test damages the bytes, another writes hint sections that look well formed |
| ML-DSA public key | `verify` | Nothing is accepted |
| ML-DSA private key | `keyPairFromPrivateKey` | Only the signing seed differs from the real key |
| ML-DSA private key | `sign` | Right length and every secret coefficient in range, decided by code in the test |
| P-384 public key | the validity check and the shared secret | The point is on the curve, decided with `BigInt` arithmetic in the test |
| Client and server share of the hybrid | `respond`, `finish` | Right length, a point on the curve, and for the client share a reduced encapsulation key |
| Public key file, ML-KEM-512 and ML-DSA-44 | `publicKeyFromDer` | The header unchanged, the right length and, for ML-KEM, a reduced key, decided by code in the test |
| Private key file with the seed, with the expanded key | `privateKeyFromDer` | Written back by `privateKeyToDer`, it gives the same bytes, so only the DER encoding of a key passes |
| Private key in PEM, and a file of either kind | `privateKeyFromPem`, `parameterSetOfPem`, `parameterSetOfDer` | A value or the documented exception |

The default run feeds about 12,500 inputs and takes a few seconds on the
Dart VM. It runs in CI on the VM, in JavaScript and in WebAssembly. A run with
`-Dpurepq.fuzzScale=50` fed 469,500 inputs on the Dart VM on 2026-12-04 and
found no defect. That run came before the key file readers of 1.3.0.

What this does not show:

- The inputs come from a generator that knows the formats. It is not a
  coverage-guided fuzzer and does not search for inputs that reach new
  code.
- No defect was planted to measure how many the fuzzer finds. The cnsa
  package did that for the same method.
- The long run was on the Dart VM only.

## Risk register

Severity describes the impact if the risk is exploited in a deployment where
it applies.

| ID | Risk | Severity | Status |
| --- | --- | --- | --- |
| R-01 | Division by q on secret values | High | Avoided in the source, tested. One timing finding open |
| R-02 | No constant-time guarantee from the Dart runtime | Medium | Accepted, measured on one machine and on CI runners, three findings open |
| R-03 | A parameter set takes a wrong constant | High | Mitigated by tests |
| R-04 | Key material cannot be erased from memory | Medium | Accepted, documented |
| R-05 | No independent review | High | Open |
| R-06 | Weak platform random number generator | High | Accepted, documented |
| R-07 | Fault injection during signing | Low | Mitigated |
| R-08 | Compromise of the release pipeline | High | Mitigated for releases after 0.1.0-dev.1 |
| R-09 | Single maintainer | Medium | Open |
| R-10 | No comparison with another implementation | Medium | Mitigated by tests against OpenSSL |
| R-11 | Tested on one machine and one browser | Low | Open |
| R-12 | The hybrid has no published known answer and is not a protocol | Medium | Known answers from OpenSSL. No TLS handshake. API marked experimental |
| R-13 | Elliptic curve arithmetic written for this package | High | Mitigated by tests, not reviewed, two timing findings open |
| R-14 | The JSON Web Token layer has met no other implementation | Medium | Checked against the RFC 9964 examples only |
| R-15 | The key file reader parses outside data | Medium | Mitigated by tests, fuzzing and files of OpenSSL, not reviewed |

### R-01 Division by q on secret values

On many processors the division instruction takes a time that depends on
its inputs. An implementation that reduces modulo q with `%` or `~/` on
secret operands can leak them. This is the class of weakness published as
KyberSlash for the reference implementation of Kyber.

The code under `lib/src/mlkem` and `lib/src/mldsa` contains neither
operator.

- ML-KEM reduces with an integer Barrett reduction, in
  `lib/src/mlkem/field.dart`. Message compression takes its quotient the
  same way.
- A product of two ML-DSA residues needs 46 bits, more than shifts handle
  on the web. `lib/src/mldsa/field.dart` multiplies by the reciprocal of q
  in double precision and corrects the result with integer arithmetic.
- The ML-DSA rounding functions use the shift and multiply form of the
  Dilithium reference implementation, with one pair of constants for each
  value of gamma2.
- The check that rejects a signature candidate compares the absolute value
  of a secret coefficient with the bound, so it does not reveal the sign.

Evidence: `test/ml_kem_arithmetic_test.dart` and
`test/ml_dsa_arithmetic_test.dart` compare the arithmetic with `%` and
`~/`, on the whole domain where that is feasible.
`test/no_division_test.dart` fails if either operator appears.

What this does not show: the property is at the source level. The timing
check measures the reductions on one processor, including the double
precision multiplication in ML-DSA. The ML-KEM reduction was flagged in
one of three runs, with a difference below 0.1% whose cause is not
identified. See [The flagged case](#the-flagged-case). Other processors
have not been measured, so R-02 still applies.

### R-02 No constant-time guarantee from the Dart runtime

The compiler, the garbage collector and the JavaScript engines on the web
can introduce timing differences that the source code does not show. The
package compares byte strings and selects the ML-KEM rejection secret
without branching on secrets. That is best effort.

The timing is measured. See the next section for the results and their
limits. For 21 of the 22 secret-dependent cases the measurement lowers
this risk for the one configuration that was measured. It does not remove
it. One case was flagged in one run and is open. A second case, the
P-384 field multiplication, was flagged in two runs of CI after that
table was made. It is open too. See
[Measurements on CI runners](#measurements-on-ci-runners). A third, the
P-384 shared secret with the private key 1, gave a negative t in every
run on the Apple M2 Max since 1.2.0 and is open as well. See
[Six runs for 1.3.0](#six-runs-for-130-2026-12-11).

After 0.1.0-dev.1 the code stopped multiplying a bit that depends on a
secret by the value the bit selects. The bit becomes a mask of all ones or
all zeros through a negation, or a shift and a subtraction. This applies to
the choice of the shared secret in ML-KEM decapsulation, the expansion of
the message bits in ML-KEM encryption, the conditional subtraction of q in
ML-KEM and ML-DSA, the centered representative and the absolute value in
ML-DSA, the merged top bucket of the ML-DSA high bits, and the conditional
subtraction, addition and swap of P-384 field elements.

This is a precaution. In the sibling package cnsa, a Base64 decoder that
multiplied such a bit took a time that depended on the key on some x64
processors
([risk R-15 of its register](https://github.com/EduardoYamauchi/cnsa/blob/main/doc/SECURITY_REVIEW.md)).
The multiplications were not established as the cause there, and no
measurement of this package showed a difference at the places listed
above. The results of the functions are unchanged. The arithmetic tests
and the known answers check that on the Dart VM, in JavaScript and in
WebAssembly. The timing table below was measured before this change.

### Timing measurement

`tool/timing_check.dart` follows the method of dudect (Reparaz, Balasch and
Verbauwhede, 2016). Each case times one operation on two classes of input
that differ only in secret data. The classes are interleaved at random, the
slowest 5% of the measurements are dropped, and Welch's t-test compares the
means. A case is flagged at |t| of 4.5 or more.

Results of three consecutive runs on 2026-12-04, ahead-of-time build, Dart
3.12.0, Apple M2 Max, macOS 27.2.1. The column shows the largest |t| of the
three runs.

The machine was busy during the measurement. Other test suites and a
package analysis were running on it. The load average was about 4 at the
start of each run and had been above 10 a few minutes before. A busy
machine adds noise, which can hide a small difference and can also
produce a spurious one. Repeat the measurement on a quiet machine before
relying on these numbers.

| Case | Classes | Largest \|t\| | Verdict |
| --- | --- | --- | --- |
| ML-KEM-512 decapsulate | valid ciphertext against tampered ciphertext | 0.69 | No difference found |
| ML-KEM-512 decryption with the secret key | one fixed key against random keys | 0.79 | No difference found |
| ML-KEM-512 encryption of a secret message | one fixed message and randomness against random ones | 0.53 | No difference found |
| ML-KEM-512 encapsulate | one fixed public key against random public keys | 7.08 | Public data, for information |
| ML-KEM-768 decapsulate | valid ciphertext against tampered ciphertext | 1.68 | No difference found |
| ML-KEM-768 decryption with the secret key | one fixed key against random keys | 1.52 | No difference found |
| ML-KEM-768 encryption of a secret message | one fixed message and randomness against random ones | 0.58 | No difference found |
| ML-KEM-768 encapsulate | one fixed public key against random public keys | 24.06 | Public data, for information |
| ML-KEM-1024 decapsulate | valid ciphertext against tampered ciphertext | 1.77 | No difference found |
| ML-KEM-1024 decryption with the secret key | one fixed key against random keys | 1.68 | No difference found |
| ML-KEM-1024 encryption of a secret message | one fixed message and randomness against random ones | 1.15 | No difference found |
| ML-KEM-1024 encapsulate | one fixed public key against random public keys | 20.53 | Public data, for information |
| ML-KEM reduction modulo q | all zero against random | 4.93 | **Flagged in one run of three.** See below |
| ML-KEM forward NTT | small coefficients against uniform coefficients | 1.32 | No difference found |
| ML-DSA reduction modulo q | all zero against random products | 1.42 | No difference found |
| ML-DSA-44 high and low bits | all zero against random residues | 2.05 | No difference found |
| ML-DSA-65 high and low bits | all zero against random residues | 1.98 | No difference found |
| ML-DSA-87 high and low bits | all zero against random residues | 0.57 | No difference found |
| ML-DSA forward NTT | small coefficients against uniform coefficients | 0.90 | No difference found |
| P-384 field multiplication and squaring | all zero against random elements | 0.63 | No difference found |
| P-384 field addition and subtraction | all zero against random elements | 1.61 | No difference found |
| P-384 ECDH shared secret | one fixed private key against random private keys | 0.69 | No difference found |
| P-384 ECDH shared secret, sparse key | private key 1 against random private keys | 1.89 | No difference found |
| P-384 private key range check | differs from n in the first byte against the last byte | 0.98 | No difference found |
| Constant-time comparison | first byte differs against last byte differs | 1.60 | No difference found |
| Constant-time comparison, outcome | equal against first byte differs | 1.31 | Public data, for information |
| Control: comparison with early exit | first byte differs against last byte differs | 18823.62 | Flagged, as it must be |

The encapsulation cases vary with the public key because FIPS 203 expands
the public matrix by rejection sampling. The public key is not a secret.

#### The flagged case

The case "ML-KEM reduction modulo q" times `kemReduce` on 4096 values,
all zero in one class and random below 2^25 in the other. Its t values
in the three runs were -2.92, -3.86 and -4.93, so the third run crossed
the threshold of 4.5. The measured difference was between 0.06% and
0.10%, with the all-zero class faster.

This is an open finding, not a cleared one.

- Three more runs right after gave -0.10, -1.91 and -1.11. Four earlier
  runs of the same case, with a build that differed only in the cases
  that follow it, gave -2.15, -0.98, -1.64 and -0.66. None of those seven
  was flagged, and all ten values have the same sign.
- Ten values of the same sign are unlikely to be noise alone. We believe
  there is a small systematic difference in this measurement, of the
  order of 0.1% or less.
- The cause is not identified. `kemReduce` has no branch, no division and
  no table. It is built from shifts, multiplications and subtractions.
  The difference may come from the function, from the loop of the test,
  which adds the results up, or from the processor. These are
  hypotheses. None has been tested.
- The cases that use the reduction inside the real operations
  (decapsulation, decryption and encryption for each parameter set) were
  not flagged in any run. They are less sensitive than a loop over the
  function alone.

Until someone measures this on a quiet machine and finds the cause, treat
the ML-KEM reduction as not shown to be free of timing variation.

#### Measurements on CI runners

The timing job of CI runs the same check on a shared Linux runner with an
x64 processor, compiled ahead of time with Dart 3.14.2. One run is from
before the change to masks described under R-02 and eight are from after
it, all on 2026-12-04. The job logs the processor model from run 4 on.

| Run | Processor | ML-KEM reduction, t | P-384 field multiplication, t | Other secret-dependent cases, largest \|t\| |
| --- | --- | --- | --- | --- |
| Before the masks | not logged | 0.15 | -0.30 | 2.02 |
| 1 | not logged | 1.21 | 1.98 | 2.57 |
| 2 | not logged | -0.42 | **38.12**, difference 0.502% | 2.11 |
| 3 | not logged | 0.44 | 0.21 | 2.38 |
| 4 | AMD EPYC 9V74 | 1.13 | -0.99 | 3.18 |
| 5 | AMD EPYC 9V45 | 0.95 | -0.52 | 2.94 |
| 6 | AMD EPYC 7763 | -0.20 | -2.36 | 3.03 |
| 7 | AMD EPYC 9V74 | 1.84 | **6.58**, difference 0.003% | 2.87 |
| 8 | AMD EPYC 9V74 | 0.97 | 1.90 | 3.56 |

A positive t means that the all-zero class took longer.

The ML-KEM reduction was not flagged in any of the nine runs. That does
not close the finding above, which was measured on another processor
architecture.

The case "P-384 field multiplication and squaring" was flagged in two of
the eight runs after the change. It times 32 multiplications and
squarings of field elements, all zero in one class and random in the
other. This is an open finding.

- The two flagged values are very different. Run 2 measured a difference
  of 0.5%, which is large for this method, and run 7 measured 0.003% with
  a t just above the threshold.
- The single run from before the change was not flagged. One run is too
  few to say whether the change to masks matters.
- The size of run 2, a t of 38 with a difference of 0.5%, is close to
  what the cnsa package measured for its Base64 decoder of version 1.0.0
  on the AMD EPYC 7763 (risk R-15 of its register). The processor of
  run 2 was not logged, so this is an observation and not a link.
- The cause is not identified. The multiplication has no branch, no
  division and no table that depends on the value of an element.
- The cases that use the multiplication inside a scalar multiplication
  (the two ECDH cases) were not flagged in any run.

#### Repeated measurements

`./timing_check --diagnose` measures the two flagged cases five times
each, next to three variations. A null case gives both classes random
input and must not be flagged. A fixed case compares one random input
with many, which tells a dependence on the value in general from one
tied to zeros. For the reduction, one case runs the loop of the test
without the reduction. CI ran it in runs 6, 7 and 8. The table shows the
largest \|t\| of the five measurements.

| Case | Classes | Run 6, EPYC 7763 | Run 7, EPYC 9V74 | Run 8, EPYC 9V74 |
| --- | --- | --- | --- | --- |
| ML-KEM reduction | all zero against random | 1.89 | 2.26 | 1.70 |
| ML-KEM reduction, fixed case | one fixed random input against random | 1.25 | 1.08 | 2.02 |
| ML-KEM reduction, null case | random against random | 1.86 | 2.28 | 1.73 |
| The loop without the reduction | all zero against random | 1.06 | 1.82 | 1.60 |
| P-384 field multiplication | all zero against random | 0.99 | 1.95 | 2.33 |
| P-384 field multiplication, fixed case | one fixed random element against random | 0.74 | 1.88 | 1.94 |
| P-384 field multiplication, null case | random against random | 0.97 | 1.76 | 1.71 |

None of the 105 measurements was flagged. In run 7 the five repeated
measurements of the P-384 case came minutes after the flagged one of the
same job, on the same processor, and gave -0.62, 0.83, 0.70, 0.53 and
1.95.

One run of the same mode on the Apple M2 Max, with the machine in use,
gave 1.38, 1.43, 5.15, -0.23 and -1.23 for the ML-KEM reduction, so one
of five was flagged, with a difference of 0.018%. Its fixed case stayed
at or below 3.46, its null case at or below 2.30 and the loop without
the reduction at or below 1.69. The P-384 case gave 2.54, 2.00, 2.68,
3.50 and 1.77: not flagged, and all five positive, with differences of
0.004% to 0.008%.

What these numbers do and do not say:

- On the x64 runners neither case shows a difference that repeats. The
  two flags of the P-384 case there were single events.
- On the Apple M2 Max the reduction is still flagged now and then, and
  the values no longer share one sign, as they did before the change to
  masks. The five positive values of the P-384 case on that machine
  suggest a difference of a few thousandths of a percent. Five values are
  too few to be sure.
- No cause is identified for either case. Both findings stay open.
- The investigation was limited to three extra runs of CI. The step stays
  in the timing job, so every later run adds five measurements of each
  case with the processor model next to them.

#### Eight more runs and a quiet machine, 2026-12-06

The timing job of one push ran eight times: one Intel Xeon Platinum 8573C,
five AMD EPYC 9V45 and two AMD EPYC 7763. Each run measures every case
once and the two open cases five times more.

| Case | Flagged | Largest \|t\| of the others |
| --- | --- | --- |
| ML-KEM reduction, main case and the five repeats | never | 2.15 |
| ML-KEM reduction, null case | never | 1.84 |
| ML-KEM reduction, fixed case | twice in one run, EPYC 9V45: 5.76 and 5.30 | 3.38 in the same run, 2.12 in the others |
| The loop without the reduction | never | 2.29 |
| P-384 field multiplication, main case | once, EPYC 7763: t of -11.71, difference -0.020% | 2.10 |
| P-384 field multiplication, the five repeats | never | 2.93 |
| P-384 field multiplication, null and fixed cases | never | 2.48 |
| P-384 private key range check | once, EPYC 7763: t of -41.90, difference -0.014% | 1.16 |

- The P-384 multiplication was flagged in its main case, and its five
  repeats in the same job, on the same runner, stayed at 1.62 or below.
  That is the same picture as run 7 above. The flags of this case are
  three single events in seventeen runs on x64. Two were on AMD
  processors. The processor of the third, run 2 above, was not logged.
- The range check had never been flagged before. It compares a key with
  the group order with no branch and no table, and both classes are valid
  keys. Its t is large because the spread of that case is very small: the
  difference is 0.014%. The other EPYC 7763 run gave 0.19. One flag does
  not make a finding, and it is recorded here so a second one is not read
  as the first.
- The fixed case of the reduction compares one random input with many.
  Its two flags came in a run where the all-zero case, which the finding
  is about, stayed at 1.51 or below.

On the Apple M2 Max, with nothing else running, three runs of the whole
check gave -0.05, 1.14 and -0.49 for the reduction and -1.09, 0.39 and
-1.36 for the P-384 multiplication. One run of `--diagnose` gave 35
measurements, none flagged, the largest 2.38 in the null case of the
reduction. The earlier flags on that machine were measured while it was
in use.

Both findings stay open. No flag repeated in the same job. Every flag
whose processor was logged came from an AMD runner, as most of the flags
of the Base64 codec of the package `cnsa` did (its risk R-15). No cause
is identified.

#### Three runs for 1.2.0, 2026-12-11

The code of 1.2.0 is that of 1.1.2. Three runs of the whole check on the
Apple M2 Max, ahead-of-time build with Dart 3.12, with other programs open
and a load average between 2.4 and 2.8, flagged none of the 24
secret-dependent cases. The largest values were 3.05 for the comparison of
byte strings, 2.84 for the high and low bits of ML-DSA-87 and 2.48 for the
P-384 private key range check. The ML-KEM reduction gave 1.26, 0.20 and
0.96, and the P-384 multiplication 1.06, 1.23 and 0.11. The control was
flagged in every run, between 1,494 and 3,198. Both findings stay open.

The timing job of the CI run for the 1.2.0 tag (run 48713487184, AMD EPYC
7763) flagged the P-384 field multiplication in its main case, at -26.25
with a difference of -0.043%. The other secret-dependent cases stayed at
2.74 or below. That is the fourth single flag of this case on x64, and the
third on an AMD processor. The finding stays open. Version 1.2.0 was
tagged with it, since its code was that of 1.1.2.

#### Six runs for 1.3.0, 2026-12-11

Version 1.3.0 adds key files, HashML-DSA and external mu. It does not
change the lattice arithmetic, the elliptic curve code or the comparison
of byte strings.
Six runs of the whole check on the Apple M2 Max, ahead-of-time build with
Dart 3.12, with other programs open. The load average was about 3 when the
first run started, right after the benchmark, and 1.5 at the end.

| Case | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 | Run 6 |
| --- | --- | --- | --- | --- | --- | --- |
| ML-KEM reduction | **-12.72** | 3.91 | -1.29 | 0.38 | -1.27 | **-11.64** |
| P-384 field multiplication | 0.57 | 0.85 | 0.75 | 0.27 | 0.49 | 1.42 |
| P-384 ECDH shared secret, sparse key | **-4.64** | -4.18 | -2.81 | -4.13 | -3.14 | -3.88 |
| Base64 of a PEM key file, encoding | 0.86 | 1.26 | 0.80 | 1.28 | 0.34 | 0.13 |
| Base64 of a PEM key file, decoding | 0.78 | 0.91 | 2.70 | 1.31 | 0.47 | 1.42 |

The other 21 secret-dependent cases stayed at 3.41 or below, the largest
in the high and low bits of ML-DSA-65. The control was flagged in every
run, between 2,422 and 4,828.

- The two flags of the ML-KEM reduction measured a difference of 0.042%
  each, with the all-zero class faster. It is the open finding of
  [The flagged case](#the-flagged-case), whose flags on this machine come
  now and then.
- The sparse key case is new. It runs the shared secret with the private
  key 1 against random private keys. All six values are negative, and so
  were the three for 1.2.0 (-1.65, -0.94 and -0.26). The difference was
  between -0.19% and -0.37% in the six runs, so the key 1 was faster. Nine
  values of one sign are unlikely to be noise alone. We believe there is a
  small systematic difference in this case. Its cause is not identified.
  The scalar multiplication is a Montgomery ladder, so with the key 1 one
  of its two working points is the point at infinity, with Z = 0, until
  the last bit. Whether the field arithmetic takes less time on such
  values, which would also explain the flags of the field multiplication
  on all-zero elements, is a hypothesis that has not been tested. The
  case with one fixed random key against random keys was not flagged and
  stayed at 1.55 or below.
- No run on CI has flagged the sparse key case.

This is an open finding. A private key of 1 is not a key that a correct
key generation produces, but the measurement says that some scalars give
a different time, and a key with structure an attacker can see might do
the same. Treat the P-384 shared secret as not shown to be free of
timing variation until the cause is known.

What this does not show:

- The table is one processor, one operating system and one compiler, on a
  busy machine. The runs of CI add three models of x64 processor on
  shared runners, which are noisy. No run under the JIT, in a browser or
  on a phone.
- ML-DSA signing as a whole. The rejection loop of FIPS 204 runs a
  different number of times for each signature by design, and this method
  cannot separate that from a leak. The reduction, the NTT and the
  rounding functions it is built from are covered.
- Key generation, the sampling of ML-DSA secrets and masks, SHA-3 and
  SHAKE have no case. For P-384 the scalar multiplication, the field
  arithmetic and the range check of a private key are covered. The
  inversion at the end of a scalar multiplication is covered only as part
  of the shared secret.
- A result holds for one build. The compiler can arrange the same source
  differently in another version, so the check should run again before
  each release.
- Power and electromagnetic side channels are out of scope.

### R-03 A parameter set takes a wrong constant

Each algorithm has one implementation and the parameter set is data. A
wrong value in one set, or a code path that only one set reaches, would
not show in the other two. ML-KEM-512 is the only set with eta1 = 3.
ML-DSA-44 is the only set with gamma2 = (q - 1) / 88 and gamma1 = 2^17,
and ML-DSA-65 is the only one with eta = 4.

Mitigation: every vector suite runs for every parameter set, so each set
has its own ACVP and Wycheproof cases. The tests also compare the
parameter values and the derived sizes with tables 2 and 3 of FIPS 203
and tables 1 and 2 of FIPS 204, and they check the rounding functions on
every residue for both values of gamma2.

### R-04 Key material cannot be erased from memory

Dart has no way to guarantee that a buffer is wiped. Keys may be copied by
the garbage collector and stay in memory after use. The P-384 code keeps
its working values in buffers that live as long as the program, so the
last values of a scalar multiplication stay there until the next one
overwrites them.

### R-05 No independent review

Nobody outside the project has reviewed the code. Passing test vectors
shows that the output is correct on those inputs. It says nothing about
side channels or misuse resistance.

### R-06 Weak platform random number generator

All keys, encapsulation randomness and signing randomness come from
`Random.secure()`. If the platform generator is weak, so is everything
built on it. The package does not test the generator.

### R-07 Fault injection during signing

ML-DSA signing is hedged by default, which is the default of FIPS 204:
fresh randomness is mixed into every signature. The standard says this
helps against side-channel and fault attacks. Deterministic signing is
available on request and does not have that protection.

### R-08 Compromise of the release pipeline

The package has no runtime dependencies, and a test fails if one is added.
The GitHub Actions of the workflows are pinned to commit hashes. The
OpenSSF Scorecard checks run on the repository every week and on every
push to `main`, and
[the result is public](https://securityscorecards.dev/viewer/?uri=github.com/EduardoYamauchi/purepq).

Releases are published by `.github/workflows/publish.yml` when a version
tag is pushed: CI gets a short-lived OIDC token that pub.dev accepts for
this repository only, and the job waits for a manual approval. There is no
long-lived publishing secret to steal.

Version 0.1.0-dev.1 was uploaded from the maintainer's machine, before
that workflow existed.

### R-09 Single maintainer

The project has one maintainer. Reviews and co-maintainers are welcome.

### R-10 No comparison with another implementation

Until 2026-12-04 the tests compared the package with published vectors
only. `test/interop/openssl_interop_test.dart` now exchanges keys,
ciphertexts and signatures with the `openssl` command line tool for every
parameter set of ML-KEM and ML-DSA, in both directions. The two sides also
derive the same key pair from a seed, return the same secret for a damaged
ciphertext and produce the same deterministic signature. The run used
OpenSSL 3.6.5 on macOS.

CI runs the same tests on Linux on x64 with the OpenSSL of its runner and
logs the version. On 2026-12-04 all 24 ran there and passed.

Since 1.3.0 the comparison covers key files. Twelve more live tests
exchange PEM files with OpenSSL in both directions, and the digests of 30
files that OpenSSL 3.6.5 wrote from fixed seeds are in
`test/support/openssl_key_files.dart`, so every platform and every CI run
compares the encoding without OpenSSL. `tool/generate_key_file_vectors.py`
writes that file again.

What remains: one other implementation. The live tests skip themselves
where the installed OpenSSL is older than 3.5, so a machine without it
does not repeat that part of the comparison.

### R-11 Tested on one machine and one browser

The tests ran on macOS on an Apple M2 Max, with Dart 3.12 and Chrome. CI
runs them on Linux on x64 with Chrome, with Dart 3.10.0, the declared
minimum, and with the current stable SDK. They did not run on a phone, in
another browser or under Node.js.

### R-12 The hybrid has no published known answer and is not a protocol

`SecP384r1MlKem1024` implements the group SecP384r1MLKEM1024 of RFC 10024.
The RFC has no test vectors, and no vector for this group was found in the
two vector sources the package uses. The tests check the two halves
separately and the way they are put together against the text of
sections 4.1 to 4.3. An error in reading the text would not be caught by
a test written from the same reading.

Since 2026-12-04 the tests also hold six exchanges with OpenSSL 3.6.5,
which implements the group for its TLS stack.
`tool/generate_hybrid_vectors.py` calls the key encapsulation interface of
`libcrypto` with the group name. In three exchanges OpenSSL took a client
share of this package and returned a server share and a shared secret. In
three it made the client share and computed the shared secret from the
server share of this package. The tests derive the same shared secret in
all six. This shows that both implementations read the layout of the
shares and of the secret the same way.

What remains open: the exchanges used the key encapsulation interface,
not a TLS connection. A handshake with a TLS stack has not been done,
because this package is not a TLS implementation. The comparison is with
one implementation at one version.

The class returns the concatenation of the two shared secrets, which is
what the RFC defines. RFC 10024 states in section 6 that its security
analysis relies on the TLS 1.3 message transcript and that the same
combination cannot be assumed to hold up in other protocols. A caller who
uses the 80 bytes as a key, or outside the TLS 1.3 key schedule, is
outside what the RFC covers. The documentation says so. The API cannot
enforce it.

The API is marked experimental for these reasons.

### R-13 Elliptic curve arithmetic written for this package

The ECDH half of the hybrid needs arithmetic on curve P-384. It is
written for this package in `lib/src/p384`, because the package takes no
dependencies. Elliptic curve code has a long record of subtle errors:
wrong carries, missed special cases of the addition law, points that are
not validated.

What was done about it:

- Field elements are 16 limbs of 24 bits and no `BigInt` is used, so the
  running time of the arithmetic does not depend on the size of the
  values. A test fails if `BigInt` appears under `lib/`.
- The scalar multiplication is a Montgomery ladder that performs one
  addition and one doubling for every bit of the private key, with a
  masked exchange of the two working points.
- The addition law is the complete one of Renes, Costello and Batina for
  prime order curves, so equal points, opposite points and the point at
  infinity take the same path as any other input.
- Public keys get the three checks of RFC 9846 section 4.3.8.2 before
  they are used, and a product at infinity is reported as an error, as
  SP 800-56A section 5.7.1.2 requires.
- The tests compare every field operation and the group law with textbook
  arithmetic on `BigInt`, and run the Wycheproof vectors, which include
  invalid curve attacks and edge cases of the doubling.

What remains:

- Nobody outside the project has reviewed this code.
- The addition law is the formula for general a, set to a = -3, and it
  is checked by the tests. It has not been compared line by line with the
  algorithms printed in the paper.
- In JavaScript the multiplication takes the high part of a column with a
  double precision multiplication by 2^-24. In native code and in
  WebAssembly it uses a shift. The timing check runs on native code only.
- The P-384 half gives no protection against a quantum computer. That is
  the point of a hybrid, and it is stated here so that nobody reads the
  group as two post-quantum mechanisms.

### R-14 The JSON Web Token layer has met no other implementation

`MlDsaJwt`, `MlDsaJws` and `MlDsaJwk` follow RFC 9964, RFC 7515, RFC 7519
and RFC 7638. The tests verify the three JOSE examples of RFC 9964 and
reject malformed tokens, other algorithms and critical extensions. No token
was exchanged with another library or with an identity provider, so a
difference in how another implementation reads the RFCs would not show.

The layer reads JSON with `dart:convert` before it checks the signature,
because the header has to be read first. Up to 1.1.1 it also read and wrote
base64url with `dart:convert`, whose codec maps characters through a table,
so the seed of a private JSON Web Key touched table entries that depend on
it. Since 1.1.2 base64url goes through `lib/src/internal/base64url.dart`,
which computes the mapping with arithmetic. It uses the forms that the
timing check of `cnsa` did not flag on AMD runners, where the other forms
were flagged. One run on an Intel Xeon 8370C flagged the decoder of `cnsa`
all the same (risk R-15 of `cnsa`). The timing check measures the
seed in both directions, all-zero against random seeds. Three runs on the
Apple M2 Max on 2026-12-06, ahead-of-time build with Dart 3.12, gave t of
1.76, -1.89 and 1.31 for encoding and 0.46, 0.43 and 0.00 for decoding.
These two cases came after the timing table above and are not counted in
its 22. The x64 runners of CI measure them on every push. Turning a JSON Web Key into text, or text into the
map that `MlDsaJwk.fromJson` takes, is left to the caller, and
`dart:convert` does that with no promise about timing. The claims check covers `exp`, `nbf`, `iss` and `aud`. It does not
look at `typ` or `jti`, and it keeps no record of tokens it has seen.

### R-15 The key file reader parses outside data

Version 1.3.0 reads the key files of RFC 9935 and RFC 9881. A key file can
come from anywhere, so the reader is a parser of outside data. It is
small: a DER reader that accepts definite lengths of at most two bytes in
their shortest form only, three structures of fixed shape, and a strict
PEM reader for one block. The code is that of the package `cnsa` 1.4.0,
where it reads ML-KEM-1024 and ML-DSA-87 keys, extended to the six
parameter sets.

The checks: the files written from fixed seeds match those of OpenSSL
byte for byte, OpenSSL reads the files of the package and the package
reads the three forms OpenSSL writes, malformed files of fourteen kinds are
rejected, and the fuzzer requires that every accepted private key file is
written back unchanged. A private key read from a file goes through the
same checks as one passed in as bytes. When the file holds the seed and
the expanded key, the two are compared without stopping at the first
difference.

The Base64 of a PEM file carries the key. It is computed with arithmetic,
not with the table of `dart:convert`, in the forms the timing check of
`cnsa` did not flag on AMD runners. Two cases of the timing check measure
the encoding and the decoding of a seed, all-zero against random seeds.

What remains: nobody else has reviewed the reader, and the readers of
other implementations may accept files this one refuses. Encrypted PKCS #8
files, certificates and the HashML-DSA key identifiers of RFC 9881 are not
read.

## Reporting

See [SECURITY.md](SECURITY.md).
