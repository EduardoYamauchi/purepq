# Security self-assessment and risk register

This document is written and maintained by the project. It is **not** an
independent audit. Its purpose is to say plainly what was checked, what is
known to be weak and what is open, so that a reviewer can start from the
real picture.

Last updated: 2026-12-03, for version 0.1.0-dev.1.

## What was checked

| Area | Check | Result |
| --- | --- | --- |
| ML-KEM correctness | 80 NIST ACVP cases and 570, 575 and 580 Wycheproof cases for ML-KEM-512, ML-KEM-768 and ML-KEM-1024: key generation, encapsulation, decapsulation, key checks, malformed inputs | All pass |
| ML-DSA correctness | 160 NIST ACVP cases and 339, 393 and 406 Wycheproof cases for ML-DSA-44, ML-DSA-65 and ML-DSA-87: key generation, hedged and deterministic signing, verification, malformed inputs | All pass |
| SHA-3, SHAKE, SHA-384 and SHA-512 correctness | 25 input lengths each against Python's `hashlib`, and the vectors above, which exercise SHA-3 and SHAKE throughout | All pass |
| Platform equivalence | The same tests and vectors on the Dart VM, JavaScript and WebAssembly | All pass |
| Input validation | Wrong lengths, unreduced ML-KEM coefficients, corrupted decapsulation keys, out-of-range ML-DSA secrets, non-canonical hint encodings, inconsistent private keys | Rejected |
| Tampering | Sampled changes to ML-DSA signatures and ML-KEM ciphertexts | Rejected or implicitly rejected |
| Division-free arithmetic | Compared with `%` and `~/` on every input of the ML-KEM reduction, around every multiple of q for the ML-DSA reduction, and on every residue for the ML-DSA rounding functions with both values of gamma2. A test scans the lattice code for both operators | All pass |
| Timing | A statistical test in the style of dudect on 17 secret-dependent operations, ahead-of-time build, Apple M2 Max | No difference found. See [Timing measurement](#timing-measurement) |
| Supply chain | A test parses `pubspec.yaml` and the sources and fails on a runtime dependency, a native interface, a build hook or generated code | Passes |
| Line coverage | `lib/` | 100%, CI fails below 99% |

## Risk register

Severity describes the impact if the risk is exploited in a deployment where
it applies.

| ID | Risk | Severity | Status |
| --- | --- | --- | --- |
| R-01 | Division by q on secret values | High | Avoided in the source, tested |
| R-02 | No constant-time guarantee from the Dart runtime | Medium | Accepted, measured on one machine |
| R-03 | A parameter set takes a wrong constant | High | Mitigated by tests |
| R-04 | Key material cannot be erased from memory | Medium | Accepted, documented |
| R-05 | No independent review | High | Open |
| R-06 | Weak platform random number generator | High | Accepted, documented |
| R-07 | Fault injection during signing | Low | Mitigated |
| R-08 | Compromise of the release pipeline | High | Partly mitigated, release process not set up |
| R-09 | Single maintainer | Medium | Open |
| R-10 | No comparison with another implementation | Medium | Open |
| R-11 | Tested on one machine and one browser | Low | Open |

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
precision multiplication in ML-DSA. Other processors have not been
measured, so R-02 still applies.

### R-02 No constant-time guarantee from the Dart runtime

The compiler, the garbage collector and the JavaScript engines on the web
can introduce timing differences that the source code does not show. The
package compares byte strings and selects the ML-KEM rejection secret
without branching on secrets. That is best effort.

The timing is measured. See the next section for the results and their
limits. The measurement lowers this risk for the one configuration that
was measured. It does not remove it.

### Timing measurement

`tool/timing_check.dart` follows the method of dudect (Reparaz, Balasch and
Verbauwhede, 2016). Each case times one operation on two classes of input
that differ only in secret data. The classes are interleaved at random, the
slowest 5% of the measurements are dropped, and Welch's t-test compares the
means. A case is flagged at |t| of 4.5 or more.

Results of three consecutive runs on 2026-12-03, ahead-of-time build, Dart
3.12.0, Apple M2 Max, macOS 27.2.1. The column shows the largest |t| of the
three runs.

The machine was busy during the measurement. Other test suites were
running on it, and the load average was between 7 and 10. A busy machine
adds noise, which can hide a small difference and can also produce a
spurious one. Repeat the measurement on a quiet machine before relying on
these numbers.

| Case | Classes | Largest \|t\| | Verdict |
| --- | --- | --- | --- |
| ML-KEM-512 decapsulate | valid ciphertext against tampered ciphertext | 1.46 | No difference found |
| ML-KEM-512 decryption with the secret key | one fixed key against random keys | 1.08 | No difference found |
| ML-KEM-512 encryption of a secret message | one fixed message and randomness against random ones | 0.38 | No difference found |
| ML-KEM-512 encapsulate | one fixed public key against random public keys | 7.02 | Public data, for information |
| ML-KEM-768 decapsulate | valid ciphertext against tampered ciphertext | 0.86 | No difference found |
| ML-KEM-768 decryption with the secret key | one fixed key against random keys | 0.22 | No difference found |
| ML-KEM-768 encryption of a secret message | one fixed message and randomness against random ones | 1.61 | No difference found |
| ML-KEM-768 encapsulate | one fixed public key against random public keys | 12.08 | Public data, for information |
| ML-KEM-1024 decapsulate | valid ciphertext against tampered ciphertext | 1.52 | No difference found |
| ML-KEM-1024 decryption with the secret key | one fixed key against random keys | 0.91 | No difference found |
| ML-KEM-1024 encryption of a secret message | one fixed message and randomness against random ones | 1.08 | No difference found |
| ML-KEM-1024 encapsulate | one fixed public key against random public keys | 11.58 | Public data, for information |
| ML-KEM reduction modulo q | all zero against random | 2.15 | No difference found |
| ML-KEM forward NTT | small coefficients against uniform coefficients | 1.31 | No difference found |
| ML-DSA reduction modulo q | all zero against random products | 1.03 | No difference found |
| ML-DSA-44 high and low bits | all zero against random residues | 3.29 | No difference found |
| ML-DSA-65 high and low bits | all zero against random residues | 1.99 | No difference found |
| ML-DSA-87 high and low bits | all zero against random residues | 1.72 | No difference found |
| ML-DSA forward NTT | small coefficients against uniform coefficients | 0.76 | No difference found |
| Constant-time comparison | first byte differs against last byte differs | 1.48 | No difference found |
| Constant-time comparison, outcome | equal against first byte differs | 1.43 | Public data, for information |
| Control: comparison with early exit | first byte differs against last byte differs | 2677.78 | Flagged, as it must be |

The encapsulation cases vary with the public key because FIPS 203 expands
the public matrix by rejection sampling. The public key is not a secret.

What this does not show:

- The table is one processor, one operating system and one compiler, on a
  busy machine. CI is set up to run the same check on a shared Linux
  runner as an informational job. No run under the JIT, in a browser or on
  a phone.
- ML-DSA signing as a whole. The rejection loop of FIPS 204 runs a
  different number of times for each signature by design, and this method
  cannot separate that from a leak. The reduction, the NTT and the
  rounding functions it is built from are covered.
- Key generation, the sampling of ML-DSA secrets and masks, SHA-3 and
  SHAKE have no case.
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
the garbage collector and stay in memory after use.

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
The GitHub Actions of the CI workflow are pinned to commit hashes.

Open: the package has not been published. There is no release workflow
yet, so nothing is decided about who can publish and with which
credentials. Publishing from CI with a short-lived token and a manual
approval would avoid a stored publishing secret.

### R-09 Single maintainer

The project has one maintainer. Reviews and co-maintainers are welcome.

### R-10 No comparison with another implementation

The tests compare the package with published vectors. Keys, ciphertexts
and signatures have not been exchanged with another library such as
OpenSSL. The vectors come from two independent sources, which lowers the
risk and does not remove it.

### R-11 Tested on one machine and one browser

The tests ran on macOS on an Apple M2 Max, with Dart 3.12 and Chrome. They
did not run on a phone, on another processor, in another browser or under
Node.js. The package declares Dart 3.9 as its minimum SDK, and that
version was not run locally.

## Reporting

See [SECURITY.md](SECURITY.md).
