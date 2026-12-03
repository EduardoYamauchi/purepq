# Changelog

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
- Tests against the NIST ACVP and Project Wycheproof vectors for every
  parameter set, on the Dart VM, JavaScript and WebAssembly.
- A statistical timing check, `tool/timing_check.dart`, and a risk register,
  `doc/SECURITY_REVIEW.md`.
