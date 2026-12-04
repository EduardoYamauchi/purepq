# Security policy

## Status

This package has not been audited and is not FIPS 140-3 validated. The known
risks are listed in [doc/SECURITY_REVIEW.md](doc/SECURITY_REVIEW.md).

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately through GitHub:
<https://github.com/EduardoYamauchi/purepq/security/advisories/new>

Include what you found, how to reproduce it and which version is affected.

## Scope

In scope:

- Output that differs from FIPS 203 or FIPS 204, or from RFC 10024 for the
  experimental hybrid key agreement.
- Accepting a forged signature, an invalid key, a point that is not on
  the curve or a malformed input that the standards say to reject.
- Running time that depends on a secret, with a measurement that shows it.
- Leaking key material through exceptions, logs or return values.
- Weak or misused randomness.

Known and documented, so not treated as vulnerabilities by themselves:

- Timing side channels that come from the Dart runtime and that no change
  to this package could remove. Dart gives no constant-time guarantees.
- Key material that stays in memory after use. Dart cannot reliably erase
  it.
- The running time of ML-DSA signing, which varies with the number of
  attempts of its rejection loop.

A concrete attack that exploits one of these is still worth reporting.

## Supported versions

Only the latest published version receives fixes.
