# Contributing

Thank you for looking at this. The most useful contribution is a review of
the cryptographic code by someone who knows the field. A report of
anything that looks wrong is welcome even without a fix.

## Security problems

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).

## Scope

The package implements post-quantum algorithms that have a published
standard, in pure Dart. A pull request that adds a runtime dependency,
native code, a build hook or code generation will be declined, however
well it is written. So will an algorithm without a final standard and
public test vectors.

## Before opening a pull request

```sh
dart pub get
dart format lib example test tool
dart analyze --fatal-infos
dart test
dart test -p chrome
dart test -p chrome -c dart2wasm
dart test --coverage-path=coverage/lcov.info
dart run tool/check_coverage.dart coverage/lcov.info 99
dart run tool/api_snapshot.dart --check
```

CI checks formatting with Dart 3.12, the version the files were formatted
with. The formatter's output changes between SDK releases, so a newer SDK
may lay out a few files differently. Run `dart pub get` before formatting:
the formatter reads the language version of the package from the resolved
configuration.

A change to `lib/` also needs:

- Tests. CI fails when line coverage of `lib/` drops below 99%. A change to
  a function that decodes outside data also gets a case in
  `test/fuzz/decoder_fuzz_test.dart`.
- A citation. Functions name the section or algorithm of the standard they
  implement. State only what the standard says. If something is a choice
  of this package, say so.
- Arithmetic that is correct on the web, where integers are doubles: no
  intermediate value above 53 bits, no shift of a value above 32 bits and
  no reliance on 64-bit wraparound.
- No branch, array index, division or early exit that depends on a secret,
  and no `BigInt` under `lib/`.
  If the change touches code that handles secrets, run the timing check on
  a quiet machine and include its output:

  ```sh
  dart compile exe tool/timing_check.dart -o /tmp/timing_check
  /tmp/timing_check
  ```

- When the public API changes, an updated snapshot:
  `dart run tool/api_snapshot.dart --write`. Review the difference in
  `doc/public_api.txt`. A removed or changed line breaks the code of
  someone who uses the package and needs a reason.
- An entry in [CHANGELOG.md](CHANGELOG.md), and a line in the
  [risk register](doc/SECURITY_REVIEW.md) if the change affects a risk.

New test vectors go under `test/vectors/` with their source, commit and
SHA-256 digest in [`test/vectors/README.md`](test/vectors/README.md).

The charts of the README are drawn by `tool/build_charts.py`, which holds
every number once. A change to a number in the README that a chart also
shows goes into that file too, and the PNG is rendered again as its header
describes. The speed numbers come from `tool/benchmark.dart`.

Everything in the repository is written in English.

## How releases happen

A maintainer bumps the version, pushes a tag `vX.Y.Z` and approves the
publishing job in GitHub Actions. Before the tag, the maintainer reads the
summary of the CI run of that commit. The timing job writes a table there,
with the processor model, and a flagged case is in bold. That job never
fails the build, because shared runners are noisy, so nobody notices a flag
unless they read it. The package `cnsa` released a Base64 encoder in 1.1.1
that its timing job had flagged on AMD runners. The README loads its charts from
`main`, and each chart names the code it was measured on in its corner.
pub.dev accepts the upload through a
short-lived OIDC token for this repository. Nobody holds a publishing
secret. Version 0.1.0-dev.1 is the exception: it was uploaded from the
maintainer's machine before this workflow existed.

## Response times

The project has one maintainer, so please be patient with larger reviews.
If you would like to help maintain the package, say so in an issue.
