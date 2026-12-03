# Test vectors

This directory holds known-answer vectors from two sources: NIST ACVP in
this directory, and Project Wycheproof in [`wycheproof/`](wycheproof/).
The files were downloaded on 2026-12-03.

[`SHA256SUMS`](SHA256SUMS) lists the SHA-256 digest of every file. Check
them with:

```sh
cd test/vectors && shasum -a 256 -c SHA256SUMS
```

## NIST ACVP

These files are a subset of the vectors NIST publishes for its Automated
Cryptographic Validation Protocol.

- Source: <https://github.com/usnistgov/ACVP-Server>, directory
  `gen-val/json-files`
- Commit: `c719d09ba78c58c8a2083f0967c23fafb2e088bc`
- Original files: `internalProjection.json` of each suite listed below

| File | ACVP suite | Cases per parameter set | SHA-256 |
| --- | --- | --- | --- |
| `ml_kem_keygen.json` | ML-KEM-keyGen-FIPS203 | 25 | `9897893bc14ba83a00da75c5559156283d9c76634ff7212999c702cf0061f376` |
| `ml_kem_encap_decap.json` | ML-KEM-encapDecap-FIPS203 | 55 | `928ef8d66125959fec24841a5244d234232a4601dd6f8cfbd7312e8a7f5e1502` |

Every file holds the cases of all three parameter sets of its algorithm.
The subset keeps every test group except the HashML-DSA groups (`preHash`
set to `preHash`), which are dropped because this package only implements
pure ML-DSA. Within each case only the fields the tests read are kept. No
value was edited. Because the files are rewritten, their digests differ
from those of the original files. The digests of the originals at the
commit above are:

| Original file | SHA-256 |
| --- | --- |
| `ML-KEM-keyGen-FIPS203/internalProjection.json` | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `ML-KEM-encapDecap-FIPS203/internalProjection.json` | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |

### Regenerating

Clone ACVP-Server, then run from the root of this package:

```sh
dart run tool/extract_acvp_vectors.dart \
  /path/to/ACVP-Server/gen-val/json-files <commit-hash>
```

## Project Wycheproof

Wycheproof collects inputs that have broken real implementations: edge
cases, malformed encodings and known attacks. Each case says whether a
correct implementation must accept it or reject it.

- Source: <https://github.com/C2SP/wycheproof>, directory `testvectors_v1`
- Commit: `c0cfeee0654850a5f407628a00381e6e685227cd`, also in [`wycheproof/COMMIT`](wycheproof/COMMIT)
- License: Apache License 2.0, the same as this package

| File | What it covers | Cases | SHA-256 |
| --- | --- | --- | --- |
| `mlkem_1024_encaps_test.json` | ML-KEM-1024 encapsulation and key validation | 269 | `da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e` |
| `mlkem_1024_keygen_seed_test.json` | ML-KEM-1024 key generation | 100 | `cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5` |
| `mlkem_1024_semi_expanded_decaps_test.json` | ML-KEM-1024 decapsulation, expanded key | 9 | `a4a7c88152df3d8d4b3f33aad584167dfaff67195cfde08aac4b981030b4d05c` |
| `mlkem_1024_test.json` | ML-KEM-1024 decapsulation, key given as a seed | 202 | `17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a` |
| `mlkem_512_encaps_test.json` | ML-KEM-512 encapsulation and key validation | 261 | `85a69664f2e8243f5085f01fb22f9635b100b16a8935cf2b2ac94c127511a20c` |
| `mlkem_512_keygen_seed_test.json` | ML-KEM-512 key generation | 100 | `877ae6f5550d0e802086e5812bdbd23c16afa31cd3bff9669cd9661d3fbf2d85` |
| `mlkem_512_semi_expanded_decaps_test.json` | ML-KEM-512 decapsulation, expanded key | 9 | `bb90c7997dc3695e52882608b7c79675a012c031dd50dc08e76c4775a762ad14` |
| `mlkem_512_test.json` | ML-KEM-512 decapsulation, key given as a seed | 200 | `18bc5455d5bf8226b3ab1d1deb51f3ed7c44b3d90039eb25416d40fa77e76f20` |
| `mlkem_768_encaps_test.json` | ML-KEM-768 encapsulation and key validation | 265 | `9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713` |
| `mlkem_768_keygen_seed_test.json` | ML-KEM-768 key generation | 100 | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` |
| `mlkem_768_semi_expanded_decaps_test.json` | ML-KEM-768 decapsulation, expanded key | 9 | `e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a` |
| `mlkem_768_test.json` | ML-KEM-768 decapsulation, key given as a seed | 201 | `c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90` |

The files are unmodified copies.

### Regenerating

Clone the Wycheproof repository, then run from the root of this package:

```sh
dart run tool/import_wycheproof_vectors.dart \
  /path/to/wycheproof/testvectors_v1 <commit-hash>
```

## Why they are not in the published package

The files add up to about 10 MB. They are excluded from the pub.dev archive
through `.pubignore`, and the tests in `test/acvp/` and `test/wycheproof/`
skip themselves when the files are absent.
