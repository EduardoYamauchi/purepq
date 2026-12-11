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
| `ml_dsa_keygen.json` | ML-DSA-keyGen-FIPS204 | 25 | `5888c2c5b1cb272195d9f27674f75995aac1cfb1f69f835552e9edeee5c5d997` |
| `ml_dsa_siggen.json` | ML-DSA-sigGen-FIPS204 | 90 | `4a26e4579bdc11dc889452c135fe6b4ecf1c2a658eadfcdfb9d4717b76d8e47c` |
| `ml_dsa_sigver.json` | ML-DSA-sigVer-FIPS204 | 45 | `666038f2d77dfd9cedecee106b86fa299a35cd3b762d569be79881cba3720e7d` |
| `ml_dsa_prehash_siggen.json` | ML-DSA-sigGen-FIPS204, HashML-DSA groups | 30 | `b946792b89077d2ae0946d4e39b83d74eedecb91ac7e893c13915b3dc4121cf0` |
| `ml_dsa_prehash_sigver.json` | ML-DSA-sigVer-FIPS204, HashML-DSA groups | 15 | `09a99878edee7d40a4dd74e5045caa8211ac5199f30dc2453f615e47840698b3` |

Every file holds the cases of all three parameter sets of its algorithm.
The subset keeps every test group. The HashML-DSA groups (`preHash` set to
`preHash`) of the two signature suites were added on 2026-12-11 in files
of their own, taken from the same commit and the same original files,
whose digests below were checked before the extraction. Within each case
only the fields the tests read are kept. No value was edited. Because the files are rewritten, their digests differ
from those of the original files. The digests of the originals at the
commit above are:

| Original file | SHA-256 |
| --- | --- |
| `ML-KEM-keyGen-FIPS203/internalProjection.json` | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `ML-KEM-encapDecap-FIPS203/internalProjection.json` | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |
| `ML-DSA-keyGen-FIPS204/internalProjection.json` | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` |
| `ML-DSA-sigGen-FIPS204/internalProjection.json` | `ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6` |
| `ML-DSA-sigVer-FIPS204/internalProjection.json` | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` |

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
| `ecdh_secp384r1_ecpoint_test.json` | ECDH on P-384, public key as an encoded point | 790 | `ffa7835fe1de359dff762c8f1272b98acebd5578e2f855d969051ff956c6dca3` |
| `ecdh_secp384r1_test.json` | ECDH on P-384, public key as SubjectPublicKeyInfo | 1047 | `25a9c41573dbea97c5b4be2dd00369fa68dc37ac8f41807d8e16226d188ec6a7` |
| `mldsa_44_sign_noseed_test.json` | ML-DSA-44 signing, expanded key | 73 | `82191a3caf22c00a2c0686ca7e29dbf45b91b6d1c361bdd5687fb228d423d442` |
| `mldsa_44_sign_seed_test.json` | ML-DSA-44 signing, key given as a seed | 86 | `cc12df1c6c7dd5591195151ed2ae98708bf5de2df24bb06dc00b031f7c60b8cd` |
| `mldsa_44_verify_test.json` | ML-DSA-44 verification | 180 | `f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e` |
| `mldsa_65_sign_noseed_test.json` | ML-DSA-65 signing, expanded key | 78 | `a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223` |
| `mldsa_65_sign_seed_test.json` | ML-DSA-65 signing, key given as a seed | 105 | `e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0` |
| `mldsa_65_verify_test.json` | ML-DSA-65 verification | 210 | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` |
| `mldsa_87_sign_noseed_test.json` | ML-DSA-87 signing, expanded key | 69 | `911e90bfc5a40e1ebed21580c079bb5e7233e6bd87a35fa285af5870ecfb79ad` |
| `mldsa_87_sign_seed_test.json` | ML-DSA-87 signing, key given as a seed | 96 | `6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e` |
| `mldsa_87_verify_test.json` | ML-DSA-87 verification | 241 | `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14` |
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

The files add up to about 31 MB. They are excluded from the pub.dev archive
through `.pubignore`, and the tests in `test/acvp/` and `test/wycheproof/`
skip themselves when the files are absent.
