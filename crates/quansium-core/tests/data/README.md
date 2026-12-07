# Test data

## acvp-mldsa65-keygen.txt and acvp-slhdsa-sha2-192s-keygen.txt

Key generation tests of NIST ACVP from `gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json`
and `gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json` of the ACVP-Server repository
(usnistgov/ACVP-Server) at commit 975de31eb83d87039ec88934fdc47d8c312b892d. The source files have the
SHA-256 hashes e67ee6540d40e11506c3c4e3b1f79fc1cefcd49820db99fc61f87cc8ba463baf and
d7c53a1b6450087047b57aae83a5a51a0ac89ecdb23ebe071e83fbb69ae9d920, the same as in the
[library evaluation](../../../../evaluation/vectors/fetch.py).

The files keep the seeds and the public keys of one test group each:

* group 2 of ML-DSA-65, 25 tests;
* group 5 of SLH-DSA-SHA2-192s, 10 tests.

## acvp-slhdsa-sha2-192s-siggen.txt

The 7 signature generation tests of group 57 of
`gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json` of the ACVP-Server repository at the
same commit 975de31eb83d87039ec88934fdc47d8c312b892d: SLH-DSA-SHA2-192s, hedged, through the external
interface without prehash. The source file has the SHA-256 hash
62b42e7c27fda5de8a94aba2943ae413b59b6ea08141f3bc035b1eceae235dba. Each line keeps the three seeds of the
private key, the message, the context, the additional randomness and the SHA-256 hash of the signature.

## wycheproof-mldsa65-sign-seed.txt

The 85 tests of `testvectors_v1/mldsa_65_sign_seed_test.json` of Project Wycheproof at commit
c0cfeee0654850a5f407628a00381e6e685227cd that sign through the external interface from a seed. The source
file has the SHA-256 hash e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0. The tests of
the internal interface and those with a private key of the wrong length are left out, since the crate
reaches neither. 84 tests are valid: 83 deterministic ones, which are hedged signing with an all-zero
`rnd`, and one with a given `rnd`. The invalid test has a context of 256 bytes. Each line keeps the SHA-256
hash of the signature instead of the signature.

## ecdsa-p256-rfc6979-additional-data.txt

16 ECDSA P-256 signatures of a SHA-256 digest with the additional data `k'` of RFC 6979, Section 3.6, of 32
bytes, computed for this crate by a separate program written in plain Python from RFC 6979 and checked
against the P-256 and SHA-256 signatures of RFC 6979, Appendix A.2.5. No published vectors use the
additional data. Each signature was also verified by the program. One digest is larger than the group order
and two lines have additional data of zero bytes and of 0xff bytes.

## wycheproof-hkdf-sha512.txt

All 83 tests of `testvectors_v1/hkdf_sha512_test.json` of Project Wycheproof (C2SP/wycheproof) at commit
c0cfeee0654850a5f407628a00381e6e685227cd, with the SHA-256 hash
bb9a21f4e86041caf5d7792b030349f8ff289087f195b2fbc0fc0afc39deca6f. The 3 invalid tests ask for more
than `255 * 64` bytes of output. Project Wycheproof is distributed under the Apache License 2.0.

## wycheproof-aes256gcm.txt

The 66 tests of `testvectors_v1/aes_gcm_test.json` of Project Wycheproof at the same commit
c0cfeee0654850a5f407628a00381e6e685227cd that use a key of 256 bits, an IV of 96 bits and a tag of 128
bits, the sizes of the vault. The source file has the SHA-256 hash
985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7, the same as in the library
evaluation. 39 tests are valid, and the 27 invalid ones change the tag.

## argon2id.txt and vault.txt

Values computed for this crate by a separate program written from the specifications: Argon2id in plain
Python from RFC 9106, checked against the Argon2id vector of RFC 9106, Section 5.3, and AES-256-GCM of
the Python package `cryptography`.

* `argon2id.txt` has 5 keys of Argon2id with K and X empty and T = 32, with memory from 32 to 4,096 KiB,
  so segments are shorter and longer than one block of 128 addresses.
* `vault.txt` has 2 vaults of version 1: one with the written parameters and an ASCII password, and one
  with m = 65,540, t = 4 and p = 5 and a password with letters outside ASCII in Normalization Form C.
