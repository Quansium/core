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

## wycheproof-hkdf-sha512.txt

All 83 tests of `testvectors_v1/hkdf_sha512_test.json` of Project Wycheproof (C2SP/wycheproof) at commit
c0cfeee0654850a5f407628a00381e6e685227cd, with the SHA-256 hash
bb9a21f4e86041caf5d7792b030349f8ff289087f195b2fbc0fc0afc39deca6f. The 3 invalid tests ask for more
than `255 * 64` bytes of output. Project Wycheproof is distributed under the Apache License 2.0.
