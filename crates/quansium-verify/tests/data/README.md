# Test data

## acvp-mldsa65-sigver.txt and acvp-slhdsa-sha2-192s-sigver.txt

Signature verification tests of NIST ACVP from `gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json`
and `gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json` of the ACVP-Server repository
(usnistgov/ACVP-Server) at commit 975de31eb83d87039ec88934fdc47d8c312b892d. The source files have the
SHA-256 hashes 47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437 and
a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792, the same as in the
[library evaluation](../../../../evaluation/vectors/fetch.py).

The files keep all tests of one test group each, the groups with the external interface and pure
signatures that accounts use:

* group 3 of ML-DSA-65, 15 tests;
* group 21 of SLH-DSA-SHA2-192s, 14 tests.

## wycheproof-ecdsa-p256-sha256.txt

All 484 tests of `testvectors_v1/ecdsa_secp256r1_sha256_test.json` of Project Wycheproof (C2SP/wycheproof)
at commit c0cfeee0654850a5f407628a00381e6e685227cd, with the SHA-256 hash
182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332. The tests check the reading of DER
signatures and the verification of ECDSA on P-256 with SHA-256. Project Wycheproof is distributed under
the Apache License 2.0.

## rfc10073-mldsa65-ecdsa-p256-sha512.txt

The test vector of `id-MLDSA65-ECDSA-P256-SHA512` from Appendix E of RFC 10073, in the copy of
`src/testvectors.json` of the repository lamps-wg/draft-composite-sigs at commit
f0627ab34acfe1aee0abce4bee91ed2b577eab76 that the RFC references, with the SHA-256 hash
a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0. The file keeps the message `m`, the
context `ctx`, the composite public key `pk` and the signatures `s`, with an empty context, and
`sWithContext`, all in hex.

```text
Copyright (c) 2026 IETF Trust and the persons identified as authors of the code. All rights reserved.

Redistribution and use in source and binary forms, with or without modification, is permitted pursuant
to, and subject to the license terms contained in, the Revised BSD License set forth in Section 4.c of the
IETF Trust's Legal Provisions Relating to IETF Documents (https://trustee.ietf.org/license-info).
```

## mldsa65-expanded-keys.txt

Public keys of ML-DSA-65 with the SHA-256 hash of their expanded key K, as defined in the
specification of account keys. The test `expanded_key` computes K from each public key and compares
its hash.

The public keys come from two sources:

* the 15 keys of test group 3 of ML-DSA-65 in `gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json`
  of the NIST ACVP-Server repository (usnistgov/ACVP-Server);
* the keys of counts 0 to 9 of `PQCsignKAT_Dilithium3.rsp`, the known answer tests of ML-DSA-65 made
  by `ref/nistkat/PQCgenKAT_sign` of the reference implementation (pq-crystals/dilithium).

The expanded keys were computed independently by ETHDILITHIUM of ZKNoxHQ
(`test/KAT/mldsa65_vectors.json` at commit d46aa70004de4ef9cd39c37a14154189d258495a), and the file
keeps only their SHA-256 hash. Before the hash was taken, the first 32 bytes, the length word of the
last field and its 64 bytes, `SHAKE256(pk, 64)`, were checked against the specification.

ETHDILITHIUM is distributed under the following licence:

```text
MIT License

Copyright (c) 2025 ZKNoxHQ

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## recovery-requests.txt

Recovery requests as defined in the specification of the recovery request, signed with
SLH-DSA-SHA2-192s by `fips205` 0.5.0. The recovery key comes from `keygen_from_seed` with the 24 byte
seeds `SK.seed`, `SK.prf` and `PK.seed` filled with the bytes `01`, `02` and `03`, and signing is hedged
with the bytes `5a` in place of randomness.

The file has two valid requests. In the second, the chain ID and the counter use all eight bytes of
their encoding. Two invalid requests are signed with the context of a configuration signature and with
an empty context, which verification must reject.

The ignored test `the_vectors_are_reproducible` in `tests/recovery_request.rs`, best run with
`--release`, signs the requests again, compares them with this file and writes the generated file to
the target directory.
