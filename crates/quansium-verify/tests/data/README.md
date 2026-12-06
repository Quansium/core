# Test data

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
