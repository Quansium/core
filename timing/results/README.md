# Results of the timing tests

Results of the tests described in [`timing/README.md`](../README.md), from December 2026. All runs took place on an AMD Ryzen 5 5500 booted into Linux, with one isolated core at a fixed 3.6 GHz. One clock cycle is about 0.28 ns. Each directory has the start of the run in UTC and the commit in its name, and contains the files that `run.sh` wrote. The logs are left out, because they contain only the output of the build and the paths of the machine.

A value is the largest absolute t of a test. The threshold is 4.5. Where a sign is given, a positive value means that the first class, the fixed input in most tests, is slower. The first run did not record signs and differences.

| Run | Tests | Repetitions |
| --- | --- | --- |
| [`20261208T153445Z`](20261208T153445Z-17338ed616e7) | Every test of Core and of the evaluation, native and in WebAssembly | 2 |
| [`20261209T170733Z`](20261209T170733Z-33ffc9e7481c) | Core, native, with the diagnostic tests | 3 |
| [`20261209T200553Z`](20261209T200553Z-6c9213da70b8) | Steps of the reduction, native | 5 |
| [`20261209T205044Z`](20261209T205044Z-e86b7e708392) | P-256 public key, WebAssembly | 5 |
| [`20261210T141326Z`](20261210T141326Z-a6c717cb6018) | Steps of the P-256 public key, WebAssembly | 3 |
| [`20261210T162327Z`](20261210T162327Z-37f572473f4e) | The same steps with the same private keys in every test, WebAssembly | 3 |
| [`20261210T195120Z`](20261210T195120Z-3af11d11f8fa) | Compilers of V8 | 3 |
| [`20261211T111154Z`](20261211T111154Z-1735fd25c844) | V8 without inlining | 3 |
| [`20261211T124819Z`](20261211T124819Z-cbe279829745) | Masked P-256 public key, WebAssembly | 3 |
| [`20261211T223935Z`](20261211T223935Z-f36c7ec1f2df) | Masked P-256 public key and ECDSA signing, WebAssembly | 3 |

No control of Core was above 3.7 in any of these runs.

## P-256 in WebAssembly

The time of the multiplication of the base point depended on its scalar, so the code was changed.

| Test | Commit | Values of t in each repetition |
| --- | --- | --- |
| Public key, fixed or random private key | `17338ed` | 5.1, 8.3, without signs |
| | `e86b7e7` | -15.7, -8.2, -15.1, +5.3, -6.3 |
| | `a6c717c` | -5.7, -12.6, -27.8 |
| | `37f5724` | -8.2, +8.8, -2.2 |
| Public key, two fixed private keys | `37f5724` | -20.0, -4.2, -6.7 |
| Scalar multiplication alone | `37f5724` | -3.3, -5.2, -8.8 |
| Two fixed private keys, default compilers of V8 | `3af11d1` | +14.4, -12.7, -1.4 |
| Two fixed private keys, only Liftoff | `3af11d1` | +0.6, +1.1, -0.8 |
| Two fixed private keys, only TurboFan | `3af11d1` | +1.4, -0.9, +2.8 |
| Two fixed private keys, without inlining | `1735fd2` | -6.0, -3.3, -8.5 |

* The differences of the means were up to 0.4 microseconds of about 0.6 milliseconds, far more than one clock cycle. The sign changed between repetitions.
* Natively the public key gave 7.5 and 1.2 in the first run, and 0.9, 1.2 and 2.6 in the second.
* Each of the two compilers of V8 alone gave no value above 3.3. The values appear only when V8 compiles with Liftoff first and replaces the code with that of TurboFan while it runs. Inlining is not the cause. The cause inside V8 is not known.

Since `cbe2798` the public key is the sum of two multiplications, one with a new random mask and one with the private key minus the mask. Since `f36c7ec` ECDSA signing multiplies only the nonce with the base point, and masks it in the same way. The time of each multiplication still depends on its scalar, but that scalar is random.

| Test | Before | With the mask, `cbe2798` | With the mask, `f36c7ec` |
| --- | --- | --- | --- |
| Public key, fixed or random private key | Up to 27.8 | -1.6, -1.0, +1.6 | +1.7, +1.3, +0.8 |
| Public key, another fixed private key | +1.7, +10.9, +5.0 | -1.1, -1.3, +2.2 | +1.0, +1.5, +0.9 |
| Public key, two fixed private keys | Up to 20.0 | -0.9, -0.8, +0.7 | +2.0, -1.4, -0.9 |
| ECDSA signing | 2.8, 6.0, and at `cbe2798` +4.2, +3.0, -6.0 | Not masked yet | +1.2, +0.9, +1.6 |
| Scalar multiplication alone, never masked | | -5.5, +6.3, -4.9 | -4.0, +3.0, +6.0 |

## P-256 private key reduction, native

The reduction gave 83.6 and 53.4 in the first run and 8.6, 8.8 and 10.2 in the second. The account key derivation, which contains it, gave 16.8 and 21.0, then 19.1, 16.8 and 2.7. Both meet the conditions of [decision 0077](https://github.com/Quansium/docs/blob/main/decisions/0077-timing-values-without-a-cause-in-the-code.md):

| Condition | Check |
| --- | --- |
| No branches and memory accesses that depend on secrets | Checked on the disassembly of the release build of the tests at `f36c7ec` for x86-64, with symbols kept. In the remainder of `crypto-bigint`, in HKDF and in SHA-512 every conditional jump and every index of a memory access depends on loop counters, lengths, the fixed divisor or the features of the processor. |
| Each step alone below the threshold | With zero or random inputs, the conversion to an integer stayed below 1.8, the remainder below 2.5, the addition and encoding below 1.7 and the erasure below 1.9 in five repetitions, while the whole reduction gave values from 21 to 117. HKDF alone gave 3.5, 2.0 and 7.8, with a difference below 0.1 ns. |
| Difference below one clock cycle | 0.07 to 0.09 ns for the reduction, and 0.03 to 0.22 ns for the account key derivation, with a fixed or a random input. The medians of both classes were equal. |
| A reference of the same kind | A chain of multiplications without branches was faster with zero operands in all five repetitions, by 0.09 to 0.12 ns, with values from 8.5 to 11.4. |

With zero or random inputs, the sign of the reduction changed between runs and within one run, with differences up to 0.75 ns. An input of zero bytes does not occur in use.

## Values to measure again

These values were above the threshold once or changed their sign, and the code or the test has not been measured since:

| Test | Values of t |
| --- | --- |
| ECDSA signing, native, before the mask | -5.2, +1.2, +4.9, with differences up to 10 ns of 0.44 ms |
| AES-256-GCM tag check, WebAssembly | 4.0, 9.3 |
| Account key derivation, WebAssembly | 6.1, 2.1 |

## Phrase checksum, native

The first run gave 73.0 and 91.7. The random class did more work before each measurement than the fixed class. With the same work in both classes, the second run gave 4.4, 3.1 and 3.7, and two fixed phrases gave 2.4, 1.9 and 2.1.

## Evaluation

The timing tests of the [evaluation](../../evaluation/README.md#timing-tests) ran twice in the first run, each time natively, natively with the portable libcrux implementation and in WebAssembly. They do not record signs and differences.

* `ml-kem` gave 7.1 and 0.6 natively for a fixed or a random secret vector, 4.6 and 0.9 in the portable build, which uses the same code of `ml-kem`, and 4.1 and 4.0 in WebAssembly. For two fixed secret vectors it gave 2.0, 0.8, 1.4 and 11.3 in the four native repetitions. No value repeated within a build.
* `fips203`, the backend chosen for ML-KEM-768 until the selection in phase 5, gave 10.7 and 21.8, and `libcrux-ml-kem` gave 7.8 and 21.0 natively for a fixed or a random secret vector. For two fixed secret vectors both were above 4.5 in all four native repetitions, up to 47.6.
* The decryption with `aes-gcm` and a wrong first or last byte of the tag gave 29.0 and 0.5, and 12.9 and 2.7 in the portable build.
* Two valid pools of ciphertexts, a control, gave values up to 5.1, so these tests also react to the choice of the fixed inputs.

ML-KEM is not part of the first release of Core. Its backend is selected again at the start of phase 5, and these values have to be examined with diagnostic tests before that.

## Success criteria

[`criteria-windows.json`](criteria-windows.json) holds the measurement of the [success criteria](https://github.com/Quansium/docs/blob/main/requirements/core.md) of Core in browsers with `typescript/bench/criteria.mjs`, at commit `f36c7ec` on the same computer under Windows, with 1,000 samples.

| Criterion | Limit | Chromium | Firefox | WebKit |
| --- | --- | --- | --- | --- |
| Hybrid signing of a user operation, 95th percentile | 25 ms | 6.3 ms | 10.0 ms | 7.5 ms |
| Hybrid verification of a user operation, 95th percentile | 5 ms | 1.7 ms | 1.4 ms | 1.6 ms |
| Size of the module with gzip | 250 kB | 170 kB | 170 kB | 170 kB |
