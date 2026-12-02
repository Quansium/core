# Library evaluation

Each candidate library is wrapped in an adapter with a common interface per algorithm. Test vectors run unchanged against every candidate. The criteria follow decision 0030 of `Quansium/docs`.

## Candidates

| Algorithm | Crate | Version | License |
| --- | --- | --- | --- |
| ML-DSA-65 | [`ml-dsa`](https://crates.io/crates/ml-dsa) | 0.1.2 | Apache-2.0 or MIT |
| ML-DSA-65 | [`fips204`](https://crates.io/crates/fips204) | 0.5.0 | MIT or Apache-2.0 |
| ML-DSA-65 | [`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa) | 0.0.12 | Apache-2.0 |
| SLH-DSA-SHA2-192s | [`slh-dsa`](https://crates.io/crates/slh-dsa) | 0.2.0-rc.5 | Apache-2.0 or MIT |
| SLH-DSA-SHA2-192s | [`fips205`](https://crates.io/crates/fips205) | 0.5.0 | MIT or Apache-2.0 |
| ML-KEM-768 | [`ml-kem`](https://crates.io/crates/ml-kem) | 0.3.4 | Apache-2.0 or MIT |
| ML-KEM-768 | [`fips203`](https://crates.io/crates/fips203) | 0.5.0 | MIT or Apache-2.0 |
| ML-KEM-768 | [`libcrux-ml-kem`](https://crates.io/crates/libcrux-ml-kem) | 0.0.12 | Apache-2.0 |
| ECDSA P-256 | [`p256`](https://crates.io/crates/p256) | 0.14.0 | Apache-2.0 or MIT |
| SHA-2, HKDF | [`sha2`](https://crates.io/crates/sha2), [`hkdf`](https://crates.io/crates/hkdf) | 0.11.3, 0.13.0 | MIT or Apache-2.0 |
| Argon2id | [`argon2`](https://crates.io/crates/argon2) | 0.6.0 | MIT or Apache-2.0 |
| AES-256-GCM | [`aes-gcm`](https://crates.io/crates/aes-gcm) | 0.11.1 | Apache-2.0 or MIT |

On x86_64 the libcrux crates add an AVX2 implementation and select it at run time if the processor supports it. WebAssembly builds contain only the portable implementation. The vectors and the differential tests therefore run twice: once with the default build and once with `LIBCRUX_DISABLE_SIMD256=1`, which leaves only the portable implementation.

## Test vectors

| Source | Commit | Content |
| --- | --- | --- |
| [NIST ACVP](https://github.com/usnistgov/ACVP-Server) | `975de31eb83d87039ec88934fdc47d8c312b892d` | Key generation, signing, verification, encapsulation and decapsulation |
| [Wycheproof](https://github.com/C2SP/wycheproof) | `c0cfeee0654850a5f407628a00381e6e685227cd` | Edge cases and invalid inputs |
| [RFC 10073 vectors](https://github.com/lamps-wg/draft-composite-sigs) | `f0627ab34acfe1aee0abce4bee91ed2b577eab76` | Composite ML-DSA-65 with ECDSA P-256 |

`vectors/fetch.py` downloads the files and checks their SHA-256. Only the parameter sets used by Quansium are run. Pre-hash variants and signing with a precomputed message representative are not used by Quansium and are skipped.

## Results

[`results/correctness.json`](results/correctness.json) lists every suite and candidate. All candidates pass all ACVP vectors, the RFC 10073 vectors and all Wycheproof vectors for verification, key generation, encapsulation and decapsulation, with one exception:

| Vector | `ml-dsa` | `fips204` | `libcrux-ml-dsa` |
| --- | --- | --- | --- |
| Wycheproof ML-DSA-65 signing, expanded private key with coefficients out of range, tcId 56 and 57 | Panics | Rejects | Signs |

Quansium stores ML-DSA private keys as seeds, as set in decision 0024, so expanded private keys are not imported. These results are listed in `src/bin/correctness.rs` and the run fails if they change.

### Differential tests

[`results/differential.json`](results/differential.json) records the same random and malformed inputs sent to every candidate of an algorithm. Inputs come from SHA-512 in counter mode, so every run is identical.

| Algorithm | Keys | Cases |
| --- | --- | --- |
| ML-DSA-65 | 300 | Key generation, deterministic and hedged signing, verification of valid signatures, flipped bits, random hint sections, random signatures, random public keys, altered messages, a context of 256 bytes |
| ML-KEM-768 | 500 | Key generation, encapsulation, decapsulation, flipped bits in ciphertexts and keys, random ciphertexts and keys |
| SLH-DSA-SHA2-192s | 6 | Key generation, deterministic and hedged signing, verification, 20 flipped bits per signature, random signatures and public keys |

No candidate panicked. All results agree, with one difference: when a flipped bit gives a coefficient of at least q in an expanded ML-KEM private key, `fips203` rejects the key, while `ml-kem` and `libcrux-ml-kem` accept it. FIPS 203 decodes such a coefficient modulo q and requires only the hash check of the encapsulation key, so both behaviors meet the standard. This occurred in 10 of 500 cases.

### FIPS 204 errata

The [list of potential updates](https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx) of FIPS 204, last updated on 31 July 2026, raises the minimum limit of signing attempts in Table 3 from 814 to 821. The other entries correct wording and notation and do not change results.

| Candidate | Limit of signing attempts for ML-DSA-65 |
| --- | --- |
| `ml-dsa` | 13,107, the end of the 16 bit nonce range |
| `fips204` | 814 |
| `libcrux-ml-dsa` | 814 |

With 814 attempts, signing with a valid key fails with a probability of about 2^-254 instead of about 2^-256. A failure returns an error and does not produce an invalid signature.

### Timing tests

`src/timing.rs` and `wasm/bench.mjs` follow dudect: two classes of inputs are measured in a random interleaved order, and Welch's t-test compares them on the full sample and on samples cropped at five percentiles. The largest absolute t above 4.5 marks a suspected dependence. Before each measurement the input is copied into the same buffer, because inputs at different addresses produced large t values in early runs that had nothing to do with the code under test.

| Test | Classes |
| --- | --- |
| ML-KEM-768 decapsulation, control | The same pool of valid ciphertexts in both classes |
| ML-KEM-768 decapsulation, control | Two pools of valid ciphertexts |
| ML-KEM-768 decapsulation | Valid or random ciphertexts |
| ML-KEM-768 decapsulation | A fixed or a random secret vector s, with the same encapsulation key, hash and z |
| ML-KEM-768 decapsulation | Two different fixed secret vectors |
| ECDSA P-256 signing | A fixed or a random private key |
| AES-256-GCM decryption | Wrong first or wrong last tag byte, and a control with the same input |

ML-DSA and SLH-DSA signing are not tested this way. The number of attempts of the ML-DSA signing loop depends on the key and the message by design, and SLH-DSA signing takes too long for the required number of samples.

Results are in `results/timing-*.json` and `results/wasm-bench.json`. Native runs took place in a WSL2 virtual machine on an AMD Ryzen 5 5500, which also ran other work.

* `ml-kem`, `fips203`, `p256` and the controls stayed below 4.5 in the native runs with one million samples.
* The portable `libcrux-ml-kem` gave values from 2.4 to 46 for a fixed or random secret vector, and from 4.3 to 11.8 for two fixed secret vectors, in repeated native runs. In WebAssembly it gave 20.9 in a first run, with controls at 6.3 and 5.2, and 2.4 in a second run, with controls below 2.4. The differences of the medians are a few nanoseconds on 35 to 62 microseconds.
* AES-256-GCM gave values from 0.7 to 23 for the first or last tag byte in repeated runs, while its control stayed below 2.

These values are not reproducible between runs of the same test, so they cannot be attributed to the code on this machine. They do not rule out small secret-dependent differences. The tests have to be repeated on a dedicated machine with a pinned core and a fixed frequency before Core is released.

### Speed

Medians in microseconds, all on the same machine. Native values come from `src/bin/speed.rs`. WebAssembly values come from `wasm/bench.mjs` in Node.js 24 with V8 13.6, and from `wasm/browser.html` in Chromium 156 on Windows 11. Signing uses the same key and 256 different messages of 256 bytes in all of them, because the number of attempts of ML-DSA signing depends on the message.

| Operation | Candidate | Native | Native, portable libcrux | Node.js | Chromium |
| --- | --- | --- | --- | --- | --- |
| ML-DSA-65 key generation | `ml-dsa` | 401 | 371 | 1,116 | 1,170 |
| | `fips204` | 207 | 207 | 319 | 288 |
| | `libcrux-ml-dsa` | 48 | 96 | 121 | 118 |
| ML-DSA-65 signing | `ml-dsa` | 950 | 944 | 2,764 | 2,910 |
| | `fips204` | 416 | 413 | 565 | 575 |
| | `libcrux-ml-dsa` | 108 | 316 | 397 | 400 |
| ML-DSA-65 verification | `ml-dsa` | 200 | 198 | 586 | 608 |
| | `fips204` | 130 | 133 | 181 | 173 |
| | `libcrux-ml-dsa` | 52 | 98 | 125 | 122 |
| ML-KEM-768 decapsulation | `ml-kem` | 100 | 100 | 172 | 173 |
| | `fips203` | 59 | 59 | 91 | 92 |
| | `libcrux-ml-kem` | 19 | 34 | 62 | 63 |
| SLH-DSA-SHA2-192s signing | `slh-dsa` | 291,868 | 301,262 | 1,081,025 | 1,042,620 |
| | `fips205` | 538,513 | 567,791 | 2,078,137 | 1,989,425 |
| SLH-DSA-SHA2-192s verification | `slh-dsa` | 268 | 263 | 845 | 850 |
| | `fips205` | 427 | 454 | 1,512 | 1,440 |
| Argon2id, 64 MiB, 3 passes, 4 lanes | `argon2` | 115,520 | 120,968 | 144,704 | 147,895 |
| ECDSA P-256 signing | `p256` | 445 | 469 | Not built | Not built |

The columns for native runs come from separate builds, so values of candidates other than libcrux differ slightly between them.

Browsers round `performance.now()`. The page is served with the headers for cross-origin isolation, which gives Chromium a resolution of 5 microseconds. Operations whose duration does not depend on the input are timed in batches of at least one millisecond. ML-DSA signing is timed call by call, so its values are rounded to 5 microseconds. The page was not visible during the run, which can lower its priority. All Chromium values are within 10 percent of the Node.js values. Firefox and Safari were not measured.

### WebAssembly

`wasm/build.sh` builds one module per candidate for `wasm32-unknown-unknown` with `opt-level = 3`, link-time optimization and `panic = "abort"`. Each module contains key generation, signing or encapsulation, and verification or decapsulation. Every module reproduces the first NIST ACVP key generation vector and completes a round trip in Node.js and in Chromium. `wasm/suite.mjs` holds the checks and measurements for both.

| Module | Bytes | Bytes with gzip |
| --- | --- | --- |
| `ml-dsa` | 118,102 | 29,986 |
| `fips204` | 229,319 | 44,291 |
| `libcrux-ml-dsa` | 284,653 | 74,976 |
| `ml-kem` | 51,413 | 17,891 |
| `fips203` | 79,715 | 25,497 |
| `libcrux-ml-kem` | 185,316 | 50,955 |
| `slh-dsa` | 72,932 | 25,911 |
| `fips205` | 116,914 | 37,828 |
| `sha2`, `hkdf`, `argon2`, `aes-gcm` | 37,111 | 13,758 |

`p256` 0.14 does not build for `wasm32-unknown-unknown` with its default features, because `ecdsa` enables `rfc6979`, which enables `crypto-bigint` with `getrandom`. Core has to select a randomness source for browsers explicitly. ECDSA is therefore measured natively only.

## Reproduction

Requirements: Rust through `rustup`, Python 3.12 and Node.js 24.

```sh
cd evaluation
python3 vectors/fetch.py
cargo run --release --bin correctness results/correctness.json
cargo run --release --bin differential results/differential.json
cargo run --release --bin speed results/speed-native.json
cargo run --release --bin timing 1000000 results/timing-native.json
cd wasm
./build.sh
node bench.mjs 200000 ../results/wasm-bench.json
node serve.mjs
```

`serve.mjs` prints the address of `browser.html`. The page runs the checks and the speed measurements in a worker and offers the results as `wasm-browser.json`.

For the portable libcrux implementation, set `LIBCRUX_DISABLE_SIMD256=1` and use a separate `CARGO_TARGET_DIR`. The timing program takes a filter as a third argument, for example `"secret vector"`.
