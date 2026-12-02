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

The libcrux crates are built with their portable implementation, which is also the one used in WebAssembly.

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

## Reproduction

Requirements: Rust through `rustup` and Python 3.12.

```sh
cd evaluation
python3 vectors/fetch.py
cargo run --release --bin correctness results/correctness.json
```
