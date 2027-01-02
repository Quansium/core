# Fuzzing

Fuzz targets for the parsers of untrusted input of Core, as set in the [design of Core](https://github.com/Quansium/docs/blob/main/architecture/core.md#fuzzing) and required by CORE-304. They use [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) 0.13.2 and libFuzzer with the nightly toolchain pinned in [`rust-toolchain.toml`](rust-toolchain.toml).

| Target | Input | Checks besides the absence of a panic |
| --- | --- | --- |
| `signature_field` | Signature field of account signatures | A field that is read encodes back to the same bytes |
| `public_keys` | P-256, ML-DSA-65 and recovery public keys | A key that is read encodes back to the same bytes, and the expanded key is computed |
| `recovery_request` | Message `M` of a recovery request and a signature | A request that is read encodes back to the same bytes, and verification ends without a panic |
| `user_operation` | `paymasterAndData` of a user operation | Encoding and hashing agree on rejection, and the length of `M` stays within its bounds |
| `operation_content` | `callData` and `initCode` of a user operation | An input that is read equals the strict encoding of its content |
| `phrase` | Backup phrase or recovery phrase | No phrase is accepted as both kinds |
| `vault` | Vault, opened with a fixed password | Parameters of Argon2id above the written values but within the accepted ranges are skipped, because each costs seconds and up to 1 GiB |

* Key events are not parsed by Core. The wallet reads them through the SDK, whose parsers get their own targets.
* Every pull request runs each target for 30 seconds. The workflow [`fuzz`](../.github/workflows/fuzz.yml) runs each target for 30 minutes every week.
* The seeds of the corpus are the inputs of the [test vectors](../vectors) and calls of each function of an account. An input that caused a finding is added to `regressions/<target>` and runs in every pull request.

## Use

```sh
cd fuzz
cargo install --locked cargo-fuzz@0.13.2
sh run.sh 30 signature_field
```
