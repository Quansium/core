# Quansium Core

Cryptographic engine and SDK of [Quansium](https://github.com/Quansium), a post-quantum security project built for Elysium.

Version 0.1.0 is the first release. It is experimental, and the interfaces can change in every release before 1.0. The engine is described in the [design of Core](https://github.com/Quansium/docs/blob/main/architecture/core.md). The evaluation of cryptographic libraries from phase 1 stays in this repository, as set in [decision 0030](https://github.com/Quansium/docs/blob/main/decisions/0030-library-evaluation.md).

## Contents

| Path | Description |
| --- | --- |
| [`crates/quansium-verify`](crates/quansium-verify) | Formats of the specifications and verification of signatures, without secret interfaces |
| [`crates/quansium-core`](crates/quansium-core) | Key derivation, phrases, vault, sessions and signing |
| [`crates/quansium-wasm`](crates/quansium-wasm) | Exports for WebAssembly, used only by the TypeScript package and not published |
| [`requirements`](requirements) | The requirements of Core with the tests and reviews that cover them, and the security review |
| [`vectors`](vectors) | Test vectors of the specifications, produced by Core |
| [`reference`](reference) | Reference implementation in Python that checks the test vectors |
| [`fuzz`](fuzz) | Fuzz targets for the parsers of untrusted input |
| [`timing`](timing) | Statistical timing tests of Core and of the evaluation on a dedicated machine |
| [`typescript`](typescript) | The TypeScript package `@quansium/core`: the WebAssembly module and its wrapper |
| [`evaluation`](evaluation) | Comparison of candidate libraries for ML-DSA, SLH-DSA, ML-KEM, ECDSA P-256 and symmetric primitives |

## Packages

| Package | Registry | Install |
| --- | --- | --- |
| [`quansium-verify`](https://crates.io/crates/quansium-verify) | crates.io | `cargo add quansium-verify` |
| [`quansium-core`](https://crates.io/crates/quansium-core) | crates.io | `cargo add quansium-core` |
| [`@quansium/core`](https://www.npmjs.com/package/@quansium/core) | npm | `npm install @quansium/core` |

## Build

The toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml).

```sh
cargo test --workspace --all-features
sh typescript/scripts/build-module.sh
```

`build-module.sh` builds the WebAssembly module of the TypeScript package and prints its SHA-256. On Linux the same commit gives the same bytes in every directory, and CI compares two builds.

The TypeScript package needs Node.js 22 or later. Its build runs `build-module.sh`, which needs cargo and a POSIX shell.

```sh
cd typescript
npm ci --ignore-scripts
npm run build
npm test
npx playwright install chromium firefox webkit
npm run test:browsers
```

The same tests run in Node.js and, through Playwright, in Chromium, Firefox and WebKit. CI runs them in Node.js 22, 24 and 26.

The reference implementation needs Python 3.14. It checks the test vectors, which `cargo test` compares with the values of Core.

```sh
cd reference
python -m pip install --require-hashes --only-binary :all: --no-deps -r requirements.txt
python check_vectors.py
```

## Releases

A version tag starts the workflow `release`. It runs all tests, builds the WebAssembly module twice, compares the results and waits for an approval before it publishes. The npm package needs a second approval on npm. The process is set in decisions [0047](https://github.com/Quansium/docs/blob/main/decisions/0047-release-publication.md) and [0079](https://github.com/Quansium/docs/blob/main/decisions/0079-npm-staged-publishing.md). The steps are in [RELEASING.md](RELEASING.md), and the changes of each version in [CHANGELOG.md](CHANGELOG.md).

## Disclaimer

Quansium is an independent project. It is not affiliated with, endorsed by or sponsored by Kinetiq or the Elysium network. The code in this repository has not been audited and must not be used to protect assets.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Third-party libraries keep their own licenses.
