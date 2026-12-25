# Changelog

The crates `quansium-verify` and `quansium-core` and the npm package `@quansium/core` share one version and follow [Semantic Versioning](https://semver.org). Before 1.0, a new minor version can change interfaces.

## 0.1.0

The first release of Quansium Core.

* `quansium-verify`: the formats of the specifications and the verification of account signatures and recovery requests
* `quansium-core`: account keys and recovery keys, backup and recovery phrases, the vault, sessions and signing
* `@quansium/core`: the same functions for TypeScript, as a WebAssembly module without runtime dependencies

### Known limitations

* On the timing computer the time of the account key derivation depends on the master secret by up to 1.3 ns of about 2,250 ns natively and by up to 1.8 ns of about 4,150 ns in WebAssembly in Node.js, about five and six clock cycles. Natively the number of instructions and branches is the same for every master secret. The cause is not known. The difference is within the limits of [decision 0084](https://github.com/Quansium/docs/blob/main/decisions/0084-limits-for-timing-differences.md). See the [results](https://github.com/Quansium/core/blob/main/timing/results/README.md#runs-of-64-derivations).
