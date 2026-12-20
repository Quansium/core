# Changelog

The crates `quansium-verify` and `quansium-core` and the npm package `@quansium/core` share one version and follow [Semantic Versioning](https://semver.org). Before 1.0, a new minor version can change interfaces.

## 0.1.0

The first release of Quansium Core.

* `quansium-verify`: the formats of the specifications and the verification of account signatures and recovery requests
* `quansium-core`: account keys and recovery keys, backup and recovery phrases, the vault, sessions and signing
* `@quansium/core`: the same functions for TypeScript, as a WebAssembly module without runtime dependencies

### Known limitations

* Native builds: on the timing computer the time of the account key derivation differs between a fixed and a random master secret by less than one clock cycle, at most 0.18 ns. HKDF-SHA-512 alone differs between two fixed master secrets by up to 0.86 ns, about three clock cycles. Both depend on where the compiled code lies, and the cause in the processor is not known. See [decision 0082](https://github.com/Quansium/docs/blob/main/decisions/0082-native-timing-value-follows-code-placement.md) and the [results](https://github.com/Quansium/core/blob/main/timing/results/README.md#alignment-of-the-code). In WebAssembly, which the wallet uses, no operation showed a repeated value.
