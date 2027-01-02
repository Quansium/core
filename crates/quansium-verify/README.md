# quansium-verify

Formats and signature verification of [Quansium](https://quansium.xyz), a post-quantum security project built for Elysium.

This is an experimental release. The code has not been audited and must not be used to protect assets. Interfaces can change in every release before 1.0.

Quansium is an independent project. It is not affiliated with, endorsed by or sponsored by Kinetiq or the Elysium network.

## Contents

* Chains, contexts, the encoding of user operations, key commitments, events and account addresses of the [specifications](https://github.com/Quansium/docs/blob/main/specs/README.md)
* The content of user operations: what an account does, what it can cost and who pays, to be shown before signing
* Verification of account signatures, which combine ML-DSA-65 of FIPS 204 and ECDSA P-256 as in RFC 10073
* Verification of recovery requests, signed with SLH-DSA-SHA2-192s of FIPS 205

The crate holds no secret types and uses no randomness. Signing and key derivation are in [`quansium-core`](https://crates.io/crates/quansium-core). It works without the standard library and needs an allocator. The feature `std` is off by default.

## Example

```rust
use quansium_verify::{Address, Context, Error, KeyCommitment, MlDsaPublicKey, Purpose, SignatureField, message_sha512};

/// Checks the signature of an account over the hash that an application passes to `isValidSignature`.
fn verify_message(
    chain_id: u64,
    account: &Address,
    commitment: &KeyCommitment,
    public_key: &MlDsaPublicKey,
    hash: &[u8; 32],
    signature: &[u8],
) -> Result<(), Error> {
    let context = Context::new(Purpose::Message, chain_id, account);
    SignatureField::try_from(signature)?.verify(commitment, public_key, &context, &message_sha512(hash))
}
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Third-party libraries keep their own licenses.
