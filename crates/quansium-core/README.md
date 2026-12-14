# quansium-core

Key derivation, phrases, vault, sessions and signing of [Quansium](https://quansium.xyz), a post-quantum security project built for Elysium.

This is an experimental release. The code has not been audited and must not be used to protect assets. Interfaces can change in every release before 1.0.

Quansium is an independent project. It is not affiliated with, endorsed by or sponsored by Kinetiq or the Elysium network.

## Contents

* Account keys and the recovery key, derived from a master secret and a recovery secret
* Backup phrases and recovery phrases of 25 words
* The vault, which encrypts the master secret with AES-256-GCM and a key from Argon2id
* Account signatures that combine ML-DSA-65 of FIPS 204 and ECDSA P-256 as in RFC 10073, and recovery requests signed with SLH-DSA-SHA2-192s of FIPS 205

The formats are set in the [specifications](https://github.com/Quansium/docs/blob/main/specs/README.md), and verification is in [`quansium-verify`](https://crates.io/crates/quansium-verify). Every signature is verified before it is returned. The crate works without the standard library and needs an allocator and a source of randomness through `getrandom`. The feature `std` is off by default.

## Example

```rust
use quansium_core::{AccountKeyId, Error, MasterSecret};
use quansium_verify::{Address, Context, Purpose, SignatureField, chains::ELYSIUM_TESTNET, message_sha512};

fn main() -> Result<(), Error> {
    let (secret, _backup_phrase) = MasterSecret::generate()?;
    let key = AccountKeyId { chain_id: ELYSIUM_TESTNET, account_index: 0, key_index: 0 };
    let public_key = secret.account_public_key(&key)?;

    let account = Address::new([0x11; 20]);
    let hash = [0x22; 32];
    let signature = secret.sign_message(&key, &account, &hash)?;

    let context = Context::new(Purpose::Message, ELYSIUM_TESTNET, &account);
    SignatureField::try_from(signature.as_slice())?.verify(
        public_key.commitment(),
        public_key.mldsa_public_key(),
        &context,
        &message_sha512(&hash),
    )?;
    Ok(())
}
```

## Tests

The published crate contains its tests and their data. The comparison with the [test vectors](https://github.com/Quansium/core/tree/main/vectors) of the project runs only in the repository.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Third-party libraries keep their own licenses. The word list of BIP-39 is under the MIT License, see `data/README.md`.
