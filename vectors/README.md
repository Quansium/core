# Test vectors

Test vectors of the [specifications](https://github.com/Quansium/docs/tree/main/specs), one file for each specification and its version. Core produces them with fixed inputs in place of random values, through code of its tests that is not part of the public interface, as set in the [design of Core](https://github.com/Quansium/docs/blob/main/architecture/core.md#test-vectors-of-the-project).

| File | Specification |
| --- | --- |
| [`account-keys-v1.json`](account-keys-v1.json) | Account keys, version 1 |
| [`account-signatures-v1.json`](account-signatures-v1.json) | Account signatures, version 1 |
| [`key-derivation-v1.json`](key-derivation-v1.json) | Key derivation, version 1 |
| [`phrases-v1.json`](phrases-v1.json) | Phrases, version 1 |
| [`recovery-request-v1.json`](recovery-request-v1.json) | Recovery request, version 1 |
| [`vault-v1.json`](vault-v1.json) | Vault, version 1 |

## Format

* Each file is a JSON object with the members `specification`, `version` and `description`, followed by groups of cases. Each group is an array of objects.
* Byte strings are lowercase hexadecimal without a prefix. An empty string is an empty byte string.
* Chain IDs and counters are decimal strings, because they can reach `2^53` and more, beyond the integers that every JSON parser reads exactly. Account indexes, key indexes and the parameters of Argon2id are JSON numbers.
* Cases of groups whose names begin with `invalid`, and the group `invalid` itself, must be rejected. Their member `reason` names the reason, and `comment` describes the change from a valid case.
* Valid cases include intermediate values, such as `info` of HKDF, the context and the representative `M'`, so that an implementation can find where it differs.
* Signatures were made with fixed random values. Implementations verify them and do not need to reproduce them.

| Reason | Meaning | Code of Core |
| --- | --- | --- |
| `invalid-length` | A byte string does not have the length of its type | 1001 |
| `invalid-paymaster-signature-length` | The paymaster signature does not fit into `paymasterAndData` | 1003 |
| `invalid-public-key` | A public key is not valid for its algorithm | 1004 |
| `unsupported-version` | The version of the signature field is not supported | 1005 |
| `invalid-signature-encoding` | The ECDSA signature is not the minimal DER encoding of `r` and `s` in `[1, n - 1]` | 1006 |
| `commitment-mismatch` | The keys in the signature field do not match the commitment | 1007 |
| `key-mismatch` | The expanded key is not the expanded key of the given ML-DSA-65 public key | 1008 |
| `invalid-signature` | A component of the signature is not valid | 1009 |
| `other-wallet` | The phrase is a BIP-39 phrase of another wallet | 2003 |
| `word-count` | The phrase does not have 25 words | 2004 |
| `unknown-word` | A word is not in the word list | 2005 |
| `unknown-version` | The phrase or the vault has another version of its format | 2006 for phrases, 2011 for vaults |
| `mistyped` | The checksum of the phrase matches neither kind | 2007 |
| `both-kinds` | The checksum of the phrase matches both kinds | 2008 |
| `recovery-phrase-not-expected` | A recovery phrase where a backup phrase is expected | 2009 |
| `backup-phrase-not-expected` | A backup phrase where a recovery phrase is expected | 2010 |
| `cannot-open` | The vault cannot be opened | 2012 |

## Use

* The test `the_vectors_match_the_files` of `quansium-core` checks that Core accepts every valid case, rejects every invalid case for its reason and produces exactly these files. After a change of a format, `QUANSIUM_WRITE_VECTORS=1 cargo test -p quansium-core --lib vectors` writes them again.
* The tests of the TypeScript package check the files through the public interface in Node.js and in browsers.
* The [reference implementation](../reference) in Python checks every case independently of Core.
