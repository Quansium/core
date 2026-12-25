# Requirements of Core and their evidence

This list connects every MUST requirement of [Core](https://github.com/Quansium/docs/blob/main/requirements/core.md) with the tests, checks and reviews that cover it. The requirements are shortened here, and the linked document is binding.

* A name in the column Evidence is a test, a CI job or step, or a line of code. `python3 requirements/check.py` fails if a requirement is missing or if a name no longer exists in its file, and CI runs it for every change.
* The tests run in CI on every pull request, except the timing tests, which run on a dedicated computer before every release.

| Status | Meaning |
| --- | --- |
| Covered | Tests, checks or a documented review cover the requirement |
| Phase 5 | The function is added with the privacy module |

| Requirement | Subject | Evidence | Status |
| --- | --- | --- | --- |
| CORE-001 | Hedged ML-DSA of FIPS 204 | [`ml_dsa_65_passes_the_acvp_key_generation_vectors`](../crates/quansium-core/src/backend.rs), [`ml_dsa_65_signs_the_wycheproof_vectors`](../crates/quansium-core/src/backend.rs), [`ml_dsa_65_passes_the_acvp_vectors`](../crates/quansium-verify/src/backend.rs), [`signing_is_hedged`](../crates/quansium-core/src/signing.rs) | Covered |
| CORE-002 | Hedged SLH-DSA of FIPS 205 | [`slh_dsa_passes_the_acvp_key_generation_vectors`](../crates/quansium-core/src/backend.rs), [`slh_dsa_signs_the_acvp_vectors`](../crates/quansium-core/src/backend.rs), [`slh_dsa_passes_the_acvp_vectors`](../crates/quansium-verify/src/backend.rs), [`signing_is_hedged`](../crates/quansium-core/src/signing.rs) | Covered |
| CORE-003 | ML-KEM of FIPS 203 | Added with the privacy module, [decision 0059](https://github.com/Quansium/docs/blob/main/decisions/0059-encryption-in-phase-5.md) | Phase 5 |
| CORE-004 | Hybrid signature, valid only with both components | [`changed_components_fail`](../crates/quansium-verify/tests/signature_field.rs), [`the_vectors_match_the_files`](../crates/quansium-core/src/vectors.rs), [`reference`](../.github/workflows/ci.yml) | Covered |
| CORE-005 | Hybrid key encapsulation | Added with the privacy module, [decision 0059](https://github.com/Quansium/docs/blob/main/decisions/0059-encryption-in-phase-5.md) | Phase 5 |
| CORE-006 | No signature with a missing component | The signature field has a fixed place for both components, and no function signs with one of them. [Review](#core-006), [`an_account_signature_that_does_not_verify_is_withheld`](../crates/quansium-core/src/signing.rs), [`changed_components_fail`](../crates/quansium-verify/tests/signature_field.rs) | Covered |
| CORE-007 | Binding to purpose, chain and account | [`signatures_verify_for_their_purpose_chain_and_account_only`](../crates/quansium-core/src/signing.rs), [`purposes_select_their_labels`](../crates/quansium-verify/src/context.rs), [`signs and verifies user operations for their purpose only`](../typescript/test/suite.mjs) | Covered |
| CORE-008 | Deterministic account keys from 256 bits of entropy | [`account_keys_match_the_independent_values`](../crates/quansium-core/src/derivation.rs), [`LEN: usize = 32`](../crates/quansium-core/src/secret.rs), [`the_vectors_match_the_files`](../crates/quansium-core/src/vectors.rs), [`reference`](../.github/workflows/ci.yml) | Covered |
| CORE-009 | Derivation with symmetric primitives and separate domains | [`every_field_of_the_id_changes_the_key`](../crates/quansium-core/src/derivation.rs), [`info_layout`](../crates/quansium-core/src/derivation.rs), [`the_two_secrets_derive_apart`](../crates/quansium-core/src/derivation.rs) | Covered |
| CORE-010 | Backup phrase that detects errors | [`restores_each_kind`](../crates/quansium-core/src/phrase.rs), [`rejects_a_mistyped_phrase`](../crates/quansium-core/src/phrase.rs), [`rejects_unknown_words`](../crates/quansium-core/src/phrase.rs) | Covered |
| CORE-011 | Authenticated, versioned vault with a memory-hard function | [`vaults_match_the_independent_values`](../crates/quansium-core/src/vault.rs), [`a_changed_byte_in_any_part_of_the_vault_is_rejected`](../crates/quansium-core/src/vault.rs), [`argon2_matches_the_argon2id_vector_of_rfc_9106`](../crates/quansium-core/src/backend.rs), [`reference`](../.github/workflows/ci.yml) | Covered |
| CORE-012 | Recovery keys from independent entropy | [`generates_phrases_that_restore_their_secret`](../crates/quansium-core/src/phrase.rs), [`the_two_secrets_derive_apart`](../crates/quansium-core/src/derivation.rs), [Review](#core-012) | Covered |
| CORE-013 | Canonical, versioned formats that identify their algorithms | [`match_the_specifications`](../crates/quansium-core/src/labels.rs), [`match_the_specifications`](../crates/quansium-verify/src/labels.rs), [`the_vectors_match_the_files`](../crates/quansium-core/src/vectors.rs), [Review](#core-013) | Covered |
| CORE-014 | Strict parsers | [`rejects_unknown_versions`](../crates/quansium-core/src/phrase.rs), [`rejects_other_word_counts`](../crates/quansium-core/src/phrase.rs), [`headers_outside_the_specification_are_rejected`](../crates/quansium-core/src/vault.rs), [`encodings_that_are_not_minimal_are_rejected`](../crates/quansium-verify/src/ecdsa.rs), [`messages_of_other_lengths_are_rejected`](../crates/quansium-verify/src/recovery.rs), [`fuzz`](../.github/workflows/ci.yml) | Covered |
| CORE-015 | New algorithms without a new meaning of identifiers | [`info_layout`](../crates/quansium-core/src/derivation.rs), [Review](#core-015) | Covered |
| CORE-016 | Verification without secret key interfaces | `quansium-verify` is a crate of its own that does not depend on `quansium-core`. [Review](#core-016) | Covered |
| CORE-017 | Parameter sets of at least category 3 | [Review](#core-017) | Covered |
| CORE-018 | No signature over only a foreign 256 bit digest without a record | [`sha512_hashes_the_encoding`](../crates/quansium-verify/src/operation.rs), ERC-1271 messages are the documented exception of [decision 0023](https://github.com/Quansium/docs/blob/main/decisions/0023-composite-signature.md) | Covered |
| CORE-019 | Composite signature of RFC 10073 | [`rfc_10073_vector`](../crates/quansium-verify/src/composite.rs), [`the_representative_follows_rfc_10073`](../crates/quansium-core/src/signing.rs), [`reference`](../.github/workflows/ci.yml) | Covered |
| CORE-020 | HKDF-SHA-512 with a distinct `info` for each key | [`hkdf_sha512_passes_the_wycheproof_vectors`](../crates/quansium-core/src/backend.rs), [`info_layout`](../crates/quansium-core/src/derivation.rs), [`every_field_of_the_id_changes_the_key`](../crates/quansium-core/src/derivation.rs) | Covered |
| CORE-021 | Phrase of 25 words, other formats rejected | [`encodes_as_the_specification`](../crates/quansium-core/src/phrase.rs), [`detects_phrases_of_other_wallets`](../crates/quansium-core/src/phrase.rs), [`rejects_other_word_counts`](../crates/quansium-core/src/phrase.rs) | Covered |
| CORE-022 | Argon2id and AES-256-GCM with the set parameters | [`the_header_has_the_layout_of_the_specification`](../crates/quansium-core/src/vault.rs), [`parameters_are_checked_against_the_accepted_ranges`](../crates/quansium-core/src/vault.rs), [`aes_256_gcm_passes_the_wycheproof_vectors`](../crates/quansium-core/src/backend.rs) | Covered |
| CORE-023 | Recovery keys with SLH-DSA-SHA2-192s | [`recovery_key_matches_the_independent_values`](../crates/quansium-core/src/derivation.rs), [`recovery_requests_are_signed_with_the_recovery_key`](../crates/quansium-core/src/signing.rs), [`reference`](../.github/workflows/ci.yml) | Covered |
| CORE-101 | No own implementation of ML-DSA, SLH-DSA or ML-KEM on secret data | [Review](#core-101) | Covered |
| CORE-102 | Secret types that erase their memory and cannot be printed or copied | [`secret_types_erase_their_memory_on_drop`](../crates/quansium-core/src/secret.rs), [`compile_fail,E0599`](../crates/quansium-core/src/secret.rs), [`compile_fail,E0277`](../crates/quansium-core/src/secret.rs), [`a_phrase_erases_its_memory_on_drop`](../crates/quansium-core/src/phrase.rs), [`creating and restoring a session leave no secret`](../typescript/test/memory.test.mjs), [`writing and opening a vault leave no secret`](../typescript/test/memory.test.mjs), [`deriving an account key leaves no secret`](../typescript/test/memory.test.mjs), [`signing leaves no secret`](../typescript/test/memory.test.mjs), [`recovery leaves no secret`](../typescript/test/memory.test.mjs), [Review](security-review.md#erasure-of-secrets) | Covered |
| CORE-103 | No instructions or memory accesses that depend on secrets, measured time within limits | [Results of the timing tests](../timing/results/README.md), [`ecdsa_p256_signs_like_the_library_for_every_mask`](../crates/quansium-core/src/backend.rs), [Review](security-review.md#constant-time) | Covered |
| CORE-104 | Randomness of the platform, failure ends the operation | [`a_failed_random_source_ends_signing`](../crates/quansium-core/src/signing.rs), [`p256_public_key_needs_the_random_source`](../crates/quansium-core/src/derivation.rs), [`a_failure_is_kept_and_leaves_zeros`](../crates/quansium-core/src/random.rs), [`ends an operation when the random source fails`](../typescript/test/suite.mjs) | Covered |
| CORE-105 | Untrusted input causes no panic or unbounded allocation | Lints against code that can panic in [`Cargo.toml`](../Cargo.toml), [`fuzz`](../.github/workflows/ci.yml), [`parameters_are_checked_against_the_accepted_ranges`](../crates/quansium-core/src/vault.rs), [`null_pointers_return_an_invalid_argument`](../crates/quansium-wasm/src/ffi.rs) | Covered |
| CORE-106 | No `unsafe` outside the boundary | [`#![forbid(unsafe_code)]`](../crates/quansium-core/src/lib.rs), [`#![forbid(unsafe_code)]`](../crates/quansium-verify/src/lib.rs), [`undocumented_unsafe_blocks`](../Cargo.toml), [Review](#core-106) | Covered |
| CORE-107 | Replaceable backends | [`trait MlDsa65Signer`](../crates/quansium-core/src/backend.rs), [`trait MlDsa65Verifier`](../crates/quansium-verify/src/backend.rs), [`the_vectors_match_the_files`](../crates/quansium-core/src/vectors.rs), [Review](#core-107) | Covered |
| CORE-108 | Errors without secret data | [`messages_name_the_reason`](../crates/quansium-core/src/error.rs), [`messages_name_the_reason`](../crates/quansium-verify/src/error.rs), [Review](#core-108) | Covered |
| CORE-109 | Signatures verified before release | [`an_account_signature_that_does_not_verify_is_withheld`](../crates/quansium-core/src/signing.rs), [`a_recovery_signature_that_does_not_verify_is_withheld`](../crates/quansium-core/src/signing.rs) | Covered |
| CORE-201 | Rust and TypeScript | [`rust`](../.github/workflows/ci.yml), [`typescript`](../.github/workflows/ci.yml) | Covered |
| CORE-202 | Supported browsers and maintained Node.js releases | [`Test in Chromium, Firefox and WebKit`](../.github/workflows/ci.yml), [`Test in Node.js 22`](../.github/workflows/ci.yml), [`Test in Node.js 24`](../.github/workflows/ci.yml), [`Test in Node.js 26`](../.github/workflows/ci.yml) | Covered |
| CORE-203 | The same results in both languages | [`the_vectors_match_the_files`](../crates/quansium-core/src/vectors.rs), [`derives the keys of the key derivation vectors`](../typescript/test/suite.mjs), [`computes the values of the account key vectors`](../typescript/test/suite.mjs), [`opens the vaults of the vectors`](../typescript/test/suite.mjs), [`values_equal_those_of_the_typescript_tests`](../crates/quansium-wasm/src/api.rs) | Covered |
| CORE-204 | Secure defaults, no unsafe options | [Review](#core-204) | Covered |
| CORE-205 | Documentation of every public function | [`#![deny(missing_docs)]`](../crates/quansium-core/src/lib.rs), [`missing_errors_doc`](../Cargo.toml), [`documents every public declaration`](../typescript/test/documentation.test.mjs), [Review](#core-205) | Covered |
| CORE-206 | Chains 99901 and 99801 | [`chain_ids`](../crates/quansium-verify/src/chains.rs), [`names the chains`](../typescript/test/suite.mjs) | Covered |
| CORE-301 | Vectors of NIST ACVP | [`ml_dsa_65_passes_the_acvp_key_generation_vectors`](../crates/quansium-core/src/backend.rs), [`slh_dsa_signs_the_acvp_vectors`](../crates/quansium-core/src/backend.rs), [`ml_dsa_65_passes_the_acvp_vectors`](../crates/quansium-verify/src/backend.rs), [`slh_dsa_passes_the_acvp_vectors`](../crates/quansium-verify/src/backend.rs), [`evaluation`](../.github/workflows/ci.yml) | Covered |
| CORE-302 | Vectors of Wycheproof | [`ml_dsa_65_signs_the_wycheproof_vectors`](../crates/quansium-core/src/backend.rs), [`hkdf_sha512_passes_the_wycheproof_vectors`](../crates/quansium-core/src/backend.rs), [`aes_256_gcm_passes_the_wycheproof_vectors`](../crates/quansium-core/src/backend.rs), [`wycheproof_vectors`](../crates/quansium-verify/src/ecdsa.rs), [`evaluation`](../.github/workflows/ci.yml) | Covered |
| CORE-303 | Comparison with independent implementations | [`reference`](../.github/workflows/ci.yml), [`Run differential tests`](../.github/workflows/ci.yml), [`ecdsa_p256_signs_the_independent_values`](../crates/quansium-core/src/backend.rs) | Covered |
| CORE-304 | Fuzzing of every parser of untrusted input | [`fuzz`](../.github/workflows/ci.yml), Targets and their inputs in [`fuzz`](../fuzz/README.md) | Covered |
| CORE-305 | Tests natively and in browser engines | [`Test with all features`](../.github/workflows/ci.yml), [`Test in Chromium, Firefox and WebKit`](../.github/workflows/ci.yml) | Covered |
| CORE-306 | Statistical timing tests | [`fn timing`](../crates/quansium-core/src/timing.rs), [Results](../timing/results/README.md) natively and in WebAssembly | Covered |

## Reviews

These reviews cover what a test cannot show. They were made inside the project on 14 December 2026 for version 0.1.0, not by an external auditor, and are repeated when the code they describe changes.

The erasure of secrets, constant time and the boundary to JavaScript have a report of their own, the [security review](security-review.md).

### CORE-006

* `SignatureField` has no field that can be absent. Both public keys and both signatures have a fixed place, and the length of the field is checked when it is read.
* The public functions of `quansium-core` that sign for an account are `sign_operation`, `sign_configuration` and `sign_message`. All of them end in the same internal function, which signs with both components.
* The traits that sign with a single component are private to the crate.

### CORE-012

* `RecoverySecret::generate` draws 32 bytes from the random source of the platform. No function derives a recovery secret from a master secret, and none takes one as an input.
* The kinds of phrases are told apart by their checksum, so a backup phrase is rejected where a recovery phrase is expected.

### CORE-013

* Every format has a label of 14 bytes or a version number of its own: the labels of both crates end with the version, the signature field begins with a version byte, the input of key derivation begins with a version byte, and phrases begin with a version of three bits.
* The specification of each version names its algorithms. The input of key derivation also contains a number for the algorithm.
* Each value has one encoding. The vectors contain other encodings, which must be rejected.

### CORE-015

* A new algorithm gets a new number in key derivation or a new version of a format. The existing numbers and labels are constants with tests of their values, so a change of their meaning fails the tests and the comparison with the vectors.

### CORE-016

* `quansium-verify` has no dependency on `quansium-core`, holds no secret types and exports no function that signs or derives keys. The libraries below it contain signing code, which it does not export.

### CORE-017

* The only parameter sets in the code are ML-DSA-65 and SLH-DSA-SHA2-192s, both of category 3. No function selects another set.
* ECDSA P-256 is the classical component of the account signature and is not counted as post-quantum protection, as set in [decision 0020](https://github.com/Quansium/docs/blob/main/decisions/0020-security-level.md).

### CORE-101

* `quansium-core` calls `fips204` and `fips205` for every operation of ML-DSA and SLH-DSA.
* `quansium-verify` computes the expanded ML-DSA-65 key with code of the project. Its only input is the public key.
* The project computes the equation of the ECDSA signature with the scalars of `p256`, as set in [decision 0078](https://github.com/Quansium/docs/blob/main/decisions/0078-mask-p256-multiplications.md). The requirement does not name ECDSA.

### CORE-106

* `unsafe` is used only in `crates/quansium-wasm/src/ffi.rs`, the boundary to WebAssembly. The compiler forbids it in the other crates and denies it in the rest of this one.
* Every block states the conditions it relies on, and every `unsafe` function documents what its caller has to guarantee. Lints require both.

### CORE-107

* Every primitive is reached through a trait of the crate, and the backend is chosen in one place. The public types are byte arrays of the project and contain no type of a backend.
* The vectors fix the formats, so a new backend has to give the same bytes. The evaluation compares the backends with the other candidates on the same inputs.

### CORE-108

* The errors of both crates are enumerations without data, apart from the error of `quansium-verify` inside the one of `quansium-core`. Their messages are constant texts.
* All reasons why a vault cannot be opened give the same error, except an unknown version of the format, which is not secret.
* An error of a phrase does not say which word is wrong.

### CORE-204

* The only feature of the crates is `std`. No feature, variable or argument selects a backend, weaker parameters, a fixed source of randomness or deterministic signing.
* Fixed inputs in place of random values exist only in code that is compiled for tests.
* The vault is always written with the parameters of the specification. Vaults with lower parameters are rejected.
* Signing always verifies its result, and both languages have the same functions.
* Two conditions cannot be enforced by Core and are named in its documentation: the owner has to see what is signed, and the password has to be strong.

### CORE-205

* The compiler requires a description of every public item in Rust, and lints require a section on errors, panics and `unsafe` conditions.
* A test requires a description of every public declaration in TypeScript and the errors of every method.
* The security conditions were reviewed for every function that signs, verifies, writes a vault or returns a phrase.
