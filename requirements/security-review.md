# Security review of Core

This review was made inside the project on 14 December 2026, before version 0.1.0. It is not an external audit. It covers `quansium-core`, `quansium-wasm`, the TypeScript wrapper and the parts of the libraries that handle secrets, in the versions of `Cargo.lock`.

## Findings

All findings are fixed in the change that adds this report.

| Number | Finding | Risk | Fix |
| --- | --- | --- | --- |
| 1 | After an operation, copies of secrets stayed on the stack in the memory of the module: the master secret, the seeds of the recovery key, the P-256 private key and the ECDSA nonce | Someone who can read the memory of the instance, also after the wallet was locked, gets the keys | Every export that reaches a secret erases the stack that it used, [decision 0080](https://github.com/Quansium/docs/blob/main/decisions/0080-erase-the-stack.md) |
| 2 | The ECDSA nonce was inverted without a mask, and the private key was used without a mask in the equation of the signature | No dependence of the time was found, but the engine of the browser makes the machine code, and a part of many nonces is enough to compute the private key | Both are used only as a product with a random mask, [decision 0081](https://github.com/Quansium/docs/blob/main/decisions/0081-mask-the-inverse-of-the-nonce.md) |
| 3 | The wrapper accepted strings, lists and other arrays where bytes are required, and JavaScript converted them | Core could sign another call data than the caller meant | Only `Uint8Array` is accepted |
| 4 | After a trap, a new instance counted its sessions from 1 again | An old handle could reach a new session, also one of another wallet | A handle is never returned twice by the same `Core` |
| 5 | After a trap, the memory of the stopped instance was left as it was | It contained the secrets of all open sessions | The wrapper overwrites it |
| 6 | An exhausted call stack of JavaScript was not handled like a trap | The instance could go on in an undefined state | It is replaced as after a trap |

Tests cover the fixes of findings 1, 3, 4, 5 and 6. For finding 2, tests show that the signatures are still those of `p256`.

## Erasure of secrets

* The secret types erase their memory when they are dropped. The backends erase their keys, seeds and states, with the features `zeroize` of their crates.
* Erasing variables does not reach the copies that the compiler makes when it moves or returns values. They were found by a search of the whole linear memory of the module after each operation.
* `typescript/test/memory.test.mjs` repeats this search in every test run. It looks for the secrets, the keys derived from them, the password, the vault key and the random values and masks of a signature, in the order of their bytes and reversed. It also checks that every byte of the stack that an operation changed is zero.
* The 64 MiB of Argon2id are erased after use.

What remains:

* Strings of JavaScript with a password or a phrase cannot be overwritten. The [design](https://github.com/Quansium/docs/blob/main/architecture/core.md) states this limit.
* The engine can keep values in registers and on its own stack. WebAssembly has no way to erase them.
* In native programs `quansium-core` erases its variables and those of the backends, but copies on the stack can remain. The documentation of the crate states this limit. The wallet uses the WebAssembly module.

## Constant time

| Code | Result |
| --- | --- |
| Multiplication of the P-256 base point | The digits of the scalar select points by reading the whole table, without branches. Both scalars are random through the mask. The scalar multiplications in variable time of `p256` are not used with secrets. |
| Inversion in P-256 | `crypto-bigint` does a fixed number of steps without branches on the value. The nonce is masked before it. |
| Reduction of scalars | Additions and subtractions with masks, without branches |
| RFC 6979 | A candidate outside the range is rejected with a branch. This shows only that a value that is never used was outside the range. |
| ML-DSA-65 | No divisions and no table lookups with secrets in the arithmetic. The number of signing attempts depends on rejected values by design of FIPS 204. |
| Phrases | A lookup reads the whole word list. The time depends on the lengths of the words, and so does the length of the phrase on the screen. |
| Argon2id | The second half of the first pass and the later passes read memory at addresses that depend on the password, by design of RFC 9106. |
| AES-256-GCM | The tag is compared in constant time. |

Division instructions take a time that depends on their inputs on many processors, and compilers for WebAssembly keep them. The module was searched for them. They occur in the computation of lengths, in formatting, in the verification and the expanded key, which use public data only, and in Argon2id, which chooses lanes from values that depend on the password by design. No other division has a secret input.

The statistical tests and their results are in [`timing/results`](../timing/results/README.md). They are repeated on the final code before the release.

## Masking of P-256

* The mask and the private key or nonce minus the mask are both uniformly distributed, so each multiplication alone shows nothing about the secret. Someone who could measure both multiplications of one signature separately and exactly would still learn about their sum. The wrapper gives only the time of the whole call.
* Every signature draws new masks. They are reduced from 48 random bytes, so their distribution differs from uniform by less than one part in 2^128.
* A failure of the random source ends the signature. Tests cover a failure at every draw.
* The signature is the same for every mask, and tests compare it with the library. Core verifies every signature before it releases it, so a fault in this code cannot release a wrong signature.

## Randomness and inputs

* All random values come from one source. A failure is kept, the buffer is set to zeros, and the operation ends with an error, also where a library ignores errors of the generator.
* Every vault gets a new salt and nonce, and the key is derived again. The parameters of a vault are checked before memory is allocated, and at most 1 GiB is allocated.
* The exports check null pointers and write outputs only on success. A buffer is erased before it is released.
* All parsers of untrusted input are fuzzed.

## Verification library

The review of December left out `quansium-verify`. It was added on 1 January 2027, on the code of version 0.1.0, and found no defect.

* The crate handles public data only and contains no `unsafe` code.
* The signature field, the encoding of user operations, the contexts and the recovery request were compared with the specifications and with the [account contracts](https://github.com/Quansium/contracts). Both sides check the same lengths, labels and encodings.
* The expanded key was compared with Algorithms 23, 30, 32 and 41 of FIPS 204. Keys are computed from the public key and never read from another party without a comparison.
* Reading a signature field checks that the P-256 key is on the curve and that `r` and `s` are in their range, before any signature is verified.
* The result of a verification depends on the commitment that the caller passes. The documentation states that it must be read from the account.
* The review of the account contracts is in the [`contracts` repository](https://github.com/Quansium/contracts/blob/main/security-review.md).

## Limits of this review

* It was made by the project itself. An external audit is planned before mainnet.
* The machine code that browsers make from the module was not read.
* Attacks with access to the hardware, such as power measurements or deliberate faults, were not examined.
