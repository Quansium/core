# Reference implementation

An implementation in Python of the formats of the [specifications](https://github.com/Quansium/docs/tree/main/specs), version 1, as set in [decision 0045](https://github.com/Quansium/docs/blob/main/decisions/0045-reference-implementation.md). It is written from the specifications, not from the code of Core, and checks every file of the [test vectors](../vectors). It handles only test inputs and is not part of any release.

| File | Content |
| --- | --- |
| [`quansium.py`](quansium.py) | Key derivation, phrases, vault, account keys, account signatures and recovery requests |
| [`expanded_key.py`](expanded_key.py) | The expanded ML-DSA-65 key, with the functions of FIPS 204 it needs |
| [`check_vectors.py`](check_vectors.py) | Checks the vector files: computes deterministic values, verifies signatures and expects each invalid case to be rejected for its reason |
| [`requirements.txt`](requirements.txt) | Packages pinned by hash |

## Libraries

The primitives come from other libraries than those of Core.

| Primitive | Library | License |
| --- | --- | --- |
| SHA-256, SHA-512, SHAKE128, SHAKE256 | `hashlib` of Python 3.14.10 | PSF-2.0 |
| Keccak-256 | `pycryptodome` 4.7.0 | BSD-2-Clause, Unlicense and MIT |
| HKDF-SHA-512, ECDSA P-256, AES-256-GCM | `cryptography` 51.0.1 | Apache-2.0 or BSD-3-Clause |
| Argon2id | `argon2-cffi` 25.1.0 | MIT |
| ML-DSA-65 key generation from a seed and verification | `dilithium-py` 1.5.1 | MIT |
| SLH-DSA-SHA2-192s key generation from seeds and verification | `slh-dsa` 0.2.5, the wheel in pure Python | LGPL-3.0-or-later |

* `cffi`, `pycparser` and `argon2-cffi-bindings` are dependencies of these packages.
* `slh-dsa` is installed only to run the checks. No code of it is part of this repository or of a release of Core.
* The key generation of SLH-DSA from given seeds uses the lower level functions of `slh-dsa`, because its interface generates random seeds.
* The DER encoding of ECDSA signatures, the checks of P-256 public keys and the expanded key are written here from the specifications, so that they do not depend on how lenient a library is.

## Use

```sh
cd reference
python -m pip install --require-hashes --only-binary :all: --no-deps -r requirements.txt
python check_vectors.py
```

The script prints one line for each group of cases and exits with status 1 if any case differs. Continuous integration runs it with Python 3.14.10.
