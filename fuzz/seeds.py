"""Writes the inputs of the test vectors in ../vectors as seeds of the corpus of each fuzz target.

Usage: python3 seeds.py, from the directory fuzz. The seeds go to corpus/<target>, which is not part of the
repository.
"""

import hashlib
import json
from pathlib import Path

here = Path(__file__).resolve().parent


def load(name: str) -> dict:
    return json.loads((here.parent / "vectors" / f"{name}-v1.json").read_text(encoding="utf-8"))


def cases(vectors: dict, *groups: str) -> list[dict]:
    return [case for group in groups for case in vectors.get(group, [])]


signatures = load("account-signatures")
keys = load("account-keys")
derivation = load("key-derivation")
phrases = load("phrases")
recovery = load("recovery-request")
vault = load("vault")

seeds: dict[str, list[bytes]] = {
    "signature_field": [
        bytes.fromhex(c["signatureField"]) for c in cases(signatures, "signatures", "invalidSignatures")
    ],
    "public_keys": [bytes.fromhex(c["p256PublicKey"]) for c in cases(keys, "accountKeys", "invalidP256PublicKeys")]
    + [bytes.fromhex(c["mldsaPublicKey"]) for c in cases(keys, "accountKeys")]
    + [bytes.fromhex(c["recoveryPublicKey"]) for c in cases(keys, "recoveryKeys")],
    "recovery_request": [
        bytes.fromhex(c["message"] + c["signature"]) for c in cases(recovery, "signatures")
    ],
    "user_operation": [
        bytes.fromhex(c["operation"]["paymasterAndData"])
        for c in cases(signatures, "operations", "invalidOperations")
    ],
    "phrase": [c["phrase"].encode() for c in cases(phrases, "valid", "invalid")]
    + [c["backupPhrase"].encode() for c in cases(derivation, "accountKeys")],
    "vault": [bytes.fromhex(c["vault"]) for c in cases(vault, "valid", "invalid")],
}

for target, inputs in seeds.items():
    directory = here / "corpus" / target
    directory.mkdir(parents=True, exist_ok=True)
    for data in inputs:
        (directory / hashlib.sha1(data).hexdigest()).write_bytes(data)
    print(f"{target}: {len(inputs)} seeds")
