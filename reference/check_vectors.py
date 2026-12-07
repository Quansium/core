"""Checks every file of core/vectors with the reference implementation, as set in decision 0045.

For deterministic steps the reference computes the same values. For signatures it verifies them. Invalid
cases must be rejected for the reason the file names. The script prints one line for each group and exits
with status 1 if any case differs.

Usage: python check_vectors.py [directory of the vector files]
"""

import json
import sys
from pathlib import Path

import quansium as q
from expanded_key import expanded_key

failures: list[str] = []


def b(text: str) -> bytes:
    return bytes.fromhex(text)


def expect(condition: bool, what: str) -> None:
    if not condition:
        failures.append(what)


def same(actual: bytes, expected: str, what: str) -> None:
    expect(actual.hex() == expected, f"{what}: computed {actual.hex()[:32]}..., file {expected[:32]}...")


def rejected(body, reason: str, what: str) -> None:
    try:
        body()
    except q.Rejected as error:
        expect(error.reason == reason, f"{what}: rejected as {error.reason}, file says {reason}")
        return
    failures.append(f"{what}: accepted, file says {reason}")


def group(name: str, cases: list, check) -> None:
    before = len(failures)
    for i, case in enumerate(cases):
        check(case, f"{name}[{i}] {case.get('comment', '')}".rstrip())
    print(f"  {name}: {len(cases)} cases, {'ok' if len(failures) == before else 'FAILED'}")


def header(v: dict, specification: str) -> None:
    expect(v["specification"] == specification and v["version"] == 1, f"{specification}: header")
    print(f"{specification}, version {v['version']}")


def key_derivation(v: dict) -> None:
    header(v, "key-derivation")

    def account_key(c, what):
        chain, account, key = int(c["chainId"]), c["accountIndex"], c["keyIndex"]
        secret = b(c["masterSecret"])
        expect(q.encode_phrase("backup", secret) == c["backupPhrase"], f"{what}: backup phrase")
        mldsa_info = q.account_key_info(q.ALGORITHM_MLDSA65, chain, account, key)
        p256_info = q.account_key_info(q.ALGORITHM_ECDSA_P256, chain, account, key)
        same(mldsa_info, c["mldsaInfo"], f"{what}: mldsaInfo")
        same(p256_info, c["p256Info"], f"{what}: p256Info")
        seed = q.account_okm(secret, mldsa_info, 32)
        x = q.account_okm(secret, p256_info, 48)
        same(seed, c["mldsaSeed"], f"{what}: mldsaSeed")
        same(x, c["p256Input"], f"{what}: p256Input")
        d = q.p256_private_key(x)
        same(d.to_bytes(32, "big"), c["p256PrivateKey"], f"{what}: p256PrivateKey")
        mldsa_pk = q.mldsa_public_key(seed)
        p256_pk = q.p256_public_key(d)
        same(mldsa_pk, c["mldsaPublicKey"], f"{what}: mldsaPublicKey")
        same(p256_pk, c["p256PublicKey"], f"{what}: p256PublicKey")
        same(q.key_commitment(expanded_key(mldsa_pk), p256_pk), c["commitment"], f"{what}: commitment")

    def reduction(c, what):
        d = q.p256_private_key(b(c["p256Input"]))
        same(d.to_bytes(32, "big"), c["p256PrivateKey"], f"{what}: p256PrivateKey")
        same(q.p256_public_key(d), c["p256PublicKey"], f"{what}: p256PublicKey")

    def recovery_key(c, what):
        secret = b(c["recoverySecret"])
        expect(q.encode_phrase("recovery", secret) == c["recoveryPhrase"], f"{what}: recovery phrase")
        same(q.u8(1) + q.u8(q.ALGORITHM_SLHDSA), c["recoveryInfo"], f"{what}: recoveryInfo")
        seeds = q.recovery_seeds(secret)
        same(seeds, c["seeds"], f"{what}: seeds")
        same(q.recovery_public_key(seeds), c["recoveryPublicKey"], f"{what}: recoveryPublicKey")

    group("accountKeys", v["accountKeys"], account_key)
    group("p256Reductions", v["p256Reductions"], reduction)
    group("recoveryKeys", v["recoveryKeys"], recovery_key)


def phrases(v: dict) -> None:
    header(v, "phrases")

    def valid(c, what):
        expect(q.encode_phrase(c["kind"], b(c["secret"])) == c["phrase"], f"{what}: encoding")
        try:
            same(q.parse_phrase(c["phrase"], c["kind"]), c["secret"], f"{what}: parsing")
        except q.Rejected as error:
            failures.append(f"{what}: rejected as {error.reason}")

    def invalid(c, what):
        rejected(lambda: q.parse_phrase(c["phrase"], c["expected"]), c["reason"], what)

    group("valid", v["valid"], valid)
    group("invalid", v["invalid"], invalid)


def vault(v: dict) -> None:
    header(v, "vault")

    def valid(c, what):
        password = b(c["password"])
        written = q.write_vault(b(c["masterSecret"]), password, c["m"], c["t"], c["p"], b(c["salt"]), b(c["nonce"]))
        same(written, c["vault"], f"{what}: vault")
        try:
            same(q.open_vault(b(c["vault"]), password), c["masterSecret"], f"{what}: opening")
        except q.Rejected as error:
            failures.append(f"{what}: rejected as {error.reason}")

    def invalid(c, what):
        rejected(lambda: q.open_vault(b(c["vault"]), b(c["password"])), c["reason"], what)

    group("valid", v["valid"], valid)
    group("invalid", v["invalid"], invalid)


def account_keys(v: dict) -> None:
    header(v, "account-keys")
    for name, topic in q.EVENT_TOPICS.items():
        same(topic, v["events"][name], f"events {name}")

    def key(c, what):
        k = expanded_key(b(c["mldsaPublicKey"]))
        same(k, c["expandedKey"], f"{what}: expandedKey")
        same(q.key_commitment(k, b(c["p256PublicKey"])), c["commitment"], f"{what}: commitment")

    def recovery(c, what):
        same(q.recovery_key_id(b(c["recoveryPublicKey"])), c["id"], f"{what}: id")

    def salt(c, what):
        recovery_key = None if c["recoveryPublicKey"] is None else b(c["recoveryPublicKey"])
        same(q.initial_settings(b(c["commitment"]), recovery_key), c["initialSettings"], f"{what}: initialSettings")
        same(q.account_salt(b(c["commitment"]), recovery_key), c["salt"], f"{what}: salt")

    def address(c, what):
        same(q.create2_address(b(c["factory"]), b(c["salt"]), b(c["initCodeHash"])), c["address"], what)

    def invalid_p256(c, what):
        rejected(lambda: q.check_p256_public_key(b(c["p256PublicKey"])), c["reason"], what)

    def invalid_length(c, what):
        if "mldsaPublicKey" in c:
            rejected(lambda: q.check_length(b(c["mldsaPublicKey"]), 1952), c["reason"], what)
        else:
            rejected(lambda: q.recovery_key_id(b(c["recoveryPublicKey"])), c["reason"], what)

    group("accountKeys", v["accountKeys"], key)
    group("recoveryKeys", v["recoveryKeys"], recovery)
    group("salts", v["salts"], salt)
    group("addresses", v["addresses"], address)
    group("invalidP256PublicKeys", v["invalidP256PublicKeys"], invalid_p256)
    group("invalidLengths", v["invalidLengths"], invalid_length)


def operation_of(op: dict) -> dict:
    return {name: b(value) for name, value in op.items()}


def signed_message(c: dict) -> bytes:
    if c["purpose"] == "message":
        return b(c["hash"])
    expect(c["operation"]["sender"] == c["account"], "the account of a user operation is its sender")
    return q.encode_operation(b(c["entryPoint"]), operation_of(c["operation"]))


def verify(c: dict) -> None:
    q.verify_signature_field(
        b(c["signatureField"]),
        b(c["commitment"]),
        b(c["mldsaPublicKey"]),
        c["purpose"],
        int(c["chainId"]),
        b(c["account"]),
        signed_message(c),
    )


def account_signatures(v: dict) -> None:
    header(v, "account-signatures")

    def ctx(c, what):
        same(q.context(c["purpose"], int(c["chainId"]), b(c["account"])), c["context"], what)

    def operation(c, what):
        same(q.encode_operation(b(c["entryPoint"]), operation_of(c["operation"])), c["message"], what)

    def invalid_operation(c, what):
        rejected(lambda: q.encode_operation(b(c["entryPoint"]), operation_of(c["operation"])), c["reason"], what)

    def signature(c, what):
        ctx_bytes = q.context(c["purpose"], int(c["chainId"]), b(c["account"]))
        same(ctx_bytes, c["context"], f"{what}: context")
        same(q.representative(ctx_bytes, signed_message(c)), c["representative"], f"{what}: representative")
        try:
            verify(c)
        except q.Rejected as error:
            failures.append(f"{what}: rejected as {error.reason}")

    def invalid_signature(c, what):
        rejected(lambda: verify(c), c["reason"], what)

    group("contexts", v["contexts"], ctx)
    group("operations", v["operations"], operation)
    group("invalidOperations", v["invalidOperations"], invalid_operation)
    group("signatures", v["signatures"], signature)
    group("invalidSignatures", v["invalidSignatures"], invalid_signature)


def recovery_request(v: dict) -> None:
    header(v, "recovery-request")

    def check(c):
        q.verify_recovery_request(
            b(c["recoveryPublicKey"]),
            int(c["chainId"]),
            b(c["account"]),
            int(c["counter"]),
            b(c["newCommitment"]),
            b(c["signature"]),
        )

    def signature(c, what):
        same(q.recovery_context(int(c["chainId"]), b(c["account"])), c["context"], f"{what}: context")
        same(q.recovery_message(int(c["counter"]), b(c["newCommitment"])), c["message"], f"{what}: message")
        try:
            check(c)
        except q.Rejected as error:
            failures.append(f"{what}: rejected as {error.reason}")

    def invalid(c, what):
        rejected(lambda: check(c), c["reason"], what)

    group("signatures", v["signatures"], signature)
    group("invalidSignatures", v["invalidSignatures"], invalid)


CHECKS = {
    "account-keys": account_keys,
    "account-signatures": account_signatures,
    "key-derivation": key_derivation,
    "phrases": phrases,
    "recovery-request": recovery_request,
    "vault": vault,
}


def main() -> int:
    directory = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "vectors"
    files = sorted(directory.glob("*-v1.json"))
    names = {f.name.removesuffix("-v1.json") for f in files}
    expect(names == set(CHECKS), f"vector files {sorted(names)} differ from {sorted(CHECKS)}")
    for name, check in CHECKS.items():
        check(json.loads((directory / f"{name}-v1.json").read_text(encoding="utf-8")))
    for failure in failures:
        print(f"FAILED {failure}")
    print(f"{len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
