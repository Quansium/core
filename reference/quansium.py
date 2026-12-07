"""Reference implementation of the formats of the Quansium specifications, version 1.

Written from the specifications in Quansium/docs, not from the code of Core, as set in decision 0045. Its
primitives come from other libraries than those of Core:

* SHA-256, SHA-512, SHAKE128 and SHAKE256 from hashlib;
* Keccak-256 from pycryptodome;
* HKDF-SHA-512, ECDSA P-256 and AES-256-GCM from cryptography;
* Argon2id from argon2-cffi;
* ML-DSA-65 key generation from seeds and verification from dilithium-py;
* SLH-DSA-SHA2-192s key generation from seeds and verification from slh-dsa.

It handles only test inputs. Its timing and memory behavior do not matter.
"""

import hashlib
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from Crypto.Hash import keccak
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from dilithium_py.ml_dsa import ML_DSA_65
from slhdsa.lowlevel import slhdsa as slh
from slhdsa.lowlevel.addresses import Address as SlhAddress
from slhdsa.lowlevel.parameters import sha2_192s
from slhdsa.lowlevel.xmss import XMSS

from expanded_key import EXPANDED_KEY_LEN, PUBLIC_KEY_LEN, expanded_key


class Rejected(Exception):
    """An input that a specification rejects, with the reason named in vectors/README.md."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# Conventions of the specifications overview.


def u8(x: int) -> bytes:
    return x.to_bytes(1, "big")


def u16(x: int) -> bytes:
    return x.to_bytes(2, "big")


def u32(x: int) -> bytes:
    return x.to_bytes(4, "big")


def u64(x: int) -> bytes:
    if not 0 <= x < 2**64:
        raise ValueError("the value must be less than 2^64")
    return x.to_bytes(8, "big")


def u256(x: int) -> bytes:
    return x.to_bytes(32, "big")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def keccak256(data: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=data).digest()


LABELS = {
    name: name.encode("ascii")
    for name in [
        "QUANSIUM-OPS-1",
        "QUANSIUM-CFG-1",
        "QUANSIUM-MSG-1",
        "QUANSIUM-REC-1",
        "QUANSIUM-KEY-1",
        "QUANSIUM-ACC-1",
        "QUANSIUM-RID-1",
        "QUANSIUM-DRV-1",
        "QUANSIUM-RKG-1",
        "QUANSIUM-BAK-1",
        "QUANSIUM-RPH-1",
        "QUANSIUM-VLT-1",
    ]
}

# P-256 of FIPS 186-5 and SEC 2.
P256_P = 2**256 - 2**224 + 2**192 + 2**96 - 1
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B

# Key derivation.

PURPOSE_ACCOUNT_KEY = 1
ALGORITHM_MLDSA65 = 1
ALGORITHM_ECDSA_P256 = 2
ALGORITHM_SLHDSA = 3


def hkdf_sha512(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA512(), length=length, salt=salt, info=info).derive(ikm)


def account_key_info(algorithm: int, chain_id: int, account_index: int, key_index: int) -> bytes:
    return u8(1) + u8(PURPOSE_ACCOUNT_KEY) + u8(algorithm) + u64(chain_id) + u32(account_index) + u32(key_index)


def account_okm(master_secret: bytes, info: bytes, length: int) -> bytes:
    return hkdf_sha512(LABELS["QUANSIUM-DRV-1"], master_secret, info, length)


def p256_private_key(x: bytes) -> int:
    """d = (x mod m) + 1 with m = n - 1, FIPS 186-5, Appendix A.2.1."""
    assert len(x) == 48
    return int.from_bytes(x, "big") % (P256_N - 1) + 1


def p256_public_key(d: int) -> bytes:
    key = ec.derive_private_key(d, ec.SECP256R1()).public_key()
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def mldsa_public_key(seed: bytes) -> bytes:
    """ML-DSA.KeyGen_internal(xi) of FIPS 204, Algorithm 6."""
    public_key, _ = ML_DSA_65.key_derive(seed)
    return public_key


def recovery_seeds(recovery_secret: bytes) -> bytes:
    return hkdf_sha512(LABELS["QUANSIUM-RKG-1"], recovery_secret, u8(1) + u8(ALGORITHM_SLHDSA), 72)


def recovery_public_key(seeds: bytes) -> bytes:
    """R = PK.seed || PK.root of slh_keygen_internal(SK.seed, SK.prf, PK.seed), FIPS 205, Algorithm 18."""
    sk_seed, pk_seed = seeds[0:24], seeds[48:72]
    par = sha2_192s
    root = XMSS(par).node(sk_seed, 0, par.h_m, pk_seed, SlhAddress(par.d - 1, 0))
    return pk_seed + root


# Account keys.


def check_p256_public_key(q: bytes) -> None:
    if len(q) != 65:
        raise Rejected("invalid-length")
    if q[0] != 0x04:
        raise Rejected("invalid-public-key")
    x, y = int.from_bytes(q[1:33], "big"), int.from_bytes(q[33:65], "big")
    if x >= P256_P or y >= P256_P or (y * y - (x**3 - 3 * x + P256_B)) % P256_P != 0:
        raise Rejected("invalid-public-key")


def check_length(value: bytes, length: int) -> None:
    if len(value) != length:
        raise Rejected("invalid-length")


def key_commitment(k: bytes, q: bytes) -> bytes:
    assert len(k) == EXPANDED_KEY_LEN
    check_p256_public_key(q)
    return sha256(LABELS["QUANSIUM-KEY-1"] + k + q)


def initial_settings(commitment: bytes, recovery_key: bytes | None) -> bytes:
    if recovery_key is None:
        return commitment + u8(0)
    check_length(recovery_key, 48)
    return commitment + u8(1) + recovery_key


def account_salt(commitment: bytes, recovery_key: bytes | None) -> bytes:
    return sha256(LABELS["QUANSIUM-ACC-1"] + initial_settings(commitment, recovery_key))


def create2_address(factory: bytes, salt: bytes, init_code_hash: bytes) -> bytes:
    return keccak256(b"\xff" + factory + salt + init_code_hash)[12:32]


def recovery_key_id(recovery_key: bytes) -> bytes:
    check_length(recovery_key, 48)
    return sha256(LABELS["QUANSIUM-RID-1"] + recovery_key)


EVENT_TOPICS = {
    "AccountKeySet(bytes32)": keccak256(b"AccountKeySet(bytes32)"),
    "RecoveryKeySet(bytes32)": keccak256(b"RecoveryKeySet(bytes32)"),
}

# Account signatures.

PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512"
PURPOSE_LABELS = {
    "operation": LABELS["QUANSIUM-OPS-1"],
    "configuration": LABELS["QUANSIUM-CFG-1"],
    "message": LABELS["QUANSIUM-MSG-1"],
}
MLDSA_SIGNATURE_LEN = 3_309
FIELD_FIXED_LEN = 1 + EXPANDED_KEY_LEN + 65 + MLDSA_SIGNATURE_LEN
PAYMASTER_MAGIC = bytes.fromhex("22e325a297439656")


def context(purpose: str, chain_id: int, account: bytes) -> bytes:
    check_length(account, 20)
    return PURPOSE_LABELS[purpose] + u64(chain_id) + account


def paymaster_signed(paymaster_and_data: bytes) -> bytes:
    n = len(paymaster_and_data)
    if n >= 62 and paymaster_and_data.endswith(PAYMASTER_MAGIC):
        length = int.from_bytes(paymaster_and_data[n - 10 : n - 8], "big")
        if length > 0:
            # The paymaster address and the two gas limits take the first 52 bytes, which the signature must
            # not overlap, as EntryPoint 0.9 requires.
            if length > n - 62:
                raise Rejected("invalid-paymaster-signature-length")
            return paymaster_and_data[0 : n - (length + 10)] + PAYMASTER_MAGIC
    return paymaster_and_data


def encode_operation(entry_point: bytes, op: dict) -> bytes:
    check_length(entry_point, 20)
    for name in ["nonce", "accountGasLimits", "preVerificationGas", "gasFees"]:
        check_length(op[name], 32)
    signed = paymaster_signed(op["paymasterAndData"])
    return (
        u8(1)
        + entry_point
        + op["nonce"]
        + op["accountGasLimits"]
        + op["preVerificationGas"]
        + op["gasFees"]
        + u32(len(op["initCode"]))
        + op["initCode"]
        + u32(len(op["callData"]))
        + op["callData"]
        + u32(len(signed))
        + signed
    )


def representative(ctx: bytes, message: bytes) -> bytes:
    """M' = Prefix || Label || u8(len(ctx)) || ctx || SHA-512(M) of RFC 10073."""
    return PREFIX + LABEL + u8(len(ctx)) + ctx + sha512(message)


def _der_integer(data: bytes, pos: int) -> tuple[int, int]:
    if pos + 2 > len(data) or data[pos] != 0x02:
        raise Rejected("invalid-signature-encoding")
    length = data[pos + 1]
    start, end = pos + 2, pos + 2 + length
    if length == 0 or length > 0x7F or end > len(data):
        raise Rejected("invalid-signature-encoding")
    contents = data[start:end]
    # Minimal: no negative value and no leading zero byte that is not needed.
    if contents[0] & 0x80 or (len(contents) > 1 and contents[0] == 0 and not contents[1] & 0x80):
        raise Rejected("invalid-signature-encoding")
    value = int.from_bytes(contents, "big")
    if not 1 <= value < P256_N:
        raise Rejected("invalid-signature-encoding")
    return value, end


def parse_ecdsa_signature(der: bytes) -> tuple[int, int]:
    """The minimal DER encoding of ECDSA-Sig-Value, a SEQUENCE of r and s with 1 <= r, s < n."""
    if len(der) < 2 or der[0] != 0x30 or der[1] > 0x7F or der[1] != len(der) - 2:
        raise Rejected("invalid-signature-encoding")
    r, pos = _der_integer(der, 2)
    s, pos = _der_integer(der, pos)
    if pos != len(der):
        raise Rejected("invalid-signature-encoding")
    return r, s


def parse_signature_field(field: bytes) -> tuple[bytes, bytes, bytes, tuple[int, int]]:
    if len(field) < FIELD_FIXED_LEN + 8:
        raise Rejected("invalid-length")
    if field[0] != 1:
        raise Rejected("unsupported-version")
    k = field[1 : 1 + EXPANDED_KEY_LEN]
    q = field[1 + EXPANDED_KEY_LEN : 1 + EXPANDED_KEY_LEN + 65]
    mldsa_signature = field[1 + EXPANDED_KEY_LEN + 65 : FIELD_FIXED_LEN]
    rs = parse_ecdsa_signature(field[FIELD_FIXED_LEN:])
    check_p256_public_key(q)
    return k, q, mldsa_signature, rs


def verify_signature_field(
    field: bytes, commitment: bytes, mldsa_pk: bytes, purpose: str, chain_id: int, account: bytes, message: bytes
) -> None:
    """Steps 3 to 7 of the verification, with the ML-DSA-65 public key that the caller gives to Core."""
    k, q, mldsa_signature, (r, s) = parse_signature_field(field)
    if key_commitment(k, q) != commitment:
        raise Rejected("commitment-mismatch")
    check_length(mldsa_pk, PUBLIC_KEY_LEN)
    if expanded_key(mldsa_pk) != k:
        raise Rejected("key-mismatch")
    m_prime = representative(context(purpose, chain_id, account), message)
    ecdsa_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), q)
    try:
        ecdsa_key.verify(encode_dss_signature(r, s), sha256(m_prime), ec.ECDSA(Prehashed(hashes.SHA256())))
    except InvalidSignature:
        raise Rejected("invalid-signature") from None
    if not ML_DSA_65.verify(mldsa_pk, m_prime, mldsa_signature, ctx=LABEL):
        raise Rejected("invalid-signature")


# Recovery request.

SLHDSA_SIGNATURE_LEN = 16_224


def recovery_context(chain_id: int, account: bytes) -> bytes:
    check_length(account, 20)
    return LABELS["QUANSIUM-REC-1"] + u64(chain_id) + account


def recovery_message(counter: int, new_commitment: bytes) -> bytes:
    check_length(new_commitment, 32)
    return u64(counter) + new_commitment


def verify_recovery_request(
    recovery_key: bytes, chain_id: int, account: bytes, counter: int, new_commitment: bytes, signature: bytes
) -> None:
    """Condition 4: slh_verify of FIPS 205, Algorithm 24, for M, ctx and R."""
    check_length(recovery_key, 48)
    check_length(signature, SLHDSA_SIGNATURE_LEN)
    ctx = recovery_context(chain_id, account)
    m_prime = u8(0) + u8(len(ctx)) + ctx + recovery_message(counter, new_commitment)
    if not slh.verify(m_prime, signature, (recovery_key[:24], recovery_key[24:]), sha2_192s):
        raise Rejected("invalid-signature")


# Phrases.

WORDLIST_SHA256 = bytes.fromhex("2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda")
_wordlist_file = Path(__file__).resolve().parent.parent / "crates" / "quansium-core" / "data" / "english.txt"
_wordlist_bytes = _wordlist_file.read_bytes()
if sha256(_wordlist_bytes) != WORDLIST_SHA256:
    raise RuntimeError("the word list does not match the SHA-256 of the specification")
WORDS = _wordlist_bytes.decode("ascii").split("\n")[:-1]
assert len(WORDS) == 2048
NUMBERS = {word: number for number, word in enumerate(WORDS)}
KIND_LABELS = {"backup": LABELS["QUANSIUM-BAK-1"], "recovery": LABELS["QUANSIUM-RPH-1"]}
PHRASE_VERSION = 1


def phrase_checksum(kind: str, secret: bytes) -> bytes:
    return sha256(KIND_LABELS[kind] + u8(PHRASE_VERSION) + secret)[0:2]


def encode_phrase(kind: str, secret: bytes) -> str:
    assert len(secret) == 32
    b = (PHRASE_VERSION << 272) | (int.from_bytes(secret, "big") << 16) | int.from_bytes(phrase_checksum(kind, secret), "big")
    return " ".join(WORDS[(b >> (11 * (24 - i))) & 0x7FF] for i in range(25))


def _is_bip39(words: list[str]) -> bool:
    if len(words) not in (12, 15, 18, 21, 24) or any(w not in NUMBERS for w in words):
        return False
    bits = 0
    for w in words:
        bits = (bits << 11) | NUMBERS[w]
    checksum_bits = len(words) // 3
    # Every 3 words carry 32 bits of entropy and 1 bit of checksum.
    entropy = (bits >> checksum_bits).to_bytes(checksum_bits * 4, "big")
    return bits & ((1 << checksum_bits) - 1) == sha256(entropy)[0] >> (8 - checksum_bits)


def parse_phrase(phrase: str, expected: str) -> bytes:
    """The steps of parsing, in order. Returns the secret of a phrase of the expected kind."""
    words = phrase.split(" ")
    if _is_bip39(words):
        raise Rejected("other-wallet")
    if len(words) != 25:
        raise Rejected("word-count")
    if any(w not in NUMBERS for w in words):
        raise Rejected("unknown-word")
    b = 0
    for w in words:
        b = (b << 11) | NUMBERS[w]
    if b >> 272 != PHRASE_VERSION:
        raise Rejected("unknown-version")
    secret = ((b >> 16) & ((1 << 256) - 1)).to_bytes(32, "big")
    checksum = (b & 0xFFFF).to_bytes(2, "big")
    kinds = [kind for kind in ("backup", "recovery") if phrase_checksum(kind, secret) == checksum]
    if not kinds:
        raise Rejected("mistyped")
    if len(kinds) == 2:
        raise Rejected("both-kinds")
    if kinds[0] != expected:
        raise Rejected(f"{kinds[0]}-phrase-not-expected")
    return secret


# Vault.

VAULT_LEN = 104
HEADER_LEN = 56
KDF_ARGON2ID = 1
AEAD_AES_256_GCM = 1
ACCEPTED = {"m": (65_536, 1_048_576), "t": (3, 16), "p": (4, 16)}


def vault_header(m: int, t: int, p: int, salt: bytes, nonce: bytes) -> bytes:
    return LABELS["QUANSIUM-VLT-1"] + u8(KDF_ARGON2ID) + u32(m) + u32(t) + u32(p) + salt + u8(AEAD_AES_256_GCM) + nonce


def vault_key(password: bytes, salt: bytes, m: int, t: int, p: int) -> bytes:
    return hash_secret_raw(
        secret=password, salt=salt, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID, version=19
    )


def write_vault(master_secret: bytes, password: bytes, m: int, t: int, p: int, salt: bytes, nonce: bytes) -> bytes:
    header = vault_header(m, t, p, salt, nonce)
    return header + AESGCM(vault_key(password, salt, m, t, p)).encrypt(nonce, master_secret, header)


def open_vault(vault: bytes, password: bytes) -> bytes:
    label = LABELS["QUANSIUM-VLT-1"]
    if len(vault) >= len(label) and vault[: len(label) - 1] == label[:-1] and vault[len(label) - 1] != label[-1]:
        raise Rejected("unknown-version")
    if len(vault) != VAULT_LEN or vault[:14] != label or vault[14] != KDF_ARGON2ID or vault[43] != AEAD_AES_256_GCM:
        raise Rejected("cannot-open")
    m, t, p = (int.from_bytes(vault[i : i + 4], "big") for i in (15, 19, 23))
    for name, value in (("m", m), ("t", t), ("p", p)):
        low, high = ACCEPTED[name]
        if not low <= value <= high:
            raise Rejected("cannot-open")
    salt, nonce, header = vault[27:43], vault[44:56], vault[:HEADER_LEN]
    try:
        return AESGCM(vault_key(password, salt, m, t, p)).decrypt(nonce, vault[HEADER_LEN:], header)
    except InvalidTag:
        raise Rejected("cannot-open") from None
