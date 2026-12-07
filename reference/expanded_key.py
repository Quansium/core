"""The expanded ML-DSA-65 key K of the specification of account keys.

Written from the specification and from FIPS 204: pkDecode (Algorithm 23), SimpleBitUnpack (Algorithm 18),
RejNTTPoly (Algorithm 30), CoeffFromThreeBytes (Algorithm 14), ExpandA (Algorithm 32) and NTT
(Algorithm 41), with SHAKE128 and SHAKE256 of hashlib.
"""

import hashlib

Q = 8_380_417
D = 13
K_ROWS = 6
L_COLUMNS = 5
N = 256
PUBLIC_KEY_LEN = 1_952
EXPANDED_KEY_LEN = 38_112


def _bit_rev8(m: int) -> int:
    return int(f"{m:08b}"[::-1], 2)


ZETAS = [pow(1753, _bit_rev8(m), Q) for m in range(256)]


def pk_decode(pk: bytes) -> tuple[bytes, list[list[int]]]:
    """Algorithm 23: rho and the six polynomials of t1 with 10 bits per coefficient."""
    if len(pk) != PUBLIC_KEY_LEN:
        raise ValueError("an ML-DSA-65 public key has 1,952 bytes")
    rho = pk[:32]
    t1 = []
    for i in range(K_ROWS):
        chunk = int.from_bytes(pk[32 + 320 * i : 32 + 320 * (i + 1)], "little")
        t1.append([(chunk >> (10 * j)) & 0x3FF for j in range(N)])
    return rho, t1


def rej_ntt_poly(seed: bytes) -> list[int]:
    """Algorithm 30: a polynomial in the NTT domain from SHAKE128 of the seed."""
    out: list[int] = []
    length = 840
    while True:
        stream = hashlib.shake_128(seed).digest(length)
        out = []
        for pos in range(0, length - 2, 3):
            b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
            z = ((b2 & 0x7F) << 16) | (b1 << 8) | b0
            if z < Q:
                out.append(z)
                if len(out) == N:
                    return out
        length *= 2


def ntt(w: list[int]) -> list[int]:
    """Algorithm 41."""
    w = list(w)
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < N:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * length
        length //= 2
    return w


def _u256(value: int) -> bytes:
    return value.to_bytes(32, "big")


def encode_polynomial(w: list[int]) -> bytes:
    """P(w) = u256(32) || W(0) || ... || W(31), W(k) = u256(w[8k] + w[8k+1] * 2^32 + ... + w[8k+7] * 2^224)."""
    assert len(w) == N and all(0 <= c < Q for c in w)
    out = _u256(32)
    for k in range(32):
        out += _u256(sum(w[8 * k + j] << (32 * j) for j in range(8)))
    return out


def expanded_key(pk: bytes) -> bytes:
    """K = P(A[0][0]) || ... || P(A[5][4]) || P(T[0]) || ... || P(T[5]) || u256(64) || tr."""
    rho, t1 = pk_decode(pk)
    out = b""
    for r in range(K_ROWS):
        for s in range(L_COLUMNS):
            out += encode_polynomial(rej_ntt_poly(rho + bytes([s, r])))
    for i in range(K_ROWS):
        out += encode_polynomial(ntt([(c << D) % Q for c in t1[i]]))
    out += _u256(64) + hashlib.shake_256(pk).digest(64)
    assert len(out) == EXPANDED_KEY_LEN
    return out
