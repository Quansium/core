//! The expanded ML-DSA-65 key of the specification of account keys.
//!
//! The functions follow FIPS 204: `pkDecode` (Algorithm 23), `RejNTTPoly` (Algorithm 30), `ExpandA`
//! (Algorithm 32) and `NTT` (Algorithm 41). They handle public data only.

use alloc::boxed::Box;
use core::fmt;

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake256};

use crate::MlDsaPublicKey;

/// The modulus `q` of ML-DSA.
const Q: u32 = 8_380_417;

/// Dropped bits of `t`, so `t1` is multiplied by `2^d`.
const D: u32 = 13;

/// Coefficients of a polynomial.
const N: usize = 256;

/// Rows `k` and columns `l` of the matrix of ML-DSA-65.
const ROWS: usize = 6;
const COLUMNS: usize = 5;

/// Bytes of one polynomial of `t1`, 256 coefficients of 10 bits.
const T1_POLY_BYTES: usize = N * 10 / 8;

/// Bytes of the encoding `P(w)` of one polynomial.
const POLY_BYTES: usize = 32 + N / 8 * 32;

/// A primitive 512th root of unity modulo `q`.
const ZETA: u64 = 1_753;

type Poly = [u32; N];

/// Expanded ML-DSA-65 key `K`, 38,112 bytes, as read by the ML-DSA-65 verifier of the account.
///
/// `K` can only be computed from a public key, as required by the specification of account keys.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ExpandedKey(Box<[u8; ExpandedKey::LEN]>);

const _: () = assert!((ROWS * COLUMNS + ROWS) * POLY_BYTES + 32 + 64 == ExpandedKey::LEN);

impl ExpandedKey {
    /// Length of the expanded key in bytes.
    pub const LEN: usize = 38_112;

    /// Computes the expanded key from the public key.
    #[must_use]
    pub fn from_public_key(public_key: &MlDsaPublicKey) -> Self {
        let pk = public_key.as_bytes();
        let (rho, t1) = pk.split_at(32);
        let zetas = zetas();
        let mut out = Box::new([0u8; Self::LEN]);
        let mut writer = Writer(out.iter_mut());

        for r in 0..ROWS {
            for s in 0..COLUMNS {
                writer.poly(&rej_ntt_poly(rho, s as u8, r as u8));
            }
        }
        let (t1, _) = t1.as_chunks::<T1_POLY_BYTES>();
        for packed in t1 {
            let mut w = unpack_t1(packed);
            for c in &mut w {
                *c <<= D;
            }
            ntt(&mut w, &zetas);
            writer.poly(&w);
        }
        let mut tr = [0u8; 64];
        Shake256::default().chain(pk).finalize_xof().read(&mut tr);
        writer.put(&u256(64));
        writer.put(&tr);
        Self(out)
    }

    /// Returns the bytes of the expanded key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Debug for ExpandedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExpandedKey(38112 bytes)")
    }
}

/// Writes bytes in order into the expanded key.
struct Writer<'a>(core::slice::IterMut<'a, u8>);

impl Writer<'_> {
    fn put(&mut self, bytes: &[u8]) {
        // The source comes first, so the destination does not advance past the last byte.
        for (src, dst) in bytes.iter().zip(self.0.by_ref()) {
            *dst = *src;
        }
    }

    /// `P(w) = u256(32) || W(0) || ... || W(31)`, where `W(k)` holds `w[8k]` in its lowest 32 bits.
    fn poly(&mut self, w: &Poly) {
        self.put(&u256(32));
        let (words, _) = w.as_chunks::<8>();
        for word in words {
            for c in word.iter().rev() {
                self.put(&c.to_be_bytes());
            }
        }
    }
}

/// A small number as 32 bytes in big-endian order.
fn u256(value: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Some(last) = out.last_mut() {
        *last = value;
    }
    out
}

/// `SimpleBitUnpack` of one polynomial of `t1`: four coefficients of 10 bits in each 5 bytes, starting with
/// the lowest bits.
fn unpack_t1(packed: &[u8; T1_POLY_BYTES]) -> Poly {
    let mut out = [0u32; N];
    let (coefficients, _) = out.as_chunks_mut::<4>();
    let (groups, _) = packed.as_chunks::<5>();
    for ([c0, c1, c2, c3], bytes) in coefficients.iter_mut().zip(groups) {
        let [b0, b1, b2, b3, b4] = bytes.map(u32::from);
        *c0 = b0 | (b1 & 0x03) << 8;
        *c1 = b1 >> 2 | (b2 & 0x0f) << 6;
        *c2 = b2 >> 4 | (b3 & 0x3f) << 4;
        *c3 = b3 >> 6 | b4 << 2;
    }
    out
}

/// `RejNTTPoly(rho || u8(s) || u8(r))`: coefficients below `q` from 23 bits of each 3 bytes of SHAKE128.
fn rej_ntt_poly(rho: &[u8], s: u8, r: u8) -> Poly {
    let mut xof = Shake128::default().chain(rho).chain([s, r]).finalize_xof();
    let mut out = [0u32; N];
    let mut slots = out.iter_mut();
    let mut slot = slots.next();
    while let Some(dst) = slot {
        let mut b = [0u8; 3];
        xof.read(&mut b);
        let [b0, b1, b2] = b.map(u32::from);
        let z = (b2 & 0x7f) << 16 | b1 << 8 | b0;
        if z < Q {
            *dst = z;
            slot = slots.next();
        } else {
            slot = Some(dst);
        }
    }
    out
}

/// `zetas[k] = ZETA^BitRev8(k) mod q`.
fn zetas() -> [u32; N] {
    core::array::from_fn(|k| pow_mod(ZETA, u32::from((k as u8).reverse_bits())))
}

fn pow_mod(base: u64, mut exp: u32) -> u32 {
    let q = u64::from(Q);
    let (mut result, mut base) = (1u64, base % q);
    while exp > 0 {
        if exp & 1 == 1 {
            result = result * base % q;
        }
        base = base * base % q;
        exp >>= 1;
    }
    result as u32
}

/// `NTT` of FIPS 204 with every coefficient reduced to `0 <= c < q`.
fn ntt(w: &mut Poly, zetas: &[u32; N]) {
    let q = u64::from(Q);
    let mut z = zetas.iter().skip(1);
    let mut len = N / 2;
    while len >= 1 {
        for block in w.chunks_exact_mut(2 * len) {
            let zeta = u64::from(z.next().copied().unwrap_or(0));
            let (lo, hi) = block.split_at_mut(len);
            for (a, b) in lo.iter_mut().zip(hi.iter_mut()) {
                let t = (zeta * u64::from(*b) % q) as u32;
                *b = (*a + Q - t) % Q;
                *a = (*a + t) % Q;
            }
        }
        len /= 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn layout() {
        let key = ExpandedKey::from_public_key(&MlDsaPublicKey::new([0x5a; 1952]));
        let bytes = key.as_bytes();
        assert_eq!(bytes.len(), 38_112);
        // Every polynomial starts with u256(32), and tr with u256(64).
        for p in 0..36 {
            assert_eq!(bytes[p * 1056..p * 1056 + 32], u256(32));
        }
        assert_eq!(bytes[38_016..38_048], u256(64));
        let mut tr = [0u8; 64];
        Shake256::default()
            .chain([0x5a; 1952])
            .finalize_xof()
            .read(&mut tr);
        assert_eq!(bytes[38_048..], tr);
        assert_eq!(format!("{key:?}"), "ExpandedKey(38112 bytes)");
    }

    #[test]
    fn coefficients_are_packed_from_the_lowest_bits() {
        let mut w = [0u32; N];
        for (i, c) in w.iter_mut().enumerate() {
            *c = i as u32 + 1;
        }
        let mut out = [0u8; POLY_BYTES];
        Writer(out.iter_mut()).poly(&w);
        assert_eq!(out[..32], u256(32));
        // W(0) holds w[7] in its highest 32 bits and w[0] in its lowest.
        assert_eq!(out[32..36], 8u32.to_be_bytes());
        assert_eq!(out[60..64], 1u32.to_be_bytes());
        assert_eq!(out[POLY_BYTES - 4..], 249u32.to_be_bytes());
    }

    #[test]
    fn unpacks_ten_bit_coefficients() {
        // Coefficients 1, 2, 3 and 1023 packed with the lowest bits first.
        let packed = [0x01, 0x08, 0x30, 0xc0, 0xff];
        let mut bytes = [0u8; T1_POLY_BYTES];
        bytes[..5].copy_from_slice(&packed);
        let w = unpack_t1(&bytes);
        assert_eq!(w[..4], [1, 2, 3, 1023]);
        assert!(w[4..].iter().all(|&c| c == 0));
        assert!(unpack_t1(&[0xff; T1_POLY_BYTES]).iter().all(|&c| c == 1023));
    }

    #[test]
    fn largest_coefficient_stays_below_q() {
        assert_eq!(1023 << D, Q - 1);
    }

    #[test]
    fn zetas_are_powers_of_a_primitive_root() {
        let z = zetas();
        assert_eq!(z[0], 1);
        // ZETA^256 = -1 mod q, so ZETA has order 512.
        assert_eq!(pow_mod(ZETA, 256), Q - 1);
        assert_eq!(z[1], pow_mod(ZETA, 128));
        assert!(z.iter().all(|&v| v < Q));
    }

    #[test]
    fn ntt_of_a_constant() {
        // The NTT of the constant polynomial c is c in every position.
        let mut w = [0u32; N];
        w[0] = 7;
        ntt(&mut w, &zetas());
        assert!(w.iter().all(|&c| c == 7));
    }

    #[test]
    fn rejection_sampling_stays_below_q() {
        let p = rej_ntt_poly(&[0; 32], 0, 0);
        assert!(p.iter().all(|&c| c < Q));
        assert_ne!(p, rej_ntt_poly(&[0; 32], 1, 0));
        assert_ne!(p, rej_ntt_poly(&[0; 32], 0, 1));
    }
}
