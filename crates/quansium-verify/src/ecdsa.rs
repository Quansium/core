//! The ECDSA component of an account signature: the DER encoding of `ECDSA-Sig-Value`, a `SEQUENCE` of the
//! two `INTEGER` values `r` and `s`.

use alloc::vec::Vec;

use crate::Error;

/// Tag of a DER `SEQUENCE`.
const SEQUENCE: u8 = 0x30;

/// Tag of a DER `INTEGER`.
const INTEGER: u8 = 0x02;

/// An ECDSA signature on P-256 with `1 <= r < n` and `1 <= s < n` for the order `n` of the curve.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct EcdsaSignature {
    r: [u8; 32],
    s: [u8; 32],
}

impl EcdsaSignature {
    /// Shortest DER encoding, with `r` and `s` of one byte each.
    pub(crate) const MIN_DER_LEN: usize = 8;

    /// Longest DER encoding, with `r` and `s` of 33 bytes each.
    pub(crate) const MAX_DER_LEN: usize = 72;

    /// Reads the signature from its minimal DER encoding, which must end at the end of `der`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignatureEncoding`] if the encoding is not the minimal DER encoding of a `SEQUENCE`
    /// of two `INTEGER` values, or if `r` or `s` is not in `[1, n - 1]`.
    pub(crate) fn from_der(der: &[u8]) -> Result<Self, Error> {
        Self::read(der).ok_or(Error::InvalidSignatureEncoding)
    }

    fn read(der: &[u8]) -> Option<Self> {
        let content = read_tlv(der, SEQUENCE)?;
        let (r, rest) = read_integer(content)?;
        let (s, rest) = read_integer(rest)?;
        if !rest.is_empty() {
            return None;
        }
        Self::from_scalars(r, s)
    }

    /// Creates a signature from `r` and `s` in big-endian order, or `None` if one of them is not in
    /// `[1, n - 1]`.
    pub(crate) fn from_scalars(r: [u8; 32], s: [u8; 32]) -> Option<Self> {
        p256::ecdsa::Signature::from_scalars(r, s).ok()?;
        Some(Self { r, s })
    }

    /// Returns `r` as 32 bytes in big-endian order.
    pub(crate) const fn r(&self) -> &[u8; 32] {
        &self.r
    }

    /// Returns `s` as 32 bytes in big-endian order.
    pub(crate) const fn s(&self) -> &[u8; 32] {
        &self.s
    }

    /// Appends the minimal DER encoding of the signature.
    pub(crate) fn write_der(&self, out: &mut Vec<u8>) {
        let r = integer_bytes(&self.r);
        let s = integer_bytes(&self.s);
        // At most 2 + 33 + 2 + 33 = 70 bytes, so the short form of the length applies.
        let content_len = 4 + r.len() + s.len();
        out.extend_from_slice(&[SEQUENCE, content_len as u8]);
        for value in [r, s] {
            out.extend_from_slice(&[INTEGER, value.len() as u8]);
            out.extend_from_slice(&value);
        }
    }
}

/// Reads one element with `tag` and a length in short form that must cover the rest of `input`.
fn read_tlv(input: &[u8], tag: u8) -> Option<&[u8]> {
    let (&found, rest) = input.split_first()?;
    let (&len, content) = rest.split_first()?;
    // Lengths below 128 must use the short form in DER, and longer ones do not occur here.
    (found == tag && len < 0x80 && usize::from(len) == content.len()).then_some(content)
}

/// Reads a non-negative `INTEGER` in minimal encoding with a value below `2^256`.
fn read_integer(input: &[u8]) -> Option<([u8; 32], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len, rest) = rest.split_first()?;
    let (value, rest) = rest.split_at_checked(usize::from(len))?;
    if tag != INTEGER || len >= 0x80 {
        return None;
    }
    let magnitude = match value {
        // Negative values.
        [first, ..] if first & 0x80 != 0 => return None,
        // A leading zero byte is only allowed before a byte with its highest bit set.
        [0, second, ..] if second & 0x80 == 0 => return None,
        [0, tail @ ..] if !tail.is_empty() => tail,
        [] => return None,
        _ => value,
    };
    if magnitude.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    for (dst, src) in out.iter_mut().rev().zip(magnitude.iter().rev()) {
        *dst = *src;
    }
    Some((out, rest))
}

/// The content of the minimal `INTEGER` encoding of a value from 1 to `2^256 - 1`.
fn integer_bytes(value: &[u8; 32]) -> Vec<u8> {
    let start = value.iter().position(|&b| b != 0).unwrap_or(31);
    let digits = value.get(start..).unwrap_or_default();
    let mut out = Vec::with_capacity(33);
    if digits.first().is_some_and(|&b| b & 0x80 != 0) {
        out.push(0);
    }
    out.extend_from_slice(digits);
    out
}

impl core::fmt::Debug for EcdsaSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EcdsaSignature { r: ")?;
        crate::hex::write(f, &self.r)?;
        f.write_str(", s: ")?;
        crate::hex::write(f, &self.s)?;
        f.write_str(" }")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::P256PublicKey;
    use crate::backend::{EcdsaP256, EcdsaP256Verifier};
    use crate::tests::hex;
    use alloc::{format, vec};
    use sha2::{Digest, Sha256};

    /// The order n of P-256.
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc,
        0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ];

    fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut out = vec![SEQUENCE, (4 + r.len() + s.len()) as u8, INTEGER, r.len() as u8];
        out.extend_from_slice(r);
        out.extend_from_slice(&[INTEGER, s.len() as u8]);
        out.extend_from_slice(s);
        out
    }

    fn roundtrip(encoding: &[u8]) {
        let signature = EcdsaSignature::from_der(encoding).unwrap();
        let mut out = Vec::new();
        signature.write_der(&mut out);
        assert_eq!(out, encoding);
    }

    #[test]
    fn shortest_and_longest_encodings() {
        let short = der(&[1], &[2]);
        assert_eq!(short.len(), EcdsaSignature::MIN_DER_LEN);
        roundtrip(&short);
        let signature = EcdsaSignature::from_der(&short).unwrap();
        assert_eq!(signature.r()[31], 1);
        assert_eq!(signature.s()[31], 2);

        let mut largest = N;
        largest[31] -= 1;
        let mut with_zero = vec![0];
        with_zero.extend_from_slice(&largest);
        let long = der(&with_zero, &with_zero);
        assert_eq!(long.len(), EcdsaSignature::MAX_DER_LEN);
        roundtrip(&long);
        roundtrip(&der(&[0x7f; 32], &[0x00, 0x80]));
        assert!(format!("{signature:?}").starts_with("EcdsaSignature { r: 0x0000"));
    }

    #[test]
    fn values_outside_the_range_are_rejected() {
        let mut n = vec![0];
        n.extend_from_slice(&N);
        for (r, s) in [(&[0u8][..], &[1u8][..]), (&[1], &[0]), (&n, &[1]), (&[1], &n)] {
            assert_eq!(
                EcdsaSignature::from_der(&der(r, s)),
                Err(Error::InvalidSignatureEncoding)
            );
        }
        let mut too_long = vec![0x01];
        too_long.extend_from_slice(&[0; 32]);
        assert!(EcdsaSignature::from_der(&der(&too_long, &[1])).is_err());
    }

    #[test]
    fn encodings_that_are_not_minimal_are_rejected() {
        let cases = [
            // A leading zero before a byte without its highest bit, and an empty integer.
            der(&[0, 1], &[1]),
            der(&[1], &[0, 0x7f]),
            der(&[], &[1]),
            // Negative values.
            der(&[0x80], &[1]),
            der(&[1], &[0xff, 0x01]),
            // Long form of the length.
            vec![SEQUENCE, 0x81, 6, INTEGER, 1, 1, INTEGER, 1, 1],
            vec![SEQUENCE, 7, INTEGER, 0x81, 1, 1, INTEGER, 1, 1],
            // Wrong tags, wrong lengths and trailing data.
            vec![0x31, 6, INTEGER, 1, 1, INTEGER, 1, 1],
            vec![SEQUENCE, 6, 0x03, 1, 1, INTEGER, 1, 1],
            vec![SEQUENCE, 7, INTEGER, 1, 1, INTEGER, 1, 1],
            vec![SEQUENCE, 5, INTEGER, 1, 1, INTEGER, 1, 1],
            vec![SEQUENCE, 9, INTEGER, 1, 1, INTEGER, 1, 1, 0, 0, 0],
            vec![SEQUENCE, 6, INTEGER, 1, 1, INTEGER, 1, 1, 0],
            vec![SEQUENCE, 6, INTEGER, 2, 1, INTEGER, 1, 1],
            vec![SEQUENCE, 3, INTEGER, 1, 1],
            vec![SEQUENCE],
            vec![],
        ];
        for case in cases {
            assert_eq!(
                EcdsaSignature::from_der(&case),
                Err(Error::InvalidSignatureEncoding),
                "{case:02x?}"
            );
        }
    }

    /// All tests of Wycheproof for ECDSA on P-256 with SHA-256, through the parser and the backend.
    #[test]
    fn wycheproof_vectors() {
        let mut key = None;
        let (mut valid, mut invalid) = (0, 0);
        for line in include_str!("../tests/data/wycheproof-ecdsa-p256-sha256.txt").lines() {
            let fields: Vec<&str> = line.split(' ').collect();
            match fields[..] {
                [first, ..] if first.starts_with('#') => {}
                ["key", pk] => key = Some(P256PublicKey::try_from(&hex(pk)[..]).unwrap()),
                [tc_id, result, message, signature] => {
                    let digest: [u8; 32] = Sha256::digest(hex(message)).into();
                    let got = EcdsaSignature::from_der(&hex(signature)).is_ok_and(|signature| {
                        EcdsaP256::verify_prehash(key.as_ref().unwrap(), &digest, &signature)
                    });
                    assert_eq!(got, result == "valid", "tcId {tc_id}");
                    if got {
                        valid += 1;
                        roundtrip(&hex(signature));
                    } else {
                        invalid += 1;
                    }
                }
                _ => panic!("malformed line"),
            }
        }
        assert_eq!((valid, invalid), (174, 310));
    }
}
