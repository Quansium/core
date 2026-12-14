//! The vault, the encrypted form in which the extension keeps the master secret, as defined in the
//! specification of the vault.
//!
//! ```text
//! header = "QUANSIUM-VLT-1" || u8(kdf) || u32(m) || u32(t) || u32(p) || salt || u8(aead) || nonce
//! vault  = header || ciphertext || tag
//! ```
//!
//! The key is derived from the password with Argon2id, and the master secret is encrypted with
//! AES-256-GCM, with the whole header as associated data.

use zeroize::Zeroizing;

use crate::backend::{
    ARGON2_SALT_LEN, Aead, Aes256GcmAead, Argon2idKdf, GCM_NONCE_LEN, GCM_TAG_LEN, PasswordKdf,
};
use crate::secret::{self, MasterSecret};
use crate::{Error, labels, random};

/// Length of a vault of version 1 in bytes.
pub const VAULT_LEN: usize = HEADER_LEN + secret::LEN + GCM_TAG_LEN;

/// Length of the header in bytes.
const HEADER_LEN: usize = labels::LEN + 1 + 3 * 4 + ARGON2_SALT_LEN + 1 + GCM_NONCE_LEN;

/// Identifier of Argon2id, version `0x13` of RFC 9106.
const KDF_ARGON2ID: u8 = 1;

/// Identifier of AES-256-GCM.
const AEAD_AES_256_GCM: u8 = 1;

/// Parameters of Argon2id: memory in KiB, passes and lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Params {
    pub(crate) m: u32,
    pub(crate) t: u32,
    pub(crate) p: u32,
}

impl Params {
    /// The values written in version 1, the second recommended option of RFC 9106, Section 4, as set
    /// in decision 0026.
    pub(crate) const WRITTEN: Self = Self {
        m: 65_536,
        t: 3,
        p: 4,
    };

    /// Whether the parameters are in the accepted ranges. The lower limits are the written values, as
    /// required by CORE-022, and the upper limits bound the memory a damaged vault can ask for, as
    /// required by CORE-105.
    const fn accepted(self) -> bool {
        matches!(self.m, 65_536..=1_048_576) && matches!(self.t, 3..=16) && matches!(self.p, 4..=16)
    }
}

/// The fields of a header that was read.
#[derive(Debug, PartialEq, Eq)]
struct Header {
    params: Params,
    salt: [u8; ARGON2_SALT_LEN],
    nonce: [u8; GCM_NONCE_LEN],
}

impl MasterSecret {
    /// Encrypts the master secret with the password into a vault of version 1.
    ///
    /// The password is in Normalization Form C and encoded in UTF-8, as the specification requires. The
    /// caller normalizes it. Every call draws a new salt and a new nonce from the random source of the
    /// operating system or browser and derives the key again.
    ///
    /// Core does not check the strength of the password. Whoever gets the vault can try passwords without
    /// a limit, so the caller requires a strong one.
    ///
    /// # Errors
    ///
    /// [`Error::RandomSource`] if the random source fails, and [`Error::OutOfMemory`] if the 64 MiB of
    /// Argon2id cannot be allocated.
    pub fn to_vault(&self, password: &[u8]) -> Result<[u8; VAULT_LEN], Error> {
        let mut salt = [0; ARGON2_SALT_LEN];
        let mut nonce = [0; GCM_NONCE_LEN];
        random::fill(&mut salt)?;
        random::fill(&mut nonce)?;
        seal(self, password, Params::WRITTEN, &salt, &nonce)
    }

    /// Opens a vault with the password.
    ///
    /// The password is in Normalization Form C and encoded in UTF-8, as for [`MasterSecret::to_vault`].
    /// Vaults written with higher parameters of Argon2id within the accepted ranges are opened too.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownVaultVersion`] if the vault has a label of another version of the format, and
    /// [`Error::CannotOpenVault`] for every other failure: a wrong length, identifiers or parameters, not
    /// enough memory, a wrong password and a damaged vault, as set in decision 0026.
    pub fn from_vault(vault: &[u8], password: &[u8]) -> Result<Self, Error> {
        let header = read_header(vault)?;
        let (aad, rest) = vault
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(Error::CannotOpenVault)?;
        let (ciphertext, tag) = rest
            .split_first_chunk::<{ secret::LEN }>()
            .ok_or(Error::CannotOpenVault)?;
        let tag = <&[u8; GCM_TAG_LEN]>::try_from(tag).map_err(|_| Error::CannotOpenVault)?;

        let key = derive_key(password, &header).map_err(|_| Error::CannotOpenVault)?;
        let mut secret = Zeroizing::new(*ciphertext);
        if !Aead::decrypt(&key, &header.nonce, aad, secret.as_mut_slice(), tag) {
            return Err(Error::CannotOpenVault);
        }
        Ok(Self::from_bytes(*secret))
    }
}

/// Writes a vault with the given parameters, salt and nonce.
pub(crate) fn seal(
    secret: &MasterSecret,
    password: &[u8],
    params: Params,
    salt: &[u8; ARGON2_SALT_LEN],
    nonce: &[u8; GCM_NONCE_LEN],
) -> Result<[u8; VAULT_LEN], Error> {
    let header = Header {
        params,
        salt: *salt,
        nonce: *nonce,
    };
    let aad = write_header(&header);
    let key = derive_key(password, &header)?;
    let mut data = Zeroizing::new(*secret.as_bytes());
    let tag = Aead::encrypt(&key, nonce, &aad, data.as_mut_slice())?;

    let mut vault = [0; VAULT_LEN];
    for (out, byte) in vault
        .iter_mut()
        .zip(aad.iter().chain(data.iter()).chain(tag.iter()))
    {
        *out = *byte;
    }
    Ok(vault)
}

/// Derives the key of AES-256-GCM from the password.
fn derive_key(password: &[u8], header: &Header) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut key = Zeroizing::new([0; 32]);
    let Params { m, t, p } = header.params;
    PasswordKdf::derive(password, &header.salt, m, t, p, &mut key)?;
    Ok(key)
}

/// Encodes the header.
fn write_header(header: &Header) -> [u8; HEADER_LEN] {
    let Params { m, t, p } = header.params;
    let mut out = [0; HEADER_LEN];
    let fields = labels::VAULT
        .iter()
        .copied()
        .chain([KDF_ARGON2ID])
        .chain(m.to_be_bytes())
        .chain(t.to_be_bytes())
        .chain(p.to_be_bytes())
        .chain(header.salt)
        .chain([AEAD_AES_256_GCM])
        .chain(header.nonce);
    for (out, byte) in out.iter_mut().zip(fields) {
        *out = byte;
    }
    out
}

/// Reads and checks the header, steps 1 and 2 of the opening in the specification.
fn read_header(vault: &[u8]) -> Result<Header, Error> {
    // Step 1: a label of the format with another version.
    if let Some((label, _)) = vault.split_first_chunk::<{ labels::LEN }>()
        && let (Some((version, prefix)), Some((ours, our_prefix))) =
            (label.split_last(), labels::VAULT.split_last())
        && prefix == our_prefix
        && version != ours
    {
        return Err(Error::UnknownVaultVersion);
    }

    // Step 2: the length, the identifiers and the parameters.
    let vault = <&[u8; VAULT_LEN]>::try_from(vault).map_err(|_| Error::CannotOpenVault)?;
    let mut rest: &[u8] = vault;
    let label: [u8; labels::LEN] = take(&mut rest)?;
    let [kdf] = take(&mut rest)?;
    let m = u32::from_be_bytes(take(&mut rest)?);
    let t = u32::from_be_bytes(take(&mut rest)?);
    let p = u32::from_be_bytes(take(&mut rest)?);
    let salt = take(&mut rest)?;
    let [aead] = take(&mut rest)?;
    let nonce = take(&mut rest)?;

    let params = Params { m, t, p };
    if &label != labels::VAULT || kdf != KDF_ARGON2ID || aead != AEAD_AES_256_GCM || !params.accepted() {
        return Err(Error::CannotOpenVault);
    }
    Ok(Header { params, salt, nonce })
}

/// Takes the next `N` bytes.
fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], Error> {
    let (bytes, tail) = rest.split_first_chunk::<N>().ok_or(Error::CannotOpenVault)?;
    *rest = tail;
    Ok(*bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::hex;
    use alloc::vec::Vec;

    /// A vault of `tests/data/vault.txt`.
    struct Vector {
        params: Params,
        password: Vec<u8>,
        secret: [u8; 32],
        salt: [u8; 16],
        nonce: [u8; 12],
        vault: [u8; VAULT_LEN],
    }

    fn vectors() -> Vec<Vector> {
        include_str!("../tests/data/vault.txt")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                let fields: Vec<&str> = line.split(' ').collect();
                let [m, t, p, password, secret, salt, nonce, vault] = fields[..] else {
                    panic!("malformed line");
                };
                Vector {
                    params: Params {
                        m: m.parse().unwrap(),
                        t: t.parse().unwrap(),
                        p: p.parse().unwrap(),
                    },
                    password: hex(password),
                    secret: hex(secret).try_into().unwrap(),
                    salt: hex(salt).try_into().unwrap(),
                    nonce: hex(nonce).try_into().unwrap(),
                    vault: hex(vault).try_into().unwrap(),
                }
            })
            .collect()
    }

    /// A vault of the written parameters with the fields of the header changed by `edit`.
    fn header_with(edit: impl FnOnce(&mut [u8; VAULT_LEN])) -> [u8; VAULT_LEN] {
        let header = Header {
            params: Params::WRITTEN,
            salt: [0xa5; 16],
            nonce: [0x5a; 12],
        };
        let mut vault = [0; VAULT_LEN];
        for (out, byte) in vault.iter_mut().zip(write_header(&header)) {
            *out = byte;
        }
        edit(&mut vault);
        vault
    }

    #[test]
    fn sizes_match_the_specification() {
        assert_eq!(HEADER_LEN, 56);
        assert_eq!(VAULT_LEN, 104);
    }

    #[test]
    fn the_header_has_the_layout_of_the_specification() {
        let header = Header {
            params: Params {
                m: 0x0102_0304,
                t: 0x0506_0708,
                p: 0x090a_0b0c,
            },
            salt: [0xaa; 16],
            nonce: [0xbb; 12],
        };
        let expected = hex(concat!(
            "5155414e5349554d2d564c542d31",
            "01",
            "01020304",
            "05060708",
            "090a0b0c",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "01",
            "bbbbbbbbbbbbbbbbbbbbbbbb",
        ));
        assert_eq!(write_header(&header).as_slice(), expected);
    }

    #[test]
    fn vaults_match_the_independent_values() {
        let vectors = vectors();
        assert_eq!(vectors.len(), 2);
        for v in vectors {
            let master = MasterSecret::from_bytes(v.secret);
            assert_eq!(
                seal(&master, &v.password, v.params, &v.salt, &v.nonce),
                Ok(v.vault)
            );
            let opened = MasterSecret::from_vault(&v.vault, &v.password).unwrap();
            assert_eq!(opened.as_bytes(), &v.secret);
        }
    }

    #[test]
    fn a_written_vault_opens_with_its_password_only() {
        let master = MasterSecret::from_bytes([0x42; 32]);
        let first = master.to_vault(b"password").unwrap();
        let second = master.to_vault(b"password").unwrap();
        // Every write draws a new salt and a new nonce.
        assert_ne!(first.get(30..56), second.get(30..56));
        assert_eq!(read_header(&first).unwrap().params, Params::WRITTEN);
        for vault in [first, second] {
            let opened = MasterSecret::from_vault(&vault, b"password").unwrap();
            assert_eq!(opened.as_bytes(), &[0x42; 32]);
        }
        assert!(matches!(
            MasterSecret::from_vault(&first, b"Password"),
            Err(Error::CannotOpenVault)
        ));
        assert!(matches!(
            MasterSecret::from_vault(&first, b""),
            Err(Error::CannotOpenVault)
        ));
    }

    #[test]
    fn a_changed_byte_in_any_part_of_the_vault_is_rejected() {
        let Vector { password, vault, .. } = vectors().swap_remove(0);
        // m, salt, nonce, ciphertext and tag. Changes of the label and identifiers are checked without
        // Argon2id in the next test.
        for offset in [18, 30, 44, 60, 103] {
            let mut changed = vault;
            changed[offset] ^= 0x01;
            assert!(
                matches!(
                    MasterSecret::from_vault(&changed, &password),
                    Err(Error::CannotOpenVault)
                ),
                "offset {offset}"
            );
        }
    }

    #[test]
    fn headers_outside_the_specification_are_rejected() {
        let cannot = Err(Error::CannotOpenVault);
        let unknown = Err(Error::UnknownVaultVersion);
        let valid = header_with(|_| {});
        assert!(read_header(&valid).is_ok());

        // Another version is reported whatever the rest, also without it.
        assert_eq!(read_header(b"QUANSIUM-VLT-2"), unknown);
        assert_eq!(read_header(&header_with(|v| v[13] = b'2')), unknown);
        assert_eq!(read_header(&header_with(|v| v[13] = b'0')), unknown);
        // Other labels and lengths.
        assert_eq!(read_header(b""), cannot);
        assert_eq!(read_header(b"QUANSIUM-VLT-"), cannot);
        assert_eq!(read_header(b"QUANSIUM-VLT-1"), cannot);
        assert_eq!(read_header(&header_with(|v| v[12] = b'_')), cannot);
        assert_eq!(read_header(&header_with(|v| v[0] = b'q')), cannot);
        assert_eq!(read_header(&valid[..VAULT_LEN - 1]), cannot);
        let mut longer = valid.to_vec();
        longer.push(0);
        assert_eq!(read_header(&longer), cannot);
        // Identifiers.
        for kdf in [0, 2, 0xff] {
            assert_eq!(read_header(&header_with(|v| v[14] = kdf)), cannot);
        }
        for aead in [0, 2, 0xff] {
            assert_eq!(read_header(&header_with(|v| v[43] = aead)), cannot);
        }
    }

    #[test]
    fn parameters_are_checked_against_the_accepted_ranges() {
        let with = |m: u32, t: u32, p: u32| {
            header_with(|v| {
                let fields = m
                    .to_be_bytes()
                    .into_iter()
                    .chain(t.to_be_bytes())
                    .chain(p.to_be_bytes());
                for (out, byte) in v[15..27].iter_mut().zip(fields) {
                    *out = byte;
                }
            })
        };
        for (m, t, p) in [(65_536, 3, 4), (1_048_576, 16, 16), (65_540, 4, 5)] {
            let header = read_header(&with(m, t, p)).unwrap();
            assert_eq!(header.params, Params { m, t, p });
            assert_eq!((header.salt, header.nonce), ([0xa5; 16], [0x5a; 12]));
        }
        for (m, t, p) in [
            (65_535, 3, 4),
            (1_048_577, 3, 4),
            (0, 3, 4),
            (u32::MAX, 3, 4),
            (65_536, 2, 4),
            (65_536, 17, 4),
            (65_536, 3, 3),
            (65_536, 3, 17),
            (65_536, 0, 0),
        ] {
            assert_eq!(
                read_header(&with(m, t, p)),
                Err(Error::CannotOpenVault),
                "m {m}, t {t}, p {p}"
            );
        }
    }
}
