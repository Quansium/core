//! Classical and symmetric primitives. Each has a single candidate.

/// ECDSA on P-256 with SHA-256 from `p256`. The signature is DER encoded.
#[cfg(feature = "ecdsa")]
pub fn ecdsa_p256_verify(public_key: &[u8], msg: &[u8], der: &[u8]) -> bool {
    use p256::ecdsa::signature::Verifier;
    let Ok(key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
        return false;
    };
    let Ok(signature) = p256::ecdsa::Signature::from_der(der) else {
        return false;
    };
    key.verify(msg, &signature).is_ok()
}

/// ECDSA signature on P-256 with SHA-256 and RFC 6979 nonces. Returns the DER encoding and the
/// uncompressed public key, or `None` if the scalar is not a valid private key.
#[cfg(feature = "ecdsa")]
pub fn ecdsa_p256_sign(private_key: &[u8; 32], msg: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    use p256::ecdsa::signature::Signer;
    let key = p256::ecdsa::SigningKey::from_slice(private_key).ok()?;
    let signature: p256::ecdsa::Signature = key.sign(msg);
    let public = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    Some((signature.to_der().as_bytes().to_vec(), public))
}

/// HKDF with SHA-512 from `hkdf`. Returns `None` if the output length is not allowed.
#[cfg(feature = "symmetric")]
pub fn hkdf_sha512(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Option<Vec<u8>> {
    let mut okm = vec![0u8; length];
    hkdf::Hkdf::<sha2::Sha512>::new(Some(salt), ikm)
        .expand(info, &mut okm)
        .ok()?;
    Some(okm)
}

/// AES-256-GCM encryption with a 96 bit nonce from `aes-gcm`. Returns the ciphertext with the tag.
#[cfg(feature = "symmetric")]
pub fn aes256_gcm_encrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes256Gcm::new(key.into());
    cipher
        .encrypt(nonce.into(), Payload { msg, aad })
        .expect("encryption of a short message cannot fail")
}

/// AES-256-GCM decryption. Returns `None` if the tag does not verify.
#[cfg(feature = "symmetric")]
pub fn aes256_gcm_decrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes256Gcm::new(key.into());
    cipher.decrypt(nonce.into(), Payload { msg: ct, aad }).ok()
}

/// Inputs and parameters of Argon2id as named in RFC 9106.
#[cfg(feature = "symmetric")]
pub struct Argon2Input<'a> {
    pub password: &'a [u8],
    pub salt: &'a [u8],
    pub secret: &'a [u8],
    pub data: &'a [u8],
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
    pub length: usize,
}

/// Argon2id from `argon2`, version 0x13.
#[cfg(feature = "symmetric")]
pub fn argon2id(input: &Argon2Input) -> Option<Vec<u8>> {
    let params = argon2::ParamsBuilder::new()
        .m_cost(input.memory_kib)
        .t_cost(input.passes)
        .p_cost(input.lanes)
        .data(argon2::AssociatedData::new(input.data).ok()?)
        .output_len(input.length)
        .build()
        .ok()?;
    let hasher = argon2::Argon2::new_with_secret(
        input.secret,
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params,
    )
    .ok()?;
    let mut out = vec![0u8; input.length];
    hasher
        .hash_password_into(input.password, input.salt, &mut out)
        .ok()?;
    Some(out)
}
