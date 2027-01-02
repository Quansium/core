//! Operations of the exports on slices and arrays, without `unsafe`.
//!
//! Each function of [`crate::ffi`] reads its arguments from linear memory and calls one function of
//! this module. Sessions are passed in, so the functions can be tested with tables of their own.

use quansium_core::{AccountKeyId, Phrase, RecoverySecret, Sessions, VAULT_LEN};
use quansium_verify::{
    Action, Address, Context, KeyCommitment, MlDsaPublicKey, P256PublicKey, Purpose, RecoveryPublicKey,
    RecoveryRequest, SignatureField, UserOperation, account, message_sha512,
};

use crate::Failure;

/// Size of the buffer for a phrase. The longest phrase has 25 words of 8 letters and 24 spaces, 224
/// bytes.
pub const PHRASE_CAPACITY: usize = 256;

/// Length of the fixed fields of a user operation, in this order: `sender` (20 bytes), `nonce`,
/// `accountGasLimits`, `preVerificationGas` and `gasFees` (32 bytes each).
pub const OPERATION_FIXED_LEN: usize = Address::LEN + 4 * 32;

/// Size of the buffer for a signature field, its largest length.
pub const FIELD_CAPACITY: usize = SignatureField::MAX_LEN;

/// Length of an ML-DSA-65 public key.
pub const MLDSA_PUBLIC_KEY_LEN: usize = MlDsaPublicKey::LEN;

/// Length of a P-256 public key, uncompressed.
pub const P256_PUBLIC_KEY_LEN: usize = P256PublicKey::LEN;

/// Length of a recovery public key.
pub const RECOVERY_PUBLIC_KEY_LEN: usize = RecoveryPublicKey::LEN;

/// Length of a recovery signature.
pub const RECOVERY_SIGNATURE_LEN: usize = RecoveryRequest::SIGNATURE_LEN;

/// Length of the fixed part of the content of a user operation, see [`operation_content`].
pub const CONTENT_LEN: usize =
    2 + RECOVERY_PUBLIC_KEY_LEN + 1 + Address::LEN + 32 + RECOVERY_PUBLIC_KEY_LEN + 1 + Address::LEN + 8 * 16;

/// Length of the entry of a call, see [`operation_content`].
pub const CALL_LEN: usize = Address::LEN + 32 + 2 * 4;

/// A user operation as the exports receive it.
#[derive(Clone, Copy, Debug)]
pub struct Operation<'a> {
    /// The fixed fields, see [`OPERATION_FIXED_LEN`].
    pub fixed: &'a [u8; OPERATION_FIXED_LEN],
    /// `initCode`.
    pub init_code: &'a [u8],
    /// `callData`.
    pub call_data: &'a [u8],
    /// `paymasterAndData`.
    pub paymaster_and_data: &'a [u8],
}

impl<'a> Operation<'a> {
    /// The user operation of `quansium-verify`.
    fn user_operation(&self) -> UserOperation<'a> {
        let (sender, rest) = split::<{ Address::LEN }>(self.fixed);
        let (nonce, rest) = split::<32>(rest);
        let (account_gas_limits, rest) = split::<32>(rest);
        let (pre_verification_gas, rest) = split::<32>(rest);
        let (gas_fees, _) = split::<32>(rest);
        UserOperation {
            sender: Address::new(sender),
            nonce,
            init_code: self.init_code,
            call_data: self.call_data,
            account_gas_limits,
            pre_verification_gas,
            gas_fees,
            paymaster_and_data: self.paymaster_and_data,
        }
    }
}

/// Splits the first `N` bytes from `bytes`, which has at least `N` bytes in every call of this module.
fn split<const N: usize>(bytes: &[u8]) -> ([u8; N], &[u8]) {
    match bytes.split_first_chunk::<N>() {
        Some((first, rest)) => (*first, rest),
        None => ([0; N], &[]),
    }
}

/// The purpose of a signature of a user operation: 0 for `QUANSIUM-OPS-1`, 1 for `QUANSIUM-CFG-1`.
fn operation_purpose(purpose: u32) -> Result<Purpose, Failure> {
    match purpose {
        0 => Ok(Purpose::Operation),
        1 => Ok(Purpose::Configuration),
        _ => Err(Failure::InvalidArgument),
    }
}

/// A phrase as text.
fn text(phrase: &[u8]) -> Result<&str, Failure> {
    core::str::from_utf8(phrase).map_err(|_| Failure::InvalidArgument)
}

/// Copies `bytes` to the start of `out` and returns their length.
fn write(bytes: &[u8], out: &mut [u8]) -> Result<usize, Failure> {
    out.get_mut(..bytes.len())
        .ok_or(Failure::InvalidArgument)?
        .copy_from_slice(bytes);
    Ok(bytes.len())
}

/// Copies a phrase to `out`. The phrase is erased when it is dropped.
fn write_phrase(phrase: &Phrase, out: &mut [u8; PHRASE_CAPACITY]) -> Result<usize, Failure> {
    write(phrase.as_str().as_bytes(), out)
}

/// Creates a master secret in a new session. Returns the handle and the length of the backup phrase
/// written to `phrase_out`.
///
/// # Errors
///
/// The errors of [`Sessions::create`].
pub fn create(
    sessions: &mut Sessions,
    phrase_out: &mut [u8; PHRASE_CAPACITY],
) -> Result<(u32, usize), Failure> {
    let (handle, phrase) = sessions.create()?;
    match write_phrase(&phrase, phrase_out) {
        Ok(len) => Ok((handle, len)),
        Err(failure) => {
            sessions.close(handle)?;
            Err(failure)
        }
    }
}

/// Restores a master secret from the backup phrase in a new session and returns its handle.
///
/// # Errors
///
/// [`Failure::InvalidArgument`] if the phrase is not UTF-8, and the errors of [`Sessions::restore`].
pub fn restore(sessions: &mut Sessions, phrase: &[u8]) -> Result<u32, Failure> {
    Ok(sessions.restore(text(phrase)?)?)
}

/// Opens a vault in a new session and returns its handle.
///
/// # Errors
///
/// The errors of [`Sessions::open_vault`].
pub fn open_vault(sessions: &mut Sessions, vault: &[u8], password: &[u8]) -> Result<u32, Failure> {
    Ok(sessions.open_vault(vault, password)?)
}

/// Writes the master secret of a session to a new vault with the password.
///
/// # Errors
///
/// [`quansium_core::Error::UnknownSession`] and the errors of `MasterSecret::to_vault`.
pub fn write_vault(
    sessions: &Sessions,
    handle: u32,
    password: &[u8],
    vault_out: &mut [u8; VAULT_LEN],
) -> Result<(), Failure> {
    *vault_out = sessions.get(handle)?.to_vault(password)?;
    Ok(())
}

/// Closes a session.
///
/// # Errors
///
/// [`quansium_core::Error::UnknownSession`] if the handle is not open.
pub fn close(sessions: &mut Sessions, handle: u32) -> Result<(), Failure> {
    Ok(sessions.close(handle)?)
}

/// Derives the public keys of an account key of a session.
///
/// # Errors
///
/// [`quansium_core::Error::UnknownSession`] and the errors of `MasterSecret::account_public_key`.
pub fn account_public_key(
    sessions: &Sessions,
    handle: u32,
    key: &AccountKeyId,
    mldsa_out: &mut [u8; MLDSA_PUBLIC_KEY_LEN],
    p256_out: &mut [u8; P256_PUBLIC_KEY_LEN],
    commitment_out: &mut [u8; 32],
) -> Result<(), Failure> {
    let public_key = sessions.get(handle)?.account_public_key(key)?;
    *mldsa_out = *public_key.mldsa_public_key().as_bytes();
    *p256_out = *public_key.p256_public_key().as_bytes();
    *commitment_out = *public_key.commitment().as_bytes();
    Ok(())
}

/// Signs a user operation with an account key of a session, for the purpose 0 (operation) or 1
/// (configuration). Returns the length of the signature field written to `field_out`.
///
/// # Errors
///
/// [`Failure::InvalidArgument`] for another purpose, [`quansium_core::Error::UnknownSession`] and the
/// errors of `MasterSecret::sign_operation`.
pub fn sign_operation(
    sessions: &Sessions,
    handle: u32,
    key: &AccountKeyId,
    purpose: u32,
    entry_point: &[u8; Address::LEN],
    operation: &Operation<'_>,
    field_out: &mut [u8; FIELD_CAPACITY],
) -> Result<usize, Failure> {
    let secret = sessions.get(handle)?;
    let entry_point = Address::new(*entry_point);
    let operation = operation.user_operation();
    let field = match operation_purpose(purpose)? {
        Purpose::Configuration => secret.sign_configuration(key, &entry_point, &operation)?,
        _ => secret.sign_operation(key, &entry_point, &operation)?,
    };
    write(&field, field_out)
}

/// Signs the hash of an ERC-1271 message with an account key of a session. Returns the length of the
/// signature field written to `field_out`.
///
/// # Errors
///
/// [`quansium_core::Error::UnknownSession`] and the errors of `MasterSecret::sign_message`.
pub fn sign_message(
    sessions: &Sessions,
    handle: u32,
    key: &AccountKeyId,
    account: &[u8; Address::LEN],
    hash: &[u8; 32],
    field_out: &mut [u8; FIELD_CAPACITY],
) -> Result<usize, Failure> {
    let field = sessions
        .get(handle)?
        .sign_message(key, &Address::new(*account), hash)?;
    write(&field, field_out)
}

/// Creates a recovery secret. Writes its recovery key and returns the length of the recovery phrase
/// written to `phrase_out`. The recovery secret is erased before the function returns.
///
/// # Errors
///
/// The errors of [`RecoverySecret::generate`] and of `RecoverySecret::recovery_public_key`.
pub fn create_recovery(
    phrase_out: &mut [u8; PHRASE_CAPACITY],
    key_out: &mut [u8; RECOVERY_PUBLIC_KEY_LEN],
) -> Result<usize, Failure> {
    let (secret, phrase) = RecoverySecret::generate()?;
    *key_out = *secret.recovery_public_key()?.as_bytes();
    write_phrase(&phrase, phrase_out)
}

/// Derives the recovery key from the recovery phrase, as set in decision 0075.
///
/// # Errors
///
/// [`Failure::InvalidArgument`] if the phrase is not UTF-8, and the errors of
/// [`RecoverySecret::from_recovery_phrase`].
pub fn recovery_public_key(
    phrase: &[u8],
    key_out: &mut [u8; RECOVERY_PUBLIC_KEY_LEN],
) -> Result<(), Failure> {
    let secret = RecoverySecret::from_recovery_phrase(text(phrase)?)?;
    *key_out = *secret.recovery_public_key()?.as_bytes();
    Ok(())
}

/// Signs a recovery request with the recovery phrase, as set in decision 0075.
///
/// # Errors
///
/// [`Failure::InvalidArgument`] if the phrase is not UTF-8, and the errors of
/// [`quansium_core::sign_recovery_request`].
pub fn sign_recovery_request(
    phrase: &[u8],
    chain_id: u64,
    account: &[u8; Address::LEN],
    counter: u64,
    new_key: &[u8; 32],
    signature_out: &mut [u8; RECOVERY_SIGNATURE_LEN],
) -> Result<(), Failure> {
    let request = RecoveryRequest::new(counter, KeyCommitment::from_bytes(*new_key));
    let signature =
        quansium_core::sign_recovery_request(text(phrase)?, chain_id, &Address::new(*account), &request)?;
    write(&signature, signature_out).map(|_| ())
}

/// Computes the key commitment of the public keys of an account key.
///
/// # Errors
///
/// [`quansium_verify::Error::InvalidPublicKey`] if the P-256 public key is not a valid point.
pub fn key_commitment(
    mldsa: &[u8; MLDSA_PUBLIC_KEY_LEN],
    p256: &[u8; P256_PUBLIC_KEY_LEN],
    out: &mut [u8; 32],
) -> Result<(), Failure> {
    let p256 = P256PublicKey::try_from(p256.as_slice())?;
    *out = *KeyCommitment::from_public_keys(&MlDsaPublicKey::new(*mldsa), &p256).as_bytes();
    Ok(())
}

/// Reads a signature field and computes the key commitment of the keys it contains.
///
/// # Errors
///
/// The errors of reading a [`SignatureField`].
pub fn field_commitment(field: &[u8], out: &mut [u8; 32]) -> Result<(), Failure> {
    *out = *SignatureField::try_from(field)?.commitment().as_bytes();
    Ok(())
}

/// Reads the content of a user operation. Writes the fields with a fixed length to `head` in this order:
///
/// * the action (1 byte), from 0 for calls to 7 in the order of [`Action`], the length of its argument (1
///   byte) and the argument (48 bytes): a commitment, a recovery key, an address or a delay
/// * 0 for no creation, 1 for a creation without and 2 for one with a recovery key (1 byte), the factory
///   (20 bytes), the commitment (32 bytes) and the recovery key (48 bytes)
/// * 1 if there is a paymaster (1 byte) and its address (20 bytes)
/// * eight numbers of 16 bytes in big-endian order: the gas for the verification, the call and before the
///   verification, the largest fee, the largest priority fee, the gas of the paymaster for its verification
///   and after the operation, and the largest cost
///
/// Writes an entry of [`CALL_LEN`] bytes for each call to `calls`: the target, the value and the offset and
/// length of its data in `callData`, as 4 bytes in little-endian order. An entry is shorter than the encoding
/// of its call, so a buffer with the length of `callData` is large enough. Returns the number of calls.
///
/// # Errors
///
/// [`Failure::InvalidArgument`] if `calls` is too small, and the error of `UserOperation::content`.
pub fn operation_content(
    operation: &Operation<'_>,
    head: &mut [u8; CONTENT_LEN],
    calls: &mut [u8],
) -> Result<usize, Failure> {
    let content = operation.user_operation().content()?;
    let mut count = 0;
    let (action, argument): (u8, &[u8]) = match &content.action {
        Action::Calls(list) => {
            let mut entries = calls.as_chunks_mut::<CALL_LEN>().0.iter_mut();
            for call in list {
                // The data is a part of `callData`.
                let offset =
                    (call.data.as_ptr() as usize).wrapping_sub(operation.call_data.as_ptr() as usize);
                let mut entry = Writer(entries.next().ok_or(Failure::InvalidArgument)?);
                entry.put(call.target.as_bytes())?;
                entry.put(&call.value)?;
                entry.put(&len32(offset)?)?;
                entry.put(&len32(call.data.len())?)?;
            }
            count = list.len();
            (0, &[])
        }
        Action::RotateAccountKey(commitment) => (1, commitment.as_bytes()),
        Action::SetRecoveryKey(None) => (2, &[]),
        Action::SetRecoveryKey(Some(key)) => (2, key.as_bytes()),
        Action::CancelRecovery => (3, &[]),
        Action::RequestUpgrade(implementation) => (4, implementation.as_bytes()),
        Action::CancelUpgrade => (5, &[]),
        Action::RequestDelayChange(delay) => (6, delay),
        Action::CancelDelayChange => (7, &[]),
        _ => return Err(Failure::InvalidArgument),
    };
    let mut padded = [0; RECOVERY_PUBLIC_KEY_LEN];
    Writer(&mut padded).put(argument)?;
    let argument_len = u8::try_from(argument.len()).map_err(|_| Failure::InvalidArgument)?;
    let mut out = Writer(head);
    out.put(&[action, argument_len])?;
    out.put(&padded)?;
    match &content.creation {
        None => out.put(&[0; 1 + Address::LEN + 32 + RECOVERY_PUBLIC_KEY_LEN])?,
        Some(creation) => {
            out.put(&[1 + u8::from(creation.recovery_key.is_some())])?;
            out.put(creation.factory.as_bytes())?;
            out.put(creation.commitment.as_bytes())?;
            let none = RecoveryPublicKey::new([0; RECOVERY_PUBLIC_KEY_LEN]);
            out.put(creation.recovery_key.as_ref().unwrap_or(&none).as_bytes())?;
        }
    }
    let paymaster = content.paymaster.as_ref();
    out.put(&[u8::from(paymaster.is_some())])?;
    out.put(paymaster.map_or(&[0; Address::LEN], |paymaster| paymaster.address.as_bytes()))?;
    for number in [
        content.gas.verification,
        content.gas.call,
        content.gas.pre_verification,
        content.gas.max_fee,
        content.gas.max_priority_fee,
        paymaster.map_or(0, |paymaster| paymaster.verification_gas),
        paymaster.map_or(0, |paymaster| paymaster.post_op_gas),
        content.max_cost,
    ] {
        out.put(&number.to_be_bytes())?;
    }
    Ok(count)
}

/// Encodes a length or an offset.
fn len32(len: usize) -> Result<[u8; 4], Failure> {
    u32::try_from(len)
        .map(u32::to_le_bytes)
        .map_err(|_| Failure::InvalidArgument)
}

/// The part of an output that has not been written yet.
struct Writer<'a>(&'a mut [u8]);

impl Writer<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), Failure> {
        let (target, rest) = core::mem::take(&mut self.0)
            .split_at_mut_checked(bytes.len())
            .ok_or(Failure::InvalidArgument)?;
        target.copy_from_slice(bytes);
        self.0 = rest;
        Ok(())
    }
}

/// Verifies a signature field of a user operation for the purpose 0 (operation) or 1 (configuration).
/// The account of the context is the `sender` of the operation.
///
/// # Errors
///
/// [`Failure::InvalidArgument`] for another purpose, and the errors of reading and verifying a
/// [`SignatureField`] and of encoding the operation.
pub fn verify_operation(
    field: &[u8],
    commitment: &[u8; 32],
    mldsa: &[u8; MLDSA_PUBLIC_KEY_LEN],
    purpose: u32,
    chain_id: u64,
    entry_point: &[u8; Address::LEN],
    operation: &Operation<'_>,
) -> Result<(), Failure> {
    let purpose = operation_purpose(purpose)?;
    let operation = operation.user_operation();
    let message = operation.sha512(&Address::new(*entry_point))?;
    let context = Context::new(purpose, chain_id, &operation.sender);
    verify_field(field, commitment, mldsa, &context, &message)
}

/// Verifies a signature field of an ERC-1271 message hash.
///
/// # Errors
///
/// The errors of reading and verifying a [`SignatureField`].
pub fn verify_message(
    field: &[u8],
    commitment: &[u8; 32],
    mldsa: &[u8; MLDSA_PUBLIC_KEY_LEN],
    chain_id: u64,
    account: &[u8; Address::LEN],
    hash: &[u8; 32],
) -> Result<(), Failure> {
    let context = Context::new(Purpose::Message, chain_id, &Address::new(*account));
    verify_field(field, commitment, mldsa, &context, &message_sha512(hash))
}

fn verify_field(
    field: &[u8],
    commitment: &[u8; 32],
    mldsa: &[u8; MLDSA_PUBLIC_KEY_LEN],
    context: &Context,
    message: &[u8; 64],
) -> Result<(), Failure> {
    SignatureField::try_from(field)?.verify(
        &KeyCommitment::from_bytes(*commitment),
        &MlDsaPublicKey::new(*mldsa),
        context,
        message,
    )?;
    Ok(())
}

/// Verifies the signature of a recovery request.
///
/// # Errors
///
/// The errors of [`RecoveryRequest::verify`].
pub fn verify_recovery_request(
    recovery_key: &[u8; RECOVERY_PUBLIC_KEY_LEN],
    chain_id: u64,
    account: &[u8; Address::LEN],
    counter: u64,
    new_key: &[u8; 32],
    signature: &[u8],
) -> Result<(), Failure> {
    RecoveryRequest::new(counter, KeyCommitment::from_bytes(*new_key)).verify(
        &RecoveryPublicKey::new(*recovery_key),
        chain_id,
        &Address::new(*account),
        signature,
    )?;
    Ok(())
}

/// Computes the identifier of a recovery key in the event `RecoveryKeySet`.
pub fn recovery_key_id(key: &[u8; RECOVERY_PUBLIC_KEY_LEN], out: &mut [u8; 32]) {
    *out = RecoveryPublicKey::new(*key).id();
}

/// Computes the salt of the address of an account.
pub fn account_salt(
    commitment: &[u8; 32],
    recovery_key: Option<&[u8; RECOVERY_PUBLIC_KEY_LEN]>,
    out: &mut [u8; 32],
) {
    let recovery_key = recovery_key.map(|key| RecoveryPublicKey::new(*key));
    *out = account::salt(&KeyCommitment::from_bytes(*commitment), recovery_key.as_ref());
}

/// Computes the address of a contract created with `CREATE2`.
pub fn create2_address(
    deployer: &[u8; Address::LEN],
    salt: &[u8; 32],
    init_code_hash: &[u8; 32],
    out: &mut [u8; Address::LEN],
) {
    *out = *account::create2(&Address::new(*deployer), salt, init_code_hash).as_bytes();
}

#[cfg(test)]
mod tests {
    use super::*;
    use quansium_core::Error as CoreError;
    use quansium_verify::{Error as VerifyError, chains};

    const KEY: AccountKeyId = AccountKeyId {
        chain_id: chains::ELYSIUM_TESTNET,
        account_index: 0,
        key_index: 0,
    };

    const ACCOUNT: [u8; 20] = [0x11; 20];

    fn fixed() -> [u8; OPERATION_FIXED_LEN] {
        core::array::from_fn(|i| i as u8)
    }

    fn operation(fixed: &[u8; OPERATION_FIXED_LEN]) -> Operation<'_> {
        Operation {
            fixed,
            init_code: &[],
            call_data: &[0xb6, 0x1d, 0x27, 0xf6],
            paymaster_and_data: &[],
        }
    }

    struct Keys {
        mldsa: [u8; MLDSA_PUBLIC_KEY_LEN],
        p256: [u8; P256_PUBLIC_KEY_LEN],
        commitment: [u8; 32],
    }

    fn keys(sessions: &Sessions, handle: u32) -> Keys {
        let mut keys = Keys {
            mldsa: [0; MLDSA_PUBLIC_KEY_LEN],
            p256: [0; P256_PUBLIC_KEY_LEN],
            commitment: [0; 32],
        };
        account_public_key(
            sessions,
            handle,
            &KEY,
            &mut keys.mldsa,
            &mut keys.p256,
            &mut keys.commitment,
        )
        .unwrap();
        keys
    }

    #[test]
    fn operations_are_read_from_their_fixed_fields_in_order() {
        let fixed = fixed();
        let read = operation(&fixed).user_operation();
        assert_eq!(read.sender.as_bytes(), &fixed[..20]);
        assert_eq!(read.nonce, fixed[20..52]);
        assert_eq!(read.account_gas_limits, fixed[52..84]);
        assert_eq!(read.pre_verification_gas, fixed[84..116]);
        assert_eq!(read.gas_fees, fixed[116..148]);
        assert_eq!(read.call_data, &[0xb6, 0x1d, 0x27, 0xf6]);
    }

    #[test]
    fn sessions_open_from_a_new_secret_a_phrase_and_a_vault() {
        let mut sessions = Sessions::new();
        let mut phrase = [0; PHRASE_CAPACITY];
        let (created, len) = create(&mut sessions, &mut phrase).unwrap();
        assert_eq!(phrase[..len].iter().filter(|b| **b == b' ').count(), 24);
        assert!(phrase[len..].iter().all(|b| *b == 0));

        let restored = restore(&mut sessions, &phrase[..len]).unwrap();
        let mut vault = [0; VAULT_LEN];
        write_vault(&sessions, created, b"password", &mut vault).unwrap();
        let opened = open_vault(&mut sessions, &vault, b"password").unwrap();
        let expected = keys(&sessions, created).commitment;
        assert_eq!(keys(&sessions, restored).commitment, expected);
        assert_eq!(keys(&sessions, opened).commitment, expected);

        assert_eq!(
            open_vault(&mut sessions, &vault, b"Password"),
            Err(Failure::Core(CoreError::CannotOpenVault))
        );
        assert_eq!(restore(&mut sessions, &[0xff; 3]), Err(Failure::InvalidArgument));
        assert_eq!(close(&mut sessions, created), Ok(()));
        assert_eq!(
            close(&mut sessions, created),
            Err(Failure::Core(CoreError::UnknownSession))
        );
        assert_eq!(
            write_vault(&sessions, created, b"password", &mut vault),
            Err(Failure::Core(CoreError::UnknownSession))
        );
    }

    #[test]
    fn signatures_verify_through_the_exports() {
        let mut sessions = Sessions::new();
        let (handle, _) = create(&mut sessions, &mut [0; PHRASE_CAPACITY]).unwrap();
        let keys = keys(&sessions, handle);
        let mut commitment = [0; 32];
        key_commitment(&keys.mldsa, &keys.p256, &mut commitment).unwrap();
        assert_eq!(commitment, keys.commitment);

        let chain = KEY.chain_id;
        let mut field = [0; FIELD_CAPACITY];
        let len = sign_message(&sessions, handle, &KEY, &ACCOUNT, &[7; 32], &mut field).unwrap();
        let field = &field[..len];
        let verify = |chain_id, hash: &[u8; 32]| {
            verify_message(field, &keys.commitment, &keys.mldsa, chain_id, &ACCOUNT, hash)
        };
        assert_eq!(verify(chain, &[7; 32]), Ok(()));
        assert_eq!(
            verify(chain, &[8; 32]),
            Err(Failure::Verify(VerifyError::InvalidSignature))
        );
        assert_eq!(
            verify(chains::ELYSIUM_MAINNET, &[7; 32]),
            Err(Failure::Verify(VerifyError::InvalidSignature))
        );
        let mut read = [0; 32];
        field_commitment(field, &mut read).unwrap();
        assert_eq!(read, keys.commitment);

        let fixed = fixed();
        let operation = operation(&fixed);
        let entry_point = chains::ENTRY_POINT_V0_9.as_bytes();
        for purpose in [0, 1] {
            let mut field = [0; FIELD_CAPACITY];
            let len = sign_operation(
                &sessions,
                handle,
                &KEY,
                purpose,
                entry_point,
                &operation,
                &mut field,
            )
            .unwrap();
            for other in [0, 1] {
                let result = verify_operation(
                    &field[..len],
                    &keys.commitment,
                    &keys.mldsa,
                    other,
                    chain,
                    entry_point,
                    &operation,
                );
                if other == purpose {
                    assert_eq!(result, Ok(()));
                } else {
                    assert_eq!(result, Err(Failure::Verify(VerifyError::InvalidSignature)));
                }
            }
        }
        let mut field = [0; FIELD_CAPACITY];
        assert_eq!(
            sign_operation(&sessions, handle, &KEY, 2, entry_point, &operation, &mut field),
            Err(Failure::InvalidArgument)
        );
        assert_eq!(
            verify_operation(
                &field,
                &keys.commitment,
                &keys.mldsa,
                2,
                chain,
                entry_point,
                &operation
            ),
            Err(Failure::InvalidArgument)
        );
    }

    #[test]
    fn recovery_requests_are_signed_and_verified_through_the_exports() {
        let mut phrase = [0; PHRASE_CAPACITY];
        let mut key = [0; RECOVERY_PUBLIC_KEY_LEN];
        let len = create_recovery(&mut phrase, &mut key).unwrap();
        let phrase = &phrase[..len];
        let mut derived = [0; RECOVERY_PUBLIC_KEY_LEN];
        recovery_public_key(phrase, &mut derived).unwrap();
        assert_eq!(derived, key);

        let chain = chains::ELYSIUM_TESTNET;
        let mut signature = [0; RECOVERY_SIGNATURE_LEN];
        sign_recovery_request(phrase, chain, &ACCOUNT, 3, &[9; 32], &mut signature).unwrap();
        assert_eq!(
            verify_recovery_request(&key, chain, &ACCOUNT, 3, &[9; 32], &signature),
            Ok(())
        );
        assert_eq!(
            verify_recovery_request(&key, chain, &ACCOUNT, 4, &[9; 32], &signature),
            Err(Failure::Verify(VerifyError::InvalidSignature))
        );
        assert_eq!(
            recovery_public_key(&[0xc3], &mut derived),
            Err(Failure::InvalidArgument)
        );
        assert_eq!(
            sign_recovery_request(&[0xc3], chain, &ACCOUNT, 3, &[9; 32], &mut signature),
            Err(Failure::InvalidArgument)
        );
    }

    #[test]
    fn public_functions_match_quansium_verify() {
        let mut out = [0; 32];
        recovery_key_id(&[5; 48], &mut out);
        assert_eq!(out, RecoveryPublicKey::new([5; 48]).id());

        let commitment = KeyCommitment::from_bytes([6; 32]);
        account_salt(&[6; 32], None, &mut out);
        assert_eq!(out, account::salt(&commitment, None));
        account_salt(&[6; 32], Some(&[5; 48]), &mut out);
        assert_eq!(
            out,
            account::salt(&commitment, Some(&RecoveryPublicKey::new([5; 48])))
        );

        let mut address = [0; 20];
        create2_address(&[1; 20], &[2; 32], &[3; 32], &mut address);
        assert_eq!(
            &address,
            account::create2(&Address::new([1; 20]), &[2; 32], &[3; 32]).as_bytes()
        );

        assert_eq!(
            key_commitment(&[0; MLDSA_PUBLIC_KEY_LEN], &[4; P256_PUBLIC_KEY_LEN], &mut out),
            Err(Failure::Verify(VerifyError::InvalidPublicKey))
        );
        assert_eq!(
            field_commitment(&[1, 2, 3], &mut out),
            Err(Failure::Verify(VerifyError::InvalidLength))
        );
    }

    #[test]
    fn values_equal_those_of_the_typescript_tests() {
        // The same values are checked in WebAssembly by the tests of the TypeScript package, so native and
        // WebAssembly builds agree, as required by CORE-203.
        const BACKUP: &str = "cactus absurd avoid scissors anxiety gather lottery category door army half long cage bachelor another expect people blade school educate curtain scrub monitor lamp hire";
        const RECOVERY: &str = "cactus absurd avoid scissors anxiety gather lottery category door army half long cage bachelor another expect people blade school educate curtain scrub monitor latin pigeon";
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|b| std::format!("{b:02x}"))
                .collect::<std::string::String>()
        };

        let mut sessions = Sessions::new();
        let handle = restore(&mut sessions, BACKUP.as_bytes()).unwrap();
        let keys = keys(&sessions, handle);
        assert_eq!(
            hex(&keys.commitment),
            "7ae82e612f1a033bc5e3e3642f74d711f7f92353d48172cfdb9769be5f83d1f0"
        );
        assert_eq!(
            hex(&keys.p256),
            "04cea7c8bc2ade6d2ef173b0244695f2f59e863ef9620d8b9e7e51dd5280a209d55401fabe5a56c3d206df1747ec3aeec40ae8e2633c77fffdac825ab152b19bab"
        );
        let mut recovery_key = [0; RECOVERY_PUBLIC_KEY_LEN];
        recovery_public_key(RECOVERY.as_bytes(), &mut recovery_key).unwrap();
        assert_eq!(
            hex(&recovery_key),
            "0bd890a199ff7d6460c0e386fa01c5880f151eca5d00657ef730c976362f2096c13b25e97bf6d199261a68492fb4c97f"
        );
        let mut salt = [0; 32];
        account_salt(&keys.commitment, Some(&recovery_key), &mut salt);
        assert_eq!(
            hex(&salt),
            "8fc6926f05368d1592f1c1f3171a239497b86f3166abafcdf133b5e1eb9f3ddb"
        );
    }

    #[test]
    fn outputs_that_do_not_fit_are_rejected() {
        let mut out = [0; 2];
        assert_eq!(write(&[1, 2, 3], &mut out), Err(Failure::InvalidArgument));
        assert_eq!(write(&[1, 2], &mut out), Ok(2));
        assert_eq!(out, [1, 2]);
    }
}
