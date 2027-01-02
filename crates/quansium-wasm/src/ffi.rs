//! Exports of the module and the import of randomness. All `unsafe` code of Core is in this module.
//!
//! # Conditions of every export
//!
//! The wrapper allocates the buffers with [`alloc`] and passes one call at a time, as set in the design
//! of Core. For every export:
//!
//! * A pointer documented as `N` bytes of input points to `N` bytes that can be read, and an output
//!   pointer points to `N` bytes that can be written. A pointer with a length can be read for that many
//!   bytes, and may be null when the length is 0.
//! * No output overlaps another buffer of the call, and no buffer changes during the call.
//! * A null pointer where bytes are required returns the status 3001 and reads nothing.
//!
//! Outputs are written only on success, except for lengths. A status of 0 means success, any other
//! value is the code of the error.
//!
//! Every export that reaches a secret runs inside `stack::erased`, which erases the stack of the call.

#![allow(unsafe_code)]

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::slice;
use std::sync::{Mutex, MutexGuard, PoisonError};

use quansium_core::{AccountKeyId, Sessions, VAULT_LEN};
use zeroize::Zeroize;

use crate::Failure;
use crate::api::{
    self, CONTENT_LEN, FIELD_CAPACITY, MLDSA_PUBLIC_KEY_LEN, OPERATION_FIXED_LEN, Operation,
    P256_PUBLIC_KEY_LEN, PHRASE_CAPACITY, RECOVERY_PUBLIC_KEY_LEN,
};
use crate::stack::erased;

/// The sessions of the instance.
static SESSIONS: Mutex<Sessions> = Mutex::new(Sessions::new());

/// Locks the sessions. The module aborts on panic, so the lock is never poisoned there.
fn sessions() -> MutexGuard<'static, Sessions> {
    SESSIONS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Alignment of every buffer.
const ALIGN: usize = 8;

/// The status of a result.
fn status(result: Result<(), Failure>) -> u32 {
    match result {
        Ok(()) => 0,
        Err(failure) => failure.code(),
    }
}

/// Reads `len` bytes. A null pointer is accepted only for no bytes.
///
/// # Safety
///
/// If `len` is not 0 and `ptr` is not null, `ptr` points to `len` bytes that can be read.
unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], Failure> {
    if len == 0 {
        Ok(&[])
    } else if ptr.is_null() {
        Err(Failure::InvalidArgument)
    } else {
        // SAFETY: guaranteed by the caller.
        Ok(unsafe { slice::from_raw_parts(ptr, len) })
    }
}

/// Reads `N` bytes.
///
/// # Safety
///
/// If `ptr` is not null, it points to `N` bytes that can be read.
unsafe fn array<'a, const N: usize>(ptr: *const u8) -> Result<&'a [u8; N], Failure> {
    // SAFETY: an array of bytes has alignment 1, and the caller guarantees the length.
    unsafe { ptr.cast::<[u8; N]>().as_ref() }.ok_or(Failure::InvalidArgument)
}

/// Writes `N` bytes.
///
/// # Safety
///
/// If `ptr` is not null, it points to `N` bytes that can be written and that no other reference of the
/// call reaches.
unsafe fn array_mut<'a, const N: usize>(ptr: *mut u8) -> Result<&'a mut [u8; N], Failure> {
    // SAFETY: an array of bytes has alignment 1, and the caller guarantees the length and exclusivity.
    unsafe { ptr.cast::<[u8; N]>().as_mut() }.ok_or(Failure::InvalidArgument)
}

/// Writes a number of 4 bytes in little-endian order, the byte order of WebAssembly.
///
/// # Safety
///
/// If `ptr` is not null, it points to 4 bytes that can be written.
unsafe fn write_u32(ptr: *mut u8, value: usize) -> Result<(), Failure> {
    let value = u32::try_from(value).map_err(|_| Failure::InvalidArgument)?;
    // SAFETY: guaranteed by the caller.
    *unsafe { array_mut::<4>(ptr) }? = value.to_le_bytes();
    Ok(())
}

/// Reads a user operation.
///
/// # Safety
///
/// The pointers satisfy the conditions of [`array`] and [`bytes`].
unsafe fn operation<'a>(
    fixed: *const u8,
    init_code: *const u8,
    init_code_len: usize,
    call_data: *const u8,
    call_data_len: usize,
    paymaster_and_data: *const u8,
    paymaster_and_data_len: usize,
) -> Result<Operation<'a>, Failure> {
    // SAFETY: guaranteed by the caller.
    unsafe {
        Ok(Operation {
            fixed: array::<OPERATION_FIXED_LEN>(fixed)?,
            init_code: bytes(init_code, init_code_len)?,
            call_data: bytes(call_data, call_data_len)?,
            paymaster_and_data: bytes(paymaster_and_data, paymaster_and_data_len)?,
        })
    }
}

/// Allocates `len` bytes set to zero, aligned to 8 bytes. Returns null if `len` is 0 or the memory is
/// exhausted.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    match Layout::from_size_align(len, ALIGN) {
        // SAFETY: the layout has a size other than 0.
        Ok(layout) if len != 0 => unsafe { alloc_zeroed(layout) },
        _ => core::ptr::null_mut(),
    }
}

/// Erases and releases a buffer of [`alloc`]. A null pointer is ignored.
///
/// # Safety
///
/// `ptr` is null or was returned by [`alloc`] with the same `len` and has not been released.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn free(ptr: *mut u8, len: usize) {
    let Ok(layout) = Layout::from_size_align(len, ALIGN) else {
        return;
    };
    if ptr.is_null() || len == 0 {
        return;
    }
    // SAFETY: the buffer came from `alloc` with this layout, as guaranteed by the caller.
    unsafe {
        slice::from_raw_parts_mut(ptr, len).zeroize();
        dealloc(ptr, layout);
    }
}

/// Creates a master secret in a new session. Writes the handle to `handle_out` (4 bytes), the backup
/// phrase to `phrase_out` ([`PHRASE_CAPACITY`] bytes) and its length to `phrase_len_out` (4 bytes).
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn session_create(
    handle_out: *mut u8,
    phrase_out: *mut u8,
    phrase_len_out: *mut u8,
) -> u32 {
    // SAFETY: the conditions of the module.
    status(erased(|| unsafe {
        let phrase = array_mut::<PHRASE_CAPACITY>(phrase_out)?;
        // Check the small outputs before a session is opened.
        write_u32(handle_out, 0)?;
        write_u32(phrase_len_out, 0)?;
        let (handle, len) = api::create(&mut sessions(), phrase)?;
        write_u32(handle_out, handle as usize)?;
        write_u32(phrase_len_out, len)
    }))
}

/// Restores a master secret from the backup phrase (`phrase_len` bytes of UTF-8) in a new session and
/// writes its handle to `handle_out` (4 bytes).
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn session_restore(phrase: *const u8, phrase_len: usize, handle_out: *mut u8) -> u32 {
    // SAFETY: the conditions of the module.
    status(erased(|| unsafe {
        let phrase = bytes(phrase, phrase_len)?;
        write_u32(handle_out, 0)?;
        let handle = api::restore(&mut sessions(), phrase)?;
        write_u32(handle_out, handle as usize)
    }))
}

/// Opens a vault (`vault_len` bytes) with the password (`password_len` bytes of UTF-8 in Normalization
/// Form C) in a new session and writes its handle to `handle_out` (4 bytes).
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn session_open_vault(
    vault: *const u8,
    vault_len: usize,
    password: *const u8,
    password_len: usize,
    handle_out: *mut u8,
) -> u32 {
    // SAFETY: the conditions of the module.
    status(erased(|| unsafe {
        let vault = bytes(vault, vault_len)?;
        let password = bytes(password, password_len)?;
        write_u32(handle_out, 0)?;
        let handle = api::open_vault(&mut sessions(), vault, password)?;
        write_u32(handle_out, handle as usize)
    }))
}

/// Writes the master secret of a session to a new vault with the password (`password_len` bytes) and
/// writes the vault to `vault_out` ([`VAULT_LEN`] bytes).
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn session_write_vault(
    handle: u32,
    password: *const u8,
    password_len: usize,
    vault_out: *mut u8,
) -> u32 {
    // SAFETY: the conditions of the module.
    status(erased(|| unsafe {
        let password = bytes(password, password_len)?;
        let vault = array_mut::<VAULT_LEN>(vault_out)?;
        api::write_vault(&sessions(), handle, password, vault)
    }))
}

/// Closes a session and erases its master secret.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn session_close(handle: u32) -> u32 {
    status(erased(|| api::close(&mut sessions(), handle)))
}

/// Closes every session and erases the master secrets. Returns 0.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn session_close_all() -> u32 {
    sessions().close_all();
    0
}

/// Derives the public keys of an account key of a session: the ML-DSA-65 public key to `mldsa_out`
/// ([`MLDSA_PUBLIC_KEY_LEN`] bytes), the P-256 public key to `p256_out` ([`P256_PUBLIC_KEY_LEN`] bytes)
/// and the key commitment to `commitment_out` (32 bytes).
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn session_account_public_key(
    handle: u32,
    chain_id: u64,
    account_index: u32,
    key_index: u32,
    mldsa_out: *mut u8,
    p256_out: *mut u8,
    commitment_out: *mut u8,
) -> u32 {
    let key = AccountKeyId {
        chain_id,
        account_index,
        key_index,
    };
    // SAFETY: the conditions of the module.
    status(erased(|| unsafe {
        api::account_public_key(
            &sessions(),
            handle,
            &key,
            array_mut(mldsa_out)?,
            array_mut(p256_out)?,
            array_mut(commitment_out)?,
        )
    }))
}

/// Signs a user operation with an account key of a session, for the purpose 0 (operation) or 1
/// (configuration). `entry_point` has 20 bytes and `fixed` has [`OPERATION_FIXED_LEN`] bytes. Writes the
/// signature field to `field_out` ([`FIELD_CAPACITY`] bytes) and its length to `field_len_out` (4
/// bytes).
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn session_sign_operation(
    handle: u32,
    chain_id: u64,
    account_index: u32,
    key_index: u32,
    purpose: u32,
    entry_point: *const u8,
    fixed: *const u8,
    init_code: *const u8,
    init_code_len: usize,
    call_data: *const u8,
    call_data_len: usize,
    paymaster_and_data: *const u8,
    paymaster_and_data_len: usize,
    field_out: *mut u8,
    field_len_out: *mut u8,
) -> u32 {
    let key = AccountKeyId {
        chain_id,
        account_index,
        key_index,
    };
    // SAFETY: the conditions of the module.
    status(erased(|| unsafe {
        let operation = operation(
            fixed,
            init_code,
            init_code_len,
            call_data,
            call_data_len,
            paymaster_and_data,
            paymaster_and_data_len,
        )?;
        let field = array_mut::<FIELD_CAPACITY>(field_out)?;
        write_u32(field_len_out, 0)?;
        let len = api::sign_operation(
            &sessions(),
            handle,
            &key,
            purpose,
            array(entry_point)?,
            &operation,
            field,
        )?;
        write_u32(field_len_out, len)
    }))
}

/// Signs the hash of an ERC-1271 message (32 bytes) for the account (20 bytes) with an account key of a
/// session. Writes the signature field to `field_out` ([`FIELD_CAPACITY`] bytes) and its length to
/// `field_len_out` (4 bytes).
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn session_sign_message(
    handle: u32,
    chain_id: u64,
    account_index: u32,
    key_index: u32,
    account: *const u8,
    hash: *const u8,
    field_out: *mut u8,
    field_len_out: *mut u8,
) -> u32 {
    let key = AccountKeyId {
        chain_id,
        account_index,
        key_index,
    };
    // SAFETY: the conditions of the module.
    status(erased(|| unsafe {
        let field = array_mut::<FIELD_CAPACITY>(field_out)?;
        write_u32(field_len_out, 0)?;
        let len = api::sign_message(&sessions(), handle, &key, array(account)?, array(hash)?, field)?;
        write_u32(field_len_out, len)
    }))
}

/// Creates a recovery secret. Writes the recovery phrase to `phrase_out` ([`PHRASE_CAPACITY`] bytes),
/// its length to `phrase_len_out` (4 bytes) and the recovery key to `key_out`
/// ([`RECOVERY_PUBLIC_KEY_LEN`] bytes).
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn recovery_create(
    phrase_out: *mut u8,
    phrase_len_out: *mut u8,
    key_out: *mut u8,
) -> u32 {
    // SAFETY: the conditions of the module.
    status(erased(|| unsafe {
        let phrase = array_mut::<PHRASE_CAPACITY>(phrase_out)?;
        let key = array_mut::<RECOVERY_PUBLIC_KEY_LEN>(key_out)?;
        write_u32(phrase_len_out, 0)?;
        let len = api::create_recovery(phrase, key)?;
        write_u32(phrase_len_out, len)
    }))
}

/// Derives the recovery key from the recovery phrase (`phrase_len` bytes of UTF-8) and writes it to
/// `key_out` ([`RECOVERY_PUBLIC_KEY_LEN`] bytes).
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn recovery_public_key(phrase: *const u8, phrase_len: usize, key_out: *mut u8) -> u32 {
    // SAFETY: the conditions of the module.
    status(erased(|| unsafe {
        api::recovery_public_key(bytes(phrase, phrase_len)?, array_mut(key_out)?)
    }))
}

/// Signs a recovery request with the recovery phrase (`phrase_len` bytes of UTF-8), for the account (20
/// bytes), the recovery counter and the key commitment of the new account key (32 bytes). Writes the
/// signature to `signature_out` ([`api::RECOVERY_SIGNATURE_LEN`] bytes).
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn recovery_sign(
    phrase: *const u8,
    phrase_len: usize,
    chain_id: u64,
    account: *const u8,
    counter: u64,
    new_key: *const u8,
    signature_out: *mut u8,
) -> u32 {
    // SAFETY: the conditions of the module.
    status(erased(|| unsafe {
        api::sign_recovery_request(
            bytes(phrase, phrase_len)?,
            chain_id,
            array(account)?,
            counter,
            array(new_key)?,
            array_mut(signature_out)?,
        )
    }))
}

/// Computes the key commitment of an ML-DSA-65 public key ([`MLDSA_PUBLIC_KEY_LEN`] bytes) and a P-256
/// public key ([`P256_PUBLIC_KEY_LEN`] bytes) and writes it to `out` (32 bytes).
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn key_commitment(mldsa: *const u8, p256: *const u8, out: *mut u8) -> u32 {
    // SAFETY: the conditions of the module.
    status(unsafe {
        (|| {
            api::key_commitment(
                array::<MLDSA_PUBLIC_KEY_LEN>(mldsa)?,
                array::<P256_PUBLIC_KEY_LEN>(p256)?,
                array_mut(out)?,
            )
        })()
    })
}

/// Reads a signature field (`field_len` bytes) and writes the key commitment of its keys to `out` (32
/// bytes).
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn field_commitment(field: *const u8, field_len: usize, out: *mut u8) -> u32 {
    // SAFETY: the conditions of the module.
    status(unsafe { (|| api::field_commitment(bytes(field, field_len)?, array_mut(out)?))() })
}

/// Reads the content of a user operation, which is passed as in [`session_sign_operation`]. Writes the fixed
/// part to `head_out` ([`CONTENT_LEN`] bytes), the calls to `calls_out` (`call_data_len` bytes) and their
/// number to `count_out` (4 bytes), see [`api::operation_content`]. `calls_out` may be null if
/// `call_data_len` is 0.
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn operation_content(
    fixed: *const u8,
    init_code: *const u8,
    init_code_len: usize,
    call_data: *const u8,
    call_data_len: usize,
    paymaster_and_data: *const u8,
    paymaster_and_data_len: usize,
    head_out: *mut u8,
    calls_out: *mut u8,
    count_out: *mut u8,
) -> u32 {
    // SAFETY: the conditions of the module.
    status(unsafe {
        (|| {
            let operation = operation(
                fixed,
                init_code,
                init_code_len,
                call_data,
                call_data_len,
                paymaster_and_data,
                paymaster_and_data_len,
            )?;
            let calls: &mut [u8] = if call_data_len == 0 {
                &mut []
            } else if calls_out.is_null() {
                return Err(Failure::InvalidArgument);
            } else {
                // SAFETY: the caller guarantees the length and exclusivity.
                slice::from_raw_parts_mut(calls_out, call_data_len)
            };
            let count = api::operation_content(&operation, array_mut::<CONTENT_LEN>(head_out)?, calls)?;
            write_u32(count_out, count)
        })()
    })
}

/// Verifies a signature field (`field_len` bytes) of a user operation against the key commitment (32
/// bytes) and the ML-DSA-65 public key ([`MLDSA_PUBLIC_KEY_LEN`] bytes), for the purpose 0 (operation)
/// or 1 (configuration). The other arguments are those of [`session_sign_operation`]. Returns 0 if the
/// signature is valid.
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn verify_operation(
    field: *const u8,
    field_len: usize,
    commitment: *const u8,
    mldsa: *const u8,
    purpose: u32,
    chain_id: u64,
    entry_point: *const u8,
    fixed: *const u8,
    init_code: *const u8,
    init_code_len: usize,
    call_data: *const u8,
    call_data_len: usize,
    paymaster_and_data: *const u8,
    paymaster_and_data_len: usize,
) -> u32 {
    // SAFETY: the conditions of the module.
    status(unsafe {
        (|| {
            let operation = operation(
                fixed,
                init_code,
                init_code_len,
                call_data,
                call_data_len,
                paymaster_and_data,
                paymaster_and_data_len,
            )?;
            api::verify_operation(
                bytes(field, field_len)?,
                array(commitment)?,
                array(mldsa)?,
                purpose,
                chain_id,
                array(entry_point)?,
                &operation,
            )
        })()
    })
}

/// Verifies a signature field (`field_len` bytes) of the hash of an ERC-1271 message (32 bytes) for the
/// account (20 bytes), against the key commitment (32 bytes) and the ML-DSA-65 public key
/// ([`MLDSA_PUBLIC_KEY_LEN`] bytes). Returns 0 if the signature is valid.
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn verify_message(
    field: *const u8,
    field_len: usize,
    commitment: *const u8,
    mldsa: *const u8,
    chain_id: u64,
    account: *const u8,
    hash: *const u8,
) -> u32 {
    // SAFETY: the conditions of the module.
    status(unsafe {
        (|| {
            api::verify_message(
                bytes(field, field_len)?,
                array(commitment)?,
                array(mldsa)?,
                chain_id,
                array(account)?,
                array(hash)?,
            )
        })()
    })
}

/// Verifies the signature (`signature_len` bytes) of a recovery request with the recovery key
/// ([`RECOVERY_PUBLIC_KEY_LEN`] bytes), for the account (20 bytes), the recovery counter and the key
/// commitment of the new account key (32 bytes). Returns 0 if the signature is valid.
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn verify_recovery_request(
    recovery_key: *const u8,
    chain_id: u64,
    account: *const u8,
    counter: u64,
    new_key: *const u8,
    signature: *const u8,
    signature_len: usize,
) -> u32 {
    // SAFETY: the conditions of the module.
    status(unsafe {
        (|| {
            api::verify_recovery_request(
                array(recovery_key)?,
                chain_id,
                array(account)?,
                counter,
                array(new_key)?,
                bytes(signature, signature_len)?,
            )
        })()
    })
}

/// Writes the identifier of a recovery key ([`RECOVERY_PUBLIC_KEY_LEN`] bytes) in the event
/// `RecoveryKeySet` to `out` (32 bytes).
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn recovery_key_id(key: *const u8, out: *mut u8) -> u32 {
    // SAFETY: the conditions of the module.
    status(unsafe {
        (|| {
            api::recovery_key_id(array(key)?, array_mut(out)?);
            Ok(())
        })()
    })
}

/// Writes the salt of the address of an account to `out` (32 bytes), from the key commitment (32 bytes)
/// and the recovery key ([`RECOVERY_PUBLIC_KEY_LEN`] bytes), or null for an account without one.
///
/// # Safety
///
/// The conditions of the module. `recovery_key` may be null.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn account_salt(commitment: *const u8, recovery_key: *const u8, out: *mut u8) -> u32 {
    // SAFETY: the conditions of the module.
    status(unsafe {
        (|| {
            let recovery_key = if recovery_key.is_null() {
                None
            } else {
                Some(array(recovery_key)?)
            };
            api::account_salt(array(commitment)?, recovery_key, array_mut(out)?);
            Ok(())
        })()
    })
}

/// Writes the address of a contract created with `CREATE2` to `out` (20 bytes), from the deployer (20
/// bytes), the salt (32 bytes) and the hash of the init code (32 bytes).
///
/// # Safety
///
/// The conditions of the module.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn create2_address(
    deployer: *const u8,
    salt: *const u8,
    init_code_hash: *const u8,
    out: *mut u8,
) -> u32 {
    // SAFETY: the conditions of the module.
    status(unsafe {
        (|| {
            api::create2_address(
                array(deployer)?,
                array(salt)?,
                array(init_code_hash)?,
                array_mut(out)?,
            );
            Ok(())
        })()
    })
}

/// The custom backend of `getrandom`, over the function `random_fill` that the host provides in the
/// import module `quansium`. The wrapper implements it with `crypto.getRandomValues` in parts of at most
/// 65,536 bytes and returns 0 on success, as set in decision 0043.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod random {
    #[link(wasm_import_module = "quansium")]
    unsafe extern "C" {
        /// Fills `len` bytes at `ptr` with random bytes. Returns 0 on success.
        fn random_fill(ptr: *mut u8, len: usize) -> u32;
    }

    /// Fills `len` bytes at `dest`.
    ///
    /// # Safety
    ///
    /// `getrandom` passes `len` bytes at `dest` that can be written.
    #[unsafe(no_mangle)]
    unsafe extern "Rust" fn __getrandom_v03_custom(
        dest: *mut u8,
        len: usize,
    ) -> Result<(), getrandom::Error> {
        // SAFETY: the host writes at most `len` bytes at `dest`, which `getrandom` provides.
        match unsafe { random_fill(dest, len) } {
            0 => Ok(()),
            _ => Err(getrandom::Error::UNEXPECTED),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::OPERATION_FIXED_LEN;
    use core::ptr::{null, null_mut};

    const CHAIN: u64 = 99_801;

    fn u32_of(bytes: &[u8; 4]) -> usize {
        u32::from_le_bytes(*bytes) as usize
    }

    #[test]
    fn buffers_are_zeroed_aligned_and_released() {
        assert!(alloc(0).is_null());
        assert!(alloc(usize::MAX).is_null());
        let ptr = alloc(40);
        assert!(!ptr.is_null());
        assert_eq!(ptr as usize % ALIGN, 0);
        // SAFETY: the buffer has 40 bytes.
        unsafe {
            assert!(slice::from_raw_parts(ptr, 40).iter().all(|b| *b == 0));
            ptr.write_bytes(0xaa, 40);
            free(ptr, 40);
            free(null_mut(), 40);
            free(ptr, 0);
            free(ptr, usize::MAX);
        }
    }

    #[test]
    fn null_pointers_return_an_invalid_argument() {
        let mut out = [0; 32];
        let key = [5; 48];
        // SAFETY: the buffers have the documented sizes, and null pointers are allowed by the conditions.
        unsafe {
            assert_eq!(recovery_key_id(null(), out.as_mut_ptr()), 3001);
            assert_eq!(recovery_key_id(key.as_ptr(), null_mut()), 3001);
            assert_eq!(field_commitment(null(), 10, out.as_mut_ptr()), 3001);
            assert_eq!(field_commitment(null(), 0, out.as_mut_ptr()), 1001);
            assert_eq!(session_restore(null(), 5, out.as_mut_ptr()), 3001);
            assert_eq!(session_create(null_mut(), null_mut(), null_mut()), 3001);
            let mut handle = [0; 4];
            let mut phrase = [0; PHRASE_CAPACITY];
            assert_eq!(
                session_create(null_mut(), phrase.as_mut_ptr(), handle.as_mut_ptr()),
                3001
            );
        }
        assert!(write_u32_rejects_large_values());
    }

    fn write_u32_rejects_large_values() -> bool {
        let mut out = [0; 4];
        // SAFETY: the buffer has 4 bytes.
        unsafe {
            write_u32(out.as_mut_ptr(), usize::MAX) == Err(Failure::InvalidArgument) || usize::BITS == 32
        }
    }

    #[test]
    fn public_functions_write_their_outputs() {
        let mut out = [0; 32];
        let mut salt = [0; 32];
        let mut address = [0; 20];
        let commitment = [6; 32];
        let key = [5; 48];
        // SAFETY: the buffers have the documented sizes.
        unsafe {
            assert_eq!(recovery_key_id(key.as_ptr(), out.as_mut_ptr()), 0);
            assert_eq!(account_salt(commitment.as_ptr(), null(), salt.as_mut_ptr()), 0);
            let without = salt;
            assert_eq!(
                account_salt(commitment.as_ptr(), key.as_ptr(), salt.as_mut_ptr()),
                0
            );
            assert_ne!(salt, without);
            assert_eq!(
                create2_address(
                    [1; 20].as_ptr(),
                    [2; 32].as_ptr(),
                    [3; 32].as_ptr(),
                    address.as_mut_ptr()
                ),
                0
            );
        }
        assert_ne!(out, [0; 32]);
        assert_ne!(address, [0; 20]);
    }

    #[test]
    fn the_content_of_an_operation_is_written() {
        // execute(0x11.., 5, 0xa9059cbb01)
        let mut call_data = vec![0xb6, 0x1d, 0x27, 0xf6];
        for (at, byte) in [(31, 0), (31, 5), (31, 0x60), (31, 5)] {
            let mut word = [0; 32];
            word[at] = byte;
            call_data.extend_from_slice(&word);
        }
        call_data[16..36].fill(0x11);
        call_data.extend_from_slice(&[0xa9, 0x05, 0x9c, 0xbb, 1]);
        call_data.resize(4 + 5 * 32, 0);
        let mut fixed = [0; OPERATION_FIXED_LEN];
        fixed[67] = 2; // gas for the verification
        fixed[147] = 3; // largest fee
        let mut paymaster = vec![0x44; 20];
        paymaster.resize(52, 0);
        let mut head = [0xff; CONTENT_LEN];
        let mut calls = vec![0xff; call_data.len()];
        let mut count = [0xff; 4];
        let mut read = |call_data: &[u8], calls: *mut u8, head: *mut u8| {
            // SAFETY: the buffers have the documented sizes, and null pointers are allowed by the conditions.
            unsafe {
                operation_content(
                    fixed.as_ptr(),
                    null(),
                    0,
                    call_data.as_ptr(),
                    call_data.len(),
                    paymaster.as_ptr(),
                    paymaster.len(),
                    head,
                    calls,
                    count.as_mut_ptr(),
                )
            }
        };
        assert_eq!(read(&call_data, null_mut(), head.as_mut_ptr()), 3001);
        assert_eq!(read(&call_data, calls.as_mut_ptr(), null_mut()), 3001);
        assert_eq!(read(&call_data[..4], calls.as_mut_ptr(), head.as_mut_ptr()), 1010);
        assert_eq!(read(&[], null_mut(), head.as_mut_ptr()), 1010);
        assert_eq!(read(&call_data, calls.as_mut_ptr(), head.as_mut_ptr()), 0);
        assert_eq!(u32_of(&count), 1);
        assert_eq!(calls[..20], [0x11; 20]);
        assert_eq!(calls[51], 5);
        assert_eq!(calls[52..60], [132, 0, 0, 0, 5, 0, 0, 0]);
        // No action with an argument, no creation, and a paymaster.
        assert!(head[..151].iter().all(|byte| *byte == 0));
        assert_eq!(head[151], 1);
        assert_eq!(head[152..172], [0x44; 20]);
        assert_eq!((head[187], head[235], head[299]), (2, 3, 6));
    }

    #[test]
    fn a_wallet_works_through_the_exports() {
        let mut handle = [0; 4];
        let mut phrase = [0; PHRASE_CAPACITY];
        let mut len = [0; 4];
        let mut mldsa = [0; MLDSA_PUBLIC_KEY_LEN];
        let mut p256 = [0; P256_PUBLIC_KEY_LEN];
        let mut commitment = [0; 32];
        let mut computed = [0; 32];
        let mut field = [0; FIELD_CAPACITY];
        let mut vault = [0; VAULT_LEN];
        let account = [0x11; 20];
        let hash = [7; 32];
        let entry_point = [0x43; 20];
        let fixed = [2; OPERATION_FIXED_LEN];
        let call_data = [1, 2, 3];
        let password = b"password";

        // SAFETY: the buffers have the documented sizes and do not overlap.
        unsafe {
            assert_eq!(
                session_create(handle.as_mut_ptr(), phrase.as_mut_ptr(), len.as_mut_ptr()),
                0
            );
            let first = u32_of(&handle) as u32;
            let backup = phrase[..u32_of(&len)].to_vec();
            assert_eq!(
                session_account_public_key(
                    first,
                    CHAIN,
                    0,
                    0,
                    mldsa.as_mut_ptr(),
                    p256.as_mut_ptr(),
                    commitment.as_mut_ptr()
                ),
                0
            );
            assert_eq!(
                key_commitment(mldsa.as_ptr(), p256.as_ptr(), computed.as_mut_ptr()),
                0
            );
            assert_eq!(computed, commitment);

            assert_eq!(
                session_sign_message(
                    first,
                    CHAIN,
                    0,
                    0,
                    account.as_ptr(),
                    hash.as_ptr(),
                    field.as_mut_ptr(),
                    len.as_mut_ptr()
                ),
                0
            );
            let field_len = u32_of(&len);
            let verify = |chain_id| {
                verify_message(
                    field.as_ptr(),
                    field_len,
                    commitment.as_ptr(),
                    mldsa.as_ptr(),
                    chain_id,
                    account.as_ptr(),
                    hash.as_ptr(),
                )
            };
            assert_eq!(verify(CHAIN), 0);
            assert_eq!(verify(99_901), 1009);
            assert_eq!(
                field_commitment(field.as_ptr(), field_len, computed.as_mut_ptr()),
                0
            );
            assert_eq!(computed, commitment);

            assert_eq!(
                session_sign_operation(
                    first,
                    CHAIN,
                    0,
                    0,
                    1,
                    entry_point.as_ptr(),
                    fixed.as_ptr(),
                    null(),
                    0,
                    call_data.as_ptr(),
                    3,
                    null(),
                    0,
                    field.as_mut_ptr(),
                    len.as_mut_ptr()
                ),
                0
            );
            let verify = |purpose| {
                verify_operation(
                    field.as_ptr(),
                    u32_of(&len),
                    commitment.as_ptr(),
                    mldsa.as_ptr(),
                    purpose,
                    CHAIN,
                    entry_point.as_ptr(),
                    fixed.as_ptr(),
                    null(),
                    0,
                    call_data.as_ptr(),
                    3,
                    null(),
                    0,
                )
            };
            assert_eq!(verify(1), 0);
            assert_eq!(verify(0), 1009);
            assert_eq!(verify(2), 3001);

            assert_eq!(
                session_write_vault(first, password.as_ptr(), password.len(), vault.as_mut_ptr()),
                0
            );
            assert_eq!(
                session_open_vault(
                    vault.as_ptr(),
                    VAULT_LEN,
                    password.as_ptr(),
                    password.len(),
                    handle.as_mut_ptr()
                ),
                0
            );
            let second = u32_of(&handle) as u32;
            assert!(second > first);
            assert_eq!(
                session_open_vault(
                    vault.as_ptr(),
                    VAULT_LEN,
                    password.as_ptr(),
                    4,
                    handle.as_mut_ptr()
                ),
                2012
            );
            assert_eq!(
                session_restore(backup.as_ptr(), backup.len(), handle.as_mut_ptr()),
                0
            );
            let third = u32_of(&handle) as u32;

            assert_eq!(session_close(first), 0);
            assert_eq!(session_close(first), 2015);
            assert_eq!(
                session_sign_message(
                    first,
                    CHAIN,
                    0,
                    0,
                    account.as_ptr(),
                    hash.as_ptr(),
                    field.as_mut_ptr(),
                    len.as_mut_ptr()
                ),
                2015
            );
            assert_eq!(session_close_all(), 0);
            assert_eq!(session_close(second), 2015);
            assert_eq!(session_close(third), 2015);
        }
    }

    #[test]
    fn recovery_works_through_the_exports() {
        let mut phrase = [0; PHRASE_CAPACITY];
        let mut len = [0; 4];
        let mut key = [0; RECOVERY_PUBLIC_KEY_LEN];
        let mut derived = [0; RECOVERY_PUBLIC_KEY_LEN];
        let mut signature = vec![0; api::RECOVERY_SIGNATURE_LEN];
        let account = [0x11; 20];
        let new_key = [9; 32];
        // SAFETY: the buffers have the documented sizes and do not overlap.
        unsafe {
            assert_eq!(
                recovery_create(phrase.as_mut_ptr(), len.as_mut_ptr(), key.as_mut_ptr()),
                0
            );
            let phrase_len = u32_of(&len);
            assert_eq!(
                recovery_public_key(phrase.as_ptr(), phrase_len, derived.as_mut_ptr()),
                0
            );
            assert_eq!(derived, key);
            assert_eq!(
                recovery_sign(
                    phrase.as_ptr(),
                    phrase_len,
                    CHAIN,
                    account.as_ptr(),
                    3,
                    new_key.as_ptr(),
                    signature.as_mut_ptr()
                ),
                0
            );
            let verify = |counter| {
                verify_recovery_request(
                    key.as_ptr(),
                    CHAIN,
                    account.as_ptr(),
                    counter,
                    new_key.as_ptr(),
                    signature.as_ptr(),
                    signature.len(),
                )
            };
            assert_eq!(verify(3), 0);
            assert_eq!(verify(4), 1009);
            assert_eq!(
                recovery_sign(
                    null(),
                    0,
                    CHAIN,
                    account.as_ptr(),
                    3,
                    new_key.as_ptr(),
                    null_mut()
                ),
                3001
            );
        }
    }
}
