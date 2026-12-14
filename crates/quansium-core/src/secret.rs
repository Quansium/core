//! Secret types.
//!
//! They erase their memory when they are dropped, through `zeroize`, and implement neither `Debug`,
//! `Display` nor `Clone`, as required by CORE-102. No function returns their bytes.

use alloc::boxed::Box;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Length of the master secret and of the recovery secret in bytes.
pub(crate) const LEN: usize = 32;

/// Master secret of a wallet, 32 bytes, from which the account keys are derived.
///
/// The backup phrase encodes it and the vault keeps it encrypted, as defined in the specification of key
/// derivation. It is created by [`MasterSecret::generate`] or restored by
/// [`MasterSecret::from_backup_phrase`]. It cannot be printed or copied:
///
/// ```compile_fail,E0599
/// fn copy(secret: &quansium_core::MasterSecret) -> quansium_core::MasterSecret {
///     secret.clone()
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn print(secret: &quansium_core::MasterSecret) -> String {
///     format!("{secret:?}")
/// }
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterSecret([u8; LEN]);

impl MasterSecret {
    /// Takes the bytes of a master secret.
    pub(crate) const fn from_bytes(bytes: [u8; LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the bytes of the master secret.
    pub(crate) const fn as_bytes(&self) -> &[u8; LEN] {
        &self.0
    }

    /// Moves the master secret to the heap. The bytes are copied into the allocation, and `self` is
    /// erased when it is dropped at the end of the call, so no copy is left in the place it came from.
    pub(crate) fn into_box(self) -> Box<Self> {
        let mut boxed = Box::new(Self([0; LEN]));
        boxed.0.copy_from_slice(&self.0);
        boxed
    }
}

/// Recovery secret, 32 bytes, from which the recovery key is derived.
///
/// The recovery phrase encodes it. It is independent of the master secret, as required by CORE-012, and
/// it is never stored. It is created by [`RecoverySecret::generate`] or restored by
/// [`RecoverySecret::from_recovery_phrase`]. It cannot be printed or copied:
///
/// ```compile_fail,E0599
/// fn copy(secret: &quansium_core::RecoverySecret) -> quansium_core::RecoverySecret {
///     secret.clone()
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn print(secret: &quansium_core::RecoverySecret) -> String {
///     format!("{secret:?}")
/// }
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RecoverySecret([u8; LEN]);

impl RecoverySecret {
    /// Takes the bytes of a recovery secret.
    pub(crate) const fn from_bytes(bytes: [u8; LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the bytes of the recovery secret.
    pub(crate) const fn as_bytes(&self) -> &[u8; LEN] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::{MasterSecret, RecoverySecret};
    use zeroize::{Zeroize, ZeroizeOnDrop};

    /// Compiles only if the secrets erase their memory when they are dropped.
    #[test]
    fn secret_types_erase_their_memory_on_drop() {
        fn erases<T: ZeroizeOnDrop>() {}
        erases::<MasterSecret>();
        erases::<RecoverySecret>();
    }

    #[test]
    fn zeroize_erases_the_bytes() {
        let mut master = MasterSecret::from_bytes([0xa5; 32]);
        master.zeroize();
        assert_eq!(master.as_bytes(), &[0; 32]);
        let mut recovery = RecoverySecret::from_bytes([0x5a; 32]);
        recovery.zeroize();
        assert_eq!(recovery.as_bytes(), &[0; 32]);
    }
}
