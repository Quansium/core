//! Sessions: the unlocked master secrets of one instance of Core, reached through handles, as set in
//! decision 0044.
//!
//! A handle is a number. Handles are counted from 1 in each table and never reused, so a closed handle
//! returns [`Error::UnknownSession`] and never reaches another session. Core has no clock: the extension
//! closes sessions after inactivity, as required by WAL-302, and closes all of them when it locks.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::{Error, MasterSecret, Phrase};

/// Table of open sessions.
///
/// Each session holds one master secret on the heap. Closing a session, [`Sessions::close_all`] and
/// dropping the table erase the master secrets.
pub struct Sessions {
    /// Open sessions in the order they were opened. The master secrets are boxed, so growing the vector
    /// moves only pointers and leaves no copy of a secret behind.
    open: Vec<(u32, Box<MasterSecret>)>,
    /// The last handle returned, 0 before the first one.
    last: u32,
}

impl Sessions {
    /// An empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            open: Vec::new(),
            last: 0,
        }
    }

    /// Opens the vault with the password, as [`MasterSecret::from_vault`] does, and returns the handle of
    /// a new session.
    ///
    /// # Errors
    ///
    /// * [`Error::SessionsExhausted`] if no handle is left. The vault is not opened then.
    /// * The errors of [`MasterSecret::from_vault`].
    pub fn open_vault(&mut self, vault: &[u8], password: &[u8]) -> Result<u32, Error> {
        let handle = self.next_handle()?;
        let secret = MasterSecret::from_vault(vault, password)?;
        Ok(self.insert(handle, secret))
    }

    /// Creates a new master secret, as [`MasterSecret::generate`] does, and returns the handle of a new
    /// session and the backup phrase, which the wallet shows once.
    ///
    /// # Errors
    ///
    /// * [`Error::SessionsExhausted`] if no handle is left.
    /// * The errors of [`MasterSecret::generate`].
    pub fn create(&mut self) -> Result<(u32, Phrase), Error> {
        let handle = self.next_handle()?;
        let (secret, phrase) = MasterSecret::generate()?;
        Ok((self.insert(handle, secret), phrase))
    }

    /// Restores the master secret from the backup phrase, as [`MasterSecret::from_backup_phrase`] does,
    /// and returns the handle of a new session.
    ///
    /// # Errors
    ///
    /// * [`Error::SessionsExhausted`] if no handle is left.
    /// * The errors of [`MasterSecret::from_backup_phrase`].
    pub fn restore(&mut self, backup_phrase: &str) -> Result<u32, Error> {
        let handle = self.next_handle()?;
        let secret = MasterSecret::from_backup_phrase(backup_phrase)?;
        Ok(self.insert(handle, secret))
    }

    /// Returns the master secret of an open session, for derivation, signing and writing the vault.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSession`] if the handle is not open.
    pub fn get(&self, handle: u32) -> Result<&MasterSecret, Error> {
        self.open
            .iter()
            .find(|(open, _)| *open == handle)
            .map(|(_, secret)| &**secret)
            .ok_or(Error::UnknownSession)
    }

    /// Closes a session and erases its master secret.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSession`] if the handle is not open, also when it was closed before.
    pub fn close(&mut self, handle: u32) -> Result<(), Error> {
        let index = self
            .open
            .iter()
            .position(|(open, _)| *open == handle)
            .ok_or(Error::UnknownSession)?;
        drop(self.open.remove(index));
        Ok(())
    }

    /// Closes every session and erases the master secrets. Handles returned later stay new.
    pub fn close_all(&mut self) {
        self.open.clear();
    }

    /// Returns the number of open sessions.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.open.len()
    }

    /// Returns whether no session is open.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    /// The handle that the next session will get, checked before the work of opening it.
    fn next_handle(&self) -> Result<u32, Error> {
        self.last.checked_add(1).ok_or(Error::SessionsExhausted)
    }

    /// Records a session under a handle from [`Sessions::next_handle`].
    fn insert(&mut self, handle: u32, secret: MasterSecret) -> u32 {
        debug_assert_eq!(Some(handle), self.last.checked_add(1));
        self.open.push((handle, secret.into_box()));
        self.last = handle;
        handle
    }
}

impl Default for Sessions {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AccountKeyId;
    use quansium_verify::chains;

    const KEY: AccountKeyId = AccountKeyId {
        chain_id: chains::ELYSIUM_TESTNET,
        account_index: 0,
        key_index: 0,
    };

    fn public_key(sessions: &Sessions, handle: u32) -> crate::AccountPublicKey {
        sessions.get(handle).unwrap().account_public_key(&KEY).unwrap()
    }

    #[test]
    fn handles_count_from_one_and_are_never_reused() {
        let mut sessions = Sessions::default();
        assert!(sessions.is_empty());
        let (first, _) = sessions.create().unwrap();
        let (second, _) = sessions.create().unwrap();
        assert_eq!((first, second), (1, 2));
        assert_eq!(sessions.len(), 2);

        sessions.close(second).unwrap();
        let (third, _) = sessions.create().unwrap();
        assert_eq!(third, 3);
        sessions.close_all();
        assert!(sessions.is_empty());
        let (fourth, _) = sessions.create().unwrap();
        assert_eq!(fourth, 4);
    }

    #[test]
    fn closed_and_unknown_handles_reach_no_session() {
        let mut sessions = Sessions::new();
        let (first, _) = sessions.create().unwrap();
        let (second, _) = sessions.create().unwrap();
        let before = public_key(&sessions, second);

        assert_eq!(sessions.close(first), Ok(()));
        assert_eq!(sessions.close(first), Err(Error::UnknownSession));
        assert_eq!(sessions.get(first).err(), Some(Error::UnknownSession));
        for handle in [0, 3, u32::MAX] {
            assert_eq!(sessions.get(handle).err(), Some(Error::UnknownSession));
            assert_eq!(sessions.close(handle), Err(Error::UnknownSession));
        }
        // The other session is unchanged.
        assert_eq!(public_key(&sessions, second), before);

        sessions.close_all();
        assert_eq!(sessions.get(second).err(), Some(Error::UnknownSession));
        assert_eq!(sessions.close(second), Err(Error::UnknownSession));
    }

    #[test]
    fn sessions_hold_the_secret_they_were_opened_with() {
        let mut sessions = Sessions::new();
        let (created, phrase) = sessions.create().unwrap();
        let restored = sessions.restore(phrase.as_str()).unwrap();
        assert_ne!(created, restored);
        assert_eq!(public_key(&sessions, created), public_key(&sessions, restored));

        let vault = sessions.get(created).unwrap().to_vault(b"password").unwrap();
        let opened = sessions.open_vault(&vault, b"password").unwrap();
        assert_eq!(public_key(&sessions, opened), public_key(&sessions, created));

        let (other, _) = sessions.create().unwrap();
        assert_ne!(public_key(&sessions, other), public_key(&sessions, created));
        assert_eq!((created, restored, opened, other), (1, 2, 3, 4));
    }

    #[test]
    fn failed_openings_use_no_handle() {
        let mut sessions = Sessions::new();
        assert_eq!(sessions.restore(""), Err(Error::InvalidWordCount));
        assert_eq!(
            sessions.open_vault(&[0; 104], b"password"),
            Err(Error::CannotOpenVault)
        );
        assert!(sessions.is_empty());
        let (first, _) = sessions.create().unwrap();
        assert_eq!(first, 1);
    }

    #[test]
    fn the_last_handle_is_the_largest_u32() {
        let mut sessions = Sessions::new();
        sessions.last = u32::MAX - 1;
        let (last, phrase) = sessions.create().unwrap();
        assert_eq!(last, u32::MAX);
        assert_eq!(sessions.create().err(), Some(Error::SessionsExhausted));
        assert_eq!(sessions.restore(phrase.as_str()), Err(Error::SessionsExhausted));
        assert_eq!(sessions.open_vault(&[0; 104], b""), Err(Error::SessionsExhausted));
        assert_eq!(sessions.len(), 1);

        // Closing sessions does not free handles.
        sessions.close_all();
        assert_eq!(sessions.create().err(), Some(Error::SessionsExhausted));
    }

    #[test]
    fn a_boxed_secret_equals_the_secret() {
        let secret = MasterSecret::from_bytes(core::array::from_fn(|i| i as u8));
        let expected = *secret.as_bytes();
        assert_eq!(secret.into_box().as_bytes(), &expected);
    }
}
