//! Typed secret-key containers.
//!
//! Every key role in the key hierarchy (DESIGN.md §6.1) has its own type, so a key
//! cannot be passed where a different role is expected. All key types:
//! - zeroize their bytes when dropped;
//! - print as `[REDACTED]` in `Debug` output;
//! - do not implement `Clone`, `Copy`, `Display`, `PartialEq` or serialization;
//! - expose raw bytes only inside this crate.

use crate::error::Result;
use crate::rng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

macro_rules! secret_key_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Zeroize, ZeroizeOnDrop)]
        pub struct $name([u8; 32]);

        impl $name {
            /// Construct from raw bytes (crate-internal; used by tests and fixtures).
            #[allow(dead_code)]
            pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            /// Construct from a zeroizing buffer without leaving an extra copy behind.
            pub(crate) fn from_zeroizing(bytes: &Zeroizing<[u8; 32]>) -> Self {
                let mut k = Self([0u8; 32]);
                k.0.copy_from_slice(bytes.as_slice());
                k
            }

            /// Borrow the raw key bytes (crate-internal).
            pub(crate) fn expose(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!(stringify!($name), "([REDACTED])"))
            }
        }
    };
}

macro_rules! random_key_type {
    ($(#[$meta:meta])* $name:ident) => {
        secret_key_type!($(#[$meta])* $name);

        impl $name {
            /// Generate a new key from the operating-system CSPRNG.
            ///
            /// # Errors
            /// [`crate::Error::RandomFailure`] if the OS random number generator fails.
            pub fn generate() -> Result<Self> {
                let bytes = rng::random_32()?;
                Ok(Self::from_zeroizing(&bytes))
            }
        }
    };
}

secret_key_type!(
    /// Argon2id output (DESIGN.md §6.1 "MasterSecret"). Never stored; only used to
    /// derive the KEK and the account authentication key, then dropped.
    MasterSecret
);
secret_key_type!(
    /// Key-encryption key derived from the passphrase: `HKDF(MS, "sv1/kek")`.
    Kek
);
secret_key_type!(
    /// Metadata key derived from the account master key: `HKDF(AMK, "sv1/meta")`.
    MetaKey
);
secret_key_type!(
    /// Key-encryption key derived from the recovery key: `HKDF(RK, "sv1/rk-kek")`.
    RecoveryKek
);
random_key_type!(
    /// Account master key (AMK): 32 random bytes, created once per account.
    AccountMasterKey
);
random_key_type!(
    /// Per-document-version key for the original document blob.
    DocKey
);
random_key_type!(
    /// Per-document-version key for the embeddings blob. Independent of [`DocKey`].
    EmbKey
);
random_key_type!(
    /// Per-device local storage key (LSK), wrapped under the AMK.
    LocalStorageKey
);
random_key_type!(
    /// Recovery key (RK): 32 random bytes shown once to the user.
    /// (Its user-facing text encoding is Phase 7 work.)
    RecoveryKey
);

impl AccountMasterKey {
    /// DESIGN D2 "remember this device" only: the raw AMK, for storage in the OS secret
    /// store (Windows Credential Manager). Never write it anywhere else.
    #[must_use]
    pub fn export_for_os_store(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.expose())
    }

    /// Restore an AMK previously saved with [`Self::export_for_os_store`].
    #[must_use]
    pub fn import_from_os_store(bytes: &Zeroizing<[u8; 32]>) -> Self {
        Self::from_zeroizing(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_is_redacted() {
        let k = DocKey::from_bytes([0xAB; 32]);
        let s = format!("{k:?}");
        assert_eq!(s, "DocKey([REDACTED])");
        assert!(!s.to_lowercase().contains("ab"));
    }

    #[test]
    fn zeroize_clears_bytes() {
        let mut k = AccountMasterKey::from_bytes([0x5A; 32]);
        k.zeroize();
        assert_eq!(k.expose(), &[0u8; 32]);
    }

    #[test]
    fn generated_keys_are_distinct_and_nonzero() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..256 {
            let k = AccountMasterKey::generate().expect("rng");
            assert_ne!(k.expose(), &[0u8; 32]);
            assert!(seen.insert(*k.expose()), "duplicate random key");
        }
    }

    #[test]
    fn os_store_round_trip() {
        let k = AccountMasterKey::from_bytes([0x42; 32]);
        let back = AccountMasterKey::import_from_os_store(&k.export_for_os_store());
        assert_eq!(back.expose(), k.expose());
    }
}
