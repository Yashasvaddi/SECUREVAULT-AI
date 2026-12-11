//! SecureVault AI cryptographic core (Phase 1).
//!
//! Implements the key hierarchy (DESIGN.md §6), the SVE1 envelope format (§8) and
//! Ed25519 signing primitives. All cryptography lives in this crate; other crates
//! handle only typed keys and opaque envelopes.
//!
//! Raw key bytes are never exposed through the public API. Key types zeroize on drop
//! and print as `[REDACTED]`.

pub mod context;
pub mod envelope;
pub mod error;
mod kat;
pub mod kdf;
pub mod keys;
mod rng;
pub mod secret;
pub mod selftest;
pub mod sign;

pub use context::{AccountId, Context, DeviceId, DocId, Kind};
pub use error::{Error, Result};
pub use kdf::{
    KdfLimits, KdfParams, KdfSalt, KdfSpec, Passphrase, canonical_username, derive_auth_key,
    derive_passphrase_keys, derive_recovery_keys,
};
pub use keys::WrappedKey;
pub use secret::{
    AccountMasterKey, DocKey, EmbKey, Kek, LocalStorageKey, MetaKey, RecoveryKek, RecoveryKey,
};
pub use sign::{AccountAuthKey, DeviceSigningKey, PublicKey, RecoveryAuthKey, Signature};
