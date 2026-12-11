//! Error type for the cryptographic core.
//!
//! Errors are deliberately coarse. In particular, every AEAD failure (wrong key,
//! tampered ciphertext, tampered header, wrong context, truncation, reordering) is
//! reported as [`Error::AuthenticationFailed`], so callers cannot distinguish
//! *why* authentication failed. Errors never carry key material or plaintext.

/// Result alias for `sv-core`.
pub type Result<T> = core::result::Result<T, Error>;

/// Errors returned by the cryptographic core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// AEAD authentication failed: wrong key, wrong context, or modified data.
    /// No plaintext is ever returned together with this error.
    #[error("authentication failed")]
    AuthenticationFailed,

    /// Unwrapping a passphrase-protected key failed. Either the passphrase is
    /// wrong or the key bundle was modified; the two cases are indistinguishable.
    #[error("wrong passphrase or modified key bundle")]
    WrongPassphrase,

    /// The envelope is structurally invalid (lengths, framing, reserved fields).
    #[error("malformed envelope")]
    MalformedEnvelope,

    /// The envelope names a format version, algorithm or kind this build does not support.
    #[error("unsupported envelope format")]
    UnsupportedFormat,

    /// The envelope's kind or algorithm does not match what the caller expected.
    #[error("envelope kind or algorithm mismatch")]
    KindMismatch,

    /// The plaintext exceeds the permitted maximum size.
    #[error("plaintext too large")]
    TooLarge,

    /// A context value is invalid (e.g. version 0, or forbidden characters).
    #[error("invalid context value")]
    InvalidContext,

    /// The passphrase is empty or longer than the permitted maximum.
    #[error("invalid passphrase")]
    InvalidPassphrase,

    /// Key-derivation parameters are malformed, below the compatibility floor, or an
    /// invalid combination.
    #[error("invalid key-derivation parameters")]
    InvalidKdfParams,

    /// Key-derivation parameters are valid but exceed this device's configured resource
    /// ceiling (memory, passes, lanes or total work). Nothing was allocated.
    #[error("key-derivation parameters exceed this device's resource limit")]
    KdfResourceLimit,

    /// The key-derivation function failed.
    #[error("key derivation failed")]
    KdfFailure,

    /// The operating-system random number generator failed.
    #[error("random number generator failure")]
    RandomFailure,

    /// A public key is malformed, not a valid curve point, or of small order.
    #[error("invalid public key")]
    InvalidPublicKey,

    /// A signature is malformed or does not verify.
    #[error("invalid signature")]
    InvalidSignature,

    /// The login identifier (username) does not match the accepted grammar.
    #[error("invalid username")]
    InvalidLoginIdentifier,

    /// An I/O error occurred while reading or writing an envelope.
    #[error("i/o error: {0:?}")]
    Io(std::io::ErrorKind),
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.kind())
    }
}
