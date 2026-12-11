//! Key wrapping and typed encrypt/decrypt operations (DESIGN.md §6.1–6.3, §8).
//!
//! Every operation binds its envelope to a [`Context`] of the matching kind; passing a
//! context of the wrong kind fails with [`Error::KindMismatch`] before any crypto runs.
//! Unwrap operations return a usable key only after authentication succeeds.

use crate::context::{Context, Kind};
use crate::envelope::{self, HEADER_LEN, TAG_LEN};
use crate::error::{Error, Result};
use crate::kdf::{LABEL_META, hkdf32};
use crate::secret::{AccountMasterKey, DocKey, EmbKey, Kek, LocalStorageKey, MetaKey, RecoveryKek};
use crate::sign::DeviceSigningKey;
use std::io::{Read, Write};
use zeroize::Zeroizing;

/// Length of a wrapped 32-byte key envelope: header 20 + key 32 + tag 16.
pub const WRAPPED_KEY_LEN: usize = HEADER_LEN + 32 + TAG_LEN;

/// A wrapped (encrypted) 32-byte key: an SVE1 single-shot envelope of exactly 68 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedKey(Vec<u8>);

impl WrappedKey {
    /// Accept serialized bytes; only the length is checked here, the rest on unwrap.
    ///
    /// # Errors
    /// [`Error::MalformedEnvelope`] if the length is not [`WRAPPED_KEY_LEN`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() == WRAPPED_KEY_LEN {
            Ok(Self(bytes.to_vec()))
        } else {
            Err(Error::MalformedEnvelope)
        }
    }

    /// Serialized envelope bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

fn expect_kind(ctx: &Context, kind: Kind) -> Result<()> {
    if ctx.kind() == kind {
        Ok(())
    } else {
        Err(Error::KindMismatch)
    }
}

fn wrap(kek: &[u8; 32], ctx: &Context, key: &[u8; 32]) -> Result<WrappedKey> {
    let env = envelope::seal_single(kek, ctx, key)?;
    debug_assert_eq!(env.len(), WRAPPED_KEY_LEN);
    Ok(WrappedKey(env))
}

fn unwrap(kek: &[u8; 32], ctx: &Context, w: &WrappedKey) -> Result<Zeroizing<[u8; 32]>> {
    if w.0.len() != WRAPPED_KEY_LEN {
        return Err(Error::MalformedEnvelope);
    }
    let pt = envelope::open_single(kek, ctx, &w.0)?;
    let mut out = Zeroizing::new([0u8; 32]);
    if pt.len() != 32 {
        return Err(Error::MalformedEnvelope);
    }
    out.copy_from_slice(&pt);
    Ok(out)
}

/// Map an authentication failure on a passphrase-derived unwrap to `WrongPassphrase`.
fn as_wrong_passphrase(e: Error) -> Error {
    if e == Error::AuthenticationFailed {
        Error::WrongPassphrase
    } else {
        e
    }
}

impl Kek {
    /// Wrap the AMK under the passphrase KEK (`kind = amk`).
    ///
    /// # Errors
    /// [`Error::KindMismatch`] if `ctx` is not an `amk` context; RNG failure.
    pub fn wrap_amk(&self, ctx: &Context, amk: &AccountMasterKey) -> Result<WrappedKey> {
        expect_kind(ctx, Kind::Amk)?;
        wrap(self.expose(), ctx, amk.expose())
    }

    /// Unwrap the AMK.
    ///
    /// # Errors
    /// [`Error::WrongPassphrase`] if authentication fails (wrong passphrase or modified
    /// bundle); [`Error::KindMismatch`]/[`Error::MalformedEnvelope`] for structural errors.
    pub fn unwrap_amk(&self, ctx: &Context, w: &WrappedKey) -> Result<AccountMasterKey> {
        expect_kind(ctx, Kind::Amk)?;
        let k = unwrap(self.expose(), ctx, w).map_err(as_wrong_passphrase)?;
        Ok(AccountMasterKey::from_zeroizing(&k))
    }
}

impl RecoveryKek {
    /// Wrap the AMK under the recovery KEK (`kind = amk-rk`).
    ///
    /// # Errors
    /// [`Error::KindMismatch`] if `ctx` is not an `amk-rk` context; RNG failure.
    pub fn wrap_amk(&self, ctx: &Context, amk: &AccountMasterKey) -> Result<WrappedKey> {
        expect_kind(ctx, Kind::AmkRecovery)?;
        wrap(self.expose(), ctx, amk.expose())
    }

    /// Unwrap the recovery copy of the AMK.
    ///
    /// # Errors
    /// [`Error::AuthenticationFailed`] for a wrong recovery key or modified bundle.
    pub fn unwrap_amk(&self, ctx: &Context, w: &WrappedKey) -> Result<AccountMasterKey> {
        expect_kind(ctx, Kind::AmkRecovery)?;
        let k = unwrap(self.expose(), ctx, w)?;
        Ok(AccountMasterKey::from_zeroizing(&k))
    }
}

impl AccountMasterKey {
    /// Derive the metadata key: `HKDF(AMK, "sv1/meta")`.
    ///
    /// # Errors
    /// [`Error::KdfFailure`] if HKDF fails.
    pub fn meta_key(&self) -> Result<MetaKey> {
        Ok(MetaKey::from_zeroizing(&hkdf32(self.expose(), LABEL_META)?))
    }

    /// Wrap a DocKey (`kind = wrap-doc`).
    ///
    /// # Errors
    /// [`Error::KindMismatch`] for a wrong context kind; RNG failure.
    pub fn wrap_doc_key(&self, ctx: &Context, k: &DocKey) -> Result<WrappedKey> {
        expect_kind(ctx, Kind::WrapDoc)?;
        wrap(self.expose(), ctx, k.expose())
    }

    /// Unwrap a DocKey.
    ///
    /// # Errors
    /// [`Error::AuthenticationFailed`] on any integrity failure.
    pub fn unwrap_doc_key(&self, ctx: &Context, w: &WrappedKey) -> Result<DocKey> {
        expect_kind(ctx, Kind::WrapDoc)?;
        Ok(DocKey::from_zeroizing(&unwrap(self.expose(), ctx, w)?))
    }

    /// Wrap an EmbKey (`kind = wrap-emb`).
    ///
    /// # Errors
    /// [`Error::KindMismatch`] for a wrong context kind; RNG failure.
    pub fn wrap_emb_key(&self, ctx: &Context, k: &EmbKey) -> Result<WrappedKey> {
        expect_kind(ctx, Kind::WrapEmb)?;
        wrap(self.expose(), ctx, k.expose())
    }

    /// Unwrap an EmbKey.
    ///
    /// # Errors
    /// [`Error::AuthenticationFailed`] on any integrity failure.
    pub fn unwrap_emb_key(&self, ctx: &Context, w: &WrappedKey) -> Result<EmbKey> {
        expect_kind(ctx, Kind::WrapEmb)?;
        Ok(EmbKey::from_zeroizing(&unwrap(self.expose(), ctx, w)?))
    }

    /// Wrap a device's local storage key (`kind = lsk`).
    ///
    /// # Errors
    /// [`Error::KindMismatch`] for a wrong context kind; RNG failure.
    pub fn wrap_lsk(&self, ctx: &Context, k: &LocalStorageKey) -> Result<WrappedKey> {
        expect_kind(ctx, Kind::Lsk)?;
        wrap(self.expose(), ctx, k.expose())
    }

    /// Unwrap a local storage key.
    ///
    /// # Errors
    /// [`Error::AuthenticationFailed`] on any integrity failure.
    pub fn unwrap_lsk(&self, ctx: &Context, w: &WrappedKey) -> Result<LocalStorageKey> {
        expect_kind(ctx, Kind::Lsk)?;
        Ok(LocalStorageKey::from_zeroizing(&unwrap(
            self.expose(),
            ctx,
            w,
        )?))
    }
}

macro_rules! stream_key_ops {
    ($ty:ty, $kind:expr, $what:literal) => {
        impl $ty {
            #[doc = concat!("Encrypt a ", $what, " stream (STREAM envelope). Returns bytes written.")]
            ///
            /// # Errors
            /// [`Error::KindMismatch`] for a wrong context kind; [`Error::TooLarge`] above
            /// `max_plaintext`; I/O and RNG failures.
            pub fn seal_stream<R: Read, W: Write>(
                &self,
                ctx: &Context,
                reader: R,
                writer: W,
                max_plaintext: u64,
            ) -> Result<u64> {
                expect_kind(ctx, $kind)?;
                envelope::seal_stream(self.expose(), ctx, reader, writer, max_plaintext)
            }

            #[doc = concat!("Decrypt a ", $what, " stream. Plaintext is returned only after the final segment authenticates.")]
            ///
            /// # Errors
            /// [`Error::AuthenticationFailed`], [`Error::MalformedEnvelope`],
            /// [`Error::TooLarge`], [`Error::KindMismatch`], [`Error::UnsupportedFormat`].
            pub fn open_stream<R: Read>(
                &self,
                ctx: &Context,
                reader: R,
                max_plaintext: u64,
            ) -> Result<Zeroizing<Vec<u8>>> {
                expect_kind(ctx, $kind)?;
                envelope::open_stream(self.expose(), ctx, reader, max_plaintext)
            }

            #[doc = concat!("Encrypt an in-memory ", $what, ".")]
            ///
            /// # Errors
            /// As [`Self::seal_stream`].
            pub fn seal_bytes(&self, ctx: &Context, plaintext: &[u8]) -> Result<Vec<u8>> {
                expect_kind(ctx, $kind)?;
                envelope::seal_stream_bytes(self.expose(), ctx, plaintext)
            }

            #[doc = concat!("Decrypt an in-memory ", $what, ".")]
            ///
            /// # Errors
            /// As [`Self::open_stream`].
            pub fn open_bytes(
                &self,
                ctx: &Context,
                envelope: &[u8],
                max_plaintext: u64,
            ) -> Result<Zeroizing<Vec<u8>>> {
                expect_kind(ctx, $kind)?;
                envelope::open_stream_bytes(self.expose(), ctx, envelope, max_plaintext)
            }
        }
    };
}

stream_key_ops!(DocKey, Kind::Doc, "document");
stream_key_ops!(EmbKey, Kind::Emb, "embeddings blob");
stream_key_ops!(LocalStorageKey, Kind::Local, "local cache file");

impl MetaKey {
    /// Encrypt document metadata (single-shot, ≤ 1 MiB).
    ///
    /// # Errors
    /// [`Error::KindMismatch`], [`Error::TooLarge`], RNG failure.
    pub fn seal_meta(&self, ctx: &Context, plaintext: &[u8]) -> Result<Vec<u8>> {
        expect_kind(ctx, Kind::Meta)?;
        envelope::seal_single(self.expose(), ctx, plaintext)
    }

    /// Decrypt document metadata.
    ///
    /// # Errors
    /// [`Error::AuthenticationFailed`] and structural errors.
    pub fn open_meta(&self, ctx: &Context, env: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        expect_kind(ctx, Kind::Meta)?;
        envelope::open_single(self.expose(), ctx, env)
    }
}

impl LocalStorageKey {
    /// Seal the device signing key for storage on disk (`kind = devkey`).
    ///
    /// # Errors
    /// [`Error::KindMismatch`], RNG failure.
    pub fn seal_device_key(&self, ctx: &Context, dk: &DeviceSigningKey) -> Result<Vec<u8>> {
        expect_kind(ctx, Kind::DevKey)?;
        let seed = dk.seed_zeroizing();
        envelope::seal_single(self.expose(), ctx, seed.as_slice())
    }

    /// Open a sealed device signing key.
    ///
    /// # Errors
    /// [`Error::AuthenticationFailed`] and structural errors.
    pub fn open_device_key(&self, ctx: &Context, env: &[u8]) -> Result<DeviceSigningKey> {
        expect_kind(ctx, Kind::DevKey)?;
        if env.len() != WRAPPED_KEY_LEN {
            return Err(Error::MalformedEnvelope);
        }
        let pt = envelope::open_single(self.expose(), ctx, env)?;
        let mut seed = Zeroizing::new([0u8; 32]);
        if pt.len() != 32 {
            return Err(Error::MalformedEnvelope);
        }
        seed.copy_from_slice(&pt);
        Ok(DeviceSigningKey::from_seed(&seed))
    }
}
