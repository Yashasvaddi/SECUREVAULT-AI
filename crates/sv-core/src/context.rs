//! Envelope kinds and canonical context strings (DESIGN.md §8.6).
//!
//! Encoding rules (deterministic and injective):
//! - ASCII, fields joined with `|`, prefixed by `sv1|<label>`;
//! - UUIDs: lowercase, hyphenated (36 characters);
//! - integers: decimal without leading zeros; versions and bundle versions start at 1;
//! - free-form tokens (`file_kind`, `file_id`) are restricted to `[a-z0-9-]{1,64}`,
//!   so no field can contain the `|` separator.

use crate::error::{Error, Result};
use uuid::Uuid;

/// Envelope kind byte (DESIGN.md §8.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// Original document blob (DocKey, STREAM).
    Doc = 0x01,
    /// Embeddings blob (EmbKey, STREAM).
    Emb = 0x02,
    /// Document metadata (MetaKey, single-shot).
    Meta = 0x03,
    /// Wrapped DocKey (AMK, single-shot).
    WrapDoc = 0x04,
    /// Wrapped EmbKey (AMK, single-shot).
    WrapEmb = 0x05,
    /// Wrapped AMK under the passphrase KEK (single-shot).
    Amk = 0x06,
    /// Wrapped AMK under the recovery KEK (single-shot).
    AmkRecovery = 0x07,
    /// Wrapped local storage key (AMK, single-shot).
    Lsk = 0x08,
    /// Local cache file (LSK, STREAM).
    Local = 0x09,
    /// Device signing key file (LSK, single-shot).
    DevKey = 0x0A,
    /// Staged outbox key (LSK, single-shot). Reserved: see PHASE1_REPORT issue P1-3.
    Outbox = 0x0B,
}

/// Envelope algorithm byte (DESIGN.md §8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Alg {
    /// AES-256-GCM, single shot, 96-bit random nonce.
    Single = 0x01,
    /// AES-256-GCM in STREAM-BE32 with 1 MiB plaintext segments.
    Stream = 0x02,
}

impl Kind {
    /// Parse a kind byte; unknown values are rejected.
    pub(crate) fn from_u8(b: u8) -> Result<Self> {
        Ok(match b {
            0x01 => Kind::Doc,
            0x02 => Kind::Emb,
            0x03 => Kind::Meta,
            0x04 => Kind::WrapDoc,
            0x05 => Kind::WrapEmb,
            0x06 => Kind::Amk,
            0x07 => Kind::AmkRecovery,
            0x08 => Kind::Lsk,
            0x09 => Kind::Local,
            0x0A => Kind::DevKey,
            0x0B => Kind::Outbox,
            _ => return Err(Error::UnsupportedFormat),
        })
    }

    /// The only algorithm permitted for this kind (spec clarification C1 in
    /// PHASE1_REPORT.md: large objects use STREAM, keys and metadata use single-shot).
    pub(crate) fn required_alg(self) -> Alg {
        match self {
            Kind::Doc | Kind::Emb | Kind::Local => Alg::Stream,
            Kind::Meta
            | Kind::WrapDoc
            | Kind::WrapEmb
            | Kind::Amk
            | Kind::AmkRecovery
            | Kind::Lsk
            | Kind::DevKey
            | Kind::Outbox => Alg::Single,
        }
    }
}

impl Alg {
    pub(crate) fn from_u8(b: u8) -> Result<Self> {
        match b {
            0x01 => Ok(Alg::Single),
            0x02 => Ok(Alg::Stream),
            _ => Err(Error::UnsupportedFormat),
        }
    }
}

/// Account identifier (client-generated UUIDv4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountId(pub Uuid);
/// Device identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceId(pub Uuid);
/// Document identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DocId(pub Uuid);

/// A validated context: the object kind plus its canonical context string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    kind: Kind,
    text: String,
}

fn nonzero(v: u64) -> Result<u64> {
    if v == 0 {
        Err(Error::InvalidContext)
    } else {
        Ok(v)
    }
}

fn token(s: &str) -> Result<&str> {
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(s)
    } else {
        Err(Error::InvalidContext)
    }
}

fn uuid_str(u: &Uuid) -> String {
    // `Uuid`'s `Display` is the lowercase hyphenated form; asserted in tests.
    u.hyphenated().to_string()
}

impl Context {
    fn new(kind: Kind, fields: &[&str]) -> Self {
        let mut text = String::from("sv1");
        for f in fields {
            text.push('|');
            text.push_str(f);
        }
        Context { kind, text }
    }

    /// `sv1|doc|{account}|{doc}|{version}`
    ///
    /// # Errors
    /// [`Error::InvalidContext`] if `version` is 0.
    pub fn doc(account: &AccountId, doc: &DocId, version: u64) -> Result<Self> {
        let v = nonzero(version)?.to_string();
        Ok(Self::new(
            Kind::Doc,
            &["doc", &uuid_str(&account.0), &uuid_str(&doc.0), &v],
        ))
    }

    /// `sv1|emb|{account}|{doc}|{version}`
    ///
    /// # Errors
    /// [`Error::InvalidContext`] if `version` is 0.
    pub fn emb(account: &AccountId, doc: &DocId, version: u64) -> Result<Self> {
        let v = nonzero(version)?.to_string();
        Ok(Self::new(
            Kind::Emb,
            &["emb", &uuid_str(&account.0), &uuid_str(&doc.0), &v],
        ))
    }

    /// `sv1|meta|{account}|{doc}|{version}|{bv}`
    ///
    /// # Errors
    /// [`Error::InvalidContext`] if `version` or `bv` is 0.
    pub fn meta(account: &AccountId, doc: &DocId, version: u64, bv: u64) -> Result<Self> {
        let v = nonzero(version)?.to_string();
        let b = nonzero(bv)?.to_string();
        Ok(Self::new(
            Kind::Meta,
            &["meta", &uuid_str(&account.0), &uuid_str(&doc.0), &v, &b],
        ))
    }

    /// `sv1|wrap-doc|{account}|{doc}|{version}|{bv}`
    ///
    /// # Errors
    /// [`Error::InvalidContext`] if `version` or `bv` is 0.
    pub fn wrap_doc(account: &AccountId, doc: &DocId, version: u64, bv: u64) -> Result<Self> {
        let v = nonzero(version)?.to_string();
        let b = nonzero(bv)?.to_string();
        Ok(Self::new(
            Kind::WrapDoc,
            &["wrap-doc", &uuid_str(&account.0), &uuid_str(&doc.0), &v, &b],
        ))
    }

    /// `sv1|wrap-emb|{account}|{doc}|{version}|{bv}`
    ///
    /// # Errors
    /// [`Error::InvalidContext`] if `version` or `bv` is 0.
    pub fn wrap_emb(account: &AccountId, doc: &DocId, version: u64, bv: u64) -> Result<Self> {
        let v = nonzero(version)?.to_string();
        let b = nonzero(bv)?.to_string();
        Ok(Self::new(
            Kind::WrapEmb,
            &["wrap-emb", &uuid_str(&account.0), &uuid_str(&doc.0), &v, &b],
        ))
    }

    /// `sv1|amk|{account}|{bv}`
    ///
    /// # Errors
    /// [`Error::InvalidContext`] if `bv` is 0.
    pub fn amk(account: &AccountId, bv: u64) -> Result<Self> {
        let b = nonzero(bv)?.to_string();
        Ok(Self::new(Kind::Amk, &["amk", &uuid_str(&account.0), &b]))
    }

    /// `sv1|amk-rk|{account}|{bv}`
    ///
    /// # Errors
    /// [`Error::InvalidContext`] if `bv` is 0.
    pub fn amk_recovery(account: &AccountId, bv: u64) -> Result<Self> {
        let b = nonzero(bv)?.to_string();
        Ok(Self::new(
            Kind::AmkRecovery,
            &["amk-rk", &uuid_str(&account.0), &b],
        ))
    }

    /// `sv1|lsk|{account}|{device}|{bv}`
    ///
    /// # Errors
    /// [`Error::InvalidContext`] if `bv` is 0.
    pub fn lsk(account: &AccountId, device: &DeviceId, bv: u64) -> Result<Self> {
        let b = nonzero(bv)?.to_string();
        Ok(Self::new(
            Kind::Lsk,
            &["lsk", &uuid_str(&account.0), &uuid_str(&device.0), &b],
        ))
    }

    /// `sv1|local|{account}|{device}|{file_kind}|{file_id}`
    ///
    /// # Errors
    /// [`Error::InvalidContext`] if `file_kind` or `file_id` is not `[a-z0-9-]{1,64}`.
    pub fn local(
        account: &AccountId,
        device: &DeviceId,
        file_kind: &str,
        file_id: &str,
    ) -> Result<Self> {
        Ok(Self::new(
            Kind::Local,
            &[
                "local",
                &uuid_str(&account.0),
                &uuid_str(&device.0),
                token(file_kind)?,
                token(file_id)?,
            ],
        ))
    }

    /// `sv1|devkey|{account}|{device}`
    #[must_use]
    pub fn devkey(account: &AccountId, device: &DeviceId) -> Self {
        Self::new(
            Kind::DevKey,
            &["devkey", &uuid_str(&account.0), &uuid_str(&device.0)],
        )
    }

    /// Rebuild a context from fixture data (known-answer tests only). Checks that the
    /// text begins with the label for `kind`, uses only printable ASCII and contains
    /// no empty fields.
    pub(crate) fn from_fixture(kind: Kind, text: &str) -> Result<Self> {
        let label = match kind {
            Kind::Doc => "doc",
            Kind::Emb => "emb",
            Kind::Meta => "meta",
            Kind::WrapDoc => "wrap-doc",
            Kind::WrapEmb => "wrap-emb",
            Kind::Amk => "amk",
            Kind::AmkRecovery => "amk-rk",
            Kind::Lsk => "lsk",
            Kind::Local => "local",
            Kind::DevKey => "devkey",
            Kind::Outbox => return Err(Error::InvalidContext),
        };
        let mut parts = text.split('|');
        let ok = parts.next() == Some("sv1")
            && parts.next() == Some(label)
            && text.bytes().all(|b| b.is_ascii_graphic())
            && text.split('|').all(|p| !p.is_empty());
        if ok {
            Ok(Context {
                kind,
                text: text.to_owned(),
            })
        } else {
            Err(Error::InvalidContext)
        }
    }

    /// Object kind this context belongs to.
    #[must_use]
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Canonical context bytes (used as part of the AEAD associated data).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.text.as_bytes()
    }

    /// Canonical context string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a() -> AccountId {
        AccountId(Uuid::parse_str("0F8FAD5B-D9CB-469F-A165-70867728950E").expect("uuid"))
    }
    fn d() -> DocId {
        DocId(Uuid::parse_str("7c9e6679-7425-40de-944b-e07fc1f90ae7").expect("uuid"))
    }
    fn dev() -> DeviceId {
        DeviceId(Uuid::parse_str("16fd2706-8baf-433b-82eb-8c7fada847da").expect("uuid"))
    }

    #[test]
    fn canonical_strings_match_spec() {
        assert_eq!(
            Context::doc(&a(), &d(), 3).expect("ctx").as_str(),
            "sv1|doc|0f8fad5b-d9cb-469f-a165-70867728950e|7c9e6679-7425-40de-944b-e07fc1f90ae7|3"
        );
        assert_eq!(
            Context::wrap_emb(&a(), &d(), 12, 2).expect("ctx").as_str(),
            "sv1|wrap-emb|0f8fad5b-d9cb-469f-a165-70867728950e|7c9e6679-7425-40de-944b-e07fc1f90ae7|12|2"
        );
        assert_eq!(
            Context::amk(&a(), 1).expect("ctx").as_str(),
            "sv1|amk|0f8fad5b-d9cb-469f-a165-70867728950e|1"
        );
        assert_eq!(
            Context::lsk(&a(), &dev(), 4).expect("ctx").as_str(),
            "sv1|lsk|0f8fad5b-d9cb-469f-a165-70867728950e|16fd2706-8baf-433b-82eb-8c7fada847da|4"
        );
        assert_eq!(
            Context::local(&a(), &dev(), "text-cache", "doc-7c9e-1")
                .expect("ctx")
                .as_str(),
            "sv1|local|0f8fad5b-d9cb-469f-a165-70867728950e|16fd2706-8baf-433b-82eb-8c7fada847da|text-cache|doc-7c9e-1"
        );
    }

    #[test]
    fn zero_versions_rejected() {
        assert_eq!(Context::doc(&a(), &d(), 0), Err(Error::InvalidContext));
        assert_eq!(Context::amk(&a(), 0), Err(Error::InvalidContext));
        assert_eq!(Context::meta(&a(), &d(), 1, 0), Err(Error::InvalidContext));
    }

    #[test]
    fn tokens_cannot_inject_separator() {
        for bad in ["", "a|b", "UPPER", "sp ace", "ü", &"x".repeat(65)] {
            assert_eq!(
                Context::local(&a(), &dev(), bad, "ok"),
                Err(Error::InvalidContext)
            );
            assert_eq!(
                Context::local(&a(), &dev(), "ok", bad),
                Err(Error::InvalidContext)
            );
        }
    }

    #[test]
    fn kind_alg_policy() {
        assert_eq!(Kind::Doc.required_alg(), Alg::Stream);
        assert_eq!(Kind::Emb.required_alg(), Alg::Stream);
        assert_eq!(Kind::Local.required_alg(), Alg::Stream);
        assert_eq!(Kind::Amk.required_alg(), Alg::Single);
        assert_eq!(Kind::Meta.required_alg(), Alg::Single);
        for b in 0u8..=255 {
            let known = (0x01..=0x0B).contains(&b);
            assert_eq!(Kind::from_u8(b).is_ok(), known);
        }
    }
}
