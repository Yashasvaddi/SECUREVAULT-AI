//! Known-answer fixtures (cross-implementation vectors).
//!
//! - `fixtures/sve1/kat-rust.json` is produced by this crate (`cargo test -p sv-core
//!   -- --ignored generate_rust_fixtures`) and independently verified by
//!   `tools/refcheck/refcheck.py verify` (Python `cryptography` + `argon2-cffi`).
//! - `fixtures/sve1/kat-python.json` (+ `python/*.sve`) is produced by
//!   `refcheck.py generate` and verified here by decrypting and re-sealing.
//!
//! All keys in fixtures are public test values, never real secrets.

use crate::context::{Context, Kind};
use crate::envelope::{self, STREAM_MAX_PLAINTEXT};
use crate::error::{Error, Result};
use crate::kdf::{self, KdfLimits, KdfParams, KdfSalt, KdfSpec, Passphrase};
use crate::secret::{AccountMasterKey, RecoveryKey};
use crate::sign::DeviceSigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Fixture schema identifier.
pub const SCHEMA: &str = "sv1-kat/1";

/// Whole fixture file.
#[derive(Debug, Serialize, Deserialize)]
pub struct Fixture {
    /// Must equal [`SCHEMA`].
    pub schema: String,
    /// Which implementation produced the file.
    pub generator: String,
    /// Free text.
    pub note: String,
    /// SVE1 envelopes.
    pub envelope_cases: Vec<EnvelopeCase>,
    /// Passphrase derivations (Argon2id + HKDF + Ed25519).
    pub kdf_cases: Vec<KdfCase>,
    /// Recovery-key derivations.
    pub recovery_cases: Vec<RecoveryCase>,
    /// AMK -> MetaKey derivations.
    pub meta_key_cases: Vec<MetaKeyCase>,
    /// Ed25519 signatures.
    pub signature_cases: Vec<SignatureCase>,
}

/// One SVE1 envelope.
#[derive(Debug, Serialize, Deserialize)]
pub struct EnvelopeCase {
    /// Case name.
    pub name: String,
    /// Kind byte.
    pub kind: u8,
    /// Algorithm byte.
    pub alg: u8,
    /// 32-byte key (hex).
    pub key: String,
    /// alg 1: 12-byte nonce; alg 2: 7-byte nonce prefix (hex).
    pub nonce: String,
    /// Canonical context string.
    pub context: String,
    /// Plaintext as hex, or absent if `plaintext_pattern_len` is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plaintext_hex: Option<String>,
    /// Plaintext is `len` bytes with byte i = i mod 251.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plaintext_pattern_len: Option<usize>,
    /// Envelope length in bytes.
    pub envelope_len: usize,
    /// SHA-256 of the envelope (hex).
    pub envelope_sha256: String,
    /// Full envelope (hex) for small cases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_hex: Option<String>,
}

/// Passphrase derivation vector.
#[derive(Debug, Serialize, Deserialize)]
pub struct KdfCase {
    /// Case name.
    pub name: String,
    /// Passphrase as given by the user, UTF-8 hex (before NFC).
    pub passphrase_utf8_hex: String,
    /// 16-byte salt (hex).
    pub salt: String,
    /// Memory KiB.
    pub m_cost_kib: u32,
    /// Passes.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u32,
    /// Expected KEK (hex).
    pub kek: String,
    /// Expected account-auth public key (hex).
    pub aak_public: String,
    /// Canonical KDF descriptor (`KdfSpec` JSON) for these parameters and salt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor: Option<String>,
}

/// Recovery derivation vector.
#[derive(Debug, Serialize, Deserialize)]
pub struct RecoveryCase {
    /// Recovery key (hex).
    pub rk: String,
    /// Expected recovery KEK (hex).
    pub rkek: String,
    /// Expected recovery-auth public key (hex).
    pub rak_public: String,
}

/// MetaKey derivation vector.
#[derive(Debug, Serialize, Deserialize)]
pub struct MetaKeyCase {
    /// AMK (hex).
    pub amk: String,
    /// Expected MetaKey (hex).
    pub meta_key: String,
}

/// Signature vector.
#[derive(Debug, Serialize, Deserialize)]
pub struct SignatureCase {
    /// Seed (hex).
    pub seed: String,
    /// Public key (hex).
    pub public: String,
    /// Message (hex).
    pub msg: String,
    /// Signature (hex).
    pub sig: String,
}

/// Deterministic plaintext pattern used by large cases.
#[must_use]
pub fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| u8::try_from(i % 251).unwrap_or(0)).collect()
}

fn unhex<const N: usize>(s: &str) -> Result<[u8; N]> {
    let v = hex::decode(s).map_err(|_| Error::MalformedEnvelope)?;
    v.try_into().map_err(|_| Error::MalformedEnvelope)
}

fn unhex_vec(s: &str) -> Result<Vec<u8>> {
    hex::decode(s).map_err(|_| Error::MalformedEnvelope)
}

/// Parse fixture JSON.
///
/// # Errors
/// [`Error::MalformedEnvelope`] for bad JSON or a wrong schema.
pub fn parse(json: &str) -> Result<Fixture> {
    let f: Fixture = serde_json::from_str(json).map_err(|_| Error::MalformedEnvelope)?;
    if f.schema != SCHEMA {
        return Err(Error::UnsupportedFormat);
    }
    Ok(f)
}

fn case_plaintext(c: &EnvelopeCase) -> Result<Vec<u8>> {
    match (&c.plaintext_hex, c.plaintext_pattern_len) {
        (Some(h), None) => unhex_vec(h),
        (None, Some(n)) => Ok(pattern(n)),
        _ => Err(Error::MalformedEnvelope),
    }
}

/// Deterministically seal a case's plaintext with its key, nonce and context.
fn reseal(c: &EnvelopeCase, ctx: &Context, key: &[u8; 32], pt: &[u8]) -> Result<Vec<u8>> {
    match c.alg {
        1 => envelope::seal_single_with_nonce(key, ctx, &unhex::<12>(&c.nonce)?, pt),
        2 => {
            let mut out = Vec::new();
            envelope::seal_stream_with_prefix(
                key,
                ctx,
                &unhex::<7>(&c.nonce)?,
                pt,
                &mut out,
                u64::MAX,
            )?;
            Ok(out)
        }
        _ => Err(Error::UnsupportedFormat),
    }
}

/// Verify one envelope case. `envelope` is the stored envelope bytes if available.
///
/// Checks: (1) re-sealing with the recorded key/nonce/context reproduces the envelope
/// byte-for-byte (length + SHA-256, and full bytes if given); (2) the stored envelope,
/// if any, opens to the recorded plaintext.
///
/// # Errors
/// [`Error::AuthenticationFailed`] (or another error) on any mismatch.
pub fn verify_envelope_case(c: &EnvelopeCase, envelope: Option<&[u8]>) -> Result<()> {
    let kind = Kind::from_u8(c.kind)?;
    if kind.required_alg() as u8 != c.alg {
        return Err(Error::KindMismatch);
    }
    let ctx = Context::from_fixture(kind, &c.context)?;
    let key = Zeroizing::new(unhex::<32>(&c.key)?);
    let pt = case_plaintext(c)?;
    let sealed = reseal(c, &ctx, &key, &pt)?;
    if sealed.len() != c.envelope_len || hex::encode(Sha256::digest(&sealed)) != c.envelope_sha256 {
        return Err(Error::AuthenticationFailed);
    }
    let stored = match (envelope, &c.envelope_hex) {
        (Some(e), _) => Some(e.to_vec()),
        (None, Some(h)) => Some(unhex_vec(h)?),
        (None, None) => None,
    };
    if let Some(env) = stored {
        if env != sealed {
            return Err(Error::AuthenticationFailed);
        }
        let opened = match c.alg {
            1 => envelope::open_single(&key, &ctx, &env)?,
            _ => envelope::open_stream_bytes(&key, &ctx, &env, STREAM_MAX_PLAINTEXT)?,
        };
        if opened.as_slice() != pt.as_slice() {
            return Err(Error::AuthenticationFailed);
        }
    }
    Ok(())
}

/// Verify a passphrase-derivation case.
///
/// # Errors
/// Any mismatch is reported as [`Error::KdfFailure`].
pub fn verify_kdf_case(c: &KdfCase) -> Result<()> {
    let raw = Zeroizing::new(unhex_vec(&c.passphrase_utf8_hex)?);
    let s = core::str::from_utf8(&raw).map_err(|_| Error::InvalidPassphrase)?;
    let pass = Passphrase::new(s)?;
    let params = KdfParams {
        m_cost_kib: c.m_cost_kib,
        t_cost: c.t_cost,
        p_cost: c.p_cost,
    };
    // Through the production path: compatibility policy and default resource ceiling.
    let spec = KdfSpec::new(params, KdfSalt(unhex::<16>(&c.salt)?))?;
    if let Some(d) = &c.descriptor {
        // The descriptor must parse to the same spec and be in canonical form.
        if KdfSpec::from_json(d)? != spec || &spec.to_json()? != d {
            return Err(Error::KdfFailure);
        }
    }
    let keys = kdf::derive_passphrase_keys(&pass, &spec, &KdfLimits::DEFAULT)?;
    if hex::encode(keys.kek.expose()) != c.kek
        || hex::encode(keys.aak.public_key().to_bytes()) != c.aak_public
    {
        return Err(Error::KdfFailure);
    }
    Ok(())
}

/// Verify a recovery-derivation case.
///
/// # Errors
/// Any mismatch is reported as [`Error::KdfFailure`].
pub fn verify_recovery_case(c: &RecoveryCase) -> Result<()> {
    let rk = RecoveryKey::from_bytes(unhex::<32>(&c.rk)?);
    let r = kdf::derive_recovery_keys(&rk)?;
    if hex::encode(r.kek.expose()) != c.rkek
        || hex::encode(r.rak.public_key().to_bytes()) != c.rak_public
    {
        return Err(Error::KdfFailure);
    }
    Ok(())
}

/// Verify a MetaKey-derivation case.
///
/// # Errors
/// Any mismatch is reported as [`Error::KdfFailure`].
pub fn verify_meta_key_case(c: &MetaKeyCase) -> Result<()> {
    let amk = AccountMasterKey::from_bytes(unhex::<32>(&c.amk)?);
    if hex::encode(amk.meta_key()?.expose()) != c.meta_key {
        return Err(Error::KdfFailure);
    }
    Ok(())
}

/// Verify a signature case (deterministic Ed25519: signing must reproduce `sig`).
///
/// # Errors
/// [`Error::InvalidSignature`] on mismatch.
pub fn verify_signature_case(c: &SignatureCase) -> Result<()> {
    let seed = Zeroizing::new(unhex::<32>(&c.seed)?);
    let k = DeviceSigningKey::from_seed(&seed);
    let msg = unhex_vec(&c.msg)?;
    if hex::encode(k.public_key().to_bytes()) != c.public
        || hex::encode(k.sign(&msg)?.to_bytes()) != c.sig
    {
        return Err(Error::InvalidSignature);
    }
    let pk = crate::sign::PublicKey::from_bytes(&unhex_vec(&c.public)?)?;
    pk.verify(
        &msg,
        &crate::sign::Signature::from_bytes(&unhex_vec(&c.sig)?)?,
    )
}

/// Verify every case in a fixture whose envelopes are inline (no external files).
///
/// # Errors
/// The first failing case's error.
pub fn verify_inline(f: &Fixture) -> Result<usize> {
    let mut n = 0;
    for c in &f.envelope_cases {
        verify_envelope_case(c, None)?;
        n += 1;
    }
    for c in &f.kdf_cases {
        verify_kdf_case(c)?;
        n += 1;
    }
    for c in &f.recovery_cases {
        verify_recovery_case(c)?;
        n += 1;
    }
    for c in &f.meta_key_cases {
        verify_meta_key_case(c)?;
        n += 1;
    }
    for c in &f.signature_cases {
        verify_signature_case(c)?;
        n += 1;
    }
    Ok(n)
}

#[cfg(test)]
mod tests;
