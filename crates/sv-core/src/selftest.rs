//! Runtime cryptographic self-test (`sv-cli crypto selftest`).
//!
//! Runs published known-answer tests for every primitive, the frozen SVE1 fixtures
//! (embedded at compile time) and a set of negative checks. Results carry only a check
//! name and pass/fail: no keys, plaintext or passphrases are ever reported.

use crate::context::{AccountId, Context, DocId};
use crate::envelope::{HEADER_LEN, SEGMENT_SIZE, STREAM_MAX_PLAINTEXT, TAG_LEN};
use crate::error::{Error, Result};
use crate::kat;
use crate::kdf::{self, KdfLimits, KdfParams, KdfSpec, Passphrase};
use crate::secret::{AccountMasterKey, DocKey};
use crate::sign::{DeviceSigningKey, PublicKey, Signature};
use aes_gcm::aead::{AeadInOut, Key, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Frozen fixtures produced by this crate and verified independently in Python.
const RUST_FIXTURE: &str = include_str!("../../../fixtures/sve1/kat-rust.json");
/// Fixtures produced independently by the Python reference implementation.
const PYTHON_FIXTURE: &str = include_str!("../../../fixtures/sve1/kat-python.json");

/// Outcome of one named check. Carries no secret data.
#[derive(Debug, Clone)]
pub struct CheckResult {
    /// Check name.
    pub name: &'static str,
    /// Whether it passed.
    pub passed: bool,
}

type Check = fn() -> Result<bool>;

const CHECKS: &[(&str, Check)] = &[
    ("aes-256-gcm: McGrew-Viega test case 13", aes_gcm_tc13),
    ("aes-256-gcm: McGrew-Viega test case 14", aes_gcm_tc14),
    ("hkdf-sha256: RFC 5869 test case 1", hkdf_rfc5869),
    ("argon2id: RFC 9106 section 5.3", argon2id_rfc9106),
    ("ed25519: RFC 8032 test 1", ed25519_rfc8032),
    (
        "sve1: frozen Rust fixtures (independently verified)",
        rust_fixtures,
    ),
    (
        "sve1: Python reference fixtures (cross-implementation)",
        python_fixtures,
    ),
    (
        "sve1: STREAM round-trip at segment boundaries",
        stream_roundtrip,
    ),
    ("sve1: header tampering rejected", header_tamper),
    ("sve1: ciphertext and tag tampering rejected", body_tamper),
    (
        "sve1: truncation and missing final segment rejected",
        truncation,
    ),
    ("sve1: segment reordering rejected", reordering),
    ("sve1: wrong key rejected", wrong_key),
    ("sve1: context mismatch rejected", context_mismatch),
    ("keys: wrong passphrase yields no key", wrong_passphrase),
    (
        "kdf: out-of-policy and over-ceiling parameters refused",
        kdf_limits,
    ),
    (
        "ed25519: tampered signature and message rejected",
        signature_rejects,
    ),
    ("rng: generated keys are distinct", rng_distinct),
];

/// Run all checks. A check that returns an error counts as failed.
#[must_use]
pub fn run() -> Vec<CheckResult> {
    CHECKS
        .iter()
        .map(|(name, f)| CheckResult {
            name,
            passed: matches!(f(), Ok(true)),
        })
        .collect()
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    hex::decode(s).map_err(|_| Error::MalformedEnvelope)
}

fn gcm_zero() -> Result<Aes256Gcm> {
    let key = [0u8; 32];
    let k = <&Key<Aes256Gcm>>::try_from(&key[..]).map_err(|_| Error::MalformedEnvelope)?;
    Ok(Aes256Gcm::new(k))
}

fn aes_gcm_tc13() -> Result<bool> {
    let mut buf = Vec::new();
    gcm_zero()?
        .encrypt_in_place(&Nonce::from([0u8; 12]), b"", &mut buf)
        .map_err(|_| Error::AuthenticationFailed)?;
    Ok(buf == unhex("530f8afbc74536b9a963b4f1c4cb738b")?)
}

fn aes_gcm_tc14() -> Result<bool> {
    let mut buf = vec![0u8; 16];
    let c = gcm_zero()?;
    c.encrypt_in_place(&Nonce::from([0u8; 12]), b"", &mut buf)
        .map_err(|_| Error::AuthenticationFailed)?;
    let ok = buf == unhex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")?;
    // And the tag must be checked on decryption.
    let mut bad = buf.clone();
    bad[20] ^= 1;
    let rejects = c
        .decrypt_in_place(&Nonce::from([0u8; 12]), b"", &mut bad)
        .is_err();
    Ok(ok && rejects)
}

fn hkdf_rfc5869() -> Result<bool> {
    let hk =
        hkdf::Hkdf::<sha2::Sha256>::new(Some(&unhex("000102030405060708090a0b0c")?), &[0x0b; 22]);
    let mut okm = [0u8; 42];
    hk.expand(&unhex("f0f1f2f3f4f5f6f7f8f9")?, &mut okm)
        .map_err(|_| Error::KdfFailure)?;
    Ok(okm.as_slice()
        == unhex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        )?)
}

fn argon2id_rfc9106() -> Result<bool> {
    let mut out = [0u8; 32];
    kdf::argon2id_raw_kat(&[1; 32], &[2; 16], &[3; 8], &[4; 12], 32, 3, 4, &mut out)?;
    Ok(
        out.as_slice()
            == unhex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")?,
    )
}

fn ed25519_rfc8032() -> Result<bool> {
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&unhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    )?);
    let k = DeviceSigningKey::from_seed(&seed);
    let sig = k.sign(b"")?;
    let pk_ok = k.public_key().to_bytes().as_slice()
        == unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")?;
    let sig_ok = sig.to_bytes().as_slice()
        == unhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )?;
    Ok(pk_ok && sig_ok && k.public_key().verify(b"", &sig).is_ok())
}

fn rust_fixtures() -> Result<bool> {
    let f = kat::parse(RUST_FIXTURE)?;
    Ok(f.envelope_cases.len() >= 10 && kat::verify_inline(&f)? >= 20)
}

fn python_fixtures() -> Result<bool> {
    let f = kat::parse(PYTHON_FIXTURE)?;
    Ok(f.generator.contains("python")
        && !f.envelope_cases.is_empty()
        && kat::verify_inline(&f)? > 0)
}

// ───────────── negative checks on fresh random keys ─────────────

fn ctx(v: u64) -> Result<Context> {
    Context::doc(
        &AccountId(Uuid::from_u128(1)),
        &DocId(Uuid::from_u128(2)),
        v,
    )
}

fn sample(n: usize) -> Vec<u8> {
    kat::pattern(n)
}

/// A fresh random DocKey and a 2-segment-plus envelope sealed with it.
fn fresh() -> Result<(DocKey, Vec<u8>, Vec<u8>)> {
    let k = DocKey::generate()?;
    let pt = sample(2 * SEGMENT_SIZE + 9);
    let env = k.seal_bytes(&ctx(1)?, &pt)?;
    Ok((k, pt, env))
}

fn rejected(k: &DocKey, env: &[u8]) -> Result<bool> {
    Ok(k.open_bytes(&ctx(1)?, env, STREAM_MAX_PLAINTEXT).is_err())
}

fn stream_roundtrip() -> Result<bool> {
    let k = DocKey::generate()?;
    for n in [
        0,
        1,
        SEGMENT_SIZE - 1,
        SEGMENT_SIZE,
        SEGMENT_SIZE + 1,
        2 * SEGMENT_SIZE,
    ] {
        let pt = sample(n);
        let env = k.seal_bytes(&ctx(1)?, &pt)?;
        if k.open_bytes(&ctx(1)?, &env, STREAM_MAX_PLAINTEXT)?
            .as_slice()
            != pt.as_slice()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn header_tamper() -> Result<bool> {
    let k = DocKey::generate()?;
    let env = k.seal_bytes(&ctx(1)?, b"header test")?;
    for i in 0..HEADER_LEN {
        let mut t = env.clone();
        t[i] ^= 0x01;
        if !rejected(&k, &t)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn body_tamper() -> Result<bool> {
    let (k, _, env) = fresh()?;
    let s1 = HEADER_LEN + SEGMENT_SIZE + TAG_LEN;
    for pos in [HEADER_LEN, s1 - 1, s1, env.len() - 1] {
        let mut t = env.clone();
        t[pos] ^= 0x80;
        if k.open_bytes(&ctx(1)?, &t, STREAM_MAX_PLAINTEXT).err()
            != Some(Error::AuthenticationFailed)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn truncation() -> Result<bool> {
    let (k, _, env) = fresh()?;
    let seg_ct = SEGMENT_SIZE + TAG_LEN;
    for cut in [
        HEADER_LEN,
        HEADER_LEN + seg_ct,
        HEADER_LEN + 2 * seg_ct,
        env.len() - 1,
    ] {
        if !rejected(&k, &env[..cut])? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn reordering() -> Result<bool> {
    let (k, _, env) = fresh()?;
    let seg_ct = SEGMENT_SIZE + TAG_LEN;
    let (h, rest) = env.split_at(HEADER_LEN);
    let (s0, rest) = rest.split_at(seg_ct);
    let (s1, s2) = rest.split_at(seg_ct);
    rejected(&k, &[h, s1, s0, s2].concat())
}

fn wrong_key() -> Result<bool> {
    let (_, _, env) = fresh()?;
    rejected(&DocKey::generate()?, &env)
}

fn context_mismatch() -> Result<bool> {
    let (k, _, env) = fresh()?;
    Ok(k.open_bytes(&ctx(2)?, &env, STREAM_MAX_PLAINTEXT).err()
        == Some(Error::AuthenticationFailed))
}

fn wrong_passphrase() -> Result<bool> {
    let spec = KdfSpec::for_new_vault()?;
    let l = KdfLimits::DEFAULT;
    let good =
        kdf::derive_passphrase_keys(&Passphrase::new("selftest passphrase one")?, &spec, &l)?;
    let bad = kdf::derive_passphrase_keys(&Passphrase::new("selftest passphrase two")?, &spec, &l)?;
    let c = Context::amk(&AccountId(Uuid::from_u128(1)), 1)?;
    let amk = AccountMasterKey::generate()?;
    let w = good.kek.wrap_amk(&c, &amk)?;
    let back = good.kek.unwrap_amk(&c, &w)?;
    Ok(back.expose() == amk.expose()
        && bad.kek.unwrap_amk(&c, &w).err() == Some(Error::WrongPassphrase))
}

fn kdf_limits() -> Result<bool> {
    let l = KdfLimits::DEFAULT;
    let over = KdfParams {
        m_cost_kib: u32::MAX,
        t_cost: 3,
        p_cost: 1,
    };
    let weak = KdfParams {
        m_cost_kib: 19 * 1024,
        t_cost: 2,
        p_cost: 1,
    };
    let salt = r#""salt_b64":"AAAAAAAAAAAAAAAAAAAAAA==""#;
    let huge = format!(r#"{{"v":1,"alg":"argon2id","m":4294967295,"t":3,"p":1,{salt}}}"#);
    let spec = KdfSpec::from_json(&huge)?;
    let pass = Passphrase::new("selftest")?;
    Ok(l.check(&over) == Err(Error::KdfResourceLimit)
        && weak.check_compat() == Err(Error::InvalidKdfParams)
        && kdf::derive_passphrase_keys(&pass, &spec, &l).err() == Some(Error::KdfResourceLimit)
        && KdfSpec::from_json(&huge.replace(r#""v":1"#, r#""v":9"#)).err()
            == Some(Error::UnsupportedFormat))
}

fn signature_rejects() -> Result<bool> {
    let k = DeviceSigningKey::generate()?;
    let sig = k.sign(b"selftest")?;
    let mut b = sig.to_bytes();
    b[0] ^= 1;
    let pk = PublicKey::from_bytes(&k.public_key().to_bytes())?;
    Ok(pk.verify(b"selftest", &sig).is_ok()
        && pk.verify(b"selftesT", &sig).is_err()
        && pk.verify(b"selftest", &Signature::from_bytes(&b)?).is_err())
}

fn rng_distinct() -> Result<bool> {
    let a = DocKey::generate()?;
    let b = DocKey::generate()?;
    Ok(a.expose() != b.expose() && a.expose() != &[0u8; 32])
}

#[cfg(test)]
mod tests {
    #[test]
    fn all_selftest_checks_pass() {
        let r = super::run();
        assert!(r.len() >= 15);
        let failed: Vec<_> = r.iter().filter(|c| !c.passed).map(|c| c.name).collect();
        assert!(failed.is_empty(), "failed: {failed:?}");
    }
}
