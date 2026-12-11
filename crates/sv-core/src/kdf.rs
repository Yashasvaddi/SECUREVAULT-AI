//! Passphrase and recovery-key derivation (DESIGN.md §6.1).
//!
//! ```text
//! MS   = Argon2id(NFC(passphrase), salt[16], m, t, p) -> 32 bytes   (never stored)
//! KEK  = HKDF-SHA256(ikm = MS, salt = none, info = "sv1/kek")
//! AAK  = Ed25519 seed HKDF-SHA256(ikm = MS, salt = none, info = "sv1/aak-ed25519")
//! RKEK = HKDF-SHA256(ikm = RK, salt = none, info = "sv1/rk-kek")
//! RAK  = Ed25519 seed HKDF-SHA256(ikm = RK, salt = none, info = "sv1/rak-ed25519")
//! ```
//!
//! The passphrase is normalized to Unicode NFC before hashing (spec clarification C2),
//! so the same passphrase typed on different platforms derives the same keys.
//! A passphrase's *strength* is not judged here; only empty/oversized input is refused.

use crate::error::{Error, Result};
use crate::rng;
use crate::secret::{Kek, MasterSecret, RecoveryKek, RecoveryKey};
use crate::sign::{AccountAuthKey, RecoveryAuthKey};
use argon2::{Algorithm, Argon2, Block, ParamsBuilder, Version};
use base64ct::Encoding as _;
use hkdf::Hkdf;
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

/// HKDF label for the passphrase key-encryption key.
pub const LABEL_KEK: &[u8] = b"sv1/kek";
/// HKDF label for the account authentication key seed.
pub const LABEL_AAK: &[u8] = b"sv1/aak-ed25519";
/// HKDF label for the AMK-derived metadata key.
pub const LABEL_META: &[u8] = b"sv1/meta";
/// HKDF label for the recovery key-encryption key.
pub const LABEL_RK_KEK: &[u8] = b"sv1/rk-kek";
/// HKDF label for the recovery authentication key seed.
pub const LABEL_RAK: &[u8] = b"sv1/rak-ed25519";

/// Maximum passphrase length in bytes after normalization.
pub const MAX_PASSPHRASE_BYTES: usize = 1024;

/// KDF contract version 1 (DESIGN.md §6.2.1). Version 1 fixes *all* of:
/// Argon2id, Argon2 version 0x13, 32-byte output, no Argon2 secret or associated data,
/// passphrase = UTF-8 of its Unicode **NFC** normalization (C2), and HKDF-SHA256 with no
/// salt (C3) using the `sv1/...` labels above. Changing any of these requires a new
/// version number; a client must never reinterpret version 1.
pub const KDF_VERSION_1: u32 = 1;
/// Algorithm identifier carried in the KDF descriptor.
pub const KDF_ALG_ARGON2ID: &str = "argon2id";
/// Upper bound on the size of a serialized KDF descriptor accepted for parsing.
pub const MAX_KDF_SPEC_JSON_BYTES: usize = 512;

/// Argon2id cost parameters (stored per account in the key bundle, inside [`KdfSpec`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_cost_kib: u32,
    /// Number of passes.
    pub t_cost: u32,
    /// Degree of parallelism (lanes).
    pub p_cost: u32,
}

impl KdfParams {
    /// **Creation policy** (decision P1-D1): parameters for every new vault and every
    /// passphrase change. 256 MiB, 3 passes, 1 lane; median ≈ 0.6–0.7 s on the
    /// development machine (PHASE1_REPORT.md §4); equal to libsodium's MODERATE preset.
    pub const CREATION_DEFAULT: KdfParams = KdfParams {
        m_cost_kib: 256 * 1024,
        t_cost: 3,
        p_cost: 1,
    };

    /// **Compatibility floor** for opening an existing vault: memory and passes may never
    /// be lower than the creation default. No vault has ever been created with weaker
    /// parameters, so the floor costs no compatibility, and it stops a modified bundle or
    /// a malicious server from downgrading the guessing cost (DESIGN.md §6.2.2).
    pub const COMPAT_MIN: KdfParams = Self::CREATION_DEFAULT;

    /// Highest lane count accepted by the compatibility policy. Lanes do not reduce an
    /// attacker's cost; 4 leaves room for a future multi-threaded client.
    pub const COMPAT_MAX_P: u32 = 4;

    /// **Work factor**, the one metric every work limit uses (DESIGN.md §6.2.2): memory in
    /// KiB × passes, in KiB·passes. Lanes are not counted: they split the same memory, they
    /// do not add to it. The creation default is 262,144 × 3 = 786,432 KiB·passes.
    ///
    /// Checked multiplication in `u64`. It cannot overflow, because (2³² − 1)² < 2⁶⁴. If it
    /// ever did, the result would be `u64::MAX`, which every ceiling refuses (fail closed).
    #[must_use]
    pub const fn work(&self) -> u64 {
        match (self.m_cost_kib as u64).checked_mul(self.t_cost as u64) {
            Some(w) => w,
            None => u64::MAX,
        }
    }

    /// Argon2 structural rules (RFC 9106 §3.1): p ≥ 1, t ≥ 1, m ≥ 8·p.
    fn check_structure(&self) -> Result<()> {
        let ok = self.p_cost >= 1
            && self.t_cost >= 1
            && u64::from(self.m_cost_kib) >= 8 * u64::from(self.p_cost);
        if ok {
            Ok(())
        } else {
            Err(Error::InvalidKdfParams)
        }
    }

    /// Check the **compatibility policy**: structure, m ≥ 256 MiB, t ≥ 3, 1 ≤ p ≤ 4.
    /// Upper limits on m and t come from the device's [`KdfLimits`], not from here.
    ///
    /// # Errors
    /// [`Error::InvalidKdfParams`] if the parameters are malformed or below the floor.
    pub fn check_compat(&self) -> Result<()> {
        self.check_structure()?;
        let ok = self.m_cost_kib >= Self::COMPAT_MIN.m_cost_kib
            && self.t_cost >= Self::COMPAT_MIN.t_cost
            && self.p_cost <= Self::COMPAT_MAX_P;
        if ok {
            Ok(())
        } else {
            Err(Error::InvalidKdfParams)
        }
    }
}

/// **Runtime resource ceiling**: a hard maximum chosen by the application (never read
/// from a bundle or the server), enforced before Argon2id allocates anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfLimits {
    max_m_cost_kib: u32,
    max_t_cost: u32,
    max_p_cost: u32,
    max_work: u64,
}

impl KdfLimits {
    /// Approved maximum work factor relative to the creation default (P1-D3, U20). It
    /// binds **every** ceiling, the default and any configured one.
    pub const MAX_WORK_FACTOR: u64 = 4;

    /// Maximum work in KiB·passes: 4 × 786,432 = 3,145,728. Computed at compile time;
    /// overflow would be a compile error.
    pub const MAX_WORK: u64 = Self::MAX_WORK_FACTOR * KdfParams::CREATION_DEFAULT.work();

    /// Default ceiling for the Windows MVP: memory ≤ 1 GiB, passes ≤ 12, lanes ≤ 4, and
    /// work ≤ [`Self::MAX_WORK`] (≈ 2.5–3 s on the development machine).
    pub const DEFAULT: KdfLimits = KdfLimits {
        max_m_cost_kib: 1024 * 1024,
        max_t_cost: 12,
        max_p_cost: 4,
        max_work: Self::MAX_WORK,
    };

    /// Absolute bounds on any configured ceiling (guards against configuration mistakes):
    /// memory ≤ 4 GiB, passes ≤ 64, lanes ≤ 16, and work ≤ [`Self::MAX_WORK`]. No
    /// configuration can raise the work ceiling above 4 × the creation default.
    pub const ABSOLUTE: KdfLimits = KdfLimits {
        max_m_cost_kib: 4 * 1024 * 1024,
        max_t_cost: 64,
        max_p_cost: 16,
        max_work: Self::MAX_WORK,
    };

    /// Configure a ceiling. It must admit the creation default (or new vaults could not
    /// be created) and must not exceed [`Self::ABSOLUTE`].
    ///
    /// # Errors
    /// [`Error::InvalidKdfParams`] if the ceiling is outside those bounds.
    pub fn new(
        max_m_cost_kib: u32,
        max_t_cost: u32,
        max_p_cost: u32,
        max_work: u64,
    ) -> Result<Self> {
        let l = KdfLimits {
            max_m_cost_kib,
            max_t_cost,
            max_p_cost,
            max_work,
        };
        let a = Self::ABSOLUTE;
        let within_absolute = l.max_m_cost_kib <= a.max_m_cost_kib
            && l.max_t_cost <= a.max_t_cost
            && l.max_p_cost <= a.max_p_cost
            && l.max_work <= a.max_work;
        if within_absolute && l.check(&KdfParams::CREATION_DEFAULT).is_ok() {
            Ok(l)
        } else {
            Err(Error::InvalidKdfParams)
        }
    }

    /// Check parameters against this ceiling.
    ///
    /// # Errors
    /// [`Error::KdfResourceLimit`] if any limit is exceeded.
    pub fn check(&self, p: &KdfParams) -> Result<()> {
        let ok = p.m_cost_kib <= self.max_m_cost_kib
            && p.t_cost <= self.max_t_cost
            && p.p_cost <= self.max_p_cost
            && p.work() <= self.max_work;
        if ok {
            Ok(())
        } else {
            Err(Error::KdfResourceLimit)
        }
    }

    /// Maximum memory in KiB.
    #[must_use]
    pub fn max_m_cost_kib(&self) -> u32 {
        self.max_m_cost_kib
    }
    /// Maximum passes.
    #[must_use]
    pub fn max_t_cost(&self) -> u32 {
        self.max_t_cost
    }
    /// Maximum lanes.
    #[must_use]
    pub fn max_p_cost(&self) -> u32 {
        self.max_p_cost
    }
    /// Maximum work factor in KiB·passes (see [`KdfParams::work`]).
    #[must_use]
    pub fn max_work(&self) -> u64 {
        self.max_work
    }
}

/// 16-byte Argon2id salt (public; stored in the key bundle).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfSalt(pub [u8; 16]);

impl KdfSalt {
    /// Generate a fresh random salt.
    ///
    /// # Errors
    /// [`Error::RandomFailure`] if the OS random number generator fails.
    pub fn generate() -> Result<Self> {
        Ok(Self(rng::random_array::<16>()?))
    }
}

/// The complete, versioned description of how to derive keys from a passphrase:
/// stored with the wrapped AMK (`kdf_params` in DESIGN.md §10/§11) so any future client
/// can identify the exact derivation an existing vault needs.
///
/// A `KdfSpec` can only be constructed with a supported version and parameters that
/// satisfy the compatibility policy. The resource ceiling is checked at derivation time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfSpec {
    version: u32,
    params: KdfParams,
    salt: KdfSalt,
}

/// Wire form: `{"v":1,"alg":"argon2id","m":262144,"t":3,"p":1,"salt_b64":"..."}`.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KdfSpecWire {
    v: u32,
    alg: String,
    m: u32,
    t: u32,
    p: u32,
    salt_b64: String,
}

impl KdfSpec {
    /// A spec for a new vault: version 1, creation-default parameters, fresh salt.
    ///
    /// # Errors
    /// [`Error::RandomFailure`] if the OS random number generator fails.
    pub fn for_new_vault() -> Result<Self> {
        Self::new(KdfParams::CREATION_DEFAULT, KdfSalt::generate()?)
    }

    /// A version-1 spec with explicit parameters (e.g. raised parameters on a passphrase
    /// change).
    ///
    /// # Errors
    /// [`Error::InvalidKdfParams`] if the parameters fail the compatibility policy.
    pub fn new(params: KdfParams, salt: KdfSalt) -> Result<Self> {
        params.check_compat()?;
        Ok(Self {
            version: KDF_VERSION_1,
            params,
            salt,
        })
    }

    /// KDF contract version.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }
    /// Argon2id parameters.
    #[must_use]
    pub fn params(&self) -> KdfParams {
        self.params
    }
    /// Salt.
    #[must_use]
    pub fn salt(&self) -> KdfSalt {
        self.salt
    }

    /// Serialize to the canonical wire form.
    ///
    /// # Errors
    /// [`Error::InvalidKdfParams`] if serialization fails (not expected).
    pub fn to_json(&self) -> Result<String> {
        let w = KdfSpecWire {
            v: self.version,
            alg: KDF_ALG_ARGON2ID.to_owned(),
            m: self.params.m_cost_kib,
            t: self.params.t_cost,
            p: self.params.p_cost,
            salt_b64: base64ct::Base64::encode_string(&self.salt.0),
        };
        serde_json::to_string(&w).map_err(|_| Error::InvalidKdfParams)
    }

    /// Parse and validate an untrusted descriptor (from the server or local storage).
    ///
    /// Rejects: oversized input, malformed JSON, missing/unknown/duplicate fields,
    /// non-integer or out-of-range numbers, a salt that is not canonical base64 of exactly
    /// 16 bytes, an unknown version or algorithm, and parameters that fail the
    /// compatibility policy. Never allocates Argon2 memory.
    ///
    /// # Errors
    /// [`Error::UnsupportedFormat`] for an unknown version or algorithm;
    /// [`Error::InvalidKdfParams`] for everything else.
    pub fn from_json(s: &str) -> Result<Self> {
        if s.len() > MAX_KDF_SPEC_JSON_BYTES {
            return Err(Error::InvalidKdfParams);
        }
        let w: KdfSpecWire = serde_json::from_str(s).map_err(|_| Error::InvalidKdfParams)?;
        if w.v != KDF_VERSION_1 || w.alg != KDF_ALG_ARGON2ID {
            return Err(Error::UnsupportedFormat);
        }
        let raw = base64ct::Base64::decode_vec(&w.salt_b64).map_err(|_| Error::InvalidKdfParams)?;
        let salt: [u8; 16] = raw.try_into().map_err(|_| Error::InvalidKdfParams)?;
        Self::new(
            KdfParams {
                m_cost_kib: w.m,
                t_cost: w.t,
                p_cost: w.p,
            },
            KdfSalt(salt),
        )
    }
}

/// A user passphrase, NFC-normalized, held in zeroizing memory.
pub struct Passphrase(Zeroizing<String>);

impl Passphrase {
    /// Normalize (NFC) and validate a passphrase.
    ///
    /// # Errors
    /// [`Error::InvalidPassphrase`] if it is empty or longer than
    /// [`MAX_PASSPHRASE_BYTES`] after normalization.
    pub fn new(input: &str) -> Result<Self> {
        if input.is_empty() || input.len() > MAX_PASSPHRASE_BYTES {
            return Err(Error::InvalidPassphrase);
        }
        // NFC can expand text (at most 3x per char in practice; 4x + slack is safe), so
        // reserve up front: pushing within capacity never reallocates and therefore never
        // leaves an un-wiped copy behind.
        let mut s = Zeroizing::new(String::with_capacity(input.len() * 4 + 16));
        for c in input.nfc() {
            if s.len() + c.len_utf8() > s.capacity() {
                return Err(Error::InvalidPassphrase);
            }
            s.push(c);
        }
        if s.len() > MAX_PASSPHRASE_BYTES {
            return Err(Error::InvalidPassphrase);
        }
        Ok(Self(s))
    }

    fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl core::fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Passphrase([REDACTED])")
    }
}

/// Keys derived from the passphrase. The intermediate MasterSecret is already wiped.
pub struct PassphraseKeys {
    /// Key-encryption key that wraps the AMK.
    pub kek: Kek,
    /// Account authentication key (Ed25519), used for login challenges in Phase 2.
    pub aak: AccountAuthKey,
}

impl core::fmt::Debug for PassphraseKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PassphraseKeys([REDACTED])")
    }
}

/// Keys derived from the recovery key.
pub struct RecoveryKeys {
    /// Key-encryption key that wraps the recovery copy of the AMK.
    pub kek: RecoveryKek,
    /// Recovery authentication key (Ed25519).
    pub rak: RecoveryAuthKey,
}

impl core::fmt::Debug for RecoveryKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecoveryKeys([REDACTED])")
    }
}

/// HKDF-SHA256 with no salt (spec clarification C3), 32-byte output.
pub(crate) fn hkdf32(ikm: &[u8], label: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(label, okm.as_mut_slice())
        .map_err(|_| Error::KdfFailure)?;
    Ok(okm)
}

#[cfg(test)]
thread_local! {
    /// Number of Argon2id invocations on this thread (tests prove rejections happen first).
    pub(crate) static ARGON2_CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    /// Number of working-memory blocks wiped on this thread (tests prove every path wipes).
    static WIPED_BLOCKS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Run Argon2id. Callers must have validated `params` (structure + limits) already;
/// this re-checks the structure as a last line of defence.
fn argon2id(pass: &Passphrase, salt: &[u8], params: &KdfParams) -> Result<MasterSecret> {
    params.check_structure()?;
    #[cfg(test)]
    ARGON2_CALLS.with(|c| c.set(c.get() + 1));
    let p = ParamsBuilder::new()
        .m_cost(params.m_cost_kib)
        .t_cost(params.t_cost)
        .p_cost(params.p_cost)
        .output_len(32)
        .build()
        .map_err(|_| Error::InvalidKdfParams)?;
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut out = Zeroizing::new([0u8; 32]);
    hash_wiped(&a, pass.as_bytes(), salt, out.as_mut_slice())?;
    Ok(MasterSecret::from_zeroizing(&out))
}

/// Argon2's working memory (m KiB of 1 KiB blocks), owned by sv-core so that it is wiped.
/// `argon2` 0.6.0's own allocation in `hash_password_into` is released with `dealloc` and
/// **no wipe**, even with its `zeroize` feature (DESIGN.md §6.2.5, U24).
///
/// The wipe runs in `Drop`, so it covers success, every error return and an unwinding
/// panic. It uses the `zeroize` crate (already a dependency), not a custom wiping routine.
struct WorkingMemory(Vec<Block>);

impl WorkingMemory {
    /// Allocate `blocks` zeroed blocks **fallibly**: an allocation failure is `KdfFailure`,
    /// never an abort (the same behaviour as `argon2`'s own allocation).
    fn allocate(blocks: usize) -> Result<Self> {
        let mut v = Vec::new();
        v.try_reserve_exact(blocks).map_err(|_| Error::KdfFailure)?;
        v.resize(blocks, Block::new()); // within the reserved capacity: no reallocation
        Ok(Self(v))
    }

    /// Wipe every block of the allocation. Each block's 128 words go through the
    /// `zeroize` crate's slice wipe (a fill followed by an optimization barrier, so the
    /// compiler cannot remove it); per-word `Block::zeroize` gives the same result, slower.
    fn wipe(&mut self) {
        for b in &mut self.0 {
            b.as_mut().zeroize();
        }
        #[cfg(test)]
        WIPED_BLOCKS.with(|c| c.set(c.get() + self.0.len()));
    }
}

impl Drop for WorkingMemory {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Run Argon2 in sv-core-owned working memory, wiped before it is released. Outputs are
/// byte-identical to `hash_password_into`: only the owner of the memory changes.
fn hash_wiped(a: &Argon2<'_>, pwd: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
    let mut mem = WorkingMemory::allocate(a.params().block_count())?;
    a.hash_password_into_with_memory(pwd, salt, out, mem.0.as_mut_slice())
        .map_err(|_| Error::KdfFailure)
}

/// Derive the KEK and the account authentication key from a passphrase.
///
/// Order of checks, all **before** Argon2id allocates memory:
/// 1. version and compatibility policy (re-checked, although [`KdfSpec`] enforces them);
/// 2. the caller's resource ceiling `limits` (never taken from the bundle).
///
/// Either both keys are returned or neither: no partially initialized state escapes.
///
/// # Errors
/// [`Error::UnsupportedFormat`], [`Error::InvalidKdfParams`],
/// [`Error::KdfResourceLimit`]; [`Error::KdfFailure`] if Argon2id or HKDF fails.
pub fn derive_passphrase_keys(
    pass: &Passphrase,
    spec: &KdfSpec,
    limits: &KdfLimits,
) -> Result<PassphraseKeys> {
    if spec.version != KDF_VERSION_1 {
        return Err(Error::UnsupportedFormat);
    }
    spec.params.check_compat()?;
    limits.check(&spec.params)?;
    let ms = argon2id(pass, &spec.salt.0, &spec.params)?;
    let kek = hkdf32(ms.expose(), LABEL_KEK)?;
    let aak_seed = hkdf32(ms.expose(), LABEL_AAK)?;
    drop(ms); // zeroized on drop
    Ok(PassphraseKeys {
        kek: Kek::from_zeroizing(&kek),
        aak: AccountAuthKey::from_seed(&aak_seed),
    })
}

/// Derive the recovery KEK and recovery authentication key from a recovery key.
///
/// # Errors
/// [`Error::KdfFailure`] if HKDF fails.
pub fn derive_recovery_keys(rk: &RecoveryKey) -> Result<RecoveryKeys> {
    let kek = hkdf32(rk.expose(), LABEL_RK_KEK)?;
    let rak_seed = hkdf32(rk.expose(), LABEL_RAK)?;
    Ok(RecoveryKeys {
        kek: RecoveryKek::from_zeroizing(&kek),
        rak: RecoveryAuthKey::from_seed(&rak_seed),
    })
}

/// Raw Argon2id with secret and associated data, for the RFC 9106 known-answer test
/// only. Production derivation never uses `secret` or `ad`.
#[allow(clippy::too_many_arguments)] // mirrors the RFC 9106 test-vector inputs
pub(crate) fn argon2id_raw_kat(
    pwd: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    m: u32,
    t: u32,
    p: u32,
    out: &mut [u8],
) -> Result<()> {
    let params = ParamsBuilder::new()
        .m_cost(m)
        .t_cost(t)
        .p_cost(p)
        .output_len(out.len())
        .data(argon2::AssociatedData::new(ad).map_err(|_| Error::InvalidKdfParams)?)
        .build()
        .map_err(|_| Error::InvalidKdfParams)?;
    let a = Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params)
        .map_err(|_| Error::InvalidKdfParams)?;
    hash_wiped(&a, pwd, salt, out)
}

/// Run Argon2id with the given parameters and discard the output (benchmarking).
///
/// Benchmark candidates may be below the compatibility floor (to compare against it),
/// so only the Argon2 structure and the resource ceiling are checked.
///
/// # Errors
/// [`Error::InvalidKdfParams`], [`Error::KdfResourceLimit`], [`Error::KdfFailure`].
pub fn bench_argon2id(params: &KdfParams, limits: &KdfLimits) -> Result<()> {
    params.check_structure()?;
    limits.check(params)?;
    let pass = Passphrase::new("benchmark passphrase (not secret)")?;
    let salt = KdfSalt([0x42; 16]);
    argon2id(&pass, &salt.0, params).map(drop)
}

/// AUTHKDF-1 salt-binding label (DESIGN.md §6.2.4).
pub const LABEL_AUTH_SALT: &[u8] = b"sv1/auth-salt/v1";
/// AUTHKDF-1 HKDF label for the login (account authentication) key.
pub const LABEL_AUTH_AAK: &[u8] = b"sv1/auth/v1/aak-ed25519";

/// Salvage-base username rule (DESIGN U21 option C, chosen by the user for the salvage
/// base): ASCII only, trim spaces/tabs/CR/LF, lowercase `A-Z`, then 3–32 characters of
/// `a-z 0-9 . _ -`, starting and ending with a letter or digit, no two symbols in a row.
///
/// # Errors
/// [`Error::InvalidLoginIdentifier`].
pub fn canonical_username(input: &str) -> Result<String> {
    if !input.is_ascii() {
        return Err(Error::InvalidLoginIdentifier);
    }
    let s = input
        .trim_matches([' ', '\t', '\n', '\r'])
        .to_ascii_lowercase();
    let b = s.as_bytes();
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let ok = (3..=32).contains(&b.len())
        && b.iter()
            .all(|&c| alnum(c) || matches!(c, b'.' | b'_' | b'-'))
        && b.first().is_some_and(|&c| alnum(c))
        && b.last().is_some_and(|&c| alnum(c))
        && b.windows(2).all(|w| alnum(w[0]) || alnum(w[1]));
    if ok {
        Ok(s)
    } else {
        Err(Error::InvalidLoginIdentifier)
    }
}

fn lp(out: &mut Vec<u8>, x: &[u8]) {
    // Lengths here are bounded by MAX_PASSPHRASE_BYTES / 254-byte identifiers.
    out.extend_from_slice(&u32::try_from(x.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(x);
}

/// AUTHKDF-1: the login key, bound to the login identifier (DESIGN.md §6.2.4).
/// `auth_salt = SHA-256(LP(label) ‖ LP(L) ‖ LP(S))`; `AAK = Ed25519(HKDF(Argon2id(P, auth_salt)))`.
/// The vault KEK is **not** affected by the identifier.
///
/// `login_id` is canonicalized with [`canonical_username`] first.
///
/// # Errors
/// [`Error::InvalidLoginIdentifier`], then as [`derive_passphrase_keys`].
pub fn derive_auth_key(
    pass: &Passphrase,
    login_id: &str,
    spec: &KdfSpec,
    limits: &KdfLimits,
) -> Result<AccountAuthKey> {
    let l = canonical_username(login_id)?;
    derive_auth_key_canonical(pass, l.as_bytes(), spec, limits)
}

fn derive_auth_key_canonical(
    pass: &Passphrase,
    l: &[u8],
    spec: &KdfSpec,
    limits: &KdfLimits,
) -> Result<AccountAuthKey> {
    use sha2::Digest;
    if spec.version != KDF_VERSION_1 {
        return Err(Error::UnsupportedFormat);
    }
    spec.params.check_compat()?;
    limits.check(&spec.params)?;
    let mut input = Vec::with_capacity(72);
    lp(&mut input, LABEL_AUTH_SALT);
    lp(&mut input, l);
    lp(&mut input, &spec.salt.0);
    let auth_salt = Sha256::digest(&input);
    let ms = argon2id(pass, &auth_salt, &spec.params)?;
    let seed = hkdf32(ms.expose(), LABEL_AUTH_AAK)?;
    drop(ms);
    Ok(AccountAuthKey::from_seed(&seed))
}

#[cfg(test)]
mod auth_tests {
    use super::*;

    #[test]
    fn usernames() {
        assert_eq!(
            canonical_username("  Alice_01\n").ok().as_deref(),
            Some("alice_01")
        );
        assert_eq!(canonical_username("a.b-c").ok().as_deref(), Some("a.b-c"));
        for bad in [
            "ab",
            "a b",
            "-abc",
            "abc.",
            "a..b",
            "a._b",
            "ål1ce",
            "a@b.com",
            "",
            "abcdefghijklmnopqrstuvwxyz0123456",
        ] {
            assert_eq!(
                canonical_username(bad),
                Err(Error::InvalidLoginIdentifier),
                "{bad:?}"
            );
        }
        assert!(canonical_username("abcdefghijklmnopqrstuvwxyz012345").is_ok()); // 32
    }

    /// DESIGN.md §6.2.4.8 worked example (illustrative, computed independently in Python).
    #[test]
    fn authkdf1_worked_example() {
        let mut salt = [0u8; 16];
        for (i, b) in salt.iter_mut().enumerate() {
            *b = i as u8;
        }
        let spec = KdfSpec::new(KdfParams::CREATION_DEFAULT, KdfSalt(salt)).expect("spec");
        let pass = Passphrase::new("correct horse battery staple").expect("pass");
        let aak = derive_auth_key_canonical(
            &pass,
            b"alice.example+sv@example.com",
            &spec,
            &KdfLimits::DEFAULT,
        )
        .expect("derive");
        assert_eq!(
            hex::encode(aak.public_key().to_bytes()),
            "4edfd27cc47578bd0152da0ead149863fe74500ec5ce0e08597b440159e58c23"
        );
    }

    #[test]
    fn bad_username_rejected_before_argon2() {
        let spec = KdfSpec::for_new_vault().expect("spec");
        let pass = Passphrase::new("pw pw pw pw").expect("pass");
        let before = ARGON2_CALLS.with(core::cell::Cell::get);
        assert!(matches!(
            derive_auth_key(&pass, "x", &spec, &KdfLimits::DEFAULT),
            Err(Error::InvalidLoginIdentifier)
        ));
        assert_eq!(ARGON2_CALLS.with(core::cell::Cell::get), before);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: KdfLimits = KdfLimits::DEFAULT;
    const MIB: u32 = 1024;

    fn spec(salt: u8) -> KdfSpec {
        KdfSpec::new(KdfParams::CREATION_DEFAULT, KdfSalt([salt; 16])).expect("spec")
    }
    fn params(m_mib: u32, t: u32, p: u32) -> KdfParams {
        KdfParams {
            m_cost_kib: m_mib * MIB,
            t_cost: t,
            p_cost: p,
        }
    }
    /// A spec that bypasses `KdfSpec::new` (as a corrupted in-memory value would), to
    /// prove `derive_passphrase_keys` re-checks everything itself.
    fn raw_spec(version: u32, p: KdfParams) -> KdfSpec {
        KdfSpec {
            version,
            params: p,
            salt: KdfSalt([0; 16]),
        }
    }
    fn argon2_calls() -> usize {
        ARGON2_CALLS.with(core::cell::Cell::get)
    }
    /// Assert that deriving with `spec` fails with `err` and never reaches Argon2id.
    fn rejected_before_argon2(spec: &KdfSpec, limits: &KdfLimits, err: Error) {
        let before = argon2_calls();
        let pass = Passphrase::new("x").expect("p");
        assert_eq!(
            derive_passphrase_keys(&pass, spec, limits).err(),
            Some(err),
            "{spec:?}"
        );
        assert_eq!(
            argon2_calls(),
            before,
            "Argon2id ran for a rejected spec {spec:?}"
        );
    }

    #[test]
    fn rfc9106_argon2id_vector() {
        let mut out = [0u8; 32];
        argon2id_raw_kat(&[1; 32], &[2; 16], &[3; 8], &[4; 12], 32, 3, 4, &mut out).expect("kat");
        assert_eq!(
            hex::encode(out),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn rfc5869_hkdf_case1() {
        let ikm = [0x0b; 22];
        let salt = hex::decode("000102030405060708090a0b0c").expect("hex");
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").expect("hex");
        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut okm = [0u8; 42];
        hk.expand(&info, &mut okm).expect("expand");
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn derivation_is_deterministic_and_salt_sensitive() {
        let p = Passphrase::new("correct horse battery staple").expect("pass");
        let a = derive_passphrase_keys(&p, &spec(1), &L).expect("a");
        let b = derive_passphrase_keys(&p, &spec(1), &L).expect("b");
        let c = derive_passphrase_keys(&p, &spec(2), &L).expect("c");
        assert_eq!(a.kek.expose(), b.kek.expose());
        assert_ne!(a.kek.expose(), c.kek.expose());
        // KEK and AAK seed are domain-separated.
        assert_ne!(a.kek.expose(), &a.aak.seed_bytes());
        assert_eq!(a.aak.public_key().to_bytes(), b.aak.public_key().to_bytes());
    }

    #[test]
    fn different_passphrases_differ() {
        let s = spec(9);
        let a = derive_passphrase_keys(&Passphrase::new("alpha").expect("p"), &s, &L).expect("a");
        let b = derive_passphrase_keys(&Passphrase::new("alphA").expect("p"), &s, &L).expect("b");
        assert_ne!(a.kek.expose(), b.kek.expose());
    }

    #[test]
    fn nfc_normalization_unifies_composed_and_decomposed() {
        // "é" precomposed (U+00E9) vs "e" + combining acute (U+0065 U+0301).
        let s = spec(7);
        let a =
            derive_passphrase_keys(&Passphrase::new("caf\u{e9}").expect("p"), &s, &L).expect("a");
        let b =
            derive_passphrase_keys(&Passphrase::new("cafe\u{301}").expect("p"), &s, &L).expect("b");
        assert_eq!(a.kek.expose(), b.kek.expose());
    }

    #[test]
    fn passphrase_bounds() {
        assert_eq!(Passphrase::new("").err(), Some(Error::InvalidPassphrase));
        assert_eq!(
            Passphrase::new(&"a".repeat(MAX_PASSPHRASE_BYTES + 1)).err(),
            Some(Error::InvalidPassphrase)
        );
        assert!(Passphrase::new(&"a".repeat(MAX_PASSPHRASE_BYTES)).is_ok());
        assert_eq!(
            format!("{:?}", Passphrase::new("hunter2").expect("p")),
            "Passphrase([REDACTED])"
        );
    }

    /// Successor of the Phase 1 `params_bounds` test: weak parameters (including the old
    /// 19 MiB floor) and huge parameters are refused, and derivation with them fails.
    #[test]
    fn params_bounds() {
        assert!(KdfParams::CREATION_DEFAULT.check_compat().is_ok());
        assert!(L.check(&KdfParams::CREATION_DEFAULT).is_ok());
        let weak = KdfParams {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        };
        assert_eq!(weak.check_compat(), Err(Error::InvalidKdfParams));
        let old_floor = params(19, 2, 1);
        assert_eq!(old_floor.check_compat(), Err(Error::InvalidKdfParams));
        let huge = params(4 * 1024, 3, 1);
        assert_eq!(L.check(&huge), Err(Error::KdfResourceLimit));
        rejected_before_argon2(&raw_spec(1, weak), &L, Error::InvalidKdfParams);
        rejected_before_argon2(&raw_spec(1, huge), &L, Error::KdfResourceLimit);
    }

    #[test]
    fn creation_policy_is_256mib_t3_p1() {
        assert_eq!(KdfParams::CREATION_DEFAULT, params(256, 3, 1));
        let s = KdfSpec::for_new_vault().expect("spec");
        assert_eq!(s.version(), KDF_VERSION_1);
        assert_eq!(s.params(), KdfParams::CREATION_DEFAULT);
        assert_ne!(s.salt(), KdfSpec::for_new_vault().expect("spec").salt());
    }

    #[test]
    fn excessive_memory_rejected_before_allocation() {
        for m_kib in [1024 * MIB + 1, 2 * 1024 * MIB, 4 * 1024 * MIB, u32::MAX] {
            let p = KdfParams {
                m_cost_kib: m_kib,
                t_cost: 3,
                p_cost: 1,
            };
            assert!(p.check_compat().is_ok(), "compat has no memory maximum");
            rejected_before_argon2(&raw_spec(1, p), &L, Error::KdfResourceLimit);
            // Also rejected when it arrives through an untrusted descriptor.
            let s = KdfSpec::new(p, KdfSalt([1; 16])).expect("compat ok");
            rejected_before_argon2(&s, &L, Error::KdfResourceLimit);
        }
    }

    #[test]
    fn excessive_iterations_and_work_rejected() {
        for t in [13, 100, u32::MAX] {
            rejected_before_argon2(&raw_spec(1, params(256, t, 1)), &L, Error::KdfResourceLimit);
        }
        // Each dimension within its own limit, but total work over the cap.
        let p = params(1024, 4, 1);
        assert!(p.m_cost_kib <= L.max_m_cost_kib() && p.t_cost <= L.max_t_cost());
        rejected_before_argon2(&raw_spec(1, p), &L, Error::KdfResourceLimit);
        rejected_before_argon2(&raw_spec(1, params(512, 7, 1)), &L, Error::KdfResourceLimit);
    }

    #[test]
    fn invalid_parallelism_rejected() {
        // p = 0 is structurally invalid; p > 4 is outside the compatibility policy.
        rejected_before_argon2(&raw_spec(1, params(256, 3, 0)), &L, Error::InvalidKdfParams);
        for p in [5, 8, 16, u32::MAX] {
            rejected_before_argon2(&raw_spec(1, params(256, 3, p)), &L, Error::InvalidKdfParams);
        }
        assert!(params(256, 3, 4).check_compat().is_ok());
        // m < 8p is invalid for Argon2 regardless of policy.
        let tiny = KdfParams {
            m_cost_kib: 31,
            t_cost: 3,
            p_cost: 4,
        };
        assert_eq!(tiny.check_structure(), Err(Error::InvalidKdfParams));
        // A configured ceiling can be stricter than the policy.
        let strict = KdfLimits::new(256 * MIB, 3, 1, 256 * 1024 * 3).expect("limits");
        rejected_before_argon2(
            &raw_spec(1, params(256, 3, 2)),
            &strict,
            Error::KdfResourceLimit,
        );
    }

    #[test]
    fn floor_rejects_downgrades() {
        for p in [
            params(256, 2, 1),
            params(255, 3, 1),
            params(64, 3, 1),
            params(19, 2, 1),
        ] {
            assert_eq!(
                KdfSpec::new(p, KdfSalt([0; 16])).err(),
                Some(Error::InvalidKdfParams)
            );
            rejected_before_argon2(&raw_spec(1, p), &L, Error::InvalidKdfParams);
        }
        let below = KdfParams {
            m_cost_kib: 256 * MIB - 1,
            t_cost: 3,
            p_cost: 1,
        };
        rejected_before_argon2(&raw_spec(1, below), &L, Error::InvalidKdfParams);
        rejected_before_argon2(
            &raw_spec(2, KdfParams::CREATION_DEFAULT),
            &L,
            Error::UnsupportedFormat,
        );
        rejected_before_argon2(
            &raw_spec(0, KdfParams::CREATION_DEFAULT),
            &L,
            Error::UnsupportedFormat,
        );
    }

    #[test]
    fn boundary_values() {
        // Exactly at the floor: accepted.
        assert!(KdfParams::COMPAT_MIN.check_compat().is_ok());
        // Exactly at each ceiling: accepted (validation only; not derived, to keep tests fast).
        for p in [params(1024, 3, 1), params(256, 12, 1), params(256, 3, 4)] {
            assert!(p.check_compat().is_ok() && L.check(&p).is_ok(), "{p:?}");
        }
        assert_eq!(params(1024, 3, 1).work(), L.max_work());
        // One step over each ceiling: refused.
        let over_m = KdfParams {
            m_cost_kib: 1024 * MIB + 1,
            t_cost: 3,
            p_cost: 1,
        };
        assert_eq!(L.check(&over_m), Err(Error::KdfResourceLimit));
        assert_eq!(L.check(&params(256, 13, 1)), Err(Error::KdfResourceLimit));
        assert_eq!(L.check(&params(256, 3, 5)), Err(Error::KdfResourceLimit));
        // Work just over the cap with both dimensions in range.
        let over_w = KdfParams {
            m_cost_kib: 1024 * MIB,
            t_cost: 3,
            p_cost: 1,
        };
        let tight = KdfLimits::new(1024 * MIB, 12, 4, over_w.work() - 1).expect("limits");
        assert_eq!(tight.check(&over_w), Err(Error::KdfResourceLimit));
        // Work never overflows.
        let max = KdfParams {
            m_cost_kib: u32::MAX,
            t_cost: u32::MAX,
            p_cost: 1,
        };
        assert_eq!(max.work(), u64::from(u32::MAX) * u64::from(u32::MAX));
        // The creation default derives successfully at the default ceiling.
        let p = Passphrase::new("boundary").expect("p");
        assert!(derive_passphrase_keys(&p, &spec(3), &L).is_ok());
    }

    #[test]
    fn configured_limits_are_validated() {
        // Must admit the creation default.
        assert_eq!(
            KdfLimits::new(128 * MIB, 12, 4, u64::MAX >> 40).err(),
            Some(Error::InvalidKdfParams)
        );
        assert_eq!(
            KdfLimits::new(1024 * MIB, 2, 4, KdfLimits::MAX_WORK).err(),
            Some(Error::InvalidKdfParams)
        );
        assert_eq!(
            KdfLimits::new(1024 * MIB, 12, 4, 1000).err(),
            Some(Error::InvalidKdfParams)
        );
        // Must not exceed the absolute bounds.
        assert_eq!(
            KdfLimits::new(u32::MAX, 12, 4, KdfLimits::MAX_WORK).err(),
            Some(Error::InvalidKdfParams)
        );
        assert_eq!(
            KdfLimits::new(1024 * MIB, 65, 4, KdfLimits::MAX_WORK).err(),
            Some(Error::InvalidKdfParams)
        );
        assert_eq!(
            KdfLimits::new(1024 * MIB, 12, 17, KdfLimits::MAX_WORK).err(),
            Some(Error::InvalidKdfParams)
        );
        assert_eq!(
            KdfLimits::new(1024 * MIB, 12, 4, u64::MAX).err(),
            Some(Error::InvalidKdfParams)
        );
        let a = KdfLimits::ABSOLUTE;
        assert!(
            KdfLimits::new(
                a.max_m_cost_kib(),
                a.max_t_cost(),
                a.max_p_cost(),
                a.max_work()
            )
            .is_ok()
        );
        assert_eq!(
            KdfLimits::new(
                L.max_m_cost_kib(),
                L.max_t_cost(),
                L.max_p_cost(),
                L.max_work()
            ),
            Ok(L)
        );
    }

    /// U20: the work factor (KiB·passes) is capped at 4 × the creation default for every
    /// ceiling, default or configured.
    #[test]
    fn work_factor_cap_binds_every_ceiling() {
        let w = KdfParams::CREATION_DEFAULT.work();
        assert_eq!(w, 786_432);
        assert_eq!(KdfLimits::MAX_WORK, 3_145_728);
        assert_eq!(L.max_work(), KdfLimits::MAX_WORK);
        assert_eq!(KdfLimits::ABSOLUTE.max_work(), KdfLimits::MAX_WORK);
        // A configured ceiling at exactly 4×: accepted, in the default and the widest shape.
        assert!(KdfLimits::new(1024 * MIB, 12, 4, 4 * w).is_ok());
        assert!(KdfLimits::new(4096 * MIB, 64, 16, 4 * w).is_ok());
        // One KiB·pass above 4×: refused, whatever the other bounds.
        for (m, t, p) in [(1024 * MIB, 12, 4), (4096 * MIB, 64, 16), (256 * MIB, 3, 1)] {
            assert_eq!(
                KdfLimits::new(m, t, p, 4 * w + 1).err(),
                Some(Error::InvalidKdfParams)
            );
        }
        // The default ceiling refuses m = 1 GiB, t = 4: each within its own bound, but
        // work = 16/3 × default.
        let over = params(1024, 4, 1);
        assert!(over.m_cost_kib <= L.max_m_cost_kib() && over.t_cost <= L.max_t_cost());
        rejected_before_argon2(&raw_spec(1, over), &L, Error::KdfResourceLimit);
        // The widest configurable ceiling still caps work at 4×.
        let wide = KdfLimits::ABSOLUTE;
        for p in [
            params(1024, 4, 1),
            params(4096, 3, 1),
            params(256, 13, 1),
            params(256, 64, 1),
        ] {
            rejected_before_argon2(&raw_spec(1, p), &wide, Error::KdfResourceLimit);
        }
        // Exactly 4× in several shapes: accepted by both.
        for p in [
            params(1024, 3, 1),
            params(768, 4, 1),
            params(512, 6, 1),
            params(256, 12, 1),
        ] {
            assert_eq!(p.work(), 4 * w);
            assert!(L.check(&p).is_ok() && wide.check(&p).is_ok(), "{p:?}");
        }
        // One KiB more memory at t = 6: work 4w + 6, refused.
        let just_over = KdfParams {
            m_cost_kib: 512 * MIB + 1,
            t_cost: 6,
            p_cost: 1,
        };
        assert_eq!(L.check(&just_over), Err(Error::KdfResourceLimit));
        // Existing valid configurations stay valid.
        assert!(KdfLimits::new(256 * MIB, 3, 1, w).is_ok());
        assert!(KdfLimits::new(512 * MIB, 6, 2, 2 * w).is_ok());
    }

    #[test]
    fn work_factor_is_overflow_safe() {
        let max = KdfParams {
            m_cost_kib: u32::MAX,
            t_cost: u32::MAX,
            p_cost: 1,
        };
        assert_eq!(max.work(), u64::from(u32::MAX) * u64::from(u32::MAX));
        assert!(max.work() < u64::MAX);
        assert_eq!(
            KdfLimits::ABSOLUTE.check(&max),
            Err(Error::KdfResourceLimit)
        );
        rejected_before_argon2(
            &raw_spec(1, max),
            &KdfLimits::ABSOLUTE,
            Error::KdfResourceLimit,
        );
    }

    fn wiped_blocks() -> usize {
        WIPED_BLOCKS.with(core::cell::Cell::get)
    }
    fn small_argon2(m: u32, t: u32, p: u32) -> Argon2<'static> {
        let params = ParamsBuilder::new()
            .m_cost(m)
            .t_cost(t)
            .p_cost(p)
            .output_len(32)
            .build()
            .expect("params");
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
    }

    /// U24: the whole working-memory allocation is filled by Argon2, then `wipe` (exactly
    /// what `Drop` runs) leaves every word of every block zero.
    #[test]
    fn working_memory_is_wiped_entirely() {
        let a = small_argon2(64, 1, 1);
        let n = a.params().block_count();
        let mut mem = WorkingMemory::allocate(n).expect("alloc");
        let mut out = [0u8; 32];
        a.hash_password_into_with_memory(b"pw", &[7; 16], &mut out, mem.0.as_mut_slice())
            .expect("hash");
        assert_eq!(mem.0.len(), n);
        assert!(mem.0.iter().all(|b| b.as_ref().iter().any(|&x| x != 0)));
        mem.wipe();
        assert_eq!(mem.0.len(), n);
        assert!(mem.0.iter().all(|b| b.as_ref().iter().all(|&x| x == 0)));
    }

    /// U24: the wipe runs on success, on an error after allocation, on an unwinding panic,
    /// and on the production derivation path.
    #[test]
    fn working_memory_is_wiped_on_every_exit() {
        let a = small_argon2(64, 1, 1);
        let n = a.params().block_count();
        let mut out = [0u8; 32];
        let before = wiped_blocks();
        hash_wiped(&a, b"pw", &[7; 16], &mut out).expect("hash");
        assert_eq!(wiped_blocks() - before, n, "success");
        // A 4-byte salt is refused by argon2 inside the call, after the allocation.
        let before = wiped_blocks();
        assert_eq!(
            hash_wiped(&a, b"pw", &[7; 4], &mut out),
            Err(Error::KdfFailure)
        );
        assert_eq!(wiped_blocks() - before, n, "error");
        let before = wiped_blocks();
        let r = std::panic::catch_unwind(|| {
            let _mem = WorkingMemory::allocate(n).expect("alloc");
            panic!("simulated panic while the working memory is held");
        });
        assert!(r.is_err());
        assert_eq!(wiped_blocks() - before, n, "unwind");
        // Production path at the creation default: all 262,144 blocks (256 MiB) wiped.
        let before = wiped_blocks();
        let p = Passphrase::new("wipe").expect("p");
        derive_passphrase_keys(&p, &spec(9), &L).expect("derive");
        assert_eq!(wiped_blocks() - before, 256 * 1024, "derive");
    }

    /// U24 changes who owns the memory, not the algorithm: outputs are byte-identical to
    /// `argon2`'s own allocation (the KATs check the same at production parameters).
    #[test]
    fn wiped_path_matches_library_allocation() {
        for (m, t, p) in [(64, 1, 1), (256, 3, 4), (1024, 2, 2)] {
            let a = small_argon2(m, t, p);
            let (mut lib, mut ours) = ([0u8; 32], [0u8; 32]);
            a.hash_password_into(b"pw", &[7; 16], &mut lib)
                .expect("lib");
            hash_wiped(&a, b"pw", &[7; 16], &mut ours).expect("ours");
            assert_eq!(lib, ours, "m={m} t={t} p={p}");
        }
    }

    #[test]
    fn descriptor_roundtrip_and_canonical_form() {
        let s = KdfSpec::new(KdfParams::CREATION_DEFAULT, KdfSalt([0xAB; 16])).expect("spec");
        let j = s.to_json().expect("json");
        assert_eq!(
            j,
            r#"{"v":1,"alg":"argon2id","m":262144,"t":3,"p":1,"salt_b64":"q6urq6urq6urq6urq6urqw=="}"#
        );
        assert_eq!(KdfSpec::from_json(&j), Ok(s));
        // Whitespace and key order do not matter.
        let spaced = r#"{ "salt_b64": "q6urq6urq6urq6urq6urqw==", "p": 1, "t": 3, "m": 262144, "alg": "argon2id", "v": 1 }"#;
        assert_eq!(KdfSpec::from_json(spaced), Ok(s));
    }

    #[test]
    fn malformed_descriptors_rejected() {
        let salt = "q6urq6urq6urq6urq6urqw==";
        let ok = |m: &str, t: &str, p: &str| {
            format!(r#"{{"v":1,"alg":"argon2id","m":{m},"t":{t},"p":{p},"salt_b64":"{salt}"}}"#)
        };
        let invalid = [
            String::new(),
            "null".into(),
            "[]".into(),
            "{}".into(),
            "not json".into(),
            ok("262144", "3", "1").replace(r#","p":1"#, ""), // missing field
            ok("262144", "3", "1").replace('}', r#","extra":0}"#), // unknown field
            ok("262144", "3", "1").replace(r#""v":1,"#, r#""v":1,"v":1,"#), // duplicate
            ok("-1", "3", "1"),
            ok("262144.0", "3", "1"),
            ok("\"262144\"", "3", "1"),
            ok("4294967296", "3", "1"), // > u32
            ok("1e6", "3", "1"),
            ok("262144", "3", "null"),
            ok("262144", "3", "1").replace(salt, "q6urq6urq6urq6urq6urqw"), // unpadded
            ok("262144", "3", "1").replace(salt, "q6urq6urq6urq6urq6urqx=="), // non-canonical bits
            ok("262144", "3", "1").replace(salt, "q6urq6urq6urq6urq6ur"),   // 15 bytes
            ok("262144", "3", "1").replace(salt, "q6urq6urq6urq6urq6urq6ur"), // 18 bytes
            ok("262144", "3", "1").replace(salt, "!!!!!!!!!!!!!!!!!!!!!!=="),
            ok("262144", "2", "1"), // below floor
            ok("262144", "3", "0"), // invalid p
            ok("262144", "3", "5"), // p above policy
            format!(
                "{}{}",
                ok("262144", "3", "1"),
                " ".repeat(MAX_KDF_SPEC_JSON_BYTES)
            ), // oversized
        ];
        for j in &invalid {
            assert_eq!(
                KdfSpec::from_json(j).err(),
                Some(Error::InvalidKdfParams),
                "{j}"
            );
        }
        let unsupported = [
            ok("262144", "3", "1").replace(r#""v":1"#, r#""v":2"#),
            ok("262144", "3", "1").replace(r#""v":1"#, r#""v":0"#),
            ok("262144", "3", "1").replace("argon2id", "argon2i"),
            ok("262144", "3", "1").replace("argon2id", "ARGON2ID"),
        ];
        for j in &unsupported {
            assert_eq!(
                KdfSpec::from_json(j).err(),
                Some(Error::UnsupportedFormat),
                "{j}"
            );
        }
        // Huge but well-formed memory parses (compat has no maximum) and is then refused
        // by the ceiling before Argon2id runs.
        let s = KdfSpec::from_json(&ok("4294967295", "3", "1")).expect("parses");
        rejected_before_argon2(&s, &L, Error::KdfResourceLimit);
    }

    #[test]
    fn bench_respects_ceiling() {
        assert_eq!(
            bench_argon2id(&params(2048, 3, 1), &L),
            Err(Error::KdfResourceLimit)
        );
        assert_eq!(
            bench_argon2id(&params(256, 3, 0), &L),
            Err(Error::InvalidKdfParams)
        );
    }

    #[test]
    fn recovery_derivation_is_domain_separated() {
        let rk = RecoveryKey::from_bytes([0x11; 32]);
        let r = derive_recovery_keys(&rk).expect("rk");
        assert_ne!(r.kek.expose(), &r.rak.seed_bytes());
        assert_ne!(r.kek.expose(), rk.expose());
    }
}
