//! Ed25519 signing primitives (DESIGN.md §6.1, §7). Primitives only: challenge-response
//! protocols, enrollment and revocation are Phase 2 work.
//!
//! - `DeviceSigningKey`: random per-device key.
//! - `AccountAuthKey`: deterministic, seed = HKDF(MS, "sv1/aak-ed25519").
//! - `RecoveryAuthKey`: deterministic, seed = HKDF(RK, "sv1/rak-ed25519").
//!
//! Verification uses `verify_strict` (rejects non-canonical signatures and small-order
//! keys/`R` values), and public-key parsing rejects weak (small-order) points.

use crate::error::{Error, Result};
use crate::rng;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

/// Ed25519 public key length.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Ed25519 signature length.
pub const SIGNATURE_LEN: usize = 64;

/// A validated Ed25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    /// Parse a 32-byte public key.
    ///
    /// # Errors
    /// [`Error::InvalidPublicKey`] for a wrong length, a non-decompressible point, or a
    /// small-order (weak) point.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| Error::InvalidPublicKey)?;
        let vk = VerifyingKey::from_bytes(&arr).map_err(|_| Error::InvalidPublicKey)?;
        if vk.is_weak() {
            return Err(Error::InvalidPublicKey);
        }
        Ok(Self(vk))
    }

    /// Serialize to 32 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.to_bytes()
    }

    /// Verify a signature over `msg` (strict verification).
    ///
    /// # Errors
    /// [`Error::InvalidSignature`] if the signature does not verify.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<()> {
        self.0
            .verify_strict(msg, &sig.0)
            .map_err(|_| Error::InvalidSignature)
    }
}

/// An Ed25519 signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature(ed25519_dalek::Signature);

impl Signature {
    /// Parse a 64-byte signature. (Scalar canonicity is checked during verification.)
    ///
    /// # Errors
    /// [`Error::InvalidSignature`] for a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; SIGNATURE_LEN] = bytes.try_into().map_err(|_| Error::InvalidSignature)?;
        Ok(Self(ed25519_dalek::Signature::from_bytes(&arr)))
    }

    /// Serialize to 64 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        self.0.to_bytes()
    }
}

macro_rules! signing_key_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        pub struct $name(SigningKey); // ed25519-dalek's SigningKey zeroizes on drop

        impl $name {
            /// Construct from a 32-byte seed (crate-internal).
            pub(crate) fn from_seed(seed: &Zeroizing<[u8; 32]>) -> Self {
                Self(SigningKey::from_bytes(seed))
            }

            /// The corresponding public key.
            #[must_use]
            pub fn public_key(&self) -> PublicKey {
                PublicKey(self.0.verifying_key())
            }

            /// Sign a message.
            ///
            /// # Errors
            /// [`Error::InvalidSignature`] if signing fails (not expected for Ed25519).
            pub fn sign(&self, msg: &[u8]) -> Result<Signature> {
                self.0.try_sign(msg).map(Signature).map_err(|_| Error::InvalidSignature)
            }

            /// Seed bytes in a zeroizing buffer (crate-internal: sealing the device key).
            #[allow(dead_code)]
            pub(crate) fn seed_zeroizing(&self) -> Zeroizing<[u8; 32]> {
                Zeroizing::new(self.0.to_bytes())
            }

            #[cfg(test)]
            #[allow(dead_code)]
            pub(crate) fn seed_bytes(&self) -> [u8; 32] {
                self.0.to_bytes()
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!(stringify!($name), "([REDACTED], public={})"),
                    hex::encode(self.0.verifying_key().to_bytes()))
            }
        }
    };
}

signing_key_type!(
    /// Random per-device signing key. Stored on disk only as an LSK-sealed `devkey` envelope.
    DeviceSigningKey
);
signing_key_type!(
    /// Account authentication key, derived from the passphrase.
    AccountAuthKey
);
signing_key_type!(
    /// Recovery authentication key, derived from the recovery key.
    RecoveryAuthKey
);

impl DeviceSigningKey {
    /// Generate a new random device key.
    ///
    /// # Errors
    /// [`Error::RandomFailure`] if the OS random number generator fails.
    pub fn generate() -> Result<Self> {
        let seed = rng::random_32()?;
        Ok(Self::from_seed(&seed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8032 §7.1, TEST 1 (empty message).
    const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const PUB: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const SIG: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    fn rfc_key() -> DeviceSigningKey {
        let mut s = Zeroizing::new([0u8; 32]);
        s.copy_from_slice(&hex::decode(SEED).expect("hex"));
        DeviceSigningKey::from_seed(&s)
    }

    #[test]
    fn rfc8032_test1() {
        let k = rfc_key();
        assert_eq!(hex::encode(k.public_key().to_bytes()), PUB);
        let sig = k.sign(b"").expect("sign");
        assert_eq!(hex::encode(sig.to_bytes()), SIG);
        let pk = PublicKey::from_bytes(&hex::decode(PUB).expect("hex")).expect("pk");
        pk.verify(
            b"",
            &Signature::from_bytes(&hex::decode(SIG).expect("hex")).expect("sig"),
        )
        .expect("verify");
    }

    #[test]
    fn sign_verify_roundtrip_and_rejections() {
        let k = DeviceSigningKey::generate().expect("gen");
        let pk = k.public_key();
        let sig = k.sign(b"challenge").expect("sign");
        pk.verify(b"challenge", &sig).expect("ok");
        assert_eq!(pk.verify(b"challengf", &sig), Err(Error::InvalidSignature));
        let mut bad = sig.to_bytes();
        bad[10] ^= 1;
        let bad = Signature::from_bytes(&bad).expect("len ok");
        assert_eq!(pk.verify(b"challenge", &bad), Err(Error::InvalidSignature));
        let other = DeviceSigningKey::generate().expect("gen").public_key();
        assert_eq!(
            other.verify(b"challenge", &sig),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn serialization_roundtrip() {
        let k = DeviceSigningKey::generate().expect("gen");
        let pk = PublicKey::from_bytes(&k.public_key().to_bytes()).expect("pk");
        assert_eq!(pk, k.public_key());
        let sig = k.sign(b"m").expect("sign");
        assert_eq!(Signature::from_bytes(&sig.to_bytes()).expect("sig"), sig);
    }

    #[test]
    fn malformed_inputs_rejected() {
        assert_eq!(
            PublicKey::from_bytes(&[0u8; 31]),
            Err(Error::InvalidPublicKey)
        );
        assert_eq!(
            PublicKey::from_bytes(&[0u8; 33]),
            Err(Error::InvalidPublicKey)
        );
        // Identity point (small order) -> weak.
        let mut ident = [0u8; 32];
        ident[0] = 1;
        assert_eq!(PublicKey::from_bytes(&ident), Err(Error::InvalidPublicKey));
        // y = 2 is not on the curve (no valid x) -> decompression fails.
        let mut not_on_curve = [0u8; 32];
        not_on_curve[0] = 2;
        assert_eq!(
            PublicKey::from_bytes(&not_on_curve),
            Err(Error::InvalidPublicKey)
        );
        assert_eq!(
            Signature::from_bytes(&[0u8; 63]).err(),
            Some(Error::InvalidSignature)
        );
        // Non-canonical S (S >= L): all 0xFF in S half.
        let k = rfc_key();
        let mut s = k.sign(b"").expect("sign").to_bytes();
        s[32..].fill(0xFF);
        let s = Signature::from_bytes(&s).expect("len");
        assert_eq!(k.public_key().verify(b"", &s), Err(Error::InvalidSignature));
    }

    #[test]
    fn debug_does_not_print_seed() {
        let k = rfc_key();
        let d = format!("{k:?}");
        assert!(!d.contains(SEED));
        assert!(d.contains("REDACTED"));
    }
}
