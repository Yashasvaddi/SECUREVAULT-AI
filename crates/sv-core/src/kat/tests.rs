//! Fixture generation (ignored by default) and cross-implementation verification.

use super::*;
use crate::context::{AccountId, DeviceId, DocId};
use std::path::PathBuf;
use uuid::Uuid;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/sve1")
}

fn seq32(start: u8) -> [u8; 32] {
    core::array::from_fn(|i| start.wrapping_add(u8::try_from(i).unwrap_or(0)))
}

const INLINE_MAX: usize = 4096;

fn env_case(name: &str, ctx: &Context, key: [u8; 32], nonce: &[u8], pt: Plain) -> EnvelopeCase {
    let bytes = match &pt {
        Plain::Hex(b) => b.clone(),
        Plain::Pattern(n) => pattern(*n),
    };
    let sealed = match ctx.kind().required_alg() {
        crate::context::Alg::Single => {
            envelope::seal_single_with_nonce(&key, ctx, &nonce.try_into().expect("12"), &bytes)
                .expect("seal")
        }
        crate::context::Alg::Stream => {
            let mut out = Vec::new();
            envelope::seal_stream_with_prefix(
                &key,
                ctx,
                &nonce.try_into().expect("7"),
                bytes.as_slice(),
                &mut out,
                u64::MAX,
            )
            .expect("seal");
            out
        }
    };
    EnvelopeCase {
        name: name.into(),
        kind: ctx.kind() as u8,
        alg: ctx.kind().required_alg() as u8,
        key: hex::encode(key),
        nonce: hex::encode(nonce),
        context: ctx.as_str().into(),
        plaintext_hex: match &pt {
            Plain::Hex(b) => Some(hex::encode(b)),
            Plain::Pattern(_) => None,
        },
        plaintext_pattern_len: match pt {
            Plain::Hex(_) => None,
            Plain::Pattern(n) => Some(n),
        },
        envelope_len: sealed.len(),
        envelope_sha256: hex::encode(Sha256::digest(&sealed)),
        envelope_hex: (sealed.len() <= INLINE_MAX).then(|| hex::encode(&sealed)),
    }
}

enum Plain {
    Hex(Vec<u8>),
    Pattern(usize),
}

fn kdf_case(name: &str, pass: &str, salt: [u8; 16], p: KdfParams) -> KdfCase {
    let spec = KdfSpec::new(p, KdfSalt(salt)).expect("spec");
    let keys = kdf::derive_passphrase_keys(
        &Passphrase::new(pass).expect("p"),
        &spec,
        &KdfLimits::DEFAULT,
    )
    .expect("kdf");
    KdfCase {
        name: name.into(),
        passphrase_utf8_hex: hex::encode(pass.as_bytes()),
        salt: hex::encode(salt),
        m_cost_kib: p.m_cost_kib,
        t_cost: p.t_cost,
        p_cost: p.p_cost,
        kek: hex::encode(keys.kek.expose()),
        aak_public: hex::encode(keys.aak.public_key().to_bytes()),
        descriptor: Some(spec.to_json().expect("json")),
    }
}

/// Regenerate `fixtures/sve1/kat-rust.json`. Run explicitly:
/// `cargo test -p sv-core -- --ignored generate_rust_fixtures`
#[test]
#[ignore = "writes fixture files; run explicitly"]
fn generate_rust_fixtures() {
    let acct = AccountId(Uuid::parse_str("0f8fad5b-d9cb-469f-a165-70867728950e").expect("u"));
    let doc = DocId(Uuid::parse_str("7c9e6679-7425-40de-944b-e07fc1f90ae7").expect("u"));
    let dev = DeviceId(Uuid::parse_str("16fd2706-8baf-433b-82eb-8c7fada847da").expect("u"));
    let n12: [u8; 12] = core::array::from_fn(|i| u8::try_from(0xA0 + i).unwrap_or(0));
    let p7 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6];
    let seg = envelope::SEGMENT_SIZE;

    let envelope_cases = vec![
        env_case(
            "amk-wrap",
            &Context::amk(&acct, 1).expect("c"),
            seq32(0x00),
            &n12,
            Plain::Hex(seq32(0x40).to_vec()),
        ),
        env_case(
            "amk-rk-wrap",
            &Context::amk_recovery(&acct, 1).expect("c"),
            seq32(0x10),
            &n12,
            Plain::Hex(seq32(0x40).to_vec()),
        ),
        env_case(
            "wrap-doc",
            &Context::wrap_doc(&acct, &doc, 3, 2).expect("c"),
            seq32(0x20),
            &n12,
            Plain::Hex(seq32(0x60).to_vec()),
        ),
        env_case(
            "wrap-emb",
            &Context::wrap_emb(&acct, &doc, 3, 2).expect("c"),
            seq32(0x20),
            &n12,
            Plain::Hex(seq32(0x80).to_vec()),
        ),
        env_case(
            "lsk-wrap",
            &Context::lsk(&acct, &dev, 1).expect("c"),
            seq32(0x20),
            &n12,
            Plain::Hex(seq32(0x90).to_vec()),
        ),
        env_case(
            "devkey",
            &Context::devkey(&acct, &dev),
            seq32(0x30),
            &n12,
            Plain::Hex(seq32(0xA0).to_vec()),
        ),
        env_case(
            "meta-empty",
            &Context::meta(&acct, &doc, 1, 1).expect("c"),
            seq32(0x50),
            &n12,
            Plain::Hex(Vec::new()),
        ),
        env_case(
            "meta-json",
            &Context::meta(&acct, &doc, 1, 1).expect("c"),
            seq32(0x50),
            &n12,
            Plain::Hex(
                br#"{"title":"Quarterly report","mime":"application/pdf","size":12345}"#.to_vec(),
            ),
        ),
        env_case(
            "doc-empty",
            &Context::doc(&acct, &doc, 1).expect("c"),
            seq32(0x70),
            &p7,
            Plain::Hex(Vec::new()),
        ),
        env_case(
            "doc-1-byte",
            &Context::doc(&acct, &doc, 1).expect("c"),
            seq32(0x70),
            &p7,
            Plain::Hex(vec![0x42]),
        ),
        env_case(
            "doc-short-text",
            &Context::doc(&acct, &doc, 2).expect("c"),
            seq32(0x70),
            &p7,
            Plain::Hex(b"SecureVault AI known-answer test vector\n".to_vec()),
        ),
        env_case(
            "doc-1MiB-minus-1",
            &Context::doc(&acct, &doc, 1).expect("c"),
            seq32(0x70),
            &p7,
            Plain::Pattern(seg - 1),
        ),
        env_case(
            "doc-1MiB-exact",
            &Context::doc(&acct, &doc, 1).expect("c"),
            seq32(0x70),
            &p7,
            Plain::Pattern(seg),
        ),
        env_case(
            "doc-1MiB-plus-1",
            &Context::doc(&acct, &doc, 1).expect("c"),
            seq32(0x70),
            &p7,
            Plain::Pattern(seg + 1),
        ),
        env_case(
            "emb-2MiB-plus-17",
            &Context::emb(&acct, &doc, 1).expect("c"),
            seq32(0x80),
            &p7,
            Plain::Pattern(2 * seg + 17),
        ),
        env_case(
            "local-cache",
            &Context::local(&acct, &dev, "text-cache", "doc-1").expect("c"),
            seq32(0x90),
            &p7,
            Plain::Pattern(3000),
        ),
    ];

    let default = KdfParams::CREATION_DEFAULT;
    let kdf_cases = vec![
        kdf_case("ascii", "correct horse battery staple", [0x01; 16], default),
        kdf_case(
            "nfc-precomposed",
            "caf\u{e9} \u{2603} \u{1F511}",
            [0x02; 16],
            default,
        ),
        kdf_case(
            "nfc-decomposed",
            "cafe\u{301} \u{2603} \u{1F511}",
            [0x02; 16],
            default,
        ),
        kdf_case(
            "p2",
            "parallel lanes",
            [0x03; 16],
            KdfParams {
                m_cost_kib: 256 * 1024,
                t_cost: 3,
                p_cost: 2,
            },
        ),
        kdf_case(
            "raised-params",
            "stronger than the creation default",
            [0x04; 16],
            KdfParams {
                m_cost_kib: 320 * 1024,
                t_cost: 4,
                p_cost: 1,
            },
        ),
    ];

    let rk_bytes = seq32(0xC0);
    let r = kdf::derive_recovery_keys(&RecoveryKey::from_bytes(rk_bytes)).expect("rk");
    let recovery_cases = vec![RecoveryCase {
        rk: hex::encode(rk_bytes),
        rkek: hex::encode(r.kek.expose()),
        rak_public: hex::encode(r.rak.public_key().to_bytes()),
    }];

    let amk_bytes = seq32(0xD0);
    let mk = AccountMasterKey::from_bytes(amk_bytes)
        .meta_key()
        .expect("mk");
    let meta_key_cases = vec![MetaKeyCase {
        amk: hex::encode(amk_bytes),
        meta_key: hex::encode(mk.expose()),
    }];

    let seed = Zeroizing::new(seq32(0xE0));
    let k = DeviceSigningKey::from_seed(&seed);
    let msg = b"sv1 signature known-answer";
    let signature_cases = vec![SignatureCase {
        seed: hex::encode(*seed),
        public: hex::encode(k.public_key().to_bytes()),
        msg: hex::encode(msg),
        sig: hex::encode(k.sign(msg).expect("sig").to_bytes()),
    }];

    let f = Fixture {
        schema: SCHEMA.into(),
        generator: format!(
            "sv-core {} (Rust; aes-gcm 0.11.1, aead-stream 0.6.0, argon2 0.6.0, hkdf 0.13.0, sha2 0.11.3, ed25519-dalek 3.0.0)",
            env!("CARGO_PKG_VERSION")
        ),
        note: "Test keys only. Large plaintexts use the pattern byte[i] = i mod 251. \
               Independently verified by tools/refcheck/refcheck.py (pyca/cryptography + argon2-cffi)."
            .into(),
        envelope_cases,
        kdf_cases,
        recovery_cases,
        meta_key_cases,
        signature_cases,
    };
    let json = serde_json::to_string_pretty(&f).expect("json") + "\n";
    std::fs::write(fixture_dir().join("kat-rust.json"), json).expect("write");
}

#[test]
fn rust_fixtures_verify() {
    let json = std::fs::read_to_string(fixture_dir().join("kat-rust.json")).expect("read");
    let f = parse(&json).expect("parse");
    assert!(
        f.envelope_cases.len() >= 10,
        "fixture looks empty; regenerate it"
    );
    let n = verify_inline(&f).expect("verify");
    assert!(n >= 20);
}

/// Cross-implementation check: envelopes produced by the Python reference
/// (`tools/refcheck/refcheck.py generate`) must open in Rust (inline cases), and Rust
/// must reproduce every envelope byte-for-byte (length + SHA-256) from the same key,
/// nonce and context.
#[test]
fn python_fixtures_verify() {
    let dir = fixture_dir();
    let json =
        std::fs::read_to_string(dir.join("kat-python.json")).expect("kat-python.json missing");
    let f = parse(&json).expect("parse");
    assert!(f.generator.contains("python"), "unexpected generator");
    assert!(!f.envelope_cases.is_empty());
    for c in &f.envelope_cases {
        verify_envelope_case(c, None).unwrap_or_else(|e| panic!("case {}: {e}", c.name));
    }
    for c in &f.kdf_cases {
        verify_kdf_case(c).unwrap_or_else(|e| panic!("kdf {}: {e}", c.name));
    }
    for c in &f.recovery_cases {
        verify_recovery_case(c).expect("recovery");
    }
    for c in &f.meta_key_cases {
        verify_meta_key_case(c).expect("meta");
    }
    for c in &f.signature_cases {
        verify_signature_case(c).expect("sig");
    }
}

#[test]
fn tampered_fixture_is_rejected() {
    let json = std::fs::read_to_string(fixture_dir().join("kat-rust.json")).expect("read");
    let mut f = parse(&json).expect("parse");
    let c = f
        .envelope_cases
        .iter_mut()
        .find(|c| c.envelope_hex.is_some())
        .expect("inline case");
    let mut bytes = hex::decode(c.envelope_hex.as_ref().expect("hex")).expect("hex");
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    c.envelope_hex = Some(hex::encode(&bytes));
    assert!(verify_envelope_case(c, None).is_err());
}

/// Phase 1 review: KDF vectors below the compatibility floor (the original Phase 1
/// fixtures used 19 MiB / t=2) must now be refused before Argon2id runs.
#[test]
fn below_floor_kdf_cases_are_refused() {
    let c = KdfCase {
        name: "old-floor".into(),
        passphrase_utf8_hex: hex::encode("x"),
        salt: hex::encode([1u8; 16]),
        m_cost_kib: 19 * 1024,
        t_cost: 2,
        p_cost: 1,
        kek: String::new(),
        aak_public: String::new(),
        descriptor: None,
    };
    assert_eq!(verify_kdf_case(&c), Err(Error::InvalidKdfParams));
}
