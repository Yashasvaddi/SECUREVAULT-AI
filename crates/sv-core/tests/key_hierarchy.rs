//! End-to-end key hierarchy through the public API only (DESIGN.md §6.1).
#![allow(clippy::expect_used, clippy::unwrap_used)]

use sv_core::{
    AccountId, AccountMasterKey, Context, DeviceId, DeviceSigningKey, DocId, DocKey, EmbKey, Error,
    KdfLimits, KdfParams, KdfSalt, KdfSpec, LocalStorageKey, Passphrase, PublicKey, RecoveryKey,
    Signature, WrappedKey, derive_passphrase_keys, derive_recovery_keys,
};
use uuid::Uuid;

const L: KdfLimits = KdfLimits::DEFAULT;

/// A production (creation-default) KDF spec with a fixed salt.
fn spec(salt: u8) -> KdfSpec {
    KdfSpec::new(KdfParams::CREATION_DEFAULT, KdfSalt([salt; 16])).unwrap()
}

fn ids() -> (AccountId, DocId, DeviceId) {
    (
        AccountId(Uuid::from_u128(1)),
        DocId(Uuid::from_u128(2)),
        DeviceId(Uuid::from_u128(3)),
    )
}

#[test]
fn full_hierarchy_roundtrip() {
    let (acct, doc, dev) = ids();
    let kdf = KdfSpec::for_new_vault().unwrap();
    // The descriptor is stored next to the wrapped AMK (key bundle) as JSON.
    let stored_kdf = kdf.to_json().unwrap();
    let pass = Passphrase::new("a long and memorable passphrase").unwrap();

    // Account creation.
    let pk = derive_passphrase_keys(&pass, &kdf, &L).unwrap();
    let amk = AccountMasterKey::generate().unwrap();
    let amk_ctx = Context::amk(&acct, 1).unwrap();
    let wrapped_amk = pk.kek.wrap_amk(&amk_ctx, &amk).unwrap();
    assert_eq!(wrapped_amk.as_bytes().len(), 68);

    let rk = RecoveryKey::generate().unwrap();
    let rkeys = derive_recovery_keys(&rk).unwrap();
    let rk_ctx = Context::amk_recovery(&acct, 1).unwrap();
    let wrapped_amk_rk = rkeys.kek.wrap_amk(&rk_ctx, &amk).unwrap();

    // Document upload.
    let dk = DocKey::generate().unwrap();
    let ek = EmbKey::generate().unwrap();
    let doc_ctx = Context::doc(&acct, &doc, 1).unwrap();
    let emb_ctx = Context::emb(&acct, &doc, 1).unwrap();
    let doc_env = dk.seal_bytes(&doc_ctx, b"quarterly report").unwrap();
    let emb_env = ek.seal_bytes(&emb_ctx, &[0u8; 1536]).unwrap();
    let wd_ctx = Context::wrap_doc(&acct, &doc, 1, 1).unwrap();
    let we_ctx = Context::wrap_emb(&acct, &doc, 1, 1).unwrap();
    let wdk = amk.wrap_doc_key(&wd_ctx, &dk).unwrap();
    let wek = amk.wrap_emb_key(&we_ctx, &ek).unwrap();
    let meta_ctx = Context::meta(&acct, &doc, 1, 1).unwrap();
    let meta_env = amk
        .meta_key()
        .unwrap()
        .seal_meta(&meta_ctx, br#"{"title":"Q3"}"#)
        .unwrap();
    drop((amk, dk, ek, pk));

    // Unlock on another device from the passphrase and the stored (untrusted) descriptor.
    let kdf2 = KdfSpec::from_json(&stored_kdf).unwrap();
    assert_eq!(kdf2, kdf);
    let pk2 = derive_passphrase_keys(
        &Passphrase::new("a long and memorable passphrase").unwrap(),
        &kdf2,
        &L,
    )
    .unwrap();
    let amk2 = pk2
        .kek
        .unwrap_amk(
            &amk_ctx,
            &WrappedKey::from_bytes(wrapped_amk.as_bytes()).unwrap(),
        )
        .unwrap();
    let dk2 = amk2.unwrap_doc_key(&wd_ctx, &wdk).unwrap();
    let ek2 = amk2.unwrap_emb_key(&we_ctx, &wek).unwrap();
    assert_eq!(
        dk2.open_bytes(&doc_ctx, &doc_env, 1 << 20)
            .unwrap()
            .as_slice(),
        b"quarterly report"
    );
    assert_eq!(
        ek2.open_bytes(&emb_ctx, &emb_env, 1 << 20).unwrap().len(),
        1536
    );
    assert_eq!(
        amk2.meta_key()
            .unwrap()
            .open_meta(&meta_ctx, &meta_env)
            .unwrap()
            .as_slice(),
        br#"{"title":"Q3"}"#
    );

    // Unlock via recovery key.
    let amk3 = derive_recovery_keys(&rk)
        .unwrap()
        .kek
        .unwrap_amk(&rk_ctx, &wrapped_amk_rk)
        .unwrap();
    assert!(amk3.unwrap_doc_key(&wd_ctx, &wdk).is_ok());

    // Local storage key and device key.
    let lsk = LocalStorageKey::generate().unwrap();
    let lsk_ctx = Context::lsk(&acct, &dev, 1).unwrap();
    let wlsk = amk2.wrap_lsk(&lsk_ctx, &lsk).unwrap();
    let lsk2 = amk2.unwrap_lsk(&lsk_ctx, &wlsk).unwrap();
    let local_ctx = Context::local(&acct, &dev, "text-cache", "doc-2").unwrap();
    let cached = lsk2.seal_bytes(&local_ctx, b"extracted text").unwrap();
    assert_eq!(
        lsk.open_bytes(&local_ctx, &cached, 1 << 20)
            .unwrap()
            .as_slice(),
        b"extracted text"
    );

    let dsk = DeviceSigningKey::generate().unwrap();
    let dk_ctx = Context::devkey(&acct, &dev);
    let sealed = lsk.seal_device_key(&dk_ctx, &dsk).unwrap();
    let dsk2 = lsk2.open_device_key(&dk_ctx, &sealed).unwrap();
    assert_eq!(dsk.public_key(), dsk2.public_key());
    let sig = dsk2.sign(b"msg").unwrap();
    PublicKey::from_bytes(&dsk.public_key().to_bytes())
        .unwrap()
        .verify(b"msg", &Signature::from_bytes(&sig.to_bytes()).unwrap())
        .unwrap();

    // Account auth key is reproducible from the passphrase.
    assert_eq!(
        pk2.aak.public_key(),
        derive_passphrase_keys(
            &Passphrase::new("a long and memorable passphrase").unwrap(),
            &kdf,
            &L
        )
        .unwrap()
        .aak
        .public_key()
    );
}

#[test]
fn wrong_passphrase_yields_no_key() {
    let (acct, ..) = ids();
    let good =
        derive_passphrase_keys(&Passphrase::new("right one").unwrap(), &spec(5), &L).unwrap();
    let bad = derive_passphrase_keys(&Passphrase::new("wrong one").unwrap(), &spec(5), &L).unwrap();
    let ctx = Context::amk(&acct, 1).unwrap();
    let w = good
        .kek
        .wrap_amk(&ctx, &AccountMasterKey::generate().unwrap())
        .unwrap();
    assert_eq!(
        bad.kek.unwrap_amk(&ctx, &w).err(),
        Some(Error::WrongPassphrase)
    );
    // Tampered bundle is indistinguishable from a wrong passphrase.
    let mut t = w.as_bytes().to_vec();
    t[40] ^= 1;
    let t = WrappedKey::from_bytes(&t).unwrap();
    assert_eq!(
        good.kek.unwrap_amk(&ctx, &t).err(),
        Some(Error::WrongPassphrase)
    );
    // Different salt -> different KEK -> fails.
    let other =
        derive_passphrase_keys(&Passphrase::new("right one").unwrap(), &spec(6), &L).unwrap();
    assert_eq!(
        other.kek.unwrap_amk(&ctx, &w).err(),
        Some(Error::WrongPassphrase)
    );
}

#[test]
fn wrapped_keys_are_bound_to_role_and_context() {
    let (acct, doc, dev) = ids();
    let amk = AccountMasterKey::generate().unwrap();
    let dk = DocKey::generate().unwrap();
    let wd = Context::wrap_doc(&acct, &doc, 1, 1).unwrap();
    let we = Context::wrap_emb(&acct, &doc, 1, 1).unwrap();
    let w = amk.wrap_doc_key(&wd, &dk).unwrap();
    // Wrong role: a wrapped DocKey cannot be unwrapped as an EmbKey.
    assert_eq!(amk.unwrap_emb_key(&we, &w).err(), Some(Error::KindMismatch));
    // Wrong context passed to the right function.
    assert_eq!(amk.unwrap_doc_key(&we, &w).err(), Some(Error::KindMismatch));
    // Different document version / bundle version.
    let wd_v2 = Context::wrap_doc(&acct, &doc, 2, 1).unwrap();
    let wd_bv2 = Context::wrap_doc(&acct, &doc, 1, 2).unwrap();
    assert_eq!(
        amk.unwrap_doc_key(&wd_v2, &w).err(),
        Some(Error::AuthenticationFailed)
    );
    assert_eq!(
        amk.unwrap_doc_key(&wd_bv2, &w).err(),
        Some(Error::AuthenticationFailed)
    );
    // Different AMK.
    let amk_b = AccountMasterKey::generate().unwrap();
    assert_eq!(
        amk_b.unwrap_doc_key(&wd, &w).err(),
        Some(Error::AuthenticationFailed)
    );
    // Wrong lengths.
    assert_eq!(
        WrappedKey::from_bytes(&[0u8; 67]).err(),
        Some(Error::MalformedEnvelope)
    );
    assert_eq!(
        WrappedKey::from_bytes(&[0u8; 69]).err(),
        Some(Error::MalformedEnvelope)
    );
    // Typed ops refuse a context of the wrong kind before doing any crypto.
    let lsk = LocalStorageKey::generate().unwrap();
    assert_eq!(
        lsk.seal_bytes(&Context::doc(&acct, &doc, 1).unwrap(), b"x")
            .err(),
        Some(Error::KindMismatch)
    );
    assert_eq!(
        dk.seal_bytes(&Context::local(&acct, &dev, "a", "b").unwrap(), b"x")
            .err(),
        Some(Error::KindMismatch)
    );
}

#[test]
fn doc_key_cannot_open_another_documents_blob() {
    let (acct, doc, _) = ids();
    let dk = DocKey::generate().unwrap();
    let ctx = Context::doc(&acct, &doc, 1).unwrap();
    let env = dk.seal_bytes(&ctx, b"secret").unwrap();
    let other = DocKey::generate().unwrap();
    assert_eq!(
        other.open_bytes(&ctx, &env, 1024).err(),
        Some(Error::AuthenticationFailed)
    );
    // Envelope moved to another document id.
    let moved = Context::doc(&acct, &DocId(Uuid::from_u128(99)), 1).unwrap();
    assert_eq!(
        dk.open_bytes(&moved, &env, 1024).err(),
        Some(Error::AuthenticationFailed)
    );
}

#[test]
fn key_types_never_print_secrets() {
    let pk = derive_passphrase_keys(&Passphrase::new("pp").unwrap(), &spec(1), &L).unwrap();
    for s in [
        format!("{pk:?}"),
        format!("{:?}", AccountMasterKey::generate().unwrap()),
        format!("{:?}", DocKey::generate().unwrap()),
        format!("{:?}", DeviceSigningKey::generate().unwrap()),
    ] {
        assert!(s.contains("REDACTED"), "{s}");
    }
}

#[test]
fn recommended_params_derive_successfully() {
    // Production parameters (256 MiB): must work end to end, not just validate.
    let p = KdfParams::CREATION_DEFAULT;
    p.check_compat().unwrap();
    L.check(&p).unwrap();
    let a = derive_passphrase_keys(&Passphrase::new("production params").unwrap(), &spec(8), &L)
        .unwrap();
    let b = derive_passphrase_keys(&Passphrase::new("production params").unwrap(), &spec(8), &L)
        .unwrap();
    assert_eq!(a.aak.public_key(), b.aak.public_key());
}

/// AT-CRY-09: a wrong recovery key yields no AMK.
#[test]
fn wrong_recovery_key_yields_no_key() {
    let (acct, ..) = ids();
    let ctx = Context::amk_recovery(&acct, 1).unwrap();
    let good = derive_recovery_keys(&RecoveryKey::generate().unwrap()).unwrap();
    let bad = derive_recovery_keys(&RecoveryKey::generate().unwrap()).unwrap();
    let w = good
        .kek
        .wrap_amk(&ctx, &AccountMasterKey::generate().unwrap())
        .unwrap();
    assert!(good.kek.unwrap_amk(&ctx, &w).is_ok());
    assert_eq!(
        bad.kek.unwrap_amk(&ctx, &w).err(),
        Some(Error::AuthenticationFailed)
    );
}

/// AT-CRY-10: DocKey and EmbKey are independent; neither opens the other's blob.
#[test]
fn doc_and_emb_keys_are_independent() {
    let (acct, doc, _) = ids();
    let dk = DocKey::generate().unwrap();
    let ek = EmbKey::generate().unwrap();
    let doc_ctx = Context::doc(&acct, &doc, 1).unwrap();
    let emb_ctx = Context::emb(&acct, &doc, 1).unwrap();
    let doc_env = dk.seal_bytes(&doc_ctx, b"document").unwrap();
    let emb_env = ek.seal_bytes(&emb_ctx, b"vectors").unwrap();
    // Wrong key for the blob's own context.
    assert!(ek.open_bytes(&emb_ctx, &doc_env, 1024).is_err());
    assert!(dk.open_bytes(&doc_ctx, &emb_env, 1024).is_err());
    // Each blob opens only with its own key and context.
    assert!(dk.open_bytes(&doc_ctx, &doc_env, 1024).is_ok());
    assert!(ek.open_bytes(&emb_ctx, &emb_env, 1024).is_ok());
}

/// Phase 1 review: the KDF descriptor is integrity-protected by the AMK wrap. Every
/// parameter feeds Argon2id, so any change gives a different KEK and the unwrap fails;
/// unsupported or out-of-policy values are refused before any derivation.
#[test]
fn kdf_descriptor_tampering_is_detected() {
    let (acct, ..) = ids();
    let ctx = Context::amk(&acct, 1).unwrap();
    let pass = || Passphrase::new("integrity of kdf params").unwrap();
    let kdf = spec(0x2A);
    let json = kdf.to_json().unwrap();
    let w = derive_passphrase_keys(&pass(), &kdf, &L)
        .unwrap()
        .kek
        .wrap_amk(&ctx, &AccountMasterKey::generate().unwrap())
        .unwrap();
    // Untampered descriptor unlocks.
    let ok = KdfSpec::from_json(&json).unwrap();
    assert!(
        derive_passphrase_keys(&pass(), &ok, &L)
            .unwrap()
            .kek
            .unwrap_amk(&ctx, &w)
            .is_ok()
    );

    // Valid but different parameters or salt: derivation runs, unwrap fails closed.
    let salt_b64 = json
        .split(r#""salt_b64":""#)
        .nth(1)
        .unwrap()
        .trim_end_matches("\"}")
        .to_owned();
    let mut other_salt = salt_b64.clone();
    other_salt.replace_range(
        0..1,
        if other_salt.starts_with('A') {
            "B"
        } else {
            "A"
        },
    );
    for t in [
        json.replace(r#""m":262144"#, r#""m":263168"#),
        json.replace(r#""t":3"#, r#""t":4"#),
        json.replace(r#""p":1"#, r#""p":2"#),
        json.replace(&salt_b64, &other_salt),
    ] {
        let spec = KdfSpec::from_json(&t).unwrap();
        let keys = derive_passphrase_keys(&pass(), &spec, &L).unwrap();
        assert_eq!(
            keys.kek.unwrap_amk(&ctx, &w).err(),
            Some(Error::WrongPassphrase),
            "{t}"
        );
    }
    // Downgrade, unknown version/algorithm and resource exhaustion: refused up front.
    assert_eq!(
        KdfSpec::from_json(&json.replace(r#""t":3"#, r#""t":2"#)).err(),
        Some(Error::InvalidKdfParams)
    );
    assert_eq!(
        KdfSpec::from_json(&json.replace(r#""m":262144"#, r#""m":19456"#)).err(),
        Some(Error::InvalidKdfParams)
    );
    assert_eq!(
        KdfSpec::from_json(&json.replace(r#""v":1"#, r#""v":2"#)).err(),
        Some(Error::UnsupportedFormat)
    );
    assert_eq!(
        KdfSpec::from_json(&json.replace("argon2id", "argon2d")).err(),
        Some(Error::UnsupportedFormat)
    );
    let huge = KdfSpec::from_json(&json.replace(r#""m":262144"#, r#""m":4194304"#)).unwrap();
    assert_eq!(
        derive_passphrase_keys(&pass(), &huge, &L).err(),
        Some(Error::KdfResourceLimit)
    );
}
