//! SVE1 envelope tests: round-trips, structural validation and every negative case
//! required by the Phase 1 prompt (tamper, wrong key, truncation, reordering, missing
//! final segment, context mismatch).

use super::*;
use crate::context::{AccountId, DocId};
use uuid::Uuid;

const K1: [u8; 32] = [0x11; 32];
const K2: [u8; 32] = [0x22; 32];

fn acct() -> AccountId {
    AccountId(Uuid::from_u128(0x0f8f_ad5b_d9cb_469f_a165_7086_7728_950e))
}
fn doc() -> DocId {
    DocId(Uuid::from_u128(0x7c9e_6679_7425_40de_944b_e07f_c1f9_0ae7))
}
fn dctx(v: u64) -> Context {
    Context::doc(&acct(), &doc(), v).expect("ctx")
}
fn actx() -> Context {
    Context::amk(&acct(), 1).expect("ctx")
}
fn pattern(n: usize) -> Vec<u8> {
    #[allow(clippy::cast_possible_truncation)]
    (0..n).map(|i| (i % 251) as u8).collect()
}
fn seal(pt: &[u8]) -> Vec<u8> {
    seal_stream_bytes(&K1, &dctx(1), pt).expect("seal")
}
fn open(env: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    open_stream_bytes(&K1, &dctx(1), env, STREAM_MAX_PLAINTEXT)
}

/// Sizes around every segment boundary.
const SIZES: [usize; 8] = [
    0,
    1,
    SEGMENT_SIZE - 1,
    SEGMENT_SIZE,
    SEGMENT_SIZE + 1,
    2 * SEGMENT_SIZE,
    2 * SEGMENT_SIZE + 5,
    3 * SEGMENT_SIZE - 1,
];

fn expected_len(n: usize) -> usize {
    let segs = if n == 0 { 1 } else { n.div_ceil(SEGMENT_SIZE) };
    HEADER_LEN + n + segs * TAG_LEN
}

// ───────────── round trips and layout ─────────────

#[test]
fn stream_roundtrip_all_boundary_sizes() {
    for n in SIZES {
        let pt = pattern(n);
        let env = seal(&pt);
        assert_eq!(env.len(), expected_len(n), "size {n}");
        assert_eq!(
            open(&env).expect("open").as_slice(),
            pt.as_slice(),
            "size {n}"
        );
    }
}

#[test]
fn stream_header_layout_matches_spec() {
    let mut env = Vec::new();
    seal_stream_with_prefix(
        &K1,
        &dctx(1),
        &[1, 2, 3, 4, 5, 6, 7],
        &b"hi"[..],
        &mut env,
        u64::MAX,
    )
    .expect("seal");
    assert_eq!(&env[0..4], b"SVE1");
    assert_eq!(env[4], 0x01); // version
    assert_eq!(env[5], 0x01); // kind doc
    assert_eq!(env[6], 0x02); // alg STREAM
    assert_eq!(env[7], 0x00); // flags
    assert_eq!(&env[8..12], &1_048_576u32.to_le_bytes());
    assert_eq!(&env[12..19], &[1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(env[19], 0x00);
}

#[test]
fn stream_segment_nonces_match_aead_stream_be32() {
    // Independently recompute a 2-segment envelope with plain AES-GCM and the spec's
    // nonce rule: prefix[7] || BE32(counter) || last_flag.
    let prefix = [9u8, 8, 7, 6, 5, 4, 3];
    let pt = pattern(SEGMENT_SIZE + 10);
    let mut env = Vec::new();
    seal_stream_with_prefix(&K1, &dctx(1), &prefix, pt.as_slice(), &mut env, u64::MAX)
        .expect("seal");

    let header: [u8; HEADER_LEN] = env[..HEADER_LEN].try_into().expect("hdr");
    let aad = aad(&header, &dctx(1));
    let c = cipher(&K1).expect("cipher");
    let mut expect = header.to_vec();
    for (i, (chunk, last)) in [(&pt[..SEGMENT_SIZE], 0u8), (&pt[SEGMENT_SIZE..], 1u8)]
        .into_iter()
        .enumerate()
    {
        let mut nonce = [0u8; 12];
        nonce[..7].copy_from_slice(&prefix);
        nonce[7..11].copy_from_slice(&u32::try_from(i).expect("u32").to_be_bytes());
        nonce[11] = last;
        let mut buf = chunk.to_vec();
        c.encrypt_in_place(&Nonce::from(nonce), &aad, &mut buf)
            .expect("enc");
        expect.extend_from_slice(&buf);
    }
    assert_eq!(env, expect);
}

#[test]
fn single_roundtrip_and_layout() {
    let nonce = [0xA5; 12];
    let env = seal_single_with_nonce(&K1, &actx(), &nonce, &[7u8; 32]).expect("seal");
    assert_eq!(env.len(), 68);
    assert_eq!(&env[0..4], b"SVE1");
    assert_eq!(env[5], 0x06);
    assert_eq!(env[6], 0x01);
    assert_eq!(&env[8..20], &nonce);
    assert_eq!(
        open_single(&K1, &actx(), &env).expect("open").as_slice(),
        &[7u8; 32]
    );
    // Empty and maximal plaintexts.
    let m = Context::meta(&acct(), &doc(), 1, 1).expect("ctx");
    for n in [0, 1, SINGLE_MAX_PLAINTEXT] {
        let pt = pattern(n);
        let env = seal_single(&K1, &m, &pt).expect("seal");
        assert_eq!(
            open_single(&K1, &m, &env).expect("open").as_slice(),
            pt.as_slice()
        );
    }
    assert_eq!(
        seal_single(&K1, &m, &pattern(SINGLE_MAX_PLAINTEXT + 1)),
        Err(Error::TooLarge)
    );
}

#[test]
fn random_nonces_and_prefixes_differ() {
    let a = seal(b"same");
    let b = seal(b"same");
    assert_ne!(a[12..19], b[12..19]);
    let x = seal_single(&K1, &actx(), &[0; 32]).expect("seal");
    let y = seal_single(&K1, &actx(), &[0; 32]).expect("seal");
    assert_ne!(x[8..20], y[8..20]);
}

// ───────────── wrong key / context ─────────────

#[test]
fn wrong_key_fails() {
    let env = seal(&pattern(SEGMENT_SIZE + 3));
    assert_eq!(
        open_stream_bytes(&K2, &dctx(1), &env, STREAM_MAX_PLAINTEXT).err(),
        Some(Error::AuthenticationFailed)
    );
    let s = seal_single(&K1, &actx(), &[1; 32]).expect("seal");
    assert_eq!(
        open_single(&K2, &actx(), &s).err(),
        Some(Error::AuthenticationFailed)
    );
}

#[test]
fn context_mismatch_fails() {
    let env = seal(b"payload");
    // Different version.
    assert_eq!(
        open_stream_bytes(&K1, &dctx(2), &env, STREAM_MAX_PLAINTEXT).err(),
        Some(Error::AuthenticationFailed)
    );
    // Different document.
    let other = Context::doc(&acct(), &DocId(Uuid::from_u128(1)), 1).expect("ctx");
    assert_eq!(
        open_stream_bytes(&K1, &other, &env, STREAM_MAX_PLAINTEXT).err(),
        Some(Error::AuthenticationFailed)
    );
    // Different account.
    let other = Context::doc(&AccountId(Uuid::from_u128(2)), &doc(), 1).expect("ctx");
    assert_eq!(
        open_stream_bytes(&K1, &other, &env, STREAM_MAX_PLAINTEXT).err(),
        Some(Error::AuthenticationFailed)
    );
    // Different kind (emb with same ids) is rejected by the header check.
    let emb = Context::emb(&acct(), &doc(), 1).expect("ctx");
    assert_eq!(
        open_stream_bytes(&K1, &emb, &env, STREAM_MAX_PLAINTEXT).err(),
        Some(Error::KindMismatch)
    );
    // Single-shot: different bundle version.
    let s = seal_single(&K1, &actx(), &[1; 32]).expect("seal");
    let bv2 = Context::amk(&acct(), 2).expect("ctx");
    assert_eq!(
        open_single(&K1, &bv2, &s).err(),
        Some(Error::AuthenticationFailed)
    );
    // Same bytes, other single-shot kind.
    let rk = Context::amk_recovery(&acct(), 1).expect("ctx");
    assert_eq!(open_single(&K1, &rk, &s).err(), Some(Error::KindMismatch));
    // Even if the attacker rewrites the kind byte to match, the AAD still differs.
    let mut s2 = s.clone();
    s2[5] = Kind::AmkRecovery as u8;
    assert_eq!(
        open_single(&K1, &rk, &s2).err(),
        Some(Error::AuthenticationFailed)
    );
}

#[test]
fn sealing_with_wrong_alg_for_kind_is_refused() {
    assert_eq!(
        seal_single(&K1, &dctx(1), b"x").err(),
        Some(Error::KindMismatch)
    );
    assert_eq!(
        seal_stream(&K1, &actx(), &b"x"[..], Vec::new(), u64::MAX).err(),
        Some(Error::KindMismatch)
    );
}

// ───────────── tampering ─────────────

#[test]
fn every_header_byte_is_protected() {
    let env = seal(&pattern(100));
    for i in 0..HEADER_LEN {
        let mut t = env.clone();
        t[i] ^= 0x01;
        assert!(open(&t).is_err(), "header byte {i} tamper accepted");
    }
    let s = seal_single(&K1, &actx(), &[3; 32]).expect("seal");
    for i in 0..HEADER_LEN {
        let mut t = s.clone();
        t[i] ^= 0x01;
        assert!(
            open_single(&K1, &actx(), &t).is_err(),
            "single header byte {i}"
        );
    }
}

#[test]
fn header_field_errors_are_classified() {
    let env = seal(b"abc");
    let with = |i: usize, v: u8| {
        let mut t = env.clone();
        t[i] = v;
        open(&t).err()
    };
    assert_eq!(with(0, b'X'), Some(Error::MalformedEnvelope)); // magic
    assert_eq!(with(4, 0x02), Some(Error::UnsupportedFormat)); // version
    assert_eq!(with(5, 0x7F), Some(Error::UnsupportedFormat)); // unknown kind
    assert_eq!(with(6, 0x03), Some(Error::UnsupportedFormat)); // unknown alg
    assert_eq!(with(6, 0x01), Some(Error::KindMismatch)); // single-shot alg on doc kind
    assert_eq!(with(7, 0x01), Some(Error::UnsupportedFormat)); // flags
    assert_eq!(with(8, 0x01), Some(Error::MalformedEnvelope)); // seg size
    assert_eq!(with(19, 0x01), Some(Error::MalformedEnvelope)); // reserved
    assert_eq!(with(12, env[12] ^ 1), Some(Error::AuthenticationFailed)); // nonce prefix
}

#[test]
fn ciphertext_and_tag_bitflips_fail_without_plaintext() {
    let pt = pattern(2 * SEGMENT_SIZE + 7);
    let env = seal(&pt);
    // First byte of each segment, a middle byte and the last tag byte of each segment.
    let seg0 = HEADER_LEN;
    let seg1 = seg0 + SEG_CT_LEN;
    let seg2 = seg1 + SEG_CT_LEN;
    for pos in [
        seg0,
        seg0 + 12345,
        seg1 - 1,
        seg1,
        seg2 - 1,
        seg2,
        env.len() - 1,
    ] {
        let mut t = env.clone();
        t[pos] ^= 0x80;
        assert_eq!(
            open(&t).err(),
            Some(Error::AuthenticationFailed),
            "pos {pos}"
        );
    }
    let s = seal_single(&K1, &actx(), &[5; 32]).expect("seal");
    for pos in HEADER_LEN..s.len() {
        let mut t = s.clone();
        t[pos] ^= 0x01;
        assert_eq!(
            open_single(&K1, &actx(), &t).err(),
            Some(Error::AuthenticationFailed)
        );
    }
}

// ───────────── truncation, reordering, extension ─────────────

#[test]
fn truncation_is_detected() {
    let env = seal(&pattern(2 * SEGMENT_SIZE + 7));
    let seg1 = HEADER_LEN + SEG_CT_LEN;
    let seg2 = seg1 + SEG_CT_LEN;
    // Header only / partial header.
    assert_eq!(
        open(&env[..HEADER_LEN]).err(),
        Some(Error::MalformedEnvelope)
    );
    assert_eq!(open(&env[..10]).err(), Some(Error::MalformedEnvelope));
    // Drop the final segment: the remaining full segments were not sealed as "last".
    assert_eq!(open(&env[..seg2]).err(), Some(Error::AuthenticationFailed));
    assert_eq!(open(&env[..seg1]).err(), Some(Error::AuthenticationFailed));
    // Cut inside a segment / inside a tag.
    assert_eq!(open(&env[..seg2 + 3]).err(), Some(Error::MalformedEnvelope));
    assert_eq!(
        open(&env[..env.len() - 1]).err(),
        Some(Error::AuthenticationFailed)
    );
    assert_eq!(
        open(&env[..seg1 - 1]).err(),
        Some(Error::AuthenticationFailed)
    );
    // Single-shot truncation.
    let s = seal_single(&K1, &actx(), &[5; 32]).expect("seal");
    assert_eq!(
        open_single(&K1, &actx(), &s[..s.len() - 1]).err(),
        Some(Error::AuthenticationFailed)
    );
    assert_eq!(
        open_single(&K1, &actx(), &s[..HEADER_LEN + 15]).err(),
        Some(Error::MalformedEnvelope)
    );
}

#[test]
fn exact_multiple_truncated_to_full_segment_fails() {
    // 2 full segments: segment 1 is final. Dropping it leaves a full segment 0 that
    // was sealed as non-final, so decrypt_last must fail.
    let env = seal(&pattern(2 * SEGMENT_SIZE));
    assert_eq!(
        open(&env[..HEADER_LEN + SEG_CT_LEN]).err(),
        Some(Error::AuthenticationFailed)
    );
}

#[test]
fn reordered_segments_fail() {
    let env = seal(&pattern(3 * SEGMENT_SIZE - 1));
    let h = &env[..HEADER_LEN];
    let s0 = &env[HEADER_LEN..HEADER_LEN + SEG_CT_LEN];
    let s1 = &env[HEADER_LEN + SEG_CT_LEN..HEADER_LEN + 2 * SEG_CT_LEN];
    let s2 = &env[HEADER_LEN + 2 * SEG_CT_LEN..];
    let swapped = [h, s1, s0, s2].concat();
    assert_eq!(open(&swapped).err(), Some(Error::AuthenticationFailed));
    let dup = [h, s0, s0, s2].concat();
    assert_eq!(open(&dup).err(), Some(Error::AuthenticationFailed));
}

#[test]
fn appended_or_spliced_data_fails() {
    let env = seal(&pattern(SEGMENT_SIZE + 9));
    let mut ext = env.clone();
    ext.extend_from_slice(&[0u8; 40]);
    assert!(open(&ext).is_err());
    // Splicing a segment from another envelope (same key, other prefix) fails.
    let other = seal(&pattern(SEGMENT_SIZE + 9));
    let mut mix = env[..HEADER_LEN + SEG_CT_LEN].to_vec();
    mix.extend_from_slice(&other[HEADER_LEN + SEG_CT_LEN..]);
    assert_eq!(open(&mix).err(), Some(Error::AuthenticationFailed));
}

#[test]
fn missing_and_noncanonical_final_segment() {
    // No body at all.
    let env = seal(b"");
    assert_eq!(env.len(), HEADER_LEN + TAG_LEN);
    assert_eq!(
        open(&env[..HEADER_LEN]).err(),
        Some(Error::MalformedEnvelope)
    );
    // Body shorter than one tag.
    assert_eq!(
        open(&env[..HEADER_LEN + 8]).err(),
        Some(Error::MalformedEnvelope)
    );
    // An exact-multiple plaintext must not end with an extra empty final segment:
    // build one by hand with the library and check it is rejected structurally.
    let pt = pattern(SEGMENT_SIZE);
    let prefix = [4u8; 7];
    let header = header_stream(Kind::Doc, &prefix);
    let aad = aad(&header, &dctx(1));
    let mut e = EncryptorBE32::<Aes256Gcm>::from_aead(cipher(&K1).expect("c"), &prefix.into());
    let mut s0 = pt.clone();
    e.encrypt_next_in_place(&aad, &mut s0).expect("enc");
    let mut s1 = Vec::new();
    e.encrypt_last_in_place(&aad, &mut s1).expect("enc");
    let forged = [&header[..], &s0, &s1].concat();
    assert_eq!(open(&forged).err(), Some(Error::MalformedEnvelope));
}

#[test]
fn size_limits_enforced_before_release() {
    let env = seal(&pattern(SEGMENT_SIZE + 1));
    assert_eq!(
        open_stream_bytes(&K1, &dctx(1), &env, SEGMENT_SIZE as u64).err(),
        Some(Error::TooLarge)
    );
    assert!(open_stream_bytes(&K1, &dctx(1), &env, SEGMENT_SIZE as u64 + 1).is_ok());
    let mut sink = Vec::new();
    assert_eq!(
        seal_stream(&K1, &dctx(1), pattern(11).as_slice(), &mut sink, 10).err(),
        Some(Error::TooLarge)
    );
}

#[test]
fn streaming_reader_with_tiny_reads_works() {
    // A reader that returns at most 7 bytes per call exercises read_full.
    struct Trickle<'a>(&'a [u8]);
    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(7).min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }
    let pt = pattern(SEGMENT_SIZE + 77);
    let mut env = Vec::new();
    seal_stream(&K1, &dctx(1), Trickle(&pt), &mut env, u64::MAX).expect("seal");
    let out = open_stream(&K1, &dctx(1), Trickle(&env), STREAM_MAX_PLAINTEXT).expect("open");
    assert_eq!(out.as_slice(), pt.as_slice());
}

// ───────────── spec acceptance tests (DESIGN.md §19.2) ─────────────

/// AT-CRY-01: remaining sizes 3S+7 and 100 MiB (the default maximum), and 100 MiB + 1
/// is refused on both seal and open.
#[test]
fn at_cry_01_large_sizes() {
    let pt = pattern(3 * SEGMENT_SIZE + 7);
    assert_eq!(open(&seal(&pt)).expect("open").as_slice(), pt.as_slice());

    let max = usize::try_from(STREAM_MAX_PLAINTEXT).expect("fits");
    let big = pattern(max);
    let mut env = Vec::new();
    seal_stream(
        &K1,
        &dctx(1),
        big.as_slice(),
        &mut env,
        STREAM_MAX_PLAINTEXT,
    )
    .expect("seal 100 MiB");
    assert_eq!(env.len(), expected_len(max));
    assert!(open(&env).expect("open 100 MiB").as_slice() == big.as_slice());
    drop(env);

    let over = pattern(max + 1);
    let mut sink = Vec::new();
    assert_eq!(
        seal_stream(
            &K1,
            &dctx(1),
            over.as_slice(),
            &mut sink,
            STREAM_MAX_PLAINTEXT
        )
        .err(),
        Some(Error::TooLarge)
    );
    let env = seal_stream_bytes(&K1, &dctx(1), &over).expect("seal unbounded");
    assert_eq!(open(&env).err(), Some(Error::TooLarge));
}

/// AT-CRY-02: every bit of the header and of every tag, plus a ciphertext sample.
#[test]
fn at_cry_02_every_header_and_tag_bit() {
    let env = seal(&pattern(SEGMENT_SIZE + 1)); // two segments, two tags
    let tag0 = HEADER_LEN + SEGMENT_SIZE..HEADER_LEN + SEG_CT_LEN;
    let tag1 = env.len() - TAG_LEN..env.len();
    let positions = (0..HEADER_LEN)
        .chain(tag0)
        .chain(tag1)
        .chain([HEADER_LEN, HEADER_LEN + 500_000]);
    for pos in positions {
        for bit in 0..8 {
            let mut t = env.clone();
            t[pos] ^= 1 << bit;
            assert!(open(&t).is_err(), "byte {pos} bit {bit} accepted");
        }
    }
    let s = seal_single(&K1, &actx(), &[3; 32]).expect("seal");
    for pos in 0..s.len() {
        for bit in 0..8 {
            let mut t = s.clone();
            t[pos] ^= 1 << bit;
            assert!(
                open_single(&K1, &actx(), &t).is_err(),
                "single byte {pos} bit {bit}"
            );
        }
    }
}

/// AT-CRY-03: truncation at every segment boundary and at mid-segment offsets.
#[test]
fn at_cry_03_truncate_everywhere() {
    let env = seal(&pattern(3 * SEGMENT_SIZE + 7));
    let mut cuts: Vec<usize> = (0..HEADER_LEN).collect();
    for s in 0..4 {
        let b = HEADER_LEN + s * SEG_CT_LEN;
        cuts.extend([
            b,
            b + 1,
            b + TAG_LEN - 1,
            b + TAG_LEN,
            b + SEG_CT_LEN / 2,
            b + SEG_CT_LEN - 1,
        ]);
    }
    cuts.extend([env.len() - TAG_LEN, env.len() - 1]);
    for cut in cuts.into_iter().filter(|&c| c < env.len()) {
        assert!(open(&env[..cut]).is_err(), "truncation at {cut} accepted");
    }
}
