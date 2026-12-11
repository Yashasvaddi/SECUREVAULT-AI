//! SVE1 envelope format (DESIGN.md §8.3–8.5), verified against `aead-stream` 0.6.0.
//!
//! ```text
//! Header (20 bytes, authenticated as AAD):
//!  0  4  magic "SVE1"
//!  4  1  format_version = 0x01
//!  5  1  kind
//!  6  1  alg: 0x01 single-shot AES-256-GCM | 0x02 AES-256-GCM STREAM-BE32
//!  7  1  flags = 0x00
//!  8 12  alg 0x01: nonce[12]
//!        alg 0x02: seg_size u32 LE (= 1_048_576) ‖ nonce_prefix[7] ‖ reserved u8 (= 0)
//! Body:
//!  alg 0x01: ciphertext ‖ tag[16]
//!  alg 0x02: segments; non-final = exactly seg_size plaintext bytes (+16 tag);
//!            final = 0..=seg_size bytes (+16), empty only if the whole plaintext is empty.
//! Per-segment nonce (aead-stream StreamBE32): prefix[7] ‖ BE32(counter from 0) ‖ last_flag.
//! AAD for every segment and single-shot object: header[20] ‖ context bytes.
//! ```
//!
//! Plaintext release rule: decrypted data is accumulated in a zeroizing buffer and
//! returned only after the final segment has authenticated. On any error the buffer
//! is wiped and dropped.

use crate::context::{Alg, Context, Kind};
use crate::error::{Error, Result};
use crate::rng;
use aead_stream::{DecryptorBE32, EncryptorBE32};
use aes_gcm::aead::{AeadInOut, Key, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use std::io::{Read, Write};
use zeroize::{Zeroize, Zeroizing};

/// Envelope magic bytes.
pub const MAGIC: [u8; 4] = *b"SVE1";
/// The only format version this build reads or writes.
pub const FORMAT_VERSION: u8 = 0x01;
/// Header length for both algorithms.
pub const HEADER_LEN: usize = 20;
/// AES-GCM tag length.
pub const TAG_LEN: usize = 16;
/// STREAM plaintext segment size (fixed in format version 1).
pub const SEGMENT_SIZE: usize = 1 << 20;
const SEG_CT_LEN: usize = SEGMENT_SIZE + TAG_LEN;
/// Maximum plaintext of a single-shot envelope (keys, metadata).
pub const SINGLE_MAX_PLAINTEXT: usize = 1 << 20;
/// Default maximum plaintext of a STREAM envelope (decision D6: 100 MiB).
pub const STREAM_MAX_PLAINTEXT: u64 = 100 * 1024 * 1024;

fn cipher(key: &[u8; 32]) -> Result<Aes256Gcm> {
    let k = <&Key<Aes256Gcm>>::try_from(&key[..]).map_err(|_| Error::MalformedEnvelope)?;
    Ok(Aes256Gcm::new(k))
}

fn header_single(kind: Kind, nonce: &[u8; 12]) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0..4].copy_from_slice(&MAGIC);
    h[4] = FORMAT_VERSION;
    h[5] = kind as u8;
    h[6] = Alg::Single as u8;
    h[7] = 0;
    h[8..20].copy_from_slice(nonce);
    h
}

fn header_stream(kind: Kind, prefix: &[u8; 7]) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0..4].copy_from_slice(&MAGIC);
    h[4] = FORMAT_VERSION;
    h[5] = kind as u8;
    h[6] = Alg::Stream as u8;
    h[7] = 0;
    #[allow(clippy::cast_possible_truncation)] // SEGMENT_SIZE is 2^20, fits in u32.
    h[8..12].copy_from_slice(&(SEGMENT_SIZE as u32).to_le_bytes());
    h[12..19].copy_from_slice(prefix);
    h[19] = 0;
    h
}

/// Validate a header against the expected kind. Never decrypts anything.
fn check_header(h: &[u8; HEADER_LEN], expected: Kind) -> Result<Alg> {
    if h[0..4] != MAGIC {
        return Err(Error::MalformedEnvelope);
    }
    if h[4] != FORMAT_VERSION {
        return Err(Error::UnsupportedFormat);
    }
    let kind = Kind::from_u8(h[5])?;
    let alg = Alg::from_u8(h[6])?;
    if h[7] != 0 {
        return Err(Error::UnsupportedFormat);
    }
    if kind != expected || alg != kind.required_alg() {
        return Err(Error::KindMismatch);
    }
    if alg == Alg::Stream {
        let seg = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
        if usize::try_from(seg).ok() != Some(SEGMENT_SIZE) || h[19] != 0 {
            return Err(Error::MalformedEnvelope);
        }
    }
    Ok(alg)
}

fn aad(header: &[u8; HEADER_LEN], ctx: &Context) -> Vec<u8> {
    let mut a = Vec::with_capacity(HEADER_LEN + ctx.as_bytes().len());
    a.extend_from_slice(header);
    a.extend_from_slice(ctx.as_bytes());
    a
}

// ───────────────────────────── single-shot (alg 0x01) ─────────────────────────────

/// Seal a small object with a fresh random nonce.
pub(crate) fn seal_single(key: &[u8; 32], ctx: &Context, plaintext: &[u8]) -> Result<Vec<u8>> {
    let nonce = rng::random_array::<12>()?;
    seal_single_with_nonce(key, ctx, &nonce, plaintext)
}

/// Deterministic variant, used only for known-answer tests and by [`seal_single`].
pub(crate) fn seal_single_with_nonce(
    key: &[u8; 32],
    ctx: &Context,
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if ctx.kind().required_alg() != Alg::Single {
        return Err(Error::KindMismatch);
    }
    if plaintext.len() > SINGLE_MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    let header = header_single(ctx.kind(), nonce);
    let aad = aad(&header, ctx);
    // Capacity is reserved up front so the plaintext copy is never reallocated.
    let mut body = Zeroizing::new(Vec::with_capacity(plaintext.len() + TAG_LEN));
    body.extend_from_slice(plaintext);
    cipher(key)?
        .encrypt_in_place(&Nonce::from(*nonce), &aad, &mut *body)
        .map_err(|_| Error::AuthenticationFailed)?;
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Open a single-shot envelope. Returns plaintext only if authentication succeeds.
pub(crate) fn open_single(
    key: &[u8; 32],
    ctx: &Context,
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if envelope.len() < HEADER_LEN + TAG_LEN {
        return Err(Error::MalformedEnvelope);
    }
    let mut header = [0u8; HEADER_LEN];
    header.copy_from_slice(&envelope[..HEADER_LEN]);
    if check_header(&header, ctx.kind())? != Alg::Single {
        return Err(Error::KindMismatch);
    }
    let body = &envelope[HEADER_LEN..];
    if body.len() - TAG_LEN > SINGLE_MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&header[8..20]);
    let aad = aad(&header, ctx);
    let mut buf = Zeroizing::new(Vec::with_capacity(body.len()));
    buf.extend_from_slice(body);
    cipher(key)?
        .decrypt_in_place(&Nonce::from(nonce), &aad, &mut *buf)
        .map_err(|_| Error::AuthenticationFailed)?;
    Ok(buf)
}

// ───────────────────────────── STREAM (alg 0x02) ─────────────────────────────

/// Read up to `want` bytes, stopping early only at end of input.
fn read_full<R: Read>(r: &mut R, buf: &mut Vec<u8>, want: usize) -> Result<usize> {
    buf.clear();
    buf.resize(want, 0); // within reserved capacity: no reallocation
    let mut n = 0;
    while n < want {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    buf.truncate(n);
    Ok(n)
}

/// Append to a zeroizing buffer without leaving an un-wiped copy after reallocation.
fn append_zeroizing(out: &mut Zeroizing<Vec<u8>>, data: &[u8]) {
    if out.capacity() - out.len() < data.len() {
        let want = (out.len() + data.len()).max(out.capacity().saturating_mul(2));
        let mut bigger = Zeroizing::new(Vec::with_capacity(want));
        bigger.extend_from_slice(out);
        *out = bigger; // the old allocation is zeroized when dropped here
    }
    out.extend_from_slice(data);
}

/// Seal a stream with a fresh random nonce prefix. Returns ciphertext bytes written.
pub(crate) fn seal_stream<R: Read, W: Write>(
    key: &[u8; 32],
    ctx: &Context,
    reader: R,
    writer: W,
    max_plaintext: u64,
) -> Result<u64> {
    let prefix = rng::random_array::<7>()?;
    seal_stream_with_prefix(key, ctx, &prefix, reader, writer, max_plaintext)
}

/// Deterministic variant, used only for known-answer tests and by [`seal_stream`].
pub(crate) fn seal_stream_with_prefix<R: Read, W: Write>(
    key: &[u8; 32],
    ctx: &Context,
    prefix: &[u8; 7],
    mut reader: R,
    mut writer: W,
    max_plaintext: u64,
) -> Result<u64> {
    if ctx.kind().required_alg() != Alg::Stream {
        return Err(Error::KindMismatch);
    }
    let header = header_stream(ctx.kind(), prefix);
    let aad = aad(&header, ctx);
    let mut enc = Some(EncryptorBE32::<Aes256Gcm>::from_aead(
        cipher(key)?,
        &(*prefix).into(),
    ));
    writer.write_all(&header)?;
    let mut written = HEADER_LEN as u64;
    let mut total: u64 = 0;

    let mut cur = Zeroizing::new(Vec::with_capacity(SEG_CT_LEN));
    let mut next = Zeroizing::new(Vec::with_capacity(SEG_CT_LEN));
    let mut n = read_full(&mut reader, &mut cur, SEGMENT_SIZE)?;
    loop {
        // A segment is final if the input ended inside it, or if it is full and
        // nothing follows (one-segment look-ahead).
        let next_n = if n == SEGMENT_SIZE {
            read_full(&mut reader, &mut next, SEGMENT_SIZE)?
        } else {
            0
        };
        let is_last = next_n == 0;
        total += n as u64;
        if total > max_plaintext {
            return Err(Error::TooLarge);
        }
        let e = enc.take().ok_or(Error::MalformedEnvelope)?;
        if is_last {
            e.encrypt_last_in_place(&aad, &mut *cur)
                .map_err(|_| Error::AuthenticationFailed)?;
        } else {
            let mut e = e;
            e.encrypt_next_in_place(&aad, &mut *cur)
                .map_err(|_| Error::AuthenticationFailed)?;
            enc = Some(e);
        }
        writer.write_all(&cur)?;
        written += cur.len() as u64;
        if is_last {
            break;
        }
        core::mem::swap(&mut cur, &mut next);
        n = next_n;
    }
    writer.flush()?;
    Ok(written)
}

/// Seal an in-memory plaintext as a STREAM envelope.
pub(crate) fn seal_stream_bytes(
    key: &[u8; 32],
    ctx: &Context,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(
        HEADER_LEN + plaintext.len() + TAG_LEN * (plaintext.len() / SEGMENT_SIZE + 1),
    );
    seal_stream(key, ctx, plaintext, &mut out, u64::MAX)?;
    Ok(out)
}

/// Open a STREAM envelope.
///
/// Plaintext is returned only after every segment, including the final one, has
/// authenticated. Truncation, reordering, appended segments, a missing final segment,
/// a non-canonical empty final segment, wrong key and wrong context are all rejected.
pub(crate) fn open_stream<R: Read>(
    key: &[u8; 32],
    ctx: &Context,
    mut reader: R,
    max_plaintext: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header).map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => Error::MalformedEnvelope,
        k => Error::Io(k),
    })?;
    if check_header(&header, ctx.kind())? != Alg::Stream {
        return Err(Error::KindMismatch);
    }
    let mut prefix = [0u8; 7];
    prefix.copy_from_slice(&header[12..19]);
    let aad = aad(&header, ctx);
    let mut dec = Some(DecryptorBE32::<Aes256Gcm>::from_aead(
        cipher(key)?,
        &prefix.into(),
    ));

    let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut cur = Zeroizing::new(Vec::with_capacity(SEG_CT_LEN));
    let mut next = Zeroizing::new(Vec::with_capacity(SEG_CT_LEN));
    let mut n = read_full(&mut reader, &mut cur, SEG_CT_LEN)?;
    let mut index: u64 = 0;
    loop {
        let next_n = if n == SEG_CT_LEN {
            read_full(&mut reader, &mut next, SEG_CT_LEN)?
        } else {
            0
        };
        let is_last = next_n == 0;
        // Structural checks before any decryption.
        if n < TAG_LEN {
            return Err(Error::MalformedEnvelope); // includes a missing final segment
        }
        if is_last && index > 0 && n == TAG_LEN {
            return Err(Error::MalformedEnvelope); // empty final after data: non-canonical
        }
        if (out.len() + (n - TAG_LEN)) as u64 > max_plaintext {
            return Err(Error::TooLarge);
        }
        let d = dec.take().ok_or(Error::MalformedEnvelope)?;
        if is_last {
            d.decrypt_last_in_place(&aad, &mut *cur)
                .map_err(|_| Error::AuthenticationFailed)?;
        } else {
            let mut d = d;
            d.decrypt_next_in_place(&aad, &mut *cur)
                .map_err(|_| Error::AuthenticationFailed)?;
            dec = Some(d);
        }
        append_zeroizing(&mut out, &cur);
        cur.zeroize();
        if is_last {
            return Ok(out);
        }
        core::mem::swap(&mut cur, &mut next);
        n = next_n;
        index += 1;
    }
}

/// Open an in-memory STREAM envelope.
pub(crate) fn open_stream_bytes(
    key: &[u8; 32],
    ctx: &Context,
    envelope: &[u8],
    max_plaintext: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    open_stream(key, ctx, envelope, max_plaintext)
}

#[cfg(test)]
mod tests;
