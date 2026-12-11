//! Operating-system randomness (`BCryptGenRandom` on Windows, via `getrandom`).

use crate::error::{Error, Result};
use zeroize::Zeroizing;

/// Fill `buf` with cryptographically secure random bytes.
pub(crate) fn fill(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| Error::RandomFailure)
}

/// Return 32 random bytes in a buffer that is zeroized on drop.
pub(crate) fn random_32() -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    fill(out.as_mut_slice())?;
    Ok(out)
}

/// Return `N` random bytes (for public values such as nonces and salts).
pub(crate) fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}
