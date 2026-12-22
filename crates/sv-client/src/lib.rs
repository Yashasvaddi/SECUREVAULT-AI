//! SecureVault AI salvage-base client. Runs entirely on this computer.
//!
//! Glues `sv-core` (all cryptography) to Google sign-in, the user's Google Drive
//! (ciphertext storage) and the built-in AI (llama.cpp) or a local Ollama. Drive only ever
//! receives sealed envelopes; plaintext and keys stay in this process.

pub mod drive;
pub mod extract;
pub mod google;
pub mod local_ai;
pub mod rag;
pub mod sheet;
pub mod vault;
pub mod workspace;

pub use google::GoogleConfig;
pub use vault::{
    AddResult, Answer, Device, DocInfo, Draft, Endpoints, ImageFolder, Profile, Progress, Session,
    SignIn, Source, Vault, Version,
};

/// Client error: a short message safe to show in the UI. Never contains key material.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Error(pub String);

/// How every message about a failed connection starts.
pub(crate) const NETWORK_ERROR: &str = "network error: ";

pub type Result<T> = std::result::Result<T, Error>;

impl From<sv_core::Error> for Error {
    fn from(e: sv_core::Error) -> Self {
        Self(e.to_string())
    }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self(format!("file error: {e}"))
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self(format!("invalid JSON: {e}"))
    }
}
impl From<ureq::Error> for Error {
    fn from(e: ureq::Error) -> Self {
        let e = e.to_string();
        Self(if e.contains("failed to lookup address") {
            format!("{NETWORK_ERROR}no internet connection")
        } else {
            format!("{NETWORK_ERROR}{e}")
        })
    }
}

pub(crate) fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error(msg.into()))
}

/// Random UUIDv4 from the OS RNG (the workspace `uuid` has no `v4` feature).
pub(crate) fn new_uuid() -> Result<uuid::Uuid> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| Error("OS random generator failed".into()))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(uuid::Uuid::from_bytes(b))
}

/// `scheme://host[:port]` with host lowercase; rejects anything with a path, query or userinfo.
pub(crate) fn split_origin(url: &str) -> Result<(&str, String)> {
    let url = url.trim().trim_end_matches('/');
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| Error("URL must start with http:// or https://".into()))?;
    if !matches!(scheme, "http" | "https") || rest.is_empty() || rest.contains(['/', '?', '#', '@'])
    {
        return err("URL must be a bare origin such as https://example.com");
    }
    let host = if let Some(v6) = rest.strip_prefix('[') {
        v6.split(']').next().unwrap_or_default().to_string()
    } else {
        rest.split(':')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase()
    };
    Ok((scheme, host))
}

/// `scheme://host[:port]`, lowercase, default port removed: the SVAUTH1 `server_origin`.
pub(crate) fn canonical_origin(url: &str) -> Result<String> {
    let (scheme, _) = split_origin(url)?;
    let rest = url
        .trim()
        .trim_end_matches('/')
        .split_once("://")
        .map_or("", |r| r.1)
        .to_ascii_lowercase();
    let default = if scheme == "https" { ":443" } else { ":80" };
    Ok(format!(
        "{scheme}://{}",
        rest.strip_suffix(default).unwrap_or(&rest)
    ))
}

pub(crate) fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_is_v4() {
        let u = new_uuid().unwrap_or_default();
        assert_eq!(u.get_version_num(), 4);
        assert_ne!(u, new_uuid().unwrap_or_default());
    }

    #[test]
    fn origins() {
        assert_eq!(
            split_origin("https://Example.com/").ok(),
            Some(("https", "example.com".into()))
        );
        assert_eq!(
            split_origin("http://127.0.0.1:8081").ok(),
            Some(("http", "127.0.0.1".into()))
        );
        assert_eq!(
            split_origin("http://[::1]:11434").ok(),
            Some(("http", "::1".into()))
        );
        for bad in [
            "ftp://x",
            "example.com",
            "https://x/path",
            "https://u@x",
            "https://",
        ] {
            assert!(split_origin(bad).is_err(), "{bad}");
        }
    }
}
