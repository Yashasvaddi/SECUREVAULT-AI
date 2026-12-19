//! Google sign-in for a desktop app, done entirely on this computer: OAuth 2.0
//! authorization code + PKCE with a loopback redirect (RFC 8252), then the code
//! exchange, token refresh and revoke. For "Desktop app" clients Google does not treat
//! the client secret as confidential, so the app carries it. Google never sees vault keys.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{Error, NETWORK_ERROR, Result, err};

const WAIT: Duration = Duration::from_secs(180);
pub const DRIVE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file";

/// The OAuth client and Google's endpoints (overridable for tests).
#[derive(Debug, Clone)]
pub struct GoogleConfig {
    pub client_id: String,
    pub client_secret: String,
    pub auth_url: String,
    pub token_url: String,
    pub revoke_url: String,
}

impl GoogleConfig {
    pub fn new(client_id: &str, client_secret: &str) -> Self {
        Self {
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
            auth_url: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            token_url: "https://oauth2.googleapis.com/token".into(),
            revoke_url: "https://oauth2.googleapis.com/revoke".into(),
        }
    }
}

/// The result of a sign-in: who signed in, and tokens for their Drive.
pub struct SignIn {
    pub sub: String,
    pub email: String,
    pub access_token: String,
    pub expires_in: u64,
    pub refresh_token: String,
}

/// What the browser hands back.
struct Code {
    code: String,
    verifier: String,
    redirect_uri: String,
}

fn random_b64(n: usize) -> Result<String> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).map_err(|_| Error("OS random generator failed".into()))?;
    Ok(Base64UrlUnpadded::encode_string(&b))
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .new_agent()
}

/// POST to the token endpoint. `Err` text is "invalid_grant" when the grant is gone.
fn token_post(cfg: &GoogleConfig, form: &[(&str, &str)]) -> Result<Value> {
    let mut all = vec![
        ("client_id", cfg.client_id.as_str()),
        ("client_secret", cfg.client_secret.as_str()),
    ];
    all.extend_from_slice(form);
    let mut r = agent().post(&cfg.token_url).send_form(all)?;
    let status = r.status().as_u16();
    let v: Value = r
        .body_mut()
        .with_config()
        .limit(1024 * 1024)
        .read_json()
        .unwrap_or_default();
    if status == 200 {
        return Ok(v);
    }
    match v.get("error").and_then(Value::as_str) {
        Some("invalid_grant") => err("invalid_grant"),
        Some(e) => err(format!("Google sign-in failed: {e}")),
        None => err(format!("Google sign-in failed ({status})")),
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Check the ID token's claims. It comes straight from Google's token endpoint over TLS,
/// so its signature need not be re-checked (Google's OpenID Connect guide).
fn identity(cfg: &GoogleConfig, tokens: &Value) -> Result<(String, String)> {
    let bad = || Error("Google sign-in failed: bad ID token".into());
    let payload = tokens
        .get("id_token")
        .and_then(Value::as_str)
        .and_then(|t| t.split('.').nth(1))
        .ok_or_else(bad)?;
    let claims: Value = serde_json::from_slice(
        &Base64UrlUnpadded::decode_vec(payload.trim_end_matches('=')).map_err(|_| bad())?,
    )?;
    let s = |k: &str| {
        claims
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let ok = s("aud") == cfg.client_id
        && matches!(
            s("iss").as_str(),
            "https://accounts.google.com" | "accounts.google.com"
        )
        && claims.get("exp").and_then(Value::as_u64).unwrap_or(0) > now()
        && claims
            .get("email_verified")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        && !s("sub").is_empty();
    if !ok {
        return Err(bad());
    }
    Ok((s("sub"), s("email")))
}

/// Run a request of the sign-in, retrying while there is no connection. Android cuts an app's
/// network while another app is in front, and the browser still is when Google answers: the
/// request gets through once the user is back in the app.
pub(crate) fn when_online<T>(f: impl Fn() -> Result<T>) -> Result<T> {
    let deadline = Instant::now() + WAIT;
    loop {
        match f() {
            Err(e) if e.0.starts_with(NETWORK_ERROR) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(500));
            }
            r => return r,
        }
    }
}

/// Sign in with Google in the browser and get Drive access to this app's files.
pub fn sign_in(cfg: &GoogleConfig, open_url: &dyn Fn(&str) -> Result<()>) -> Result<SignIn> {
    let c = authorize(cfg, open_url)?;
    let v = when_online(|| {
        token_post(
            cfg,
            &[
                ("grant_type", "authorization_code"),
                ("code", &c.code),
                ("code_verifier", &c.verifier),
                ("redirect_uri", &c.redirect_uri),
            ],
        )
    })?;
    if !v
        .get("scope")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .split(' ')
        .any(|s| s == DRIVE_SCOPE)
    {
        return err(
            "Google Drive access was not granted: sign in again and tick the Drive permission",
        );
    }
    let (sub, email) = identity(cfg, &v)?;
    let t = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let refresh_token = t("refresh_token");
    if refresh_token.is_empty() {
        return err("Google did not return a refresh token: sign in again");
    }
    Ok(SignIn {
        sub,
        email,
        access_token: t("access_token"),
        expires_in: v.get("expires_in").and_then(Value::as_u64).unwrap_or(3600),
        refresh_token,
    })
}

/// A fresh access token: (token, seconds valid).
pub fn refresh(cfg: &GoogleConfig, refresh_token: &str) -> Result<(String, u64)> {
    let v = token_post(cfg, &[("grant_type", "refresh_token"), ("refresh_token", refresh_token)]).map_err(|e| {
        if e.0 == "invalid_grant" {
            Error("your Google sign-in expired or was revoked: log out and continue with Google again".into())
        } else {
            e
        }
    })?;
    let t = v
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| Error("Google: no access token".into()))?;
    Ok((
        t.to_string(),
        v.get("expires_in").and_then(Value::as_u64).unwrap_or(3600),
    ))
}

/// Best effort: tell Google to drop the grant.
pub fn revoke(cfg: &GoogleConfig, token: &str) {
    let _ = agent().post(&cfg.revoke_url).send_form([("token", token)]);
}

/// Open Google's consent page in the browser and wait for the redirect. Asks for the
/// identity, Drive access to the files this app creates (`drive.file`), and a refresh
/// token (`access_type=offline`, `prompt=consent`, so every device gets one).
fn authorize(cfg: &GoogleConfig, open_url: &dyn Fn(&str) -> Result<()>) -> Result<Code> {
    if cfg.client_id.is_empty() {
        return err(
            "this build has no Google OAuth client: put .sv_google in the repository root and rebuild",
        );
    }
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let redirect_uri = format!(
        "http://127.0.0.1:{}/callback",
        listener.local_addr()?.port()
    );
    let verifier = random_b64(32)?;
    let challenge = Base64UrlUnpadded::encode_string(&Sha256::digest(verifier.as_bytes()));
    let state = random_b64(16)?;
    let url = format!(
        "{}?response_type=code&scope=openid%20email%20{}&access_type=offline&prompt=consent\
         &code_challenge_method=S256&client_id={}&redirect_uri={}\
         &code_challenge={challenge}&state={state}",
        cfg.auth_url,
        encode(DRIVE_SCOPE),
        encode(&cfg.client_id),
        encode(&redirect_uri),
    );
    open_url(&url)?;

    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        let (mut stream, _) = match listener.accept() {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut buf = vec![0u8; 8192];
        let n = stream.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]);
        let path = req.split_whitespace().nth(1).unwrap_or("");
        let Some(query) = path.strip_prefix("/callback?") else {
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            continue;
        };
        let get = |k: &str| {
            query
                .split('&')
                .find_map(|kv| kv.strip_prefix(k).and_then(|v| v.strip_prefix('=')))
                .map(decode)
        };
        let ok = get("state").as_deref() == Some(state.as_str()) && get("code").is_some();
        let page = callback_page(ok);
        let _ = stream.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
                 Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
                 Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'\r\n\
                 Connection: close\r\n\r\n{page}",
                page.len()
            )
            .as_bytes(),
        );
        if get("state").as_deref() != Some(state.as_str()) {
            continue; // not our request
        }
        return match get("code") {
            Some(code) => Ok(Code {
                code,
                verifier,
                redirect_uri,
            }),
            None => err("Google sign-in was cancelled"),
        };
    }
    err("Google sign-in timed out")
}

/// The page the browser shows after Google sends it back to the app (fixed text only).
fn callback_page(ok: bool) -> String {
    let (title, body, icon, badge, shadow) = if ok {
        (
            "Sign-in complete",
            "You can now close this tab and go back to the SecureVault AI app to continue.",
            r#"<path d="M5 12.5l4.5 4.5L19 7.5"/>"#,
            "linear-gradient(180deg, #34c38f, #15803d)",
            "rgba(21,128,61,.7)",
        )
    } else {
        (
            "Sign-in did not complete",
            "Close this tab, go back to the SecureVault AI app and choose Continue with Google again.",
            r#"<path d="M12 7v6M12 17h.01"/>"#,
            "linear-gradient(180deg, #f6a96b, #c2410c)",
            "rgba(194,65,12,.7)",
        )
    };
    include_str!("callback.html")
        .replace("{TITLE}", title)
        .replace("{BODY}", body)
        .replace("{ICON}", icon)
        .replace("{BADGE}", badge)
        .replace("{SHADOW}", shadow)
}

pub(crate) fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn decode(s: &str) -> String {
    let hex = |c: u8| (c as char).to_digit(16);
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let pair = (b[i] == b'%' && i + 2 < b.len())
            .then(|| hex(b[i + 1]).zip(hex(b[i + 2])))
            .flatten();
        match (b[i], pair) {
            (_, Some((h, l))) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (b'+', _) => {
                out.push(b' ');
                i += 1;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_token_claims_are_checked() {
        let cfg = GoogleConfig::new("cid", "secret");
        let tok = |c: Value| {
            let enc = |v: Value| Base64UrlUnpadded::encode_string(v.to_string().as_bytes());
            serde_json::json!({"id_token": format!("{}.{}.sig", enc(serde_json::json!({})), enc(c))})
        };
        let good = serde_json::json!({"aud": "cid", "iss": "https://accounts.google.com", "sub": "42",
            "email": "a@gmail.com", "email_verified": true, "exp": now() + 60});
        assert_eq!(
            identity(&cfg, &tok(good.clone())).ok(),
            Some(("42".into(), "a@gmail.com".into()))
        );
        for (k, v) in [
            ("aud", serde_json::json!("other")),
            ("iss", serde_json::json!("evil.com")),
            ("email_verified", serde_json::json!(false)),
            ("exp", serde_json::json!(now() - 1)),
            ("sub", serde_json::json!("")),
        ] {
            let mut c = good.clone();
            c[k] = v;
            assert!(identity(&cfg, &tok(c)).is_err(), "{k}");
        }
        assert!(identity(&cfg, &serde_json::json!({})).is_err());
    }

    #[test]
    fn sign_in_waits_for_the_network() {
        let tries = std::cell::Cell::new(0);
        let run = |msg: &str| {
            tries.set(0);
            when_online(|| {
                tries.set(tries.get() + 1);
                if tries.get() < 3 { err(msg) } else { Ok(()) }
            })
        };
        assert!(run("network error: no internet connection").is_ok());
        assert_eq!(tries.get(), 3);
        assert!(run("invalid_grant").is_err());
        assert_eq!(tries.get(), 1);
    }

    #[test]
    fn callback_pages_are_filled_in() {
        for ok in [true, false] {
            let p = callback_page(ok);
            for slot in ["{TITLE}", "{BODY}", "{ICON}", "{BADGE}", "{SHADOW}"] {
                assert!(!p.contains(slot), "{slot} left in the page");
            }
        }
        assert!(callback_page(true).contains("Sign-in complete"));
    }

    #[test]
    fn percent_coding() {
        assert_eq!(
            encode("http://127.0.0.1:5/callback"),
            "http%3A%2F%2F127.0.0.1%3A5%2Fcallback"
        );
        assert_eq!(decode("4%2F0Ab_x%2Dy+z"), "4/0Ab_x-y z");
        assert_eq!(decode("100%"), "100%");
        assert_eq!(decode("%zz"), "%zz");
        assert_eq!(decode("%41"), "A");
        assert_eq!(decode("%4"), "%4");
        assert_eq!(decode("é%41"), "éA");
    }
}
