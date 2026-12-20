//! Minimal Google Drive v3 client for the `drive.file` scope: one app folder per vault
//! account holding sealed documents (`<doc_id>.sve`) and the sealed index (`index.sv`).
//! Drive only ever receives ciphertext.

use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Error, Result, err, is_loopback, split_origin};

pub const DEFAULT_DRIVE: &str = "https://www.googleapis.com";
const FOLDER_MIME: &str = "application/vnd.google-apps.folder";
/// Resumable upload chunk: a multiple of 256 KiB, as Drive requires.
const CHUNK: usize = 8 * 1024 * 1024;
const MAX_FILE: u64 = 200 * 1024 * 1024;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DriveFile {
    pub id: String,
    pub name: String,
    #[serde(default, deserialize_with = "num_str")]
    pub size: u64,
    #[serde(default, deserialize_with = "num_str")]
    pub version: u64,
    /// The folder it is in. Only listings fill this in and `mime_type`.
    #[serde(default)]
    pub parents: Vec<String>,
    #[serde(default, rename = "mimeType")]
    pub mime_type: String,
}

impl DriveFile {
    pub fn is_folder(&self) -> bool {
        self.mime_type == FOLDER_MIME
    }
}

/// Drive returns int64 fields as JSON strings.
fn num_str<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<u64, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(match v {
        Value::String(s) => s.parse().unwrap_or(0),
        Value::Number(n) => n.as_u64().unwrap_or(0),
        _ => 0,
    })
}

/// Deletes sent to Drive at the same time.
const PARALLEL: usize = 4;

type Resp = ureq::http::Response<ureq::Body>;

#[derive(Clone)]
pub struct Drive {
    base: String,
    agent: ureq::Agent,
}

fn check(mut r: Resp) -> Result<Resp> {
    let status = r.status().as_u16();
    if status < 300 {
        return Ok(r);
    }
    let msg = r
        .body_mut()
        .with_config()
        .limit(16 * 1024)
        .read_json::<Value>()
        .ok()
        .and_then(|v| {
            v.pointer("/error/message")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();
    Err(Error(match status {
        401 | 403 => {
            format!(
                "Google Drive refused access ({status}): {msg} Log out and continue with Google again."
            )
        }
        404 => "Google Drive: file not found (was it deleted in Drive?)".to_string(),
        _ => format!("Google Drive error {status}: {msg}"),
    }))
}

fn enc(s: &str) -> String {
    crate::google::encode(s)
}

impl Drive {
    /// `base` is `https://www.googleapis.com`, or a loopback http URL in tests.
    pub fn new(base: &str) -> Result<Self> {
        let (scheme, host) = split_origin(base)?;
        if scheme != "https" && !is_loopback(&host) {
            return err("Drive URL must use https");
        }
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_idle_connections_per_host(PARALLEL)
            .max_redirects(0) // resumable uploads answer 308 "Resume Incomplete"
            .timeout_global(Some(Duration::from_secs(600)))
            .build()
            .new_agent();
        Ok(Self {
            base: crate::canonical_origin(base)?,
            agent,
        })
    }

    fn files(&self, rest: &str) -> String {
        format!("{}/drive/v3/files{rest}", self.base)
    }

    fn uploads(&self, rest: &str) -> String {
        format!("{}/upload/drive/v3/files{rest}", self.base)
    }

    fn get_json(&self, tok: &str, url: &str) -> Result<Value> {
        let r = self
            .agent
            .get(url)
            .header("Authorization", format!("Bearer {tok}"))
            .call()?;
        Ok(check(r)?
            .body_mut()
            .with_config()
            .limit(8 * 1024 * 1024)
            .read_json()?)
    }

    /// Every non-trashed file matching a Drive query (all pages).
    fn query(&self, tok: &str, q: &str) -> Result<Vec<DriveFile>> {
        let mut out = Vec::new();
        let mut page = String::new();
        loop {
            let url = self.files(&format!(
                "?q={}&spaces=drive&pageSize=1000&fields={}{}",
                enc(q),
                enc("nextPageToken,files(id,name,size,version,parents,mimeType)"),
                if page.is_empty() {
                    String::new()
                } else {
                    format!("&pageToken={}", enc(&page))
                }
            ));
            let v = self.get_json(tok, &url)?;
            out.extend(serde_json::from_value::<Vec<DriveFile>>(
                v.get("files").cloned().unwrap_or(json!([])),
            )?);
            match v.get("nextPageToken").and_then(Value::as_str) {
                Some(p) if !p.is_empty() => page = p.to_string(),
                _ => return Ok(out),
            }
        }
    }

    /// The vault's app folder, if it exists. Tagged so it is found from any device;
    /// with `drive.file` the app sees only folders it created itself.
    pub fn find_folder(&self, tok: &str) -> Result<Option<String>> {
        let q = format!(
            "mimeType='{FOLDER_MIME}' and appProperties has {{ key='sv_vault' and value='1' }} and trashed=false"
        );
        Ok(self.query(tok, &q)?.into_iter().next().map(|f| f.id))
    }

    /// The vault folder and `vault.sv` while they are in the Drive bin (kept there for 30 days).
    const IN_BIN: &str =
        "trashed=true and (appProperties has { key='sv_vault' and value='1' } or name='vault.sv')";

    pub fn vault_in_bin(&self, tok: &str) -> Result<bool> {
        Ok(!self.query(tok, Self::IN_BIN)?.is_empty())
    }

    /// Take the vault out of the bin (the folder brings back the files that went with it).
    pub fn restore_vault(&self, tok: &str) -> Result<()> {
        for f in self.query(tok, Self::IN_BIN)? {
            let r = self
                .agent
                .patch(self.files(&format!("/{}?fields=id", enc(&f.id))))
                .header("Authorization", format!("Bearer {tok}"))
                .send_json(json!({"trashed": false}))?;
            check(r)?;
        }
        Ok(())
    }

    pub fn create_folder(&self, tok: &str) -> Result<String> {
        let r = self
            .agent
            .post(self.files("?fields=id"))
            .header("Authorization", format!("Bearer {tok}"))
            .send_json(json!({
                "name": "SecureVault AI",
                "mimeType": FOLDER_MIME,
                "appProperties": {"sv_vault": "1"},
            }))?;
        let v: Value = check(r)?.body_mut().read_json()?;
        v.get("id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| Error("Drive: bad reply".into()))
    }

    /// Folders called `name` inside `parent` (normally one; two if two devices raced to make it).
    pub fn subfolders(&self, tok: &str, parent: &str, name: &str) -> Result<Vec<String>> {
        let q = format!(
            "'{parent}' in parents and name='{name}' and mimeType='{FOLDER_MIME}' and trashed=false"
        );
        Ok(self.query(tok, &q)?.into_iter().map(|f| f.id).collect())
    }

    pub fn create_subfolder(&self, tok: &str, parent: &str, name: &str) -> Result<String> {
        let r = self
            .agent
            .post(self.files("?fields=id"))
            .header("Authorization", format!("Bearer {tok}"))
            .send_json(json!({"name": name, "mimeType": FOLDER_MIME, "parents": [parent]}))?;
        let v: Value = check(r)?.body_mut().read_json()?;
        v.get("id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| Error("Drive: bad reply".into()))
    }

    /// Move a file from one folder to another (its content and id stay the same).
    pub fn move_file(&self, tok: &str, id: &str, from: &str, to: &str) -> Result<()> {
        let r = self
            .agent
            .patch(self.files(&format!(
                "/{}?addParents={}&removeParents={}&fields=id",
                enc(id),
                enc(to),
                enc(from)
            )))
            .header("Authorization", format!("Bearer {tok}"))
            .send_json(json!({}))?;
        check(r).map(drop)
    }

    pub fn list(&self, tok: &str, folder: &str) -> Result<Vec<DriveFile>> {
        self.query(tok, &format!("'{folder}' in parents and trashed=false"))
    }

    /// Everything directly inside any of `folders`.
    pub fn list_all(&self, tok: &str, folders: &[String]) -> Result<Vec<DriveFile>> {
        let mut out = Vec::new();
        for some in folders.chunks(50) {
            let any: Vec<String> = some.iter().map(|f| format!("'{f}' in parents")).collect();
            out.extend(self.query(tok, &format!("({}) and trashed=false", any.join(" or ")))?);
        }
        Ok(out)
    }

    /// Create a file with a resumable upload, reporting progress 0..=100.
    pub fn create(
        &self,
        tok: &str,
        folder: &str,
        name: &str,
        data: &[u8],
        progress: &dyn Fn(u8),
    ) -> Result<DriveFile> {
        let r = self
            .agent
            .post(self.uploads("?uploadType=resumable&fields=id,name,size,version,parents"))
            .header("Authorization", format!("Bearer {tok}"))
            .header("X-Upload-Content-Type", "application/octet-stream")
            .header("X-Upload-Content-Length", data.len().to_string())
            .send_json(json!({"name": name, "parents": [folder]}))?;
        let r = check(r)?;
        let session = r
            .headers()
            .get("location")
            .and_then(|h| h.to_str().ok())
            .ok_or_else(|| Error("Drive: no upload session".into()))?
            .to_string();
        if !session.starts_with(&format!("{}/", self.base)) {
            return err("Drive: unexpected upload session URL");
        }
        let total = data.len();
        let mut start = 0usize;
        progress(0);
        loop {
            let end = (start + CHUNK).min(total);
            let range = if total == 0 {
                "bytes */0".to_string()
            } else {
                format!("bytes {start}-{}/{total}", end - 1)
            };
            let r = self
                .agent
                .put(&session)
                .header("Authorization", format!("Bearer {tok}"))
                .header("Content-Range", range)
                .send(&data[start..end])?;
            if r.status().as_u16() == 308 {
                // Drive says how much it has; resume from there.
                start = r
                    .headers()
                    .get("range")
                    .and_then(|h| h.to_str().ok())
                    .and_then(|s| s.rsplit('-').next())
                    .and_then(|s| s.parse::<usize>().ok())
                    .map_or(0, |last| last + 1);
                progress(pct(start as u64, total as u64));
                continue;
            }
            let f: DriveFile = check(r)?.body_mut().read_json()?;
            progress(100);
            return Ok(f);
        }
    }

    /// Replace a file's content (small files: the index).
    pub fn update(&self, tok: &str, id: &str, data: &[u8]) -> Result<DriveFile> {
        let r = self
            .agent
            .patch(self.uploads(&format!(
                "/{}?uploadType=media&fields=id,name,size,version",
                enc(id)
            )))
            .header("Authorization", format!("Bearer {tok}"))
            .header("Content-Type", "application/octet-stream")
            .send(data)?;
        Ok(check(r)?.body_mut().read_json()?)
    }

    pub fn download(
        &self,
        tok: &str,
        id: &str,
        size: u64,
        progress: &dyn Fn(u8),
    ) -> Result<Vec<u8>> {
        if size > MAX_FILE {
            return err("file in Drive is too large");
        }
        let r = self
            .agent
            .get(self.files(&format!("/{}?alt=media", enc(id))))
            .header("Authorization", format!("Bearer {tok}"))
            .call()?;
        let mut reader = check(r)?
            .into_body()
            .into_with_config()
            .limit(MAX_FILE)
            .reader();
        let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        let mut buf = vec![0u8; 256 * 1024];
        progress(0);
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
            progress(pct(out.len() as u64, size));
        }
        Ok(out)
    }

    /// Delete every revision of a file except the current one. Drive keeps earlier
    /// versions of an updated file for a while; the index's must not outlive a delete.
    pub fn purge_old_revisions(&self, tok: &str, id: &str) -> Result<()> {
        let v = self.get_json(
            tok,
            &self.files(&format!(
                "/{}/revisions?pageSize=1000&fields=revisions%28id%29",
                enc(id)
            )),
        )?;
        let revs: Vec<&str> = v["revisions"]
            .as_array()
            .map(|a| a.iter().filter_map(|r| r["id"].as_str()).collect())
            .unwrap_or_default();
        // oldest first; the last one is the current content and cannot be deleted
        let old = revs[..revs.len().saturating_sub(1)].iter();
        let urls: Vec<String> = old
            .map(|r| self.files(&format!("/{}/revisions/{}", enc(id), enc(r))))
            .collect();
        self.delete_urls(tok, &urls, &|_| {}).into_iter().collect()
    }

    /// Delete several files, a few at a time: one result per id. `done` hears how many are finished.
    pub fn delete_many(&self, tok: &str, ids: &[&str], done: &dyn Fn(usize)) -> Vec<Result<()>> {
        let urls: Vec<String> = ids
            .iter()
            .map(|id| self.files(&format!("/{}", enc(id))))
            .collect();
        self.delete_urls(tok, &urls, done)
    }

    fn delete_urls(&self, tok: &str, urls: &[String], done: &dyn Fn(usize)) -> Vec<Result<()>> {
        let next = AtomicUsize::new(0);
        let (tx, rx) = mpsc::channel();
        let mut out: Vec<Result<()>> = urls.iter().map(|_| err("not deleted")).collect();
        std::thread::scope(|s| {
            for _ in 0..PARALLEL.min(urls.len()) {
                let (tx, next) = (tx.clone(), &next);
                s.spawn(move || {
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(url) = urls.get(i) else { break };
                        let _ = tx.send((i, self.delete_url(tok, url)));
                    }
                });
            }
            drop(tx);
            for (n, (i, r)) in rx.iter().enumerate() {
                out[i] = r;
                done(n + 1);
            }
        });
        // Drive may refuse requests that arrive together: try those once more, one by one.
        for (r, url) in out.iter_mut().zip(urls) {
            if r.is_err() {
                *r = self.delete_url(tok, url);
            }
        }
        out
    }

    /// Permanent: Drive's files.delete skips the bin.
    pub fn delete(&self, tok: &str, id: &str) -> Result<()> {
        self.delete_url(tok, &self.files(&format!("/{}", enc(id))))
    }

    /// Already gone counts as deleted.
    fn delete_url(&self, tok: &str, url: &str) -> Result<()> {
        let r = self
            .agent
            .delete(url)
            .header("Authorization", format!("Bearer {tok}"))
            .call()?;
        if r.status().as_u16() == 404 {
            return Ok(());
        }
        check(r).map(drop)
    }
}

fn pct(done: u64, total: u64) -> u8 {
    (done.min(total) * 100)
        .checked_div(total)
        .map_or(100, |p| u8::try_from(p).unwrap_or(100))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn int64_strings() {
        let f: DriveFile =
            serde_json::from_value(json!({"id": "a", "name": "n", "size": "42", "version": 7}))
                .unwrap_or_else(|_| unreachable!());
        assert_eq!((f.size, f.version), (42, 7));
        assert_eq!(pct(5, 10), 50);
        assert_eq!(pct(0, 0), 100);
        assert!(Drive::new("http://example.com").is_err());
    }
}
