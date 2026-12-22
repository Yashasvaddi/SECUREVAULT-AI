//! Vault operations, all on this computer: Google sign-in, unlocking with the vault
//! password (or a remembered key), encrypted storage in the user's Google Drive, the
//! encrypted append-only index, the encrypted profile, and ask. No server of our own.
//!
//! Salvage-base layout (bv = 1, document version = 1), all in the Drive folder
//! "SecureVault AI" (`drive.file` scope):
//! - `vault.sv`     = JSON {v, account_id, kdf, wrapped_amk_b64, profile_b64}: the AMK is
//!   wrapped by the password KEK (Context::amk); the profile is
//!   MetaKey.seal_meta(Context::meta(account, nil doc, 1, bv)).
//! - `<doc_id>.sve` = DocKey.seal(Context::doc)                  (whole file)
//! - `index.sv`     = append-only, framed `u32_be(len) ‖ record`, where
//!   `record = doc_id (16) ‖ op (1: add, 2: delete) ‖ wrapped EmbKey ‖ EmbKey.seal(Context::emb(doc, op))`.
//!   An add record holds JSON {name, size, mime, created, wk_doc, model, chunks:[{text, vec}]};
//!   a delete record holds "del". The client keeps a byte-for-byte copy of this (encrypted)
//!   file as its local vector store and re-downloads it when Drive's version changes.
//!
//! Deleting a document removes it everywhere: the `.sve` is deleted from Drive (permanently,
//! not to the bin), then the index is rewritten without the document's records (its text
//! and embeddings), Drive's older revisions of the index are deleted, and the local copy
//! is overwritten. A delete marker is appended first, so an interrupted rewrite still hides
//! the document and the next sync finishes the clean-up.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
use sv_core::envelope::STREAM_MAX_PLAINTEXT;
use sv_core::keys::WRAPPED_KEY_LEN;
use sv_core::{
    AccountId, AccountMasterKey, Context, DocId, DocKey, EmbKey, KdfLimits, KdfSpec, MetaKey,
    Passphrase, WrappedKey, derive_passphrase_keys,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::drive::{DEFAULT_DRIVE, Drive, DriveFile};
use crate::extract::{self, Kind};
use crate::google::{self, GoogleConfig};
use crate::local_ai::{self, Step, Timing};
use crate::rag::{self, DEFAULT_OLLAMA, Ollama};
use crate::{Error, Result, err, new_uuid};

const BV: u64 = 1;
const VER: u64 = 1;
const OP_ADD: u8 = 1;
/// A spreadsheet draft's record (`save_draft`). Sealed like an index record, but kept only on
/// this device and never in the index.
const OP_DRAFT: u8 = 3;
/// Earlier versions kept of a document saved in the spreadsheet editor.
pub const MAX_VERSIONS: usize = 5;
// 2 is a delete marker, written by versions before 0.1.10; `compact` removes them.
const HEADER: usize = 17; // doc_id (16) + op (1)
const MAX_RECORD_PLAINTEXT: u64 = 64 * 1024 * 1024;
const MAX_INDEX: u64 = 190 * 1024 * 1024;
const MAX_BUNDLE: u64 = 64 * 1024;
#[cfg(any(windows, target_os = "macos"))]
const KEYRING_SERVICE: &str = "SecureVault AI";
const BUNDLE_NAME: &str = "vault.sv";
/// Subfolder of the vault folder for images (only to keep Drive tidy: names stay random ids).
const IMAGES_FOLDER: &str = "Images";
const INDEX_NAME: &str = "index.sv";
const DOC_SUFFIX: &str = ".sve";
const MAX_PROFILE_FIELD: usize = 200;

/// Progress callback: (stage, percent for stages that have one). Stages, in order:
/// upload: extracting, chunking, embedding, encrypting, uploading (%), indexing;
/// read: downloading (%), decrypting.
pub type Progress<'a> = &'a dyn Fn(&'static str, Option<u8>);

/// What the client talks to: Google (sign-in + Drive), the built-in AI and an optional local Ollama.
#[derive(Debug, Clone)]
pub struct Endpoints {
    pub google: GoogleConfig,
    pub drive: String,
    pub ollama: String,
    /// Folder of the built-in AI models. `None`: embeddings come from Ollama (tests, dev).
    pub models: Option<PathBuf>,
}

impl Endpoints {
    pub fn new(google: GoogleConfig) -> Self {
        Self {
            google,
            drive: DEFAULT_DRIVE.to_string(),
            ollama: DEFAULT_OLLAMA.to_string(),
            models: None,
        }
    }
}

// ---------------------------------------------------------------- device state

/// This device's settings (`device.json` in the app data folder). No secrets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Device {
    #[serde(default)]
    pub last_email: Option<String>,
    /// The vault last opened here: the one offline unlock opens.
    #[serde(default)]
    pub last_account: Option<String>,
}

impl Device {
    pub fn load(dir: &Path) -> Self {
        std::fs::read(dir.join("device.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        write_atomic(&dir.join("device.json"), &serde_json::to_vec_pretty(self)?)
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

// ---------------------------------------------------------------- remember this device (D2)

#[cfg(any(windows, target_os = "macos"))]
fn keyring_entry(account_id: &str) -> Result<keyring::Entry> {
    keyring::Entry::new(KEYRING_SERVICE, account_id)
        .map_err(|e| Error(format!("the system key store: {e}")))
}

/// shortcut: no OS key store on Android yet; Android Keystore comes with mobile sign-in.
#[cfg(not(any(windows, target_os = "macos")))]
mod keyring {
    pub struct Entry;
    impl Entry {
        pub fn set_secret(&self, _: &[u8]) -> Result<(), &'static str> {
            Err("not available on this device yet")
        }
        pub fn get_secret(&self) -> Result<Vec<u8>, &'static str> {
            Err("not available on this device yet")
        }
        pub fn delete_credential(&self) -> Result<(), &'static str> {
            Ok(())
        }
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn keyring_entry(_account_id: &str) -> Result<keyring::Entry> {
    Ok(keyring::Entry)
}

fn remember_store(account_id: &str, amk: &AccountMasterKey) -> Result<()> {
    keyring_entry(account_id)?
        .set_secret(amk.export_for_os_store().as_slice())
        .map_err(|e| Error(format!("could not remember this device: {e}")))
}

fn remember_load(account_id: &str) -> Option<AccountMasterKey> {
    let mut v = keyring_entry(account_id).ok()?.get_secret().ok()?;
    let mut b = Zeroizing::new([0u8; 32]);
    let ok = v.len() == 32;
    if ok {
        b.copy_from_slice(&v);
    }
    zeroize::Zeroize::zeroize(&mut v);
    ok.then(|| AccountMasterKey::import_from_os_store(&b))
}

fn remember_forget(account_id: &str) {
    if let Ok(e) = keyring_entry(account_id) {
        let _ = e.delete_credential();
    }
}

// ---------------------------------------------------------------- data types

#[derive(Serialize, Deserialize)]
struct EmbChunk {
    text: String,
    vec: Vec<f32>,
    /// The vectors of `rag::chunk_passages(text)`, made once at upload so a phone does not make
    /// them for every question (`pack`). Absent in older records, and ignored by older versions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    parts: Vec<String>,
}

/// A vector in 8 bits per number, base64: 1 KB in the index instead of about 8 as JSON numbers.
/// Its scale is lost, which `rag::cosine` does not use.
fn pack(v: &[f32]) -> String {
    let max = v.iter().fold(1e-12f32, |m, x| m.max(x.abs()));
    let bytes: Vec<u8> = v
        .iter()
        .map(|x| ((x / max * 127.0).round() as i8).cast_unsigned())
        .collect();
    b64(&bytes)
}

fn unpack(s: &str) -> Result<Vec<f32>> {
    Ok(unb64(s)?
        .into_iter()
        .map(|b| f32::from(b.cast_signed()))
        .collect())
}

/// A chunk's stored passage vectors; empty when there are none, or not one for each passage.
fn stored_passages(c: &EmbChunk) -> OnceLock<Vec<Vec<f32>>> {
    let vecs: Result<Vec<_>> = c.parts.iter().map(|p| unpack(p)).collect();
    match vecs {
        Ok(v) if !v.is_empty() && v.len() == rag::chunk_passages(&c.text).len() => v.into(),
        _ => OnceLock::new(),
    }
}

/// Plaintext of an add record: the document's metadata, its wrapped key and its chunks.
#[derive(Serialize, Deserialize)]
struct AddBlob {
    name: String,
    size: u64,
    mime: String,
    created: i64,
    wk_doc: String,
    model: String,
    chunks: Vec<EmbChunk>,
    /// Images: the CLIP vector (absent until image search is on) and a small JPEG, base64.
    /// Older app versions ignore both and list the image as a stored file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image: Option<Vec<f32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    thumb: Option<String>,
    /// Earlier versions of this document, newest first (saved in the spreadsheet editor).
    /// They are not listed or searched, only kept to restore. Older app versions ignore this
    /// and list them as files of their own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    versions: Vec<String>,
}

/// An earlier version of a document, kept to restore.
#[derive(Debug, Clone, Serialize)]
pub struct Version {
    pub doc_id: String,
    pub size: u64,
    pub created: i64,
}

/// Spreadsheet edits not saved to Drive yet, kept encrypted on this device: after a crash,
/// a lost connection or while offline. `doc_id` is the version they were made on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Draft {
    pub doc_id: String,
    pub name: String,
    pub edits: Vec<crate::sheet::Edit>,
    pub saved: i64,
}

/// The user's profile. Sealed on this device; the server stores only ciphertext.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Profile {
    pub display_name: String,
    pub email: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DocInfo {
    pub doc_id: String,
    pub name: String,
    pub size: u64,
    pub mime: String,
    pub created: i64,
    pub chunks: usize,
    /// "text", "pdf", "docx", "xlsx", "image" or "other".
    pub kind: &'static str,
    /// Images: a small JPEG preview, base64.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thumb: Option<String>,
    /// Images: findable by describing them (it has a CLIP vector).
    pub described: bool,
    /// Images: the id of the folder (`ImageFolder`) it is in, if any.
    pub folder: Option<String>,
    /// Earlier versions, newest first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<Version>,
}

/// A folder the user made for images: a Drive folder inside Images. Which image is in which
/// folder is simply where its file is in Drive, so the index does not record it.
#[derive(Debug, Clone, Serialize)]
pub struct ImageFolder {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddResult {
    pub doc: DocInfo,
    /// Why the document was stored but not searchable, if it is not.
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Source {
    pub doc_id: String,
    pub name: String,
    pub score: f32,
    pub excerpt: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Answer {
    pub answer: String,
    pub sources: Vec<Source>,
    pub timing: Timing,
}

struct Chunk {
    doc: Uuid,
    text: String,
    vec: Vec<f32>,
    /// The vectors of its passages: from the index, or made by the first question to need them.
    passages: OnceLock<Vec<Vec<f32>>>,
}

#[derive(Clone)]
struct Record {
    doc: Uuid,
    op: u8,
    raw: Vec<u8>,
}

#[derive(Serialize, Deserialize, PartialEq)]
struct IndexState {
    file_id: String,
    version: u64,
}

/// The vault bundle, `vault.sv` in Drive. Readable by anyone with Drive access; the
/// account key inside is wrapped by the password-derived key.
#[derive(Clone, Serialize, Deserialize)]
struct Bundle {
    v: u32,
    account_id: String,
    kdf: String,
    wrapped_amk_b64: String,
    #[serde(default)]
    profile_b64: Option<String>,
}

/// Signed in with Google; the vault is still locked.
#[derive(Clone)]
pub struct Session {
    dir: PathBuf,
    ep: Endpoints,
    drive: Drive,
    email: String,
    refresh_token: Zeroizing<String>,
    /// Shared by clones of the session, and safe to use from several threads at once.
    token: Arc<Mutex<Option<(String, Instant)>>>,
    folder: Option<String>,
    /// `vault.sv` and its contents, if this Google account has a vault.
    bundle: Option<(DriveFile, Bundle)>,
    /// No internet: unlocked from this device's copy of `vault.sv`; Drive is unreachable.
    offline: bool,
    /// No live vault, but one is in the Drive bin.
    in_bin: bool,
}

/// This device's copy of the vault bundle, for offline unlock (`accounts/<id>/vault.json`).
#[derive(Serialize, Deserialize)]
struct OfflineCopy {
    email: String,
    bundle: Bundle,
}

const OFFLINE: &str = "you are offline: connect to the internet and continue with Google to upload, view or change files";

/// Result of a Google sign-in.
pub enum SignIn {
    /// This device remembers the vault key.
    Unlocked(Box<Vault>),
    /// Ask for the vault password (`has_vault`), or for a new one to create the vault.
    Locked(Box<Session>),
}

pub struct Vault {
    s: Session,
    folder: String,
    bundle_file: DriveFile,
    bundle: Bundle,
    dir: PathBuf,
    acc: AccountId,
    account_id: String,
    amk: AccountMasterKey,
    meta_key: MetaKey,
    /// doc_id → its `.sve` file in Drive.
    files: HashMap<String, DriveFile>,
    /// Documents whose `.sve` is in the vault folder itself (images there are moved to Images).
    in_root: std::collections::HashSet<String>,
    /// The Images subfolder, once it exists.
    images_folder: Option<String>,
    /// The user's folders inside it, by name.
    image_folders: Vec<ImageFolder>,
    index_file: Option<DriveFile>,
    docs: Vec<DocInfo>,
    /// Earlier versions of listed documents: readable, not listed.
    old: HashMap<String, DocInfo>,
    wk_docs: HashMap<String, String>,
    chunks: Vec<Chunk>,
    /// Image vectors, for `search_images`.
    images: Vec<(Uuid, Vec<f32>)>,
    records: Vec<Record>,
    ollama: Ollama,
    /// Problems found while loading (undecryptable or missing documents, index damage).
    pub warnings: Vec<String>,
}

/// A document uploaded to Drive whose index record is not saved yet: pass it to
/// `Vault::commit_add`, or to `Vault::discard_add` to delete it.
pub struct PendingAdd {
    id: Uuid,
    file: DriveFile,
    rec: Vec<u8>,
    pub note: Option<String>,
}

/// Search data from `Vault::reindex`, to save with `Vault::commit_index`.
pub struct PendingIndex {
    doc_id: String,
    rec: Vec<u8>,
    note: Option<String>,
}

/// What a document gives the search index: text chunks, or an image's vector and preview.
struct Analysis {
    model: String,
    chunks: Vec<EmbChunk>,
    image: Option<Vec<f32>>,
    thumb: Option<String>,
    note: Option<String>,
}

/// A file picked for upload: its name and bytes (size-checked before it is read).
pub fn read_upload(path: &Path) -> Result<(String, Zeroizing<Vec<u8>>)> {
    if std::fs::metadata(path)?.len() > STREAM_MAX_PLAINTEXT {
        return err("file is larger than 100 MiB");
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("document")
        .to_string();
    Ok((name, Zeroizing::new(std::fs::read(path)?)))
}

fn b64(b: &[u8]) -> String {
    Base64::encode_string(b)
}

fn unb64(s: &str) -> Result<Vec<u8>> {
    Base64::decode_vec(s).map_err(|_| Error("invalid base64".into()))
}

pub(crate) fn ext_of(name: &str) -> String {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn mime_of(ext: &str) -> &'static str {
    match ext {
        "txt" => "text/plain",
        "md" | "markdown" => "text/markdown",
        "csv" => "text/csv",
        "pdf" => "application/pdf",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "bmp" => "image/bmp",
        _ => "application/octet-stream",
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn parse_acc(s: &str) -> Result<AccountId> {
    Uuid::parse_str(s)
        .map(AccountId)
        .map_err(|_| Error("invalid account id".into()))
}

fn frame(rec: &[u8]) -> Result<Vec<u8>> {
    let n = u32::try_from(rec.len()).map_err(|_| Error("index record too large".into()))?;
    let mut out = n.to_be_bytes().to_vec();
    out.extend_from_slice(rec);
    Ok(out)
}

impl Session {
    pub fn email(&self) -> &str {
        &self.email
    }

    /// Whether this Google account already has a vault (else: create one).
    pub fn has_vault(&self) -> bool {
        self.bundle.is_some()
    }

    /// No vault, but this account's vault is in the Drive bin: ask to restore it or start anew.
    pub fn in_bin(&self) -> bool {
        self.in_bin
    }

    /// Take the vault out of the Drive bin; then unlock it as usual.
    pub fn restore_from_bin(&mut self) -> Result<()> {
        let tok = self.tok()?;
        self.drive.restore_vault(&tok)?;
        self.folder = self.drive.find_folder(&tok)?;
        self.bundle = load_bundle(&self.drive, &tok, self.folder.as_deref())?;
        if self.bundle.is_none() {
            return err(
                "the vault could not be restored from the Google Drive bin: restore it at drive.google.com",
            );
        }
        self.in_bin = false;
        Ok(())
    }

    pub fn offline(&self) -> bool {
        self.offline
    }

    fn tok(&self) -> Result<String> {
        if self.offline {
            return err(OFFLINE);
        }
        let mut cached = self
            .token
            .lock()
            .map_err(|_| Error("token lock poisoned".into()))?;
        if let Some((t, until)) = &*cached
            && Instant::now() < *until
        {
            return Ok(t.clone());
        }
        let (t, secs) = google::refresh(&self.ep.google, &self.refresh_token)?;
        *cached = Some((
            t.clone(),
            Instant::now() + Duration::from_secs(secs.saturating_sub(60)),
        ));
        Ok(t)
    }

    /// Unlock with the vault password.
    pub fn unlock(&self, password: &str, remember: bool) -> Result<Vault> {
        let Some((_, b)) = &self.bundle else {
            return err("this Google account has no vault yet: create one");
        };
        let pass = Passphrase::new(password)?;
        let acc = parse_acc(&b.account_id)?;
        let spec = KdfSpec::from_json(&b.kdf)?; // policy-checked before any Argon2id run
        let kek = derive_passphrase_keys(&pass, &spec, &KdfLimits::DEFAULT)?.kek;
        let w = WrappedKey::from_bytes(&unb64(&b.wrapped_amk_b64)?)?;
        let amk = kek
            .unwrap_amk(&Context::amk(&acc, BV)?, &w)
            .map_err(|_| Error("wrong password".into()))?;
        drop(kek);
        self.clone().open(amk, Some(remember))
    }

    /// Create a new vault for this Google account, protected by `password`.
    pub fn create(&self, password: &str, remember: bool) -> Result<Vault> {
        if self.bundle.is_some() {
            return err("this Google account already has a vault: unlock it with its password");
        }
        let pass = Passphrase::new(password)?;
        let tok = self.tok()?;
        let mut s = self.clone();
        // Look again: another device may have created the vault since this sign-in.
        let folder = match s.drive.find_folder(&tok)? {
            Some(f) => {
                let list = s.drive.list(&tok, &f)?;
                if list.iter().any(|x| x.name == BUNDLE_NAME) {
                    return err(
                        "this Google account already has a vault: continue with Google again and unlock it",
                    );
                }
                // Documents without a vault.sv cannot be decrypted by a new vault: refuse
                // rather than silently orphaning them.
                if list.iter().any(|x| x.name.ends_with(DOC_SUFFIX)) {
                    return err(
                        "your Drive folder \"SecureVault AI\" holds documents but no vault.sv: restore vault.sv from Drive's trash, or move the folder away to start over",
                    );
                }
                f
            }
            None => s.drive.create_folder(&tok)?,
        };
        let acc = AccountId(new_uuid()?);
        let spec = KdfSpec::for_new_vault()?;
        let kek = derive_passphrase_keys(&pass, &spec, &KdfLimits::DEFAULT)?.kek;
        let amk = AccountMasterKey::generate()?;
        let b = Bundle {
            v: 1,
            account_id: acc.0.to_string(),
            kdf: spec.to_json()?,
            wrapped_amk_b64: b64(kek.wrap_amk(&Context::amk(&acc, BV)?, &amk)?.as_bytes()),
            profile_b64: None,
        };
        drop(kek);
        let f = s.drive.create(
            &tok,
            &folder,
            BUNDLE_NAME,
            &serde_json::to_vec(&b)?,
            &|_| {},
        )?;
        s.folder = Some(folder);
        s.bundle = Some((f, b));
        s.open(amk, Some(remember))
    }

    /// `remember`: Some(on) to set "remember this device", None to leave it as is.
    fn open(self, amk: AccountMasterKey, remember: Option<bool>) -> Result<Vault> {
        let (Some(folder), Some((bundle_file, bundle))) =
            (self.folder.clone(), self.bundle.clone())
        else {
            return err("no vault");
        };
        let account_id = bundle.account_id.clone();
        if !self.offline {
            // Keep a copy for offline unlock and note which vault this device last opened.
            let copy = OfflineCopy {
                email: self.email.clone(),
                bundle: bundle.clone(),
            };
            let acct_dir = self.dir.join("accounts").join(&account_id);
            write_atomic(&acct_dir.join("vault.json"), &serde_json::to_vec(&copy)?)?;
            let mut device = Device::load(&self.dir);
            device.last_account = Some(account_id.clone());
            device.save(&self.dir)?;
        }
        match remember {
            Some(true) => remember_store(&account_id, &amk)?,
            Some(false) => remember_forget(&account_id),
            None => {}
        }
        let mut v = Vault {
            dir: self.dir.join("accounts").join(&account_id),
            acc: parse_acc(&account_id)?,
            meta_key: amk.meta_key()?,
            ollama: Ollama::new(&self.ep.ollama)?,
            s: self,
            folder,
            bundle_file,
            bundle,
            account_id,
            amk,
            files: HashMap::new(),
            in_root: Default::default(),
            images_folder: None,
            image_folders: Vec::new(),
            index_file: None,
            docs: Vec::new(),
            old: HashMap::new(),
            wk_docs: HashMap::new(),
            chunks: Vec::new(),
            images: Vec::new(),
            records: Vec::new(),
            warnings: Vec::new(),
        };
        // A Drive problem must not lock the user out: show it as a warning.
        if let Err(e) = v.refresh() {
            v.warnings.push(format!("Google Drive: {e}"));
        }
        Ok(v)
    }
}

impl Vault {
    /// Sign in with Google (in the browser) and find this account's vault in Drive.
    /// On a device that remembers the vault key, this unlocks it.
    pub fn google(
        dir: &Path,
        ep: &Endpoints,
        open_url: &dyn Fn(&str) -> Result<()>,
    ) -> Result<SignIn> {
        let g = google::sign_in(&ep.google, open_url)?;
        let drive = Drive::new(&ep.drive)?;
        let tok = g.access_token.clone();
        let (folder, bundle, in_bin) = google::when_online(|| {
            let folder = drive.find_folder(&tok)?;
            let bundle = load_bundle(&drive, &tok, folder.as_deref())?;
            // A vault in the bin: the user restores it or makes a new one (`restore_from_bin`).
            let in_bin = bundle.is_none() && drive.vault_in_bin(&tok)?;
            Ok((folder, bundle, in_bin))
        })?;
        let mut device = Device::load(dir);
        device.last_email = Some(g.email.clone());
        device.save(dir)?;
        let s = Session {
            dir: dir.to_path_buf(),
            ep: ep.clone(),
            drive,
            email: g.email,
            refresh_token: Zeroizing::new(g.refresh_token),
            token: Arc::new(Mutex::new(Some((
                tok,
                Instant::now() + Duration::from_secs(g.expires_in.saturating_sub(60)),
            )))),
            folder,
            bundle,
            offline: false,
            in_bin,
        };
        if let Some(amk) = s
            .bundle
            .as_ref()
            .and_then(|(_, b)| remember_load(&b.account_id))
        {
            return Ok(SignIn::Unlocked(Box::new(s.open(amk, None)?)));
        }
        Ok(SignIn::Locked(Box::new(s)))
    }

    /// Open the vault this device last used, without internet: from the local copy of
    /// `vault.sv`. Unlocks at once on a remembered device; otherwise ask for the password.
    pub fn offline(dir: &Path, ep: &Endpoints) -> Result<SignIn> {
        let none = || {
            Error("no vault has been opened on this device yet: connect to the internet and continue with Google".into())
        };
        let account_id = Device::load(dir).last_account.ok_or_else(none)?;
        let bytes = std::fs::read(dir.join("accounts").join(&account_id).join("vault.json"))
            .map_err(|_| none())?;
        let copy: OfflineCopy = serde_json::from_slice(&bytes)
            .map_err(|_| Error("this device's vault copy is damaged".into()))?;
        if copy.bundle.account_id != account_id {
            return Err(none());
        }
        let s = Session {
            dir: dir.to_path_buf(),
            ep: ep.clone(),
            drive: Drive::new(&ep.drive)?,
            email: copy.email,
            refresh_token: Zeroizing::new(String::new()),
            token: Arc::default(),
            folder: Some(String::new()),
            bundle: Some((DriveFile::default(), copy.bundle)),
            offline: true,
            in_bin: false,
        };
        if let Some(amk) = remember_load(&account_id) {
            return Ok(SignIn::Unlocked(Box::new(s.open(amk, None)?)));
        }
        Ok(SignIn::Locked(Box::new(s)))
    }

    /// The Google account whose vault this device can open offline, if any.
    pub fn offline_available(dir: &Path) -> Option<String> {
        let id = Device::load(dir).last_account?;
        let b = std::fs::read(dir.join("accounts").join(id).join("vault.json")).ok()?;
        serde_json::from_slice::<OfflineCopy>(&b)
            .ok()
            .map(|c| c.email)
    }

    pub fn email(&self) -> &str {
        &self.s.email
    }

    pub fn offline_mode(&self) -> bool {
        self.s.offline
    }

    pub fn docs(&self) -> &[DocInfo] {
        &self.docs
    }

    pub fn remembered(&self) -> bool {
        remember_load(&self.account_id).is_some()
    }

    pub fn set_remembered(&self, on: bool) -> Result<()> {
        if on {
            remember_store(&self.account_id, &self.amk)
        } else {
            remember_forget(&self.account_id);
            Ok(())
        }
    }

    /// Lock the vault. Keys are wiped when the vault is dropped.
    pub fn logout(self) {}

    // ------------------------------------------------------------ profile

    fn profile_ctx(&self) -> Result<Context> {
        Ok(Context::meta(&self.acc, &DocId(Uuid::nil()), 1, BV)?)
    }

    pub fn profile(&self) -> Result<Profile> {
        match &self.bundle.profile_b64 {
            None => Ok(Profile::default()),
            Some(sealed) => {
                let pt = self
                    .meta_key
                    .open_meta(&self.profile_ctx()?, &unb64(sealed)?)?;
                Ok(serde_json::from_slice(&pt)?)
            }
        }
    }

    /// Seal the profile into `vault.sv` in Drive.
    pub fn save_profile(&mut self, p: &Profile) -> Result<()> {
        let p = Profile {
            display_name: p.display_name.trim().to_string(),
            email: p.email.trim().to_string(),
        };
        if p.display_name.chars().count() > MAX_PROFILE_FIELD
            || p.email.chars().count() > MAX_PROFILE_FIELD
        {
            return err("name and email must be at most 200 characters");
        }
        if !p.email.is_empty() && !p.email.contains('@') {
            return err("that email address does not look right");
        }
        let sealed = self
            .meta_key
            .seal_meta(&self.profile_ctx()?, &serde_json::to_vec(&p)?)?;
        let mut b = self.bundle.clone();
        b.profile_b64 = Some(b64(&sealed));
        let f = self.s.drive.update(
            &self.s.tok()?,
            &self.bundle_file.id,
            &serde_json::to_vec(&b)?,
        )?;
        (self.bundle, self.bundle_file) = (b, f);
        let copy = OfflineCopy {
            email: self.s.email.clone(),
            bundle: self.bundle.clone(),
        };
        write_atomic(&self.dir.join("vault.json"), &serde_json::to_vec(&copy)?)
    }

    // ------------------------------------------------------------ Drive plumbing

    /// List the Drive folder: remembers the `.sve` files and the index file. The folders known
    /// from last time are listed together, so this is one request unless there are new ones.
    fn list_drive(&mut self, tok: &str) -> Result<()> {
        let mut asked = vec![self.folder.clone()];
        asked.extend(self.images_folder.clone());
        asked.extend(self.image_folders.iter().map(|f| f.id.clone()));
        let mut list = match self.s.drive.list_all(tok, &asked) {
            // a known folder may be gone, which Drive answers with an error: start from the top
            Err(_) if asked.len() > 1 => {
                asked.truncate(1);
                self.s.drive.list_all(tok, &asked)?
            }
            r => r?,
        };
        let (subs, folders) = loop {
            let inside = |f: &DriveFile, ids: &[String]| {
                f.is_folder() && f.parents.iter().any(|p| ids.contains(p))
            };
            let top = std::slice::from_ref(&self.folder);
            let subs: Vec<String> = list
                .iter()
                .filter(|f| f.name == IMAGES_FOLDER && inside(f, top))
                .map(|f| f.id.clone())
                .collect();
            let folders: Vec<DriveFile> =
                list.iter().filter(|f| inside(f, &subs)).cloned().collect();
            let new: Vec<String> = (subs.iter().chain(folders.iter().map(|f| &f.id)))
                .filter(|id| !asked.contains(id))
                .cloned()
                .collect();
            if new.is_empty() {
                break (subs, folders);
            }
            list.extend(self.s.drive.list_all(tok, &new)?);
            asked.extend(new);
        };
        // a folder known from last time may have been moved out of the vault
        let ours = |p: &String| {
            *p == self.folder || subs.contains(p) || folders.iter().any(|f| f.id == *p)
        };
        list.retain(|f| f.parents.is_empty() || f.parents.iter().any(ours));
        self.image_folders = folders
            .into_iter()
            .map(|f| ImageFolder {
                id: f.id,
                name: f.name,
            })
            .collect();
        self.image_folders.sort_by_key(|f| f.name.to_lowercase());
        let doc = |f: &DriveFile| {
            let id = f.name.strip_suffix(DOC_SUFFIX).filter(|_| !f.is_folder())?;
            Some((id.to_string(), f.clone()))
        };
        self.files = list.iter().filter_map(doc).collect();
        let in_root = self
            .files
            .iter()
            .filter(|(_, f)| f.parents.contains(&self.folder));
        self.in_root = in_root.map(|(id, _)| id.clone()).collect();
        self.images_folder = subs.into_iter().next();
        let mut idx: Vec<DriveFile> = list.into_iter().filter(|f| f.name == INDEX_NAME).collect();
        idx.sort_by_key(|f| std::cmp::Reverse(f.size));
        if idx.len() > 1 {
            self.warnings
                .push("Drive holds more than one index.sv: using the largest".into());
        }
        self.index_file = idx.into_iter().next();
        Ok(())
    }

    fn index_paths(&self) -> (PathBuf, PathBuf) {
        (self.dir.join("index.log"), self.dir.join("index.json"))
    }

    /// The index bytes: the local copy if Drive's version matches, else a fresh download.
    fn sync_index(&self, tok: &str) -> Result<Vec<u8>> {
        let (log_path, state_path) = self.index_paths();
        let Some(f) = &self.index_file else {
            return Ok(Vec::new());
        };
        if f.size > MAX_INDEX {
            return err("the index in Drive is too large");
        }
        let want = IndexState {
            file_id: f.id.clone(),
            version: f.version,
        };
        let have = std::fs::read(&state_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<IndexState>(&b).ok());
        if have.as_ref() == Some(&want)
            && let Ok(local) = std::fs::read(&log_path)
            && local.len() as u64 == f.size
        {
            return Ok(local);
        }
        let data = self.s.drive.download(tok, &f.id, f.size, &|_| {})?;
        self.save_index_copy(&data, f)?;
        Ok(data)
    }

    fn save_index_copy(&self, data: &[u8], f: &DriveFile) -> Result<()> {
        let (log_path, state_path) = self.index_paths();
        write_atomic(&log_path, data)?;
        write_atomic(
            &state_path,
            &serde_json::to_vec(&IndexState {
                file_id: f.id.clone(),
                version: f.version,
            })?,
        )
    }

    /// Append records to the index in Drive; returns the new index.
    // shortcut: Drive has no compare-and-swap, so two devices appending at the same moment
    // can drop one record; upgrade to per-device index files if several devices upload at once.
    fn append(&mut self, recs: &[&[u8]]) -> Result<Vec<u8>> {
        let tok = self.s.tok()?;
        self.list_drive(&tok)?; // pick up other devices' appends first
        let mut log = self.sync_index(&tok)?;
        for r in recs {
            log.extend_from_slice(&frame(r)?);
        }
        let f = match &self.index_file {
            Some(f) => self.s.drive.update(&tok, &f.id, &log)?,
            None => {
                let folder = self.folder.clone();
                self.s
                    .drive
                    .create(&tok, &folder, INDEX_NAME, &log, &|_| {})?
            }
        };
        self.save_index_copy(&log, &f)?;
        self.index_file = Some(f);
        Ok(log)
    }

    // ------------------------------------------------------------ loading

    /// Re-list Drive, bring the local index copy up to date and rebuild the document list
    /// and the in-memory search index.
    pub fn refresh(&mut self) -> Result<()> {
        self.warnings.clear();
        (self.files, self.index_file, self.records) = (HashMap::new(), None, Vec::new());
        (self.docs, self.wk_docs, self.chunks) = (Vec::new(), HashMap::new(), Vec::new());
        self.images.clear();
        self.old.clear();
        if self.s.offline {
            // The local copy of the index is all there is; trust its document list.
            let log = std::fs::read(self.index_paths().0).unwrap_or_default();
            self.load_index(&log);
            return Ok(());
        }
        let tok = self.s.tok()?;
        self.list_drive(&tok)?;
        let log = self.sync_index(&tok)?;
        self.load_index(&log);
        self.maybe_compact(&tok);
        if let Err(e) = self.tidy_images(&tok) {
            self.warnings
                .push(format!("could not move images into the Images folder: {e}"));
        }
        Ok(())
    }

    fn parse_index(&mut self, log: &[u8]) -> Vec<Record> {
        let mut records = Vec::new();
        let mut i = 0usize;
        while i + 4 <= log.len() {
            let n = u32::from_be_bytes([log[i], log[i + 1], log[i + 2], log[i + 3]]) as usize;
            let Some(raw) = log.get(i + 4..i + 4 + n) else {
                break;
            };
            i += 4 + n;
            if raw.len() < HEADER + WRAPPED_KEY_LEN {
                self.warnings.push("index: a record is too short".into());
                continue;
            }
            let doc = Uuid::from_slice(&raw[..16]).unwrap_or_default();
            records.push(Record {
                doc,
                op: raw[16],
                raw: raw.to_vec(),
            });
        }
        if i != log.len() {
            self.warnings
                .push("index: the file ends with a partial record".into());
        }
        records
    }

    fn load_index(&mut self, log: &[u8]) {
        let records = self.parse_index(log);
        // The latest record per document wins; a delete hides earlier adds.
        let mut latest = latest(&records);
        latest.sort_unstable_by_key(|&(_, k)| k);
        let mut blobs = Vec::new();
        for (doc, k) in latest {
            let r = &records[k];
            if r.op != OP_ADD {
                continue;
            }
            let id = doc.to_string();
            if !self.s.offline && !self.files.contains_key(&id) {
                self.warnings
                    .push(format!("document {id} is in the index but not in Drive"));
                continue;
            }
            match self.open_add(r) {
                Ok(b) => blobs.push((doc, k, b)),
                Err(e) => self.warnings.push(format!("index record for {doc}: {e}")),
            }
        }
        // An earlier version is hidden by a later record naming it (never by an earlier one,
        // so damaged records cannot hide each other).
        let at: HashMap<String, usize> =
            blobs.iter().map(|(d, k, _)| (d.to_string(), *k)).collect();
        let hidden: HashSet<String> = blobs
            .iter()
            .flat_map(|(_, k, b)| {
                b.versions
                    .iter()
                    .filter(|v| at.get(*v).is_some_and(|o| o < k))
            })
            .cloned()
            .collect();
        let (mut docs, mut wk, mut chunks) = (Vec::new(), HashMap::new(), Vec::new());
        let (mut images, mut old, mut versions) = (Vec::new(), HashMap::new(), Vec::new());
        for (doc, _, b) in blobs {
            let id = doc.to_string();
            let info = DocInfo {
                folder: self.folder_of(&id),
                doc_id: id.clone(),
                kind: Kind::of(&b.name).as_str(),
                name: b.name,
                size: b.size,
                mime: b.mime,
                created: b.created,
                chunks: b.chunks.len(),
                thumb: b.thumb,
                described: b.image.is_some(),
                versions: Vec::new(),
            };
            wk.insert(id.clone(), b.wk_doc);
            if hidden.contains(&id) {
                old.insert(id, info);
                continue;
            }
            images.extend(b.image.map(|v| (doc, v)));
            chunks.extend(b.chunks.into_iter().map(|c| Chunk {
                doc,
                passages: stored_passages(&c),
                text: c.text,
                vec: c.vec,
            }));
            docs.push(info);
            versions.push(b.versions);
        }
        for (d, ids) in docs.iter_mut().zip(versions) {
            d.versions = ids
                .iter()
                .filter_map(|v| old.get(v))
                .map(|o: &DocInfo| Version {
                    doc_id: o.doc_id.clone(),
                    size: o.size,
                    created: o.created,
                })
                .collect();
        }
        docs.sort_by_key(|d| std::cmp::Reverse(d.created));
        (self.docs, self.wk_docs, self.chunks, self.records) = (docs, wk, chunks, records);
        (self.images, self.old) = (images, old);
    }

    fn open_add(&self, r: &Record) -> Result<AddBlob> {
        Ok(serde_json::from_slice(&self.open_record(r)?)?)
    }

    fn open_record(&self, r: &Record) -> Result<Zeroizing<Vec<u8>>> {
        let doc = DocId(r.doc);
        let ver = u64::from(r.op);
        let wk = WrappedKey::from_bytes(&r.raw[HEADER..HEADER + WRAPPED_KEY_LEN])?;
        let key = self
            .amk
            .unwrap_emb_key(&Context::wrap_emb(&self.acc, &doc, ver, BV)?, &wk)?;
        let env = &r.raw[HEADER + WRAPPED_KEY_LEN..];
        let pt = key.open_bytes(
            &Context::emb(&self.acc, &doc, ver)?,
            env,
            MAX_RECORD_PLAINTEXT,
        )?;
        Ok(pt)
    }

    fn seal_record(&self, doc: Uuid, op: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        let d = DocId(doc);
        let ver = u64::from(op);
        let key = EmbKey::generate()?;
        let wk = self
            .amk
            .wrap_emb_key(&Context::wrap_emb(&self.acc, &d, ver, BV)?, &key)?;
        let env = key.seal_bytes(&Context::emb(&self.acc, &d, ver)?, plaintext)?;
        let mut rec = Vec::with_capacity(HEADER + WRAPPED_KEY_LEN + env.len());
        rec.extend_from_slice(doc.as_bytes());
        rec.push(op);
        rec.extend_from_slice(wk.as_bytes());
        rec.extend_from_slice(&env);
        Ok(rec)
    }

    /// Rewrite the index without dead records when deletes pile up. Best effort.
    /// During a sync: finish any clean-up an interrupted delete left behind.
    fn maybe_compact(&mut self, tok: &str) {
        if let Err(e) = self.compact(tok, &[]) {
            self.warnings.push(format!(
                "could not clean deleted documents from the index: {e}"
            ));
        }
    }

    /// Rewrite the index with only the live documents' records, here and in Drive, then
    /// delete Drive's older revisions of it: deleted documents' text and embeddings must
    /// not survive anywhere. `gone` are documents to drop now.
    fn compact(&mut self, tok: &str, gone: &[Uuid]) -> Result<()> {
        let mut live: Vec<usize> = latest(&self.records)
            .into_iter()
            .map(|(_, k)| k)
            .filter(|&k| self.records[k].op == OP_ADD && !gone.contains(&self.records[k].doc))
            .collect();
        let Some(idx) = self.index_file.clone() else {
            return Ok(());
        };
        if live.len() == self.records.len() {
            return Ok(());
        }
        live.sort_unstable();
        let mut log = Vec::new();
        for k in &live {
            log.extend_from_slice(&frame(&self.records[*k].raw)?);
        }
        let f = self.s.drive.update(tok, &idx.id, &log)?;
        self.save_index_copy(&log, &f)?;
        self.records = live.into_iter().map(|k| self.records[k].clone()).collect();
        self.index_file = Some(f);
        self.s.drive.purge_old_revisions(tok, &idx.id)
    }

    // ------------------------------------------------------------ documents

    /// Read, extract, chunk, embed, encrypt and upload a file.
    pub fn add_file(&mut self, path: &Path, progress: Progress) -> Result<AddResult> {
        let (name, data) = read_upload(path)?;
        self.add_bytes(&name, &data, progress)
    }

    pub fn add_bytes(&mut self, name: &str, data: &[u8], progress: Progress) -> Result<AddResult> {
        let p = self.upload(name, data, None, progress)?;
        self.commit_add(p, progress)
    }

    /// The slow part of adding a document: extract, embed, encrypt and upload it. Needs only
    /// `&self`, so other work can use the vault meanwhile; `commit_add` then lists it.
    /// An image goes into `folder` (an `ImageFolder` id), if given.
    pub fn upload(
        &self,
        name: &str,
        data: &[u8],
        folder: Option<&str>,
        progress: Progress,
    ) -> Result<PendingAdd> {
        self.upload_with(name, data, folder, Vec::new(), None, progress)
    }

    /// Upload `data` as the newest version of document `doc_id`, keeping up to
    /// `MAX_VERSIONS` earlier ones; `commit_add` then lists it in place of `doc_id`. Without
    /// `embed` it keeps `doc_id`'s search data (`reindex` replaces it later).
    pub fn upload_version(
        &self,
        doc_id: &str,
        data: &[u8],
        embed: bool,
        progress: Progress,
    ) -> Result<PendingAdd> {
        let d = self
            .docs
            .iter()
            .find(|d| d.doc_id == doc_id)
            .ok_or_else(|| Error("this file is no longer in your vault".into()))?;
        let versions = std::iter::once(doc_id.to_string())
            .chain(d.versions.iter().map(|v| v.doc_id.clone()))
            .take(MAX_VERSIONS)
            .collect();
        let analysis = if embed {
            None
        } else {
            Some(self.analysis_of(doc_id)?)
        };
        self.upload_with(
            &d.name,
            data,
            d.folder.as_deref(),
            versions,
            analysis,
            progress,
        )
    }

    fn upload_with(
        &self,
        name: &str,
        data: &[u8],
        folder: Option<&str>,
        versions: Vec<String>,
        analysis: Option<Analysis>,
        progress: Progress,
    ) -> Result<PendingAdd> {
        if data.len() as u64 > STREAM_MAX_PLAINTEXT {
            return err("file is larger than 100 MiB");
        }

        // 1. extract, chunk and embed (images: preview and CLIP vector), all on this device
        let a = match analysis {
            Some(a) => a,
            None => self.analyse(name, data, progress),
        };
        let note = a.note;

        // 2. encrypt the document, and its metadata + chunks as one index record
        progress("encrypting", None);
        let id = new_uuid()?;
        let doc = DocId(id);
        let dk = DocKey::generate()?;
        let doc_env = dk.seal_bytes(&Context::doc(&self.acc, &doc, VER)?, data)?;
        let wk_doc = b64(self
            .amk
            .wrap_doc_key(&Context::wrap_doc(&self.acc, &doc, VER, BV)?, &dk)?
            .as_bytes());
        drop(dk);
        let blob = Zeroizing::new(serde_json::to_vec(&AddBlob {
            name: name.to_string(),
            size: data.len() as u64,
            mime: mime_of(&ext_of(name)).to_string(),
            created: i64::try_from(now()).unwrap_or(0),
            wk_doc,
            model: a.model,
            chunks: a.chunks,
            image: a.image,
            thumb: a.thumb,
            versions,
        })?);
        let rec = self.seal_record(id, OP_ADD, &blob)?;

        // 3. upload the document; its record goes into the index in `commit_add`
        let tok = self.s.tok()?;
        let folder = if Kind::of(name) == Kind::Image {
            self.image_dest(&tok, folder)?
        } else {
            self.folder.clone()
        };
        let file = self.s.drive.create(
            &tok,
            &folder,
            &format!("{id}{DOC_SUFFIX}"),
            &doc_env,
            &|p| progress("uploading", Some(p)),
        )?;
        Ok(PendingAdd {
            id,
            file,
            rec,
            note,
        })
    }

    /// Extract, chunk and embed a document (images: preview and CLIP vector), all on this
    /// device.
    fn analyse(&self, name: &str, data: &[u8], progress: Progress) -> Analysis {
        let mut note = None;
        let mut emb = Vec::new();
        let (mut image, mut thumb) = (None, None);
        progress("extracting", None);
        if Kind::of(name) == Kind::Image {
            // shortcut: previews live in the index (about 20 KB each), so every device loads
            // them all; move them to their own Drive files if vaults grow past ~1,000 images.
            match local_ai::decode_image(data) {
                Err(e) => note = Some(format!("stored without a preview: {e}")),
                Ok(img) => {
                    thumb = local_ai::thumbnail(&img).ok().map(|t| b64(&t));
                    match self.clip_dir() {
                        Some(dir) => {
                            progress("embedding", None);
                            match local_ai::embed_image(dir, &img) {
                                Ok(v) => image = Some(v),
                                Err(e) => note = Some(format!("stored; found by name only: {e}")),
                            }
                        }
                        None => note = Some(
                            "stored; turn on the image vault in Images to find it by what it shows"
                                .to_string(),
                        ),
                    }
                }
            }
        } else {
            match extract::text(name, data) {
                Ok(None) => {
                    note = Some(
                        "stored; only TXT, MD, CSV, PDF, DOCX and XLSX files are searchable"
                            .to_string(),
                    )
                }
                Err(e) => note = Some(format!("stored but not searchable: {e}")),
                Ok(Some(text)) => {
                    progress("chunking", None);
                    let texts = rag::chunk(&text);
                    if texts.is_empty() {
                        note = Some("stored; the document has no text".to_string());
                    } else {
                        progress("embedding", None);
                        let parts: Vec<_> = texts.iter().map(|t| rag::chunk_passages(t)).collect();
                        let all: Vec<String> = texts
                            .iter()
                            .chain(parts.iter().flatten())
                            .cloned()
                            .collect();
                        match self.embed("search_document: ", &all) {
                            Ok(mut vecs) => {
                                let mut packed =
                                    vecs.split_off(texts.len()).into_iter().map(|v| pack(&v));
                                emb = texts
                                    .into_iter()
                                    .zip(vecs)
                                    .zip(&parts)
                                    .map(|((text, vec), p)| EmbChunk {
                                        text,
                                        vec,
                                        parts: packed.by_ref().take(p.len()).collect(),
                                    })
                                    .collect();
                            }
                            Err(e) => note = Some(format!("stored but not searchable: {e}")),
                        }
                    }
                }
            }
        }

        Analysis {
            model: if image.is_some() {
                local_ai::IMAGE_MODEL
            } else {
                self.embed_model()
            }
            .to_string(),
            chunks: emb,
            image,
            thumb,
            note,
        }
    }

    /// The search data of a listed document as it is, for a version that is not embedded
    /// again yet.
    fn analysis_of(&self, doc_id: &str) -> Result<Analysis> {
        let b = self.open_add(self.latest_record(doc_id)?)?;
        Ok(Analysis {
            model: b.model,
            chunks: b.chunks,
            image: b.image,
            thumb: b.thumb,
            note: None,
        })
    }

    fn latest_record(&self, doc_id: &str) -> Result<&Record> {
        let id = Uuid::parse_str(doc_id).map_err(|_| Error("invalid id".into()))?;
        latest(&self.records)
            .into_iter()
            .find(|&(d, _)| d == id)
            .map(|(_, k)| &self.records[k])
            .filter(|r| r.op == OP_ADD)
            .ok_or_else(|| Error("this file is no longer in your vault".into()))
    }

    /// Embed a listed document again from `data`, its current contents (a file saved in
    /// another app keeps its old search data until it is closed there); `commit_index` then
    /// saves the new search data in the index.
    pub fn reindex(&self, doc_id: &str, data: &[u8], progress: Progress) -> Result<PendingIndex> {
        let r = self.latest_record(doc_id)?;
        let mut b = self.open_add(r)?;
        let a = self.analyse(&b.name, data, progress);
        (b.model, b.chunks, b.image, b.thumb) = (a.model, a.chunks, a.image, a.thumb);
        let rec = self.seal_record(r.doc, OP_ADD, &Zeroizing::new(serde_json::to_vec(&b)?))?;
        Ok(PendingIndex {
            doc_id: doc_id.to_string(),
            rec,
            note: a.note,
        })
    }

    /// Save search data from `reindex`. Returns a note if the document is not searchable.
    pub fn commit_index(&mut self, p: PendingIndex, progress: Progress) -> Result<Option<String>> {
        // a record for a version replaced meanwhile would list that version again
        if !self.docs.iter().any(|d| d.doc_id == p.doc_id) {
            return err("this file was changed meanwhile: its search data stays as it was");
        }
        progress("indexing", None);
        let log = self.append(&[p.rec.as_slice()])?;
        self.load_index(&log);
        Ok(p.note)
    }

    pub fn commit_add(&mut self, p: PendingAdd, progress: Progress) -> Result<AddResult> {
        let mut added = self.commit_adds(vec![p], progress)?;
        added.pop().ok_or_else(|| Error("nothing to add".into()))
    }

    /// Append uploaded documents' records to the index, which lists them on every device.
    pub fn commit_adds(
        &mut self,
        pending: Vec<PendingAdd>,
        progress: Progress,
    ) -> Result<Vec<AddResult>> {
        progress("indexing", None);
        self.warnings.clear();
        let recs: Vec<&[u8]> = pending.iter().map(|p| p.rec.as_slice()).collect();
        let log = match self.append(&recs) {
            Ok(log) => log,
            Err(e) => {
                // no index records: do not leave orphans
                pending.into_iter().for_each(|p| self.discard_add(p));
                return Err(Error(format!("upload failed while saving the index: {e}")));
            }
        };
        for p in &pending {
            // Drive's listing can lag behind an upload
            (self.files.entry(p.id.to_string())).or_insert_with(|| p.file.clone());
        }
        self.load_index(&log);
        pending
            .into_iter()
            .map(|p| {
                let id = p.id.to_string();
                let doc = self.docs.iter().find(|d| d.doc_id == id).cloned();
                Ok(AddResult {
                    doc: doc.ok_or_else(|| {
                        Error("uploaded document is missing from the list".into())
                    })?,
                    note: p.note,
                })
            })
            .collect()
    }

    /// Delete an uploaded document that will not be committed (cancelled, or failed).
    pub fn discard_add(&self, p: PendingAdd) {
        if let Ok(tok) = self.s.tok() {
            let _ = self.s.drive.delete(&tok, &p.file.id);
        }
    }

    /// Download and decrypt a document: (name, mime, plaintext).
    pub fn read(
        &self,
        doc_id: &str,
        progress: Progress,
    ) -> Result<(String, String, Zeroizing<Vec<u8>>)> {
        let info = self
            .docs
            .iter()
            .find(|d| d.doc_id == doc_id)
            .or_else(|| self.old.get(doc_id))
            .ok_or_else(|| Error("no such document".into()))?;
        if self.s.offline {
            return err(OFFLINE);
        }
        let (wk, file) = self
            .wk_docs
            .get(doc_id)
            .zip(self.files.get(doc_id))
            .ok_or_else(|| Error("no such document".into()))?;
        let doc = DocId(Uuid::parse_str(doc_id).map_err(|_| Error("invalid id".into()))?);
        let tok = self.s.tok()?;
        let env = self.s.drive.download(&tok, &file.id, file.size, &|p| {
            progress("downloading", Some(p))
        })?;
        progress("decrypting", None);
        let w = WrappedKey::from_bytes(&unb64(wk)?)?;
        let dk = self
            .amk
            .unwrap_doc_key(&Context::wrap_doc(&self.acc, &doc, VER, BV)?, &w)?;
        let pt = dk.open_bytes(
            &Context::doc(&self.acc, &doc, VER)?,
            &env,
            STREAM_MAX_PLAINTEXT,
        )?;
        Ok((info.name.clone(), info.mime.clone(), pt))
    }

    /// Text for the viewer: the file itself for text files, extracted text for PDF/DOCX.
    pub fn read_text(&self, doc_id: &str, progress: Progress) -> Result<String> {
        let (name, _, pt) = self.read(doc_id, progress)?;
        extract::text(&name, &pt)?
            .ok_or_else(|| Error("this file type has no text view: use Save".into()))
    }

    /// Delete documents: their files, then their text and embeddings. `step` hears the stage
    /// and how many files are removed so far.
    pub fn delete(&mut self, doc_ids: &[String], step: &dyn Fn(&'static str, usize)) -> Result<()> {
        let tok = self.s.tok()?;
        // with their earlier versions and any draft
        let mut all = doc_ids.to_vec();
        for d in self.docs.iter().filter(|d| doc_ids.contains(&d.doc_id)) {
            all.extend(d.versions.iter().map(|v| v.doc_id.clone()));
        }
        for id in doc_ids {
            let _ = self.remove_draft(id);
        }
        let ids = all
            .iter()
            .map(|d| Uuid::parse_str(d).map_err(|_| Error("invalid id".into())))
            .collect::<Result<Vec<Uuid>>>()?;
        // 1. the encrypted files, permanently; a document whose file stays is left as it is
        step("removing", 0);
        let (with_file, mut gone): (Vec<Uuid>, Vec<Uuid>) = ids
            .into_iter()
            .partition(|id| self.files.contains_key(&id.to_string()));
        let files: Vec<&str> = with_file
            .iter()
            .map(|id| self.files[&id.to_string()].id.as_str())
            .collect();
        let removed = self
            .s
            .drive
            .delete_many(&tok, &files, &|n| step("removing", n));
        let mut failed = None;
        for (id, r) in with_file.into_iter().zip(removed) {
            match r {
                Ok(()) => gone.push(id),
                Err(e) => failed = Some(e),
            }
        }
        // 2. their text and embeddings: rewrite the index once without them, and delete its
        //    older revisions
        if !gone.is_empty() {
            step("erasing", doc_ids.len());
            self.warnings.clear();
            self.list_drive(&tok)?; // pick up other devices' changes first
            let log = self.sync_index(&tok)?;
            self.records = self.parse_index(&log);
            let erased = self.compact(&tok, &gone);
            let log = self.sync_index(&tok)?; // the local copy just written
            self.load_index(&log);
            erased?;
        }
        failed.map_or(Ok(()), Err)
    }

    /// Delete earlier versions that no listed document keeps any more. Best effort.
    pub fn prune_versions(&mut self) -> Result<()> {
        let kept: HashSet<&str> = (self.docs.iter())
            .flat_map(|d| d.versions.iter().map(|v| v.doc_id.as_str()))
            .collect();
        let stale: Vec<String> = (self.old.keys())
            .filter(|k| !kept.contains(k.as_str()))
            .cloned()
            .collect();
        if stale.is_empty() {
            return Ok(());
        }
        self.delete(&stale, &|_, _| ())
    }

    /// The listed document that `doc_id` is, or is an earlier version of.
    pub fn current_of(&self, doc_id: &str) -> Option<&DocInfo> {
        (self.docs.iter())
            .find(|d| d.doc_id == doc_id || d.versions.iter().any(|v| v.doc_id == doc_id))
    }

    fn draft_path(&self, doc_id: &str) -> Result<PathBuf> {
        let id = Uuid::parse_str(doc_id).map_err(|_| Error("invalid id".into()))?;
        Ok(self.dir.join("drafts").join(format!("{id}.draft")))
    }

    /// Keep unsaved spreadsheet edits on this device, encrypted with the vault's key, until
    /// they are saved to Drive. No edits removes the draft.
    pub fn save_draft(&self, doc_id: &str, name: &str, edits: &[crate::sheet::Edit]) -> Result<()> {
        if edits.is_empty() {
            return self.remove_draft(doc_id);
        }
        let path = self.draft_path(doc_id)?;
        let draft = Draft {
            doc_id: doc_id.to_string(),
            name: name.to_string(),
            edits: edits.to_vec(),
            saved: i64::try_from(now()).unwrap_or(0),
        };
        let plain = Zeroizing::new(serde_json::to_vec(&draft)?);
        let doc = Uuid::parse_str(doc_id).map_err(|_| Error("invalid id".into()))?;
        write_atomic(&path, &self.seal_record(doc, OP_DRAFT, &plain)?)
    }

    pub fn remove_draft(&self, doc_id: &str) -> Result<()> {
        match std::fs::remove_file(self.draft_path(doc_id)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// Drafts on this device. One that cannot be read is left where it is.
    pub fn drafts(&self) -> Vec<Draft> {
        let Ok(dir) = std::fs::read_dir(self.dir.join("drafts")) else {
            return Vec::new();
        };
        let mut out: Vec<Draft> = dir
            .flatten()
            .filter(|f| f.path().extension().is_some_and(|e| e == "draft"))
            .filter_map(|f| {
                let raw = std::fs::read(f.path()).ok()?;
                if raw.len() < HEADER + WRAPPED_KEY_LEN || raw[16] != OP_DRAFT {
                    return None;
                }
                let doc = Uuid::from_slice(&raw[..16]).ok()?;
                let r = Record {
                    doc,
                    op: OP_DRAFT,
                    raw,
                };
                let d: Draft = serde_json::from_slice(&self.open_record(&r).ok()?).ok()?;
                (d.doc_id == doc.to_string()).then_some(d)
            })
            .collect();
        out.sort_by_key(|d| d.saved);
        out
    }

    /// Make the passage vectors these chunks lack (documents added before version 0.1.10). They
    /// are kept until the next sync.
    fn need_passages(&self, chunks: &[usize]) -> Result<()> {
        for c in chunks.iter().map(|&i| &self.chunks[i]) {
            if c.passages.get().is_none() {
                let v = self.embed("search_document: ", &rag::chunk_passages(&c.text))?;
                let _ = c.passages.set(v); // another question may have been first
            }
        }
        Ok(())
    }

    /// Answer from the best `rag::TOP_K` chunks across all indexed documents. `step` as in `local_ai::chat`
    /// (Ollama's answers arrive whole).
    pub fn ask(
        &self,
        question: &str,
        model: &str,
        step: &mut dyn FnMut(Step) -> bool,
    ) -> Result<Answer> {
        let start = Instant::now();
        if self.chunks.is_empty() {
            return err("no searchable documents yet: add a TXT, MD, CSV, PDF or DOCX file first");
        }
        let q = self.embed("search_query: ", &[question.to_string()])?;
        let q = q
            .first()
            .ok_or_else(|| Error("no query embedding".into()))?;
        let embed_ms = local_ai::ms(start);
        let at = Instant::now();
        let hits = rag::top_k(q, self.chunks.iter().map(|c| c.vec.as_slice()), rag::TOP_K);
        let ranked: Vec<usize> = hits.iter().map(|h| h.0).collect();
        let contexts = match rag::PASSAGES {
            Some(n) => {
                self.need_passages(&ranked)?;
                rag::closest_passages(q, &hits, n, |i| {
                    let c = &self.chunks[i];
                    (c.doc, &c.text, c.passages.get().map_or(&[], Vec::as_slice))
                })
            }
            None => rag::excerpts(&ranked, |i| {
                (self.chunks[i].doc, self.chunks[i].text.clone())
            }),
        };
        let search_ms = local_ai::ms(at);
        let at = Instant::now();
        let contexts: Vec<&str> = contexts.iter().map(String::as_str).collect();
        let prompt = rag::build_prompt(&contexts, question);
        let prompt_ms = local_ai::ms(at);
        let before = local_ai::ms(start);
        let (answer, t) = match (&self.s.ep.models, local_ai::chat_model(model)) {
            (Some(dir), Some(m)) => {
                local_ai::chat(&local_ai::path(dir, &m), rag::SYSTEM_PROMPT, &prompt, step)?
            }
            _ => (self.ollama.chat(model, &prompt)?, Timing::default()),
        };
        let timing = Timing {
            embed_ms,
            search_ms,
            prompt_ms,
            first_token_ms: if t.answer_tokens > 0 {
                before + t.first_token_ms
            } else {
                0.0
            },
            total_ms: local_ai::ms(start),
            peak_mb: local_ai::peak_mb(),
            ..t
        };
        let sources = hits
            .iter()
            .map(|(i, score)| {
                let c = &self.chunks[*i];
                let name = self
                    .docs
                    .iter()
                    .find(|d| d.doc_id == c.doc.to_string())
                    .map_or("?", |d| d.name.as_str());
                Source {
                    doc_id: c.doc.to_string(),
                    name: name.to_string(),
                    score: *score,
                    excerpt: c.text.chars().take(240).collect(),
                }
            })
            .collect();
        Ok(Answer {
            answer,
            sources,
            timing,
        })
    }

    /// Images ranked for `query`: names that contain it first, then pictures CLIP thinks it
    /// describes (scores within `WINDOW` of the best, and at least `FLOOR`). Empty query: all.
    pub fn search_images(&self, query: &str) -> Result<Vec<String>> {
        const FLOOR: f32 = 0.18;
        const WINDOW: f32 = 0.06;
        let all = self.docs.iter().filter(|d| d.kind == "image");
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return Ok(all.map(|d| d.doc_id.clone()).collect());
        }
        let mut hits: Vec<(String, f32)> = all
            .clone()
            .filter(|d| d.name.to_lowercase().contains(&q))
            .map(|d| (d.doc_id.clone(), 2.0))
            .collect();
        if let (Some(dir), false) = (self.clip_dir(), self.images.is_empty()) {
            let t = local_ai::embed_image_query(dir, query.trim())?;
            let scored: Vec<(Uuid, f32)> = self
                .images
                .iter()
                .map(|(id, v)| (*id, v.iter().zip(&t).map(|(a, b)| a * b).sum()))
                .collect();
            let best = scored.iter().map(|s| s.1).fold(f32::MIN, f32::max);
            for (id, score) in scored {
                let id = id.to_string();
                if score >= FLOOR.max(best - WINDOW) && !hits.iter().any(|h| h.0 == id) {
                    hits.push((id, score));
                }
            }
        }
        hits.sort_by(|a, b| b.1.total_cmp(&a.1));
        Ok(hits.into_iter().map(|h| h.0).collect())
    }

    /// The models folder, if image search is on (its files are downloaded).
    fn clip_dir(&self) -> Option<&Path> {
        let dir = self.s.ep.models.as_deref()?;
        local_ai::CLIP
            .iter()
            .all(|m| local_ai::ready(dir, m))
            .then_some(dir)
    }

    pub fn models(&self) -> Result<Vec<String>> {
        self.ollama.models()
    }

    /// The app's own search model once it is downloaded, whichever engine answers; else
    /// Ollama's. Both are nomic-embed-text v1.5, so their vectors are comparable.
    fn builtin_embed(&self) -> Option<PathBuf> {
        let dir = self.s.ep.models.as_deref()?;
        local_ai::ready(dir, &local_ai::EMBED).then(|| local_ai::path(dir, &local_ai::EMBED))
    }

    fn embed(&self, prefix: &str, texts: &[String]) -> Result<Vec<Vec<f32>>> {
        match self.builtin_embed() {
            Some(file) => local_ai::embed(&file, prefix, texts),
            None => self.ollama.embed(prefix, texts),
        }
    }

    fn embed_model(&self) -> &'static str {
        if self.builtin_embed().is_some() {
            local_ai::EMBED_MODEL
        } else {
            rag::EMBED_MODEL
        }
    }

    /// The Images subfolder's id, made on first use.
    fn images_folder(&self, tok: &str) -> Result<String> {
        if let Some(f) = &self.images_folder {
            return Ok(f.clone());
        }
        let found = self.s.drive.subfolders(tok, &self.folder, IMAGES_FOLDER)?;
        match found.into_iter().next() {
            Some(f) => Ok(f),
            None => self
                .s
                .drive
                .create_subfolder(tok, &self.folder, IMAGES_FOLDER),
        }
    }

    /// The user's image folders, by name (empty offline: they are only in Drive).
    pub fn image_folders(&self) -> &[ImageFolder] {
        &self.image_folders
    }

    fn folder_of(&self, doc_id: &str) -> Option<String> {
        let parent = self.files.get(doc_id)?.parents.first()?;
        self.image_folders
            .iter()
            .find(|f| f.id == *parent)
            .map(|f| f.id.clone())
    }

    /// The Drive folder for an image: one of the user's folders, or Images itself.
    fn image_dest(&self, tok: &str, folder: Option<&str>) -> Result<String> {
        match folder {
            None => self.images_folder(tok),
            Some(id) if self.image_folders.iter().any(|f| f.id == id) => Ok(id.to_string()),
            Some(_) => err("that folder no longer exists: refresh and try again"),
        }
    }

    /// Make a folder for images. Its name is readable in Google Drive.
    pub fn create_image_folder(&mut self, name: &str) -> Result<ImageFolder> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
            return err("choose a folder name of 1 to 60 characters");
        }
        let tok = self.s.tok()?;
        self.list_drive(&tok)?; // pick up folders made on other devices
        let same = |f: &ImageFolder| f.name.to_lowercase() == name.to_lowercase();
        if self.image_folders.iter().any(same) {
            return err(format!("there is already a folder called {name}"));
        }
        let parent = self.images_folder(&tok)?;
        let folder = ImageFolder {
            id: self.s.drive.create_subfolder(&tok, &parent, name)?,
            name: name.to_string(),
        };
        self.images_folder = Some(parent);
        self.image_folders.push(folder.clone());
        self.image_folders.sort_by_key(|f| f.name.to_lowercase());
        Ok(folder)
    }

    /// Move an image into one of the user's folders, or (`None`) out of them.
    pub fn move_image(&mut self, doc_id: &str, folder: Option<&str>) -> Result<()> {
        let tok = self.s.tok()?;
        let to = self.image_dest(&tok, folder)?;
        let info = self
            .docs
            .iter_mut()
            .find(|d| d.doc_id == doc_id && d.kind == "image")
            .ok_or_else(|| Error("no such image".into()))?;
        let file = self
            .files
            .get_mut(doc_id)
            .ok_or_else(|| Error("no such image".into()))?;
        let from = file.parents.first().cloned().unwrap_or_default();
        if from != to {
            self.s.drive.move_file(&tok, &file.id, &from, &to)?;
            file.parents = vec![to];
            self.in_root.remove(doc_id);
        }
        info.folder = folder.map(str::to_string);
        Ok(())
    }

    /// Images stored in the vault folder itself (by earlier versions) move into Images.
    fn tidy_images(&mut self, tok: &str) -> Result<()> {
        let loose: Vec<String> = self
            .docs
            .iter()
            .filter(|d| d.kind == "image" && self.in_root.contains(&d.doc_id))
            .map(|d| d.doc_id.clone())
            .collect();
        if loose.is_empty() {
            return Ok(());
        }
        let to = self.images_folder(tok)?;
        for id in loose {
            if let Some(f) = self.files.get_mut(&id) {
                self.s.drive.move_file(tok, &f.id, &self.folder, &to)?;
                f.parents = vec![to.clone()];
                self.in_root.remove(&id);
            }
        }
        self.images_folder = Some(to);
        Ok(())
    }

    /// Records in the account index, including delete markers (tests and diagnostics).
    pub fn index_records(&self) -> usize {
        self.records.len()
    }
}

/// `vault.sv` in the vault folder, if there is one.
fn load_bundle(
    drive: &Drive,
    tok: &str,
    folder: Option<&str>,
) -> Result<Option<(DriveFile, Bundle)>> {
    Ok(match folder {
        None => None,
        Some(f) => match drive
            .list(tok, f)?
            .into_iter()
            .find(|x| x.name == BUNDLE_NAME)
        {
            None => None,
            Some(file) => {
                if file.size > MAX_BUNDLE {
                    return err("vault.sv in Drive is too large");
                }
                let b: Bundle =
                    serde_json::from_slice(&drive.download(tok, &file.id, file.size, &|_| {})?)
                        .map_err(|_| Error("vault.sv in Drive is damaged".into()))?;
                Some((file, b))
            }
        },
    })
}

/// Index of the last record for each document.
fn latest(records: &[Record]) -> Vec<(Uuid, usize)> {
    let mut m: HashMap<Uuid, usize> = HashMap::new();
    for (k, r) in records.iter().enumerate() {
        m.insert(r.doc, k);
    }
    m.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passage_vectors_survive_the_index() {
        let text = vec!["word"; 120].join(" ");
        let n = rag::chunk_passages(&text).len();
        let v = [0.5f32, -0.25, 0.1, -0.9];
        assert!(rag::cosine(&v, &unpack(&pack(&v)).unwrap()) > 0.999);
        let chunk = |n| EmbChunk {
            text: text.clone(),
            vec: v.to_vec(),
            parts: vec![pack(&v); n],
        };
        assert_eq!(stored_passages(&chunk(n)).get().map(Vec::len), Some(n));
        // an older record, or text split another way: made again when a question needs them
        assert!(stored_passages(&chunk(0)).get().is_none());
        assert!(stored_passages(&chunk(n + 1)).get().is_none());
        let old: EmbChunk = serde_json::from_str(r#"{"text":"a","vec":[1.0]}"#).unwrap();
        assert!(old.parts.is_empty());
    }
}
