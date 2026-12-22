//! Files opened in other apps (Excel, Word, a PDF reader…). Each gets a decrypted copy in a
//! folder of its own under `root`; every save there is handed back to be uploaded as a new
//! version, and the copy is deleted once the file is closed. `step` is called about once a
//! second and says what to do; the caller uploads and reports back with `uploaded`/`failed`.
//! A note beside each copy (`META`) says whose it is and which version it holds, so copies
//! left by a crash, or by closing SecureVault first, are picked up again (`adopt`).
//!
//! While a file is open its copy is plaintext on this device, readable by programs running as
//! this user, and the other app may keep its own copies (Excel's AutoRecover). Deleting it
//! afterwards is best effort: an SSD does not promise the old bytes are gone.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Result;

/// A save is uploaded once the file has stopped changing for this long (apps write in steps).
const SETTLE: Duration = Duration::from_secs(2);
/// After a failed upload, try again after this long.
const RETRY: Duration = Duration::from_secs(30);
/// Apps replace the file when they save; gone for longer than this, it is gone.
const GONE: Duration = Duration::from_secs(15);
/// The note beside each copy. Apps ignore it; lock files start with `~$` or `.~lock.`.
const META: &str = ".securevault-open.json";

pub struct Workspace {
    root: PathBuf,
    /// The vault's account (its email): copies of other accounts are left alone.
    account: String,
    files: Vec<Open>,
    next: u64,
}

#[derive(Serialize, Deserialize)]
struct Meta {
    account: String,
    doc_id: String,
    name: String,
    synced: [u8; 32],
    /// Saves were uploaded without new search data (see `Action::Closed`).
    dirty: bool,
}

struct Open {
    id: u64,
    /// The version the copy was last downloaded from or uploaded as.
    doc_id: String,
    name: String,
    path: PathBuf,
    synced: [u8; 32],
    seen: Option<(SystemTime, u64)>,
    /// A change seen and not uploaded yet: since when the file looks like this.
    changed: Option<Instant>,
    missing: Option<Instant>,
    retry: Option<Instant>,
    uploading: bool,
    /// An Office or LibreOffice lock file was seen: its app has the file open, and closing
    /// it there ends the editing. Apps without lock files end with `done`.
    locked_once: bool,
    done: bool,
    dirty: bool,
    info: Info,
}

impl Open {
    fn write_meta(&self, account: &str) -> std::io::Result<()> {
        let m = Meta {
            account: account.to_string(),
            doc_id: self.doc_id.clone(),
            name: self.name.clone(),
            synced: self.synced,
            dirty: self.dirty,
        };
        let dir = self.path.parent().unwrap_or(Path::new("."));
        std::fs::write(dir.join(META), serde_json::to_vec(&m)?)
    }
}

/// One open file, for the UI.
#[derive(Debug, Clone, Serialize)]
pub struct Info {
    pub id: u64,
    pub doc_id: String,
    pub name: String,
    /// "open", "saving", "saved" or "error".
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// When the last save was uploaded (seconds since 1970).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_at: Option<u64>,
}

pub enum Action {
    /// Upload `data` as the newest version of `doc_id`, then call `uploaded` or `failed`.
    Upload {
        id: u64,
        doc_id: String,
        name: String,
        data: Zeroizing<Vec<u8>>,
        hash: [u8; 32],
    },
    /// Closed, and its copy deleted. `data` is its last contents if saves were uploaded
    /// meanwhile: embed it for search as version `doc_id`.
    Closed {
        id: u64,
        doc_id: String,
        name: String,
        data: Option<Zeroizing<Vec<u8>>>,
    },
}

impl Workspace {
    pub fn new(root: PathBuf, account: &str) -> Self {
        Workspace {
            root,
            account: account.to_string(),
            files: Vec::new(),
            next: 1,
        }
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    pub fn list(&self) -> Vec<Info> {
        self.files.iter().map(|f| f.info.clone()).collect()
    }

    /// Saves are being uploaded, or seen and not uploaded yet.
    pub fn busy(&self) -> bool {
        (self.files.iter()).any(|f| f.uploading || (f.changed.is_some() && f.retry.is_none()))
    }

    /// Put a decrypted copy of a document in a folder of its own; returns its path. A
    /// document already open here keeps its copy, which may hold saves not uploaded yet.
    pub fn add(&mut self, doc_id: &str, name: &str, data: &[u8]) -> Result<PathBuf> {
        if let Some(f) = self.files.iter_mut().find(|f| f.doc_id == doc_id) {
            f.done = false;
            return Ok(f.path.clone());
        }
        let dir = self.root.join(crate::new_uuid()?.simple().to_string());
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(safe_name(name));
        let account = self.account.clone();
        let f = self.push(doc_id, name, path.clone(), sha256(data));
        match (f.write_meta(&account)).and_then(|_| std::fs::write(&path, data)) {
            Ok(()) => f.seen = stamp(&path),
            Err(e) => {
                self.files.pop();
                let _ = std::fs::remove_dir_all(&dir);
                return Err(e.into());
            }
        }
        Ok(path)
    }

    /// Take up this account's copies left by an earlier run: saves made since are uploaded,
    /// and each is closed (and deleted) once no app has it open. Returns how many.
    pub fn adopt(&mut self) -> usize {
        let Ok(dirs) = std::fs::read_dir(&self.root) else {
            return 0;
        };
        let mut n = 0;
        for dir in dirs.flatten().map(|e| e.path()) {
            if (self.files.iter()).any(|f| f.path.parent() == Some(dir.as_path())) {
                continue;
            }
            let meta = std::fs::read(dir.join(META)).ok();
            let Some(m) = meta.and_then(|b| serde_json::from_slice::<Meta>(&b).ok()) else {
                continue; // not ours to judge: left as it is
            };
            if m.account != self.account {
                continue;
            }
            let path = dir.join(safe_name(&m.name));
            if !path.exists() {
                let _ = std::fs::remove_dir_all(&dir);
                continue;
            }
            let f = self.push(&m.doc_id, &m.name, path, m.synced);
            // no lock file, no app has it open: closed once its saves are uploaded
            (f.locked_once, f.dirty) = (true, m.dirty);
            n += 1;
        }
        n
    }

    fn push(&mut self, doc_id: &str, name: &str, path: PathBuf, synced: [u8; 32]) -> &mut Open {
        let id = self.next;
        self.next += 1;
        self.files.push(Open {
            id,
            doc_id: doc_id.to_string(),
            name: name.to_string(),
            seen: None,
            path,
            synced,
            changed: None,
            missing: None,
            retry: None,
            uploading: false,
            locked_once: false,
            done: false,
            dirty: false,
            info: Info {
                id,
                doc_id: doc_id.to_string(),
                name: name.to_string(),
                state: "open",
                message: None,
                saved_at: None,
            },
        });
        let last = self.files.len() - 1;
        &mut self.files[last]
    }

    pub fn path(&self, id: u64) -> Option<PathBuf> {
        self.files
            .iter()
            .find(|f| f.id == id)
            .map(|f| f.path.clone())
    }

    /// Finished with a file: its last saves are uploaded, then its copy is deleted.
    pub fn done(&mut self, id: u64) {
        if let Some(f) = self.files.iter_mut().find(|f| f.id == id) {
            f.done = true;
        }
    }

    /// Look at every open file once.
    pub fn step(&mut self, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.files.len() {
            let f = &mut self.files[i];
            if f.uploading {
                i += 1;
                continue;
            }
            let dir = f.path.parent().map(Path::to_path_buf).unwrap_or_default();
            let lock = has_lock_file(&dir);
            f.locked_once |= lock;
            match stamp(&f.path) {
                None if f.done => {
                    // gone, and the user is finished with it: nothing left to upload
                    let _ = std::fs::remove_dir_all(&dir);
                    let f = self.files.remove(i);
                    out.push(Action::Closed {
                        id: f.id,
                        doc_id: f.doc_id,
                        name: f.name,
                        data: None,
                    });
                    continue;
                }
                None => {
                    let since = *f.missing.get_or_insert(now);
                    if now.duration_since(since) >= GONE {
                        f.info.state = "error";
                        f.info.message = Some("its copy on this computer is gone".into());
                    }
                    i += 1;
                    continue;
                }
                Some(s) => {
                    f.missing = None;
                    if f.seen != Some(s) {
                        f.seen = Some(s);
                        f.changed = Some(now);
                    }
                }
            }
            let settled = f.changed.is_some_and(|t| now.duration_since(t) >= SETTLE);
            let waiting = f.retry.is_some_and(|t| now < t);
            if settled && !waiting {
                // an app may still hold it: try again next time
                if let Ok(data) = std::fs::read(&f.path).map(Zeroizing::new) {
                    let hash = sha256(&data);
                    if hash == f.synced {
                        f.changed = None;
                    } else {
                        f.uploading = true;
                        f.info.state = "saving";
                        f.info.message = None;
                        out.push(Action::Upload {
                            id: f.id,
                            doc_id: f.doc_id.clone(),
                            name: f.name.clone(),
                            data,
                            hash,
                        });
                        i += 1;
                        continue;
                    }
                }
            }
            let closed = f.done || (f.locked_once && !lock);
            if closed && f.changed.is_none() {
                let data = f
                    .dirty
                    .then(|| std::fs::read(&f.path).ok().map(Zeroizing::new));
                remove_copy(&dir, &f.path);
                let f = self.files.remove(i);
                out.push(Action::Closed {
                    id: f.id,
                    doc_id: f.doc_id,
                    name: f.name,
                    data: data.flatten(),
                });
                continue;
            }
            i += 1;
        }
        out
    }

    /// The upload of `hash` worked: the copy now matches version `doc_id`.
    pub fn uploaded(&mut self, id: u64, doc_id: &str, hash: [u8; 32], at: u64) {
        if let Some(f) = self.files.iter_mut().find(|f| f.id == id) {
            (f.uploading, f.retry, f.synced, f.dirty) = (false, None, hash, true);
            f.doc_id = doc_id.to_string();
            // shortcut: if the note cannot be written, a crash uploads this save again
            let _ = f.write_meta(&self.account);
            if stamp(&f.path) == f.seen && sha256_file(&f.path) == Some(hash) {
                f.changed = None; // else saved again meanwhile: the next step uploads that
            }
            f.info.doc_id = doc_id.to_string();
            (f.info.state, f.info.message, f.info.saved_at) = ("saved", None, Some(at));
        }
    }

    pub fn failed(&mut self, id: u64, message: String, now: Instant) {
        if let Some(f) = self.files.iter_mut().find(|f| f.id == id) {
            (f.uploading, f.retry) = (false, Some(now + RETRY));
            (f.info.state, f.info.message) = ("error", Some(message));
        }
    }
}

fn stamp(path: &Path) -> Option<(SystemTime, u64)> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len()))
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn sha256_file(path: &Path) -> Option<[u8; 32]> {
    std::fs::read(path).ok().map(|d| sha256(&Zeroizing::new(d)))
}

/// Office writes `~$name` beside a file it has open, LibreOffice `.~lock.name#`. Each copy
/// has a folder to itself, so any such file there is this file's.
fn has_lock_file(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|d| {
        d.flatten().any(|e| {
            let n = e.file_name();
            let n = n.to_string_lossy();
            n.starts_with("~$") || n.starts_with(".~lock.")
        })
    })
}

/// Overwrite the copy, then delete its folder (with any temporary files the app left).
fn remove_copy(dir: &Path, path: &Path) {
    if let Ok(len) = std::fs::metadata(path).map(|m| m.len()) {
        let _ = std::fs::write(path, vec![0u8; len as usize]);
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// A document's name as a file name Windows accepts. Names come from the vault, which other
/// devices write: no folders, no reserved names.
pub fn safe_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let mut s: String = last
        .chars()
        .map(|c| {
            if c.is_control() || "<>:\"|?*".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    s = s.trim().trim_end_matches(['.', ' ']).to_string();
    let stem = s.split('.').next().unwrap_or_default().to_ascii_uppercase();
    let reserved = ["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str())
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit());
    if s.is_empty() || s == ".." || s == META {
        s = "file".into();
    }
    if reserved {
        s.insert(0, '_');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "me@example.com";

    fn ws(name: &str) -> Workspace {
        let root = std::env::temp_dir().join(format!("sv-ws-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        Workspace::new(root, ME)
    }

    fn uploads(a: &[Action]) -> Vec<(String, Vec<u8>)> {
        a.iter()
            .filter_map(|a| match a {
                Action::Upload { doc_id, data, .. } => Some((doc_id.clone(), data.to_vec())),
                _ => None,
            })
            .collect()
    }

    fn closed(a: &[Action]) -> bool {
        a.iter().any(|a| matches!(a, Action::Closed { .. }))
    }

    #[test]
    fn saves_are_uploaded_once_settled() {
        let mut w = ws("save");
        let t = Instant::now();
        let p = w.add("d1", "Budget.xlsx", b"v1").unwrap();
        assert_eq!(p.file_name().unwrap(), "Budget.xlsx");
        assert_eq!(std::fs::read(&p).unwrap(), b"v1");
        assert!(w.step(t).is_empty(), "nothing changed");

        std::fs::write(&p, b"v2!").unwrap();
        assert!(uploads(&w.step(t + SETTLE)).is_empty(), "a change is seen");
        assert!(w.busy());
        let almost = t + SETTLE * 2 - Duration::from_millis(1);
        assert!(uploads(&w.step(almost)).is_empty(), "still settling");
        let a = w.step(t + SETTLE * 2);
        assert_eq!(uploads(&a), [("d1".to_string(), b"v2!".to_vec())]);
        let Action::Upload { id, hash, .. } = &a[0] else {
            panic!()
        };
        assert!(w.step(t + SETTLE * 3).is_empty(), "one upload at a time");
        w.uploaded(*id, "d2", *hash, 99);
        assert_eq!(
            (w.list()[0].state, w.list()[0].doc_id.as_str()),
            ("saved", "d2")
        );
        assert!(w.step(t + SETTLE * 4).is_empty(), "uploaded: nothing more");
        assert!(!w.busy());

        // written again with the same bytes: nothing to upload
        std::fs::write(&p, b"v2!").unwrap();
        w.step(t + SETTLE * 5);
        assert!(uploads(&w.step(t + SETTLE * 7)).is_empty());

        // the same document again: the same copy
        assert_eq!(w.add("d2", "Budget.xlsx", b"ignored").unwrap(), p);
        assert_eq!(w.list().len(), 1);
    }

    #[test]
    fn closing_in_the_app_uploads_then_deletes_the_copy() {
        let mut w = ws("close");
        let t = Instant::now();
        let p = w.add("d1", "Notes.docx", b"a").unwrap();
        let dir = p.parent().unwrap().to_path_buf();
        let lock = dir.join("~$Notes.docx");
        std::fs::write(&lock, b"owner").unwrap();
        w.step(t);
        std::fs::write(&p, b"abc").unwrap();
        std::fs::remove_file(&lock).unwrap(); // saved, then closed
        let a = w.step(t + SETTLE);
        assert!(!closed(&a) && dir.exists(), "the change is uploaded first");
        let a = w.step(t + SETTLE * 2);
        let Action::Upload { id, hash, .. } = &a[0] else {
            panic!()
        };
        assert!(dir.exists());
        w.uploaded(*id, "d2", *hash, 1);
        let a = w.step(t + SETTLE * 3);
        let Some(Action::Closed { doc_id, data, .. }) = a.first() else {
            panic!()
        };
        assert_eq!(doc_id, "d2");
        assert_eq!(data.as_deref().map(|d| d.as_slice()), Some(&b"abc"[..]));
        assert!(!dir.exists(), "copy deleted");
        assert!(w.list().is_empty());
    }

    #[test]
    fn apps_without_lock_files_end_with_done() {
        let mut w = ws("done");
        let t = Instant::now();
        let p = w.add("d1", "a.pdf", b"pdf").unwrap();
        assert!(!closed(&w.step(t + SETTLE * 9)), "no lock file: stays open");
        w.done(1);
        let a = w.step(t + SETTLE * 10);
        assert!(
            matches!(a[..], [Action::Closed { data: None, .. }]),
            "unchanged"
        );
        assert!(!p.exists());

        // a copy that went missing goes from the list with Done
        let p = w.add("d2", "b.pdf", b"pdf").unwrap();
        std::fs::remove_file(&p).unwrap();
        w.step(t + GONE * 3);
        assert!(w.step(t + GONE * 4).is_empty());
        assert_eq!(w.list()[0].state, "error");
        w.done(2);
        assert!(closed(&w.step(t + GONE * 5)));
        assert!(w.list().is_empty());
    }

    #[test]
    fn a_failed_upload_is_tried_again_later() {
        let mut w = ws("retry");
        let t = Instant::now();
        let p = w.add("d1", "a.csv", b"1").unwrap();
        std::fs::write(&p, b"22").unwrap();
        w.step(t);
        let a = w.step(t + SETTLE);
        let Action::Upload { id, .. } = &a[0] else {
            panic!()
        };
        w.failed(*id, "offline".into(), t + SETTLE);
        assert_eq!(w.list()[0].state, "error");
        assert!(!w.busy(), "waiting to retry: closing need not wait");
        w.done(1);
        assert!(
            w.step(t + SETTLE * 2).is_empty(),
            "waits, and is not deleted unsaved"
        );
        assert!(p.exists());
        assert_eq!(uploads(&w.step(t + SETTLE + RETRY)).len(), 1);
    }

    #[test]
    fn copies_left_by_an_earlier_run_are_taken_up() {
        let mut w = ws("adopt");
        let t = Instant::now();
        let saved = w.add("d1", "a.xlsx", b"one").unwrap();
        let open = w.add("d2", "b.docx", b"two").unwrap();
        let same = w.add("d3", "c.txt", b"three").unwrap();
        std::fs::write(open.parent().unwrap().join("~$b.docx"), b"owner").unwrap();
        std::fs::write(&saved, b"one!").unwrap(); // saved, then SecureVault crashed
        let root = w.root.clone();
        drop(w);

        assert_eq!(Workspace::new(root.clone(), "x@y").adopt(), 0, "not theirs");
        let mut w = Workspace::new(root, ME);
        assert_eq!(w.adopt(), 3);
        assert_eq!(w.adopt(), 0, "taken up once");
        w.step(t);
        assert!(w.busy());
        let a = w.step(t + SETTLE);
        assert_eq!(uploads(&a), [("d1".to_string(), b"one!".to_vec())]);
        assert!(!same.exists(), "unchanged, and no app has it: deleted");
        assert!(open.exists(), "still open in its app");
        let up = a.iter().find(|a| matches!(a, Action::Upload { .. }));
        let Some(Action::Upload { id, hash, .. }) = up else {
            panic!()
        };
        w.uploaded(*id, "d1b", *hash, 1);
        let a = w.step(t + SETTLE * 2);
        assert!(
            a.iter().any(
                |a| matches!(a, Action::Closed { doc_id, data: Some(_), .. } if doc_id == "d1b")
            )
        );
        assert!(!w.busy());
        assert_eq!(w.list().len(), 1, "b.docx stays until closed in its app");
    }

    /// Real Excel, opened the way the app opens files: `SV_XLSX=<file> SV_EDIT=<edit_open.ps1>`.
    /// The script saves twice and closes; the last upload is written to `<file>.synced.xlsx`.
    #[test]
    #[ignore]
    fn real_excel() {
        let src = std::env::var("SV_XLSX").unwrap();
        let mut w = ws("excel");
        let p = w
            .add("d1", "real.xlsx", &std::fs::read(&src).unwrap())
            .unwrap();
        let ps = p.to_str().unwrap();
        std::process::Command::new("cmd")
            .args(["/c", "start", "", ps])
            .status()
            .unwrap();
        let mut edit = std::process::Command::new("powershell")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .args([&std::env::var("SV_EDIT").unwrap(), ps])
            .spawn()
            .unwrap();
        let (t0, mut ups, mut closed_at) = (Instant::now(), 0, None);
        while closed_at.is_none() && t0.elapsed() < Duration::from_secs(90) {
            std::thread::sleep(Duration::from_millis(500));
            for a in w.step(Instant::now()) {
                match a {
                    Action::Upload { id, data, hash, .. } => {
                        ups += 1;
                        eprintln!("upload {ups} at {:?}, {} bytes", t0.elapsed(), data.len());
                        std::fs::write(format!("{src}.synced.xlsx"), &*data).unwrap();
                        w.uploaded(id, &format!("d{}", ups + 1), hash, 0);
                    }
                    Action::Closed { data, .. } => {
                        assert!(data.is_some(), "saved: to be embedded");
                        closed_at = Some(t0.elapsed())
                    }
                }
            }
        }
        let _ = edit.wait();
        eprintln!("closed at {closed_at:?}");
        assert!(ups >= 1 && closed_at.is_some());
        assert!(!p.parent().unwrap().exists(), "copy deleted");
    }

    #[test]
    fn names_are_safe_file_names() {
        assert_eq!(safe_name("Budget 2026.xlsx"), "Budget 2026.xlsx");
        assert_eq!(safe_name("..\\..\\evil.xlsx"), "evil.xlsx");
        assert_eq!(safe_name("a/b:c?.docx"), "b_c_.docx");
        assert_eq!(safe_name("con.txt"), "_con.txt");
        assert_eq!(safe_name("COM1"), "_COM1");
        assert_eq!(safe_name("report. "), "report");
        assert_eq!(safe_name(".."), "file");
        assert_eq!(safe_name(""), "file");
        assert_eq!(safe_name(META), "file");
    }
}
