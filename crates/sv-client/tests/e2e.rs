//! End-to-end: sv-client against in-process fakes for Ollama (deterministic
//! embeddings) and Google (OAuth token + revoke endpoints and Drive v3, with each Google
//! account seeing only its own files). No server of our own is involved. The real-model
//! test is `#[ignore]`d.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::{Value, json};
use sv_client::{Endpoints, GoogleConfig, Profile, Session, SignIn, Vault};
use uuid::Uuid;

const PASS: &str = "correct horse battery staple";
const FOLDER_MIME: &str = "application/vnd.google-apps.folder";
const DRIVE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file";

// ---------------------------------------------------------------- tiny HTTP server

struct Req {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl Req {
    fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }
    fn query(&self, k: &str) -> Option<String> {
        form(self.target.split_once('?')?.1).remove(k)
    }
}

type Reply = (u16, Vec<(&'static str, String)>, Vec<u8>);

fn serve(handler: impl Fn(&Req) -> Reply + Send + Sync + 'static) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let handler = Arc::new(handler);
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let handler = handler.clone();
            std::thread::spawn(move || {
                let mut r = BufReader::new(s);
                let mut line = String::new();
                r.read_line(&mut line).unwrap_or(0);
                let mut parts = line.split_whitespace();
                let (method, target) = (
                    parts.next().unwrap_or("").to_string(),
                    parts.next().unwrap_or("").to_string(),
                );
                let mut headers = HashMap::new();
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let len = headers
                    .get("content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0; len];
                r.read_exact(&mut body).unwrap_or(());
                let (status, hdrs, out) = handler(&Req {
                    method,
                    target,
                    headers,
                    body,
                });
                let mut s = r.into_inner();
                let mut head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                    out.len()
                );
                for (k, v) in hdrs {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(&out);
            });
        }
    });
    url
}

fn json_reply(status: u16, v: Value) -> Reply {
    (
        status,
        vec![("Content-Type", "application/json".into())],
        v.to_string().into_bytes(),
    )
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(if b[i] == b'+' { b' ' } else { b[i] });
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn form(s: &str) -> HashMap<String, String> {
    s.split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (decode(k), decode(v)))
        .collect()
}

// ---------------------------------------------------------------- fakes

/// Fake Ollama: `/api/embed` returns a 3-dim vector per input (counts of a, b, c);
/// `/api/chat` echoes "ok".
fn fake_ollama() -> String {
    serve(|r| {
        let req: Value = serde_json::from_slice(&r.body).unwrap_or_default();
        if r.path() == "/api/embed" {
            let v: Vec<Vec<f32>> = req["input"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| {
                    let t = t.as_str().unwrap();
                    ['a', 'b', 'c']
                        .iter()
                        .map(|ch| t.matches(*ch).count() as f32 + 0.01)
                        .collect()
                })
                .collect();
            json_reply(200, json!({ "embeddings": v }))
        } else {
            json_reply(200, json!({"message": {"content": "ok"}, "models": []}))
        }
    })
}

struct DFile {
    owner: String,
    name: String,
    parents: Vec<String>,
    tag: Option<String>,
    data: Vec<u8>,
    version: u64,
    /// Earlier contents, oldest first (Drive revisions).
    old: Vec<Vec<u8>>,
    /// In the Drive bin.
    trashed: bool,
    folder: bool,
}

type Upload = (String, String, Vec<String>, usize, Vec<u8>);

#[derive(Default)]
struct GState {
    calls: Vec<String>,
    files: BTreeMap<String, DFile>,
    /// upload id â†’ (owner, name, parents, total size, bytes so far)
    uploads: HashMap<String, Upload>,
    revoked: HashSet<String>,
    next: u64,
}

struct Google {
    url: String,
    state: Arc<Mutex<GState>>,
}

fn meta(id: &str, f: &DFile) -> Value {
    json!({"id": id, "name": f.name, "size": f.data.len().to_string(), "version": f.version.to_string(),
        "parents": f.parents, "mimeType": if f.folder { FOLDER_MIME } else { "application/octet-stream" }})
}

/// Fake Google: the OAuth token + revoke endpoints and the slice of Drive v3 the client
/// uses. An authorization code is the Google user id ("sub"); access tokens are
/// `at-<sub>` and expire at once, so every call exercises the refresh path.
fn fake_google() -> Google {
    let state = Arc::new(Mutex::new(GState::default()));
    let st = state.clone();
    let base = Arc::new(Mutex::new(String::new()));
    let b2 = base.clone();
    let url = serve(move |r| {
        let mut g = st.lock().unwrap();
        let p = r.path().to_string();
        if p != "/token" {
            g.calls.push(r.method.clone());
        }
        if p == "/token" {
            let f = form(std::str::from_utf8(&r.body).unwrap());
            assert_eq!(
                (f["client_id"].as_str(), f["client_secret"].as_str()),
                ("e2e-client", "e2e-secret")
            );
            return if f["grant_type"] == "authorization_code" {
                let sub = &f["code"];
                assert!(
                    f["redirect_uri"].starts_with("http://127.0.0.1:")
                        && !f["code_verifier"].is_empty()
                );
                let enc = |v: Value| Base64UrlUnpadded::encode_string(v.to_string().as_bytes());
                let exp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 600;
                let claims = json!({"iss": "https://accounts.google.com", "aud": "e2e-client", "sub": sub,
                    "email": format!("{sub}@gmail.test"), "email_verified": true, "exp": exp});
                json_reply(
                    200,
                    json!({"access_token": format!("at-{sub}"), "expires_in": 1,
                    "id_token": format!("{}.{}.sig", enc(json!({"alg": "none"})), enc(claims)),
                    "refresh_token": format!("rt-{sub}"), "scope": format!("openid email {DRIVE_SCOPE}")}),
                )
            } else if g.revoked.contains(&f["refresh_token"]) {
                json_reply(400, json!({"error": "invalid_grant"}))
            } else {
                let sub = f["refresh_token"].trim_start_matches("rt-");
                json_reply(
                    200,
                    json!({"access_token": format!("at-{sub}"), "expires_in": 1}),
                )
            };
        }
        let Some(owner) = r
            .headers
            .get("authorization")
            .and_then(|a| a.strip_prefix("Bearer at-"))
            .map(str::to_string)
        else {
            return json_reply(401, json!({"error": {"message": "no token"}}));
        };
        g.next += 1;
        let new_id = format!("f{}", g.next);
        let id_of = |path: &str| path.rsplit('/').next().unwrap().to_string();
        let mine = |g: &GState, id: &str| g.files.get(id).is_some_and(|f| f.owner == owner);
        match (r.method.as_str(), p.as_str()) {
            ("GET", "/drive/v3/files") => {
                let q = r.query("q").unwrap();
                let files: Vec<Value> = g
                    .files
                    .iter()
                    .filter(|(_, f)| f.owner == owner)
                    .filter(|(_, f)| f.trashed == q.contains("trashed=true"))
                    .filter(|(_, f)| {
                        if q.contains("trashed=true") {
                            f.tag.is_some() || f.name == "vault.sv"
                        } else if q.contains("appProperties") {
                            f.tag.is_some()
                        } else {
                            f.parents
                                .iter()
                                .any(|x| q.contains(&format!("'{x}' in parents")))
                                && q.split("name='")
                                    .nth(1)
                                    .is_none_or(|n| n.starts_with(&format!("{}'", f.name)))
                        }
                    })
                    .map(|(id, f)| meta(id, f))
                    .collect();
                json_reply(200, json!({ "files": files }))
            }
            ("POST", "/drive/v3/files") => {
                let m: Value = serde_json::from_slice(&r.body).unwrap();
                let tag = m["appProperties"]["sv_vault"].as_str().map(str::to_string);
                let name = m["name"].as_str().unwrap().into();
                let parents: Vec<String> = m["parents"]
                    .as_array()
                    .map(|a| a.iter().map(|v| v.as_str().unwrap().to_string()).collect())
                    .unwrap_or_default();
                assert!(
                    parents.iter().all(|p| mine(&g, p)),
                    "folder inside another account's"
                );
                g.files.insert(
                    new_id.clone(),
                    DFile {
                        owner,
                        name,
                        parents,
                        tag,
                        data: vec![],
                        version: 1,
                        old: Vec::new(),
                        trashed: false,
                        folder: m["mimeType"] == FOLDER_MIME,
                    },
                );
                json_reply(200, json!({ "id": new_id }))
            }
            ("POST", "/upload/drive/v3/files") => {
                let m: Value = serde_json::from_slice(&r.body).unwrap();
                let total = r.headers["x-upload-content-length"].parse().unwrap();
                let parents: Vec<String> = m["parents"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                assert!(
                    parents.iter().all(|p| mine(&g, p)),
                    "upload into a folder of another account"
                );
                g.uploads.insert(
                    new_id.clone(),
                    (
                        owner,
                        m["name"].as_str().unwrap().into(),
                        parents,
                        total,
                        vec![],
                    ),
                );
                let loc = format!(
                    "{}/upload/drive/v3/files?uploadType=resumable&upload_id={new_id}",
                    b2.lock().unwrap()
                );
                (200, vec![("Location", loc)], vec![])
            }
            ("PUT", "/upload/drive/v3/files") => {
                let up = r.query("upload_id").unwrap();
                let (_, _, _, total, data) = g.uploads.get_mut(&up).unwrap();
                let range = &r.headers["content-range"];
                let start: usize = range
                    .trim_start_matches("bytes ")
                    .split('-')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap_or(0);
                assert_eq!(start, data.len(), "chunks arrive in order: {range}");
                data.extend_from_slice(&r.body);
                if data.len() < *total {
                    return (
                        308,
                        vec![("Range", format!("bytes=0-{}", data.len() - 1))],
                        vec![],
                    );
                }
                let (owner, name, parents, _, data) = g.uploads.remove(&up).unwrap();
                let f = DFile {
                    owner,
                    name,
                    parents,
                    tag: None,
                    data,
                    version: 1,
                    old: Vec::new(),
                    trashed: false,
                    folder: false,
                };
                let v = meta(&up, &f);
                g.files.insert(up, f);
                json_reply(200, v)
            }
            ("GET", path) if path.ends_with("/revisions") => {
                let id = path.split('/').nth(4).unwrap().to_string();
                if !mine(&g, &id) {
                    return json_reply(404, json!({"error": {"message": "not found"}}));
                }
                let n = g.files[&id].old.len();
                let mut revs: Vec<Value> = (0..n).map(|i| json!({"id": format!("r{i}")})).collect();
                revs.push(json!({"id": "head"}));
                json_reply(200, json!({ "revisions": revs }))
            }
            ("DELETE", path) if path.contains("/revisions/") => {
                let id = path.split('/').nth(4).unwrap().to_string();
                let rev = id_of(path);
                assert_ne!(rev, "head", "the current revision cannot be deleted");
                if !mine(&g, &id) {
                    return json_reply(404, json!({"error": {"message": "not found"}}));
                }
                // ids are positional, so mark deleted revisions empty rather than shifting
                let i: usize = rev.trim_start_matches('r').parse().unwrap();
                g.files.get_mut(&id).unwrap().old[i].clear();
                (204, vec![], vec![])
            }
            ("PATCH", path) if r.query("addParents").is_some() && mine(&g, &id_of(path)) => {
                let (to, from) = (
                    r.query("addParents").unwrap(),
                    r.query("removeParents").unwrap(),
                );
                assert!(mine(&g, &to), "move into another account's folder");
                let f = g.files.get_mut(&id_of(path)).unwrap();
                f.parents.retain(|p| *p != from);
                f.parents.push(to);
                json_reply(200, json!({"id": id_of(path)}))
            }
            ("PATCH", path) if path.starts_with("/drive/v3/files/") && mine(&g, &id_of(path)) => {
                let m: Value = serde_json::from_slice(&r.body).unwrap();
                let f = g.files.get_mut(&id_of(path)).unwrap();
                f.trashed = m["trashed"].as_bool().unwrap_or(f.trashed);
                json_reply(200, json!({"id": id_of(path)}))
            }
            ("PATCH", path) if mine(&g, &id_of(path)) => {
                let f = g.files.get_mut(&id_of(path)).unwrap();
                let prev = std::mem::replace(&mut f.data, r.body.clone());
                f.old.push(prev);
                f.version += 3; // Drive versions grow, not necessarily by one
                let v = meta(&id_of(path), f);
                json_reply(200, v)
            }
            ("GET", path)
                if r.query("alt").as_deref() == Some("media") && mine(&g, &id_of(path)) =>
            {
                (200, vec![], g.files[&id_of(path)].data.clone())
            }
            ("DELETE", path) if mine(&g, &id_of(path)) => {
                g.files.remove(&id_of(path));
                (204, vec![], vec![])
            }
            (_, path)
                if path.starts_with("/drive/v3/files/")
                    || path.starts_with("/upload/drive/v3/files/") =>
            {
                json_reply(404, json!({"error": {"message": "not found"}}))
            }
            _ => panic!("unexpected Google call {} {}", r.method, r.target),
        }
    });
    *base.lock().unwrap() = url.clone();
    Google { url, state }
}

impl Google {
    /// A browser that grants consent as Google user `sub`.
    fn browser(sub: &'static str) -> impl Fn(&str) -> sv_client::Result<()> {
        move |url: &str| {
            let q = form(url.split_once('?').unwrap().1);
            assert_eq!(q["code_challenge_method"], "S256");
            assert_eq!(q["access_type"], "offline");
            assert!(q["scope"].contains(DRIVE_SCOPE), "{}", q["scope"]);
            let cb = format!("{}?code={sub}&state={}", q["redirect_uri"], q["state"]);
            std::thread::spawn(move || {
                let _ = ureq::get(&cb).call();
            });
            Ok(())
        }
    }

    fn all_bytes(&self) -> Vec<Vec<u8>> {
        self.state
            .lock()
            .unwrap()
            .files
            .values()
            .map(|f| f.data.clone())
            .collect()
    }

    fn names(&self, owner: &str) -> Vec<String> {
        let g = self.state.lock().unwrap();
        g.files
            .values()
            .filter(|f| f.owner == owner)
            .map(|f| f.name.clone())
            .collect()
    }

    fn revoke(&self, sub: &str) {
        self.state
            .lock()
            .unwrap()
            .revoked
            .insert(format!("rt-{sub}"));
    }
}

// ---------------------------------------------------------------- test environment

struct Env {
    tmp: PathBuf,
    google: Google,
    ep: Endpoints,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

fn env(name: &str, ollama: Option<&str>) -> Env {
    let tmp = std::env::temp_dir().join(format!("sv-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let google = fake_google();
    let mut g = GoogleConfig::new("e2e-client", "e2e-secret");
    g.auth_url = format!("{}/auth", google.url);
    g.token_url = format!("{}/token", google.url);
    g.revoke_url = format!("{}/revoke", google.url);
    let ep = Endpoints {
        google: g,
        drive: google.url.clone(),
        ollama: ollama.map_or_else(fake_ollama, str::to_string),
        models: None,
    };
    Env { tmp, google, ep }
}

/// Sign in with Google; the vault must still be locked.
fn locked(dir: &Path, ep: &Endpoints, sub: &'static str) -> Box<Session> {
    match Vault::google(dir, ep, &Google::browser(sub)).unwrap() {
        SignIn::Locked(s) => s,
        SignIn::Unlocked(_) => panic!("expected a locked vault"),
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p))
        } else {
            out.push(p)
        }
    }
    out
}

fn docx(text: &str) -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    let mut z = zip::ZipWriter::new(&mut buf);
    z.start_file(
        "word/document.xml",
        zip::write::SimpleFileOptions::default(),
    )
    .unwrap();
    write!(
        z,
        "<w:document><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>"
    )
    .unwrap();
    z.finish().unwrap();
    buf.into_inner()
}

/// Records progress events as "stage" or "stage:pct".
type Log = Arc<Mutex<Vec<String>>>;

fn recorder() -> (Log, impl Fn(&'static str, Option<u8>)) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let l2 = log.clone();
    (log, move |s: &'static str, p: Option<u8>| {
        l2.lock()
            .unwrap()
            .push(p.map_or(s.to_string(), |p| format!("{s}:{p}")))
    })
}

fn stages(log: &Log) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in log.lock().unwrap().iter() {
        let s = e.split(':').next().unwrap().to_string();
        if out.last() != Some(&s) {
            out.push(s);
        }
    }
    out
}

fn quiet(_: &'static str, _: Option<u8>) {}

// ---------------------------------------------------------------- tests

#[test]
fn google_create_store_view_unlock_elsewhere_delete() {
    let e = env("flow", None);
    let ep = &e.ep;
    let laptop = e.tmp.join("laptop");
    let phone = e.tmp.join("phone");

    // First sign-in: no vault yet, so create one.
    let s = locked(&laptop, ep, "g-alice");
    assert_eq!(s.email(), "g-alice@gmail.test");
    assert!(!s.has_vault());
    assert!(s.unlock(PASS, false).is_err());
    let mut v = s.create(PASS, false).unwrap();
    assert!(
        s.create(PASS, false).is_err(),
        "a stale session must not create a second vault"
    );
    assert_eq!(v.email(), "g-alice@gmail.test");
    assert!(v.docs().is_empty());

    // Encrypted profile, stored in vault.sv.
    assert_eq!(v.profile().unwrap().display_name, "");
    v.save_profile(&Profile {
        display_name: " Alice Liddell ".into(),
        email: "alice@example.org".into(),
    })
    .unwrap();
    assert!(
        v.save_profile(&Profile {
            display_name: "x".into(),
            email: "not-an-email".into()
        })
        .is_err()
    );

    let secret = b"The launch code is PINEAPPLE-42. aaaa";
    let (log, rec) = recorder();
    let t = v.add_bytes("notes.txt", secret, &rec).unwrap();
    assert!(t.note.is_none(), "{:?}", t.note);
    assert!(t.doc.chunks > 0);
    assert_eq!(
        stages(&log),
        [
            "extracting",
            "chunking",
            "embedding",
            "encrypting",
            "uploading",
            "indexing"
        ]
    );
    assert!(log.lock().unwrap().contains(&"uploading:100".to_string()));
    let d = v
        .add_bytes(
            "report.docx",
            &docx("Quarterly bbbb SAFFRON numbers"),
            &quiet,
        )
        .unwrap();
    assert!(d.note.is_none(), "{:?}", d.note);
    // > 8 MiB: a resumable upload in two chunks.
    let big: Vec<u8> = (0..9 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let bin = v.add_bytes("photo.png", &big, &quiet).unwrap();
    assert!(bin.note.is_some(), "images are stored but not searchable");
    assert_eq!(v.docs().len(), 3);
    assert_eq!(v.index_records(), 3);
    let names = e.google.names("g-alice");
    assert_eq!(
        names.len(),
        7,
        "folder + Images folder + vault.sv + index + 3 documents: {names:?}"
    );
    for n in ["SecureVault AI", "Images", "vault.sv", "index.sv"] {
        assert!(names.contains(&n.to_string()), "{n} missing: {names:?}");
    }

    // Drive and this device hold only ciphertext.
    let mut blobs: Vec<(String, Vec<u8>)> = walk(&e.tmp)
        .into_iter()
        .map(|f| (f.display().to_string(), std::fs::read(&f).unwrap()))
        .collect();
    blobs.extend(
        e.google
            .all_bytes()
            .into_iter()
            .map(|b| ("drive".to_string(), b)),
    );
    for (where_, b) in &blobs {
        for needle in [
            &b"PINEAPPLE"[..],
            b"SAFFRON",
            b"notes.txt",
            b"report.docx",
            b"Liddell",
            b"alice@example",
        ] {
            assert!(
                !b.windows(needle.len()).any(|w| w == needle),
                "{needle:?} leaked into {where_}"
            );
        }
    }

    // View: text file, DOCX extracted text, binary refused as text; progress stages.
    let (log, rec) = recorder();
    assert_eq!(v.read_text(&t.doc.doc_id, &rec).unwrap().as_bytes(), secret);
    assert_eq!(stages(&log), ["downloading", "decrypting"]);
    assert!(
        v.read_text(&d.doc.doc_id, &quiet)
            .unwrap()
            .contains("SAFFRON")
    );
    assert!(v.read_text(&bin.doc.doc_id, &quiet).is_err());
    assert!(v.read(&bin.doc.doc_id, &quiet).unwrap().2.as_slice() == big.as_slice());

    let a = v.ask("aaaa?", "m", &mut |_| true).unwrap();
    assert_eq!(a.answer, "ok");
    assert_eq!(a.sources[0].name, "notes.txt");
    v.logout();

    // Another device: Google finds the vault; the wrong password fails, the right one opens it.
    let s = locked(&phone, ep, "g-alice");
    assert!(s.has_vault());
    assert!(
        s.create(PASS, false).is_err(),
        "never replaces an existing vault"
    );
    assert_eq!(
        s.unlock("wrong password!", false).err().unwrap().0,
        "wrong password"
    );
    let mut p = s.unlock(PASS, false).unwrap();
    assert_eq!(p.docs().len(), 3);
    assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    assert_eq!(p.profile().unwrap().display_name, "Alice Liddell");
    assert!(
        p.read_text(&d.doc.doc_id, &quiet)
            .unwrap()
            .contains("SAFFRON")
    );
    p.delete(&[t.doc.doc_id], &|_, _| {}).unwrap();
    assert_eq!(p.docs().len(), 2);
    assert_eq!(p.index_records(), 2); // the deleted document's records are rewritten away
    assert_eq!(
        e.google.names("g-alice").len(),
        6,
        "the .sve file is gone from Drive"
    );
    assert_eq!(
        p.ask("aaaa?", "m", &mut |_| true).unwrap().sources[0].name,
        "report.docx"
    );

    // Another Google account sees no vault at all.
    assert!(!locked(&phone, ep, "g-bob").has_vault());

    // A revoked Google grant: Drive calls fail with a clear message.
    e.google.revoke("g-alice");
    let err = p.refresh().err().unwrap();
    assert!(err.0.contains("continue with Google again"), "{err}");
}

#[test]
fn missing_vault_file_does_not_orphan_documents() {
    let e = env("orphan", None);
    let dir = e.tmp.join("d");
    let mut v = locked(&dir, &e.ep, "g-carl").create(PASS, false).unwrap();
    v.add_bytes("a.txt", b"aaa", &quiet).unwrap();
    // Someone deletes vault.sv in Drive.
    e.google
        .state
        .lock()
        .unwrap()
        .files
        .retain(|_, f| f.name != "vault.sv");
    let s = locked(&dir, &e.ep, "g-carl");
    assert!(!s.has_vault());
    let err = s.create(PASS, false).err().unwrap();
    assert!(err.0.contains("no vault.sv"), "{err}");
}

#[test]
fn index_appends_syncs_and_compacts() {
    let e = env("index", None);
    let (a_dir, b_dir) = (e.tmp.join("a"), e.tmp.join("b"));
    let mut a = locked(&a_dir, &e.ep, "g-bob").create(PASS, false).unwrap();
    let ids: Vec<String> = (0..10)
        .map(|i| {
            a.add_bytes(&format!("n{i}.md"), b"abc abc", &quiet)
                .unwrap()
                .doc
                .doc_id
        })
        .collect();
    assert_eq!(a.index_records(), 10);

    // Second device downloads the index, then again only when Drive's version changes.
    let mut b = locked(&b_dir, &e.ep, "g-bob").unlock(PASS, false).unwrap();
    assert_eq!(b.index_records(), 10);
    a.add_bytes("late.txt", b"cccc", &quiet).unwrap();
    b.refresh().unwrap();
    assert_eq!(b.index_records(), 11);
    assert_eq!(b.docs().len(), 11);

    // Every delete rewrites the index without the document: no markers, no old records.
    let log = Mutex::new(Vec::new());
    a.delete(&ids[..8], &|stage, n| log.lock().unwrap().push((stage, n)))
        .unwrap();
    let mut want: Vec<_> = (0..=8).map(|n| ("removing", n)).collect();
    want.push(("erasing", 8));
    assert_eq!(log.into_inner().unwrap(), want);
    assert_eq!(a.index_records(), 3, "only the 3 live documents remain");
    a.delete(&ids[8..9], &|_, _| {}).unwrap();
    assert_eq!(a.index_records(), 2);

    b.refresh().unwrap();
    assert_eq!(b.index_records(), 2);
    assert_eq!(b.docs().len(), 2);
    assert!(b.warnings.is_empty(), "{:?}", b.warnings);
    let names: Vec<&str> = b.docs().iter().map(|d| d.name.as_str()).collect();
    assert!(
        names.contains(&"n9.md") && names.contains(&"late.txt"),
        "{names:?}"
    );

    // Each device's local copy matches Drive byte for byte.
    let local = |dir: &Path| {
        let acct = std::fs::read_dir(dir.join("accounts"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        std::fs::read(acct.join("index.log")).unwrap()
    };
    assert_eq!(local(&a_dir), local(&b_dir));
    let g = e.google.state.lock().unwrap();
    let index = g.files.values().find(|f| f.name == "index.sv").unwrap();
    assert_eq!(index.data, local(&a_dir));

    // Deleted documents are gone from Drive, from the index (records start with the raw
    // doc id) and from every older revision of the index.
    let sve = g
        .files
        .values()
        .filter(|f| f.name.ends_with(".sve"))
        .count();
    assert_eq!(sve, 2);
    for id in &ids[..9] {
        let raw = Uuid::parse_str(id).unwrap();
        assert!(
            !index.data.windows(16).any(|w| w == raw.as_bytes()),
            "{id} still in the index"
        );
        assert!(g.files.values().all(|f| f.name != format!("{id}.sve")));
    }
    assert!(!index.old.is_empty(), "the index was updated");
    assert!(
        index.old.iter().all(Vec::is_empty),
        "old index revisions were not deleted"
    );
}

#[test]
fn remembered_device_unlocks_with_google_alone() {
    let e = env("remember", None);
    let dir = e.tmp.join("d");
    let mut v = locked(&dir, &e.ep, "g-dora").create(PASS, true).unwrap();
    assert!(v.remembered());
    v.add_bytes("c.txt", b"dora's note", &quiet).unwrap();
    v.logout();
    match Vault::google(&dir, &e.ep, &Google::browser("g-dora")).unwrap() {
        SignIn::Unlocked(v) => {
            assert_eq!(v.docs().len(), 1);
            assert!(
                matches!(Vault::offline(&dir, &e.ep).unwrap(), SignIn::Unlocked(o) if o.docs().len() == 1),
                "a remembered device also opens offline without the password"
            );
            v.set_remembered(false).unwrap();
            assert!(!v.remembered());
        }
        SignIn::Locked(_) => panic!("this device remembers the key"),
    }
    assert!(
        !locked(&dir, &e.ep, "g-dora")
            .unlock(PASS, false)
            .unwrap()
            .remembered()
    );
}

#[test]
fn offline_unlock_lists_and_answers() {
    let e = env("offline", None);
    let dir = e.tmp.join("d");
    assert!(
        Vault::offline(&dir, &e.ep).is_err(),
        "nothing to open offline yet"
    );
    assert_eq!(Vault::offline_available(&dir), None);
    let mut v = locked(&dir, &e.ep, "g-erin").create(PASS, false).unwrap();
    v.save_profile(&Profile {
        display_name: "Erin".into(),
        email: String::new(),
    })
    .unwrap();
    let id = v
        .add_bytes("notes.txt", b"aaaa the offline note", &quiet)
        .unwrap()
        .doc
        .doc_id;
    v.logout();
    assert_eq!(
        Vault::offline_available(&dir).as_deref(),
        Some("g-erin@gmail.test")
    );

    // No Google, no Drive: unlock from this device's copy.
    let s = match Vault::offline(&dir, &e.ep).unwrap() {
        SignIn::Locked(s) => s,
        SignIn::Unlocked(_) => panic!("not remembered"),
    };
    assert!(s.offline() && s.has_vault());
    assert_eq!(
        s.unlock("wrong password!", false).err().unwrap().0,
        "wrong password"
    );
    assert!(s.create(PASS, false).is_err());
    let mut o = s.unlock(PASS, false).unwrap();
    assert!(o.offline_mode());
    assert_eq!(o.docs().len(), 1);
    assert_eq!(o.profile().unwrap().display_name, "Erin");
    assert_eq!(
        o.ask("aaaa?", "m", &mut |_| true).unwrap().sources[0].name,
        "notes.txt"
    );
    for r in [
        o.read(&id, &quiet).map(drop),
        o.add_bytes("x.txt", b"x", &quiet).map(drop),
        o.delete(std::slice::from_ref(&id), &|_, _| {}),
    ] {
        assert!(r.err().unwrap().0.contains("offline"));
    }
    o.refresh().unwrap();
    assert_eq!(o.docs().len(), 1);
}

/// Needs a running Ollama with `nomic-embed-text` and `gemma3:4b`:
/// `cargo test -p sv-client --test e2e -- --ignored`
#[test]
#[ignore = "needs local Ollama with nomic-embed-text and gemma3:4b"]
fn ask_with_local_ollama() {
    let e = env("rag", Some(sv_client::rag::DEFAULT_OLLAMA));
    let dir = e.tmp.join("p");
    let mut v = locked(&dir, &e.ep, "g-rag").create(PASS, false).unwrap();
    let r = v
        .add_bytes("trip.md", b"# Trip notes\nThe team meets at the old lighthouse on Friday at 7 pm. Bring the blue map.", &quiet)
        .unwrap();
    assert!(r.note.is_none(), "{:?}", r.note);
    v.logout();
    let v = locked(&dir, &e.ep, "g-rag").unlock(PASS, false).unwrap();
    let a = v
        .ask("Where does the team meet?", "gemma3:4b", &mut |_| true)
        .unwrap();
    eprintln!("answer: {}", a.answer);
    assert!(
        a.answer.to_lowercase().contains("lighthouse"),
        "{}",
        a.answer
    );
    assert_eq!(a.sources[0].name, "trip.md");
}

/// Needs the built-in models already downloaded (the app's AI setup) in `SV_MODELS`, e.g.
/// `SV_MODELS=%LOCALAPPDATA%\ai.securevault.salvage\models cargo test -p sv-client --test e2e -- --ignored builtin`
#[test]
#[ignore = "needs the built-in models in SV_MODELS"]
fn ask_with_builtin_models() {
    let mut e = env("builtin", None);
    e.ep.models = Some(std::env::var("SV_MODELS").expect("set SV_MODELS").into());
    let dir = e.tmp.join("p");
    let mut v = locked(&dir, &e.ep, "g-bi").create(PASS, false).unwrap();
    v.add_bytes(
        "other.md",
        b"Quarterly budget: rent 1200, food 400, travel 300.",
        &quiet,
    )
    .unwrap();
    let r = v
        .add_bytes("trip.md", b"# Trip notes\nThe team meets at the old lighthouse on Friday at 7 pm. Bring the blue map.", &quiet)
        .unwrap();
    assert!(r.note.is_none(), "{:?}", r.note);
    let t = std::time::Instant::now();
    let a = v
        .ask(
            "Where does the team meet?",
            sv_client::local_ai::BUILTIN,
            &mut |_| true,
        )
        .unwrap();
    eprintln!("answer ({:?}): {}", t.elapsed(), a.answer);
    assert!(
        a.answer.to_lowercase().contains("lighthouse"),
        "{}",
        a.answer
    );
    assert_eq!(a.sources[0].name, "trip.md");
}

/// A models folder without the search model (Ollama answers only): search falls back to Ollama.
#[test]
fn models_folder_without_search_model_uses_ollama() {
    let mut e = env("nosearch", None);
    e.ep.models = Some(e.tmp.join("models")); // empty: nothing downloaded
    let dir = e.tmp.join("d");
    let mut v = locked(&dir, &e.ep, "g-olive").create(PASS, false).unwrap();
    let r = v
        .add_bytes("notes.txt", b"aaaa the ollama note", &quiet)
        .unwrap();
    assert!(r.note.is_none(), "{:?}", r.note);
    assert_eq!(
        v.ask("what note?", "qwen3:4b", &mut |_| true)
            .unwrap()
            .answer,
        "ok"
    );
}

#[test]
fn upload_runs_beside_reads_then_commits_or_discards() {
    let e = env("pending", None);
    let mut v = locked(&e.tmp.join("d"), &e.ep, "g-dan")
        .create(PASS, false)
        .unwrap();
    let first = v
        .add_bytes("a.txt", b"first note", &quiet)
        .unwrap()
        .doc
        .doc_id;
    let drive_files = || e.google.state.lock().unwrap().files.len();
    let before = drive_files();

    // Uploading needs only `&Vault`: a read of another document runs at the same time.
    let lock = std::sync::RwLock::new(v);
    let pending = std::thread::scope(|s| {
        let up = s.spawn(|| {
            lock.read()
                .unwrap()
                .upload("b.txt", b"second note", None, &quiet)
        });
        let (_, _, pt) = lock.read().unwrap().read(&first, &quiet).unwrap();
        assert_eq!(&*pt, b"first note");
        up.join().unwrap().unwrap()
    });
    let mut v = lock.into_inner().unwrap();
    assert_eq!(v.docs().len(), 1, "uploaded but not listed until committed");
    assert_eq!(drive_files(), before + 1);

    // Cancelled: the uploaded file is deleted and nothing is listed.
    v.discard_add(pending);
    assert_eq!(drive_files(), before);
    assert_eq!(v.docs().len(), 1);

    // Committed: listed and readable.
    let p = v.upload("c.txt", b"third note", None, &quiet).unwrap();
    let id = v.commit_add(p, &quiet).unwrap().doc.doc_id;
    assert_eq!(v.docs().len(), 2);
    assert_eq!(&*v.read(&id, &quiet).unwrap().2, b"third note");

    // Several together: one index write for all of them, and deleting them takes one more.
    let calls = || std::mem::take(&mut e.google.state.lock().unwrap().calls);
    let some: Vec<_> = (0..4)
        .map(|i| {
            v.upload(&format!("{i}.txt"), b"note", None, &quiet)
                .unwrap()
        })
        .collect();
    calls();
    let added = v.commit_adds(some, &quiet).unwrap();
    assert_eq!(calls(), ["GET", "PATCH"], "one listing, one index write");
    assert_eq!((added.len(), v.docs().len()), (4, 6));
    let ids: Vec<String> = added.into_iter().map(|a| a.doc.doc_id).collect();
    v.delete(&ids, &|_, _| {}).unwrap();
    let done = calls();
    let n = |m: &str| done.iter().filter(|c| *c == m).count();
    assert_eq!((n("GET"), n("PATCH")), (2, 1), "{done:?}"); // a listing, the revisions; the index
    assert_eq!(v.docs().len(), 2);
}

/// Saving an edited spreadsheet, as the app's editor does: the new version is uploaded and
/// listed before the old one is removed, and another device sees only the new one.
#[test]
fn edited_spreadsheet_replaces_the_old_version() {
    let e = env("sheet", None);
    let mut v = locked(&e.tmp.join("d"), &e.ep, "g-eve")
        .create(PASS, false)
        .unwrap();
    let old = v
        .add_bytes("budget.csv", b"item,amount\nrent,100\n", &quiet)
        .unwrap()
        .doc
        .doc_id;
    let drive_files = || e.google.state.lock().unwrap().files.len();
    let before = drive_files();

    let (name, _, data) = v.read(&old, &quiet).unwrap();
    let edits = [sv_client::sheet::Edit {
        sheet: 0,
        row: 2,
        col: 2,
        input: "250".into(),
    }];
    let new_data = sv_client::sheet::save(&name, &data, &edits).unwrap();
    let p = v.upload(&name, &new_data, None, &quiet).unwrap();
    let new = v.commit_add(p, &quiet).unwrap().doc.doc_id;
    assert_eq!(
        v.docs().len(),
        2,
        "both versions listed until the old one goes"
    );
    v.delete(std::slice::from_ref(&old), &|_, _| {}).unwrap();

    assert_eq!(drive_files(), before);
    let names: Vec<_> = v
        .docs()
        .iter()
        .map(|d| (d.doc_id.clone(), d.name.clone()))
        .collect();
    assert_eq!(names, [(new.clone(), "budget.csv".to_string())]);
    assert_eq!(
        &*v.read(&new, &quiet).unwrap().2,
        b"item,amount\nrent,250\n"
    );

    let other = locked(&e.tmp.join("d2"), &e.ep, "g-eve")
        .unlock(PASS, false)
        .unwrap();
    assert_eq!(other.docs().len(), 1);
    assert_eq!(
        &*other.read(&new, &quiet).unwrap().2,
        b"item,amount\nrent,250\n"
    );
}

/// Saves from another app keep the old search data; the file is embedded once, when it is
/// closed there. A version replaced meanwhile is not embedded (that would list it again).
#[test]
fn files_saved_in_other_apps_are_embedded_once_closed() {
    let e = env("reindex", None);
    let mut v = locked(&e.tmp.join("d"), &e.ep, "g-gil")
        .create(PASS, false)
        .unwrap();
    let first = v.add_bytes("n.txt", b"short note\n", &quiet).unwrap().doc;
    assert_eq!(first.chunks, 1);
    let long = "word ".repeat(1000);
    let p = v
        .upload_version(&first.doc_id, long.as_bytes(), false, &quiet)
        .unwrap();
    let saved = v.commit_add(p, &quiet).unwrap().doc;
    assert_eq!(saved.chunks, 1, "old search data while open");
    assert_eq!(&*v.read(&saved.doc_id, &quiet).unwrap().2, long.as_bytes());

    let stale = v.reindex(&first.doc_id, long.as_bytes(), &quiet).unwrap();
    assert!(v.commit_index(stale, &quiet).is_err(), "replaced version");
    let p = v.reindex(&saved.doc_id, long.as_bytes(), &quiet).unwrap();
    assert_eq!(v.commit_index(p, &quiet).unwrap(), None);
    assert_eq!(v.docs().len(), 1);
    let d = v.docs()[0].clone();
    assert_eq!(
        (d.doc_id.as_str(), d.versions.len()),
        (saved.doc_id.as_str(), 1)
    );
    assert!(d.chunks > 1, "embedded again: {}", d.chunks);

    // other devices see the same
    let other = locked(&e.tmp.join("d2"), &e.ep, "g-gil")
        .unlock(PASS, false)
        .unwrap();
    assert_eq!(other.docs().len(), 1);
    assert_eq!(other.docs()[0].chunks, d.chunks);
}

/// Spreadsheet versions: each save keeps the one before, up to `MAX_VERSIONS`; only the newest
/// is listed; deleting the file deletes them all.
#[test]
fn saved_versions_are_kept_listed_once_and_deleted_together() {
    let e = env("versions", None);
    let mut v = locked(&e.tmp.join("d"), &e.ep, "g-fay")
        .create(PASS, false)
        .unwrap();
    let first = v.add_bytes("t.csv", b"v0\n", &quiet).unwrap().doc.doc_id;
    let drive_files = || e.google.state.lock().unwrap().files.len();
    let before = drive_files();
    let mut cur = first.clone();
    for i in 1..=7 {
        let p = v
            .upload_version(&cur, format!("v{i}\n").as_bytes(), true, &quiet)
            .unwrap();
        cur = v.commit_add(p, &quiet).unwrap().doc.doc_id;
        v.prune_versions().unwrap();
    }
    assert_eq!(v.docs().len(), 1);
    let d = v.docs()[0].clone();
    assert_eq!(
        (d.doc_id.as_str(), d.name.as_str()),
        (cur.as_str(), "t.csv")
    );
    assert_eq!(d.versions.len(), sv_client::vault::MAX_VERSIONS);
    assert_eq!(&*v.read(&cur, &quiet).unwrap().2, b"v7\n");
    assert_eq!(&*v.read(&d.versions[0].doc_id, &quiet).unwrap().2, b"v6\n");
    assert_eq!(&*v.read(&d.versions[4].doc_id, &quiet).unwrap().2, b"v2\n");
    assert!(
        v.read(&first, &quiet).is_err(),
        "past the five kept: deleted"
    );
    assert_eq!(drive_files(), before + 5);
    let old = &d.versions[2].doc_id;
    assert_eq!(
        v.current_of(old).map(|c| c.doc_id.as_str()),
        Some(cur.as_str())
    );

    let other = locked(&e.tmp.join("d2"), &e.ep, "g-fay")
        .unlock(PASS, false)
        .unwrap();
    assert_eq!(other.docs().len(), 1);
    assert_eq!(other.docs()[0].versions.len(), 5);

    v.delete(std::slice::from_ref(&cur), &|_, _| {}).unwrap();
    assert!(v.docs().is_empty());
    assert_eq!(drive_files(), before - 1);
}

/// Unsaved spreadsheet edits are kept encrypted on the device, survive a failed save and an
/// upload that was never listed (the app killed mid-save), and are saved by the next unlock.
#[test]
fn drafts_survive_failed_saves_and_are_saved_later() {
    let e = env("drafts", None);
    let dir = e.tmp.join("d");
    let mut v = locked(&dir, &e.ep, "g-gus").create(PASS, false).unwrap();
    let doc = v
        .add_bytes("t.csv", b"name,secret\n", &quiet)
        .unwrap()
        .doc
        .doc_id;
    let edits = vec![sv_client::sheet::Edit {
        sheet: 0,
        row: 2,
        col: 1,
        input: "draft text 7731".into(),
    }];
    v.save_draft(&doc, "t.csv", &edits).unwrap();
    let on_disk: Vec<_> = walk(&dir)
        .into_iter()
        .filter(|p| p.extension().is_some_and(|x| x == "draft"))
        .collect();
    assert_eq!(on_disk.len(), 1);
    let raw = std::fs::read(&on_disk[0]).unwrap();
    assert!(
        !String::from_utf8_lossy(&raw).contains("draft text"),
        "encrypted"
    );

    // The save fails (no connection): nothing changes, the draft stays.
    e.google.revoke("g-gus");
    assert!(
        v.upload_version(&doc, b"name,secret\ndraft text 7731\n", true, &quiet)
            .is_err()
    );
    e.google.state.lock().unwrap().revoked.clear();
    // Uploaded, then the app is killed before the file is listed.
    let p = v
        .upload_version(&doc, b"name,secret\ndraft text 7731\n", true, &quiet)
        .unwrap();
    drop(p);
    drop(v);

    // The next unlock finds the draft and saves it onto the newest version, as the app does.
    let mut v = locked(&dir, &e.ep, "g-gus").unlock(PASS, false).unwrap();
    assert_eq!(v.docs().len(), 1);
    let drafts = v.drafts();
    assert_eq!(drafts.len(), 1);
    assert_eq!(drafts[0].edits[0].input, "draft text 7731");
    let cur = v.current_of(&drafts[0].doc_id).unwrap().doc_id.clone();
    let (name, _, data) = v.read(&cur, &quiet).unwrap();
    let data = sv_client::sheet::save(&name, &data, &drafts[0].edits).unwrap();
    let p = v.upload_version(&cur, &data, true, &quiet).unwrap();
    let new = v.commit_add(p, &quiet).unwrap().doc.doc_id;
    v.remove_draft(&drafts[0].doc_id).unwrap();
    assert!(v.drafts().is_empty());
    assert_eq!(
        &*v.read(&new, &quiet).unwrap().2,
        b"name,secret\ndraft text 7731\n"
    );
    assert_eq!(v.docs()[0].versions.len(), 1);

    // Another vault cannot read this one's drafts.
    let mut other = locked(&e.tmp.join("o"), &e.ep, "g-hal")
        .create(PASS, false)
        .unwrap();
    other.add_bytes("x.csv", b"x\n", &quiet).unwrap();
    v.save_draft(&new, "t.csv", &edits).unwrap();
    let mine = walk(&dir)
        .into_iter()
        .find(|p| p.extension().is_some_and(|x| x == "draft"))
        .unwrap();
    let index = walk(&e.tmp.join("o"))
        .into_iter()
        .find(|p| p.ends_with("index.log"))
        .unwrap();
    let theirs = index.with_file_name("drafts");
    std::fs::create_dir_all(&theirs).unwrap();
    std::fs::copy(&mine, theirs.join(mine.file_name().unwrap())).unwrap();
    assert!(other.drafts().is_empty());
}

/// Images before the image vault is on: stored with a preview, listed on every device, found by
/// name, kept out of answers; a file that is not really an image is still stored.
#[test]
fn images_are_stored_previewed_and_found_by_name() {
    let e = env("images", None);
    let mut v = locked(&e.tmp.join("d"), &e.ep, "g-iris")
        .create(PASS, false)
        .unwrap();
    let mut png = Vec::new();
    image::RgbImage::from_pixel(640, 480, image::Rgb([30, 120, 200]))
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    let r = v.add_bytes("Holiday Beach.png", &png, &quiet).unwrap();
    assert_eq!(
        (r.doc.kind, r.doc.chunks, r.doc.described),
        ("image", 0, false)
    );
    assert!(r.doc.thumb.is_some());
    assert!(r.note.unwrap().contains("image vault"));
    let bad = v.add_bytes("broken.jpg", b"not a jpeg", &quiet).unwrap();
    assert!(bad.doc.thumb.is_none() && bad.note.unwrap().contains("without a preview"));
    v.add_bytes("notes.txt", b"the beach trip is in june", &quiet)
        .unwrap();

    let beach = r.doc.doc_id;
    assert_eq!(
        v.search_images("beach").unwrap(),
        std::slice::from_ref(&beach)
    );
    assert_eq!(v.search_images("").unwrap().len(), 2);
    assert!(v.search_images("mountain").unwrap().is_empty());
    assert_eq!(&*v.read(&beach, &quiet).unwrap().2, &png[..]);
    assert!(
        v.ask("when is the trip?", "qwen3:4b", &mut |_| true)
            .unwrap()
            .sources
            .iter()
            .all(|s| s.doc_id != beach)
    );

    // another device: the same list, preview included
    let w = locked(&e.tmp.join("d2"), &e.ep, "g-iris")
        .unlock(PASS, false)
        .unwrap();
    let d = w.docs().iter().find(|d| d.doc_id == beach).unwrap();
    assert_eq!(
        d.thumb,
        v.docs().iter().find(|d| d.doc_id == beach).unwrap().thumb
    );

    // Drive: images in the "Images" subfolder, documents beside the index
    let parent_of = |name: &str| {
        let g = e.google.state.lock().unwrap();
        let f = g.files.values().find(|f| f.name == name).unwrap();
        g.files[&f.parents[0]].name.clone()
    };
    assert_eq!(parent_of(&format!("{beach}.sve")), "Images");
    let notes = v
        .docs()
        .iter()
        .find(|d| d.name == "notes.txt")
        .unwrap()
        .doc_id
        .clone();
    assert_eq!(parent_of(&format!("{notes}.sve")), "SecureVault AI");

    // an image an earlier version left in the vault folder is moved on the next sync
    let broken = bad.doc.doc_id;
    {
        let mut g = e.google.state.lock().unwrap();
        let root = g
            .files
            .iter()
            .find(|(_, f)| f.name == "SecureVault AI")
            .unwrap()
            .0
            .clone();
        let f = g
            .files
            .values_mut()
            .find(|f| f.name == format!("{broken}.sve"))
            .unwrap();
        f.parents = vec![root];
    }
    assert_eq!(parent_of(&format!("{broken}.sve")), "SecureVault AI");
    v.refresh().unwrap();
    assert_eq!(parent_of(&format!("{broken}.sve")), "Images");
    assert!(v.warnings.is_empty(), "{:?}", v.warnings);
    assert_eq!(&*v.read(&broken, &quiet).unwrap().2, b"not a jpeg");

    v.delete(&[beach], &|_, _| {}).unwrap();
    assert_eq!(v.search_images("").unwrap().len(), 1);
}

/// A vault in the Drive bin: sign-in offers to restore it (then it unlocks as before) or to
/// start a new vault, which leaves the old one in the bin.
#[test]
fn images_can_be_grouped_in_folders() {
    let e = env("folders", None);
    let mut v = locked(&e.tmp.join("d"), &e.ep, "g-finn")
        .create(PASS, false)
        .unwrap();
    let trips = v.create_image_folder("  Trips ").unwrap();
    assert_eq!(trips.name, "Trips");
    for bad in ["trips", "", "  ", "a\nb"] {
        assert!(v.create_image_folder(bad).is_err(), "{bad:?}");
    }
    let bills = v.create_image_folder("Bills").unwrap();
    let names =
        |v: &Vault| -> Vec<String> { v.image_folders().iter().map(|f| f.name.clone()).collect() };
    assert_eq!(names(&v), ["Bills", "Trips"]);

    // added straight into a folder, and beside the folders
    let p = v.upload("a.jpg", b"one", Some(&trips.id), &quiet).unwrap();
    let a = v.commit_add(p, &quiet).unwrap().doc;
    assert_eq!(a.folder.as_deref(), Some(trips.id.as_str()));
    let b = v.add_bytes("b.jpg", b"two", &quiet).unwrap().doc;
    assert_eq!(b.folder, None);
    let note = v.add_bytes("n.txt", b"abc", &quiet).unwrap().doc;
    assert!(v.upload("c.jpg", b"x", Some("gone"), &quiet).is_err());

    // Drive has the same folders, inside Images
    let path = |id: &str| {
        let g = e.google.state.lock().unwrap();
        let f = g
            .files
            .values()
            .find(|f| f.name == format!("{id}.sve"))
            .unwrap();
        assert_eq!(f.parents.len(), 1);
        let dir = &g.files[&f.parents[0]];
        format!("{}/{}", g.files[&dir.parents[0]].name, dir.name)
    };
    assert_eq!(path(&a.doc_id), "Images/Trips");
    assert_eq!(path(&b.doc_id), "SecureVault AI/Images");

    // moved between folders and back out; another device sees it and can open the image
    v.move_image(&a.doc_id, Some(&bills.id)).unwrap();
    assert_eq!(path(&a.doc_id), "Images/Bills");
    v.move_image(&b.doc_id, Some(&trips.id)).unwrap();
    v.move_image(&b.doc_id, None).unwrap();
    assert_eq!(path(&b.doc_id), "SecureVault AI/Images");
    assert!(v.move_image(&note.doc_id, Some(&trips.id)).is_err());
    let w = locked(&e.tmp.join("d2"), &e.ep, "g-finn")
        .unlock(PASS, false)
        .unwrap();
    assert!(w.warnings.is_empty(), "{:?}", w.warnings);
    assert_eq!(names(&w), ["Bills", "Trips"]);
    let d = w.docs().iter().find(|d| d.doc_id == a.doc_id).unwrap();
    assert_eq!(d.folder.as_deref(), Some(bills.id.as_str()));
    assert_eq!(&*w.read(&a.doc_id, &quiet).unwrap().2, b"one");
    v.delete(&[a.doc_id], &|_, _| {}).unwrap();
    assert_eq!(v.docs().len(), 2);
}

#[test]
fn vault_in_the_bin_can_be_restored_or_replaced() {
    let e = env("bin", None);
    let dir = e.tmp.join("d");
    let mut v = locked(&dir, &e.ep, "g-bea").create(PASS, false).unwrap();
    let id = v
        .add_bytes("a.txt", b"kept note", &quiet)
        .unwrap()
        .doc
        .doc_id;
    v.logout();
    let bin = |on: bool| {
        for f in e.google.state.lock().unwrap().files.values_mut() {
            if f.owner == "g-bea" && (f.tag.is_some() || f.name == "vault.sv") {
                f.trashed = on;
            }
        }
    };

    // restore: back out of the bin, then the old password opens the old files
    bin(true);
    let mut s = locked(&dir, &e.ep, "g-bea");
    assert!(s.in_bin() && !s.has_vault());
    s.restore_from_bin().unwrap();
    assert!(!s.in_bin() && s.has_vault());
    let v = s.unlock(PASS, false).unwrap();
    assert_eq!(&*v.read(&id, &quiet).unwrap().2, b"kept note");
    v.logout();

    // or a new vault: the old one stays in the bin, untouched
    bin(true);
    let s = locked(&dir, &e.ep, "g-bea");
    assert!(s.in_bin());
    let v = s.create("another password!", false).unwrap();
    assert!(v.docs().is_empty());
    let g = e.google.state.lock().unwrap();
    assert_eq!(
        g.files
            .values()
            .filter(|f| f.owner == "g-bea" && f.trashed)
            .count(),
        2
    );
}
