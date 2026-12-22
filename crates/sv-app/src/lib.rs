//! SecureVault AI app (Windows desktop and Android). Runs entirely on this device: all
//! crypto, Google and Drive work happens in `sv-client`; the web UI only calls these
//! commands and never sees keys, tokens or file paths.
// Tauri's Android entry point is a JNI export, which needs `no_mangle`.
#![cfg_attr(mobile, allow(unsafe_code))]

use std::cell::Cell;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use serde::Serialize;
use serde_json::{Value, json};
use sv_client::local_ai::{self, Step};
use sv_client::vault::PendingAdd;
use sv_client::workspace::{Action, Workspace};
use sv_client::{
    Answer, Device, DocInfo, Endpoints, GoogleConfig, ImageFolder, Profile, Session, SignIn, Vault,
};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_fs::FsExt;
use tauri_plugin_opener::OpenerExt;
use zeroize::Zeroizing;

const VIEW_MAX: usize = 512 * 1024;

/// Signed out; signed in with Google but locked; or open.
#[derive(Default)]
struct AppState {
    /// Read-locked by work that only reads the vault (view, save, ask, the upload itself),
    /// so those run side by side; write-locked only for short changes to the index.
    vault: RwLock<Option<Vault>>,
    locked: Mutex<Option<Session>>,
    /// Tasks the user cancelled with ✕ (task ids come from the UI).
    cancelled: Mutex<HashSet<u64>>,
    /// The phone app is in the background (`ai_rest`).
    hidden: AtomicBool,
    /// The spreadsheet open in the editor. Its decrypted bytes stay here, never in the page.
    sheet: Mutex<Option<OpenSheet>>,
    /// Files opened in other apps (desktop): their decrypted copies and what is uploaded.
    ws: Mutex<Option<Workspace>>,
}

struct OpenSheet {
    doc_id: String,
    name: String,
    data: Zeroizing<Vec<u8>>,
}

/// A running task: tells whether the user cancelled it, and forgets the id when done.
struct Task<'a> {
    st: &'a AppState,
    id: u64,
}

impl Task<'_> {
    fn cancelled(&self) -> bool {
        self.st.cancelled.lock().is_ok_and(|c| c.contains(&self.id))
    }
}

impl Drop for Task<'_> {
    fn drop(&mut self) {
        if let Ok(mut c) = self.st.cancelled.lock() {
            c.remove(&self.id);
        }
    }
}

const CANCELLED: &str = "cancelled";

/// Uploaded files are listed together, after this many or this long: each listing rewrites the
/// whole index in Drive.
// shortcut: files uploaded but not listed when the app is killed stay in Drive unlisted
// (harmless, encrypted) and must be added again; clean such files up if it matters.
const LIST_EVERY: (usize, Duration) = (5, Duration::from_secs(30));

type Res<T> = Result<T, String>;

fn endpoints(app: &AppHandle) -> Res<Endpoints> {
    let mut ep = Endpoints::new(GoogleConfig::new(
        env!("SV_GOOGLE_CLIENT_ID"),
        env!("SV_GOOGLE_CLIENT_SECRET"),
    ));
    ep.models = Some(models_dir(app)?);
    Ok(ep)
}

/// This device's AI settings (ai.json): `mode` ("builtin" or "ollama", absent until the user
/// picks one) and `models`, the chat model last chosen in each mode.
fn ai_settings(app: &AppHandle) -> Res<Value> {
    let f = data_dir(app)?.join("ai.json");
    Ok(std::fs::read(f)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({})))
}

fn save_ai_settings(app: &AppHandle, v: &Value) -> Res<()> {
    let dir = data_dir(app)?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("ai.json"), v.to_string()).map_err(|e| e.to_string())
}

/// Large and re-downloadable, so local (not roaming) app data.
fn models_dir(app: &AppHandle) -> Res<PathBuf> {
    Ok(app
        .path()
        .app_local_data_dir()
        .map_err(|e| e.to_string())?
        .join("models"))
}

fn data_dir(app: &AppHandle) -> Res<PathBuf> {
    app.path().app_data_dir().map_err(|e| e.to_string())
}

fn lock_err<T>(_: T) -> String {
    "internal error: state lock poisoned".to_string()
}

fn with_vault<T>(st: &AppState, f: impl FnOnce(&mut Vault) -> sv_client::Result<T>) -> Res<T> {
    let mut g = st.vault.write().map_err(lock_err)?;
    let v = g.as_mut().ok_or("your vault is locked")?;
    f(v).map_err(|e| e.to_string())
}

/// Like `with_vault`, for work that only reads: it runs alongside other readers.
fn read_vault<T>(st: &AppState, f: impl FnOnce(&Vault) -> sv_client::Result<T>) -> Res<T> {
    let g = st.vault.read().map_err(lock_err)?;
    let v = g.as_ref().ok_or("your vault is locked")?;
    f(v).map_err(|e| e.to_string())
}

fn open_vault(st: &State<AppState>, v: Vault) -> Res<()> {
    *st.locked.lock().map_err(lock_err)? = None;
    if let Some(old) = st.vault.write().map_err(lock_err)?.replace(v) {
        old.logout();
    }
    Ok(())
}

fn opener(app: &AppHandle) -> impl Fn(&str) -> sv_client::Result<()> + '_ {
    move |url: &str| {
        app.opener()
            .open_url(url, None::<&str>)
            .map_err(|e| sv_client::Error(format!("could not open the browser: {e}")))
    }
}

/// Progress for the UI: emits `progress` events `{task, op, file, index, total, stage, pct}`,
/// skipping repeats so a large download does not flood the window.
fn progress<'a>(
    app: &'a AppHandle,
    task: u64,
    op: &'a str,
    file: &'a str,
    index: usize,
    total: usize,
) -> impl Fn(&'static str, Option<u8>) + 'a {
    let last = Cell::new(("", None));
    move |stage: &'static str, pct: Option<u8>| {
        if last.replace((stage, pct)) != (stage, pct) {
            let _ = app.emit(
                "progress",
                json!({"task": task, "op": op, "file": file, "index": index, "total": total, "stage": stage, "pct": pct}),
            );
        }
    }
}

/// Bring the app back in front of the browser after Google's sign-in page (desktop only:
/// Android does not let an app bring itself to the front).
fn focus(_app: &AppHandle) {
    #[cfg(desktop)]
    if let Some(w) = _app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

#[derive(Serialize)]
struct Status {
    /// "out", "locked" or "open".
    state: &'static str,
    email: Option<String>,
    last_email: Option<String>,
    /// When locked: whether this Google account already has a vault.
    has_vault: bool,
    remembered: bool,
    /// Unlocked (or locked) from this device's copy, without internet.
    offline: bool,
    /// The Google account whose vault this device can open offline.
    offline_email: Option<String>,
    warnings: Vec<String>,
    /// Locked with no vault, but this account's vault is in the Google Drive bin.
    in_bin: bool,
}

#[tauri::command(async)]
fn status(app: AppHandle, st: State<AppState>) -> Res<Status> {
    let dir = data_dir(&app)?;
    let last_email = Device::load(&dir).last_email;
    let offline_email = Vault::offline_available(&dir);
    let v = st.vault.read().map_err(lock_err)?;
    let l = st.locked.lock().map_err(lock_err)?;
    Ok(match (v.as_ref(), l.as_ref()) {
        (Some(v), _) => Status {
            state: "open",
            email: Some(v.email().to_string()),
            last_email,
            has_vault: true,
            remembered: v.remembered(),
            offline: v.offline_mode(),
            offline_email,
            warnings: v.warnings.clone(),
            in_bin: false,
        },
        (None, Some(s)) => Status {
            state: "locked",
            email: Some(s.email().to_string()),
            last_email,
            has_vault: s.has_vault(),
            remembered: false,
            offline: s.offline(),
            offline_email,
            warnings: Vec::new(),
            in_bin: s.in_bin(),
        },
        (None, None) => Status {
            state: "out",
            email: None,
            last_email,
            has_vault: false,
            remembered: false,
            offline: false,
            offline_email,
            warnings: Vec::new(),
            in_bin: false,
        },
    })
}

/// Sign in with Google in the browser. Opens the vault on a remembered device; otherwise
/// the UI asks for the vault password (or a new one) next.
#[tauri::command(async)]
fn google_sign_in(app: AppHandle, st: State<AppState>) -> Res<()> {
    let r = Vault::google(&data_dir(&app)?, &endpoints(&app)?, &opener(&app));
    focus(&app);
    match r.map_err(|e| e.to_string())? {
        SignIn::Unlocked(v) => open_vault(&st, *v),
        SignIn::Locked(s) => {
            *st.locked.lock().map_err(lock_err)? = Some(*s);
            Ok(())
        }
    }
}

/// Open the vault last used on this device without internet (password next, unless
/// this device remembers the key).
#[tauri::command(async)]
fn open_offline(app: AppHandle, st: State<AppState>) -> Res<()> {
    match Vault::offline(&data_dir(&app)?, &endpoints(&app)?).map_err(|e| e.to_string())? {
        SignIn::Unlocked(v) => open_vault(&st, *v),
        SignIn::Locked(s) => {
            *st.locked.lock().map_err(lock_err)? = Some(*s);
            Ok(())
        }
    }
}

/// Unlock the vault (`create`: make a new one) with the vault password.
#[tauri::command(async)]
fn unlock(st: State<AppState>, password: String, remember: bool, create: bool) -> Res<()> {
    let v = {
        let g = st.locked.lock().map_err(lock_err)?;
        let s = g.as_ref().ok_or("sign in with Google first")?;
        if create {
            s.create(&password, remember)
        } else {
            s.unlock(&password, remember)
        }
    }
    .map_err(|e| e.to_string())?;
    open_vault(&st, v)
}

/// Lock the vault and forget the Google sign-in.
#[tauri::command(async)]
fn logout(st: State<AppState>) -> Res<()> {
    *st.sheet.lock().map_err(lock_err)? = None;
    // copies still open stay on disk; this account's next unlock takes them up
    *st.ws.lock().map_err(lock_err)? = None;
    *st.locked.lock().map_err(lock_err)? = None;
    if let Some(v) = st.vault.write().map_err(lock_err)?.take() {
        v.logout();
    }
    Ok(())
}

#[tauri::command(async)]
fn get_profile(st: State<AppState>) -> Res<Profile> {
    read_vault(&st, |v| v.profile())
}

#[tauri::command(async)]
fn save_profile(st: State<AppState>, display_name: String, email: String) -> Res<()> {
    with_vault(&st, |v| {
        v.save_profile(&Profile {
            display_name,
            email,
        })
    })
}

#[tauri::command(async)]
fn set_remember(st: State<AppState>, on: bool) -> Res<()> {
    read_vault(&st, |v| v.set_remembered(on))
}

/// "Restore it": take the vault found in the Google Drive bin back out; the UI then unlocks it.
#[tauri::command(async)]
fn restore_vault(st: State<AppState>) -> Res<()> {
    let mut l = st.locked.lock().map_err(lock_err)?;
    let s = l.as_mut().ok_or("sign in with Google first")?;
    s.restore_from_bin().map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn list(st: State<AppState>) -> Res<Vec<DocInfo>> {
    read_vault(&st, |v| Ok(v.docs().to_vec()))
}

#[tauri::command(async)]
fn refresh(st: State<AppState>) -> Res<Vec<DocInfo>> {
    with_vault(&st, |v| {
        v.refresh()?;
        Ok(v.docs().to_vec())
    })
}

/// Android's `NamesPlugin.kt`.
#[cfg(target_os = "android")]
struct Names(tauri::plugin::PluginHandle<tauri::Wry>);

#[cfg(target_os = "android")]
fn names_plugin() -> tauri::plugin::TauriPlugin<tauri::Wry> {
    tauri::plugin::Builder::new("names")
        .setup(|app, api| {
            let h = api.register_android_plugin("ai.securevault.salvage", "NamesPlugin")?;
            app.manage(Names(h));
            Ok(())
        })
        .build()
}

/// The name Android tells for a picked file. Desktop paths carry it themselves.
#[cfg(target_os = "android")]
fn picked_name(app: &AppHandle, uri: &str) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct R {
        name: String,
    }
    let r = app
        .state::<Names>()
        .0
        .run_mobile_plugin::<R>("fileName", json!({ "uri": uri }));
    r.ok().map(|r| r.name)
}
#[cfg(not(target_os = "android"))]
fn picked_name(_: &AppHandle, _: &str) -> Option<String> {
    None
}

#[derive(Serialize)]
struct AddOutcome {
    name: String,
    ok: bool,
    message: Option<String>,
}

/// Encrypt and upload the picked files, one by one. The upload itself runs under a read
/// lock, so viewing, saving and asking keep working meanwhile; only the short index update
/// takes the vault for itself, once per few files. ✕ (`cancel`) stops before the next file, and deletes a file
/// that is uploaded but not listed yet.
#[tauri::command(async)]
fn add_files(
    app: AppHandle,
    st: State<AppState>,
    task: u64,
    images: Option<bool>,
    folder: Option<String>,
) -> Res<Vec<AddOutcome>> {
    let task = Task { st: &st, id: task };
    let images = images.unwrap_or(false);
    let dialog = app.dialog().file().set_title(if images {
        "Add images to the vault"
    } else {
        "Add documents to the vault"
    });
    // Android's picker filters by MIME type and has no "All files": show everything there.
    #[cfg(desktop)]
    let dialog = if images {
        dialog.add_filter("Images", &["jpg", "jpeg", "png", "webp", "gif", "bmp"])
    } else {
        dialog.add_filter(
            "Documents",
            &["pdf", "docx", "xlsx", "txt", "md", "markdown", "csv"],
        )
    }
    .add_filter("All files", &["*"]);
    let Some(picked) = dialog.blocking_pick_files() else {
        return Ok(Vec::new());
    };
    let total = picked.len();
    let mut out: Vec<AddOutcome> = Vec::new();
    let mut waiting: Vec<(usize, PendingAdd)> = Vec::new(); // uploaded, not listed yet
    let mut listed = Instant::now();
    for (i, fp) in picked.into_iter().enumerate() {
        if task.cancelled() {
            break;
        }
        let link = fp.to_string();
        let given = picked_name(&app, &link);
        let file = match fp.clone().into_path() {
            // Desktop: a real path (size-checked before it is read).
            Ok(path) => sv_client::vault::read_upload(&path).map_err(|e| {
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
                (name.unwrap_or_default(), e.to_string())
            }),
            // Android: a content:// URI, readable only through the fs plugin.
            Err(_) => match app.fs().read(fp) {
                Ok(data) => {
                    let data = Zeroizing::new(data);
                    let name = sv_client::extract::upload_name(given.as_deref(), &link, &data);
                    Ok((name, data))
                }
                Err(e) => Err((
                    sv_client::extract::upload_name(given.as_deref(), &link, b""),
                    format!("could not read the file: {e}"),
                )),
            },
        };
        let (name, added) = match file {
            Err((name, e)) => (name, Err(e)),
            Ok((name, data)) => {
                let p = progress(&app, task.id, "upload", &name, i + 1, total);
                let added = read_vault(&st, |v| {
                    let pending = v.upload(&name, &data, folder.as_deref(), &p)?;
                    if task.cancelled() {
                        v.discard_add(pending);
                        return Err(sv_client::Error(CANCELLED.to_string()));
                    }
                    Ok(pending)
                });
                drop(p);
                (name, added)
            }
        };
        let (ok, message) = match added {
            Ok(p) => {
                let note = p.note.clone();
                waiting.push((i, p));
                (true, note)
            }
            Err(e) => (false, Some(e)),
        };
        out.push(AddOutcome { name, ok, message });
        if waiting.len() >= LIST_EVERY.0 || listed.elapsed() > LIST_EVERY.1 {
            list_added(&app, &task, total, &mut waiting, &mut out);
            listed = Instant::now();
        }
    }
    list_added(&app, &task, total, &mut waiting, &mut out);
    Ok(out)
}

/// List uploaded files in the vault; if that fails, their outcomes say so.
fn list_added(
    app: &AppHandle,
    task: &Task,
    total: usize,
    waiting: &mut Vec<(usize, PendingAdd)>,
    out: &mut [AddOutcome],
) {
    let (at, pending): (Vec<usize>, Vec<PendingAdd>) = waiting.drain(..).unzip();
    let Some(&last) = at.last() else { return };
    let name = out[last].name.clone();
    let p = progress(app, task.id, "upload", &name, last + 1, total);
    if let Err(e) = with_vault(task.st, |v| v.commit_adds(pending, &p)) {
        for i in at {
            (out[i].ok, out[i].message) = (false, Some(e.clone()));
        }
    }
}

/// Decrypt for viewing: PDFs as base64 (shown by the built-in PDF viewer), others as text.
#[tauri::command(async)]
fn view(app: AppHandle, st: State<AppState>, doc_id: String, task: u64) -> Res<Value> {
    let task = Task { st: &st, id: task };
    let (name, mime, pt) = read_vault(&st, |v| {
        v.read(&doc_id, &progress(&app, task.id, "read", "", 1, 1))
    })?;
    if task.cancelled() {
        return Err(CANCELLED.into());
    }
    if mime == "application/pdf" {
        return Ok(json!({"name": name, "pdf_b64": Base64::encode_string(&pt)}));
    }
    if mime.starts_with("image/") {
        return Ok(json!({"name": name, "mime": mime, "image_b64": Base64::encode_string(&pt)}));
    }
    let text = sv_client::extract::text(&name, &pt)
        .map_err(|e| e.to_string())?
        .ok_or("no preview for this file type: use Save")?;
    let text = match text.char_indices().nth(VIEW_MAX) {
        Some((i, _)) => format!("{}\n\n[preview truncated]", &text[..i]),
        None => text,
    };
    Ok(json!({"name": name, "text": text}))
}

/// Decrypt a spreadsheet for the editor: its sheets and cells.
#[tauri::command(async)]
fn sheet_open(app: AppHandle, st: State<AppState>, doc_id: String, task: u64) -> Res<Value> {
    let task = Task { st: &st, id: task };
    let (name, _, data) = read_vault(&st, |v| {
        v.read(&doc_id, &progress(&app, task.id, "read", "", 1, 1))
    })?;
    if task.cancelled() {
        return Err(CANCELLED.into());
    }
    let book = sv_client::sheet::open(&name, &data).map_err(|e| e.to_string())?;
    let open = OpenSheet {
        doc_id,
        name: name.clone(),
        data,
    };
    *st.sheet.lock().map_err(lock_err)? = Some(open);
    Ok(json!({"name": name, "book": book}))
}

/// Open a document in the app this computer uses for it (Excel, Word, a PDF reader…). Every
/// save there is uploaded as a new version (`watch`); the copy is deleted once it is closed.
#[tauri::command(async)]
fn open_external(app: AppHandle, st: State<AppState>, doc_id: String, task: u64) -> Res<Value> {
    if cfg!(mobile) {
        return Err("files open in other apps on a computer only".into());
    }
    let task = Task { st: &st, id: task };
    let (name, _, data) = read_vault(&st, |v| {
        v.read(&doc_id, &progress(&app, task.id, "read", "", 1, 1))
    })?;
    if task.cancelled() {
        return Err(CANCELLED.into());
    }
    let path = {
        let mut g = st.ws.lock().map_err(lock_err)?;
        workspace(&app, &st, &mut g)?
            .add(&doc_id, &name, &data)
            .map_err(|e| e.to_string())?
    };
    open_path(&app, &path)?;
    let list = opened_list(st.clone())?;
    let _ = app.emit("opened", json!({"list": list, "changed": false}));
    Ok(json!({"name": name}))
}

fn open_path(app: &AppHandle, path: &std::path::Path) -> Res<()> {
    #[cfg(desktop)]
    return app
        .opener()
        .open_path(path.to_string_lossy(), None::<&str>)
        .map_err(|e| format!("could not open it: {e}"));
    #[cfg(mobile)]
    {
        let _ = (app, path);
        Err("files open in other apps on a computer only".into())
    }
}

/// The open vault's workspace, made (and its copies from earlier runs taken up) if needed.
fn workspace<'a>(
    app: &AppHandle,
    st: &AppState,
    g: &'a mut Option<Workspace>,
) -> Res<&'a mut Workspace> {
    let email = read_vault(st, |v| Ok(v.email().to_string()))?;
    if g.as_ref().is_none_or(|w| w.account() != email) {
        let root = app.path().app_local_data_dir().map_err(|e| e.to_string())?;
        let mut w = Workspace::new(root.join("open"), &email);
        w.adopt();
        *g = Some(w);
    }
    g.as_mut()
        .ok_or_else(|| "internal error: no workspace".to_string())
}

/// At unlock: take up files left open by an earlier run (a crash, or SecureVault closed
/// first). Saves made since are uploaded, and each copy is deleted once it is closed.
#[tauri::command(async)]
fn opened_recover(app: AppHandle, st: State<AppState>) -> Res<Vec<sv_client::workspace::Info>> {
    if cfg!(mobile) {
        return Ok(Vec::new());
    }
    let mut g = st.ws.lock().map_err(lock_err)?;
    Ok(workspace(&app, &st, &mut g)?.list())
}

/// Saves from other apps are being uploaded (closing the app waits for them).
#[tauri::command(async)]
fn opened_busy(st: State<AppState>) -> Res<bool> {
    let g = st.ws.lock().map_err(lock_err)?;
    Ok(g.as_ref().is_some_and(Workspace::busy))
}

/// The files open in other apps.
#[tauri::command(async)]
fn opened_list(st: State<AppState>) -> Res<Vec<sv_client::workspace::Info>> {
    let g = st.ws.lock().map_err(lock_err)?;
    Ok(g.as_ref().map(Workspace::list).unwrap_or_default())
}

/// Bring an open file up again in its app.
#[tauri::command(async)]
fn opened_show(app: AppHandle, st: State<AppState>, id: u64) -> Res<()> {
    let path = st
        .ws
        .lock()
        .map_err(lock_err)?
        .as_ref()
        .and_then(|w| w.path(id));
    open_path(&app, &path.ok_or("that file is closed")?)
}

/// Finished with a file (for apps that do not say when they close it): its last saves are
/// uploaded, then its copy is deleted.
#[tauri::command(async)]
fn opened_done(st: State<AppState>, id: u64) -> Res<()> {
    if let Some(w) = st.ws.lock().map_err(lock_err)?.as_mut() {
        w.done(id);
    }
    Ok(())
}

/// Once a second: upload what was saved in other apps, and delete the copies of closed files.
/// Emits `opened` `{list, changed, notes, indexed}`: `changed`, the file list changed too;
/// `indexed`, closed files embedded again; `notes`, closed files that could not be.
#[cfg(desktop)]
fn watch(app: AppHandle) {
    let st = app.state::<AppState>();
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let actions = match st.ws.lock() {
            Ok(mut g) => g
                .as_mut()
                .map(|w| w.step(Instant::now()))
                .unwrap_or_default(),
            Err(_) => return,
        };
        if actions.is_empty() {
            continue;
        }
        let (mut changed, mut notes, mut indexed) = (false, Vec::new(), Vec::new());
        for a in actions {
            let (id, doc_id, name, data, hash) = match a {
                Action::Upload {
                    id,
                    doc_id,
                    name,
                    data,
                    hash,
                } => (id, doc_id, name, data, hash),
                Action::Closed { data: None, .. } => continue,
                Action::Closed {
                    doc_id,
                    name,
                    data: Some(data),
                    ..
                } => {
                    // saves while it was open kept the old search data: embed it once, now
                    match reindex(&st, &doc_id, &data) {
                        Ok(None) => {
                            changed = true;
                            indexed.push(name);
                        }
                        Ok(Some(n)) | Err(n) => notes.push(format!("{name}: {n}")),
                    }
                    continue;
                }
            };
            let _ = app.emit(
                "opened",
                json!({"list": opened_list(st.clone()).unwrap_or_default(), "changed": false}),
            );
            let r = upload_opened(&app, &st, &doc_id, &name, &data);
            let Ok(mut g) = st.ws.lock() else { return };
            let Some(w) = g.as_mut() else { continue };
            match r {
                Ok(new_id) => {
                    changed = true;
                    let at = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    w.uploaded(id, &new_id, hash, at);
                }
                Err(e) => w.failed(id, e, Instant::now()),
            }
        }
        let list = opened_list(st.clone()).unwrap_or_default();
        let _ = app.emit(
            "opened",
            json!({"list": list, "changed": changed, "notes": notes, "indexed": indexed}),
        );
    }
}

/// New search data for a file closed in another app, from its last saved contents.
#[cfg(desktop)]
fn reindex(st: &AppState, doc_id: &str, data: &[u8]) -> Res<Option<String>> {
    let quiet = |_: &'static str, _: Option<u8>| ();
    let p = read_vault(st, |v| v.reindex(doc_id, data, &quiet))?;
    with_vault(st, |v| v.commit_index(p, &quiet))
}

/// A save from another app, as the newest version of the document; or, if the document was
/// deleted meanwhile, as a new one, so the save is not lost. Returns the new doc id.
#[cfg(desktop)]
fn upload_opened(
    app: &AppHandle,
    st: &AppState,
    doc_id: &str,
    name: &str,
    data: &[u8],
) -> Res<String> {
    let cur = read_vault(st, |v| Ok(v.current_of(doc_id).map(|d| d.doc_id.clone())))?;
    if let Some(cur) = cur {
        return save_version(app, st, 0, &cur, name, data, false).map(|(d, _)| d.doc_id);
    }
    let p = progress(app, 0, "upload", name, 1, 1);
    let pending = read_vault(st, |v| v.upload(name, data, None, &p))?;
    with_vault(st, |v| v.commit_add(pending, &p)).map(|a| a.doc.doc_id)
}

/// Upload `data` as the newest version of document `cur` and list it in its place, keeping
/// the earlier versions (and removing those past `MAX_VERSIONS`). The new version is listed
/// before anything is removed, so a failure at any step loses nothing. Returns the new
/// version, and a warning if old versions could not be tidied.
fn save_version(
    app: &AppHandle,
    st: &AppState,
    task: u64,
    cur: &str,
    name: &str,
    data: &[u8],
    embed: bool,
) -> Res<(DocInfo, Option<String>)> {
    let p = progress(app, task, "save", name, 1, 1);
    let pending = read_vault(st, |v| v.upload_version(cur, data, embed, &p))?;
    let added = with_vault(st, |v| v.commit_add(pending, &p))?;
    p("tidying", None);
    let warning = with_vault(st, |v| v.prune_versions()).err();
    Ok((added.doc, warning))
}

/// Save the editor's changes as a new version of the spreadsheet. They are kept in an
/// encrypted draft on this device first, so a crash or a lost connection loses nothing:
/// the next unlock saves the draft (`draft_save`).
#[tauri::command(async)]
fn sheet_save(
    app: AppHandle,
    st: State<AppState>,
    edits: Vec<sv_client::sheet::Edit>,
    task: u64,
) -> Res<Value> {
    let mut g = st.sheet.lock().map_err(lock_err)?; // one save at a time
    let open = g.as_mut().ok_or("no spreadsheet is open")?;
    read_vault(&st, |v| v.save_draft(&open.doc_id, &open.name, &edits))?;
    let data = Zeroizing::new(
        sv_client::sheet::save(&open.name, &open.data, &edits).map_err(|e| e.to_string())?,
    );
    let (doc, warning) = save_version(&app, &st, task, &open.doc_id, &open.name, &data, true)?;
    let old = std::mem::replace(&mut open.doc_id, doc.doc_id.clone());
    open.data = data;
    let _ = read_vault(&st, |v| v.remove_draft(&old)); // left behind, it is saved again: no harm
    let book = sv_client::sheet::open(&open.name, &open.data).map_err(|e| e.to_string())?;
    Ok(json!({"doc": doc, "book": book, "warning": warning}))
}

/// Keep the editor's unsaved edits in an encrypted draft on this device.
#[tauri::command(async)]
fn sheet_draft(st: State<AppState>, edits: Vec<sv_client::sheet::Edit>) -> Res<()> {
    let g = st.sheet.lock().map_err(lock_err)?;
    let open = g.as_ref().ok_or("no spreadsheet is open")?;
    read_vault(&st, |v| v.save_draft(&open.doc_id, &open.name, &edits))
}

/// Make an earlier version the newest one. The version shown until now stays as an earlier
/// version, so restoring loses nothing either.
#[tauri::command(async)]
fn sheet_restore(app: AppHandle, st: State<AppState>, version: String, task: u64) -> Res<Value> {
    let mut g = st.sheet.lock().map_err(lock_err)?;
    let open = g.as_mut().ok_or("no spreadsheet is open")?;
    let (_, _, data) = read_vault(&st, |v| {
        v.read(&version, &progress(&app, task, "save", &open.name, 1, 1))
    })?;
    let book = sv_client::sheet::open(&open.name, &data).map_err(|e| e.to_string())?;
    let (doc, warning) = save_version(&app, &st, task, &open.doc_id, &open.name, &data, true)?;
    open.doc_id = doc.doc_id.clone();
    open.data = data;
    Ok(json!({"doc": doc, "book": book, "warning": warning}))
}

/// Unsaved spreadsheet edits kept on this device: the file they belong to (`current`, absent
/// if it is gone from the vault) and how many cells changed.
#[tauri::command(async)]
fn drafts(st: State<AppState>) -> Res<Vec<Value>> {
    read_vault(&st, |v| {
        Ok(v.drafts()
            .into_iter()
            .map(|d| {
                let current = v.current_of(&d.doc_id).map(|c| c.doc_id.clone());
                json!({"doc_id": d.doc_id, "name": d.name, "count": d.edits.len(), "saved": d.saved, "current": current})
            })
            .collect())
    })
}

/// Save a draft's edits onto the newest version of its file, then forget the draft.
#[tauri::command(async)]
fn draft_save(app: AppHandle, st: State<AppState>, doc_id: String, task: u64) -> Res<()> {
    let (draft, cur) = read_vault(&st, |v| {
        let d = (v.drafts().into_iter())
            .find(|d| d.doc_id == doc_id)
            .ok_or_else(|| sv_client::Error("the draft is gone".into()))?;
        let cur = v
            .current_of(&doc_id)
            .map(|c| c.doc_id.clone())
            .ok_or_else(|| sv_client::Error("the file is no longer in your vault".into()))?;
        Ok((d, cur))
    })?;
    let (name, _, data) = read_vault(&st, |v| {
        v.read(&cur, &progress(&app, task, "save", &draft.name, 1, 1))
    })?;
    let data = sv_client::sheet::save(&name, &data, &draft.edits).map_err(|e| e.to_string())?;
    save_version(&app, &st, task, &cur, &name, &data, true)?;
    read_vault(&st, |v| v.remove_draft(&doc_id))
}

#[tauri::command(async)]
fn draft_discard(st: State<AppState>, doc_id: String) -> Res<()> {
    read_vault(&st, |v| v.remove_draft(&doc_id))
}

#[tauri::command(async)]
fn sheet_close(st: State<AppState>) -> Res<()> {
    *st.sheet.lock().map_err(lock_err)? = None;
    Ok(())
}

/// Decrypt and write to a location the user picks. Returns false if cancelled.
#[tauri::command(async)]
fn save_as(app: AppHandle, st: State<AppState>, doc_id: String, task: u64) -> Res<bool> {
    let task = Task { st: &st, id: task };
    let name = read_vault(&st, |v| {
        Ok(v.docs()
            .iter()
            .find(|d| d.doc_id == doc_id)
            .map(|d| d.name.clone())
            .unwrap_or_default())
    })?;
    let Some(dest) = app
        .dialog()
        .file()
        .set_file_name(&name)
        .blocking_save_file()
    else {
        return Ok(false);
    };
    let dest = dest.into_path().map_err(|e| e.to_string())?;
    let (_, _, pt) = read_vault(&st, |v| {
        v.read(&doc_id, &progress(&app, task.id, "read", &name, 1, 1))
    })?;
    if task.cancelled() {
        return Ok(false); // nothing decrypted is written
    }
    std::fs::write(&dest, &*pt).map_err(|e| e.to_string())?;
    Ok(true)
}

/// ✕ on a task: it stops at its next safe point (see `add_files`, `view`, `save_as`).
#[tauri::command]
fn cancel(st: State<AppState>, task: u64) -> Res<()> {
    st.cancelled.lock().map_err(lock_err)?.insert(task);
    Ok(())
}

#[tauri::command(async)]
fn delete(app: AppHandle, st: State<AppState>, doc_ids: Vec<String>, task: u64) -> Res<()> {
    let total = doc_ids.len();
    with_vault(&st, |v| {
        v.delete(&doc_ids, &|stage, n| {
            let _ = app.emit(
                "progress",
                json!({"task": task, "op": "delete", "index": n, "total": total, "stage": stage}),
            );
        })
    })
}

#[tauri::command(async)]
fn ask(
    app: AppHandle,
    st: State<AppState>,
    question: String,
    model: String,
    task: u64,
) -> Res<Answer> {
    let task = Task { st: &st, id: task };
    let answer = read_vault(&st, |v| {
        v.ask(&question, &model, &mut |s| {
            let _ = app.emit(
                "answer",
                match s {
                    Step::Loading => json!({"task": task.id, "stage": "loading"}),
                    Step::Reading(done, total) => {
                        json!({"task": task.id, "stage": "reading", "pct": done * 100 / total.max(1)})
                    }
                    Step::Text(text) => json!({"task": task.id, "text": text}),
                },
            );
            !task.cancelled()
        })
    });
    if st.hidden.load(Ordering::SeqCst) {
        let _ = models_dir(&app).map(|d| local_ai::rest(&d)); // kept loaded by this question
    }
    answer
}

/// Images matching `query` (names, and what they show once image search is on), best first.
#[tauri::command(async)]
fn search_images(st: State<AppState>, query: String) -> Res<Vec<String>> {
    read_vault(&st, |v| v.search_images(&query))
}

/// The user's image folders, which are folders in their Google Drive too.
#[tauri::command(async)]
fn image_folders(st: State<AppState>) -> Res<Vec<ImageFolder>> {
    read_vault(&st, |v| Ok(v.image_folders().to_vec()))
}

#[tauri::command(async)]
fn create_image_folder(st: State<AppState>, name: String) -> Res<ImageFolder> {
    with_vault(&st, |v| v.create_image_folder(&name))
}

#[tauri::command(async)]
fn move_image(st: State<AppState>, doc_id: String, folder: Option<String>) -> Res<()> {
    with_vault(&st, |v| v.move_image(&doc_id, folder.as_deref()))
}

#[tauri::command(async)]
fn models() -> Res<Vec<String>> {
    sv_client::rag::Ollama::new(sv_client::rag::DEFAULT_OLLAMA)
        .and_then(|o| o.models())
        .map_err(|e| e.to_string())
}

#[derive(Serialize)]
struct AiStatus {
    /// "builtin", "ollama", or null before the user chose.
    mode: Option<String>,
    /// The chat model last chosen in this mode, if any.
    model: Option<String>,
    embed: bool,
    chat: bool,
    /// Bytes still to download for both models.
    missing: u64,
    /// The built-in chat model on this device (smaller on phones).
    chat_label: &'static str,
    /// Every built-in chat model on this device (phones also offer a fast one).
    builtin: Vec<BuiltinModel>,
    /// Size of the embedding model, which every built-in setup also downloads.
    embed_size: u64,
    /// Image search is on: its CLIP files are downloaded (only after the user opts in).
    images: bool,
    /// Bytes image search still needs to download.
    images_missing: u64,
}

#[derive(Serialize)]
struct BuiltinModel {
    /// The model name the UI sends to `ask` and `ai_download`.
    id: &'static str,
    label: &'static str,
    size: u64,
    ready: bool,
}

#[tauri::command(async)]
fn set_ai_mode(app: AppHandle, mode: String) -> Res<()> {
    if mode != "builtin" && mode != "ollama" {
        return Err("unknown AI mode".into());
    }
    let mut v = ai_settings(&app)?;
    v["mode"] = json!(mode);
    save_ai_settings(&app, &v)
}

/// Remember `model` as the chat model of the current mode.
#[tauri::command(async)]
fn set_ai_model(app: AppHandle, model: String) -> Res<()> {
    let mut v = ai_settings(&app)?;
    remember_model(&mut v, &model);
    save_ai_settings(&app, &v)
}

fn remember_model(v: &mut Value, model: &str) {
    let mode = v["mode"].as_str().unwrap_or("builtin").to_string();
    if !v["models"].is_object() {
        v["models"] = json!({});
    }
    v["models"][mode] = json!(model);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_mode_remembers_its_own_model() {
        let mut v = json!({"mode": "builtin"});
        remember_model(&mut v, "builtin");
        v["mode"] = json!("ollama");
        remember_model(&mut v, "gemma3:4b");
        assert_eq!(
            v["models"],
            json!({"builtin": "builtin", "ollama": "gemma3:4b"})
        );
        let mut old = json!({"mode": "ollama", "models": "junk"}); // a bad file is repaired
        remember_model(&mut old, "qwen3:4b");
        assert_eq!(old["models"], json!({"ollama": "qwen3:4b"}));
    }
}

#[tauri::command(async)]
fn ai_status(app: AppHandle) -> Res<AiStatus> {
    let dir = models_dir(&app)?;
    let embed = local_ai::ready(&dir, &local_ai::EMBED);
    let chat = local_ai::ready(&dir, &local_ai::CHAT);
    let missing = [(embed, local_ai::EMBED.size), (chat, local_ai::CHAT.size)]
        .iter()
        .filter(|(ok, _)| !ok)
        .map(|(_, n)| n)
        .sum();
    let settings = ai_settings(&app)?;
    let mode = settings["mode"].as_str().map(str::to_string);
    let model = mode
        .as_deref()
        .and_then(|m| settings["models"][m].as_str())
        .map(str::to_string);
    Ok(AiStatus {
        mode,
        model,
        embed,
        chat,
        missing,
        chat_label: local_ai::CHAT.label,
        builtin: local_ai::CHAT_MODELS
            .iter()
            .map(|(id, m)| BuiltinModel {
                id,
                label: m.label,
                size: m.size,
                ready: local_ai::ready(&dir, m),
            })
            .collect(),
        embed_size: local_ai::EMBED.size,
        images: local_ai::CLIP.iter().all(|m| local_ai::ready(&dir, m)),
        images_missing: local_ai::CLIP
            .iter()
            .filter(|m| !local_ai::ready(&dir, m))
            .map(|m| m.size)
            .sum(),
    })
}

/// Download (or resume) the embedding model and a built-in chat model (`model`, default the
/// main one), emitting "progress" events with op "setup".
#[tauri::command(async)]
fn ai_download(app: AppHandle, model: Option<String>, task: u64) -> Res<()> {
    let dir = models_dir(&app)?;
    // "search": only the search model, for answers from Ollama. "images": image search, which
    // the user turns on in Images (nothing is downloaded for it before that).
    let mut files = vec![local_ai::EMBED];
    let images = model.as_deref() == Some("images");
    if images {
        files = local_ai::CLIP.to_vec();
    } else if model.as_deref() != Some("search") {
        files.push(
            local_ai::chat_model(model.as_deref().unwrap_or_default())
                .ok_or("unknown built-in model")?,
        );
    }
    // Two downloads can want the same file (each chat model brings the search model), and both
    // would write its .part file: one at a time, with image search on its own.
    static BUSY: [Mutex<()>; 2] = [Mutex::new(()), Mutex::new(())];
    for (i, m) in files.iter().enumerate() {
        if local_ai::ready(&dir, m) {
            continue;
        }
        let _one = BUSY[usize::from(images)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let p = progress(&app, task, "setup", m.label, i, files.len());
        p("downloading", Some(0));
        local_ai::download(&dir, m, &|done, total| {
            if done >= total {
                p("verifying", None); // hashing a 2.5 GB file takes a few seconds
            } else {
                p("downloading", u8::try_from(done * 100 / total.max(1)).ok());
            }
        })
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Get `model` ready ahead of the first question: load the search model and `model`, and free
/// the GPU of the other engine's chat model (both at once overflow a 6 GB GPU into shared
/// memory, and every answer slows down several times).
#[tauri::command(async)]
fn ai_warm(app: AppHandle, st: State<AppState>, model: String) -> Res<()> {
    st.hidden.store(false, Ordering::SeqCst);
    let dir = models_dir(&app)?;
    let builtin = local_ai::chat_model(&model);
    let ollama = sv_client::rag::Ollama::new(sv_client::rag::DEFAULT_OLLAMA).ok();
    if builtin.is_some() {
        // Ollama may not be running (or exist, on phones): nothing to free then.
        let _ = ollama.as_ref().map(|o| o.unload_chat());
    } else {
        local_ai::unload_chat(&dir).map_err(|e| e.to_string())?;
    }
    for (m, embedding) in [(Some(local_ai::EMBED), true), (builtin, false)] {
        if let Some(m) = m.filter(|m| local_ai::ready(&dir, m)) {
            local_ai::warm(&local_ai::path(&dir, &m), embedding).map_err(|e| e.to_string())?;
        }
    }
    if let Some(o) = ollama.filter(|_| builtin.is_none() && !model.is_empty()) {
        o.warm(&model).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The phone app went to the background: give back the chat model's memory (over 1 GB), or
/// Android closes the app first when memory runs short, and the user has to sign in again.
/// Waits a moment, so a quick look at another app costs no reload. `ai_warm` loads it again.
#[tauri::command(async)]
fn ai_rest(app: AppHandle, st: State<AppState>) -> Res<()> {
    st.hidden.store(true, Ordering::SeqCst);
    std::thread::sleep(std::time::Duration::from_secs(5));
    if st.hidden.load(Ordering::SeqCst) {
        local_ai::rest(&models_dir(&app)?).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Windows Acrylic behind the transparent page; where the OS refuses it, paint the window
/// solid so the transparent page never shows the desktop raw.
#[cfg(desktop)]
fn glass(app: &AppHandle) {
    use tauri::utils::config::WindowEffectsConfig;
    use tauri::window::{Color, Effect};
    let Some(w) = app.get_webview_window("main") else {
        return;
    };
    // shortcut: Mac windows are see-through only with Apple's private API: solid there
    if cfg!(target_os = "macos") {
        let _ = w.set_background_color(Some(Color(233, 232, 248, 255)));
        return;
    }
    let fx = WindowEffectsConfig {
        effects: vec![Effect::Acrylic],
        color: Some(Color(240, 239, 251, 90)),
        ..Default::default()
    };
    if w.set_effects(fx).is_err() {
        let _ = w.set_background_color(Some(Color(233, 232, 248, 255)));
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default();
    #[cfg(target_os = "android")]
    let app = app.plugin(names_plugin());
    let result = app
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init()) // Rust-side reads of picked files; no UI permissions
        .plugin(tauri_plugin_opener::init())
        .manage(AppState::default())
        .setup(|_app| {
            #[cfg(desktop)]
            {
                glass(_app.handle());
                let h = _app.handle().clone();
                std::thread::spawn(move || watch(h));
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            status,
            google_sign_in,
            open_offline,
            unlock,
            restore_vault,
            logout,
            get_profile,
            save_profile,
            set_remember,
            list,
            refresh,
            add_files,
            cancel,
            view,
            sheet_open,
            sheet_save,
            sheet_draft,
            sheet_restore,
            sheet_close,
            drafts,
            draft_save,
            draft_discard,
            save_as,
            open_external,
            opened_list,
            opened_recover,
            opened_busy,
            opened_show,
            opened_done,
            delete,
            ask,
            search_images,
            image_folders,
            create_image_folder,
            move_image,
            models,
            ai_status,
            set_ai_mode,
            set_ai_model,
            ai_download,
            ai_warm,
            ai_rest
        ])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("SecureVault AI failed to start: {e}");
        std::process::exit(1);
    }
}
