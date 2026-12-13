//! SecureVault AI app (Windows desktop and Android). Runs entirely on this device: all
//! crypto, Google and Drive work happens in `sv-client`; the web UI only calls these
//! commands and never sees keys, tokens or file paths.
// Tauri's Android entry point is a JNI export, which needs `no_mangle`.
#![cfg_attr(mobile, allow(unsafe_code))]

use std::cell::Cell;
use std::path::PathBuf;
use std::sync::Mutex;

use base64ct::{Base64, Encoding};
use serde::Serialize;
use serde_json::{Value, json};
use sv_client::local_ai;
use sv_client::{
    Answer, Device, DocInfo, Endpoints, GoogleConfig, Profile, Session, SignIn, Vault,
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
    vault: Mutex<Option<Vault>>,
    locked: Mutex<Option<Session>>,
}

type Res<T> = Result<T, String>;

fn endpoints(app: &AppHandle) -> Res<Endpoints> {
    let mut ep = Endpoints::new(GoogleConfig::new(
        env!("SV_GOOGLE_CLIENT_ID"),
        env!("SV_GOOGLE_CLIENT_SECRET"),
    ));
    ep.models = Some(models_dir(app)?);
    Ok(ep)
}

/// "builtin" or "ollama"; `None` until the user picks one on this device.
fn ai_mode(app: &AppHandle) -> Res<Option<String>> {
    let f = data_dir(app)?.join("ai.json");
    Ok(std::fs::read(f)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v["mode"].as_str().map(str::to_string)))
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

fn with_vault<T>(
    st: &State<AppState>,
    f: impl FnOnce(&mut Vault) -> sv_client::Result<T>,
) -> Res<T> {
    let mut g = st.vault.lock().map_err(lock_err)?;
    let v = g.as_mut().ok_or("your vault is locked")?;
    f(v).map_err(|e| e.to_string())
}

fn open_vault(st: &State<AppState>, v: Vault) -> Res<()> {
    *st.locked.lock().map_err(lock_err)? = None;
    if let Some(old) = st.vault.lock().map_err(lock_err)?.replace(v) {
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

/// Progress for the UI: emits `progress` events `{op, file, index, total, stage, pct}`,
/// skipping repeats so a large download does not flood the window.
fn progress<'a>(
    app: &'a AppHandle,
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
                json!({"op": op, "file": file, "index": index, "total": total, "stage": stage, "pct": pct}),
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
}

#[tauri::command(async)]
fn status(app: AppHandle, st: State<AppState>) -> Res<Status> {
    let dir = data_dir(&app)?;
    let last_email = Device::load(&dir).last_email;
    let offline_email = Vault::offline_available(&dir);
    let v = st.vault.lock().map_err(lock_err)?;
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
    *st.locked.lock().map_err(lock_err)? = None;
    if let Some(v) = st.vault.lock().map_err(lock_err)?.take() {
        v.logout();
    }
    Ok(())
}

#[tauri::command(async)]
fn get_profile(st: State<AppState>) -> Res<Profile> {
    with_vault(&st, |v| v.profile())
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
    with_vault(&st, |v| v.set_remembered(on))
}

#[tauri::command(async)]
fn list(st: State<AppState>) -> Res<Vec<DocInfo>> {
    with_vault(&st, |v| Ok(v.docs().to_vec()))
}

#[tauri::command(async)]
fn refresh(st: State<AppState>) -> Res<Vec<DocInfo>> {
    with_vault(&st, |v| {
        v.refresh()?;
        Ok(v.docs().to_vec())
    })
}

#[derive(Serialize)]
struct AddOutcome {
    name: String,
    ok: bool,
    message: Option<String>,
}

#[tauri::command(async)]
fn add_files(app: AppHandle, st: State<AppState>) -> Res<Vec<AddOutcome>> {
    let dialog = app.dialog().file().set_title("Add documents to the vault");
    // Android's picker filters by MIME type and has no "All files": show everything there.
    #[cfg(desktop)]
    let dialog = dialog
        .add_filter(
            "Documents",
            &["pdf", "docx", "txt", "md", "markdown", "csv"],
        )
        .add_filter("All files", &["*"]);
    let Some(picked) = dialog.blocking_pick_files() else {
        return Ok(Vec::new());
    };
    let total = picked.len();
    with_vault(&st, |v| {
        Ok(picked
            .into_iter()
            .enumerate()
            .map(|(i, fp)| {
                let link = fp.to_string();
                let added = match fp.clone().into_path() {
                    // Desktop: a real path (size-checked before it is read).
                    Ok(path) => {
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let added =
                            v.add_file(&path, &progress(&app, "upload", &name, i + 1, total));
                        (name, added)
                    }
                    // Android: a content:// URI, readable only through the fs plugin.
                    Err(_) => match app.fs().read(fp) {
                        Ok(data) => {
                            let data = Zeroizing::new(data);
                            let name = sv_client::extract::upload_name(&link, &data);
                            let added = v.add_bytes(
                                &name,
                                &data,
                                &progress(&app, "upload", &name, i + 1, total),
                            );
                            (name, added)
                        }
                        Err(e) => (
                            sv_client::extract::upload_name(&link, b""),
                            Err(sv_client::Error(format!("could not read the file: {e}"))),
                        ),
                    },
                };
                match added {
                    (name, Ok(r)) => AddOutcome {
                        name,
                        ok: true,
                        message: r.note,
                    },
                    (name, Err(e)) => AddOutcome {
                        name,
                        ok: false,
                        message: Some(e.to_string()),
                    },
                }
            })
            .collect())
    })
}

/// Decrypt for viewing: PDFs as base64 (shown by the built-in PDF viewer), others as text.
#[tauri::command(async)]
fn view(app: AppHandle, st: State<AppState>, doc_id: String) -> Res<Value> {
    with_vault(&st, |v| {
        let (name, mime, pt) = v.read(&doc_id, &progress(&app, "read", "", 1, 1))?;
        if mime == "application/pdf" {
            return Ok(json!({"name": name, "pdf_b64": Base64::encode_string(&pt)}));
        }
        let text = sv_client::extract::text(&name, &pt)?
            .ok_or_else(|| sv_client::Error("no preview for this file type: use Save".into()))?;
        let text = match text.char_indices().nth(VIEW_MAX) {
            Some((i, _)) => format!("{}\n\n[preview truncated]", &text[..i]),
            None => text,
        };
        Ok(json!({"name": name, "text": text}))
    })
}

/// Decrypt and write to a location the user picks. Returns false if cancelled.
#[tauri::command(async)]
fn save_as(app: AppHandle, st: State<AppState>, doc_id: String) -> Res<bool> {
    let name = with_vault(&st, |v| {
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
    with_vault(&st, |v| {
        let (_, _, pt) = v.read(&doc_id, &progress(&app, "read", &name, 1, 1))?;
        std::fs::write(&dest, &*pt)?;
        Ok(true)
    })
}

#[tauri::command(async)]
fn delete(st: State<AppState>, doc_id: String) -> Res<()> {
    with_vault(&st, |v| v.delete(&doc_id))
}

#[tauri::command(async)]
fn ask(st: State<AppState>, question: String, model: String) -> Res<Answer> {
    with_vault(&st, |v| v.ask(&question, &model))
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
    let dir = data_dir(&app)?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("ai.json"), json!({ "mode": mode }).to_string())
        .map_err(|e| e.to_string())?;
    Ok(())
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
    Ok(AiStatus {
        mode: ai_mode(&app)?,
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
    })
}

/// Download (or resume) the embedding model and a built-in chat model (`model`, default the
/// main one), emitting "progress" events with op "setup".
#[tauri::command(async)]
fn ai_download(app: AppHandle, model: Option<String>) -> Res<()> {
    let dir = models_dir(&app)?;
    // "search": only the search model, for answers from Ollama.
    let mut files = vec![local_ai::EMBED];
    if model.as_deref() != Some("search") {
        files.push(
            local_ai::chat_model(model.as_deref().unwrap_or_default())
                .ok_or("unknown built-in model")?,
        );
    }
    for (i, m) in files.iter().enumerate() {
        let p = progress(&app, "setup", m.label, i, files.len());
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

/// Load the downloaded built-in models (search, and `model` when it is a built-in one) ahead
/// of the first question.
#[tauri::command(async)]
fn ai_warm(app: AppHandle, model: String) -> Res<()> {
    let dir = models_dir(&app)?;
    for (m, embedding) in [
        (Some(local_ai::EMBED), true),
        (local_ai::chat_model(&model), false),
    ] {
        if let Some(m) = m.filter(|m| local_ai::ready(&dir, m)) {
            local_ai::warm(&local_ai::path(&dir, &m), embedding).map_err(|e| e.to_string())?;
        }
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
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init()) // Rust-side reads of picked files; no UI permissions
        .plugin(tauri_plugin_opener::init())
        .manage(AppState::default())
        .setup(|_app| {
            #[cfg(desktop)]
            glass(_app.handle());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            status,
            google_sign_in,
            open_offline,
            unlock,
            logout,
            get_profile,
            save_profile,
            set_remember,
            list,
            refresh,
            add_files,
            view,
            save_as,
            delete,
            ask,
            models,
            ai_status,
            set_ai_mode,
            ai_download,
            ai_warm
        ])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("SecureVault AI failed to start: {e}");
        std::process::exit(1);
    }
}
