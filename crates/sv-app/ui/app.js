// UI only: every action is a Rust command. No crypto, network or file paths here.
// Untrusted strings (file names, answers, excerpts) are rendered with textContent only.
const invoke = window.__TAURI__.core.invoke;
const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
// Android: phone layout (style.css "phone" section). No Ollama there: built-in AI only.
const phone = /Android/i.test(navigator.userAgent);
if (phone) document.documentElement.classList.add("mobile");
const device = phone ? "this phone" : "this computer";
if (phone) document.querySelectorAll(".device").forEach((e) => (e.textContent = device));
// Phones: while the keyboard is up (a text field has focus), html.typing hides the tab bar and
// other chrome so the field and what it belongs to keep the space; the field scrolls into view.
if (phone) {
  const typing = (el) => el && el.matches("input:not([type=checkbox]):not([type=radio]), textarea");
  document.addEventListener("focusin", (e) => {
    if (!typing(e.target)) return;
    document.documentElement.classList.add("typing");
    setTimeout(() => e.target.scrollIntoView({ block: "nearest" }), 350); // after the keyboard opens
  });
  document.addEventListener("focusout", () => setTimeout(() => {
    if (!typing(document.activeElement)) document.documentElement.classList.remove("typing");
  }, 50));
}
let creating = false;     // the password step creates a new vault
let newOverBin = false;   // the user chose a new vault although the old one is in the Drive bin
let justCreated = false;
let docs = [];

// ---------------------------------------------------------------- window (custom title bar)
const win = window.__TAURI__.window.getCurrentWindow();
$("w-min").onclick = () => win.minimize();
$("w-max").onclick = () => win.toggleMaximize();
$("w-close").onclick = () => win.close();
// Closing the app (✕, Alt+F4, the taskbar) saves the open spreadsheet first, and uploads
// what was saved in other apps.
win.onCloseRequested(async (e) => {
  if (!sheet && !opened.length) return;
  e.preventDefault();
  if (await closeSheet() && await leaveOpened("Close SecureVault AI")) await win.destroy();
});

// ---------------------------------------------------------------- helpers
function say(text, ok = false) {
  const m = $("msg");
  $("msg-text").textContent = text; m.className = ok ? "banner ok" : "banner"; m.hidden = !text;
}
$("msg-x").onclick = () => say("");
function authNote(text) { $("auth-note").textContent = text; $("auth-note").hidden = !text; }

// Run a command with a button disabled; errors go to `onErr` (the banner by default).
async function run(btn, label, fn, onErr = say) {
  const old = btn && btn.innerHTML;
  if (btn) { btn.disabled = true; btn.textContent = label; }
  try { return await fn(); }
  catch (e) { onErr(String(e)); }
  finally { if (btn) { btn.disabled = false; btn.innerHTML = old; } }
}
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
function button(label, cls, onClick) {
  const b = el("button", `btn small ${cls}`, label);
  b.type = "button";
  b.addEventListener("click", () => onClick(b));
  return b;
}
const fmtGB = (b) => b < 1e9 ? `${Math.round(b / 1e6)} MB` : `${(b / 1e9).toFixed(1)} GB`;
function fmtSize(n) {
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
  return (n / 1048576).toFixed(1) + " MB";
}

// ---------------------------------------------------------------- tasks
// Every upload, view, save and model download is a task with its own card (bottom right)
// and a ✕, and tasks run side by side. Rust emits `progress` events
// {task, op, file, index, total, stage, pct} while it works.
const STAGES = {
  upload: [["extracting", "Reading the file"], ["chunking", "Chunking the text"], ["embedding", "Embedding with the local AI"],
    ["encrypting", "Encrypting on this device"], ["uploading", "Uploading to Google Drive"], ["indexing", "Saving the encrypted index"]],
  read: [["downloading", "Downloading from Google Drive"], ["decrypting", "Decrypting on this device"]],
  setup: [["downloading", "Downloading"], ["verifying", "Checking the file"]],
  delete: [["removing", "Removing from Google Drive"], ["erasing", "Erasing text and embeddings"]],
};
STAGES.save = [["downloading", "Downloading from Google Drive"], ["decrypting", "Decrypting on this device"],
  ...STAGES.upload, ["tidying", "Tidying older versions"]];
const TITLES = { upload: "Adding to your vault", read: "Opening your document", setup: "Setting up local AI", delete: "Deleting from your vault", save: "Saving your spreadsheet" };
const tasks = new Map();
let taskSeq = Date.now(); // ids stay unique across reloads of the page

// A task's card appears at once (`show`) or with its first progress event, so a file
// picker that is still open shows no card.
function startTask(op, file = "", show = false) {
  const card = $("task-tpl").content.firstElementChild.cloneNode(true);
  const t = { id: ++taskSeq, op, card, cancelled: false };
  card.querySelector(".t-title").textContent = TITLES[op];
  card.querySelector(".t-file").textContent = file;
  const x = card.querySelector(".t-x");
  // A model download is only hidden: it keeps going, and resumes if the app is closed.
  const label = op === "setup" ? "Hide (the download continues)" : "Cancel";
  x.title = label; x.setAttribute("aria-label", label);
  x.onclick = () => {
    if (op === "setup") { card.hidden = true; return; }
    t.cancelled = true; x.disabled = true;
    card.querySelector(".t-title").textContent = "Cancelling…";
    invoke("cancel", { task: t.id }).catch(() => {});
    if (op === "read") endTask(t); // nothing is waited for: the decrypted result is dropped
  };
  // A delete or save is not stopped halfway (Drive and the index would disagree); it shows its elapsed time.
  if (op === "delete" || op === "save") {
    x.hidden = true;
    const t0 = Date.now();
    t.timer = setInterval(() => { card.querySelector(".t-time").textContent = `${Math.round((Date.now() - t0) / 1000)} s`; }, 1000);
  }
  tasks.set(t.id, t);
  stepTask(t, null, null);
  if (show) $("tasks").append(card);
  return t;
}
function endTask(t) { clearInterval(t.timer); tasks.delete(t.id); t.card.remove(); }
function stepTask(t, stage, pct) {
  const list = STAGES[t.op] || [];
  const k = list.findIndex(([s]) => s === stage);
  t.card.querySelector(".t-step").textContent = k < 0 ? (t.op === "delete" ? "Waiting for the vault…" : "Starting…")
    : `Step ${k + 1} of ${list.length}: ${list[k][1]}${pct != null ? ` · ${pct}%` : ""}`;
  // Upload: open lock that snaps shut at "encrypting". Read: shut lock that opens at "decrypting".
  const at = (name) => k >= list.findIndex(([s]) => s === name);
  t.card.querySelector(".lockload").classList.toggle("open", t.op === "upload" ? !at("encrypting") : t.op === "read" ? at("decrypting") : false);
  const bar = t.card.querySelector(".pbar");
  bar.classList.toggle("known", pct != null);
  bar.firstElementChild.style.width = pct != null ? pct + "%" : "";
}
window.__TAURI__.event.listen("progress", ({ payload: p }) => {
  const t = tasks.get(p.task);
  if (!t || t.cancelled) return;
  if (!t.card.isConnected) $("tasks").append(t.card);
  const file = t.card.querySelector(".t-file");
  if (p.op === "upload") file.textContent = p.total > 1 ? `File ${p.index} of ${p.total}: ${p.file}` : p.file;
  if (p.op === "delete") {
    t.at = p.index; showDeleting(t);
    return stepTask(t, p.stage, p.stage === "removing" ? Math.round(100 * p.index / p.total) : null);
  }
  if (p.op === "setup") file.textContent = `Model ${p.index + 1} of ${p.total}: ${p.file}`;
  stepTask(t, p.stage, p.pct);
});

// ---------------------------------------------------------------- landing
// Step 1: Continue with Google. Step 2: vault password (unlock, or create a new vault).
async function boot() {
  const s = await invoke("status");
  if (s.state === "open") return showApp(s);
  $("app").hidden = true; $("landing").hidden = false;
  $("lock").classList.remove("unlocking", "unlocked", "denied"); setTicks(0);
  const f = $("form-auth");
  const bin = s.state === "locked" && s.in_bin && !newOverBin;
  f.hidden = s.state !== "locked" || bin; $("step-google").hidden = s.state === "locked";
  $("step-bin").hidden = !bin;
  if (bin) {
    $("bin-hint").textContent = `${s.email} already has a SecureVault AI vault, but it is in the Google Drive bin. ` +
      "Restore it to open your files with your vault password, or start a new, empty vault.";
    binNote("");
    return;
  }
  $("last-email").hidden = !s.last_email;
  $("last-email").textContent = s.last_email ? `Last signed in here as ${s.last_email}.` : "";
  $("offline").hidden = !s.offline_email;
  if (s.offline_email) $("offline").textContent = `No internet? Open ${s.offline_email}'s vault offline`;
  if (s.state === "locked") setPasswordStep(s);
}

function setPasswordStep(s) {
  creating = !s.has_vault;
  const f = $("form-auth");
  f.email.value = s.email || "";
  $("pw-title").textContent = creating ? "Create your vault" : "Unlock your vault";
  $("pw-hint").textContent = creating
    ? `Signed in as ${s.email}. Choose a vault password: it encrypts everything, it never leaves ${device}, and it cannot be recovered if you forget it.`
    : s.offline
      ? `Offline, opening ${s.email}'s vault from ${device}. Enter your vault password.`
      : `Signed in as ${s.email}. Enter your vault password to open your files.`;
  document.querySelectorAll(".create-only").forEach((e) => (e.hidden = !creating));
  f.password2.required = creating;
  f.password.autocomplete = creating ? "new-password" : "current-password";
  $("auth-submit").textContent = creating ? "Create my vault" : "Unlock";
  $("switch-account").textContent = s.offline ? "Back" : "Use another Google account";
  pwNote("");
  f.password.focus();
}

function pwNote(text) { $("pw-note").textContent = text; $("pw-note").hidden = !text; }
function binNote(text) { $("bin-note").textContent = text; $("bin-note").hidden = !text; }

// ---------------------------------------------------------------- lock art (all decorative)
function svg(tag, attrs, parent) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  parent.append(e);
  return e;
}
// Login dial: 60 ticks, every fifth one longer, like a safe dial.
const ticks = [];
for (let i = 0; i < 60; i++) {
  ticks.push(svg("line", { x1: 120, y1: 10, x2: 120, y2: i % 5 ? 18 : 24, class: "tick", transform: `rotate(${i * 6} 120 120)` }, $("ticks")));
}
function setTicks(n) { ticks.forEach((t, i) => t.classList.toggle("on", i < n)); }
$("password").addEventListener("input", (e) => setTicks(Math.round(Math.min(e.target.value.length, 16) / 16 * 60)));

// Task card loader ticks.
for (let i = 0; i < 24; i++) svg("line", { x1: 60, y1: 9, x2: 60, y2: i % 6 ? 13 : 16, transform: `rotate(${i * 15} 60 60)` }, $("task-tpl").content.querySelector(".ll-dial"));
// Vault door: 12 bolts and a six-arm wheel.
for (let i = 0; i < 12; i++) {
  const g = svg("g", { transform: `rotate(${i * 30} 200 200)` }, $("bolts"));
  svg("rect", { x: 189, y: 2, width: 22, height: 42, rx: 6, class: "bolt" }, g);
}
for (let i = 0; i < 6; i++) {
  const g = svg("g", { transform: `rotate(${i * 60} 200 200)` }, $("spokes"));
  svg("line", { x1: 200, y1: 200, x2: 200, y2: 108, class: "spoke" }, g);
  svg("circle", { cx: 200, cy: 104, r: 9, class: "knob" }, g);
}

function lockClass(...cls) {
  const l = $("lock");
  l.classList.remove("unlocking", "unlocked", "denied");
  void l.getBoundingClientRect(); // restart the CSS animations
  l.classList.add(...cls);
}
// Combination spin, shackle springs, light ripples out; then the vault door swings open.
async function unlockedAnimation() {
  if (calm) { lockClass("unlocked"); return; }
  setTicks(60);
  lockClass("unlocking");
  await sleep(720);
  lockClass("unlocked");
  await sleep(520);
  vaultDoor();
  await sleep(380); // the door covers the window; the app is drawn underneath
}
async function vaultDoor() {
  const d = $("vault-door");
  d.hidden = false;
  d.classList.remove("run"); void d.getBoundingClientRect(); d.classList.add("run");
  await sleep(2100);
  d.hidden = true; d.classList.remove("run");
}
function denied(msg) {
  pwNote(msg);
  if (!calm) { lockClass("denied"); sleep(700).then(() => $("lock").classList.remove("denied")); }
}

$("google").onclick = () => run($("google"), "Waiting for Google in your browser…", async () => {
  authNote("");
  await invoke("google_sign_in");
  const s = await invoke("status");
  if (s.state === "open") await unlockedAnimation();
  await boot();
}, authNote);

$("offline").onclick = () => run($("offline"), "Opening…", async () => {
  authNote("");
  await invoke("open_offline");
  const s = await invoke("status");
  if (s.state === "open") await unlockedAnimation();
  await boot();
}, authNote);

$("switch-account").onclick = async () => { newOverBin = false; await invoke("logout"); await boot(); };
$("bin-switch").onclick = $("switch-account").onclick;
$("bin-restore").onclick = () => run($("bin-restore"), "Restoring from the bin…", async () => {
  await invoke("restore_vault");
  await boot(); // the vault is back: ask for its password
}, binNote);
$("bin-new").onclick = () => {
  if (!confirm("Create a new, empty vault?\n\nYour old vault stays in the Google Drive bin, where Drive deletes it after 30 days. " +
    "The new vault cannot open its files: to keep them, restore the old vault instead.")) return;
  newOverBin = true;
  boot();
};

$("form-auth").addEventListener("submit", (e) => {
  e.preventDefault();
  const f = e.target;
  if (creating && f.password.value !== f.password2.value) return pwNote("The passwords do not match.");
  if (creating && f.password.value.length < 10) return pwNote("Use at least 10 characters. A few random words work well.");
  pwNote("");
  run($("auth-submit"), creating ? "Creating vault… (deriving keys)" : "Unlocking… (deriving keys)", async () => {
    await invoke("unlock", { password: f.password.value, remember: f.remember.checked, create: creating });
    justCreated = creating;
    newOverBin = false;
    f.password.value = ""; f.password2.value = "";
    await unlockedAnimation();
    await boot();
  }, denied);
});

// ---------------------------------------------------------------- app shell
async function showApp(s) {
  $("landing").hidden = true; $("app").hidden = false;
  $("p-user").textContent = s.email;
  $("remember").checked = s.remembered;
  $("offline-banner").hidden = !s.offline;
  offline = s.offline;
  say(s.warnings.length ? "Warnings:\n" + s.warnings.join("\n") : "");
  renderFiles(await invoke("list"));
  if (!phone) invoke("opened_recover").then(renderOpened).catch((e) => say(String(e)));
  if (!offline) recoverDrafts(); // in the background
  await loadModels();
  const p = await loadProfile();
  const aiMode = (await invoke("ai_status")).mode;
  if (phone && aiMode !== "builtin") { await invoke("set_ai_mode", { mode: "builtin" }); await loadModels(); }
  else if (aiMode == null) {
    await chooseAi();
    if ($("ai-text").textContent) switchView("profile"); // the downloads are there
  }
  if (justCreated) openSetup(s, p);
  justCreated = false;
}

async function loadProfile() {
  let p = { display_name: "", email: "" };
  try { p = await invoke("get_profile"); } catch (e) { say(String(e)); }
  const f = $("form-profile");
  f.display_name.value = p.display_name; f.email.value = p.email;
  const name = p.display_name || $("p-user").textContent;
  $("who").textContent = name; $("who").title = $("p-user").textContent;
  $("avatar").textContent = (name.trim()[0] || "?").toUpperCase();
  return p;
}

async function saveProfile(f) {
  await invoke("save_profile", { displayName: f.display_name.value, email: f.email.value });
  await loadProfile();
}

function switchView(name) {
  document.querySelectorAll(".nav").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
  document.querySelectorAll(".view").forEach((v) => (v.hidden = v.id !== `view-${name}`));
  showAiBanner();
  if (name === "profile") loadModels().catch((e) => say(String(e))); // Ollama may have started since
}
// What the AI still needs, with a way to the downloads (in Profile, the AI engine card says it).
function showAiBanner() { $("ai-banner").hidden = !$("ai-text").textContent || !$("view-profile").hidden; }
$("ai-open").onclick = () => { switchView("profile"); $("p-ai").closest(".card").scrollIntoView({ block: "nearest" }); };
document.querySelectorAll(".nav").forEach((b) => (b.onclick = () => switchView(b.dataset.view)));

$("logout").onclick = async () => {
  if (!(await closeSheet())) return; // saved first
  if (!(await leaveOpened("Lock the vault"))) return;
  await run($("logout"), "…", () => invoke("logout"));
  renderOpened([]);
  $("chat").replaceChildren(agentMsg("Ready. Ask about any document you have uploaded."));
  imgHits = null; imgFolder = null; $("form-img-search").q.value = "";
  switchView("chat");
  await boot();
};

// AI engine: "builtin" (downloaded models in the app) or "ollama" (the user's own models).
// Built-in mode: chat with the built-in model or any Ollama model. Ollama mode: Ollama only.
let offline = false;
let modelsSeq = 0;
async function loadModels() {
  const seq = ++modelsSeq;
  const ai = await invoke("ai_status");
  let names = [];
  try { names = await invoke("models"); } catch (_) { /* Ollama not running */ }
  if (seq !== modelsSeq) return; // the mode was switched meanwhile: the newer call draws the page
  const chat = names.filter((n) => !n.includes("embed"));
  const ollamaEmbed = names.some((n) => n.startsWith("nomic-embed-text"));
  const mode = ai.mode || "builtin";
  document.querySelectorAll('input[name="ai-mode"]').forEach((r) => (r.checked = r.value === mode));
  const gb = (ai.missing / 1e9).toFixed(1);
  $("choice-size").textContent = ai.missing ? `One-time download · ${gb} GB` : "Already downloaded";
  $("choice-desc").textContent = `${ai.chat_label} + nomic-embed-text, inside the app.` +
    (document.documentElement.classList.contains("mobile") ? " Runs on this phone." : " Uses your GPU when there is one.");

  // Search needs nomic-embed-text: the app's own copy (used whenever it is downloaded) or, in
  // Ollama mode, Ollama's. Answers need a downloaded built-in model or an Ollama chat model.
  const ready = ai.builtin.filter((m) => m.ready);
  const canEmbed = ai.embed || (mode === "ollama" && ollamaEmbed);
  // Search itself works in either mode with either copy (the app falls back to Ollama's).
  const canSearch = ai.embed || ollamaEmbed;
  const canAnswer = chat.length > 0 || (mode === "builtin" && ready.length > 0);
  let todo = "", status;
  if (mode === "builtin") {
    if (!canEmbed || !canAnswer) {
      if (offline) todo = "The built-in AI models are not downloaded yet: connect to the internet and log in again to set them up.";
      else if (canAnswer) todo = "Download the search model to add documents. Answers can use your Ollama models, or download Qwen3 4B as well.";
      else todo = `Download ${phone ? "a model" : ai.builtin[0].label} to set up the built-in AI. Uploading and answers need it.`;
    }
    status = `${ready.length ? ready.map((m) => m.label).join(" and ") : "Your Ollama models"} (answers) and nomic-embed-text v1.5 (search), running on this device.` +
      (phone || !ready.length ? "" : " Ollama models also appear in the chat list.");
  } else {
    if (!names.length) todo = "Ollama is not running on this computer. Start it, then open Profile again.";
    else if (!canEmbed) todo = "Search needs nomic-embed-text: download the app's copy, or run  ollama pull nomic-embed-text  and open Profile again.";
    else if (!chat.length) todo = "No chat model is installed in Ollama. Run e.g.  ollama pull qwen3:4b  and open Profile again.";
    status = `Answers use your Ollama models; search uses ${ai.embed ? "nomic-embed-text v1.5 inside the app" : "Ollama's nomic-embed-text"}.`;
  }
  $("p-ai").textContent = todo || status;
  $("ai-text").textContent = todo;
  showAiBanner();
  renderDownloads(ai, mode, mode === "ollama" && ollamaEmbed);
  for (const id of ["add", "add2"]) $(id).disabled = offline || !canSearch;
  imageSetup(ai);

  const sel = $("model");
  sel.replaceChildren();
  if (mode === "builtin") {
    // Downloaded built-in models; before any is, the default (asking then says to set it up).
    for (const m of ready.length || chat.length ? ready : ai.builtin.slice(0, 1)) {
      const o = el("option", "", `Built-in · ${modelName(m)}`);
      o.value = m.id; sel.append(o);
    }
  }
  for (const n of chat) { const o = el("option", "", "Ollama · " + n); o.value = n; sel.append(o); }
  if (!sel.options.length) { const o = el("option", "", "No Ollama models"); o.value = ""; o.disabled = true; sel.append(o); }
  // The model last chosen in this mode; else built-in mode starts on its own model.
  const pickable = (v) => v && [...sel.options].some((o) => o.value === v && !o.disabled);
  const pick = [ai.model, mode === "builtin" ? ready[0]?.id : null].find(pickable);
  if (pick) sel.value = pick;
  modelTitle();
  const ul = $("p-models");
  ul.replaceChildren(...(names.length ? names.map((n) => el("li", "", n)) : [el("li", "muted", "Ollama is not running or has no models.")]));
  aiReady = canSearch && canAnswer;
  if (aiReady) warm();
}
let aiReady = false;
// The picker is only an icon next to the question box: its name says which model is in use.
function modelTitle() {
  const name = $("model").selectedOptions[0]?.textContent || "none";
  $("model").title = `Model: ${name}`; $("model").setAttribute("aria-label", `Model: ${name}`);
}
// Load the models in the background, so the first question does not wait for them.
function warm() { invoke("ai_warm", { model: $("model").value }).catch(() => {}); }
// A phone in the background gives the model's memory back, and loads it again on return.
if (phone) document.addEventListener("visibilitychange", () => {
  if (!aiReady) return;
  if (document.hidden) invoke("ai_rest").catch(() => {}); else warm();
});
// Android moves an idle model out of fast memory within seconds, and the next question waits for
// it to come back. Fetch it as soon as the user starts on a question.
let lastAi = 0;
function fetchModel() {
  if (!aiReady || asking || Date.now() - lastAi < 10000) return;
  lastAi = Date.now();
  warm();
}
if (phone) for (const ev of ["focus", "input"]) $("form-ask").question.addEventListener(ev, fetchModel);
$("model").addEventListener("change", () => {
  invoke("set_ai_model", { model: $("model").value }).catch(() => {});
  modelTitle();
  warm();
});

const modelName = (m) => m.label + (m.id === "builtin-fast" ? " · fast" : phone ? " · better answers" : "");
const downloading = new Set(); // model ids, so a redrawn row still shows its download running
async function downloadModel(m) {
  downloading.add(m.id);
  const t = startTask("setup", "", true);
  const row = loadModels();
  await run(null, "", async () => {
    await row;
    await invoke("ai_download", { model: m.id, task: t.id });
    say(`${m.label} is ready.`, true);
  });
  downloading.delete(m.id); endTask(t);
  await run(null, "", loadModels);
}
// Profile, AI engine card: every model the app can download for this mode, always listed, each
// with its download button, "Downloading…" or "Downloaded".
function renderDownloads(ai, mode, optional) {
  const about = {
    "builtin": phone ? "better answers, slower" : "writes the answers",
    "builtin-fast": "answers about 3× sooner, less accurate",
    "search": optional ? "optional, Ollama already has its own copy" : "finds the right passages; needed to add documents",
  };
  const search = { id: "search", label: "nomic-embed-text v1.5", size: ai.embed_size, ready: ai.embed };
  const rows = mode === "builtin" ? [...ai.builtin, search] : [search];
  $("p-extra").replaceChildren(...rows.map((m) => {
    const row = el("div", "extra-model");
    const withSearch = m !== search && !ai.embed; // a chat model brings the search model along
    row.append(el("span", "", `${m.label}: ${about[m.id]}`));
    if (m.ready) row.append(el("span", "muted small", "Downloaded"));
    else if (downloading.has(m.id)) row.append(el("span", "muted small", "Downloading…"));
    else {
      const b = button(`Download ${fmtGB(m.size + (withSearch ? ai.embed_size : 0))}${withSearch ? " (with search model)" : ""}`, "primary", () => downloadModel(m));
      b.setAttribute("aria-label", `${b.textContent}: ${m.label}`);
      b.disabled = offline;
      row.append(b);
    }
    return row;
  }));
}

// ---------------------------------------------------------------- upload
async function addFiles(btn, images = false) {
  // The button stays usable: another batch can be added while this one uploads.
  await run(null, "", async () => {
    let results;
    const t = startTask("upload");
    try { results = await invoke("add_files", { task: t.id, images, folder: images ? imgFolder : null }); } finally { endTask(t); }
    if (!results.length && !t.cancelled) return;
    // One line however many files; only the ones with something to say are named, three at most.
    const done = results.filter((r) => r.ok), notes = results.filter((r) => r.message);
    const what = done.length === 1 ? done[0].name : `${done.length} ${images ? "images" : "files"}`;
    const lines = done.length ? [`✓ ${what} uploaded`] : [];
    lines.push(...notes.slice(0, 3).map((r) => `${r.ok ? "•" : "✗"} ${r.name}: ${r.message}`));
    if (notes.length > 3) lines.push(`and ${notes.length - 3} more like this`);
    if (t.cancelled) lines.push("Upload cancelled: the remaining files were not added.");
    say(lines.join("\n"), results.every((r) => r.ok && !r.message));
    renderFiles(await invoke("list"));
  });
}
$("add").onclick = () => addFiles($("add"));
$("add2").onclick = () => addFiles($("add2"));
$("add-img").onclick = () => addFiles($("add-img"), true);
$("form-profile").addEventListener("submit", (e) => {
  e.preventDefault();
  run(e.submitter, "Encrypting…", async () => { await saveProfile(e.target); say("Details saved (encrypted).", true); });
});

// ---------------------------------------------------------------- AI engine choice
async function setAiMode(mode) {
  await invoke("set_ai_mode", { mode });
  await loadModels();
}
function chooseAi() {
  return new Promise((resolve) => {
    const d = $("ai-choice");
    d.querySelectorAll(".choice").forEach((b) => (b.onclick = async () => {
      d.close();
      try { await setAiMode(b.dataset.mode); } catch (e) { say(String(e)); }
      resolve();
    }));
    d.showModal();
  });
}
$("ai-choice").addEventListener("cancel", (e) => e.preventDefault()); // a choice is needed once
document.querySelectorAll('input[name="ai-mode"]').forEach((r) => r.addEventListener("change", () =>
  run(null, "", async () => { await setAiMode(r.value); say(r.value === "builtin" ? "Using the built-in AI." : "Using Ollama.", true); })));

// ---------------------------------------------------------------- first-run setup
function openSetup(s, p) {
  const f = $("form-setup");
  f.display_name.value = p.display_name; f.email.value = p.email || s.email || "";
  $("setup").showModal();
}
$("setup-skip").onclick = () => $("setup").close();
$("form-setup").addEventListener("submit", (e) => {
  e.preventDefault();
  run(e.submitter, "Encrypting…", async () => {
    await saveProfile(e.target);
    $("setup").close();
    say("You are all set. Add a document to get started.", true);
  });
});

$("refresh").onclick = () => run($("refresh"), "…", async () => renderFiles(await invoke("refresh")));

// ---------------------------------------------------------------- files
function renderFiles(all) {
  docs = all;
  renderImages();
  loadFolders().catch((e) => say(String(e)));
  if (imgHits) searchImages(); // added or deleted images: rerun the search shown
  const list = all.filter((d) => d.kind !== "image");
  const box = $("files");
  box.replaceChildren();
  $("count").textContent = `${list.length} file${list.length === 1 ? "" : "s"}`;
  if (!list.length) return box.append(el("div", "empty", "No files yet. Add a PDF, DOCX, XLSX, TXT, MD or CSV file."));
  for (const d of list) {
    const card = el("div", "card file");
    const top = el("div", "file-top");
    top.append(el("div", `icon ${d.kind}`, d.kind === "other" ? "FILE" : d.kind.toUpperCase()));
    const info = el("div", "file-info");
    const name = el("div", "name", d.name);
    name.title = d.name; // long names are cut with "…" on the card
    const older = d.versions?.length ? ` · ${d.versions.length} earlier version${d.versions.length === 1 ? "" : "s"}` : "";
    info.append(name, el("div", "meta", `${fmtSize(d.size)} · ${new Date(d.created * 1000).toLocaleString()}${older}`));
    top.append(info);
    const tag = el("span", `tag ${d.chunks ? "yes" : "no"}`, d.chunks ? `searchable · ${d.chunks} chunk${d.chunks === 1 ? "" : "s"}` : "stored only");
    const acts = el("div", "row");
    // a spreadsheet opens in the editor, which shows all of it
    if (/\.(xlsx|csv)$/i.test(d.name)) acts.append(button("Edit", "primary", (b) => openSheet(d, b)));
    else if (d.kind !== "other") acts.append(button("View", "", (b) => openDoc(d.doc_id, b)));
    acts.append(...saveDelete(d));
    card.append(top, tag, acts);
    box.append(card);
  }
}
// One card for all deletes. Files chosen while it works join it, and the next round takes them
// together: the search index is rewritten once per round, not once per file.
const deleting = []; // everything on the card, finished ones first
function showDeleting(t) {
  const k = t.from + Math.min(t.at, t.count - 1), n = deleting.length;
  t.card.querySelector(".t-file").textContent = n > 1 ? `File ${k + 1} of ${n}: ${deleting[k].name}` : deleting[k].name;
}
async function deleteDoc(d) {
  if (deleting.push(d) > 1) return; // the loop below is running and picks it up
  const t = startTask("delete", "", true);
  let error = "";
  for (let done = 0; done < deleting.length; done += t.count) {
    const round = deleting.slice(done);
    Object.assign(t, { from: done, at: 0, count: round.length });
    showDeleting(t); stepTask(t, null, null);
    try { await invoke("delete", { docIds: round.map((x) => x.doc_id), task: t.id }); } catch (e) { error = String(e); }
    try { renderFiles(await invoke("list")); } catch (e) { error = String(e); }
  }
  const all = deleting.splice(0);
  endTask(t);
  if (!error) return say(`Deleted ${all.length > 1 ? `${all.length} files` : d.name} from Drive and the search index.`, true);
  renderFiles(docs); // their Delete buttons work again
  const left = all.filter((x) => docs.some((y) => y.doc_id === x.doc_id)).map((x) => x.name);
  say(left.length ? `Could not delete ${left.slice(0, 3).join(", ")}${left.length > 3 ? ` and ${left.length - 3} more` : ""}: ${error}` : error);
}
// Save (decrypted copy) and Delete, for documents and images alike.
function saveDelete(d) {
  const going = deleting.some((x) => x.doc_id === d.doc_id);
  const del = button(going ? "Deleting…" : "Delete", "danger", () => {
    const what = d.kind === "image" ? "its preview and search data are" : "its text and embeddings are";
    if (!confirm(`Delete "${d.name}"?\n\nIt is removed from your Google Drive and ${what} erased from the search index, in Drive and on ${device}. This cannot be undone.`)) return;
    del.disabled = true; del.textContent = "Deleting…";
    deleteDoc(d);
  });
  del.disabled = going;
  // computers: open it in Excel, Word… (phones: Save, then open it from the phone's files)
  const open = phone ? [] : [button("Open", "", (b) => openExternal(d, b))];
  return [...open, button("Save", "", (b) => run(b, "…", async () => {
    let saved;
    const t = startTask("read", d.name); // shown once the save dialog is answered
    try { saved = await invoke("save_as", { docId: d.doc_id, task: t.id }); } finally { endTask(t); }
    if (saved && !t.cancelled) say(`Saved ${d.name} (decrypted).`, true);
  })), del];
}

// Files open in other apps: each save there goes to the vault as a new version (Rust `watch`).
async function openExternal(d, btn) {
  const t = startTask("read", d.name, true);
  const r = await run(btn, "Opening…", () => invoke("open_external", { docId: d.doc_id, task: t.id }), (e) => t.cancelled || say(e));
  endTask(t);
  if (r && !t.cancelled) say(`${r.name} is open on ${device}. Each time you save it there, it is saved to your vault.`, true);
}
let opened = []; // files open in other apps, as the last `opened` event listed them
// Before closing the app or locking the vault: wait for saves being uploaded, then say what
// stays open. True to go ahead.
async function leaveOpened(what) {
  if (!opened.length) return true;
  say("Uploading what was saved in other apps…", true);
  for (let i = 0; i < 120 && await invoke("opened_busy").catch(() => false); i++) await sleep(500);
  say("");
  const names = opened.map((f) => f.name);
  const failed = opened.filter((f) => f.state === "error").map((f) => f.name);
  const list = names.slice(0, 5).join(", ") + (names.length > 5 ? ` and ${names.length - 5} more` : "");
  return confirm(`${names.length === 1 ? "A file is" : `${names.length} files are`} still open in other apps: ${list}.\n\n` +
    (failed.length ? `Not saved to your vault yet: ${failed.join(", ")}. ` : "Everything saved so far is in your vault. ") +
    `Their copies stay on ${device}: next time you unlock your vault here, saves made meanwhile are uploaded, ` +
    `and each copy is deleted once its file is closed.\n\n${what} now?`);
}
function renderOpened(list) {
  opened = list;
  const box = $("opened");
  box.hidden = !list.length;
  box.replaceChildren(el("h3", "", `Open on ${device}`));
  const time = (s) => new Date(s * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  for (const f of list) {
    const row = el("div", "opened-row");
    const name = el("div", "name", f.name); name.title = f.name;
    const state = f.state === "saving" ? "Saving to Drive…"
      : f.state === "error" ? `Not saved yet: ${f.message}`
      : f.saved_at ? `Saved to Drive at ${time(f.saved_at)}` : "Saves here go to your vault";
    const info = el("div", "file-info"); info.append(name, el("div", `meta ${f.state}`, state));
    const show = button("Show", "", () => invoke("opened_show", { id: f.id }).catch((e) => say(String(e))));
    const done = button("Done", "", (b) => { b.disabled = true; invoke("opened_done", { id: f.id }).catch((e) => say(String(e))); });
    done.title = "Finished: upload its last save, then delete its copy on " + device;
    row.append(info, show, done);
    box.append(row);
  }
}
window.__TAURI__.event.listen("opened", ({ payload: p }) => {
  renderOpened(p.list);
  if (p.changed) invoke("list").then(renderFiles).catch(() => {});
  if (p.indexed?.length) say(`Closed ${p.indexed.join(", ")}: saved to your vault, and the AI now searches its new contents.`, true);
  if (p.notes?.length) say("Closed, but its search data was not updated:\n" + p.notes.join("\n"));
});

// ---------------------------------------------------------------- images
// Optional: the opt-in card shows until the user turns image search on (that downloads LAION
// CLIP). Images added before that, or from Files, are stored and shown, found by name only.
let imagesOn = false;
let imgFolders = []; // the user's folders {id, name}, which are folders in their Drive too
let imgFolder = null; // the open folder's id; null shows every image, and adds outside any folder
let imgHits = null; // doc ids of the current search, best first; null shows every image
function imageSetup(ai) {
  imagesOn = ai.images;
  $("img-size").textContent = fmtGB(ai.images_missing);
  $("img-optin").hidden = imagesOn;
  $("add-img").hidden = !imagesOn;
  $("add-img").disabled = offline;
  $("img-enable").disabled = offline;
  renderImages();
}
$("img-enable").onclick = () => run($("img-enable"), "Downloading…", async () => {
  const t = startTask("setup", "", true);
  try { await invoke("ai_download", { model: "images", task: t.id }); } finally { endTask(t); }
  say("Image vault is on. Add images, then search them by name or by what they show.", true);
  await loadModels();
  renderImages();
});
function renderImages() {
  const images = docs.filter((d) => d.kind === "image");
  $("img-count").textContent = `${images.length} image${images.length === 1 ? "" : "s"}`;
  renderFolders(images);
  document.querySelectorAll(".img-on").forEach((e) => (e.hidden = !imagesOn && !images.length));
  const byId = new Map(images.map((d) => [d.doc_id, d]));
  const shown = (imgHits ? imgHits.map((id) => byId.get(id)).filter(Boolean) : images)
    .filter((d) => !imgFolder || d.folder === imgFolder);
  const box = $("gallery");
  box.replaceChildren();
  if (!shown.length) {
    const msg = imgHits ? `No images match${imgFolder ? " in this folder" : ""}. Try other words.`
      : imgFolder ? "This folder is empty. Add images here, or move some in from All images." : imagesOn ? "No images yet. Add photos or scans: JPEG, PNG, WebP, GIF or BMP." : "";
    if (msg) box.append(el("div", "empty", msg));
    return;
  }
  for (const d of shown) {
    const card = el("div", "shot");
    const pic = el("button", "pic"); pic.type = "button"; pic.title = `Open ${d.name}`;
    if (d.thumb) { const im = el("img"); im.alt = d.name; im.src = `data:image/jpeg;base64,${d.thumb}`; pic.append(im); }
    pic.onclick = () => openDoc(d.doc_id, null);
    const name = el("div", "name", d.name); name.title = d.name;
    const meta = el("div", "meta", `${fmtSize(d.size)} · ${new Date(d.created * 1000).toLocaleDateString()}${d.described ? "" : " · found by name only"}`);
    const acts = el("div", "row");
    acts.append(...saveDelete(d));
    card.append(pic, name, meta, ...(imgFolders.length ? [folderPicker(d)] : []), acts);
    box.append(card);
  }
}
async function loadFolders() {
  imgFolders = await invoke("image_folders");
  if (!imgFolders.some((f) => f.id === imgFolder)) imgFolder = null; // deleted in Drive
  renderImages();
}
function renderFolders(images) {
  const tab = (id, name, n) => {
    const b = button(`${name} · ${n}`, "", () => { imgFolder = id; renderImages(); });
    b.setAttribute("aria-pressed", imgFolder === id);
    return b;
  };
  const add = button("+ New folder", "ghost", () => { $("form-folder").reset(); folderNote(""); $("folder-dlg").showModal(); });
  add.disabled = offline;
  $("img-folders").replaceChildren(
    ...(imgFolders.length ? [tab(null, "All images", images.length)] : []),
    ...imgFolders.map((f) => tab(f.id, f.name, images.filter((d) => d.folder === f.id).length)), add);
  const open = imgFolders.find((f) => f.id === imgFolder);
  $("add-img").textContent = open ? `+ Add to ${open.name}` : "+ Add images";
}
// The folder an image is in; choosing another moves its file in Drive as well.
function folderPicker(d) {
  const sel = el("select");
  sel.setAttribute("aria-label", `Folder of ${d.name}`);
  for (const f of [{ id: "", name: "No folder" }, ...imgFolders]) {
    const o = el("option", "", f.name); o.value = f.id; sel.append(o);
  }
  sel.value = d.folder || "";
  sel.disabled = offline;
  sel.onchange = () => run(null, "", async () => {
    sel.disabled = true;
    const to = sel.options[sel.selectedIndex].textContent;
    try {
      await invoke("move_image", { docId: d.doc_id, folder: sel.value || null });
      say(sel.value ? `Moved ${d.name} to ${to}.` : `Took ${d.name} out of its folder.`, true);
    } finally { renderFiles(await invoke("list")); }
  });
  return sel;
}
function folderNote(text) { $("folder-note").textContent = text; $("folder-note").hidden = !text; }
$("folder-cancel").onclick = () => $("folder-dlg").close();
$("form-folder").addEventListener("submit", (e) => {
  e.preventDefault();
  run(e.submitter, "Creating…", async () => {
    const f = await invoke("create_image_folder", { name: e.target.elements.name.value });
    imgFolder = f.id;
    await loadFolders();
    $("folder-dlg").close();
  }, folderNote);
});
let imgQuery = 0;
async function searchImages() {
  const q = $("form-img-search").q.value.trim();
  const mine = ++imgQuery; // a slower, older search must not overwrite a newer one
  try {
    const hits = q ? await invoke("search_images", { query: q }) : null;
    if (mine !== imgQuery) return;
    imgHits = hits; renderImages();
  } catch (e) { if (mine === imgQuery) say(String(e)); }
}
let imgTimer;
$("form-img-search").q.addEventListener("input", () => { clearTimeout(imgTimer); imgTimer = setTimeout(searchImages, 350); });
$("form-img-search").addEventListener("submit", (e) => { e.preventDefault(); clearTimeout(imgTimer); searchImages(); });

let pdfUrl = null;
// Phones: Android's web view cannot show a PDF, so PDF.js draws it. Pages are drawn as they
// come near the screen and dropped again when far away, to keep long documents out of memory.
let pdfPages = null; // { task, seen }
async function showPages(data) {
  const box = $("viewer-pages");
  const open = pdfPages = {};
  const at = new URL("pdfjs/", location.href).href;
  const lib = await import(at + "pdf.min.mjs");
  lib.GlobalWorkerOptions.workerSrc = at + "pdf.worker.min.mjs";
  if (pdfPages !== open) return;
  open.task = lib.getDocument({ data, wasmUrl: at, useWasm: false });
  const pdf = await open.task.promise;
  if (pdfPages !== open) return; // closed meanwhile
  const first = (await pdf.getPage(1)).getViewport({ scale: 1 });
  const draw = async (c) => {
    const page = await pdf.getPage(+c.dataset.page);
    if (pdfPages !== open || !c.near || c.job) return;
    const one = page.getViewport({ scale: 1 });
    const view = page.getViewport({ scale: (box.clientWidth * Math.min(devicePixelRatio, 3)) / one.width });
    c.width = view.width; c.height = view.height; c.style.aspectRatio = `${one.width} / ${one.height}`;
    c.job = page.render({ canvas: c, viewport: view });
    await c.job.promise.catch((e) => { if (e.name !== "RenderingCancelledException") throw e; }); // scrolled away
  };
  open.seen = new IntersectionObserver((es) => es.forEach(({ target: c, isIntersecting }) => {
    c.near = isIntersecting;
    if (c.near) draw(c).catch((e) => say(`Page ${c.dataset.page} could not be shown: ${e.message || e}`));
    else if (c.job) { c.job.cancel(); c.job = null; c.width = c.height = 0; }
  }), { root: box, rootMargin: "100%" });
  for (let n = 1; n <= pdf.numPages; n++) {
    const c = el("canvas"); c.dataset.page = n; c.style.aspectRatio = `${first.width} / ${first.height}`;
    c.setAttribute("role", "img"); c.setAttribute("aria-label", `Page ${n} of ${pdf.numPages}`);
    box.append(c); open.seen.observe(c);
  }
}
$("viewer-pages").onclick = (e) => e.currentTarget.classList.toggle("zoom"); // tap: twice as large
async function openDoc(docId, btn) {
  const t = startTask("read", (docs.find((d) => d.doc_id === docId) || {}).name || "", true);
  const r = await run(btn, "Decrypting…", () => invoke("view", { docId, task: t.id }), (e) => t.cancelled || say(e));
  endTask(t);
  if (!r || t.cancelled) return;
  $("viewer-title").textContent = r.name;
  const txt = $("viewer-text"), pdf = $("viewer-pdf"), img = $("viewer-img");
  img.hidden = !r.image_b64; $("viewer-pages").hidden = !(phone && r.pdf_b64);
  if (r.image_b64) {
    img.firstElementChild.src = `data:${r.mime};base64,${r.image_b64}`; img.firstElementChild.alt = r.name;
    txt.hidden = true; pdf.hidden = true;
  } else if (r.pdf_b64) {
    const bytes = Uint8Array.from(atob(r.pdf_b64), (c) => c.charCodeAt(0));
    txt.hidden = true; pdf.hidden = phone;
    if (phone) showPages(bytes).catch((e) => { if (!pdfPages) return; closeViewer(); say(`This PDF could not be shown: ${e.message || e}`); });
    else pdf.src = pdfUrl = URL.createObjectURL(new Blob([bytes], { type: "application/pdf" }));
  } else {
    txt.textContent = r.text; txt.hidden = false; pdf.hidden = true;
  }
  $("viewer").showModal();
}
function closeViewer() {
  $("viewer").close();
  $("viewer-text").textContent = ""; $("viewer-pdf").src = "about:blank";
  $("viewer-img").firstElementChild.removeAttribute("src");
  pdfPages?.seen?.disconnect(); pdfPages?.task?.destroy(); pdfPages = null;
  $("viewer-pages").replaceChildren(); $("viewer-pages").classList.remove("zoom");
  if (pdfUrl) { URL.revokeObjectURL(pdfUrl); pdfUrl = null; }
}
$("viewer-close").onclick = closeViewer;
$("viewer").addEventListener("cancel", (e) => { e.preventDefault(); closeViewer(); });

// ---------------------------------------------------------------- spreadsheet editor
// The decrypted file stays in Rust; the page gets the cells and sends back only the edits.
// Cells are drawn only where the grid is scrolled to, so large sheets stay quick.
const RH = phone ? 32 : 26, CW = 104, HW = 52, MAX_ROW = 1048576, MAX_COL = 16384; // taller rows for fingers
let sheet = null; // {docId, name, book, cells: [Map "r:c" → cell], cur, sel, rows, cols, edits: Map "s:r:c" → input, editing, saving}
const colName = (c) => { let s = ""; for (; c > 0; c = Math.floor((c - 1) / 26)) s = String.fromCharCode(65 + (c - 1) % 26) + s; return s; };
const cellAt = (r, c) => sheet.cells[sheet.cur].get(`${r}:${c}`);
const editAt = (r, c) => sheet.edits.get(`${sheet.cur}:${r}:${c}`);
// What the cell holds, as typed: its formula, else its value.
function rawAt(r, c) {
  const e = editAt(r, c);
  if (e !== undefined) return e;
  const x = cellAt(r, c);
  return x ? x.formula ?? x.value : "";
}
function sheetState(text) { $("sheet-state").textContent = text; }
function showUnsaved() {
  const n = sheet.edits.size;
  sheetState(sheet.saving ? "Saving…" : n ? `${n} unsaved change${n === 1 ? "" : "s"}` : "All changes saved");
  $("sheet-save").disabled = sheet.saving || !n;
}
function loadBook(book) {
  sheet.book = book;
  sheet.cells = book.sheets.map((s) => new Map(s.cells.map((c) => [`${c.row}:${c.col}`, c])));
}
function sizeGrid() {
  let mr = 0, mc = 0;
  for (const c of sheet.cells[sheet.cur].values()) { mr = Math.max(mr, c.row); mc = Math.max(mc, c.col); }
  for (const k of sheet.edits.keys()) {
    const [s, r, c] = k.split(":").map(Number);
    if (s === sheet.cur) { mr = Math.max(mr, r); mc = Math.max(mc, c); }
  }
  sheet.rows = Math.min(MAX_ROW, Math.max(mr + 30, 60, sheet.sel.r + 10));
  sheet.cols = Math.min(MAX_COL, Math.max(mc + 6, 16, sheet.sel.c + 3));
  $("sheet-space").style.width = `${HW + sheet.cols * CW}px`;
  $("sheet-space").style.height = `${RH + sheet.rows * RH}px`;
}
function renderTabs() {
  $("sheet-tabs").replaceChildren(...sheet.book.sheets.map((s, i) => {
    const b = el("button", "", s.name);
    b.type = "button"; b.setAttribute("role", "tab"); b.setAttribute("aria-selected", String(i === sheet.cur));
    b.onclick = () => { finishEdit(true); sheet.cur = i; sheet.sel = { r: 1, c: 1 }; $("sheet-grid").scrollTo(0, 0); renderTabs(); sizeGrid(); select(1, 1); };
    return b;
  }));
}
let drawing = 0;
function renderGrid() {
  drawing = 0;
  if (!sheet) return;
  const g = $("sheet-grid"), top = g.scrollTop, left = g.scrollLeft;
  const r0 = Math.max(1, Math.floor(top / RH)), r1 = Math.min(sheet.rows, Math.ceil((top + g.clientHeight) / RH));
  const c0 = Math.max(1, Math.floor((left - HW) / CW) + 1), c1 = Math.min(sheet.cols, Math.floor((left + g.clientWidth - HW) / CW) + 1);
  const { r: sr, c: sc } = sheet.sel;
  const out = [];
  const place = (d, x, y, w) => { d.style.left = `${x}px`; d.style.top = `${y}px`; if (w) d.style.width = `${w}px`; out.push(d); };
  for (let r = r0; r <= r1; r++) {
    for (let c = c0; c <= c1; c++) {
      const x = cellAt(r, c), e = editAt(r, c);
      let text = e ?? x?.value ?? "", cls = "sc";
      if (e !== undefined) cls += " edited";
      else if (x && !x.value && x.formula) { text = x.formula; cls += " calc"; } // written here, calculated by Excel
      if (x?.locked) cls += " locked";
      if (text && /^-?[\d,]*\.?\d+(e[+-]?\d+)?%?$/i.test(text)) cls += " num";
      const d = el("div", cls, text);
      if (text.length > 12) d.title = text;
      place(d, HW + (c - 1) * CW, r * RH);
    }
    place(el("div", `sh${r === sr ? " on" : ""}`, String(r)), left, r * RH, HW);
  }
  for (let c = c0; c <= c1; c++) place(el("div", `sh${c === sc ? " on" : ""}`, colName(c)), HW + (c - 1) * CW, top, CW);
  place(el("div", "sh corner"), left, top, HW);
  $("sheet-cells").replaceChildren(...out);
  const sel = $("sheet-sel");
  sel.style.left = `${HW + (sc - 1) * CW}px`; sel.style.top = `${sr * RH}px`;
}
const redraw = () => { if (!drawing) drawing = requestAnimationFrame(renderGrid); };
$("sheet-grid").addEventListener("scroll", redraw);
new ResizeObserver(redraw).observe($("sheet-grid"));
function select(r, c) {
  r = Math.min(MAX_ROW, Math.max(1, r)); c = Math.min(MAX_COL, Math.max(1, c));
  sheet.sel = { r, c };
  if (r + 5 > sheet.rows || c + 2 > sheet.cols) sizeGrid();
  // keep it clear of the headers
  const g = $("sheet-grid"), y = r * RH, x = HW + (c - 1) * CW;
  if (y < g.scrollTop + RH) g.scrollTop = y - RH;
  else if (y + RH > g.scrollTop + g.clientHeight) g.scrollTop = y + RH - g.clientHeight;
  if (x < g.scrollLeft + HW) g.scrollLeft = x - HW;
  else if (x + CW > g.scrollLeft + g.clientWidth) g.scrollLeft = x + CW - g.clientWidth;
  $("sheet-addr").textContent = colName(c) + r;
  $("sheet-input").value = rawAt(r, c);
  renderGrid();
}
// Put `input` in a cell; typing back what was there before undoes the edit.
function setCell(r, c, input) {
  if (cellAt(r, c)?.locked) return sheetState(`${colName(c)}${r} is part of an array formula: only Excel can change it.`);
  const x = cellAt(r, c), key = `${sheet.cur}:${r}:${c}`;
  if (input === (x ? x.formula ?? x.value : "")) sheet.edits.delete(key); else sheet.edits.set(key, input);
  showUnsaved();
  draftSoon();
}
const editList = (entries) => entries.map(([k, input]) => { const [s, r, c] = k.split(":").map(Number); return { sheet: s, row: r, col: c, input }; });
// Unsaved edits are kept, encrypted, on this device within a second, for a crash or a lost
// connection; the next unlock saves them. Not while saving: the save writes its own draft.
let draftTimer = 0;
function draftSoon() {
  clearTimeout(draftTimer);
  draftTimer = setTimeout(() => {
    if (sheet && !sheet.saving) invoke("sheet_draft", { edits: editList([...sheet.edits]) }).catch((e) => sheetState(`Could not keep a draft: ${e}`));
  }, 1000);
}
function startEdit(text) {
  const { r, c } = sheet.sel;
  if (cellAt(r, c)?.locked) return sheetState(`${colName(c)}${r} is part of an array formula: only Excel can change it.`);
  const inp = $("sheet-edit");
  sheet.editing = true;
  inp.style.left = `${HW + (c - 1) * CW}px`; inp.style.top = `${r * RH}px`;
  inp.value = text ?? rawAt(r, c);
  inp.hidden = false; inp.focus();
  inp.setSelectionRange(inp.value.length, inp.value.length);
}
// Leave the cell being edited, keeping what was typed (or not).
function finishEdit(keep) {
  if (!sheet?.editing) return;
  sheet.editing = false;
  const inp = $("sheet-edit");
  if (keep) setCell(sheet.sel.r, sheet.sel.c, inp.value);
  inp.hidden = true;
  $("sheet-grid").focus({ preventScroll: true });
  select(sheet.sel.r, sheet.sel.c);
}
$("sheet-edit").addEventListener("keydown", (e) => {
  const move = { Enter: [e.shiftKey ? -1 : 1, 0], Tab: [0, e.shiftKey ? -1 : 1] }[e.key];
  if (move) { e.preventDefault(); finishEdit(true); select(sheet.sel.r + move[0], sheet.sel.c + move[1]); }
  else if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); finishEdit(false); }
});
$("sheet-edit").addEventListener("blur", () => finishEdit(true));
$("sheet-grid").addEventListener("keydown", (e) => {
  if (!sheet || sheet.editing || e.target !== $("sheet-grid")) return;
  const page = Math.max(1, Math.floor($("sheet-grid").clientHeight / RH) - 2);
  const move = { ArrowUp: [-1, 0], ArrowDown: [1, 0], ArrowLeft: [0, -1], ArrowRight: [0, 1], PageUp: [-page, 0], PageDown: [page, 0],
    Enter: [e.shiftKey ? -1 : 1, 0], Tab: [0, e.shiftKey ? -1 : 1] }[e.key];
  const { r, c } = sheet.sel;
  if (move) { e.preventDefault(); select(r + move[0], c + move[1]); }
  else if (e.key === "Home") { e.preventDefault(); select(e.ctrlKey ? 1 : r, 1); }
  else if (e.key === "F2") { e.preventDefault(); startEdit(); }
  else if (e.key === "Delete" || e.key === "Backspace") { e.preventDefault(); setCell(r, c, ""); select(r, c); }
  else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) { e.preventDefault(); startEdit(e.key); }
});
$("sheet-space").addEventListener("mousedown", (e) => {
  if (e.target === $("sheet-edit")) return;
  const g = $("sheet-grid"), box = $("sheet-space").getBoundingClientRect();
  const x = e.clientX - box.left, y = e.clientY - box.top;
  if (y < g.scrollTop + RH || x < g.scrollLeft + HW) return; // a header
  e.preventDefault();
  finishEdit(true);
  g.focus({ preventScroll: true });
  const r = Math.floor(y / RH), c = Math.floor((x - HW) / CW) + 1;
  // phones have no keys to type into a cell: a second tap on it edits it
  if (phone && r === sheet.sel.r && c === sheet.sel.c) return startEdit();
  select(r, c);
});
$("sheet-space").addEventListener("dblclick", (e) => { if (e.target !== $("sheet-edit")) startEdit(); });
// The bar above the grid edits the selected cell too.
$("sheet-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") { e.preventDefault(); setCell(sheet.sel.r, sheet.sel.c, e.target.value); $("sheet-grid").focus(); select(sheet.sel.r + 1, sheet.sel.c); }
  else if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); $("sheet-grid").focus(); select(sheet.sel.r, sheet.sel.c); }
});
$("sheet").addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") { e.preventDefault(); finishEdit(true); saveSheet(); }
});
$("sheet").addEventListener("cancel", (e) => { e.preventDefault(); if (!sheet?.editing && !$("versions").open) closeSheet(); });
$("sheet-close").onclick = () => closeSheet();
$("sheet-save").onclick = () => { finishEdit(true); saveSheet(); };

async function openSheet(d, btn) {
  const t = startTask("read", d.name, true);
  const r = await run(btn, "Decrypting…", () => invoke("sheet_open", { docId: d.doc_id, task: t.id }), (e) => t.cancelled || say(e));
  endTask(t);
  if (!r) return;
  if (t.cancelled) return invoke("sheet_close").catch(() => {});
  sheet = { docId: d.doc_id, name: r.name, cur: 0, sel: { r: 1, c: 1 }, edits: new Map(), editing: false, saving: false };
  loadBook(r.book);
  $("sheet-title").textContent = r.name;
  $("sheet").showModal();
  if (phone) history.pushState({ sheet: true }, ""); // Android's back button closes the editor
  renderTabs(); sizeGrid(); showUnsaved(); showVersions();
  $("sheet-grid").scrollTo(0, 0); $("sheet-grid").focus();
  select(1, 1);
}
// Saves the edits as a new version. True when everything is saved.
function saveSheet() {
  if (!sheet) return Promise.resolve(true);
  if (sheet.saving) return sheet.saving;
  if (!sheet.edits.size) return Promise.resolve(true);
  const s = sheet, sent = [...s.edits];
  s.saving = (async () => {
    clearTimeout(draftTimer);
    const t = startTask("save", s.name, true);
    try {
      const r = await invoke("sheet_save", { edits: editList(sent), task: t.id });
      for (const [k, v] of sent) if (s.edits.get(k) === v) s.edits.delete(k); // edits made meanwhile stay
      s.docId = r.doc.doc_id;
      loadBook(r.book);
      s.saving = false; showUnsaved();
      if (r.warning) sheetState(`Saved. Older versions could not be tidied: ${r.warning}`);
      if (s.edits.size) draftSoon();
      renderGrid();
      renderFiles(await invoke("list"));
      showVersions();
      return !s.edits.size;
    } catch (e) {
      s.saving = false; showUnsaved();
      sheetState(`Not saved: ${e}. Your changes are kept, encrypted, on this computer; try Save again.`);
      return false;
    } finally { endTask(t); }
  })();
  showUnsaved();
  return s.saving;
}
// Close the editor, saving first. If the save fails the user decides; the edits stay in the
// encrypted draft either way, and the next unlock saves them. True when it closed.
async function closeSheet() {
  if (!sheet) return true;
  finishEdit(true);
  if (!(await saveSheet()) && !confirm(`"${sheet.name}" could not be saved just now. Your changes are kept, encrypted, on this computer and are saved the next time you open your vault with internet.\n\nClose anyway?`)) return false;
  if (sheet.edits.size) await invoke("sheet_draft", { edits: editList([...sheet.edits]) }).catch(() => {});
  sheet = null;
  if (history.state?.sheet) history.back(); // its entry for the back button
  $("sheet").close(); $("versions").close();
  $("sheet-cells").replaceChildren(); $("sheet-input").value = ""; $("sheet-edit").value = "";
  invoke("sheet_close").catch(() => {});
  return true;
}
// Android's back button: a step back, then closing the editor (saving first), not the app.
window.addEventListener("popstate", async () => {
  if (!sheet) return;
  const stay = () => history.pushState({ sheet: true }, "");
  if ($("versions").open) { $("versions").close(); return stay(); }
  if (sheet.editing) { finishEdit(false); return stay(); }
  stay(); // closeSheet takes it back once it has closed
  await closeSheet();
});
// An app in the background may be stopped without warning (phones): keep the draft now.
document.addEventListener("visibilitychange", () => {
  if (!document.hidden || !sheet) return;
  finishEdit(true);
  clearTimeout(draftTimer);
  if (sheet.edits.size && !sheet.saving) invoke("sheet_draft", { edits: editList([...sheet.edits]) }).catch(() => {});
});
// Earlier versions of the open file, to restore one.
function showVersions() {
  const d = docs.find((x) => x.doc_id === sheet?.docId);
  const n = d?.versions?.length || 0;
  $("sheet-versions").disabled = !n;
  $("sheet-versions").textContent = n ? `Versions (${n})` : "Versions";
}
$("sheet-versions").onclick = () => {
  const d = docs.find((x) => x.doc_id === sheet?.docId);
  if (!d) return;
  $("versions-list").replaceChildren(...(d.versions || []).map((v, i) => {
    const row = el("div", "version");
    row.append(el("div", "", `${new Date(v.created * 1000).toLocaleString()} · ${fmtSize(v.size)}${i === 0 ? " · the one before this" : ""}`),
      button("Restore", "", (b) => restoreVersion(v, b)));
    return row;
  }));
  $("versions").showModal();
};
$("versions-close").onclick = () => $("versions").close();
async function restoreVersion(v, btn) {
  if (sheet.edits.size && !(await saveSheet())) return $("versions").close(); // the reason shows in the editor
  await run(btn, "Restoring…", async () => {
    const t = startTask("save", sheet.name, true);
    try {
      const r = await invoke("sheet_restore", { version: v.doc_id, task: t.id });
      sheet.docId = r.doc.doc_id;
      loadBook(r.book); sizeGrid(); renderTabs(); select(1, 1);
      renderFiles(await invoke("list"));
      showVersions();
      $("versions").close();
      sheetState(`Restored the version from ${new Date(v.created * 1000).toLocaleString()}. The one before is kept in Versions.`);
    } finally { endTask(t); }
  }, (e) => { $("versions").close(); sheetState(`Not restored: ${e}`); });
}
// After an unlock: save edits a crash, a lost connection or a quick close left in drafts.
async function recoverDrafts() {
  let list = [];
  try { list = await invoke("drafts"); } catch { return; }
  const lines = [];
  let ok = true;
  for (const d of list) {
    const when = new Date(d.saved * 1000).toLocaleString(), what = `${d.count} unsaved change${d.count === 1 ? "" : "s"} to ${d.name} from ${when}`;
    if (!d.current) {
      await invoke("draft_discard", { docId: d.doc_id }).catch(() => {});
      lines.push(`${what} could not be saved: the file is no longer in your vault.`); ok = false;
      continue;
    }
    const t = startTask("save", d.name, true);
    try { await invoke("draft_save", { docId: d.doc_id, task: t.id }); lines.push(`Saved ${what}.`); }
    catch (e) { lines.push(`${what} are kept on this computer and saved next time: ${e}`); ok = false; }
    finally { endTask(t); }
  }
  if (!list.length) return;
  say(lines.join("\n"), ok);
  renderFiles(await invoke("list"));
}

// ---------------------------------------------------------------- chat
function agentMsg(text) {
  const m = el("div", "msg agent");
  m.append(el("strong", "", "Vault"), el("p", "", text));
  return m;
}
// What happens while a question is answered, and the answer as it is written.
let asking = null; // { id, p, box }
const atBottom = (c) => c.scrollHeight - c.scrollTop - c.clientHeight < 60;
window.__TAURI__.event.listen("answer", ({ payload: a }) => {
  if (!asking || a.task !== asking.id) return;
  const chat = $("chat"), follow = atBottom(chat);
  if (a.text) asking.box.classList.remove("thinking");
  asking.p.textContent = a.text || (a.stage === "loading" ? "Getting the AI ready" : `Reading your documents${a.pct ? ` · ${a.pct}%` : ""}`);
  if (follow) chat.scrollTop = chat.scrollHeight;
});
const secs = (ms) => `${(ms / 1000).toFixed(1)} s`;
// Where the time went. Numbers only, so it is safe to share in a screenshot.
function timing(total, t) {
  if (!t.prompt_tokens) return el("div", "took", `Answered in ${secs(total)}`);
  const d = el("details", "took");
  d.append(el("summary", "", `Answered in ${secs(total)}`));
  d.append(el("div", "", [
    `First word after ${secs(t.first_token_ms)}`,
    `Loading the AI: ${secs(t.load_ms)}`,
    `Searching: ${secs(t.embed_ms + t.search_ms)}`,
    `Reading ${t.prompt_tokens} tokens: ${secs(t.read_ms)}`,
    `Writing ${t.answer_tokens} tokens: ${secs(t.write_ms)} (${t.tokens_per_s.toFixed(1)} per second)`,
    t.peak_mb ? `Most memory used: ${t.peak_mb} MB` : "",
    t.cpu ? `Processor: ${t.cpu}` : "",
  ].filter(Boolean).join("\n")));
  return d;
}
$("form-ask").addEventListener("submit", (e) => {
  e.preventDefault();
  const f = e.target;
  const q = f.question.value.trim();
  if (!q || asking) return;
  const chat = $("chat");
  const u = el("div", "msg user"); u.append(el("strong", "", "You"), el("p", "", q));
  const thinking = agentMsg("Thinking"); thinking.classList.add("thinking");
  const id = ++taskSeq;
  asking = { id, box: thinking, p: thinking.querySelector("p") };
  let stopped = false;
  thinking.append(button("Stop", "stop", (b) => { stopped = b.disabled = true; invoke("cancel", { task: id }).catch(() => {}); }));
  chat.append(u, thinking); chat.scrollTop = chat.scrollHeight;
  f.question.value = "";
  run(e.submitter, "…", async () => {
    const t0 = performance.now();
    const a = await invoke("ask", { question: q, model: f.model.value, task: id });
    const follow = atBottom(chat);
    const m = agentMsg(a.answer || (stopped ? "Stopped." : "No answer."));
    m.append(timing(performance.now() - t0, a.timing));
    const src = el("div", "sources");
    for (const s of a.sources.filter((s, i, all) => all.findIndex((x) => x.doc_id === s.doc_id) === i)) {
      const row = el("div", "source");
      row.append(el("span", "", `${s.name} · relevance ${s.score.toFixed(2)}`), button("Decrypt & open", "", (b) => openDoc(s.doc_id, b)));
      src.append(row);
    }
    if (a.sources.length) m.append(src);
    thinking.replaceWith(m);
    if (follow) chat.scrollTop = chat.scrollHeight;
  }, (err) => thinking.replaceWith(agentMsg("Error: " + err))).finally(() => { asking = null; lastAi = Date.now(); });
  chat.scrollTop = chat.scrollHeight;
});
$("form-ask").question.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("form-ask").requestSubmit(); }
});

// ---------------------------------------------------------------- profile
$("remember").addEventListener("change", (e) => run(null, "", async () => {
  await invoke("set_remember", { on: e.target.checked });
  say(e.target.checked ? "This device will remember your vault key." : "This device no longer remembers your vault key.", true);
}));

boot().catch((e) => authNote(String(e)));
