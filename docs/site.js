// One-click download: point every download button at the newest installer on GitHub
// Releases. Without JavaScript, or if GitHub's API is unreachable, the buttons keep their
// link to the Releases page.
const REPO = "Yashasvaddi/SECUREVAULT-AI";

// Android phones and tablets get the APK from every download button instead of the Windows
// installer (the separate Android button is then redundant). The APK link is the one in the
// page's Android buttons, so it is kept in one place.
const ANDROID = /Android/i.test(navigator.userAgent);
if (ANDROID) {
  const apk = document.querySelector(".apk-link");
  const icon = apk.querySelector("svg");
  for (const a of document.querySelectorAll(".dl-link")) {
    a.href = apk.href;
    a.setAttribute("download", "");
    const label = a.querySelector("span");
    if (label) { label.textContent = "Download for Android"; a.querySelector("svg").replaceWith(icon.cloneNode(true)); }
  }
  for (const a of document.querySelectorAll(".apk-link")) a.style.display = "none";
  document.getElementById("dl-meta").textContent = "Android 8 or newer · 64-bit phones and tablets · preview";
}

// Homepage nav: offer Contribute in the black nav button while the hero's own download button is
// on screen, and Download once it has scrolled away (see .at-hero in style.css).
const heroDl = document.getElementById("download");
if (heroDl && "IntersectionObserver" in window) {
  const contrib = document.querySelector(".nav-contrib"), dl = document.querySelector(".nav-dl");
  new IntersectionObserver(([e]) => {
    document.documentElement.classList.toggle("at-hero", e.isIntersecting);
    contrib.tabIndex = e.isIntersecting ? 0 : -1;  // only the visible button is reachable by keyboard
    dl.tabIndex = e.isIntersecting ? -1 : 0;
  }, { rootMargin: "-80px 0px 0px 0px" }).observe(heroDl);  // the sticky nav covers the top 80px
}

fetch(`https://api.github.com/repos/${REPO}/releases/latest`, { headers: { Accept: "application/vnd.github+json" } })
  .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
  .then((rel) => {
    if (ANDROID) return;
    const asset = (rel.assets || []).find((a) => /setup\.exe$/i.test(a.name));
    if (!asset) return;
    for (const a of document.querySelectorAll(".dl-link")) a.href = asset.browser_download_url;
    const mb = (asset.size / 1048576).toFixed(0);
    document.getElementById("dl-meta").textContent = `Version ${rel.tag_name.replace(/^v/, "")} · Windows 10 and 11 · 64-bit · ${mb} MB`;
    document.getElementById("dl-meta-2").textContent = `Version ${rel.tag_name.replace(/^v/, "")} · free · open source`;
  })
  .catch(() => {});

// The ad: our thumbnail until the visitor presses play, then YouTube's player (privacy-enhanced
// domain). While it plays, the ambient light behind it follows the frame on screen: the colours
// come from ad-ambient.json (pre-computed from the video, 4 a second) at the player's current time.
// Without JavaScript the link opens the video on YouTube; if the player API cannot load, a plain
// embed plays without the ambient light.
const yt = document.querySelector(".yt");
const adSection = document.getElementById("ad");
const glows = [...document.querySelectorAll(".ambient i")];
const plainEmbed = () => {
  const f = document.createElement("iframe");
  f.src = `https://www.youtube-nocookie.com/embed/${yt.dataset.id}?autoplay=1&rel=0&modestbranding=1&playsinline=1&cc_load_policy=0`;
  f.title = "SecureVault AI: the 60-second ad";
  f.allow = "autoplay; encrypted-media; picture-in-picture; fullscreen";
  f.allowFullscreen = true;
  (document.getElementById("yt-player") || yt).replaceWith(f);
};
function loadApi() {
  if (window.YT && YT.Player) return Promise.resolve();
  return new Promise((ok, fail) => {
    const prev = window.onYouTubeIframeAPIReady;
    window.onYouTubeIframeAPIReady = () => { prev && prev(); ok(); };
    const s = document.createElement("script");
    s.src = "https://www.youtube.com/iframe_api"; s.onerror = fail;
    document.head.append(s);
    setTimeout(fail, 6000);
  });
}
yt.addEventListener("click", async (e) => {
  e.preventDefault();
  const slot = document.createElement("div"); slot.id = "yt-player";
  yt.replaceWith(slot);
  try {
    const [track] = await Promise.all([fetch("ad-ambient.json").then((r) => r.json()).catch(() => null), loadApi()]);
    let captionsOff = false;
    const player = new YT.Player("yt-player", {
      host: "https://www.youtube-nocookie.com", videoId: yt.dataset.id,
      playerVars: { autoplay: 1, rel: 0, modestbranding: 1, playsinline: 1, cc_load_policy: 0 },
      events: {
        onReady: (ev) => { ev.target.getIframe().title = "SecureVault AI: the 60-second ad"; ev.target.playVideo(); },
        onStateChange: (ev) => {
          adSection.classList.toggle("playing", ev.data === YT.PlayerState.PLAYING);
          // the captions are part of the picture already; YouTube's own track would cover them
          if (ev.data === YT.PlayerState.PLAYING && !captionsOff) { captionsOff = true; ev.target.unloadModule("captions"); }
        },
      },
    });
    if (!track || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    let last = -1;
    const follow = () => {
      const t = typeof player.getCurrentTime === "function" ? player.getCurrentTime() : 0;
      const i = Math.min(track.c.length - 1, Math.floor(t * track.fps));
      if (i !== last && i >= 0) { last = i; track.c[i].forEach((hex, k) => { glows[k].style.backgroundColor = "#" + hex; }); }
      requestAnimationFrame(follow);
    };
    follow();
  } catch { plainEmbed(); }
});

// ---------------------------------------------------------------- app preview
// A working mock-up with sample data. It plays a tour on a loop (Files -> add a document ->
// Ask -> type a question -> answer with its source); any click by the visitor takes over,
// and the tour starts again by itself after 10 seconds without interaction. Nothing leaves
// the page: the answers are canned.
const demo = document.getElementById("demo");
const q = (s) => demo.querySelector(s);
const STILL = matchMedia("(prefers-reduced-motion: reduce)").matches;
const DOC = {
  name: "trip-notes.pdf", size: "184 KB", chunks: 3,
  text: "TEAM TRIP: NOTES\n\nFriday\n- Meet at the old lighthouse, 7 pm.\n- Bring the blue map.\n\nSaturday\n- Boat to the island at 9 am.\n- Lunch at the harbour café, 1 pm.\n\nSunday\n- Train home at 4 pm.",
};
const QUESTION = "Where does the team meet on Friday?";
const ANSWERS = [
  [/lunch|eat|café|cafe|food/i, "Lunch is at the harbour café on Saturday, at 1 pm.", 0.79],
  [/boat|island|saturday|morning/i, "On Saturday the boat to the island leaves at 9 am.", 0.77],
  [/train|home|sunday|leave|back/i, "The train home is on Sunday at 4 pm.", 0.74],
  [/meet|friday|where|lighthouse|map|when/i, "At the old lighthouse, 7 pm. Bring the blue map.", 0.82],
];
const STEPS = ["Reading the file", "Chunking the text", "Embedding with the local AI", "Encrypting on this device", "Uploading to Google Drive", "Saving the encrypted index"];

// the dial: ticks fill in, then the lock opens (while answering)
const ticks = q("#ticks"), lines = [];
for (let i = 0; i < 60; i++) {
  const l = document.createElementNS("http://www.w3.org/2000/svg", "line");
  l.setAttribute("x1", 120); l.setAttribute("y1", 10); l.setAttribute("x2", 120); l.setAttribute("y2", i % 5 ? 18 : 24);
  l.setAttribute("transform", `rotate(${i * 6} 120 120)`);
  ticks.append(l); lines.push(l);
}
const dial = q(".dial");
let dialTimer;
function unlock() {
  clearInterval(dialTimer);
  let n = STILL ? 60 : 0;
  const draw = () => { lines.forEach((l, i) => l.classList.toggle("on", i < n)); dial.classList.toggle("open", n >= 60); };
  draw();
  if (n < 60) dialTimer = setInterval(() => { n += 4; draw(); if (n >= 60) clearInterval(dialTimer); }, 30);
}
function relock() { clearInterval(dialTimer); lines.forEach((l) => l.classList.remove("on")); dial.classList.remove("open"); }

// waiting pauses while the demo is off screen; a stopped tour's wait throws STOP
let visible = true, live = null;
const STOP = Symbol("stop");
new IntersectionObserver(([e]) => { visible = e.isIntersecting; }).observe(demo);
const wait = (ms, tok) => new Promise((res, rej) => setTimeout(async function go() {
  if (!visible || document.hidden) return setTimeout(go, 250);
  tok && tok !== live ? rej(STOP) : res();
}, ms));

const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const chat = q(".chat"), input = q(".composer input"), files = q(".d-files"), task = q(".d-task"), picker = q(".d-picker"), viewer = q(".d-viewer");
let hasDoc = false;

function show(view) {
  for (const b of demo.querySelectorAll(".win-side button")) b.classList.toggle("on", b.dataset.view === view);
  for (const s of demo.querySelectorAll("[data-v]")) s.hidden = s.dataset.v !== view;
}
function renderFiles() {
  files.replaceChildren();
  if (!hasDoc) return files.append(el("p", "d-empty", "No files yet. Add a PDF, DOCX, TXT, MD or CSV file."));
  const card = el("div", "d-file"), top = el("div", "d-ftop"), name = el("div", null, DOC.name);
  name.append(el("small", null, `${DOC.size} · just now`));
  top.append(el("i", "d-icon", "PDF"), name);
  const btns = el("div", "d-fbtns");
  const view = el("button", "d-btn", "View"), save = el("button", "d-btn", "Save"), del = el("button", "d-btn red", "Delete");
  for (const b of [view, save, del]) b.type = "button";
  view.onclick = () => { stopTour(); openViewer(); };
  save.onclick = () => { stopTour(); save.textContent = "Saved ✓"; setTimeout(() => { save.textContent = "Save"; }, 1400); };
  del.onclick = () => { stopTour(); hasDoc = false; renderFiles(); };
  btns.append(view, save, del);
  card.append(top, el("span", "d-pill", `searchable · ${DOC.chunks} chunks`), btns);
  files.append(card);
}
function openViewer() { viewer.querySelector("pre").textContent = DOC.text; viewer.hidden = false; }

async function upload(tok) {
  const step = q(".d-step"), bar = q(".d-bar i");
  task.hidden = false; bar.style.width = "0";
  for (let i = 0; i < STEPS.length; i++) {
    step.textContent = `Step ${i + 1} of ${STEPS.length}: ${STEPS[i]}`;
    bar.style.width = `${((i + 1) / STEPS.length) * 100}%`;
    await wait(STILL ? 0 : 420, tok);
  }
  task.hidden = true; hasDoc = true; renderFiles();
}

function bubble(cls, text) { const b = el("div", `bubble ${cls}`); if (cls === "ai") b.append(el("small", null, "Vault")); b.append(text); chat.append(b); return b; }
async function ask(question, tok) {
  const t0 = performance.now();
  bubble("me", question);
  const thinking = bubble("ai", "Thinking"); thinking.lastChild.remove(); thinking.append(el("span", "thinking", "Thinking"));
  unlock();
  await wait(STILL ? 0 : 800, tok);
  thinking.remove();
  const hit = hasDoc && ANSWERS.find(([re]) => re.test(question));
  const answer = !hasDoc ? "Your vault is empty. Add a document in Files first, then ask about it."
    : hit ? hit[1] : `I couldn't find that in your documents. (This demo only knows ${DOC.name}.)`;
  const b = bubble("ai", ""), body = b.lastChild;
  for (const w of answer.split(" ")) { body.textContent += (body.textContent ? " " : "") + w; await wait(STILL ? 0 : 38, tok); }
  if (hit) b.append(el("span", "src", `${DOC.name} · relevance ${hit[2].toFixed(2)}`));
  b.append(el("span", "took", `Answered in ${((performance.now() - t0) / 1000).toFixed(1)} s`));
  while (chat.children.length > 4) chat.firstElementChild.remove();
}

// the tour's pointer
const cur = q(".cursor");
function spot(target) {
  let x = 0, y = 0;
  for (let e = target; e && e !== demo; e = e.offsetParent) { x += e.offsetLeft; y += e.offsetTop; }
  return [x + target.offsetWidth * 0.55, y + target.offsetHeight * 0.55];
}
async function click(target, tok) {
  const [x, y] = spot(target);
  cur.style.transform = `translate(${x}px, ${y}px)`;
  await wait(480, tok);
  cur.classList.add("press"); target.classList.add("pressed");
  await wait(130, tok);
  cur.classList.remove("press"); target.classList.remove("pressed");
}
const tab = (v) => q(`.win-side [data-view="${v}"]`);

function reset() {
  hasDoc = false; renderFiles(); chat.replaceChildren(); input.value = ""; relock();
  task.hidden = picker.hidden = viewer.hidden = true; q(".d-pick").classList.remove("sel"); show("ask");
}
async function tour() {
  const tok = live = {};
  clearTimeout(idle);
  reset(); cur.removeAttribute("hidden"); input.readOnly = true;
  try {
    for (;;) {
      await wait(600, tok);
      await click(tab("files"), tok); show("files"); await wait(300, tok);
      await click(q(".d-add"), tok); picker.hidden = false; await wait(250, tok);
      await click(q(".d-pick"), tok); q(".d-pick").classList.add("sel");
      await click(q(".d-open"), tok); picker.hidden = true;
      await upload(tok); await wait(1000, tok);
      await click(tab("ask"), tok); show("ask"); await wait(250, tok);
      await click(input, tok);
      for (const ch of QUESTION) { input.value += ch; await wait(30, tok); }
      await wait(200, tok);
      await click(q(".d-send"), tok); input.value = "";
      await ask(QUESTION, tok);
      await wait(4000, tok);
      reset();
    }
  } catch (e) { if (e !== STOP) throw e; }
}
function stopTour() {
  if (!live) return;
  live = null; cur.setAttribute("hidden", ""); input.readOnly = false;
  resumeLater();
  picker.hidden = true; q(".d-pick").classList.remove("sel");
  if (!task.hidden) { task.hidden = true; hasDoc = true; renderFiles(); }   // an interrupted upload finishes
  chat.querySelectorAll(".thinking").forEach((t) => t.closest(".bubble").remove());
}

// the visitor's own clicks
for (const b of demo.querySelectorAll(".win-side button")) b.onclick = () => { stopTour(); viewer.hidden = true; show(b.dataset.view); };
q(".d-add").onclick = () => { stopTour(); picker.hidden = false; };
q(".d-pick").onclick = () => q(".d-pick").classList.add("sel");
q(".d-cancel").onclick = () => { picker.hidden = true; };
q(".d-open").onclick = () => { picker.hidden = true; upload(); };
q(".d-vclose").onclick = () => { viewer.hidden = true; };
q(".composer").onsubmit = (e) => { e.preventDefault(); stopTour(); const v = input.value.trim(); if (!v) return; input.value = ""; ask(v); };
input.addEventListener("pointerdown", stopTour);
q(".d-lockbtn").onclick = () => { stopTour(); relock(); chat.replaceChildren(); show("ask"); };
// after the visitor's last click or key press in the demo, the tour resumes on its own
const IDLE_MS = 10000;
let idle;
const resumeLater = () => { if (live || STILL) return; clearTimeout(idle); idle = setTimeout(tour, IDLE_MS); };
for (const type of ["pointerdown", "keydown", "input"]) demo.addEventListener(type, resumeLater);

// reduced motion: no tour, just the finished state, still clickable
function finalState() { reset(); hasDoc = true; renderFiles(); bubble("me", QUESTION); const b = bubble("ai", ANSWERS[3][1]); b.append(el("span", "src", `${DOC.name} · relevance 0.82`)); unlock(); }
if (STILL) finalState(); else tour();
