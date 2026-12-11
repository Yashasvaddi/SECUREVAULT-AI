// One-click download: point every download button at the newest installer on GitHub
// Releases. Without JavaScript, or if GitHub's API is unreachable, the buttons keep their
// link to the Releases page.
const REPO = "Yashasvaddi/SECUREVAULT-AI";

fetch(`https://api.github.com/repos/${REPO}/releases/latest`, { headers: { Accept: "application/vnd.github+json" } })
  .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
  .then((rel) => {
    const asset = (rel.assets || []).find((a) => /setup\.exe$/i.test(a.name));
    if (!asset) return;
    for (const a of document.querySelectorAll(".dl-link")) a.href = asset.browser_download_url;
    const mb = (asset.size / 1048576).toFixed(0);
    document.getElementById("dl-meta").textContent = `Version ${rel.tag_name.replace(/^v/, "")} · Windows 10 and 11 · 64-bit · ${mb} MB`;
    document.getElementById("dl-meta-2").textContent = `Version ${rel.tag_name.replace(/^v/, "")} · free · open source`;
  })
  .catch(() => {});

// Android: the newest APK on the android-preview pre-release.
fetch(`https://api.github.com/repos/${REPO}/releases/tags/android-preview`, { headers: { Accept: "application/vnd.github+json" } })
  .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
  .then((rel) => {
    const apk = (rel.assets || []).find((a) => /\.apk$/i.test(a.name));
    if (apk) for (const a of document.querySelectorAll(".apk-link")) a.href = apk.browser_download_url;
  })
  .catch(() => {});

// The preview's dial: ticks fill in, then the lock opens, on a loop.
const ticks = document.getElementById("ticks");
const lines = [];
for (let i = 0; i < 60; i++) {
  const l = document.createElementNS("http://www.w3.org/2000/svg", "line");
  l.setAttribute("x1", 120); l.setAttribute("y1", 10); l.setAttribute("x2", 120); l.setAttribute("y2", i % 5 ? 18 : 24);
  l.setAttribute("transform", `rotate(${i * 6} 120 120)`);
  ticks.append(l); lines.push(l);
}
if (!matchMedia("(prefers-reduced-motion: reduce)").matches) {
  const dial = document.querySelector(".dial");
  let n = 0;
  setInterval(() => {
    n = (n + 3) % 96; // 0-60: filling, 60-96: open
    lines.forEach((l, i) => l.classList.toggle("on", i < Math.min(n, 60)));
    dial.classList.toggle("open", n >= 60);
  }, 60);
}
