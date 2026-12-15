import { t, backendMessage } from "../i18n.js";
import { html, icon, invoke, $ } from "../core.js";

const syncSources = () => [
  ["MITRE CWE / CAPEC", t("welcome.mitre")],
  ["NVD", t("welcome.nvd")],
  ["CISA KEV", t("welcome.kev")],
  ["EPSS", t("welcome.epss")],
  ["Exploit-DB", t("welcome.edb")],
  ["Metasploit", t("welcome.msf")],
  ["Nuclei", t("welcome.nuclei")],
  ["GitHub PoCs", t("welcome.poc")],
  ["OSV / GitHub Advisories", t("welcome.osv")],
  ["Indexing", t("welcome.index")],
];

export function welcome(view) {
  view.innerHTML = String(html`<div class="welcome fade-in">
    <div class="logo-big">${icon("lucide:shield-half")}</div>
    <h1 class="h-l">${t("welcome.title")}</h1>
    <p class="lead" style="margin:10px auto 0">${t("welcome.description")}</p>
    <div style="margin-top:22px;display:flex;gap:10px;justify-content:center">
      <button class="btn primary" id="w-start">${icon("lucide:download")}${t("welcome.start")}</button>
    </div>
    <div class="src-grid" id="w-src">${syncSources().map(([n, d]) => html`<div data-src="${n}"><b>${n === "Indexing" ? t("sync.index") : n}</b><span>${d}</span></div>`)}</div>
  </div>`);
  $("#w-start", view).onclick = () => invoke("sync_start", { full: false });
  document.addEventListener("sync-status", function upd(e) {
    const grid = $("#w-src");
    if (!grid) return document.removeEventListener("sync-status", upd);
    const s = e.detail;
    let passed = true;
    for (const el of grid.children) {
      const cur = s.running && el.dataset.src === s.stage;
      if (cur) passed = false;
      el.classList.toggle("cur", cur);
      el.classList.toggle("done", s.running ? passed && !cur : !!s.finished);
    }
    const b = $("#w-start");
    if (b) {
      b.disabled = s.running;
      b.innerHTML = String(s.running
        ? html`<span class="loader"></span> ${t("sync.running", { stage: backendMessage(s.stage) })}`
        : html`${icon("lucide:download")}${t("welcome.start")}`);
    }
  });
}
