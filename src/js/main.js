import { initLanguage, t, backendMessage } from "./i18n.js";
// App shell: theme bridge, sidebar, top bar, sync "now playing" bar, routes, shortcuts.

import { html, raw, icon, invoke, listen, route, render, go, $, $$, store, loadSprite, loadCategories, fmtDate, fmtNum, fmtCompact, ago, esc, parseHash } from "./core.js";
import { cover, gradient } from "./ui.js";
import { home } from "./views/home.js";
import { list, browse, category, search, library } from "./views/lists.js";
import { productsHub, productPage } from "./views/products.js";
import { initAsk, toggleAsk } from "./chat.js";
import { learnHome, learnPlatform, learnTool } from "./views/learn.js";
import { vuln } from "./views/vuln.js";
import { settings } from "./views/settings.js";

// ---------------------------------------------------------------- theme (follows the desktop)
let themeSig = "";
async function applyTheme() {
  const t = await invoke("desktop_theme").catch(() => null);
  if (!t) return;
  const sig = JSON.stringify(t);
  if (sig === themeSig) return;
  themeSig = sig;
  const l = t.latto || {};
  const set = (k, v) => v && document.documentElement.style.setProperty(k, v);
  set("--void", l.island || t.crust);
  set("--bg", l.bar || t.mantle);
  set("--panel", l.popover || t.base);
  set("--panel-2", l.surface || t.surface0);
  set("--raised", l.button || t.surface0);
  set("--raised-2", l.surfaceRaised || t.surface1);
  set("--chip", l.chip);
  set("--popover", l.popover);
  set("--text", l.text || t.text);
  set("--text-2", l.textSecondary || t.subtext0);
  set("--text-3", l.textTertiary || t.overlay0);
  set("--accent", l.accent || t.accent);
  set("--accent-2", t.accent2);
  set("--on-accent", t.onAccent);
  set("--red", l.red || t.red);
  set("--green", l.green || t.green);
  set("--yellow", l.yellow || t.yellow);
}

// ---------------------------------------------------------------- shell
function shell() {
  document.body.insertAdjacentHTML("beforeend", String(html`
  <div class="app">
    <aside class="side">
      <div class="panel">
        <div class="brand"><div class="logo">${icon("lucide:shield-half", "l")}</div><div><b>CVEDeck</b><small>${t("nav.brand")}</small></div></div>
        <nav class="nav" id="nav">
          <a href="#/home" data-r="/home">${icon("lucide:house")}<span>${t("nav.home")}</span></a>
          <a href="#/search" data-r="/search">${icon("lucide:search")}<span>${t("nav.search")}</span></a>
          <a href="#/browse" data-r="/browse">${icon("lucide:layout-grid")}<span>${t("nav.browse")}</span><span class="count" id="n-cats"></span></a>
          <a href="#/products" data-r="/products">${icon("lucide:boxes")}<span>${t("nav.products")}</span></a>
          <a href="#/learn" data-r="/learn">${icon("lucide:graduation-cap")}<span>${t("nav.learn")}</span></a>
          <a href="#/library" data-r="/library">${icon("lucide:library-big")}<span>${t("nav.library")}</span></a>
          <a href="#/settings" data-r="/settings">${icon("lucide:settings-2")}<span>${t("nav.settings")}</span></a>
        </nav>
      </div>
      <div class="panel lib">
        <div class="lib-head"><span>${t("nav.quick")}</span>${icon("lucide:pin")}</div>
        <div class="lib-tabs" id="lib-tabs">
          <button class="pill on" data-g="pinned">${t("nav.domains")}</button><button class="pill" data-g="class">${t("nav.classes")}</button><button class="pill" data-g="lang">${t("nav.languages")}</button><button class="pill" data-g="saved">${t("nav.saved")}</button>
        </div>
        <div class="lib-list" id="lib-list"></div>
      </div>
    </aside>
    <main class="main"><div class="scroller" id="scroller">
      <div class="topbar" id="topbar">
        <button class="round" id="back" title="${t("nav.back")}">${icon("lucide:chevron-left")}</button>
        <button class="round" id="fwd" title="${t("nav.forward")}">${icon("lucide:chevron-right")}</button>
        <label class="search-box">${icon("lucide:search")}<input id="search" placeholder="${t("nav.placeholder")}" autocomplete="off" spellcheck="false"><kbd>/</kbd></label>
        <span class="grow"></span>
        <button class="top-chip" id="top-sync" title="${t("sync.now")}">${icon("lucide:refresh-cw", "s")}<span>${t("sync.label")}</span></button>
        <button class="top-chip ask-btn" id="top-ask" title="${t("nav.askHint")}">${icon("lucide:sparkles", "s")}<span>${t("nav.ask")}</span></button>
      </div>
      <div id="view" class="view"></div>
    </div></main>
    <footer class="bar" id="bar">
      <div class="now"><div class="art" id="b-art">${icon("lucide:database")}</div><div style="min-width:0"><b id="b-t">CVEDeck</b><span id="b-s">${t("nav.local")}</span></div></div>
      <div class="mid">
        <div class="ctrl"><button class="sm" id="b-full" title="${t("sync.rebuild")}">${icon("lucide:database-zap")}</button>
          <button class="main-b" id="b-go" title="${t("sync.now")}">${icon("lucide:refresh-cw")}</button>
          <button class="sm" id="b-stop" title="${t("sync.cancel")}">${icon("lucide:square")}</button></div>
        <div class="prog"><span id="b-l"></span><div class="tr" id="b-tr"><i style="width:0%"></i></div><span id="b-r"></span></div>
      </div>
      <div class="right" id="b-stats"></div>
    </footer>
  </div>`));
}

// ---------------------------------------------------------------- sidebar library
const PINNED = ["pwn", "web", "crypto", "reverse", "forensics", "osint", "active-directory", "linux-privesc", "windows-privesc", "kernel", "cloud", "containers", "mobile-android", "ai-ml", "hardware-iot", "blockchain", "stego", "misc"];
let libGroup = "pinned";
async function renderLib() {
  const el = $("#lib-list");
  if (libGroup === "saved") {
    const lib = await invoke("library");
    el.innerHTML = lib.saved.length ? lib.saved.map((c) => String(html`<div class="lib-item" data-id="${c.id}"><div class="thumb">${cover(c)}</div><div class="t"><b>${c.title}</b><span class="mono">${c.id}</span></div></div>`)).join("")
      : String(html`<div class="faint" style="padding:12px;font-size:13px">${t("nav.empty")}</div>`);
    return;
  }
  let cats = libGroup === "pinned" ? PINNED.map((s) => store.catMap.get(s)).filter(Boolean) : store.cats.filter((c) => c.group === libGroup).sort((a, b) => b.count - a.count);
  if (libGroup === "pinned") {
    const extra = store.cats.filter((c) => c.group === "domain" && !PINNED.includes(c.slug)).sort((a, b) => b.count - a.count);
    cats = [...cats, ...extra];
  }
  const cur = parseHash().path;
  el.innerHTML = cats.map((k) => String(html`<div class="lib-item ${cur === "/c/" + k.slug ? "on" : ""}" data-cat="${k.slug}">
    <div class="thumb" style="background:${gradient(k.hue)};display:grid;place-items:center;color:#fff">${icon(k.icon)}</div>
    <div class="t"><b>${k.name}</b><span>${t("stats.count", { count: fmtNum(k.count) })}${k.kev ? ` · ${t("stats.exploited", { count: fmtNum(k.kev) })}` : ""}</span></div></div>`)).join("");
}

// ---------------------------------------------------------------- sync bar
let lastStats = null;
async function refreshStats() {
  lastStats = await invoke("stats").catch(() => null);
  if (!lastStats) return;
  store.stats = lastStats;
  $("#b-stats").innerHTML = String(html`
    <div class="stat"><b>${fmtCompact(lastStats.total)}</b><span>${t("stats.vulns")}</span></div>
    <div class="stat"><b style="color:var(--red)">${fmtCompact(lastStats.kev)}</b><span>${t("stats.kev")}</span></div>
    <div class="stat"><b>${fmtCompact(lastStats.with_exploit)}</b><span>${t("stats.public")}</span></div>`);
  if (!syncRunning) {
    $("#b-t").textContent = lastStats.total ? t("sync.current") : t("sync.empty");
    $("#b-s").textContent = lastStats.last_sync ? t("sync.summary", { time: ago(lastStats.last_sync), date: fmtDate(lastStats.newest) || "—" }) : t("sync.first");
  }
}
let syncRunning = false;
function onSync(s) {
  syncRunning = s.running;
  document.dispatchEvent(new CustomEvent("sync-status", { detail: s }));
  const art = $("#b-art");
  art.classList.toggle("spin", s.running);
  art.innerHTML = String(icon(s.running ? "lucide:loader-circle" : s.errors?.length ? "lucide:triangle-alert" : "lucide:database"));
  const tr = $("#b-tr");
  if (s.running) {
    $("#b-t").textContent = t("sync.running", { stage: backendMessage(s.stage) });
    $("#b-s").textContent = backendMessage(s.detail) || "…";
    $("#b-l").textContent = `${s.step}/${s.steps}`;
    $("#b-r").textContent = s.frac >= 0 ? Math.round(s.frac * 100) + "%" : "";
    tr.classList.toggle("ind", !(s.frac >= 0));
    $("i", tr).style.width = (s.frac >= 0 ? s.frac * 100 : 30) + "%";
  } else {
    tr.classList.remove("ind");
    $("i", tr).style.width = s.finished ? "100%" : "0%";
    $("#b-l").textContent = "";
    $("#b-r").textContent = "";
    if (s.finished) {
      $("#b-t").textContent = s.errors?.length ? t("sync.warning") : t("sync.complete");
      const logs = (s.log || []).map(backendMessage);
      const errors = (s.errors || []).map(backendMessage);
      $("#b-s").textContent = errors.length ? errors.join(" · ") : logs.at(-1) || "";
      $("#b-s").title = [...logs, ...errors].join("\n");
    }
  }
  $("#b-go").disabled = s.running;
  $("#top-sync").innerHTML = String(s.running ? html`<span class="loader" style="width:13px;height:13px"></span><span>${backendMessage(s.stage)}</span>` : html`${icon("lucide:refresh-cw", "s")}<span>${t("sync.label")}</span>`);
}

// ---------------------------------------------------------------- boot
async function boot() {
  await loadSprite();
  await applyTheme();
  setInterval(applyTheme, 4000);
  store.settings = await invoke("get_settings").catch(() => null);
  await initLanguage(store.settings?.language);
  shell();
  await loadCategories().catch(() => {});
  $("#n-cats").textContent = store.cats.length || "";

  route(/^\/home$/, home);
  route(/^\/browse$/, browse);
  route(/^\/products$/, productsHub);
  route(/^\/learn$/, learnHome);
  route(/^\/learn\/p\/(.+)$/, learnPlatform);
  route(/^\/learn\/t\/(.+)$/, learnTool);
  route(/^\/p\/([^/]+)\/([^/]+)$/, productPage);
  route(/^\/c\/(.+)$/, category);
  route(/^\/v\/(.+)$/, vuln);
  route(/^\/search$/, search);
  route(/^\/list$/, list);
  route(/^\/library$/, library);
  route(/^\/settings$/, settings);

  // nav highlight + topbar
  document.addEventListener("routed", (e) => {
    const p = e.detail.path;
    $$("#nav a").forEach((a) => a.classList.toggle("on", p === a.dataset.r || (a.dataset.r === "/browse" && p.startsWith("/c/")) || (a.dataset.r === "/products" && p.startsWith("/p/")) || (a.dataset.r === "/learn" && p.startsWith("/learn"))));
    $$("#lib-list .lib-item[data-cat]").forEach((x) => x.classList.toggle("on", p === "/c/" + x.dataset.cat));
  });
  const sc = $("#scroller");
  sc.addEventListener("scroll", () => $("#topbar").classList.toggle("solid", sc.scrollTop > 40), { passive: true });
  $("#back").onclick = () => history.back();
  $("#fwd").onclick = () => history.forward();

  // search
  const input = $("#search");
  let st;
  input.addEventListener("input", () => {
    clearTimeout(st);
    st = setTimeout(() => {
      const q = input.value.trim();
      const target = "/search" + (q ? "?q=" + encodeURIComponent(q) : "");
      if (parseHash().path === "/search") history.replaceState(null, "", "#" + target), render();
      else go(target);
    }, 220);
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      const q = input.value.trim().toUpperCase();
      if (/^(CVE|GHSA)-/.test(q)) go("/v/" + q);
    }
    if (e.key === "Escape") input.blur();
  });
  document.addEventListener("keydown", (e) => {
    const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName);
    if (e.key === "/" && !typing) { e.preventDefault(); input.focus(); input.select(); }
    if (e.ctrlKey && e.key.toLowerCase() === "k") { e.preventDefault(); input.focus(); input.select(); }
    if (e.altKey && e.key === "ArrowLeft") history.back();
    if (e.altKey && e.key === "ArrowRight") history.forward();
  });

  initAsk();
  $("#top-ask").onclick = () => toggleAsk();

  // sidebar
  $("#lib-tabs").onclick = (e) => {
    const b = e.target.closest("[data-g]");
    if (!b) return;
    libGroup = b.dataset.g;
    $$("#lib-tabs .pill").forEach((p) => p.classList.toggle("on", p === b));
    renderLib();
  };
  $("#lib-list").onclick = (e) => {
    const c = e.target.closest("[data-cat]"); if (c) return go("/c/" + c.dataset.cat);
    const v = e.target.closest("[data-id]"); if (v) return go("/v/" + v.dataset.id);
  };
  document.addEventListener("library-changed", () => libGroup === "saved" && renderLib());
  renderLib();

  // sync
  $("#b-go").onclick = () => invoke("sync_start", { full: false });
  $("#top-sync").onclick = () => invoke("sync_start", { full: false });
  $("#b-full").onclick = () => confirm(t("sync.confirm")) && invoke("sync_start", { full: true });
  $("#b-stop").onclick = () => invoke("sync_cancel");
  await listen("sync", (e) => onSync(e.payload));
  await listen("sync-done", async () => {
    await loadCategories().catch(() => {});
    $("#n-cats").textContent = store.cats.length || "";
    await refreshStats();
    renderLib();
    const p = parseHash().path;
    if (p === "/home" || p === "/browse") { sessionStorage.setItem("keep-scroll", "1"); render(); }
  });
  onSync(await invoke("sync_status"));
  await refreshStats();
  setInterval(refreshStats, 60000);

  window.addEventListener("hashchange", render);
  const start = await invoke("startup_route").catch(() => null);
  if (start) {
    const [r, flag] = start.split("|");
    history.replaceState(null, "", "#" + r);
    if (flag === "ask") toggleAsk(true);
  }
  await render();
}

boot();
