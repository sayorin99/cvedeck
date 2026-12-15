import { t as tr, backendMessage } from "../i18n.js";
import { askAbout } from "../chat.js";

/** "top 0.01%" style percentile label without rounding to zero. */
const topPct = (p) => {
  const t = (1 - (p || 0)) * 100;
  return tr("detail.top") + (t >= 1 ? t.toFixed(0) : t >= 0.1 ? t.toFixed(1) : t > 0 ? t.toFixed(2) : "0.01") + "%";
};
import { practiceBox } from "./learn.js";
// The vulnerability page: everything known about one CVE / advisory.

import { html, raw, icon, invoke, go, $, $$, esc, fmtNum, fmtDate, ago, pct, host, copy, modal, toast, openUrl, cat, store } from "../core.js";
import { severityLabel, cover, gradient, hueOf, sevBadge, primaryCat, shelf, wireRows, wireCards, SEV_COLOR } from "../ui.js";

const MSF_RANK = { 600: "Excellent", 500: "Great", 400: "Good", 300: "Normal", 200: "Average", 100: "Low", 0: "Manual" };
const SRC = {
  metasploit: ["Metasploit", "lucide:crosshair"],
  exploitdb: ["Exploit-DB", "lucide:bug"],
  nuclei: ["Nuclei", "lucide:radar"],
  github: ["GitHub", "si:github"],
  vulhub: ["Vulhub lab", "lucide:container"],
};

const TACTIC = (t) => t.replace(/-/g, " ").replace(/\b\w/g, (m) => m.toUpperCase());

export async function viewMarkdown(url, title, original) {
  const m = modal(title, html`<div class="md" style="padding:20px 24px"><span class="loader"></span></div>`);
  try {
    const text = await invoke("source_code", { url });
    const box = $(".md", m.el);
    box.innerHTML = window.DOMPurify.sanitize(window.marked.parse(text));
    const base = url.replace(/[^/]*$/, "");
    for (const img of $$("img", box)) { const src = img.getAttribute("src"); if (src && !/^https?:/.test(src)) img.src = base + src; img.style.maxWidth = "100%"; img.style.borderRadius = "8px"; }
    for (const pre of $$("pre code", box)) window.hljs?.highlightElement(pre);
    for (const a of $$("a", box)) { const u = a.getAttribute("href"); a.onclick = (ev) => { ev.preventDefault(); if (u) openUrl(/^https?:/.test(u) ? u : (original || url)); }; }
  } catch (e) {
    $(".md", m.el).textContent = tr("detail.fetchFailed") + e;
  }
}

// ---------------------------------------------------------------- CVSS
const cvssMetrics = () => ({
  AV: [tr("cvss.attack-vector"), { N: [tr("cvss.network"), 2], A: [tr("cvss.adjacent"), 1], L: [tr("cvss.local"), 0], P: [tr("cvss.physical"), 0] }],
  AC: [tr("cvss.attack-complexity"), { L: [tr("cvss.low"), 2], H: [tr("cvss.high"), 0] }],
  AT: [tr("cvss.attack-requirements"), { N: [tr("cvss.none"), 2], P: [tr("cvss.present"), 0] }],
  PR: [tr("cvss.privileges-required"), { N: [tr("cvss.none"), 2], L: [tr("cvss.low"), 1], H: [tr("cvss.high"), 0] }],
  Au: [tr("cvss.authentication"), { N: [tr("cvss.none"), 2], S: [tr("cvss.single"), 1], M: [tr("cvss.multiple"), 0] }],
  UI: [tr("cvss.user-interaction"), { N: [tr("cvss.none"), 2], R: [tr("cvss.required"), 0], P: [tr("cvss.passive"), 1], A: [tr("cvss.active"), 0] }],
  S: [tr("cvss.scope"), { U: [tr("cvss.unchanged"), 0], C: [tr("cvss.changed"), 2] }],
  C: [tr("cvss.confidentiality"), { H: [tr("cvss.high"), 2], L: [tr("cvss.low"), 1], N: [tr("cvss.none"), 0], C: [tr("cvss.complete"), 2], P: [tr("cvss.partial"), 1] }],
  I: [tr("cvss.integrity"), { H: [tr("cvss.high"), 2], L: [tr("cvss.low"), 1], N: [tr("cvss.none"), 0], C: [tr("cvss.complete"), 2], P: [tr("cvss.partial"), 1] }],
  A: [tr("cvss.availability"), { H: [tr("cvss.high"), 2], L: [tr("cvss.low"), 1], N: [tr("cvss.none"), 0], C: [tr("cvss.complete"), 2], P: [tr("cvss.partial"), 1] }],
  VC: [tr("cvss.confidentiality-system"), { H: [tr("cvss.high"), 2], L: [tr("cvss.low"), 1], N: [tr("cvss.none"), 0] }],
  VI: [tr("cvss.integrity-system"), { H: [tr("cvss.high"), 2], L: [tr("cvss.low"), 1], N: [tr("cvss.none"), 0] }],
  VA: [tr("cvss.availability-system"), { H: [tr("cvss.high"), 2], L: [tr("cvss.low"), 1], N: [tr("cvss.none"), 0] }],
  SC: [tr("cvss.confidentiality-subsequent"), { H: [tr("cvss.high"), 2], L: [tr("cvss.low"), 1], N: [tr("cvss.none"), 0] }],
  SI: [tr("cvss.integrity-subsequent"), { H: [tr("cvss.high"), 2], L: [tr("cvss.low"), 1], N: [tr("cvss.none"), 0] }],
  SA: [tr("cvss.availability-subsequent"), { H: [tr("cvss.high"), 2], L: [tr("cvss.low"), 1], N: [tr("cvss.none"), 0] }],
});
function vectorParts(v) {
  const CVSS3 = cvssMetrics();
  if (!v) return [];
  return v.split("/").map((p) => p.split(":")).filter(([k]) => CVSS3[k]).map(([k, val]) => {
    const [label, map] = CVSS3[k];
    const [text, lvl] = map[val] || [val, 1];
    return { label, text, cls: lvl === 2 ? "bad" : lvl === 1 ? "mid" : "ok" };
  });
}
function gauge(score, color) {
  const r = 32, c = 2 * Math.PI * r, f = Math.max(0, Math.min(1, (score ?? 0) / 10));
  return html`<div class="gauge"><svg viewBox="0 0 76 76"><circle cx="38" cy="38" r="${r}" fill="none" stroke="rgba(255,255,255,.08)" stroke-width="7"/>
    <circle cx="38" cy="38" r="${r}" fill="none" stroke="${color}" stroke-width="7" stroke-linecap="round" stroke-dasharray="${c * f} ${c}"/></svg>
    <b>${score != null ? Number(score).toFixed(1) : "—"}</b></div>`;
}
function spark(series) {
  if (!series?.length) return "";
  const W = 320, H = 70, max = Math.max(0.0001, ...series.map((p) => p.epss || 0));
  const pts = series.map((p, i) => [(i / Math.max(1, series.length - 1)) * W, H - 4 - ((p.epss || 0) / max) * (H - 10)]);
  const d = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
  return raw(`<svg class="spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
    <defs><linearGradient id="sg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--accent)" stop-opacity=".35"/><stop offset="1" stop-color="var(--accent)" stop-opacity="0"/></linearGradient></defs>
    <path d="${d} L ${W} ${H} L 0 ${H} Z" fill="url(#sg)"/><path d="${d}" fill="none" stroke="var(--accent)" stroke-width="2" vector-effect="non-scaling-stroke"/></svg>`);
}

const cmd = (c) => html`<div class="cmd">${c}<button class="cp" data-copy="${c}" title="${tr("learn.copy")}">${icon("lucide:copy")}</button></div>`;

function langOf(url) {
  const ext = (url.split("?")[0].split(".").pop() || "").toLowerCase();
  return { rb: "ruby", py: "python", c: "c", h: "c", cpp: "cpp", cc: "cpp", txt: "plaintext", sh: "bash", pl: "perl", php: "php",
    js: "javascript", ts: "typescript", yaml: "yaml", yml: "yaml", go: "go", java: "java", html: "xml", xml: "xml", ps1: "powershell",
    rs: "rust", cs: "csharp", md: "markdown", json: "json", asm: "x86asm", s: "x86asm", lua: "lua", jsp: "java", asp: "vbscript", sql: "sql" }[ext] || "";
}

export async function viewCode(url, title, original) {
  const m = modal(title, html`<pre class="code"><code><span class="loader"></span> ${tr("detail.fetch")}</code></pre>`);
  const head = $(".mh", m.el);
  head.insertAdjacentHTML("beforeend", String(html`<button class="btn sm" data-cp>${icon("lucide:copy")}${tr("learn.copy")}</button><button class="btn sm" data-open>${icon("lucide:external-link")}${tr("detail.open")}</button>`));
  try {
    const text = await invoke("source_code", { url });
    const code = $("code", m.el);
    code.textContent = text;
    const lang = langOf(url);
    if (window.hljs) {
      try {
        const r = lang && hljs.getLanguage(lang) ? hljs.highlight(text, { language: lang }) : hljs.highlightAuto(text.slice(0, 200000));
        code.innerHTML = r.value;
      } catch {}
    }
    $("[data-cp]", m.el).onclick = () => copy(text, tr("detail.copiedSource"));
  } catch (e) {
    $("code", m.el).textContent = tr("detail.sourceFailed") + e;
  }
  $("[data-open]", m.el).onclick = () => openUrl(original || url);
}

// ---------------------------------------------------------------- page
export async function vuln({ view, params, isCurrent }) {
  const id = params[0];
  view.className = "view flush";
  view.innerHTML = String(html`<div class="hero"><div class="bg skeleton" style="border-radius:0"></div></div>`);
  let d;
  try { d = await invoke("vuln", { id }); }
  catch (e) {
    view.innerHTML = String(html`<div class="empty" style="padding-top:120px">${icon("lucide:search-x")}<b>${tr("detail.missing", { id })}</b>
      ${tr("detail.missingHint")}<div style="margin-top:16px;display:flex;gap:8px;justify-content:center">
      <button class="btn" data-u="https://nvd.nist.gov/vuln/detail/${id}">${tr("detail.nvd")}</button><button class="btn" data-u="https://www.cve.org/CVERecord?id=${id}">${tr("detail.cve")}</button></div></div>`);
    $$("[data-u]", view).forEach((b) => (b.onclick = () => openUrl(b.dataset.u)));
    return;
  }
  if (!isCurrent()) return;
  const v = d.vuln, c = v.card;
  const k = primaryCat(c);
  const hue = hueOf(c);
  const ex = d.exploits;
  const counts = {
    metasploit: ex.filter((e) => e.source === "metasploit").length,
    exploitdb: ex.filter((e) => e.source === "exploitdb").length,
    nuclei: ex.filter((e) => e.source === "nuclei").length,
    github: ex.filter((e) => e.source === "github").length,
    vulhub: ex.filter((e) => e.source === "vulhub").length,
  };
  const state = { tab: "overview", enrich: null, d };
  const refs = Array.isArray(v.refs) ? v.refs : [];
  const tabs = [
    ["overview", tr("detail.overview"), "lucide:layout-dashboard"],
    ["exploits", tr("detail.exploits"), "lucide:swords", ex.length],
    ["patch", tr("detail.fix"), "lucide:shield-check"],
    ["tools", tr("learn.tools"), "lucide:wrench", d.tools.length],
    ["explain", tr("detail.explain"), "lucide:graduation-cap", d.attack.length || null],
    ["affected", tr("detail.affected"), "lucide:package", d.packages.length || null],
    ["refs", tr("detail.refs"), "lucide:link", refs.length],
    ["timeline", tr("detail.timeline"), "lucide:calendar-clock"],
    ["notes", tr("detail.notes"), "lucide:notebook-pen"],
    ["ai", tr("detail.ai"), "lucide:sparkles"],
  ];

  view.innerHTML = String(html`
    <div class="hero">
      <div class="bg" style="background:${gradient(hue, 40, 9)}"></div>
      <div class="art">${cover(c, { big: true })}</div>
      <div class="meta">
        <div>${c.kev ? html`<span class="live">${tr("filter.kev")}${c.ransomware ? tr("detail.ransomware") : ""}</span>` : html`<span class="eyebrow" style="color:rgba(255,255,255,.8)">${k ? k.name : tr("detail.vuln")}${v.source === "osv" ? tr("detail.advisorySuffix") : ""}</span>`}</div>
        <div class="title sel">${c.title || c.id}</div>
        <div class="line">
          <b class="mono sel">${c.id}</b>
          ${c.vendor || c.product ? html`<span class="dotsep"></span><span>${[c.vendor, c.product].filter(Boolean).join(" · ")}</span>` : ""}
          ${c.published ? html`<span class="dotsep"></span><span>${tr("detail.published")} ${fmtDate(c.published)}</span>` : ""}
          ${v.aliases.length ? html`<span class="dotsep"></span><span class="mono" style="font-size:12px">${v.aliases.slice(0, 3).join(" · ")}</span>` : ""}
        </div>
        <div class="line" style="margin-top:2px">${sevBadge(c.severity, c.cvss)}
          ${c.epss != null ? html`<span class="tag" style="background:rgba(0,0,0,.35)">EPSS ${pct(c.epss, 2)} · ${topPct(c.epss_pct)}</span>` : ""}
          ${d.categories.slice(0, 5).map((x) => html`<span class="tag" data-cat="${x.slug}" style="background:rgba(0,0,0,.35)">${icon(x.icon)}${cat(x.slug)?.name ?? x.name}</span>`)}
        </div>
      </div>
    </div>
    <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${hue} 40% 14% / .6), transparent)">
      <div class="actions">
        <button class="play" id="v-play" title="${tr("detail.openBest")}">${icon("lucide:play")}</button>
        <button class="ibtn ${d.saved ? "on" : ""}" id="v-save" title="${tr("detail.save")}">${icon(d.saved ? "lucide:bookmark-check" : "lucide:bookmark")}</button>
        <button class="ibtn" id="v-copy" title="${tr("detail.copyId")}">${icon("lucide:copy")}</button>
        <button class="btn accent" id="v-ask" title="${tr("detail.askTip")}">${icon("lucide:sparkles")}${tr("detail.ask")}</button>
        <button class="btn" data-u="${c.id.startsWith("CVE-") ? `https://nvd.nist.gov/vuln/detail/${c.id}` : `https://osv.dev/vulnerability/${c.id}`}">${icon("lucide:external-link")}${c.id.startsWith("CVE-") ? "NVD" : "OSV"}</button>
        ${c.id.startsWith("CVE-") ? html`<button class="btn" data-u="https://www.cve.org/CVERecord?id=${c.id}">${icon("lucide:external-link")}cve.org</button>` : ""}
        <span class="grow" style="flex:1"></span>
        <span class="faint mono" style="font-size:12px" id="v-enrich-state"><span class="loader" style="width:12px;height:12px"></span>${tr("detail.liveSources")}</span>
      </div>
      <div class="tabs" id="v-tabs">${tabs.map(([key, l, i, n]) => html`<button data-tab="${key}" class="${key === "overview" ? "on" : ""}">${icon(i)}${l}${n ? html`<span class="n">${n}</span>` : ""}</button>`)}</div>
      <div class="tabpane" id="v-pane"></div>
    </div>`);

  const pane = $("#v-pane", view);
  wireCards(pane);
  const show = (t) => {
    state.tab = t;
    $$("#v-tabs button", view).forEach((b) => b.classList.toggle("on", b.dataset.tab === t));
    pane.innerHTML = String(TABS[t](state));
    if (t === "tools") practiceBox(state.d.categories?.map?.((c) => c.slug || c) || state.d.vuln.card.cats || []).then((h) => { const el = $("#v-practice", pane); if (el) el.innerHTML = h; });
    pane.classList.remove("fade-in"); void pane.offsetWidth; pane.classList.add("fade-in");
    after(pane, state);
  };
  state.show = show;
  $("#v-tabs", view).onclick = (e) => {
    const b = e.target.closest("[data-tab]");
    if (b) { show(b.dataset.tab); const top = $("#v-tabs", view).offsetTop - 60; const sc = $("#scroller"); if (sc.scrollTop > top) sc.scrollTop = top; }
  };
  view.addEventListener("click", (e) => {
    const u = e.target.closest("[data-u]"); if (u) { e.preventDefault(); return openUrl(u.dataset.u); }
    const cp = e.target.closest("[data-copy]"); if (cp) return copy(cp.dataset.copy);
    const ct = e.target.closest("[data-cat]"); if (ct) return go("/c/" + ct.dataset.cat);
    const code = e.target.closest("[data-code]"); if (code) return viewCode(code.dataset.code, code.dataset.title || tr("detail.source"), code.dataset.orig);
    const mdl = e.target.closest("[data-md]"); if (mdl) return viewMarkdown(mdl.dataset.md, mdl.dataset.title || tr("detail.writeup"), mdl.dataset.orig);
    const shot = e.target.closest("[data-shot]"); if (shot) return modal(tr("detail.screenshot"), html`<img src="${shot.dataset.shot}" alt="">`);
    const goto = e.target.closest("[data-goto]"); if (goto) return show(goto.dataset.goto);
    const vid = e.target.closest("[data-vid]"); if (vid) return go("/v/" + vid.dataset.vid);
  });
  $("#v-ask", view).onclick = () => askAbout(`Explain ${c.id} like a CTF write-up: root cause, how to exploit it in a lab with the tools recorded here, and how it is patched.`);
  $("#v-save", view).onclick = async (e) => {
    const on = await invoke("toggle_saved", { id: c.id });
    const b = e.currentTarget; b.classList.toggle("on", on);
    b.innerHTML = String(icon(on ? "lucide:bookmark-check" : "lucide:bookmark"));
    toast(on ? tr("detail.saved") : tr("detail.removed"));
    document.dispatchEvent(new CustomEvent("library-changed"));
  };
  $("#v-copy", view).onclick = () => copy(c.id, tr("detail.copied", { id: c.id }));
  $("#v-play", view).onclick = () => {
    const best = ex.find((e) => e.source === "metasploit") || ex.find((e) => e.source === "exploitdb") || ex.find((e) => e.source === "nuclei");
    if (best) return viewCode(best.raw_url, `${SRC[best.source][0]} — ${best.title}`, best.url);
    const gh = ex.find((e) => e.source === "github");
    if (gh) return openUrl(gh.url);
    show("exploits");
  };
  show("overview");

  // live enrichment
  invoke("enrich", { id: c.id, force: false }).then((en) => {
    if (!document.body.contains(pane)) return;
    state.enrich = en;
    const st = $("#v-enrich-state", view);
    if (st) st.innerHTML = en.errors?.length ? String(html`<span title="${en.errors.map(backendMessage).join("\n")}">${icon("lucide:cloud-off", "s")}${tr("detail.partial")}</span>`) : String(html`${icon("lucide:cloud-check", "s")}${tr("detail.liveSources")}`);
    if (["overview", "exploits", "patch", "affected", "timeline", "refs"].includes(state.tab)) {
      const y = $("#scroller").scrollTop; show(state.tab); $("#scroller").scrollTop = y;
    }
  }).catch(() => {});
}

// ---------------------------------------------------------------- tab bodies
function avail(label, ic, n) {
  return html`<div class="${n ? "yes" : "no"}">${icon(n ? ic : "lucide:minus")}${label}<b>${n || "—"}</b></div>`;
}

const TABS = {
  overview(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const parts = vectorParts(v.cvss_vector);
    const ex = d.exploits;
    const n = (src) => ex.filter((e) => e.source === src).length;
    const gh = en?.github?.total ?? null;
    const ssvc = en?.cve?.ssvc;
    const cnaTitle = en?.cve?.title;
    return html`<div class="cols">
      <div>
        <div class="box">
          <h3>${icon("lucide:file-text")}${tr("detail.description")}<span class="right">${v.source === "osv" ? tr("detail.osv") : "NVD"}</span></h3>
          ${cnaTitle && cnaTitle !== c.title ? html`<div class="h-s sel" style="margin-bottom:8px">${cnaTitle}</div>` : ""}
          <div class="desc">${v.description || tr("detail.noDescription")}</div>
        </div>
        <div class="box">
          <h3>${icon("lucide:swords")}${tr("detail.availability")}<a class="right" href="javascript:void 0" data-goto="exploits" style="color:var(--text-2)">${tr("detail.see")}</a></h3>
          <div class="avail">
            ${avail(tr("detail.kev"), "lucide:flame", c.kev ? tr("detail.yes") : 0)}
            ${avail(tr("detail.modules"), "lucide:crosshair", n("metasploit"))}
            ${avail(tr("detail.edb"), "lucide:bug", n("exploitdb"))}
            ${avail(tr("detail.templates"), "lucide:radar", n("nuclei"))}
            ${avail(tr("detail.poc"), "si:github", n("github"))}
            ${avail(tr("detail.live"), "lucide:search-code", gh)}
            ${avail(tr("detail.lab"), "lucide:container", n("vulhub"))}
            ${avail(tr("detail.techniques"), "lucide:target", d.attack.length)}
          </div>
          ${ssvc ? html`<div class="vector" style="margin-top:12px">
            ${Object.entries(ssvc).filter(([k2]) => k2 !== "timestamp").map(([k2, val]) => html`<div class="${/active|yes|total/i.test(val) ? "bad" : /poc|partial/i.test(val) ? "mid" : "ok"}"><span>CISA SSVC · ${k2}</span><b>${String(val)}</b></div>`)}
          </div>` : ""}
        </div>
        ${en?.epss?.series?.length > 1 ? html`<div class="box">
          <h3>${icon("lucide:activity")}${tr("detail.probability")}<span class="right">FIRST EPSS</span></h3>
          ${spark(en.epss.series)}
          <div class="muted" style="font-size:12px;display:flex;justify-content:space-between;margin-top:6px"><span>${fmtDate(en.epss.series[0].date)}</span><span>${tr("detail.current", { score: pct(en.epss.epss, 2), percentile: pct(en.epss.pct, 1) })}</span></div>
        </div>` : ""}
        ${en?.virustotal ? html`<div class="box"><h3>${icon("lucide:biohazard")}${tr("detail.tagged", { id: c.id })}<span class="right">${en.virustotal.total ?? ""}</span></h3>
          ${en.virustotal.error ? html`<p class="desc s">${en.virustotal.error}</p>` : html`<table class="data-table"><thead><tr><th>${tr("detail.file")}</th><th>${tr("detail.type")}</th><th>${tr("detail.detections")}</th><th>${tr("detail.threat")}</th></tr></thead><tbody>
          ${(en.virustotal.items || []).map((f) => html`<tr><td><a href="#" data-u="https://www.virustotal.com/gui/file/${f.sha256}" class="mono" style="font-size:12px;text-decoration:underline">${f.name || String(f.sha256).slice(0, 16) + "…"}</a></td><td>${f.type}</td><td style="color:var(--red)">${f.malicious ?? 0}</td><td>${f.label || "—"}</td></tr>`)}</tbody></table>`}</div>` : ""}
        ${en?.cvedetails && typeof en.cvedetails === "object" ? html`<div class="box"><h3>${icon("lucide:database")}CVE Details<span class="right">cvedetails.com</span></h3>
          <dl class="kv">${Object.entries(en.cvedetails).filter(([, val]) => val !== null && typeof val !== "object" && String(val).length < 200).slice(0, 24).map(([k2, val]) => html`<dt>${k2}</dt><dd>${String(val)}</dd>`)}</dl></div>` : ""}
        ${d.cpe_products?.length ? html`<div class="box"><h3>${icon("lucide:boxes")}${tr("detail.products")}<span class="right">${tr("detail.byVersion")}</span></h3>
          <div class="tags">${d.cpe_products.map((p) => html`<a class="tag" href="#/p/${encodeURIComponent(p.vendor)}/${encodeURIComponent(p.product)}">${p.product.replace(/_/g, " ")}<span class="faint">${p.vendor}</span></a>`)}</div>
          <p class="faint" style="font-size:12px;margin-top:8px">${tr("detail.productHint")}</p></div>` : ""}
        <div class="box">
          <h3>${icon("lucide:tags")}${tr("detail.categories")}</h3>
          <div class="tags">${d.categories.map((x) => html`<span class="tag" data-cat="${x.slug}">${icon(x.icon)}${cat(x.slug)?.name ?? x.name}</span>`)}</div>
          ${v.cwes.length ? html`<div class="tags" style="margin-top:10px">${v.cwes.map((w) => {
            const row = d.cwes.find((r) => "CWE-" + r.id === w);
            return html`<span class="tag" data-goto="explain">${icon("lucide:microscope")}<span class="mono">${w}</span>${row ? html`<span class="muted">${row.name.length > 60 ? row.name.slice(0, 58) + "…" : row.name}</span>` : ""}</span>`;
          })}</div>` : ""}
        </div>
      </div>
      <div>
        ${c.kev ? html`<div class="box kev-box">
          <h3>${icon("lucide:flame")}${tr("detail.knownKev")}</h3>
          <dl class="kv"><dt>${tr("detail.added")}</dt><dd>${fmtDate(c.kev_added)} · ${ago(c.kev_added)}</dd>
          <dt>${tr("detail.due")}</dt><dd>${fmtDate(v.kev_due)}</dd>
          <dt>${tr("detail.ransomwareUse")}</dt><dd>${c.ransomware ? html`<b style="color:var(--red)">${tr("detail.known")}</b>` : tr("detail.unknown")}</dd>
          <dt>${tr("detail.action")}</dt><dd>${v.kev_action}</dd></dl>
        </div>` : ""}
        <div class="box">
          <h3>${icon("lucide:gauge")}${tr("table.severity")}<span class="right">CVSS ${v.cvss_version || ""}</span></h3>
          <div class="metric">${gauge(c.cvss, SEV_COLOR[c.severity] || "var(--text-3)")}
            <div><div class="lbl">${tr("detail.score")}</div><div class="val">${c.severity ? severityLabel(c.severity) : tr("detail.unscored")}</div><div class="sub mono" style="font-size:11px;word-break:break-all">${v.cvss_vector}</div></div></div>
          ${parts.length ? html`<div class="vector">${parts.map((p) => html`<div class="${p.cls}"><span>${p.label}</span><b>${p.text}</b></div>`)}</div>` : ""}
        </div>
        <div class="box">
          <h3>${icon("lucide:trending-up")}${tr("detail.prediction")}<span class="right">EPSS</span></h3>
          <div class="metric">${gauge(c.epss != null ? c.epss * 10 : null, "var(--accent)")}
            <div><div class="lbl">${tr("detail.chance")}</div><div class="val">${pct(c.epss, 2)}</div>
            <div class="sub">${c.epss_pct != null ? tr("detail.epss", { value: pct(c.epss_pct, 1) }) : tr("detail.noEpss")}</div></div></div>
        </div>
        <div class="box">
          <h3>${icon("lucide:fingerprint")}${tr("detail.ids")}</h3>
          <dl class="kv"><dt>ID</dt><dd class="mono">${c.id}</dd>
            ${v.aliases.length ? html`<dt>${tr("detail.aliases")}</dt><dd class="mono" style="font-size:12px">${v.aliases.join(", ")}</dd>` : ""}
            <dt>${tr("detail.status")}</dt><dd>${v.status || "—"}</dd>
            ${en?.cve?.assigner ? html`<dt>${tr("detail.assigner")}</dt><dd>${en.cve.assigner}</dd>` : ""}
            <dt>${tr("detail.modified")}</dt><dd>${fmtDate(v.modified)}</dd>
            ${en?.cve?.credits?.length ? html`<dt>${tr("detail.credits")}</dt><dd>${en.cve.credits.slice(0, 6).join(", ")}</dd>` : ""}
          </dl>
        </div>
      </div>
    </div>
    <div style="margin-top:26px">
      ${d.related.length >= 3 ? shelf({ key: "rel", title: tr("detail.related", { name: c.product || c.vendor }), subtitle: tr("detail.same"), items: d.related }) : ""}
      ${d.similar.length >= 3 ? shelf({ key: "sim", title: tr("detail.similar"), subtitle: tr("detail.similarHint", { id: v.cwes[0] }), items: d.similar }) : ""}
    </div>`;
  },

  exploits(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const ex = d.exploits;
    const msf = ex.filter((e) => e.source === "metasploit");
    const edb = ex.filter((e) => e.source === "exploitdb");
    const nuc = ex.filter((e) => e.source === "nuclei");
    const ghIdx = ex.filter((e) => e.source === "github");
    const labs = ex.filter((e) => e.source === "vulhub");
    const ghLive = en?.github?.items || [];
    const ghNames = new Set(ghLive.map((r) => String(r.name).toLowerCase()));
    const ghExtra = ghIdx.filter((g) => !ghNames.has(g.reference.toLowerCase()));
    const none = !ex.length && !ghLive.length;
    return html`
      <div class="box" style="margin-bottom:18px;border-color:color-mix(in srgb,var(--yellow) 30%,transparent)">
        <div class="muted" style="font-size:12.5px;display:flex;gap:10px;align-items:center">${icon("lucide:scale", "s")}${tr("detail.notice")}</div>
      </div>
      ${none ? html`<div class="empty">${icon("lucide:shield-question")}<b>${tr("detail.noPublic")}</b>
        ${tr("detail.noLinks", { id: c.id })}
        ${c.kev ? tr("detail.private") : ""}
        <div style="margin-top:14px"><button class="btn" data-goto="tools">${icon("lucide:wrench")}${tr("detail.testTools")}</button></div></div>` : ""}

      ${labs.length ? html`<div class="group-h">${icon("lucide:container")}${tr("detail.localLab")}<span class="n">${labs.length}</span></div>
        <div class="xl">${labs.map((e) => html`<div class="x" style="grid-template-columns:42px minmax(0,1fr)">
          <div class="src">${icon("lucide:container")}</div>
          <div class="bd"><b>${e.title}</b><div class="m"><span>${icon("lucide:box")}Vulhub · docker compose</span><span class="mono">${e.reference}</span></div>
            <p style="-webkit-line-clamp:3">${tr("detail.labInfo")}</p>
            ${cmd("git clone --depth 1 https://github.com/vulhub/vulhub.git")}${cmd(`cd vulhub/${e.reference} && docker compose up -d`)}${cmd("docker compose down -v   # when you are done")}
            <div class="tags" style="margin-top:10px">${e.raw_url ? html`<button class="btn sm accent" data-md="${e.raw_url}" data-title="${e.title}" data-orig="${e.url}">${icon("lucide:book-open")}${tr("detail.read")}</button>` : ""}
              <button class="btn sm" data-u="${e.url}">${icon("si:github")}${tr("detail.githubLab")}</button></div></div></div>`)}</div>` : ""}

      ${msf.length ? html`<div class="group-h">${icon("lucide:crosshair")}${tr("detail.modules")}<span class="n">${msf.length}</span></div>
        <div class="xl">${msf.map((e) => html`<div class="x" style="grid-template-columns:42px minmax(0,1fr)">
          <div class="src">${icon("lucide:crosshair")}</div>
          <div class="bd"><b>${e.title}</b>
            <div class="m"><span class="mono">${e.reference}</span><span>${icon("lucide:award")}${tr("detail.rank", { rank: MSF_RANK[e.rank] ?? e.rank })}</span>
              ${e.extra?.check ? html`<span>${icon("lucide:check-check")}${tr("detail.check")}</span>` : ""}
              ${e.extra?.rport ? html`<span>${icon("lucide:plug")}${tr("detail.port", { port: e.extra.rport })}</span>` : ""}
              ${e.platform ? html`<span>${icon("lucide:monitor")}${e.platform}</span>` : ""}
              ${e.date ? html`<span>${icon("lucide:calendar")}${fmtDate(e.date)}</span>` : ""}
              ${e.extra?.post_auth ? html`<span>${icon("lucide:key-round")}${tr("detail.auth")}</span>` : ""}</div>
            ${e.detail ? html`<p style="-webkit-line-clamp:4">${e.detail}</p>` : ""}
            ${Array.isArray(e.extra?.targets) && e.extra.targets.length ? html`<div class="tags" style="margin-top:8px">${e.extra.targets.slice(0, 8).map((t) => html`<span class="tag" style="cursor:default">${t}</span>`)}</div>` : ""}
            ${cmd(`msfconsole -q -x "use ${e.reference}; set RHOSTS <target>;${e.extra?.check ? " check;" : ""} show options"`)}
            <div class="tags" style="margin-top:10px"><button class="btn sm" data-code="${e.raw_url}" data-title="${e.reference}" data-orig="${e.url}">${icon("lucide:code")}${tr("detail.module")}</button>
              <button class="btn sm" data-u="${e.url}">${icon("si:github")}GitHub</button>
              <button class="btn sm" data-u="https://www.rapid7.com/db/modules/${e.reference}/">${icon("lucide:book-open")}${tr("detail.rapid")}</button></div>
          </div></div>`)}</div>` : ""}

      ${edb.length ? html`<div class="group-h">${icon("lucide:bug")}Exploit-DB<span class="n">${edb.length}</span></div>
        <div class="xl">${edb.map((e) => html`<div class="x">
          <div class="src">${icon("lucide:bug")}</div>
          <div class="bd"><b>${e.title}</b>
            <div class="m"><span class="mono">EDB-${e.reference}</span>
              ${e.verified ? html`<span style="color:var(--green)">${icon("lucide:badge-check")}${tr("detail.verified")}</span>` : html`<span>${icon("lucide:badge-help")}${tr("detail.unverified")}</span>`}
              ${e.kind ? html`<span>${icon("lucide:target")}${e.kind}</span>` : ""}${e.platform ? html`<span>${icon("lucide:monitor")}${e.platform}</span>` : ""}
              ${e.extra?.lang ? html`<span>${icon("lucide:file-code")}.${e.extra.lang}</span>` : ""}
              ${e.author ? html`<span>${icon("lucide:user")}${e.author}</span>` : ""}${e.date ? html`<span>${icon("lucide:calendar")}${fmtDate(e.date)}</span>` : ""}
              ${e.extra?.port ? html`<span>${icon("lucide:plug")}${tr("detail.port", { port: e.extra.port })}</span>` : ""}</div>
            ${cmd(`searchsploit -m ${e.reference}`)}
          </div>
          <div class="ac" style="flex-direction:column;align-items:flex-end">
            ${e.screenshot ? html`<img class="shot" src="${e.screenshot}" data-shot="${e.screenshot}" alt="${tr("detail.screenshot")}" loading="lazy" onerror="this.remove()">` : ""}
            <div style="display:flex;gap:6px"><button class="btn sm" data-code="${e.raw_url}" data-title="EDB-${e.reference} — ${e.title}" data-orig="${e.url}">${icon("lucide:code")}${tr("detail.code")}</button>
            <button class="btn sm" data-u="${e.url}">${icon("lucide:external-link")}${tr("detail.open")}</button></div>
          </div></div>`)}</div>` : ""}

      ${nuc.length ? html`<div class="group-h">${icon("lucide:radar")}${tr("detail.detectionTemplates")}<span class="n">${nuc.length}</span></div>
        <div class="xl">${nuc.map((e) => html`<div class="x" style="grid-template-columns:42px minmax(0,1fr)">
          <div class="src">${icon("lucide:radar")}</div>
          <div class="bd"><b>${e.title}</b><div class="m"><span class="mono">${e.reference}</span>${e.extra?.severity ? html`<span>${icon("lucide:gauge")}${e.extra.severity}</span>` : ""}</div>
            ${e.detail ? html`<p>${e.detail}</p>` : ""}
            ${cmd(`nuclei -id ${c.id} -u https://<target>`)}${cmd(`nuclei -t ${e.reference} -l targets.txt -o findings.txt`)}
            <div class="tags" style="margin-top:10px"><button class="btn sm" data-code="${e.raw_url}" data-title="${e.reference}" data-orig="${e.url}">${icon("lucide:code")}${tr("detail.template")}</button>
            <button class="btn sm" data-u="${e.url}">${icon("si:github")}GitHub</button></div></div></div>`)}</div>` : ""}

      ${ghLive.length || ghExtra.length ? html`<div class="group-h">${icon("si:github")}${tr("detail.github")}<span class="n">${(en?.github?.total ?? 0) || ghIdx.length}</span></div>
        <div class="xl">${ghLive.map((r) => html`<div class="x">
            <div class="src">${r.owner_avatar ? html`<img src="${r.owner_avatar}" alt="" style="width:42px;height:42px;border-radius:10px" onerror="this.remove()">` : icon("si:github")}</div>
            <div class="bd"><b>${r.name}</b>
              <div class="m"><span>${icon("lucide:star")}${fmtNum(r.stars)}</span><span>${icon("lucide:git-fork")}${fmtNum(r.forks)}</span>
                ${r.lang ? html`<span>${icon("lucide:file-code")}${r.lang}</span>` : ""}<span>${icon("lucide:clock")}${tr("detail.updatedAt", { time: ago(r.updated) })}</span>
                ${r.archived ? html`<span>${icon("lucide:archive")}${tr("detail.archived")}</span>` : ""}</div>
              ${r.desc ? html`<p>${r.desc}</p>` : ""}</div>
            <div class="ac"><button class="btn sm" data-copy="git clone https://github.com/${r.name}.git">${icon("lucide:copy")}${tr("detail.clone")}</button><button class="btn sm" data-u="${r.url}">${icon("lucide:external-link")}${tr("detail.open")}</button></div></div>`)}
          ${ghExtra.map((g) => html`<div class="x"><div class="src">${icon("si:github")}</div>
            <div class="bd"><b>${g.reference}</b><div class="m"><span>${icon("lucide:list")}${tr("detail.index")}</span></div></div>
            <div class="ac"><button class="btn sm" data-copy="git clone ${g.url}.git">${icon("lucide:copy")}${tr("detail.clone")}</button><button class="btn sm" data-u="${g.url}">${icon("lucide:external-link")}${tr("detail.open")}</button></div></div>`)}
        </div>` : ""}
      ${en?.cve?.exploits?.length ? html`<div class="group-h">${icon("lucide:message-square-warning")}${tr("detail.cnaNotes")}</div>
        <div class="box">${en.cve.exploits.map((t) => html`<p class="desc s">${t}</p>`)}</div>` : ""}`;
  },

  patch(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const refs = Array.isArray(v.refs) ? v.refs : [];
    const patchy = refs.filter((r) => (r.tags || []).some((t) => /patch|vendor advisory|mitigation|release notes|fix/i.test(t)));
    const pk = dedupePkgs(d.packages);
    const mitig = d.cwes.flatMap((w) => (w.mitigations || []).filter((m) => typeof m === "object").slice(0, 4).map((m) => ({ ...m, cwe: w.id })));
    return html`<div class="cols"><div>
      ${c.kev ? html`<div class="box kev-box"><h3>${icon("lucide:siren")}${tr("detail.required")}</h3><p class="desc">${v.kev_action}</p>
        <div class="muted" style="font-size:12.5px">${tr("detail.dueDate", { date: fmtDate(v.kev_due) })}</div></div>` : ""}
      ${en?.cve?.solutions?.length ? html`<div class="box"><h3>${icon("lucide:badge-check")}${tr("detail.solution")}<span class="right">${tr("detail.fromCna")}</span></h3>${en.cve.solutions.map((t) => html`<p class="desc s" style="white-space:pre-line">${t}</p>`)}</div>` : ""}
      ${en?.cve?.workarounds?.length ? html`<div class="box"><h3>${icon("lucide:construction")}${tr("detail.workaround")}</h3>${en.cve.workarounds.map((t) => html`<p class="desc s" style="white-space:pre-line">${t}</p>`)}</div>` : ""}
      ${pk.length ? html`<div class="box"><h3>${icon("lucide:package-check")}${tr("detail.upgrade")}<span class="right">OSV / GitHub Advisories</span></h3>
        <table class="data-table"><thead><tr><th>${tr("detail.ecosystem")}</th><th>${tr("detail.package")}</th><th>${tr("detail.from")}</th><th>${tr("detail.fixedIn")}</th></tr></thead><tbody>
        ${pk.map((p) => html`<tr><td>${p.ecosystem}</td><td class="mono">${p.name}</td><td class="bad-v">${p.introduced || "—"}</td><td>${p.fixed ? html`<span class="fixed-v">${p.fixed}</span>` : html`<span class="faint">${tr("detail.noFix")}</span>`}</td></tr>`)}
        </tbody></table></div>` : ""}
      ${d.fix.length ? html`<div class="box"><h3>${icon("lucide:list-checks")}${tr("detail.plan")}</h3><div class="steps">${d.fix.map((f) => html`<div class="step"><div><b>${f.title}</b><p>${f.detail}</p>${f.command ? cmd(f.command) : ""}</div></div>`)}</div></div>` : ""}
      ${!pk.length && !d.fix.length && !patchy.length && !c.kev ? html`<div class="empty">${icon("lucide:shield-question")}<b>${tr("detail.noPatch")}</b>${tr("detail.checkVendor")}</div>` : ""}
    </div><div>
      ${patchy.length ? html`<div class="box"><h3>${icon("lucide:link")}${tr("detail.patches")}<span class="right">${patchy.length}</span></h3>
        <div class="ref-list">${patchy.map((r) => html`<a href="#" data-u="${r.url}">${icon("lucide:external-link", "s")}<span class="u">${host(r.url)}<span class="faint"> ${r.url.replace(/^https?:\/\/[^/]+/, "").slice(0, 60)}</span></span><span class="tg">${(r.tags || []).slice(0, 2).map((t) => html`<span>${t}</span>`)}</span></a>`)}</div></div>` : ""}
      ${mitig.length ? html`<div class="box"><h3>${icon("lucide:shield")}${tr("detail.mitigation")}<span class="right">MITRE CWE</span></h3>
        ${mitig.slice(0, 6).map((m) => html`<div style="margin-bottom:12px"><div class="eyebrow" style="font-size:10px">${[].concat(m.phase || []).join(" · ")}${m.strategy ? " · " + m.strategy : ""}</div><p class="desc s" style="margin:4px 0 0">${m.description}</p></div>`)}</div>` : ""}
    </div></div>`;
  },

  tools(s) {
    const { d } = s;
    const order = ["recon", "detect", "exploit", "post", "analyze", "defend"];
    const groups = order.map((p) => [p, d.tools.filter((t) => t.phase === p)]).filter(([, l]) => l.length);
    return html`${groups.map(([p, list]) => html`<div class="group-h"><span class="phase ${p}">${tr("phase." + p)}</span><span class="n">${list.length === 1 ? tr("detail.singleTool") : tr("detail.toolCount", { count: list.length })}</span></div>
      <div class="tools">${list.map((t) => html`<div class="tool">
        <div class="hd"><div class="ti">${icon(t.icon, "l")}</div><div><b>${t.name}</b><div class="faint" style="font-size:11.5px">${host(t.url)}</div></div><button class="ibtn" data-u="${t.url}" style="margin-left:auto" title="${tr("detail.project")}">${icon("lucide:external-link")}</button></div>
        <p>${t.why}</p>${t.commands.map((c) => cmd(c))}
      </div>`)}</div>`)}
      ${!groups.length ? html`<div class="empty">${icon("lucide:wrench")}<b>${tr("detail.noTools")}</b></div>` : ""}
      <div id="v-practice" style="margin-top:18px;max-width:720px"></div>
      <p class="faint" style="font-size:12.5px;margin-top:10px">${tr("detail.guideHint")}<a href="#/learn?t=tools" style="text-decoration:underline">${tr("detail.guide")}</a>.</p>`;
  },

  explain(s) {
    const { d } = s;
    return html`
      ${d.primers.map((p) => {
        const k = cat(p.slug);
        return html`<div class="box tint" style="--h:hsl(${k?.hue ?? 260} 60% 45%);margin-bottom:14px">
          <h3>${k ? icon(k.icon) : icon("lucide:graduation-cap")}${k?.name || p.slug}${tr("detail.classHint")}</h3>
          <div class="cols" style="grid-template-columns:minmax(0,1fr) minmax(0,1fr)">
            <div><div class="eyebrow">${tr("browse.cause")}</div><p class="desc s">${p.root_cause}</p>
              <div class="eyebrow" style="margin-top:12px">${tr("detail.exploitation")}</div><p class="desc s">${p.exploitation}</p>
              <div class="eyebrow" style="margin-top:12px">${tr("detail.detection")}</div><p class="desc s">${p.detection}</p>
              <div class="eyebrow" style="margin-top:12px">${tr("browse.ctf")}</div><p class="desc s">${p.ctf_tips}</p></div>
            <div><div class="eyebrow">${tr("detail.example")}</div><pre class="code"><code>${p.example}</code></pre></div>
          </div></div>`;
      })}
      ${d.attack.length ? html`<div class="group-h">${icon("lucide:target")}${tr("detail.attack")}<span class="n">${d.attack.length}</span></div>
        <div class="tools" style="margin-bottom:18px">${d.attack.map((t) => html`<div class="tool">
          <div class="hd"><div class="ti">${icon("lucide:target", "l")}</div><div style="min-width:0"><b><span class="mono">${t.id}</span> ${t.name}</b>
            <div class="faint" style="font-size:11.5px">${t.domain} · ${(t.tactics || []).map(TACTIC).join(", ")}</div></div>
            <button class="ibtn" data-u="${t.url}" style="margin-left:auto">${icon("lucide:external-link")}</button></div>
          <p style="font-size:12px;color:var(--accent)">${t.why}</p>${t.comment ? html`<p>${t.comment}</p>` : ""}
          <p style="display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;overflow:hidden">${t.description}</p>
          ${t.detection ? html`<div class="eyebrow" style="margin-top:10px">${tr("detail.detection")}</div><p style="display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;overflow:hidden">${t.detection}</p>` : ""}
          ${t.mitigations?.length ? html`<div class="eyebrow" style="margin-top:10px">${tr("detail.mitigations")}</div><div class="tags" style="margin-top:6px">${t.mitigations.map((m) => html`<span class="tag" title="${m.how || m.description}" style="cursor:help"><span class="mono">${m.id}</span>${m.name}</span>`)}</div>` : ""}
        </div>`)}</div>` : ""}
      ${d.cwes.map((w) => html`<div class="box" style="margin-bottom:14px">
        <h3>${icon("lucide:microscope")}<span class="mono">CWE-${w.id}</span> ${w.name}<span class="right">${w.abstraction}${w.likelihood ? ` · ${tr("detail.likelihood")} ${w.likelihood}` : ""}</span></h3>
        <p class="desc s">${w.description}</p>${w.extended ? html`<p class="desc s">${w.extended}</p>` : ""}
        ${w.consequences?.length ? html`<div class="eyebrow" style="margin:14px 0 8px">${tr("detail.consequences")}</div>
          <div class="vector">${w.consequences.filter((x) => typeof x === "object").map((x) => html`<div class="bad"><span>${[].concat(x.scope || []).join(", ")}</span><b>${[].concat(x.impact || []).join(", ")}</b></div>`)}</div>` : ""}
        ${w.detection?.length ? html`<div class="eyebrow" style="margin:16px 0 8px">${tr("detail.methods")}</div>
          ${w.detection.filter((x) => typeof x === "object").slice(0, 5).map((x) => html`<p class="desc s"><b style="color:var(--text)">${x.method}</b>${x.effectiveness ? html` <span class="faint">(${x.effectiveness})</span>` : ""} — ${x.description}</p>`)}` : ""}
        ${w.examples?.length ? html`<div class="eyebrow" style="margin:16px 0 8px">${tr("detail.observed")}</div>
          <div class="ref-list">${w.examples.filter((x) => typeof x === "object").slice(0, 8).map((x) => html`<a href="#" data-vid="${x.reference}"><span class="mono" style="color:var(--text)">${x.reference}</span><span class="u">${x.description}</span></a>`)}</div>` : ""}
        ${w.capec?.map((p) => html`<div class="box" style="margin-top:14px;background:var(--panel)">
          <h3>${icon("lucide:route")}<span class="mono">CAPEC-${p.id}</span> ${p.name}<span class="right">${p.likelihood ? `${tr("detail.likelihood")} ${p.likelihood}` : ""}${p.severity ? ` · ${tr("table.severity")} ${p.severity}` : ""}</span></h3>
          <p class="desc s">${p.description}</p>
          ${p.flow?.length ? html`<div class="eyebrow" style="margin:12px 0 10px">${tr("detail.flow")}</div><div class="steps">${p.flow.filter((x) => typeof x === "object").map((x) => html`<div class="step"><div>
            <b>${(x.description || "").replace(/^\[([^\]]+)\].*/s, "$1")}<span class="phase-lbl">${x.phase}</span></b>
            <p>${(x.description || "").replace(/^\[[^\]]+\]\s*/, "")}</p>
            ${x.technique?.length ? html`<ul>${x.technique.map((t) => html`<li>${t}</li>`)}</ul>` : ""}</div></div>`)}</div>` : ""}
          ${p.prerequisites?.length ? html`<div class="eyebrow" style="margin:14px 0 6px">${tr("detail.prerequisites")}</div><ul class="desc s" style="padding-left:18px;margin:0">${p.prerequisites.map((t) => html`<li>${typeof t === "string" ? t : JSON.stringify(t)}</li>`)}</ul>` : ""}
          ${p.skills?.length ? html`<div class="eyebrow" style="margin:14px 0 6px">${tr("detail.skills")}</div>${p.skills.filter((x) => typeof x === "object").map((x) => html`<p class="desc s"><b style="color:var(--text)">${x.level}</b> — ${x.skill}</p>`)}` : ""}
        </div>`)}
      </div>`)}
      ${!d.primers.length && !d.cwes.length && !d.attack.length ? html`<div class="empty">${icon("lucide:graduation-cap")}<b>${tr("detail.noWeakness")}</b>${tr("detail.unmapped")}</div>` : ""}`;
  },

  affected(s) {
    const { d, enrich: en } = s;
    const v = d.vuln;
    const nvdAff = Array.isArray(v.affected) ? v.affected : [];
    const live = en?.cve?.affected || [];
    const list = live.length ? live : nvdAff;
    const ver = (x) => {
      if (typeof x !== "object" || !x) return String(x ?? "");
      if (x.cpe) return `${x.from ? (x.from_excl ? "> " : "≥ ") + x.from : ""}${x.from && x.to ? " … " : ""}${x.to ? (x.to_incl ? "≤ " : "< ") + x.to : ""}` || tr("detail.allVersions");
      let s2 = x.version || "";
      if (x.lessThan) s2 = `${s2 && s2 !== "0" ? s2 + " … " : ""}< ${x.lessThan}`;
      if (x.lessThanOrEqual) s2 = `${s2 && s2 !== "0" ? s2 + " … " : ""}≤ ${x.lessThanOrEqual}`;
      return `${s2}${x.status && x.status !== "affected" ? ` (${x.status})` : ""}`;
    };
    return html`
      ${list.length ? html`<div class="box"><h3>${icon("lucide:boxes")}${tr("detail.products")}<span class="right">${live.length ? "cve.org (CNA)" : "NVD"}</span></h3>
        <table class="data-table"><thead><tr><th>${tr("detail.vendor")}</th><th>${tr("detail.product")}</th><th>${tr("products.versions")}</th></tr></thead><tbody>
        ${list.slice(0, 60).map((a) => a.cpe ? html`<tr><td>${a.cpe.split(":")[3]}</td><td class="mono" style="font-size:12px">${a.cpe.split(":").slice(4, 6).join(" ")}</td><td class="bad-v">${ver(a)}</td></tr>`
          : html`<tr><td>${a.vendor}</td><td>${a.product}${a.package ? html` <span class="mono faint">${a.package}</span>` : ""}</td>
            <td>${(a.versions || []).slice(0, 8).map((x) => html`<div class="${x.status === "unaffected" ? "fixed-v" : "bad-v"}" style="font-size:12px">${ver(x)}</div>`)}${!(a.versions || []).length ? html`<span class="faint">${tr("detail.seeAdvisory")}</span>` : ""}</td></tr>`)}
        </tbody></table></div>` : ""}
      ${d.packages.length ? html`<div class="box"><h3>${icon("lucide:package")}${tr("detail.packageAdvisories")}<span class="right">OSV</span></h3>
        <table class="data-table"><thead><tr><th>${tr("detail.ecosystem")}</th><th>${tr("detail.package")}</th><th>${tr("detail.introduced")}</th><th>${tr("detail.fixed")}</th><th>${tr("detail.advisory")}</th></tr></thead><tbody>
        ${d.packages.map((p) => html`<tr><td>${p.ecosystem}</td><td class="mono">${p.name}</td><td class="bad-v">${p.introduced || "—"}</td><td class="fixed-v">${p.fixed || "—"}</td>
          <td><a href="#" data-u="https://osv.dev/vulnerability/${p.advisory}" class="mono" style="font-size:12px;text-decoration:underline">${p.advisory}</a></td></tr>`)}
        </tbody></table></div>` : ""}
      ${Array.isArray(v.cpes) && v.cpes.length ? html`<div class="box"><h3>${icon("lucide:cpu")}${tr("detail.cpe")}<span class="right">${v.cpes.length}</span></h3>
        <div class="mono sel" style="font-size:12px;color:var(--text-2);line-height:1.9">${v.cpes.map((x) => html`<div>${x}</div>`)}</div></div>` : ""}
      ${!list.length && !d.packages.length ? html`<div class="empty">${icon("lucide:package-search")}<b>${tr("detail.noProduct")}</b>${tr("detail.seeRefs")}</div>` : ""}`;
  },

  refs(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const refs = Array.isArray(v.refs) ? v.refs : [];
    const buckets = [
      [tr("detail.exploit"), /exploit/i, "lucide:bug"], [tr("detail.patch"), /patch/i, "lucide:shield-check"],
      [tr("detail.vendorAdvisory"), /vendor advisory|^advisory$/i, "lucide:building-2"], [tr("detail.mitigate"), /mitigation|release notes/i, "lucide:construction"],
      [tr("detail.analysis"), /third party|technical description|us government|report/i, "lucide:newspaper"],
      [tr("detail.issues"), /issue|mailing|discussion/i, "lucide:message-square"],
    ];
    const used = new Set();
    const groups = buckets.map(([name, re, ic]) => {
      const l = refs.filter((r) => !used.has(r.url) && (r.tags || []).some((t) => re.test(t)));
      l.forEach((r) => used.add(r.url));
      return [name, ic, l];
    });
    groups.push([tr("detail.other"), "lucide:link", refs.filter((r) => !used.has(r.url))]);
    const q = encodeURIComponent(c.id);
    const intel = c.id.startsWith("CVE-") ? [
      ["NVD", `https://nvd.nist.gov/vuln/detail/${c.id}`], ["cve.org", `https://www.cve.org/CVERecord?id=${c.id}`],
      ["CISA KEV", `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${q}`],
      [tr("detail.searchEdb"), `https://www.exploit-db.com/search?cve=${c.id.slice(4)}`], ["AttackerKB", `https://attackerkb.com/search?q=${q}`],
      [tr("detail.searchGithub"), `https://github.com/search?q=${q}&type=repositories`], ["Vulners", `https://vulners.com/cve/${c.id}`],
      ["OpenCVE", `https://app.opencve.io/cve/${c.id}`], ["OSV", `https://osv.dev/vulnerability/${c.id}`],
      ["EPSS", `https://api.first.org/data/v1/epss?cve=${c.id}`], ["Shodan (exploits)", `https://exploits.shodan.io/?q=${q}`],
      ["MITRE CVE", `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${c.id}`], ["CVE Details", `https://www.cvedetails.com/cve/${c.id}/`],
      ["VirusTotal", `https://www.virustotal.com/gui/search/${q}`], ["Vulnerability Lab", `https://www.google.com/search?q=site%3Avulnerability-lab.com+${q}`],
      ["Packet Storm", `https://packetstorm.news/search?q=${q}`], ["Rapid7 DB", `https://www.rapid7.com/db/?q=${q}&type=nexpose`],
      ["Snyk", `https://security.snyk.io/vuln?search=${q}`], ["Vulhub", `https://github.com/search?q=repo%3Avulhub%2Fvulhub+${q}&type=code`],
      ["Google", `https://www.google.com/search?q=${q}+exploit`],
    ] : [["OSV", `https://osv.dev/vulnerability/${c.id}`], [tr("detail.githubAdvisory"), `https://github.com/advisories/${c.id}`]];
    return html`<div class="cols"><div>
      ${groups.filter(([, , l]) => l.length).map(([name, ic, l]) => html`<div class="group-h">${icon(ic)}${name}<span class="n">${l.length}</span></div>
        <div class="box ref-list" style="padding:8px">${l.map((r) => html`<a href="#" data-u="${r.url}">${icon("lucide:external-link", "s")}<span class="u"><span style="color:var(--text)">${host(r.url)}</span><span class="faint"> ${r.url.replace(/^https?:\/\/[^/]+/, "").slice(0, 90)}</span></span><span class="tg">${(r.tags || []).slice(0, 3).map((t) => html`<span>${t}</span>`)}</span></a>`)}</div>`)}
      ${!refs.length ? html`<div class="empty">${icon("lucide:link")}<b>${tr("detail.noRefs")}</b></div>` : ""}
    </div><div>
      <div class="box"><h3>${icon("lucide:globe")}${tr("detail.elsewhere")}</h3><div class="ref-list">${intel.map(([n, u]) => html`<a href="#" data-u="${u}">${icon("lucide:arrow-up-right", "s")}<span class="u" style="color:var(--text)">${n}</span><span class="tg"><span>${host(u)}</span></span></a>`)}</div></div>
    </div></div>`;
  },

  timeline(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const ev = [];
    if (en?.cve?.reserved) ev.push([en.cve.reserved, tr("detail.reserved"), en.cve.assigner || ""]);
    if (c.published) ev.push([c.published, tr("detail.published"), v.source === "osv" ? tr("detail.advisory") : "NVD"]);
    if (en?.cve?.published && !c.published) ev.push([en.cve.published, tr("detail.publishedRecord"), ""]);
    for (const t of en?.cve?.timeline || []) ev.push([t.time, t.value, "CNA"]);
    for (const e of d.exploits) if (e.date && SRC[e.source] && e.source !== "github") ev.push([e.date, `${SRC[e.source][0]}: ${e.title}`, e.source === "metasploit" ? tr("detail.disclosed") : tr("detail.exploitPublished"), e.source === "metasploit"]);
    if (c.kev_added) ev.push([c.kev_added, tr("detail.kevAdded"), "CISA", true]);
    if (v.kev_due) ev.push([v.kev_due, tr("detail.deadline"), tr("detail.federal")]);
    if (v.modified) ev.push([v.modified, tr("detail.modified"), "NVD"]);
    if (en?.cve?.updated) ev.push([en.cve.updated, tr("detail.updated"), "cve.org"]);
    ev.sort((a, b) => String(a[0]).localeCompare(String(b[0])));
    return html`<div class="box" style="max-width:820px"><div class="timeline">${ev.map(([t, l, sub, red]) => html`<div class="ev ${red ? "red" : ""}"><b>${l}</b><span>${fmtDate(t)}${sub ? " · " + sub : ""}</span></div>`)}</div></div>`;
  },

  notes(s) {
    return html`<div style="max-width:900px"><div class="field"><label>${tr("detail.noteHeading")}</label>
      <textarea class="input" id="v-note" placeholder="${tr("detail.noteHint")}">${s.d.note}</textarea></div>
      <div class="faint" id="v-note-st" style="font-size:12px">${tr("detail.autosave")}</div></div>`;
  },

  ai(s) {
    const set = store.settings;
    return html`<div style="max-width:980px">
      <div class="box tint" style="--h:hsl(275 60% 50%)"><h3>${icon("lucide:sparkles")}${tr("detail.ai")}</h3>
        <p class="desc s">${tr("detail.aiHint")}
        ${tr("detail.aiNotice", { provider: [set?.ai_provider || "anthropic", set?.ai_model].filter(Boolean).join(" · ") })}</p>
        ${set?.ai_key_set ? "" : html`<p class="desc s" style="color:var(--yellow)">${tr("detail.noKey")}</p>`}
        <div style="display:flex;gap:8px;margin-top:10px"><input class="input" id="v-q" placeholder="${tr("detail.question")}" style="flex:1">
        <button class="btn accent" id="v-ai">${icon("lucide:sparkles")}${tr("detail.generate")}</button></div></div>
      <div class="faint" id="v-ai-meta" style="font-size:12px;margin:12px 2px 6px"></div>
      <div class="box md" id="v-ai-out" style="display:none"></div></div>`;
  },
};

function dedupePkgs(pk) {
  const m = new Map();
  for (const p of pk) {
    const k = `${p.ecosystem}|${p.name}|${p.fixed}`;
    if (!m.has(k)) m.set(k, p);
  }
  return [...m.values()];
}

function after(pane, s) {
  for (const pre of $$("pre.code code", pane)) window.hljs?.highlightElement(pre);
  wireRows(pane);
  if (s.tab === "notes") {
    const ta = $("#v-note", pane);
    let t;
    ta.addEventListener("input", () => {
      $("#v-note-st", pane).textContent = tr("detail.saving");
      clearTimeout(t);
      t = setTimeout(async () => {
        await invoke("save_note", { id: s.d.vuln.card.id, body: ta.value });
        s.d.note = ta.value;
        $("#v-note-st", pane).textContent = tr("detail.savedNote");
        document.dispatchEvent(new CustomEvent("library-changed"));
      }, 500);
    });
  }
  if (s.tab === "ai") {
    const out = $("#v-ai-out", pane);
    const renderMd = (md) => {
      out.style.display = "block";
      out.innerHTML = window.DOMPurify.sanitize(window.marked.parse(md));
      for (const pre of $$("pre code", out)) window.hljs?.highlightElement(pre);
      for (const a of $$("a", out)) { const u = a.getAttribute("href"); a.onclick = (ev) => { ev.preventDefault(); if (u) openUrl(u); }; }
    };
    invoke("ai_cached", { id: s.d.vuln.card.id }).then((c) => {
      if (!c?.text || !document.body.contains(out)) return;
      renderMd(c.text);
      $("#v-ai-meta", pane).textContent = `${c.auto ? tr("detail.auto") : tr("detail.generated")} ${ago(c.at)} · ${c.provider}${c.model ? " · " + c.model : ""}`;
      $("#v-ai", pane).innerHTML = String(html`${icon("lucide:refresh-cw")}${tr("detail.regenerate")}`);
    });
    $("#v-ai", pane).onclick = async (e) => {
      const b = e.currentTarget;
      b.disabled = true;
      b.innerHTML = String(html`<span class="loader"></span> ${tr("detail.thinking")}`);
      out.style.display = "block";
      out.innerHTML = '<span class="loader"></span>';
      try {
        const md = await invoke("ai_explain", { id: s.d.vuln.card.id, question: $("#v-q", pane).value });
        renderMd(md);
        $("#v-ai-meta", pane).textContent = tr("detail.justNow");
      } catch (err) {
        out.innerHTML = String(html`<p style="color:var(--red)">${String(err)}</p>`);
      }
      b.disabled = false;
      b.innerHTML = String(html`${icon("lucide:sparkles")}Generate`);
    };
  }
}
