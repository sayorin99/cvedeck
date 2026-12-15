import { language, t } from "../i18n.js";
import { html, icon, invoke, $, $$, toast, fmtNum, fmtDate, ago, store, openUrl } from "../core.js";

const PROVIDERS = [["anthropic", "Anthropic (Claude)"], ["openai", "OpenAI"], ["gemini", "Google Gemini"]];

export async function settings({ view }) {
  const s = (store.settings = await invoke("get_settings"));
  const st = await invoke("stats");
  const sync = await invoke("sync_status");
  view.className = "view";
  view.innerHTML = String(html`
    <div style="padding:10px 0 18px"><div class="eyebrow">${t("settings.preferences")}</div><h1 class="h-xl" style="font-size:44px">${t("nav.settings")}</h1></div>
    <form class="box" id="language-form">
      <label for="s-language">${t("settings.language")}</label>
      <div style="display:flex;gap:12px;align-items:center;margin-top:8px">
        <select class="input" style="max-width:220px" id="s-language">
          <option lang="ja" value="ja" ${language === "ja" ? "selected" : ""}>日本語</option>
          <option lang="en" value="en" ${language === "en" ? "selected" : ""}>English</option>
        </select>
        <button class="btn primary" type="submit">${t("settings.apply")}</button>
      </div>
      <p class="faint">${t("settings.hint")}</p>
    </form>
    <div class="cols" style="grid-template-columns:minmax(0,1fr) minmax(0,1fr)">
      <div>
        <div class="box"><h3>${icon("lucide:refresh-cw")}${t("sync.label")}</h3>
          <dl class="kv"><dt>${t("settings.lastSync")}</dt><dd>${st.last_sync ? `${fmtDate(st.last_sync)} · ${ago(st.last_sync)}` : t("settings.never")}</dd>
            <dt>${t("settings.newest")}</dt><dd>${fmtDate(st.newest)}</dd>
            <dt>${t("settings.db")}</dt><dd>${(st.db_bytes / 1048576).toFixed(0)} MB · <span class="mono" style="font-size:12px">${s.data_dir}</span></dd></dl>
          <div class="field" style="margin-top:14px"><label>${t("settings.interval")}</label>
            <select class="input" id="s-auto">${[[0, t("settings.manual")], [3, t("settings.h3")], [6, t("settings.h6")], [12, t("settings.h12")], [24, t("settings.d1")], [72, t("settings.d3")]].map(([v, l]) => html`<option value="${v}" ${s.auto_sync_hours == v ? "selected" : ""}>${l}</option>`)}</select></div>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <button class="btn primary" id="s-sync" ${sync.running ? "disabled" : ""}>${icon("lucide:refresh-cw")}${t("sync.now")}</button>
            <button class="btn" id="s-full" ${sync.running ? "disabled" : ""}>${icon("lucide:database")}${t("sync.rebuild")}</button>
          </div>
          <p class="faint" style="font-size:12px;margin-top:10px">${t("settings.syncHint", { sync: "cvedeck --sync", full: "cvedeck --sync --full" })}</p>
        </div>
        <div class="box"><h3>${icon("lucide:boxes")}${t("settings.ecosystems")}</h3>
          <p class="desc s">${t("settings.ecoHint")}</p>
          <div class="switches">${s.osv_all.map((e) => html`<button class="chipf ${s.osv_ecosystems.includes(e) ? "on" : ""}" data-eco="${e}">${e}</button>`)}</div>
        </div>
      </div>
      <div>
        <div class="box"><h3>${icon("lucide:sparkles")}${t("settings.ai")}</h3>
          <div class="field"><label>${t("settings.provider")}</label><select class="input" id="s-prov">${PROVIDERS.map(([v, l]) => html`<option value="${v}" ${s.ai_provider === v ? "selected" : ""}>${l}</option>`)}</select></div>
          <div class="field"><label>${t("settings.model")}</label><input class="input" id="s-model" value="${s.ai_model}" placeholder="claude-opus-5-5"></div>
          <div class="field"><label>${t("settings.apiKey")}${s.ai_key_set ? t("settings.savedKey") : ""}</label><input class="input" id="s-key" type="password" placeholder="${s.ai_key_set ? t("settings.keepKey") : t("settings.paste")}"></div>
          <div class="field"><label>${t("settings.auto")}</label>
            <div style="display:flex;gap:8px"><select class="input" id="s-aiauto" style="flex:1"><option value="1" ${s.ai_auto ? "selected" : ""}>${t("settings.on")}</option><option value="0" ${!s.ai_auto ? "selected" : ""}>${t("settings.off")}</option></select>
            <input class="input" id="s-aicount" type="number" min="1" max="200" value="${s.ai_auto_count}" style="width:90px" title="${t("settings.max")}"></div></div>
          <button class="btn primary" id="s-ai-save">${icon("lucide:save")}${t("settings.saveAi")}</button>
          <p class="faint" style="font-size:12px;margin-top:10px">${t("settings.keyHint")}</p>
        </div>
        <div class="box"><h3>${icon("si:github")}${t("settings.github")}</h3>
          <p class="desc s">${t("settings.githubHint")}</p>
          <div style="display:flex;gap:8px"><input class="input" id="s-gh" type="password" style="flex:1" placeholder="${s.github_token_set ? t("settings.token") : "github_pat_…"}"><button class="btn" id="s-gh-save">${t("common.save")}</button></div>
        </div>
        <div class="box"><h3>${icon("si:virustotal")}${t("settings.vt")}</h3>
          <p class="desc s">${t("settings.vtHint")}</p>
          <div style="display:flex;gap:8px"><input class="input" id="s-vt" type="password" style="flex:1" placeholder="${s.vt_key_set ? t("settings.key") : t("settings.vtKey")}"><button class="btn" data-key="vt_key" data-in="s-vt">${t("common.save")}</button></div>
        </div>
        <div class="box"><h3>${icon("lucide:database")}${t("settings.details")}</h3>
          <p class="desc s">${t("settings.detailsHint")}</p>
          <div style="display:flex;gap:8px"><input class="input" id="s-cd" type="password" style="flex:1" placeholder="${s.cvedetails_key_set ? t("settings.token") : t("settings.detailsKey")}"><button class="btn" data-key="cvedetails_key" data-in="s-cd">${t("common.save")}</button></div>
        </div>
        <div class="box"><h3>${icon("lucide:info")}${t("settings.about")}</h3>
          <dl class="kv"><dt>${t("settings.version")}</dt><dd>CVEDeck 0.2</dd><dt>${t("nav.library")}</dt><dd>${t("stats.count", { count: fmtNum(st.total) })} · ${fmtNum(st.cwe)} CWE · ${fmtNum(st.capec)} CAPEC</dd>
          <dt>${t("settings.exploits")}</dt><dd>${t("settings.edb", { count: fmtNum(st.edb) })} · ${fmtNum(st.msf)} Metasploit · ${fmtNum(st.nuclei)} nuclei · ${fmtNum(st.poc)} GitHub PoC</dd>
          <dt>${t("settings.packages")}</dt><dd>${t("settings.records", { count: fmtNum(st.packages) })}</dd>
          <dt>${t("settings.theme")}</dt><dd>${t("settings.themeHint")}</dd></dl>
          <p class="faint" style="font-size:12px;margin-top:10px">${t("settings.data")}NIST NVD, CISA KEV, FIRST EPSS, Exploit-DB (OffSec), Rapid7 Metasploit, ProjectDiscovery nuclei-templates, nomi-sec PoC-in-GitHub, OSV.dev / GitHub Advisory Database, MITRE CWE, CAPEC & ATT&CK, CTID mappings, Vulhub, cve.org.</p>
        </div>
      </div>
    </div>`);
  $("#language-form", view).onsubmit = async (event) => {
    event.preventDefault();
    const input = $("#s-language", view);
    if (input.value === language || input.disabled) return;
    input.disabled = true;
    try {
      await invoke("set_setting", { key: "language", value: input.value });
      location.reload();
    } catch {
      input.disabled = false;
      toast(t("settings.error"));
    }
  };
  $("#s-auto", view).onchange = (e) => invoke("set_setting", { key: "auto_sync_hours", value: e.target.value }).then(() => toast(t("nav.saved")));
  $("#s-sync", view).onclick = () => { invoke("sync_start", { full: false }); toast(t("sync.started")); };
  $("#s-full", view).onclick = () => { invoke("sync_start", { full: true }); toast(t("sync.rebuilding")); };
  $$("[data-eco]", view).forEach((b) => (b.onclick = async () => {
    b.classList.toggle("on");
    const on = $$("[data-eco].on", view).map((x) => x.dataset.eco);
    await invoke("set_setting", { key: "osv_ecosystems", value: on.length ? on.join(",") : "-" });
    toast(t("settings.next"));
  }));
  $("#s-ai-save", view).onclick = async () => {
    await invoke("set_setting", { key: "ai_provider", value: $("#s-prov", view).value });
    await invoke("set_setting", { key: "ai_model", value: $("#s-model", view).value });
    const k = $("#s-key", view).value.trim();
    if (k) await invoke("set_setting", { key: "ai_key", value: k });
    store.settings = await invoke("get_settings");
    await invoke("set_setting", { key: "ai_auto", value: $("#s-aiauto", view).value });
    await invoke("set_setting", { key: "ai_auto_count", value: String($("#s-aicount", view).value || 12) });
    toast(t("settings.aiSaved"));
  };
  $("#s-gh-save", view).onclick = async () => {
    await invoke("set_setting", { key: "github_token", value: $("#s-gh", view).value.trim() });
    toast(t("settings.ghSaved"));
  };
  for (const b of view.querySelectorAll("[data-key]")) b.onclick = async () => {
    await invoke("set_setting", { key: b.dataset.key, value: $("#" + b.dataset.in, view).value.trim() });
    toast(t("nav.saved"));
  };
}
