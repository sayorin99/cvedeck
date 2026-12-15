// Run with node --test tests/i18n.mjs (Node 22.7+). No npm dependencies.
import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { backendMessage, initLanguage, t } from "../src/js/i18n.js";

globalThis.window = {};
globalThis.document = { documentElement: {} };
const { fmtCompact, fmtDate, fmtNum, ago } = await import("../src/js/core.js");
const read = async url => JSON.parse(await readFile(url, "utf8"));
globalThis.fetch = async url => ({ ok: true, json: () => read(url) });

test("English and Japanese keys and placeholders match", async () => {
  const schema = async code => {
    const dict = await read(new URL(`../src/locales/${code}.json`, import.meta.url));
    return Object.fromEntries(Object.entries(dict).map(([key, value]) => {
      assert.ok(value.trim(), key);
      return [key, (value.match(/\{\w+\}/g) ?? []).sort()];
    }));
  };
  assert.deepEqual(await schema("ja"), await schema("en"));
});

test("default, saved language, dates and numbers", async () => {
  await initLanguage();
  assert.equal(document.documentElement.lang, "ja");
  assert.equal(t("nav.settings"), "設定");
  assert.equal(fmtCompact(12000), "1.2万");
  assert.equal(fmtDate("2025-02-03"), "2025年2月3日");
  const recent = new Date(Date.now() - 125000).toISOString();
  assert.equal(ago(recent), "2分前");
  await initLanguage("en");
  assert.equal(document.documentElement.lang, "en");
  assert.equal(t("nav.settings"), "Settings");
  assert.equal(fmtDate("2025-02-03"), "3 Feb 2025");
  assert.equal(fmtNum(12000), "12,000");
  assert.equal(fmtCompact(12000), "12k");
  assert.equal(ago(recent), "2 min ago");
});

test("missing translations fall back to English, then key", async () => {
  const load = globalThis.fetch;
  globalThis.fetch = url => url.pathname.endsWith("/ja.json") ? { ok: true, json: () => ({}) } : load(url);
  try {
    await initLanguage("ja");
    assert.equal(t("time.day", { count: 3 }), "3 d ago");
    assert.equal(t("unknown"), "unknown");
  } finally {
    globalThis.fetch = load;
  }
});

test("primary screens reference existing translations", async () => {
  const dict = await read(new URL("../src/locales/en.json", import.meta.url));
  for (const file of ["core", "main", "ui", "views/home", "views/lists", "views/settings", "views/welcome", "chat", "views/learn", "views/products", "views/vuln"]) {
    const source = await readFile(new URL(`../src/js/${file}.js`, import.meta.url), "utf8");
    for (const [, key] of source.matchAll(/\btr?\("([^"]+)"[,)]/g)) {
      assert.ok(Object.hasOwn(dict, key), `${file}: ${key}`);
    }
  }
});

test("translated filters and tables preserve query values and record content", async () => {
  const { filterBar, trackTable } = await import("../src/js/ui.js");
  for (const [code, label, heading] of [["ja", "緊急", "公開日"], ["en", "Critical", "Published"]]) {
    await initLanguage(code);
    const filters = String(filterBar({ sort: "new", severity: ["CRITICAL"] }));
    assert.ok(filters.includes('value="new" selected'));
    assert.ok(filters.includes('data-sev="CRITICAL"'));
    assert.ok(filters.includes(label));
    const table = String(trackTable([{ id: "DEMO-001", title: "Example <test>", severity: "CRITICAL" }]));
    assert.ok(table.includes(heading));
    assert.ok(table.includes("DEMO-001"));
    assert.ok(table.includes("Example &lt;test&gt;"));
  }
});

test("category translations cover Rust slugs and keep product names", async () => {
  const taxonomy = await readFile(new URL("../src-tauri/src/taxonomy.rs", import.meta.url), "utf8");
  const categories = [...taxonomy.matchAll(/cat!\(\s*"([^"]+)",\s*"([^"]+)"/g)];
  assert.ok(categories.length > 0);
  await initLanguage("en");
  for (const [, slug, name] of categories) assert.equal(t("category." + slug), name);
  await initLanguage("ja");
  assert.equal(t("category.web"), "Web セキュリティ");
  assert.equal(t("category.lang-python"), "Python");
});

test("sync messages preserve parameters, diagnostics and original English", async () => {
  await initLanguage("ja");
  assert.equal(backendMessage("classifying 15 / 42"), "分類中 15 / 42");
  assert.equal(backendMessage("NVD: 42 CVE records imported (full history)"), "NVD: CVE を 42 件取り込みました（全履歴）");
  assert.equal(backendMessage("Sync cancelled"), "同期を中止しました");
  assert.equal(backendMessage("Unknown category demo"), "不明なカテゴリ：demo");
  assert.equal(backendMessage("NVD: HTTP 503"), "NVD: HTTP 503");
  await initLanguage("en");
  assert.equal(backendMessage("classifying 15 / 42"), "classifying 15 / 42");
});
