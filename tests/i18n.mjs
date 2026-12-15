// Run with node --test tests/i18n.mjs (Node 22.7+). No npm dependencies.
import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { initLanguage, t } from "../src/js/i18n.js";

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
