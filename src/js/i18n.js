// Keep dictionaries local. Missing messages fall back to English, then the key.
export let language = "ja";
let english = {}, active = {};

async function load(code) {
  try {
    const response = await fetch(new URL(`../locales/${code}.json`, import.meta.url));
    if (!response.ok) throw new Error(response.status);
    return await response.json() ?? {};
  } catch (error) {
    console.warn("Cannot load locale", code, error);
    return {};
  }
}

export async function initLanguage(saved) {
  language = saved === "en" ? "en" : "ja";
  [english, active] = await Promise.all([load("en"), language === "ja" ? load("ja") : {}]);
  document.documentElement.lang = language;
}

export function t(key, params = {}) {
  const text = typeof active[key] === "string" ? active[key] : english[key];
  if (typeof text !== "string") return key;
  return text.replace(/\{(\w+)\}/g, (token, name) => params[name] ?? token);
}
