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
  backendMessages = compileMessages(english);
  document.documentElement.lang = language;
}

export function t(key, params = {}) {
  const text = typeof active[key] === "string" ? active[key] : english[key];
  if (typeof text !== "string") return key;
  return text.replace(/\{(\w+)\}/g, (token, name) => params[name] ?? token);
}

// Rust emits English progress strings and errors. Match only complete, known
// templates and preserve unknown diagnostics, feed names and identifiers.
let backendMessages = [];

function compileMessages(dict) {
  return Object.entries(dict)
    .filter(([key]) => key.startsWith("backend."))
    .map(([key, text]) => {
      const pattern = text.split(/(\{(?:count|total|label)\})/).map((part, i) => {
        if (i % 2 === 0) return part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const name = part.slice(1, -1);
        return "(?<" + name + ">" + (name === "label" ? ".+" : "\\d+") + ")";
      }).join("");
      return [key, new RegExp("^" + pattern + "$")];
    });
}

export function backendMessage(message) {
  if (!message || language === "en") return message;
  const split = message.indexOf(": ");
  const suffix = split < 0 ? null : message.slice(split + 2);
  for (const [key, regex] of backendMessages) {
    const match = regex.exec(message);
    if (match) return t(key, match.groups);
    if (!suffix) continue;
    const detail = regex.exec(suffix);
    if (detail) return message.slice(0, split + 2) + t(key, detail.groups);
  }
  return message;
}
