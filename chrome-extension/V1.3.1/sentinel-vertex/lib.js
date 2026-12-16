// Fonctions communes (service worker + pages de l'extension)
import { BRAND_DOMAINS } from "./brands.js";

export const DEFAULTS = {
  enabled: true,
  blockHttp: true,
  httpAllow: ["localhost", "127.0.0.1"],
  blockAds: true,
  useBuiltinList: true,
  customDomains: [],
  allowDomains: [],
  siteExceptions: [],
  remoteLists: [],
  guardDownloads: true,
  blockThirdPartyCookies: false,
  autoCleanCookies: false,
  keepCookieDomains: [],
  hardenPrivacy: false,
  // Hameçonnage et adresses piégées
  phishProtection: true,
  phishFeeds: [
    { id: "openphish", name: "OpenPhish (flux communautaire)", url: "https://openphish.com/feed.txt", format: "text", enabled: true, count: 0, updated: 0, error: "" },
    { id: "phishtank", name: "PhishTank", url: "https://data.phishtank.com/data/online-valid.csv", format: "phishtank", enabled: false, count: 0, updated: 0, error: "" }
  ],
  lookalikeAlerts: true,
  domainAgeCheck: true,
  youngDays: 14,
  contentSniff: true,
  autoBlockDisguised: true,
  trustedHosts: [],
  // Nouveautés 1.3
  httpMode: "block",          // "block" : page d'avertissement · "upgrade" : passage automatique en HTTPS
  stripTracking: true,        // retire utm_*, fbclid, gclid... des adresses ouvertes
  fingerprintProtect: false,  // brouille les empreintes canvas / audio / WebGL
  pausedUntil: 0              // 0 = pas de pause ; sinon date de reprise (ms)
};

export const MAX_DOMAINS = 100000;

export async function getSettings() {
  const { settings } = await chrome.storage.local.get("settings");
  return Object.assign(structuredClone(DEFAULTS), settings || {});
}

// Écriture sérialisée entre TOUS les contextes de l'extension (service worker + pages) : deux enregistrements
// simultanés ne peuvent plus s'écraser mutuellement.
const withLock = (fn) => (typeof navigator !== "undefined" && navigator.locks ? navigator.locks.request("sv-settings", fn) : fn());

export function saveSettings(patch) {
  return withLock(async () => {
    patch = { ...patch };
    // Réactiver (ou désactiver) à la main annule toute pause en cours
    if ("enabled" in patch && !("pausedUntil" in patch)) patch.pausedUntil = 0;
    const next = Object.assign(await getSettings(), patch);
    await chrome.storage.local.set({ settings: next });
    return next;
  });
}

// Modification « lire puis écrire » atomique : fn reçoit les réglages actuels et renvoie le correctif
export function updateSettings(fn) {
  return withLock(async () => {
    const cur = await getSettings();
    const patch = (await fn(cur)) || {};
    if ("enabled" in patch && !("pausedUntil" in patch)) patch.pausedUntil = 0;
    const next = Object.assign(cur, patch);
    await chrome.storage.local.set({ settings: next });
    return next;
  });
}

// ---------- Import de réglages : on ne garde que des clés connues, du bon type, avec des valeurs valides ----------
export function sanitizeSettings(raw) {
  const out = {};
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
  const strList = (a, norm, max = 5000) => [...new Set((Array.isArray(a) ? a : []).map((x) => (typeof x === "string" ? norm(x) : "")).filter(Boolean))].slice(0, max);
  const https = (u) => { try { const x = new URL(String(u)); return x.protocol === "https:" ? x.href : ""; } catch { return ""; } };
  for (const [k, def] of Object.entries(DEFAULTS)) {
    if (!(k in raw)) continue;
    const v = raw[k];
    if (k === "pausedUntil") continue;
    if (k === "httpMode") { if (v === "block" || v === "upgrade") out[k] = v; continue; }
    if (k === "youngDays") { const n = Math.round(Number(v)); if (n >= 1 && n <= 365) out[k] = n; continue; }
    if (k === "remoteLists") {
      out[k] = (Array.isArray(v) ? v : []).map((l) => ({ url: https(l && l.url), count: 0, updated: 0, error: "" })).filter((l) => l.url).slice(0, 20);
      continue;
    }
    if (k === "phishFeeds") {
      const known = new Map(DEFAULTS.phishFeeds.map((f) => [f.id, f]));
      out[k] = (Array.isArray(v) ? v : []).map((f) => {
        const url = https(f && f.url);
        if (!url || typeof f.id !== "string" || !/^[\w-]{1,40}$/.test(f.id)) return null;
        const base = known.get(f.id);
        return { id: f.id, name: String(f.name || base?.name || new URL(url).hostname).slice(0, 80), url, format: f.format === "phishtank" ? "phishtank" : "text", enabled: !!f.enabled, count: 0, updated: 0, error: "" };
      }).filter(Boolean).slice(0, 10);
      continue;
    }
    if (typeof def === "boolean") { if (typeof v === "boolean") out[k] = v; continue; }
    if (Array.isArray(def)) {
      if (k === "httpAllow") out[k] = strList(v, normalizeHost, 50);
      else if (k === "keepCookieDomains" || k === "customDomains" || k === "allowDomains" || k === "siteExceptions" || k === "trustedHosts") out[k] = strList(v, normalizeDomain, MAX_DOMAINS);
    }
  }
  return out;
}

export const send = (msg) => chrome.runtime.sendMessage(msg).catch(() => null);

// ---------- Domaines ----------
const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$/;
const RESERVED = new Set(["localhost", "local", "broadcasthost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"]);

export function extractHost(input) {
  let s = String(input || "").trim().toLowerCase();
  if (!s) return "";
  s = s.replace(/^\|\|/, "").replace(/[\^$].*$/, "").replace(/^\*\./, "");
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//.test(s) ? s : "http://" + s);
    return u.hostname.replace(/\.$/, "");
  } catch { return ""; }
}

export function normalizeDomain(input) {
  const h = extractHost(input);
  return h && DOMAIN_RE.test(h) && !RESERVED.has(h) ? h : "";
}

export function normalizeHost(input) {
  const h = extractHost(input);
  if (!h) return "";
  if (h === "localhost" || /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || DOMAIN_RE.test(h)) return h;
  return "";
}

const SLD = new Set(["co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp", "or.jp",
  "com.br", "com.cn", "com.mx", "com.ar", "com.tr", "co.in", "co.za", "com.sg", "com.hk", "com.tw", "co.kr",
  "gouv.fr", "asso.fr", "gov.au", "gob.es", "gov.br", "go.jp", "ac.jp", "co.il", "com.pl", "com.ua", "co.id", "com.my", "com.ph",
  "com.vn", "com.eg", "com.sa", "com.ng", "co.ke", "com.pe", "com.co", "com.ec", "com.uy", "org.br", "net.br", "org.pl", "gov.in",
  "org.in", "net.in", "co.th", "gov.uk", "nhs.uk"]);

export function baseDomain(host) {
  if (!host || /^[\d.]+$/.test(host) || host.includes(":")) return host;
  const p = host.split(".");
  if (p.length <= 2) return host;
  const last2 = p.slice(-2).join(".");
  return SLD.has(last2) ? p.slice(-3).join(".") : last2;
}

export const domainMatches = (host, domain) => host === domain || host.endsWith("." + domain);

export function isBlocked(set, host) {
  let h = host;
  while (h.includes(".")) {
    if (set.has(h)) return true;
    h = h.slice(h.indexOf(".") + 1);
  }
  return false;
}

// Lit un fichier "hosts" (0.0.0.0 domaine), une liste de domaines ou des règles AdBlock simples (||domaine^)
export function parseList(text) {
  const out = new Set();
  const TOKEN = /^[a-z0-9._-]+$/i;
  for (let line of String(text).split(/\r?\n/)) {
    line = line.trim();
    if (!line || line[0] === "#" || line[0] === "!" || line[0] === "[") continue;
    line = line.replace(/\s+#.*$/, "");
    if (line.startsWith("||")) {
      if (/^\|\|[a-z0-9._-]+\^?(\$.*)?$/i.test(line)) {
        const d = normalizeDomain(line.slice(2).replace(/[\^$].*$/, ""));
        if (d) out.add(d);
      }
      continue;
    }
    const parts = line.split(/\s+/);
    let cands = [];
    if (parts.length === 1) cands = parts;
    else if (/^(0\.0\.0\.0|127\.0\.0\.1|::1?|::)$/.test(parts[0])) cands = parts.slice(1);
    for (const c of cands) {
      if (!TOKEN.test(c)) continue;
      const d = normalizeDomain(c);
      if (d) out.add(d);
    }
  }
  return [...out];
}

let builtinCache = null;
export async function loadBuiltin() {
  if (!builtinCache) {
    const res = await fetch(chrome.runtime.getURL("lists/builtin.txt"));
    builtinCache = parseList(await res.text());
  }
  return builtinCache;
}

// Sites très connus (liste fournie + domaines officiels des marques) : pas d'alerte d'imitation, pas de vérification d'âge
let popularCache = null;
export async function loadPopular() {
  if (!popularCache) {
    const set = new Set(BRAND_DOMAINS);
    try {
      const res = await fetch(chrome.runtime.getURL("lists/popular.txt"));
      for (const l of (await res.text()).split("\n")) { const d = l.trim(); if (d && d[0] !== "#") set.add(d); }
    } catch {}
    popularCache = set;
  }
  return popularCache;
}

export async function loadBlockedDomains(s) {
  const set = new Set();
  if (s.useBuiltinList) (await loadBuiltin()).forEach((d) => set.add(d));
  const { remoteDomains = {} } = await chrome.storage.local.get("remoteDomains");
  for (const l of s.remoteLists) (remoteDomains[l.url] || []).forEach((d) => set.add(d));
  s.customDomains.forEach((d) => set.add(d));
  s.allowDomains.forEach((d) => set.delete(d));
  return [...set].slice(0, MAX_DOMAINS);
}

export async function loadBlockedSet(s) {
  return new Set(await loadBlockedDomains(s));
}

// ---------- Cookies ----------
export async function getAllCookies() {
  try { return await chrome.cookies.getAll({ partitionKey: {} }); }
  catch { return await chrome.cookies.getAll({}); }
}

export const cookieUrl = (c) => `${c.secure ? "https" : "http"}://${c.domain.replace(/^\./, "")}${c.path}`;

export async function removeCookie(c) {
  try {
    const d = { url: cookieUrl(c), name: c.name, storeId: c.storeId };
    if (c.partitionKey) d.partitionKey = c.partitionKey;
    return !!(await chrome.cookies.remove(d));
  } catch { return false; }
}

export async function removeCookies(list) {
  let n = 0;
  for (let i = 0; i < list.length; i += 50) {
    const res = await Promise.all(list.slice(i, i + 50).map(removeCookie));
    n += res.filter(Boolean).length;
  }
  return n;
}

// ---------- Interface ----------
export function formatBytes(n) {
  if (!(n > 0)) return "taille inconnue";
  const u = ["o", "Ko", "Mo", "Go", "To"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(i ? 1 : 0).replace(".", ",") + " " + u[i];
}

export const fmtNum = (n) => Number(n || 0).toLocaleString("fr-FR");
export const dayKey = (t = Date.now()) => { const d = new Date(t); return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0"); };

// Construit des éléments DOM sans innerHTML (les noms de cookies/domaines ne sont jamais interprétés comme du HTML)
export function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (v === true) n.setAttribute(k, "");
    else n.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) n.append(kid);
  return n;
}
