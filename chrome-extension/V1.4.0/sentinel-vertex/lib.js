// Fonctions communes (service worker + pages de l'extension)
import { BRAND_DOMAINS } from "./brands.js";
import { siteOf, publicSuffix, isTld } from "./psl.js";
import { nb } from "./text.js";
export { nb, plural } from "./text.js";

export const SCHEMA = 14; // version du format des réglages (voir migrateSettings)
const HAGEZI = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/";

// kind : phish (hameçonnage), malware, scam (arnaque), suspect (probable, non confirmé) · hours : fréquence de mise à jour
export const DEFAULT_FEEDS = [
  { id: "openphish", name: "OpenPhish", url: "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt", format: "text", kind: "phish", hours: 12, enabled: true, count: 0, updated: 0, error: "" },
  { id: "hagezi-fake", name: "HaGeZi — faux sites et arnaques", url: HAGEZI + "fake-onlydomains.txt", format: "text", kind: "scam", hours: 24, enabled: true, count: 0, updated: 0, error: "" },
  { id: "hagezi-tif", name: "HaGeZi — malwares et hameçonnage", url: HAGEZI + "tif.mini-onlydomains.txt", format: "text", kind: "malware", hours: 24, enabled: true, count: 0, updated: 0, error: "" },
  { id: "redflag", name: "Red Flag Domains (.fr suspects)", url: "https://dl.red.flag.domains/red.flag.domains.txt", format: "text", kind: "suspect", hours: 24, enabled: true, count: 0, updated: 0, error: "" },
  { id: "phishtank", name: "PhishTank", url: "https://data.phishtank.com/data/online-valid.csv", format: "phishtank", kind: "phish", hours: 12, enabled: false, count: 0, updated: 0, error: "" }
];
export const FEED_KINDS = ["phish", "malware", "scam", "suspect"];
export const LIGHT_LIST = HAGEZI + "light-onlydomains.txt";

export const DEFAULTS = {
  enabled: true,
  blockHttp: true,
  httpMode: "upgrade",        // "upgrade" : passage automatique en HTTPS, avertissement si impossible · "block" : avertissement d'abord
  httpAllow: ["localhost", "127.0.0.1", "[::1]"],
  blockAds: true,
  useBuiltinList: true,
  customDomains: [],
  allowDomains: [],
  siteExceptions: [],
  remoteLists: [{ url: LIGHT_LIST, count: 0, updated: 0, error: "" }],
  guardDownloads: true,
  blockThirdPartyCookies: false,
  autoCleanCookies: false,
  keepCookieDomains: [],
  hardenPrivacy: false,
  // Hameçonnage et adresses piégées
  phishProtection: true,
  phishFeeds: DEFAULT_FEEDS,
  lookalikeAlerts: true,
  domainAgeCheck: true,
  youngDays: 14,
  contentSniff: true,
  autoBlockDisguised: true,
  trustedHosts: [],
  // 1.3
  stripTracking: true,        // retire utm_*, fbclid, gclid... des adresses ouvertes
  fingerprintProtect: false,  // brouille les empreintes canvas / audio / WebGL
  pausedUntil: 0,             // 0 = pas de pause ; sinon date de reprise (ms)
  // 1.4 : analyse du contenu des pages et du réseau
  pageGuard: true,            // fausses pages de connexion ou de paiement
  clipGuard: true,            // commandes piégées placées dans le presse-papiers (ClickFix)
  linkGuard: true,            // liens dont le texte affiche une autre adresse
  scamGuard: true,            // faux support technique, fausses vérifications « cliquez sur Autoriser »
  lanShield: true,            // sites web qui sondent le réseau local
  exfilShield: true,          // envoi de données vers des robots Telegram / webhooks Discord
  appGuard: true,             // programmes de l'ordinateur lancés par un site (search-ms:, prise en main à distance...)
  restrictRisky: false,       // sites suspects : notifications, caméra, micro... bloqués (autorisation facultative)
  welcomed: false
};

export const MAX_DOMAINS = 300000;

// ---------- Niveaux de protection : un clic règle tout ; chaque réglage reste modifiable ensuite ----------
const BASE = {
  blockHttp: true, blockAds: true, useBuiltinList: true, stripTracking: true, guardDownloads: true, phishProtection: true, lookalikeAlerts: true, domainAgeCheck: true,
  contentSniff: true, autoBlockDisguised: true, pageGuard: true, clipGuard: true, linkGuard: true, scamGuard: true, lanShield: true, exfilShield: true, appGuard: true
};
export const LEVELS = {
  balanced: { label: "Équilibré", desc: "Toutes les protections contre les attaques, sans gêner les sites.", set: { ...BASE, blockThirdPartyCookies: false, hardenPrivacy: false, fingerprintProtect: false, youngDays: 14 } },
  strong: { label: "Renforcé", desc: "En plus : cookies tiers bloqués, Chrome durci, domaines de moins de 30 jours signalés.", set: { ...BASE, blockThirdPartyCookies: true, hardenPrivacy: true, fingerprintProtect: false, youngDays: 30 } },
  max: { label: "Maximal", desc: "En plus : anti-empreinte et domaines de moins de 60 jours signalés. Quelques sites peuvent demander une exception.", set: { ...BASE, blockThirdPartyCookies: true, hardenPrivacy: true, fingerprintProtect: true, youngDays: 60 } }
};
export function detectLevel(s) {
  if (!s.enabled) return null;
  for (const id of ["max", "strong", "balanced"]) if (Object.entries(LEVELS[id].set).every(([k, v]) => (k === "youngDays" ? s[k] >= v : s[k] === v))) return id;
  return null;
}

// ---------- Réglages ----------
export async function getSettings() {
  const { settings } = await chrome.storage.local.get("settings");
  return Object.assign(structuredClone(DEFAULTS), settings || {});
}

// Écriture sérialisée entre TOUS les contextes de l'extension (service worker + pages) : deux enregistrements
// simultanés ne peuvent plus s'écraser mutuellement.
const withLock = (fn) => (typeof navigator !== "undefined" && navigator.locks ? navigator.locks.request("sv-settings", fn) : fn());

// Modification « lire puis écrire » atomique : fn reçoit les réglages actuels et renvoie le correctif
export function updateSettings(fn) {
  return withLock(async () => {
    const cur = await getSettings();
    const patch = { ...((await fn(cur)) || {}) };
    if (!Object.keys(patch).length) return cur;
    // Réactiver (ou désactiver) à la main annule toute pause en cours
    if ("enabled" in patch && !("pausedUntil" in patch)) patch.pausedUntil = 0;
    const next = Object.assign(cur, patch);
    await chrome.storage.local.set({ settings: next });
    return next;
  });
}
export const saveSettings = (patch) => updateSettings(() => patch);

// Réglages venant d'une version précédente : ajoute les nouveaux flux, remplace les adresses disparues
const DEAD_LISTS = new Map([
  ["https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/light.txt", LIGHT_LIST], // dossier supprimé par HaGeZi
  ["https://urlhaus.abuse.ch/downloads/hostfile/", null]                                     // clé d'accès obligatoire depuis 2025 ; ses domaines figurent dans le flux HaGeZi
]);
export function migrate(old) {
  if (!old || typeof old !== "object" || old.schema >= SCHEMA) return null;
  const out = { schema: SCHEMA };
  const feeds = Array.isArray(old.phishFeeds) ? old.phishFeeds.map((f) => ({ ...f })) : [];
  for (const d of DEFAULT_FEEDS) {
    const cur = feeds.find((f) => f.id === d.id);
    if (!cur) feeds.push({ ...d });
    else {
      cur.kind = d.kind; cur.hours = d.hours;
      if (cur.id === "openphish" && cur.url === "https://openphish.com/feed.txt") cur.url = d.url;
      cur.updated = 0; // nouveau format de stockage : à retélécharger
    }
  }
  for (const f of feeds) { f.kind ||= "phish"; f.hours ||= 12; }
  out.phishFeeds = feeds;
  const lists = [];
  for (const l of Array.isArray(old.remoteLists) ? old.remoteLists : []) {
    const url = DEAD_LISTS.has(l.url) ? DEAD_LISTS.get(l.url) : l.url;
    if (url && !lists.some((x) => x.url === url)) lists.push({ ...l, url, count: 0, updated: 0, error: "" });
  }
  if (!lists.length) lists.push(...structuredClone(DEFAULTS.remoteLists));
  out.remoteLists = lists;
  if (Array.isArray(old.httpAllow) && old.httpAllow.includes("localhost") && !old.httpAllow.includes("[::1]")) out.httpAllow = [...old.httpAllow, "[::1]"];
  return out;
}
export async function migrateSettings() {
  const { settings } = await chrome.storage.local.get("settings");
  if (settings && settings.schema >= SCHEMA) return false;
  await updateSettings(() => (settings ? migrate(settings) : { schema: SCHEMA }));
  await chrome.storage.local.remove(["phishData", "remoteDomains"]); // anciens formats
  return true;
}

// ---------- Import de réglages : on ne garde que des clés connues, du bon type, avec des valeurs valides ----------
export function sanitizeSettings(raw) {
  const out = {};
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
  const strList = (a, norm, max = 5000) => [...new Set((Array.isArray(a) ? a : []).slice(0, max * 2).map((x) => (typeof x === "string" ? norm(x) : "")).filter(Boolean))].slice(0, max);
  const https = (u) => { try { const x = new URL(String(u)); return x.protocol === "https:" && !x.username && !x.password ? x.href : ""; } catch { return ""; } };
  for (const [k, def] of Object.entries(DEFAULTS)) {
    if (!Object.hasOwn(raw, k)) continue;
    const v = raw[k];
    if (k === "pausedUntil" || k === "welcomed") continue;
    if (k === "httpMode") { if (v === "block" || v === "upgrade") out[k] = v; continue; }
    if (k === "youngDays") { const n = Math.round(Number(v)); if (n >= 1 && n <= 365) out[k] = n; continue; }
    if (k === "remoteLists") {
      const urls = [...new Set((Array.isArray(v) ? v : []).map((l) => https(l && l.url)).map((u) => (DEAD_LISTS.has(u) ? DEAD_LISTS.get(u) : u)).filter(Boolean))];
      out[k] = urls.slice(0, 20).map((url) => ({ url, count: 0, updated: 0, error: "" }));
      continue;
    }
    if (k === "phishFeeds") {
      const known = new Map(DEFAULT_FEEDS.map((f) => [f.id, f]));
      const seen = new Set();
      const feeds = (Array.isArray(v) ? v : []).map((f) => {
        const url = https(f && f.url);
        if (!url || typeof f.id !== "string" || !/^[\w-]{1,40}$/.test(f.id) || seen.has(f.id)) return null;
        seen.add(f.id);
        const base = known.get(f.id);
        return { id: f.id, name: String(f.name || base?.name || new URL(url).hostname).slice(0, 80), url: f.id === "openphish" && url === "https://openphish.com/feed.txt" ? base.url : url,
          format: f.format === "phishtank" ? "phishtank" : "text", kind: base?.kind || (FEED_KINDS.includes(f.kind) ? f.kind : "phish"), hours: base?.hours || 24, enabled: !!f.enabled, count: 0, updated: 0, error: "" };
      }).filter(Boolean).slice(0, 15);
      for (const d of DEFAULT_FEEDS) if (!seen.has(d.id)) feeds.push({ ...d }); // une sauvegarde plus ancienne ne retire pas les nouveaux flux
      out[k] = feeds;
      continue;
    }
    if (typeof def === "boolean") { if (typeof v === "boolean") out[k] = v; continue; }
    if (Array.isArray(def)) {
      if (k === "httpAllow") out[k] = strList(v, normalizeHost, 50);
      else if (k === "siteExceptions" || k === "trustedHosts") out[k] = strList(v, normalizeHost, 2000);
      else if (k === "keepCookieDomains" || k === "customDomains" || k === "allowDomains") out[k] = strList(v, normalizeDomain, 20000);
    }
  }
  return out;
}

export const send = (msg) => chrome.runtime.sendMessage(msg).catch(() => null);

// ---------- Domaines ----------
const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$/;
const isRegistry = (h) => publicSuffix(h, true).suffix === h; // « co.uk », « asso.fr » : une extension, pas un site
const RESERVED = new Set(["localhost", "local", "broadcasthost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"]);

export function extractHost(input) {
  let s = String(input || "").trim().toLowerCase();
  if (!s || s.length > 4096) return "";
  s = s.replace(/^\|\|/, "").replace(/[\^$].*$/, "").replace(/^\*\./, "");
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//.test(s) ? s : "http://" + s);
    return u.hostname.replace(/\.$/, "");
  } catch { return ""; }
}

// Un domaine complet, jamais une extension entière : « co.uk » ou « com » bloquerait (ou autoriserait) des milliers de sites
export function normalizeDomain(input) {
  const h = extractHost(input);
  return h && DOMAIN_RE.test(h) && !RESERVED.has(h) && !isRegistry(h) ? h : "";
}

// Domaine, adresse IP ou nom local
export function normalizeHost(input) {
  const h = extractHost(input);
  if (!h) return "";
  if (h === "localhost" || /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || /^\[[0-9a-f:.]+\]$/.test(h)) return h;
  if (/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(h)) return isTld(h) ? "" : h; // « nas », « routeur » : oui ; « fr », « com » : surtout pas
  return normalizeDomain(h);
}

export const baseDomain = (host) => siteOf(host).domain;

// Un domaine couvre ses sous-domaines ; un nom d'une seule partie ne couvre que lui-même
export const domainMatches = (host, domain) => host === domain || (domain.includes(".") && host.endsWith("." + domain));

export function isBlocked(set, host) {
  let h = host;
  while (h.includes(".")) {
    if (set.has(h)) return true;
    h = h.slice(h.indexOf(".") + 1);
  }
  return false;
}

// Lit un fichier "hosts" (0.0.0.0 domaine), une liste de domaines ou des règles AdBlock simples (||domaine^)
export function parseList(text, max = MAX_DOMAINS) {
  const out = new Set();
  const TOKEN = /^[a-z0-9._-]+$/i;
  const take = (c) => {
    if (!TOKEN.test(c)) return;
    c = c.toLowerCase().replace(/\.$/, "");
    if (!DOMAIN_RE.test(c) || RESERVED.has(c) || (c.length < 24 && isRegistry(c))) return;
    out.add(c);
  };
  for (let line of String(text).split(/\r?\n/)) {
    if (out.size >= max) break;
    line = line.trim();
    if (!line || line[0] === "#" || line[0] === "!" || line[0] === "[") continue;
    line = line.replace(/\s+#.*$/, "");
    if (line.startsWith("||")) {
      if (/^\|\|[a-z0-9._-]+\^?(\$.*)?$/i.test(line)) take(line.slice(2).replace(/[\^$].*$/, ""));
      continue;
    }
    if (line.startsWith("*.")) line = line.slice(2);
    const parts = line.split(/\s+/);
    if (parts.length === 1) take(parts[0]);
    else if (/^(0\.0\.0\.0|127\.0\.0\.1|::1?|::)$/.test(parts[0])) parts.slice(1).forEach(take);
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

// Sites connus. has(d) : très connu -> aucune vérification d'imitation ni d'âge ; common(d) : fréquenté en France -> pas de vérification d'âge
let popularCache = null;
export function makePopular(text) {
  const [a, b = ""] = String(text).replace(/\r/g, "").split("\n##\n");
  const toSet = (t) => new Set(t.split("\n").filter((l) => l && l[0] !== "#"));
  const top = toSet(a);
  let more = null; // construit seulement si nécessaire
  return { has: (d) => top.has(d) || BRAND_DOMAINS.has(d), common: (d) => (more ||= toSet(b)).has(d) };
}
export async function loadPopular() {
  if (!popularCache) {
    try { popularCache = makePopular(await (await fetch(chrome.runtime.getURL("lists/popular.txt"))).text()); }
    catch { popularCache = makePopular(""); }
  }
  return popularCache;
}

// Chaque liste distante est stockée sous sa propre clé, en texte : lecture et écriture rapides même avec 100 000 domaines
export const listKey = (url) => "list:" + url;

export async function loadBlockedDomains(s) {
  const set = new Set();
  if (s.useBuiltinList) (await loadBuiltin()).forEach((d) => set.add(d));
  const keys = s.remoteLists.map((l) => listKey(l.url));
  const data = keys.length ? await chrome.storage.local.get(keys) : {};
  for (const k of keys) {
    // Une liste piratée ou mal formée ne doit pas pouvoir couper l'accès à votre banque ou à votre messagerie
    if (typeof data[k] === "string") for (const d of data[k].split("\n")) if (d && !isOfficialSite(d)) set.add(d);
    if (set.size >= MAX_DOMAINS) break;
  }
  s.customDomains.forEach((d) => set.add(d));
  s.allowDomains.forEach((d) => set.delete(d));
  return [...set].slice(0, MAX_DOMAINS);
}
// Domaines officiels de marques qui servent uniquement à la publicité ou au suivi : restent blocables
const isOfficialSite = (d) => { const x = d.startsWith("www.") ? d.slice(4) : d; return BRAND_DOMAINS.has(x) && !AD_BRANDS.has(x); };
const AD_BRANDS = new Set(["google-analytics.com", "googleadservices.com", "googlesyndication.com", "googletagmanager.com", "adobe-campaign.com", "cdiscountadvertising.com"]);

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

export const fmtNum = (n) => (Number.isFinite(Number(n)) ? Number(n) : 0).toLocaleString("fr-FR");
export const dayKey = (t = Date.now()) => { const d = new Date(t); return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0"); };

// Construit des éléments DOM sans innerHTML (les noms de cookies/domaines ne sont jamais interprétés comme du HTML)
export function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag), raw = tag === "pre" || tag === "code";
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = raw ? v : nb(v);
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (v === true) n.setAttribute(k, "");
    else n.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) n.append(typeof kid === "string" && !raw ? nb(kid) : kid);
  return n;
}
