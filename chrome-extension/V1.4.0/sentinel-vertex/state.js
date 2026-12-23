// État partagé du service worker : statistiques, suivi par onglet, verrous. Rechargé à chaque réveil.
import { getSettings, dayKey, baseDomain } from "./lib.js";

export const EXT = "chrome-extension://" + chrome.runtime.id;
// Identifiant fixe exprès : l'adresse « dynamique » donnée par getURL change à chaque session, alors que les règles réseau sont conservées
export const BLOCK_PAGE = EXT + "/blocked.html";
export const isBlockPage = (u) => { try { const x = new URL(u); return x.protocol === "chrome-extension:" && x.pathname === "/blocked.html"; } catch { return false; } };

export const makeLock = () => { let p = Promise.resolve(); return (fn) => { const r = p.then(() => fn()); p = r.catch(() => {}); return r; }; };
export const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase().replace(/\.$/, ""); } catch { return ""; } };
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const once = (ms, promise, fallback) => Promise.race([promise, sleep(ms).then(() => fallback)]);

export function notify(title, message, id) {
  try { chrome.notifications.create(id || "", { type: "basic", iconUrl: chrome.runtime.getURL("icons/icon128.png"), title, message: String(message).slice(0, 300) }, () => void chrome.runtime.lastError); } catch {}
}

// Lu de façon synchrone par les écouteurs qui doivent répondre tout de suite (vrai par défaut : on bloque d'abord)
export const flags = { enabled: true, paused: false, guard: true };

// ---------- Statistiques ----------
const FIELD = {
  ads: "adsBlocked", http: "httpBlocked", phish: "phishBlocked", lookalike: "lookalikeWarned", young: "youngWarned", disguised: "disguisedBlocked", dlAllowed: "dlAllowed", dlDenied: "dlDenied", clean: "linksCleaned",
  clickfix: "clickfixBlocked", fakelogin: "pagesWarned", scam: "scamWarned", link: "linksWarned", lan: "lanBlocked", exfil: "exfilBlocked", app: "appsBlocked", swap: "swapsBlocked"
};
const PRIVACY_KINDS = new Set(["ads", "http", "lan"]);
export const blankStats = () => ({ ...Object.fromEntries(Object.values(FIELD).map((k) => [k, 0])), cookiesDeleted: 0, byDomain: {}, daily: {}, recent: [], since: Date.now() });
export let stats = blankStats();

let tStats = 0;
export const saveStatsSoon = () => { if (!tStats) tStats = setTimeout(() => { tStats = 0; chrome.storage.local.set({ stats }).catch(() => {}); }, 1500); };
export async function resetStats() { stats = blankStats(); await chrome.storage.local.set({ stats }); }

// Onglets de navigation privée : on compte, mais aucun nom de site n'est écrit sur le disque
const privTabs = new Set();
// Requête sans onglet (service worker d'un site) : impossible de savoir d'où elle vient. Si une fenêtre privée est ouverte, on se tait.
export const isPrivateTab = (tabId) => (tabId == null ? false : tabId < 0 ? privTabs.size > 0 : privTabs.has(tabId));

let lastRecent = "";
export function record(kind, host, tabId) {
  const f = FIELD[kind];
  if (!f) return;
  stats[f]++;
  if (isPrivateTab(tabId)) host = "";
  if (kind === "ads" && host) {
    const isNew = !Object.hasOwn(stats.byDomain, host);
    stats.byDomain[host] = (isNew ? 0 : stats.byDomain[host]) + 1;
    if (isNew && Object.keys(stats.byDomain).length > 1500) {
      const keep = Object.entries(stats.byDomain).sort((a, b) => b[1] - a[1]).slice(0, 1000);
      stats.byDomain = Object.fromEntries(keep);
    }
  }
  // Compteurs par jour (30 jours conservés) pour le graphique d'activité
  if (kind !== "dlAllowed") {
    const k = dayKey();
    if (!stats.daily[k]) {
      stats.daily[k] = { ads: 0, sec: 0, clean: 0 };
      for (const old of Object.keys(stats.daily).sort().slice(0, -30)) delete stats.daily[old];
    }
    const d = stats.daily[k];
    if (PRIVACY_KINDS.has(kind)) d.ads++; else if (kind === "clean") d.clean++; else d.sec++;
  }
  // Journal : les rafales identiques (20 pubs du même site) ne chassent pas les événements importants
  const sig = kind + host;
  if (sig === lastRecent && stats.recent[0] && (kind === "ads" || kind === "lan" || kind === "http")) { stats.recent[0].t = Date.now(); stats.recent[0].n = (stats.recent[0].n || 1) + 1; }
  else { stats.recent.unshift({ t: Date.now(), kind, host: host || "" }); if (stats.recent.length > 100) stats.recent.length = 100; }
  lastRecent = sig;
  saveStatsSoon();
}

// ---------- Suivi par onglet (mémoire de session, une clé par onglet) ----------
export const tabs = new Map(); // tabId -> { host, url, third, total, blocked, t, hdr, warn }
const dirty = new Set();
let tTabs = 0;
export function saveTabSoon(id) {
  dirty.add(id);
  if (!tTabs) tTabs = setTimeout(() => {
    tTabs = 0;
    const put = {}, del = [];
    for (const i of dirty) { const t = tabs.get(i); if (t) put["tab:" + i] = t; else del.push("tab:" + i); }
    dirty.clear();
    if (Object.keys(put).length) chrome.storage.session.set(put).catch(() => {});
    if (del.length) chrome.storage.session.remove(del).catch(() => {});
  }, 1000);
}
// Nouvelle adresse demandée. La page affichée est gardée de côté : un lien de téléchargement ou une page annulée la laisse à l'écran.
const previous = new Map();
export function newTab(id, host, url) {
  const cur = tabs.get(id);
  if (cur && !previous.has(id)) previous.set(id, cur);
  tabs.set(id, { host, url, third: {}, total: 0, blocked: 0, t: Date.now() });
  saveTabSoon(id);
}
export const commitTab = (id) => previous.delete(id);
export const shownTab = (id) => previous.get(id) || tabs.get(id);
export function undoTab(id, url) {
  const p = previous.get(id);
  if (!p || tabs.get(id)?.url !== url) return; // une autre navigation a pris le relais
  previous.delete(id);
  tabs.set(id, p);
  saveTabSoon(id); badge(id);
}
export function dropTab(id) { tabs.delete(id); previous.delete(id); privTabs.delete(id); saveTabSoon(id); }

export function thirdParty(t, host) {
  const b = baseDomain(host);
  if (!b || b === baseDomain(t.host)) return null;
  if (Object.hasOwn(t.third, b)) return t.third[b];
  return Object.keys(t.third).length < 300 ? (t.third[b] = { n: 0, blocked: 0 }) : null;
}

const badgeTimers = new Map();
export function badge(tabId) {
  if (badgeTimers.has(tabId)) return;
  badgeTimers.set(tabId, setTimeout(() => {
    badgeTimers.delete(tabId);
    const n = tabs.get(tabId)?.blocked || 0;
    const text = !flags.enabled ? (flags.paused ? "II" : "OFF") : n ? (n > 999 ? "999+" : String(n)) : "";
    chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  }, 250));
}

// ---------- Chargement ----------
export const ready = (async () => {
  const [l, sess, st, open] = await Promise.all([
    chrome.storage.local.get("stats"),
    chrome.storage.session.get(null).catch(() => ({})),
    getSettings(),
    chrome.tabs.query({}).catch(() => [])
  ]);
  const base = blankStats();
  for (const [k, v] of Object.entries(l.stats || {})) if (k in base && typeof v === typeof base[k] && v !== null) base[k] = v;
  if (!Array.isArray(base.recent)) base.recent = [];
  stats = base;
  for (const [k, v] of Object.entries(sess)) if (k.startsWith("tab:") && !tabs.has(Number(k.slice(4)))) tabs.set(Number(k.slice(4)), v);
  const alive = new Set(open.map((t) => t.id));
  for (const t of open) if (t.incognito) privTabs.add(t.id);
  for (const id of tabs.keys()) if (alive.size && !alive.has(id)) dropTab(id);
  flags.enabled = st.enabled;
  flags.paused = !!st.pausedUntil;
  flags.guard = st.enabled && st.guardDownloads;
})().catch((e) => console.warn("état:", e));

chrome.tabs.onCreated.addListener((t) => { if (t.incognito && t.id != null) privTabs.add(t.id); });
chrome.tabs.onRemoved.addListener((id) => { ready.then(() => dropTab(id)); });
