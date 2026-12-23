// Listes distantes : blocage (pubs, traqueurs) et menaces (hameçonnage, malwares, arnaques). Téléchargées, vérifiées et consultées en local.
import { getSettings, updateSettings, parseList, listKey, loadPopular, MAX_DOMAINS } from "./lib.js";
import { parseFeed, compileEntries, packFeed, matchPacked } from "./feeds.js";
import { makeLock } from "./state.js";

const MAX_BYTES = 40 << 20, TIMEOUT = 60000, HOUR = 3600e3;
const LIST_HOURS = 24;
const HAGEZI = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/", HAGEZI_CDN = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/";
const mirrorOf = (u) => (u.startsWith(HAGEZI) ? HAGEZI_CDN + u.slice(HAGEZI.length) : u.startsWith(HAGEZI_CDN) ? HAGEZI + u.slice(HAGEZI_CDN.length) : null);

async function fetchOnce(url) {
  if (!/^https:\/\//i.test(url)) throw new Error("adresse HTTPS requise");
  const ac = new AbortController(), t = setTimeout(() => ac.abort(), TIMEOUT);
  try {
    const r = await fetch(url, { signal: ac.signal, cache: "no-cache", credentials: "omit", referrerPolicy: "no-referrer" });
    if (!r.ok) throw new Error("HTTP " + r.status + (r.status === 403 || r.status === 429 ? " (limite de téléchargements atteinte ?)" : r.status === 404 ? " (liste introuvable)" : ""));
    if (!r.url.startsWith("https://")) throw new Error("redirection vers une adresse non chiffrée refusée");
    if (Number(r.headers.get("content-length")) > MAX_BYTES) throw new Error("fichier trop volumineux");
    const reader = r.body.getReader(), dec = new TextDecoder();
    let out = "", n = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      n += value.length;
      if (n > MAX_BYTES) { ac.abort(); throw new Error("fichier trop volumineux"); }
      out += dec.decode(value, { stream: true });
    }
    return out + dec.decode();
  } catch (e) {
    if (e.name === "AbortError") throw new Error("délai dépassé");
    if (e.name === "TypeError") throw new Error("serveur injoignable");
    throw e;
  } finally { clearTimeout(t); }
}
async function fetchText(url) {
  try { return await fetchOnce(url); }
  catch (e) { const m = mirrorOf(url); if (!m) throw e; try { return await fetchOnce(m); } catch { throw e; } }
}

// ---------- Listes de blocage ----------
const lock = makeLock();
export function refreshLists({ url = null, force = false } = {}) {
  return lock(async () => {
    const s = await getSettings(), done = new Map();
    for (const l of s.remoteLists) {
      if (url ? l.url !== url : !force && Date.now() - l.updated < LIST_HOURS * HOUR) continue;
      const r = { count: l.count, updated: l.updated, error: "" };
      try {
        const doms = parseList(await fetchText(l.url), MAX_DOMAINS);
        if (!doms.length) throw new Error("aucun domaine valide trouvé");
        await chrome.storage.local.set({ [listKey(l.url)]: doms.join("\n") });
        r.count = doms.length; r.updated = Date.now();
      } catch (e) { r.error = String(e.message || e); } // l'ancienne version de la liste reste utilisée
      done.set(l.url, r);
    }
    if (!done.size) return s.remoteLists;
    // On relit les réglages : une liste ajoutée ou retirée pendant le téléchargement n'est pas perdue
    const fresh = await updateSettings((cur) => ({ remoteLists: cur.remoteLists.map((x) => (done.has(x.url) ? { ...x, ...done.get(x.url) } : x)) }));
    await prune(fresh);
    return fresh.remoteLists;
  });
}

// ---------- Flux de menaces ----------
const feedKey = (id) => "feed:" + id;
const cache = new Map();
export async function loadFeed(id) {
  if (!cache.has(id)) {
    const k = feedKey(id), d = (await chrome.storage.local.get(k))[k];
    cache.set(id, d && typeof d.roots === "string" && typeof d.paths === "string" ? d : null);
  }
  return cache.get(id);
}
chrome.storage.onChanged.addListener((ch, area) => { if (area === "local") for (const k of Object.keys(ch)) if (k.startsWith("feed:")) cache.delete(k.slice(5)); });

export function refreshFeeds({ id = null, force = false } = {}) {
  return lock(async () => {
    const s = await getSettings(), popular = await loadPopular(), done = new Map();
    for (const f of s.phishFeeds) {
      if (id ? f.id !== id : !f.enabled) continue;
      if (!force && !id && Date.now() - f.updated < (f.hours || 12) * HOUR - 6e5) continue;
      const r = { count: f.count, updated: f.updated, error: "" };
      try {
        const entries = parseFeed(await fetchText(f.url), f.format);
        if (!entries.length) throw new Error("aucune adresse valide trouvée");
        if (f.format === "phishtank") entries.sort((a, b) => b.t - a.t); // les plus récentes d'abord
        const data = packFeed(compileEntries(entries, (d) => popular.has(d)));
        await chrome.storage.local.set({ [feedKey(f.id)]: data });
        cache.delete(f.id);
        r.count = data.nr + data.np; r.updated = Date.now();
      } catch (e) { r.error = String(e.message || e); }
      done.set(f.id, r);
    }
    if (!done.size) return s.phishFeeds;
    const fresh = await updateSettings((cur) => ({ phishFeeds: cur.phishFeeds.map((x) => (done.has(x.id) ? { ...x, ...done.get(x.id) } : x)) }));
    await prune(fresh);
    return fresh.phishFeeds;
  });
}

// Supprime du disque les listes qui ne sont plus dans les réglages
async function prune(s) {
  const keep = new Set([...s.remoteLists.map((l) => listKey(l.url)), ...s.phishFeeds.map((f) => feedKey(f.id))]);
  const keys = await (chrome.storage.local.getKeys ? chrome.storage.local.getKeys() : chrome.storage.local.get(null).then((o) => Object.keys(o)));
  const dead = keys.filter((k) => /^(?:list|feed):/.test(k) && !keep.has(k));
  if (dead.length) await chrome.storage.local.remove(dead);
}

// Mise à jour de tout ce qui est périmé. En cas d'échec (pas de réseau au démarrage...), nouvel essai rapproché : 5 min, 15 min, 1 h, 3 h
export async function refreshStale(force = false) {
  const lists = await refreshLists({ force }), feeds = await refreshFeeds({ force });
  const s = await getSettings();
  const failed = lists.some((l) => l.error) || (s.phishProtection && feeds.some((f) => f.enabled && f.error));
  const { retryN = 0 } = await chrome.storage.session.get("retryN");
  if (failed && retryN < 6) {
    await chrome.storage.session.set({ retryN: retryN + 1 });
    await chrome.alarms.create("retry-lists", { delayInMinutes: [5, 15, 60, 180, 360, 720][retryN] });
  } else if (!failed) { await chrome.storage.session.set({ retryN: 0 }); await chrome.alarms.clear("retry-lists"); }
  return !failed;
}

// -> { name, kind, key } si l'adresse figure dans un flux actif, sinon null. Les listes les plus sûres sont consultées en premier.
const ORDER = { phish: 0, malware: 2, scam: 1, suspect: 3 };
export async function matchThreat(url, s) {
  s ||= await getSettings();
  if (!s.phishProtection) return null;
  for (const f of s.phishFeeds.filter((x) => x.enabled).sort((a, b) => (ORDER[a.kind] ?? 0) - (ORDER[b.kind] ?? 0))) {
    const m = matchPacked(await loadFeed(f.id), url);
    if (m) return { name: f.name, kind: f.kind || "phish", key: m.key };
  }
  return null;
}
export const THREAT_TEXT = {
  phish: ["Site de hameçonnage signalé", "Les mots de passe et numéros de carte saisis ici seraient volés."],
  malware: ["Site dangereux signalé", "Il est connu pour diffuser des logiciels malveillants, du hameçonnage ou des arnaques."],
  scam: ["Site d’arnaque signalé", "Faux magasin, abonnement piégé ou fausse offre : ne payez rien et ne donnez aucune information."],
  suspect: ["Domaine .fr jugé suspect", "Repéré dès son enregistrement parce que son nom ressemble à ceux des campagnes d’escroquerie. Ce n’est pas une certitude."]
};
