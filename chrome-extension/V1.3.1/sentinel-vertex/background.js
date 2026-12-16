import {
  getSettings, saveSettings, updateSettings, parseList, normalizeDomain, baseDomain, domainMatches,
  getAllCookies, removeCookies, loadBlockedDomains, loadPopular, MAX_DOMAINS, dayKey
} from "./lib.js";
import { analyzeUrl, registrable, isAlerting } from "./analysis.js";
import { parseFeed, compileEntries, buildIndex, matchIndex, dnrFilterFor } from "./feeds.js";
import { judgeFile, dataUrlBytes } from "./files.js";

const BLOCK_PAGE = chrome.runtime.getURL("blocked.html");
const CHUNK = 500;
const ID = { HTTP_PAGE: 1, HTTP_SUB: 2, HTTP_WS: 3, UPGRADE: 4, STRIP: 5, HTTP_ALLOW: 10, AD_ALLOW: 60, SITE_ALLOW: 80, TRUST_ALLOW: 90, AD_BLOCK: 100, PHISH: 1000 };
// Paramètres de suivi retirés des adresses ouvertes (liste volontairement prudente : aucun n'est utile au fonctionnement d'un site)
const TRACK_PARAMS = ["utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id", "utm_name", "utm_brand", "utm_social", "utm_social-type",
  "utm_creative_format", "utm_marketing_tactic", "fbclid", "gclid", "gclsrc", "dclid", "gbraid", "wbraid", "msclkid", "twclid", "ttclid", "li_fat_id",
  "igshid", "mc_cid", "mc_eid", "_hsenc", "_hsmi", "__hssc", "__hstc", "__hsfp", "hsCtaTracking", "yclid", "ysclid", "vero_id", "mkt_tok", "oly_enc_id",
  "oly_anon_id", "rb_clickid", "s_cid", "_ga", "_gl", "fb_action_ids", "fb_action_types", "fb_source", "ocid", "epik", "ref_src", "ref_url"];
const ALL_TYPES = ["main_frame", "sub_frame", "stylesheet", "script", "image", "font", "object", "xmlhttprequest", "ping", "csp_report", "media", "websocket", "other"];
const BLOCK_ERR = "net::ERR_BLOCKED_BY_CLIENT";
const WEB = { urls: ["http://*/*", "https://*/*"] };

const makeLock = () => { let p = Promise.resolve(); return (fn) => { const r = p.then(() => fn()); p = r.catch(() => {}); return r; }; };
const hostOf = (u) => { try { return new URL(u).hostname; } catch { return ""; } };
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// ================= État en mémoire (rechargé au réveil du service worker) =================
const blankStats = () => ({ adsBlocked: 0, httpBlocked: 0, dlAllowed: 0, dlDenied: 0, cookiesDeleted: 0, phishBlocked: 0, lookalikeWarned: 0, youngWarned: 0, disguisedBlocked: 0, linksCleaned: 0, byDomain: {}, daily: {}, recent: [], since: Date.now() });
let stats = blankStats();
let tabData = {};
let enabledCache = true;
let pausedFlag = false;
let guardOn = true; // lu de façon synchrone par onDeterminingFilename (vrai par défaut : on bloque d'abord)
let lastRulesSig = "";
let lastPrivSig = "";
let phishIdx = null; // index local des flux de hameçonnage (reconstruit à la demande)

const ready = (async () => {
  const [l, s, st] = await Promise.all([
    chrome.storage.local.get("stats"),
    chrome.storage.session.get("tabData"),
    getSettings()
  ]);
  stats = Object.assign(blankStats(), l.stats || {});
  tabData = s.tabData || {};
  enabledCache = st.enabled;
  pausedFlag = !!st.pausedUntil;
  guardOn = st.enabled && st.guardDownloads;
})();

let tStats = 0, tTabs = 0;
const saveStatsSoon = () => { if (!tStats) tStats = setTimeout(() => { tStats = 0; chrome.storage.local.set({ stats }); }, 1500); };
const saveTabsSoon = () => { if (!tTabs) tTabs = setTimeout(() => { tTabs = 0; chrome.storage.session.set({ tabData }); }, 1000); };

function record(kind, host) {
  if (kind === "ads") {
    stats.adsBlocked++;
    if (host) {
      const isNew = !(host in stats.byDomain);
      stats.byDomain[host] = (stats.byDomain[host] || 0) + 1;
      if (isNew && Object.keys(stats.byDomain).length > 1500) {
        for (const k of Object.keys(stats.byDomain)) if (stats.byDomain[k] < 2) delete stats.byDomain[k];
        const keys = Object.keys(stats.byDomain);
        if (keys.length > 1500) keys.slice(0, 500).forEach((k) => delete stats.byDomain[k]);
      }
    }
  } else if (kind === "http") stats.httpBlocked++;
  else if (kind === "phish") stats.phishBlocked++;
  else if (kind === "lookalike") stats.lookalikeWarned++;
  else if (kind === "young") stats.youngWarned++;
  else if (kind === "disguised") stats.disguisedBlocked++;
  else if (kind === "dlAllowed") stats.dlAllowed++;
  else if (kind === "dlDenied") stats.dlDenied++;
  else if (kind === "clean") stats.linksCleaned++;
  // Compteurs par jour (30 jours conservés) pour le graphique d'activité
  if (kind !== "dlAllowed") {
    const k = dayKey();
    const d = stats.daily[k] || (stats.daily[k] = { ads: 0, sec: 0, clean: 0 });
    if (kind === "ads" || kind === "http") d.ads++;
    else if (kind === "clean") d.clean++;
    else d.sec++;
    const keys = Object.keys(stats.daily).sort();
    if (keys.length > 30) keys.slice(0, keys.length - 30).forEach((x) => delete stats.daily[x]);
  }
  stats.recent.unshift({ t: Date.now(), kind, host: host || "" });
  if (stats.recent.length > 100) stats.recent.length = 100;
  saveStatsSoon();
}

// ================= Règles réseau (declarativeNetRequest) =================
const rulesLock = makeLock();
const rulesSig = (s) => JSON.stringify([s.enabled, s.blockHttp, s.httpAllow, s.blockAds, s.useBuiltinList,
  s.customDomains, s.allowDomains, s.siteExceptions, s.remoteLists.map((l) => l.url),
  s.phishProtection, s.phishFeeds.map((f) => [f.id, f.enabled, f.updated]), s.trustedHosts, s.httpMode, s.stripTracking]);
const fpSig = (s) => JSON.stringify([s.enabled, s.fingerprintProtect, s.siteExceptions]);
const privSig = (s) => JSON.stringify([s.enabled, s.blockThirdPartyCookies, s.hardenPrivacy]);

async function buildRules(s, withAds, withPhish = true, withStrip = true) {
  const rules = [];
  let domains = 0, phish = 0;
  if (!s.enabled) return { rules, domains };

  if (s.blockHttp) {
    if (s.httpMode === "upgrade") {
      // Mode « passage automatique » : http:// et ws:// deviennent https:// et wss://
      rules.push({ id: ID.UPGRADE, priority: 1, action: { type: "upgradeScheme" }, condition: { regexFilter: "^(?:http|ws)://", resourceTypes: ALL_TYPES } });
    } else {
      rules.push({
        id: ID.HTTP_PAGE, priority: 1,
        action: { type: "redirect", redirect: { regexSubstitution: BLOCK_PAGE + "?reason=http&url=\\1" } },
        condition: { regexFilter: "^(http://.*)", resourceTypes: ["main_frame"] }
      });
      rules.push({
        id: ID.HTTP_SUB, priority: 1, action: { type: "block" },
        condition: { urlFilter: "|http://", excludedResourceTypes: ["main_frame"] }
      });
      // Les WebSockets en clair (ws://) étaient oubliés : ils contournaient le mode HTTPS strict
      rules.push({ id: ID.HTTP_WS, priority: 1, action: { type: "block" }, condition: { urlFilter: "|ws://", resourceTypes: ["websocket"] } });
    }
    s.httpAllow.slice(0, 50).forEach((h, i) => rules.push({
      id: ID.HTTP_ALLOW + i, priority: 10, action: { type: "allow" },
      condition: { regexFilter: "^(?:http|ws)://(?:[^/@]*@)?" + escapeRe(h) + "(?::[0-9]+)?(?:[/?#]|$)", resourceTypes: ALL_TYPES }
    }));
  }

  if (s.stripTracking && withStrip) {
    // Une expression régulière DNR est limitée à 2 Ko une fois compilée : on la découpe en petits lots (ids 5 à 9).
    // Chaque règle retire TOUTE la liste dès qu'un de ses paramètres est présent.
    const per = Math.ceil(TRACK_PARAMS.length / 5);
    for (let k = 0; k < 5; k++) {
      const names = TRACK_PARAMS.slice(k * per, (k + 1) * per).map(escapeRe).join("|");
      if (!names) continue;
      const cond = { regexFilter: "[?&](?:" + names + ")=", isUrlFilterCaseSensitive: true, resourceTypes: ["main_frame"] };
      if (s.siteExceptions.length) cond.excludedRequestDomains = s.siteExceptions.slice(0, 200);
      rules.push({ id: ID.STRIP + k, priority: 4, action: { type: "redirect", redirect: { transform: { queryTransform: { removeParams: TRACK_PARAMS } } } }, condition: cond });
    }
  }

  if (s.blockAds && withAds) {
    const list = await loadBlockedDomains(s);
    domains = list.length;
    for (let i = 0, k = 0; i < list.length; i += CHUNK, k++) {
      const chunk = list.slice(i, i + CHUNK);
      rules.push({
        id: ID.AD_BLOCK + 2 * k, priority: 2,
        action: { type: "redirect", redirect: { regexSubstitution: BLOCK_PAGE + "?reason=ads&url=\\1" } },
        condition: { requestDomains: chunk, regexFilter: "^(https?://.*)", resourceTypes: ["main_frame"] }
      });
      rules.push({
        id: ID.AD_BLOCK + 2 * k + 1, priority: 2, action: { type: "block" },
        condition: { requestDomains: chunk, excludedResourceTypes: ["main_frame"] }
      });
    }
    for (let i = 0, k = 0; i < s.allowDomains.length && k < 20; i += CHUNK, k++) {
      rules.push({
        id: ID.AD_ALLOW + k, priority: 10, action: { type: "allow" },
        condition: { requestDomains: s.allowDomains.slice(i, i + CHUNK), urlFilter: "|https://", resourceTypes: ALL_TYPES }
      });
    }
    if (s.siteExceptions.length) {
      rules.push({
        id: ID.SITE_ALLOW, priority: 10, action: { type: "allow" },
        condition: { initiatorDomains: s.siteExceptions.slice(0, 200), urlFilter: "|https://", resourceTypes: ALL_TYPES.filter((t) => t !== "main_frame") }
      });
    }
  }
  if (withPhish && s.phishProtection) {
    const unsafeMax = chrome.declarativeNetRequest.MAX_NUMBER_OF_UNSAFE_DYNAMIC_RULES || 5000;
    const used = rules.filter((r) => r.action.type === "redirect").length;
    const cap = Math.max(0, Math.min(3500, unsafeMax - used - 100));
    const filters = cap ? await phishRuleFilters(s, cap) : [];
    filters.forEach((f, i) => rules.push({
      id: ID.PHISH + i, priority: 3,
      action: { type: "redirect", redirect: { extensionPath: "/blocked.html?reason=phishing" } },
      condition: { urlFilter: f, resourceTypes: ["main_frame"] }
    }));
    phish = filters.length;
  }
  if (s.trustedHosts.length) {
    rules.push({
      id: ID.TRUST_ALLOW, priority: 20, action: { type: "allow" },
      condition: { requestDomains: s.trustedHosts.slice(0, 500), resourceTypes: ["main_frame"] }
    });
  }
  return { rules, domains, phish };
}

async function installRules(rules) {
  const old = await chrome.declarativeNetRequest.getDynamicRules();
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: old.map((r) => r.id), addRules: rules });
}

function applyRules() {
  return rulesLock(async () => {
    const s = await getSettings();
    lastRulesSig = rulesSig(s);
    enabledCache = s.enabled;
    pausedFlag = !!s.pausedUntil;
    const status = { ok: true, domains: 0, rules: 0, phish: 0, error: "", at: Date.now() };
    // Mode dégradé si Chrome refuse un jeu de règles : on retire d'abord les pubs, puis l'hameçonnage, jamais le blocage HTTP
    const attempts = [[true, true, true, "Règles refusées par Chrome (pubs + hameçonnage)"], [false, true, true, "Règles anti-hameçonnage refusées par Chrome"], [false, false, true, "Règles de base refusées par Chrome"], [false, false, false, "Règles HTTPS refusées par Chrome"]];
    const errors = [];
    for (const [ads, phish, strip, failLabel] of attempts) {
      try {
        const b = await buildRules(s, ads, phish, strip);
        await installRules(b.rules);
        status.domains = b.domains;
        status.rules = b.rules.length;
        status.phish = b.phish || 0;
        break;
      } catch (e) { errors.push(failLabel + " : " + (e.message || e)); }
    }
    status.error = errors.join(" | ");
    status.ok = !status.error;
    await chrome.storage.local.set({ rulesStatus: status });
    return status;
  });
}

// ================= Listes distantes (type Pi-hole) =================
async function refreshRemote(onlyUrl) {
  const s = await getSettings();
  const { remoteDomains = {} } = await chrome.storage.local.get("remoteDomains");
  const lists = s.remoteLists.map((l) => ({ ...l }));
  const done = new Map();
  for (const l of lists) {
    if (onlyUrl && l.url !== onlyUrl) continue;
    try {
      const res = await fetch(l.url, { cache: "no-store" });
      if (!res.ok) throw new Error("HTTP " + res.status);
      const doms = parseList(await res.text());
      if (!doms.length) throw new Error("aucun domaine valide trouvé");
      remoteDomains[l.url] = doms.slice(0, MAX_DOMAINS);
      l.count = remoteDomains[l.url].length;
      l.updated = Date.now();
      l.error = "";
    } catch (e) { l.error = String(e.message || e); }
    done.set(l.url, l);
  }
  // On relit les réglages : une liste ajoutée ou retirée pendant le téléchargement n'est pas perdue
  const fresh = await updateSettings((cur) => ({ remoteLists: cur.remoteLists.map((x) => done.get(x.url) || x) }));
  for (const u of Object.keys(remoteDomains)) if (!fresh.remoteLists.some((l) => l.url === u)) delete remoteDomains[u];
  await chrome.storage.local.set({ remoteDomains });
  await applyRules();
  return fresh.remoteLists;
}

// ================= Confidentialité du navigateur =================
async function setPriv(setting, value) {
  try {
    if (!setting || !setting.set) return;
    if (value === null) await setting.clear({});
    else await setting.set({ value });
  } catch (e) { console.warn("privacy:", e); }
}

async function applyPrivacy(s) {
  const p = chrome.privacy;
  const on = s.enabled;
  const h = on && s.hardenPrivacy;
  await setPriv(p.websites.thirdPartyCookiesAllowed, on && s.blockThirdPartyCookies ? false : null);
  await setPriv(p.network.webRTCIPHandlingPolicy, h ? "disable_non_proxied_udp" : null);
  await setPriv(p.websites.hyperlinkAuditingEnabled, h ? false : null);
  await setPriv(p.websites.doNotTrackEnabled, h ? true : null);
  await setPriv(p.websites.topicsEnabled, h ? false : null);
  await setPriv(p.websites.fledgeEnabled, h ? false : null);
  await setPriv(p.websites.adMeasurementEnabled, h ? false : null);
}

async function autoCleanCookies() {
  const s = await getSettings();
  if (!s.enabled || !s.autoCleanCookies) return;
  const todo = (await getAllCookies()).filter((c) => {
    const d = c.domain.replace(/^\./, "");
    return !s.keepCookieDomains.some((k) => domainMatches(d, k));
  });
  const n = await removeCookies(todo);
  await ready;
  stats.cookiesDeleted += n;
  saveStatsSoon();
}

// ================= Pause temporaire =================
async function checkPause() {
  const s = await getSettings();
  if (s.pausedUntil) {
    if (s.pausedUntil <= Date.now()) await saveSettings({ enabled: true, pausedUntil: 0 }); // reprise
    else await chrome.alarms.create("resume", { when: s.pausedUntil + 500 });
  }
}
async function pauseFor(minutes) {
  const until = Date.now() + minutes * 60000;
  await saveSettings({ enabled: false, pausedUntil: until });
  await chrome.alarms.create("resume", { when: until + 500 });
  return { ok: true, until };
}
async function resumeNow() {
  await chrome.alarms.clear("resume");
  await saveSettings({ enabled: true, pausedUntil: 0 });
  return { ok: true };
}

// ================= Anti-empreinte : script injecté dans les pages (monde « MAIN ») =================
let lastFpSig = "";
async function syncFingerprint(s) {
  if (!chrome.scripting || !chrome.scripting.registerContentScripts) return;
  const want = s.enabled && s.fingerprintProtect;
  try {
    const cur = await chrome.scripting.getRegisteredContentScripts({ ids: ["sv-fp"] });
    if (!want) { if (cur.length) await chrome.scripting.unregisterContentScripts({ ids: ["sv-fp"] }); return; }
    const exclude = s.siteExceptions.slice(0, 200).map((d) => "*://*." + d + "/*");
    const def = { id: "sv-fp", js: ["fp.js"], matches: ["http://*/*", "https://*/*"], excludeMatches: exclude, runAt: "document_start", allFrames: true, matchOriginAsFallback: true, world: "MAIN", persistAcrossSessions: true };
    if (cur.length) await chrome.scripting.updateContentScripts([def]);
    else await chrome.scripting.registerContentScripts([def]);
  } catch (e) { console.warn("anti-empreinte:", e); }
}

async function syncAll(force) {
  await ready;
  await checkPause();
  const s = await getSettings();
  enabledCache = s.enabled;
  guardOn = s.enabled && s.guardDownloads;
  if (force || rulesSig(s) !== lastRulesSig) await applyRules();
  const ps = privSig(s);
  if (force || ps !== lastPrivSig) { lastPrivSig = ps; await applyPrivacy(s); }
  const fs = fpSig(s);
  if (force || fs !== lastFpSig) { lastFpSig = fs; await syncFingerprint(s); }
  try {
    await chrome.action.setBadgeBackgroundColor({ color: s.pausedUntil ? "#F5B94A" : "#2DD4BF" });
    if (chrome.action.setBadgeTextColor) await chrome.action.setBadgeTextColor({ color: "#0B1220" });
    await chrome.action.setBadgeText({ text: s.pausedUntil ? "II" : s.enabled ? "" : "OFF" });
  } catch {}
}

let syncTimer = 0;
chrome.storage.onChanged.addListener((ch, area) => {
  if (area === "local" && ch.phishData) phishIdx = null;
  if (area === "local" && ch.settings) {
    phishIdx = null;
    const n = ch.settings.newValue || {};
    guardOn = (n.enabled ?? true) && (n.guardDownloads ?? true);
    clearTimeout(syncTimer);
    syncTimer = setTimeout(() => syncAll(false), 300);
  }
});

function buildMenus() {
  try {
    chrome.contextMenus.removeAll(() => {
      chrome.contextMenus.create({ id: "sv-link", title: "Analyser ce lien avec Sentinel Vertex", contexts: ["link"] });
    });
  } catch {}
}
chrome.runtime.onInstalled.addListener(async () => {
  buildMenus();
  await syncAll(true);
  chrome.alarms.create("refresh-lists", { periodInMinutes: 60 * 24 * 3 });
  chrome.alarms.create("refresh-phish", { periodInMinutes: 720 });
  refreshPhish().catch((e) => console.warn(e));
});
chrome.runtime.onStartup.addListener(async () => {
  buildMenus();
  await syncAll(true);
  await autoCleanCookies();
  refreshPhish().catch((e) => console.warn(e));
});
chrome.alarms.get("refresh-phish").then((a) => { if (!a) chrome.alarms.create("refresh-phish", { periodInMinutes: 720 }); });
chrome.alarms.get("refresh-lists").then((a) => { if (!a) chrome.alarms.create("refresh-lists", { periodInMinutes: 60 * 24 * 3 }); });
chrome.alarms.onAlarm.addListener(async (a) => {
  if (a.name === "resume") { await checkPause(); return; }
  if (a.name === "refresh-phish") { refreshPhish().catch((e) => console.warn(e)); return; }
  if (a.name !== "refresh-lists") return;
  const s = await getSettings();
  if (s.remoteLists.length) refreshRemote();
});

// ================= Hameçonnage : flux OpenPhish / PhishTank mis à jour en local =================
const MAX_FEED_ENTRIES = 60000;

async function refreshPhish(onlyId, force) {
  const s = await getSettings();
  const { phishData = {} } = await chrome.storage.local.get("phishData");
  const popular = await loadPopular();
  const feeds = s.phishFeeds.map((f) => ({ ...f }));
  const touched = new Map();
  for (const f of feeds) {
    if (onlyId ? f.id !== onlyId : !f.enabled) continue;
    if (!force && !onlyId && Date.now() - f.updated < 11 * 3600e3) continue; // les flux ne changent que toutes les 12 h
    try {
      if (!/^https:\/\//i.test(f.url)) throw new Error("adresse HTTPS requise");
      const res = await fetch(f.url, { cache: "no-store" });
      if (!res.ok) throw new Error("HTTP " + res.status + (res.status === 403 || res.status === 429 ? " (limite de téléchargements atteinte ?)" : ""));
      const entries = parseFeed(await res.text(), f.format);
      if (!entries.length) throw new Error("aucune adresse valide trouvée");
      if (f.format === "phishtank") entries.sort((a, b) => b.t - a.t); // les plus récentes d'abord
      const data = compileEntries(entries.slice(0, MAX_FEED_ENTRIES), (d) => popular.has(d));
      phishData[f.id] = data;
      f.count = data.roots.length + data.paths.length;
      f.updated = Date.now();
      f.error = "";
    } catch (e) { f.error = String(e.message || e); }
    touched.set(f.id, { count: f.count, updated: f.updated, error: f.error });
  }
  // Seuls les compteurs et l'état du téléchargement sont écrits : les interrupteurs et adresses modifiés entre-temps sont conservés
  const fresh = await updateSettings((cur) => ({ phishFeeds: cur.phishFeeds.map((x) => (touched.has(x.id) ? { ...x, ...touched.get(x.id) } : x)) }));
  for (const id of Object.keys(phishData)) if (!fresh.phishFeeds.some((f) => f.id === id)) delete phishData[id];
  await chrome.storage.local.set({ phishData });
  phishIdx = null;
  await applyRules();
  return fresh.phishFeeds;
}

async function getPhishIndex() {
  if (phishIdx) return phishIdx;
  const [s, { phishData = {} }] = await Promise.all([getSettings(), chrome.storage.local.get("phishData")]);
  phishIdx = s.phishFeeds.filter((f) => f.enabled && phishData[f.id]).map((f) => ({ name: f.name, index: buildIndex([phishData[f.id]]) }));
  return phishIdx;
}

async function matchPhish(url) {
  for (const p of await getPhishIndex()) {
    const m = matchIndex(p.index, url);
    if (m) return { name: p.name, ...m };
  }
  return null;
}

// Filtres réseau des adresses signalées (hôtes entiers d'abord, puis chemins) : le reste est couvert par la vérification à la navigation
async function phishRuleFilters(s, cap) {
  const { phishData = {} } = await chrome.storage.local.get("phishData");
  const feeds = s.phishFeeds.filter((f) => f.enabled && phishData[f.id]);
  const out = new Set();
  for (const f of feeds) for (const r of phishData[f.id].roots) { const x = dnrFilterFor(r, true); if (x) out.add(x); }
  for (const f of feeds) for (const p of phishData[f.id].paths) { if (out.size >= cap) break; const x = dnrFilterFor(p, false); if (x) out.add(x); }
  return [...out].slice(0, cap);
}

// ================= Âge du domaine (RDAP, interrogé uniquement pour les sites inconnus) =================
const TLD_PRIVATE = new Set(["local", "lan", "internal", "home", "corp", "localhost", "test", "example", "invalid", "intranet"]);
const cacheLock = makeLock();
const rdapInflight = new Map();
const rdapWait = [];
let rdapActive = 0;

function shouldCheckAge(host, reg, popular) {
  if (!host.includes(".") || /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.startsWith("[")) return false;
  if (reg.hosted || popular.has(reg.domain)) return false;
  return !TLD_PRIVATE.has(host.split(".").pop());
}

async function rdapSlot(fn) {
  if (rdapActive >= 2) await new Promise((r) => rdapWait.push(r));
  rdapActive++;
  try { return await fn(); } finally { rdapActive--; const n = rdapWait.shift(); if (n) n(); }
}

async function fetchTimeout(url, ms, headers) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), ms);
  try { return await fetch(url, { signal: ac.signal, headers, cache: "no-store" }); } finally { clearTimeout(t); }
}

// Annuaire officiel IANA : quel serveur RDAP gère quelle extension (mis en cache 7 jours)
async function rdapBase(tld) {
  let { rdapBootstrap: b } = await chrome.storage.local.get("rdapBootstrap");
  if (!b || Date.now() - b.t > 7 * 864e5) {
    const r = await fetchTimeout("https://data.iana.org/rdap/dns.json", 8000);
    if (!r.ok) throw new Error("IANA HTTP " + r.status);
    const j = await r.json();
    const map = {};
    for (const [tlds, urls] of j.services || []) for (const t of tlds) map[t] = urls.find((u) => u.startsWith("https://")) || urls[0];
    b = { map, t: Date.now() };
    await chrome.storage.local.set({ rdapBootstrap: b });
  }
  return b.map[tld] || null;
}

async function rdapLookup(domain) {
  const base = await rdapBase(domain.split(".").pop());
  if (!base) return { created: null, st: "none" };
  const r = await fetchTimeout(base.replace(/\/?$/, "/") + "domain/" + encodeURIComponent(domain), 6000, { Accept: "application/rdap+json, application/json" });
  if (r.status === 404) return { created: null, st: "none" };
  if (!r.ok) throw new Error("RDAP HTTP " + r.status);
  const j = await r.json();
  const ts = (j.events || []).filter((e) => e.eventAction === "registration").map((e) => Date.parse(e.eventDate)).filter(Number.isFinite);
  return { created: ts.length ? Math.min(...ts) : null, st: ts.length ? "ok" : "none" };
}

const ageOf = (created) => ({ created, days: Math.max(0, Math.floor((Date.now() - created) / 864e5)) });

// -> { created, days } ou null si la date est inconnue (registre sans RDAP, domaine non trouvé, erreur réseau)
async function getDomainAge(domain) {
  const { rdapCache = {} } = await chrome.storage.local.get("rdapCache");
  const c = rdapCache[domain], now = Date.now();
  if (c) {
    if (c.created) return ageOf(c.created);           // une date d'enregistrement ne change jamais : jamais redemandée
    if (c.st === "none" && now - c.t < 7 * 864e5) return null;
    if (c.st === "err" && now - c.t < 36e5) return null;
  }
  if (!rdapInflight.has(domain)) {
    rdapInflight.set(domain, rdapSlot(async () => {
      let res;
      try { res = await rdapLookup(domain); } catch { res = { created: null, st: "err" }; }
      await cacheLock(async () => {
        const cur = (await chrome.storage.local.get("rdapCache")).rdapCache || {};
        cur[domain] = { created: res.created, st: res.st, t: Date.now() };
        const keys = Object.keys(cur);
        if (keys.length > 2500) keys.sort((a, b) => cur[a].t - cur[b].t).slice(0, 500).forEach((k) => delete cur[k]);
        await chrome.storage.local.set({ rdapCache: cur });
      });
      return res;
    }).finally(() => rdapInflight.delete(domain)));
  }
  const r = await rdapInflight.get(domain);
  return r.created ? ageOf(r.created) : null;
}

// ================= Confiance temporaire, alertes et inspection des navigations =================
const isTrustedStatic = (s, host) => s.trustedHosts.some((t) => domainMatches(host, t));
async function sessionTrustMap() {
  const m = (await chrome.storage.session.get("sessionTrust")).sessionTrust || {};
  const now = Date.now();
  for (const k of Object.keys(m)) if (m[k] < now) delete m[k];
  return m;
}
async function isTrusted(host, s) {
  if (isTrustedStatic(s, host)) return true;
  return Object.keys(await sessionTrustMap()).some((t) => domainMatches(host, t));
}
// « Continuer quand même » : valable jusqu'à la fermeture du navigateur (2 h maximum), jamais définitif
async function trustSession(host) {
  const m = await sessionTrustMap();
  m[host] = Date.now() + 2 * 3600e3;
  await chrome.storage.session.set({ sessionTrust: m });
  try {
    await chrome.declarativeNetRequest.updateSessionRules({
      removeRuleIds: [1],
      addRules: [{ id: 1, priority: 20, action: { type: "allow" }, condition: { requestDomains: Object.keys(m), resourceTypes: ["main_frame"] } }]
    });
  } catch (e) { console.warn("session rules:", e); }
}

async function getAlert(tabId) { return ((await chrome.storage.session.get("alerts")).alerts || {})[tabId] || null; }
async function setAlert(tabId, alert) {
  const m = (await chrome.storage.session.get("alerts")).alerts || {};
  m[tabId] = alert;
  const keys = Object.keys(m);
  if (keys.length > 30) delete m[keys[0]];
  await chrome.storage.session.set({ alerts: m });
}
async function warnTab(tabId, alert) {
  await setAlert(tabId, alert);
  try { await chrome.tabs.update(tabId, { url: BLOCK_PAGE + "?reason=" + alert.reason }); } catch (e) { console.warn(e); }
}

async function inspectNavigation(tabId, url) {
  await ready;
  const s = await getSettings();
  if (!s.enabled) return;
  const host = hostOf(url);
  if (!host || (await isTrusted(host, s))) return;
  const prior = await getAlert(tabId);
  if (prior && prior.url === url && Date.now() - prior.t < 5000) return; // déjà traité (règle réseau)
  const popular = await loadPopular();

  if (s.phishProtection) {
    const m = await matchPhish(url);
    if (m) {
      record("phish", host);
      await warnTab(tabId, { reason: "phishing", url, host, t: Date.now(), findings: [{ level: "critical", title: "Site de hameçonnage signalé", detail: `Cette adresse figure dans la liste ${m.name}. Les mots de passe et informations saisis seraient volés.` }] });
      return;
    }
  }
  if (s.lookalikeAlerts) {
    const r = analyzeUrl(url, { popular });
    if (isAlerting(r.findings)) {
      record("lookalike", host);
      await warnTab(tabId, { reason: "lookalike", url, host, t: Date.now(), findings: r.findings });
      return;
    }
  }
  if (s.domainAgeCheck) {
    const reg = registrable(host);
    if (!shouldCheckAge(host, reg, popular)) return;
    const age = await getDomainAge(reg.domain);
    if (!age || age.days >= s.youngDays) return;
    let cur = "";
    try { const tab = await chrome.tabs.get(tabId); cur = tab.pendingUrl || tab.url || ""; } catch {}
    if (hostOf(cur) !== host || (await isTrusted(host, s))) return; // l'utilisateur est déjà ailleurs
    record("young", host);
    await warnTab(tabId, {
      reason: "young", url, host, t: Date.now(), ageDays: age.days,
      findings: [{ level: "high", title: "Domaine enregistré très récemment", detail: `« ${reg.domain} » a été enregistré il y a ${age.days} jour(s). Les sites frauduleux utilisent souvent des domaines créés quelques jours avant leur campagne.` }]
    });
  }
}

chrome.webNavigation.onBeforeNavigate.addListener((d) => {
  if (d.frameId === 0) inspectNavigation(d.tabId, d.url).catch((e) => console.error(e));
}, { url: [{ schemes: ["http", "https"] }] });

// Verdict complet sur une adresse (fenêtre de l'extension et outil de test du tableau de bord)
async function siteVerdict(url) {
  const s = await getSettings();
  const host = hostOf(url);
  if (!host) return { host: "", findings: [], phish: null, age: null, ageState: "skipped", popular: false, trusted: false };
  const popular = await loadPopular();
  const reg = registrable(host);
  const trusted = await isTrusted(host, s);
  const phish = s.phishProtection ? await matchPhish(url) : null;
  const a = analyzeUrl(url, { popular });
  let age = null, ageState = "skipped";
  if (s.domainAgeCheck && shouldCheckAge(host, reg, popular)) {
    try { age = await getDomainAge(reg.domain); ageState = age ? "ok" : "unknown"; } catch { ageState = "unknown"; }
  }
  return { host, domain: reg.domain, popular: popular.has(reg.domain), trusted, phish: phish ? phish.name : null, findings: a.findings, age, ageState, youngDays: s.youngDays };
}

// ================= Suivi des requêtes par onglet =================
const badgeTimers = {};
function badge(tabId) {
  if (badgeTimers[tabId]) return;
  badgeTimers[tabId] = setTimeout(() => {
    delete badgeTimers[tabId];
    const n = tabData[tabId] ? tabData[tabId].blocked : 0;
    const text = !enabledCache ? (pausedFlag ? "II" : "OFF") : n ? (n > 999 ? "999+" : String(n)) : "";
    chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  }, 250);
}

function noteBlocked(tabId, host) {
  const t = tabData[tabId];
  if (!t) return;
  t.blocked++;
  const b = baseDomain(host);
  if (b && b !== baseDomain(t.host)) {
    const e = t.third[b] || (Object.keys(t.third).length < 300 ? (t.third[b] = { n: 0, blocked: 0 }) : null);
    if (e) e.blocked++;
  }
  badge(tabId);
  saveTabsSoon();
}

chrome.webRequest.onBeforeRequest.addListener(async (d) => {
  if (d.tabId < 0) return;
  await ready;
  const host = hostOf(d.url);
  if (d.type === "main_frame") {
    tabData[d.tabId] = { host, url: d.url, third: {}, total: 0, blocked: 0, t: Date.now() };
    badge(d.tabId);
    saveTabsSoon();
    return;
  }
  const t = tabData[d.tabId];
  if (!t) return;
  t.total++;
  const b = baseDomain(host);
  if (b && b !== baseDomain(t.host)) {
    const e = t.third[b] || (Object.keys(t.third).length < 300 ? (t.third[b] = { n: 0, blocked: 0 }) : null);
    if (e) e.n++;
  }
  saveTabsSoon();
}, WEB);

chrome.webRequest.onErrorOccurred.addListener(async (d) => {
  if (d.error !== BLOCK_ERR) return;
  await ready;
  const host = hostOf(d.url);
  record(/^(http|ws):\/\//.test(d.url) ? "http" : "ads", host);
  if (d.tabId >= 0) noteBlocked(d.tabId, host);
}, WEB);

chrome.webRequest.onBeforeRedirect.addListener(async (d) => {
  if (d.type === "main_frame" && d.redirectUrl && !d.redirectUrl.startsWith(BLOCK_PAGE)) {
    // Lien nettoyé par la règle « paramètres de suivi » : même page, moins de paramètres
    try {
      const a = new URL(d.url), b = new URL(d.redirectUrl);
      if (a.origin === b.origin && a.pathname === b.pathname && [...b.searchParams].length < [...a.searchParams].length && [...a.searchParams.keys()].some((k) => TRACK_PARAMS.includes(k))) {
        await ready; record("clean", a.hostname);
      }
    } catch {}
    return;
  }
  if (!d.redirectUrl || !d.redirectUrl.startsWith(BLOCK_PAGE)) return;
  await ready;
  const host = hostOf(d.url);
  const why = (/reason=(\w+)/.exec(d.redirectUrl) || [])[1];
  if (why === "phishing") {
    record("phish", host);
    if (d.tabId >= 0) await setAlert(d.tabId, { reason: "phishing", url: d.url, host, t: Date.now(), findings: [{ level: "critical", title: "Site de hameçonnage signalé", detail: "Cette adresse figure dans une liste de hameçonnage (OpenPhish / PhishTank). Les mots de passe et informations saisis seraient volés." }] });
    return;
  }
  record(why === "http" ? "http" : "ads", host);
  if (d.tabId >= 0) noteBlocked(d.tabId, host);
}, WEB);

chrome.tabs.onRemoved.addListener(async (id) => {
  await ready;
  delete tabData[id];
  saveTabsSoon();
});

// ================= Protection des téléchargements =================
// Principe « tout est refusé par défaut », en plusieurs couches indépendantes :
//  1. RETENUE : Chrome attend notre réponse avant de choisir l'emplacement du fichier (onDeterminingFilename).
//     On ne répond qu'après la saisie du bon code : aucun fichier n'est écrit d'ici là.
//  2. QUARANTAINE : si malgré tout Chrome relâche le téléchargement, le premier signe (chemin du fichier choisi,
//     état « terminé ») déclenche l'annulation ET la suppression du fichier. Une surveillance toutes les
//     1,5 s double les événements de Chrome. Chaque décision est revérifiée sous verrou : un téléchargement
//     déjà autorisé ne peut jamais être détruit par erreur.
//  3. RELANCE : un téléchargement mis en quarantaine peut être relancé proprement après saisie du bon code.
//  4. EXPIRATION : sans code dans les 2 minutes (1 minute en file d'attente), la demande est refusée.
//  5. ANTI-DOUBLON : un fichier déjà autorisé n'est jamais redemandé pendant 30 s (double déclenchement par
//     la page, relance interne) et une demande abandonnée (téléchargement annulé ou effacé dans Chrome) disparaît.
//  6. ANTI-BOUCLE : une seule fenêtre à la fois, refus silencieux d'un même lien pendant 10 s après un refus,
//     disjoncteur au-delà de 4 demandes en 30 s.
const TTL = 120000;           // validité d'une demande une fois la fenêtre affichée
const QUEUE_TTL = 60000;      // attente maximale en file avant affichage
const APPROVE_WINDOW = 30000; // un fichier autorisé n'est pas redemandé pendant ce délai
const workerStart = Date.now();
const dlLock = makeLock();
const logLock = makeLock();
const holds = new Map();       // id -> suggest() en attente
const entryJobs = new Map();   // id -> création d'entrée (idempotente)
const deniedUrls = new Map();  // url -> date du dernier refus
const approvedUrls = new Map();// url -> fin de la période « déjà autorisé »
let promptTimes = [];
let breakerUntil = 0;
let wd = 0;
let pumping = false, pumpAgain = false;

const getPending = async () => (await chrome.storage.session.get("pendingDownloads")).pendingDownloads || {};
const updPending = (fn) => dlLock(async () => {
  const p = await getPending();
  const r = await fn(p);
  await chrome.storage.session.set({ pendingDownloads: p });
  return r;
});
const isAbs = (f) => /^([a-zA-Z]:[\\/]|[\\/])/.test(f || "");
const safeName = (n) => String(n || "").split(/[\\/]/).pop().replace(/^\.+/, "").replace(/[<>:"|?*\x00-\x1f]/g, "_").slice(0, 150);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const urlOf = (item) => item.finalUrl || item.url || "";

function approveUrl(u) {
  const now = Date.now();
  for (const [k, t] of approvedUrls) if (t < now) approvedUrls.delete(k);
  if (u) approvedUrls.set(u, now + APPROVE_WINDOW);
}
// Téléchargement lancé par l'extension, ou fichier que l'utilisateur vient d'autoriser : pas de nouvelle demande
function isOurs(item) {
  if (item.byExtensionId === chrome.runtime.id) return true;
  const now = Date.now();
  return [item.url, item.finalUrl].some((u) => u && (approvedUrls.get(u) || 0) > now);
}

// Journal de diagnostic (40 derniers événements de la session), affiché dans le tableau de bord
function dlLog(kind, id, url, note) {
  return logLock(async () => {
    const cur = (await chrome.storage.session.get("dlLog")).dlLog || [];
    cur.unshift({ t: Date.now(), kind, id, host: hostOf(url), note: note || "" });
    cur.length = Math.min(cur.length, 40);
    await chrome.storage.session.set({ dlLog: cur });
  }).catch(() => {});
}

function releaseHold(id) {
  const s = holds.get(id);
  holds.delete(id);
  if (s) { try { s(); } catch {} }
}

// Annule le téléchargement et supprime le fichier (avec plusieurs tentatives)
async function killDownload(id) {
  holds.delete(id);
  try { await chrome.downloads.cancel(id); } catch {}
  for (let i = 0; i < 4; i++) {
    try { await chrome.downloads.removeFile(id); } catch {}
    let gone = true;
    try {
      const [it] = await chrome.downloads.search({ id });
      gone = !it || it.exists === false || it.state !== "complete";
    } catch {}
    if (gone) break;
    await sleep(400);
  }
  try { await chrome.downloads.erase({ id }); } catch {}
}

// Quarantaine : on détruit le téléchargement mais la demande reste en attente (relance possible après saisie du code).
// Revérifié sous verrou : sans demande en cours (téléchargement déjà autorisé ou refusé), on ne touche à rien.
async function quarantine(id, why) {
  let url = "";
  const ok = await updPending((p) => {
    const e = p[id];
    if (!e || e.killed) return false;
    e.killed = true; url = e.url;
    return true;
  });
  if (!ok) return;
  dlLog("escaped", id, url, why);
  await killDownload(id);
}

// La demande n'a plus d'objet (téléchargement annulé ou effacé dans Chrome) : on l'oublie et on ferme sa fenêtre
async function dropEntry(id, why) {
  let e = null;
  await updPending((p) => { e = p[id]; delete p[id]; });
  if (!e) return;
  holds.delete(id);
  dlLog("dropped", id, e.url, why);
  if (e.win != null) { try { await chrome.windows.remove(e.win); } catch {} }
  pump();
}

async function denyDownload(id, why) {
  const e = await updPending((p) => { const x = p[id]; delete p[id]; return x; });
  if (!e) return;
  if (e.url) deniedUrls.set(e.url, Date.now());
  await killDownload(id);
  await ready;
  record("dlDenied", hostOf(e.url));
  dlLog("denied", id, e.url, why);
  if (e.win != null) { try { await chrome.windows.remove(e.win); } catch {} }
  pump();
}

async function redownload(e) {
  if (!/^https?:/i.test(e.url || "")) return false; // blob:, data: ... ne peuvent pas être relancés
  try {
    approveUrl(e.url);                               // la copie relancée ne doit pas redéclencher de demande
    const opts = { url: e.url, conflictAction: "uniquify", saveAs: false };
    const name = safeName(e.name);
    if (name) opts.filename = name;
    const newId = await chrome.downloads.download(opts);
    await markReleased(newId, e);
    return true;
  } catch { return false; }
}

async function verifyDownload(id, code) {
  let entry = null;
  const res = await updPending((p) => {
    const e = p[id];
    if (!e) return { gone: true };
    entry = { ...e };
    if (String(code).trim() === e.code) { delete p[id]; return { ok: true }; }
    e.tries++;
    if (e.tries >= 3) { delete p[id]; return { locked: true }; }
    return { left: 3 - e.tries };
  });
  await ready;
  if (res.ok) {
    approveUrl(entry.url);
    if (holds.has(id) && !entry.killed) {
      releaseHold(id);                       // le téléchargement d'origine continue normalement
      await markReleased(id, entry);
      record("dlAllowed", hostOf(entry.url));
      dlLog("approved", id, entry.url, "");
    } else {
      holds.delete(id);                      // il avait été mis en quarantaine : on le relance
      res.redownload = true;
      res.failed = !(await redownload(entry));
      record(res.failed ? "dlDenied" : "dlAllowed", hostOf(entry.url));
      dlLog(res.failed ? "denied" : "approved-redownload", id, entry.url, res.failed ? "relance impossible" : "");
    }
    pump();
  } else if (res.locked) {
    if (entry && entry.url) deniedUrls.set(entry.url, Date.now());
    await killDownload(id);
    record("dlDenied", hostOf(entry && entry.url));
    dlLog("denied", id, entry && entry.url, "3 mauvais codes");
    pump();
  }
  return res;
}

async function downloadInfo(id) {
  const p = await getPending();
  const e = p[id];
  if (!e) return { gone: true };
  return {
    code: e.code, expires: e.shown ? e.shown + TTL : null, others: Object.keys(p).length - 1, analysis: e.analysis || { state: "pending" },
    item: { filename: e.name, url: e.url, referrer: e.referrer, mime: e.mime, totalBytes: e.size, danger: e.danger }
  };
}

// Ouvre la fenêtre de confirmation du prochain téléchargement, une seule à la fois
async function pump() {
  if (pumping) { pumpAgain = true; return; }
  pumping = true;
  try {
    do { pumpAgain = false; await pumpOnce(); } while (pumpAgain);
  } finally { pumping = false; }
}

async function pumpOnce() {
  let p = await getPending();
  const sorted = (o) => Object.entries(o).sort((a, b) => a[1].created - b[1].created);
  for (const [id, e] of sorted(p)) {
    if (e.win == null) continue;
    try { await chrome.windows.get(e.win); return; }          // une fenêtre est déjà ouverte : on attend sa fin
    catch { await denyDownload(Number(id), "fenêtre disparue"); }
  }
  p = await getPending();
  const next = sorted(p).find(([, e]) => e.win == null);
  if (!next) return;
  const id = Number(next[0]);
  try {
    const w = await chrome.windows.create({
      url: chrome.runtime.getURL("confirm.html?id=" + id),
      type: "popup", width: 560, height: 600, left: 0, top: 0, focused: true
    });
    await updPending((q) => { if (q[id]) { q[id].win = w.id; q[id].shown = Date.now(); } });
    dlLog("prompt", id, next[1].url, "");
    try { await chrome.windows.get(w.id); } catch { await denyDownload(id, "fenêtre fermée aussitôt"); }
  } catch { await denyDownload(id, "fenêtre impossible à ouvrir"); }
}

// Un téléchargement a-t-il échappé à la retenue ? (chemin de fichier choisi = Chrome l'a laissé démarrer)
const escaped = (it) => !!it && (it.state === "complete" || isAbs(it.filename));

function startWatchdog() {
  if (wd) return;
  wd = setInterval(() => tick().catch(() => {}), 1500);
}

async function tick() {
  const p = await getPending(); // appel d'API : maintient aussi le service worker éveillé
  const ids = Object.keys(p);
  if (!ids.length && !holds.size) { clearInterval(wd); wd = 0; return; }
  const now = Date.now();
  for (const key of ids) {
    const id = Number(key), e = p[key];
    if (now > (e.shown ? e.shown + TTL : e.created + QUEUE_TTL)) {
      await denyDownload(id, e.shown ? "expiré sans code" : "jamais affiché (file d'attente)");
      continue;
    }
    if (e.win != null) {
      try { await chrome.windows.get(e.win); } catch { await denyDownload(id, "fenêtre fermée"); continue; }
    }
    if (e.killed) continue;
    let res = null;
    try { res = await chrome.downloads.search({ id }); } catch {}
    if (!res) continue;
    const it = res[0];
    if (!it) await dropEntry(id, "téléchargement effacé");
    else if (it.state === "interrupted") await dropEntry(id, "téléchargement annulé ou interrompu");
    else if (escaped(it)) await quarantine(id, "surveillance");
  }
}

// Après un redémarrage du service worker, les réponses « suspendues » sont perdues :
// tout téléchargement en attente d'avant le redémarrage est donc mis en quarantaine.
ready.then(async () => {
  const p = await getPending();
  let any = false;
  for (const [key, e] of Object.entries(p)) {
    any = true;
    if (!holds.has(Number(key)) && !e.killed && e.created < workerStart) await quarantine(Number(key), "redémarrage");
  }
  if (any) { startWatchdog(); pump(); }
});

// ---- Détection du vrai type : on lit les premiers octets AVANT d'autoriser, et le fichier enregistré APRÈS (si l'accès aux fichiers est activé)
const relLock = makeLock();

function notify(title, message) {
  try { chrome.notifications.create({ type: "basic", iconUrl: chrome.runtime.getURL("icons/icon128.png"), title, message }); } catch {}
}
const nameFromUrl = (u) => { try { return decodeURIComponent(new URL(u).pathname.split("/").filter(Boolean).pop() || ""); } catch { return ""; } };

// Nom de fichier annoncé par le serveur (en-tête Content-Disposition), utile quand Chrome ne l'a pas encore communiqué
function dispositionName(h) {
  if (!h) return "";
  let m = /filename\*\s*=\s*(?:UTF-8|utf-8)?'[^']*'([^;]+)/i.exec(h);
  if (m) { try { return decodeURIComponent(m[1].trim().replace(/^"|"$/g, "")); } catch {} }
  m = /filename\s*=\s*("([^"]*)"|[^;]+)/i.exec(h);
  return m ? (m[2] ?? m[1]).trim() : "";
}

// Lit au plus 1 024 octets puis coupe la connexion (le fichier n'est jamais téléchargé en entier)
async function readHead(url, opts = {}) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), 5000);
  try {
    const r = await fetch(url, { ...opts, signal: ac.signal });
    if (!r.ok && r.status !== 206) return { why: "HTTP " + r.status };
    const reader = r.body.getReader();
    const chunks = [];
    let n = 0;
    while (n < 1024) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      n += value.length;
    }
    try { await reader.cancel(); } catch {}
    const out = new Uint8Array(Math.min(n, 1024));
    let o = 0;
    for (const c of chunks) { const take = Math.min(c.length, out.length - o); out.set(c.subarray(0, take), o); o += take; if (o >= out.length) break; }
    return { bytes: out, filename: dispositionName(r.headers.get("content-disposition")) };
  } catch (e) { return { why: e.name === "AbortError" ? "délai dépassé" : String(e.message || e) }; }
  finally { clearTimeout(t); }
}

async function sniffUrl(url) {
  if (url.startsWith("data:")) { const b = dataUrlBytes(url); return b ? { bytes: b } : { why: "contenu illisible" }; }
  if (!/^https?:/i.test(url)) return { why: "adresse non vérifiable (" + url.split(":")[0] + ")" };
  return readHead(url, { headers: { Range: "bytes=0-1023" }, credentials: "include", cache: "no-store" });
}

async function analyzeEntry(id) {
  let info = null;
  await updPending((p) => {
    const e = p[id];
    if (!e || e.analysis) return;
    e.analysis = { state: "pending" };
    info = { name: e.name, mime: e.mime, url: e.url };
  });
  if (!info) return;
  const s = await getSettings();
  let bytes = null, note = "", headerName = "";
  if (s.contentSniff) { const r = await sniffUrl(info.url); bytes = r.bytes || null; note = r.why || ""; headerName = r.filename || ""; }
  else note = "analyse du contenu désactivée";
  const j = judgeFile({ name: info.name || headerName || nameFromUrl(info.url), mime: info.mime, bytes });
  const analysis = { state: "done", level: j.level, real: j.real ? j.real.label : "", reasons: j.reasons, checked: !!bytes, note };
  const still = await updPending((p) => { if (!p[id]) return false; p[id].analysis = analysis; return true; });
  if (!still) return;
  dlLog("scanned", id, info.url, j.real ? j.real.label + " · " + j.level : note || j.level);
  if (s.autoBlockDisguised && j.level === "critical") {
    await ready;
    record("disguised", hostOf(info.url));
    notify("Fichier déguisé bloqué", j.reasons[0]);
    await denyDownload(id, "fichier déguisé : " + j.reasons[0]);
  }
}

async function markReleased(id, e) {
  if (!id) return;
  await relLock(async () => {
    const rel = (await chrome.storage.session.get("released")).released || {};
    rel[id] = { name: e.name, mime: e.mime, url: e.url };
    const keys = Object.keys(rel);
    if (keys.length > 30) delete rel[keys[0]];
    await chrome.storage.session.set({ released: rel });
  });
}

// Contrôle du fichier une fois enregistré (nécessite « Autoriser l'accès aux URL de fichiers » dans la page de l'extension)
async function maybePostCheck(id) {
  let meta = null;
  await relLock(async () => {
    const rel = (await chrome.storage.session.get("released")).released || {};
    meta = rel[id];
    if (meta) { delete rel[id]; await chrome.storage.session.set({ released: rel }); }
  });
  if (!meta) return;
  const s = await getSettings();
  if (!s.enabled || !s.contentSniff) return;
  let allowed = false;
  try { allowed = await chrome.extension.isAllowedFileSchemeAccess(); } catch {}
  if (!allowed) { dlLog("scan-skip", id, meta.url, "accès aux URL de fichiers non activé"); return; }
  let it = null;
  try { [it] = await chrome.downloads.search({ id }); } catch {}
  if (!it || !isAbs(it.filename)) return;
  const p = it.filename.replace(/\\/g, "/");
  const r = await readHead("file://" + (p.startsWith("/") ? "" : "/") + encodeURI(p));
  if (!r.bytes) { dlLog("scan-skip", id, meta.url, r.why || "lecture impossible"); return; }
  const j = judgeFile({ name: it.filename, mime: it.mime || meta.mime, bytes: r.bytes });
  if (j.level !== "critical") { dlLog("scan-ok", id, meta.url, j.real ? j.real.label : "contenu cohérent"); return; }
  await ready;
  record("disguised", hostOf(meta.url));
  if (s.autoBlockDisguised) {
    try { await chrome.downloads.removeFile(id); } catch {}
    try { await chrome.downloads.erase({ id }); } catch {}
    notify("Fichier déguisé supprimé", j.reasons[0]);
    dlLog("scan-bad", id, meta.url, "supprimé : " + j.reasons[0]);
  } else {
    notify("Fichier déguisé détecté", j.reasons[0] + " Il n'a pas été supprimé.");
    dlLog("scan-bad", id, meta.url, j.reasons[0]);
  }
}

async function createEntry(item) {
  await ready;
  const url = urlOf(item);
  if (isOurs(item)) { releaseHold(item.id); dlLog("passthrough", item.id, url, "déjà autorisé"); return; }
  const s = await getSettings();
  if (!s.enabled || !s.guardDownloads) { releaseHold(item.id); return; }

  const now = Date.now();
  promptTimes = promptTimes.filter((t) => now - t < 30000);
  const duplicate = Object.values(await getPending()).some((e) => e.url === url);
  const recentlyDenied = (deniedUrls.get(url) || 0) > now - 10000;
  if (now < breakerUntil || recentlyDenied || duplicate) {
    await killDownload(item.id);
    record("dlDenied", hostOf(url));
    dlLog(duplicate ? "dup-silent" : recentlyDenied ? "cooldown-silent" : "breaker", item.id, url, "");
    return;
  }
  promptTimes.push(now);
  if (promptTimes.length > 4) {
    breakerUntil = now + 60000;
    await killDownload(item.id);
    record("dlDenied", hostOf(url));
    dlLog("breaker", item.id, url, "trop de demandes");
    return;
  }

  const code = String((crypto.getRandomValues(new Uint32Array(1))[0] % 9000) + 1000);
  await updPending((p) => {
    p[item.id] = {
      code, tries: 0, win: null, shown: null, killed: false, created: now, url,
      name: item.filename || "", mime: item.mime || "", referrer: item.referrer || "",
      size: item.totalBytes > 0 ? item.totalBytes : item.fileSize > 0 ? item.fileSize : 0, danger: item.danger || ""
    };
  });
  dlLog("created", item.id, url, "");
  pump();
  setTimeout(() => analyzeEntry(item.id).catch(() => {}), 1500); // filet de sécurité si Chrome n'envoie pas le nom du fichier
}

function ensureEntry(item) {
  if (!entryJobs.has(item.id)) {
    entryJobs.set(item.id, createEntry(item).catch((e) => { console.error(e); return killDownload(item.id); }));
  }
  return entryJobs.get(item.id);
}

chrome.downloads.onCreated.addListener((item) => {
  if (isOurs(item) || !guardOn) return;
  startWatchdog();
  ensureEntry(item);
});

chrome.downloads.onDeterminingFilename.addListener((item, suggest) => {
  if (isOurs(item) || !guardOn) return;
  holds.set(item.id, suggest);
  startWatchdog();
  ensureEntry(item).then(() => updPending((p) => {
    const e = p[item.id];
    if (!e) { holds.delete(item.id); return; }       // refusé en silence ou garde désactivée : rien à retenir
    e.name = e.name || item.filename || "";
    e.mime = e.mime || item.mime || "";
  })).then(() => analyzeEntry(item.id)).catch(() => {});
  return true; // réponse asynchrone : le téléchargement reste en attente
});

chrome.downloads.onChanged.addListener(async (d) => {
  const e = (await getPending())[d.id];
  if (!e) { if (d.state && d.state.current === "complete") await maybePostCheck(d.id); return; }
  if (e.killed) return;
  if (d.state && d.state.current === "interrupted") { await dropEntry(d.id, "téléchargement annulé ou interrompu"); return; }
  if ((d.state && d.state.current === "complete") || (d.filename && isAbs(d.filename.current))) await quarantine(d.id, "Chrome");
});

chrome.downloads.onErased.addListener(async (id) => {
  const e = (await getPending())[id];
  if (e && !e.killed) await dropEntry(id, "téléchargement effacé");
});

// Fenêtre de confirmation fermée sans validation = téléchargement refusé
chrome.windows.onRemoved.addListener(async (wid) => {
  const p = await getPending();
  for (const [id, e] of Object.entries(p)) if (e.win === wid) await denyDownload(Number(id), "fenêtre fermée");
});

// ================= Analyse d'un lien (menu contextuel) et raccourci clavier =================
function verdictSummary(v) {
  if (!v || !v.host) return { level: "info", text: "Adresse non analysable." };
  if (v.phish) return { level: "bad", text: "Site de hameçonnage signalé (" + v.phish + "). Ne l'ouvrez pas." };
  const bad = (v.findings || []).filter((f) => f.level === "critical" || f.level === "high");
  if (bad.length) return { level: "bad", text: bad.map((f) => f.title).slice(0, 2).join(" · ") };
  if (v.age && v.age.days < v.youngDays) return { level: "bad", text: `Domaine enregistré il y a ${v.age.days} jour(s).` };
  const mid = (v.findings || []).filter((f) => f.level === "medium");
  if (mid.length) return { level: "warn", text: mid[0].title };
  return { level: "ok", text: "Rien de suspect détecté sur " + v.host + "." };
}
async function analyzeLink(url) {
  await ready;
  let v = null;
  try { v = await siteVerdict(url); } catch {}
  const sum = verdictSummary(v);
  const notice = { ...sum, host: v && v.host };
  notify("Sentinel Vertex — lien analysé", sum.text);
  return notice;
}
chrome.contextMenus.onClicked.addListener((info) => { if (info.menuItemId === "sv-link" && info.linkUrl) analyzeLink(info.linkUrl).catch(() => {}); });
chrome.commands.onCommand.addListener(async (cmd) => {
  if (cmd !== "toggle-protection") return;
  const s = await getSettings();
  if (s.enabled) await pauseFor(60); else await resumeNow();
  notify("Sentinel Vertex", s.enabled ? "Protection en pause pendant 1 heure." : "Protection réactivée.");
});

// ================= Messages des pages de l'extension =================
async function handle(msg, sender) {
  await ready;
  switch (msg && msg.type) {
    case "stats:get": return stats;
    case "stats:add":
      if (msg.key === "cookiesDeleted") { stats.cookiesDeleted += Number(msg.n) || 0; saveStatsSoon(); }
      return { ok: true };
    case "stats:reset":
      stats = blankStats();
      await chrome.storage.local.set({ stats });
      return { ok: true };
    case "tab:info": return tabData[msg.tabId] || null;
    case "rules:apply": return applyRules();
    case "lists:refresh": return refreshRemote(msg.url);
    case "site:toggle": {
      await updateSettings((s) => {
        const set = new Set(s.siteExceptions);
        if (msg.disabled) set.add(msg.host); else set.delete(msg.host);
        return { siteExceptions: [...set] };
      });
      await applyRules();
      return { ok: true };
    }
    case "domain:allow": {
      const d = normalizeDomain(msg.host);
      if (!d) return { ok: false };
      await updateSettings((s) => (s.allowDomains.includes(d) ? {} : { allowDomains: [...s.allowDomains, d] }));
      await applyRules();
      return { ok: true };
    }
    case "download:info": return downloadInfo(Number(msg.id));
    case "download:verify": return verifyDownload(Number(msg.id), msg.code);
    case "download:deny": await denyDownload(Number(msg.id), "refusé par l'utilisateur"); return { ok: true };
    case "verdict:get": return siteVerdict(String(msg.url || ""));
    case "alert:get": { const id = sender && sender.tab && sender.tab.id; return id != null ? getAlert(id) : null; }
    case "alert:continue": {
      const id = sender && sender.tab && sender.tab.id;
      const a = id != null ? await getAlert(id) : null;
      if (!a) return { ok: false };
      await trustSession(a.host);
      return { ok: true, url: a.url };
    }
    case "phish:refresh": return refreshPhish(msg.id || null, !!msg.force);
    case "download:expect": { // l'extension annonce un fichier qu'elle crée elle-même (export des réglages) : pas de demande de code
      const u = String(msg.url || "");
      if (!u.startsWith("blob:chrome-extension://" + chrome.runtime.id + "/")) return { ok: false };
      approveUrl(u);
      return { ok: true };
    }
    case "pause:set": return pauseFor(Math.min(1440, Math.max(1, Number(msg.minutes) || 15)));
    case "pause:clear": return resumeNow();
    case "link:analyze": return analyzeLink(String(msg.url || ""));
    case "dllog:get": return (await chrome.storage.session.get("dlLog")).dlLog || [];
    default: return { error: "unknown" };
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return false;
  handle(msg, sender).then(sendResponse).catch((e) => sendResponse({ error: String(e) }));
  return true;
});
