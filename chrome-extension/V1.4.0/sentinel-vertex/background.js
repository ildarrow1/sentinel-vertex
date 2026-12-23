// Sentinel Vertex : point d'entrée du service worker. Branche les événements de Chrome sur les modules.
import "./detect.js"; // fournit globalThis.svDetectCommand
import { getSettings, updateSettings, saveSettings, migrateSettings, normalizeDomain, normalizeHost, domainMatches, getAllCookies, removeCookies, sanitizeSettings } from "./lib.js";
import { isPrivateHost } from "./analysis.js";
import { applyRules, TRACK_PARAMS } from "./rules.js";
import { refreshFeeds, refreshLists, refreshStale, matchThreat } from "./lists.js";
import { denyDownload, downloadInfo, expectOwn, hashDownload, verifyDownload } from "./downloads.js";
import {
  allowHttpSession, analyzeLink, appCheck, clearRestrictions, clipCheck, exfilAlert, expandLink, forgetTab, getAlert, inspect, isExfil, leavePage, linkCheck, noteHop, noteUpgrade,
  onNavError, pageCheck, panelRelay, remember, scamCheck, senderHost, setAlert, siteVerdict, syncTrust, threatAlert, trustSession
} from "./nav.js";
import { badge, commitTab, flags, hostOf, isBlockPage, newTab, notify, ready, record, resetStats, saveStatsSoon, saveTabSoon, stats, tabs, thirdParty, undoTab } from "./state.js";
import { extRisk } from "./audit.js";

const WEB = { urls: ["http://*/*", "https://*/*", "ws://*/*", "wss://*/*"] };
const BLOCK_ERR = "net::ERR_BLOCKED_BY_CLIENT";
const quiet = (p) => Promise.resolve(p).catch((e) => console.warn(e));

// Les scripts injectés dans les pages ne doivent pas pouvoir lire ni modifier les réglages, même si une page parvenait à les détourner
for (const a of [chrome.storage.local, chrome.storage.session]) { try { a.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" })?.catch?.(() => {}); } catch {} }

// ================= Confidentialité du navigateur =================
async function setPriv(setting, value) {
  try {
    if (!setting || !setting.set) return;
    if (value === null) await setting.clear({}); else await setting.set({ value });
  } catch (e) { console.warn("privacy:", e); }
}
async function applyPrivacy(s) {
  const { websites: w, network: n, services: v } = chrome.privacy, h = s.enabled && s.hardenPrivacy;
  await setPriv(w.thirdPartyCookiesAllowed, s.enabled && s.blockThirdPartyCookies ? false : null);
  await setPriv(n.webRTCIPHandlingPolicy, h ? "disable_non_proxied_udp" : null);
  await setPriv(n.networkPredictionEnabled, h ? false : null);       // pas de connexion à un site avant d'avoir cliqué
  await setPriv(w.hyperlinkAuditingEnabled, h ? false : null);
  await setPriv(w.doNotTrackEnabled, h ? true : null);
  await setPriv(w.topicsEnabled, h ? false : null);
  await setPriv(w.fledgeEnabled, h ? false : null);
  await setPriv(w.adMeasurementEnabled, h ? false : null);
  await setPriv(w.relatedWebsiteSetsEnabled, h ? false : null);
  await setPriv(v && v.alternateErrorPagesEnabled, h ? false : null); // n'envoie pas à Google les adresses introuvables
}

async function autoCleanCookies() {
  const s = await getSettings();
  if (!s.enabled || !s.autoCleanCookies) return;
  const todo = (await getAllCookies()).filter((c) => !s.keepCookieDomains.some((k) => domainMatches(c.domain.replace(/^\./, ""), k)));
  const n = await removeCookies(todo);
  await ready;
  stats.cookiesDeleted += n;
  saveStatsSoon();
}

// ================= Pause temporaire =================
async function checkPause() {
  const s = await getSettings();
  if (!s.pausedUntil) return;
  if (s.pausedUntil <= Date.now()) await saveSettings({ enabled: true, pausedUntil: 0 }); // reprise
  else await chrome.alarms.create("resume", { when: s.pausedUntil + 500 });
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

// ================= Scripts injectés dans les pages =================
const patternOf = (d) => (/^[\d.]+$/.test(d) || d.startsWith("[") || !d.includes(".") ? "*://" + d + "/*" : "*://*." + d + "/*");
function wantedScripts(s) {
  if (!s.enabled) return [];
  const common = { matches: ["http://*/*", "https://*/*", "file:///*"], excludeMatches: s.siteExceptions.slice(0, 1000).map(patternOf), runAt: "document_start", allFrames: true, matchOriginAsFallback: true, persistAcrossSessions: true };
  return [
    s.fingerprintProtect && { id: "sv-fp", js: ["fp.js"], world: "MAIN", ...common },
    s.clipGuard && { id: "sv-clip", js: ["clip.js"], world: "MAIN", ...common },
    (s.pageGuard || s.clipGuard || s.linkGuard || s.scamGuard || s.exfilShield || s.appGuard) && { id: "sv-guard", js: s.clipGuard ? ["detect.js", "guard.js"] : ["guard.js"], world: "ISOLATED", ...common }
  ].filter(Boolean);
}
async function syncScripts(s) {
  const want = wantedScripts(s), cur = new Set((await chrome.scripting.getRegisteredContentScripts()).map((x) => x.id));
  const drop = [...cur].filter((id) => !want.some((w) => w.id === id));
  if (drop.length) await chrome.scripting.unregisterContentScripts({ ids: drop });
  for (const w of want) {
    try { await (cur.has(w.id) ? chrome.scripting.updateContentScripts([w]) : chrome.scripting.registerContentScripts([w])); }
    catch (e) { // exception mal formée : mieux vaut protéger partout que nulle part
      console.warn("script " + w.id + ":", e);
      const bare = { ...w, excludeMatches: [] };
      await quiet(cur.has(w.id) ? chrome.scripting.updateContentScripts([bare]) : chrome.scripting.registerContentScripts([bare]));
    }
  }
}

// ================= Synchronisation : applique les réglages =================
const sigs = { priv: "", scripts: "" };
let syncing = Promise.resolve();
function syncAll(force = false) {
  syncing = syncing.then(() => doSync(force)).catch((e) => console.warn("synchronisation:", e));
  return syncing;
}
async function doSync(force) {
  await ready;
  await checkPause();
  const s = await getSettings();
  flags.enabled = s.enabled; flags.paused = !!s.pausedUntil; flags.guard = s.enabled && s.guardDownloads;
  // Le plus rapide d'abord : scripts et réglages de Chrome, puis les règles réseau
  const scr = JSON.stringify(wantedScripts(s));
  if (force || scr !== sigs.scripts) { await syncScripts(s); sigs.scripts = scr; }
  const priv = JSON.stringify([s.enabled, s.blockThirdPartyCookies, s.hardenPrivacy]);
  if (force || priv !== sigs.priv) { await applyPrivacy(s); sigs.priv = priv; }
  await applyRules(force);
  if (!s.enabled || !s.restrictRisky) await clearRestrictions();
  try {
    await chrome.action.setBadgeBackgroundColor({ color: s.pausedUntil ? "#F5B94A" : "#2DD4BF" });
    await chrome.action.setBadgeTextColor?.({ color: "#0B1220" });
    await chrome.action.setBadgeText({ text: s.pausedUntil ? "II" : s.enabled ? "" : "OFF" });
  } catch {}
}

let syncTimer = 0;
chrome.storage.onChanged.addListener((ch, area) => {
  if (area !== "local" || !ch.settings) return;
  const n = ch.settings.newValue || {};
  flags.guard = (n.enabled ?? true) && (n.guardDownloads ?? true);
  clearTimeout(syncTimer);
  syncTimer = setTimeout(() => syncAll(), 300);
});

// ================= Démarrage, mises à jour, alarmes =================
function buildMenus() {
  chrome.contextMenus.removeAll(() => {
    void chrome.runtime.lastError;
    chrome.contextMenus.create({ id: "sv-link", title: "Analyser ce lien avec Sentinel Vertex", contexts: ["link"] }, () => void chrome.runtime.lastError);
    chrome.contextMenus.create({ id: "sv-text", title: "Cette commande est-elle dangereuse ?", contexts: ["selection"] }, () => void chrome.runtime.lastError);
  });
}
const ALARMS = { refresh: 180 };
async function ensureAlarms() {
  for (const old of ["refresh-lists", "refresh-phish"]) await chrome.alarms.clear(old);
  for (const [n, m] of Object.entries(ALARMS)) if (!(await chrome.alarms.get(n))) await chrome.alarms.create(n, { periodInMinutes: m, delayInMinutes: m });
}
ready.then(() => quiet(ensureAlarms()));
async function refreshAll(force) { const ok = await refreshStale(force); await applyRules(); return ok; }

chrome.runtime.onInstalled.addListener(async (d) => {
  buildMenus();
  await quiet(migrateSettings());
  await syncAll(true);
  await quiet(ensureAlarms());
  quiet(refreshAll(false));
  if (d.reason === "install") {
    const s = await getSettings();
    if (!s.welcomed) { await saveSettings({ welcomed: true }); quiet(chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") })); }
  }
});
chrome.runtime.onStartup.addListener(async () => {
  buildMenus();
  await quiet(migrateSettings());
  await quiet(clearRestrictions());
  await syncAll();
  await quiet(autoCleanCookies());
  await quiet(ensureAlarms());
  quiet(refreshAll(false));
});
chrome.alarms.onAlarm.addListener((a) => {
  if (a.name === "resume") quiet(checkPause());
  else if (a.name === "trust-expire") quiet(syncTrust());
  else if (a.name === "refresh" || a.name === "retry-lists") quiet(refreshAll(false));
});

// ================= Suivi des requêtes par onglet =================
const hidden = (d) => d.documentLifecycle === "prerender"; // page préchargée : pas encore affichée

chrome.webRequest.onBeforeRequest.addListener(async (d) => {
  if (d.tabId < 0 || hidden(d)) return;
  await ready;
  const host = hostOf(d.url);
  if (d.type === "main_frame") { newTab(d.tabId, host, d.url); badge(d.tabId); return; }
  const t = tabs.get(d.tabId);
  if (!t) return;
  t.total++;
  const e = thirdParty(t, host);
  if (e) e.n++;
  saveTabSoon(d.tabId);
}, WEB);

function noteBlocked(tabId, host) {
  const t = tabs.get(tabId);
  if (!t) return;
  t.blocked++;
  const e = thirdParty(t, host);
  if (e) e.blocked++;
  badge(tabId);
  saveTabSoon(tabId);
}

const threatHosts = new Map(); // hôte -> signalé ? (évite de relire les listes à chaque requête bloquée)
async function isThreatHost(host, url) {
  if (!threatHosts.has(host)) { if (threatHosts.size > 800) threatHosts.clear(); threatHosts.set(host, !!(await matchThreat(url).catch(() => null))); }
  return threatHosts.get(host);
}
chrome.webRequest.onErrorOccurred.addListener(async (d) => {
  if (d.error !== BLOCK_ERR || hidden(d)) return;
  await ready;
  const host = hostOf(d.url), from = hostOf(d.initiator || "");
  if (isExfil(d.url)) { record("exfil", from || host, d.tabId); if (d.tabId >= 0) { noteBlocked(d.tabId, host); quiet(exfilAlert(d.tabId, d.url)); } return; }
  if (isPrivateHost(host) && from && !isPrivateHost(from)) record("lan", from, d.tabId);
  else if (/^(?:http|ws):/.test(d.url)) record("http", host, d.tabId);
  else record((await isThreatHost(host, d.url)) ? "phish" : "ads", host, d.tabId);
  if (d.tabId >= 0) noteBlocked(d.tabId, host);
}, WEB);

chrome.webRequest.onBeforeRedirect.addListener(async (d) => {
  if (d.tabId < 0) { noteHop(d); return; }
  if (d.type !== "main_frame" || hidden(d)) return;
  await ready;
  const host = hostOf(d.url);
  if (!isBlockPage(d.redirectUrl)) {
    noteUpgrade(d.tabId, d.url, d.redirectUrl);
    let cleaned = false;
    try { // lien nettoyé par la règle « paramètres de suivi » : même page, moins de paramètres
      const a = new URL(d.url), b = new URL(d.redirectUrl);
      cleaned = a.origin === b.origin && a.pathname === b.pathname && [...b.searchParams].length < [...a.searchParams].length && [...a.searchParams.keys()].some((k) => TRACK_PARAMS.includes(k));
    } catch {}
    if (cleaned) record("clean", host, d.tabId); else quiet(inspect(d.tabId, d.redirectUrl, "hop")); // la cible est jugée avant d'être contactée
    return;
  }
  const why = new URL(d.redirectUrl).searchParams.get("reason");
  if (why === "threat") { await setAlert(d.tabId, await threatAlert(d.url)); record("phish", host, d.tabId); return; }
  await setAlert(d.tabId, { reason: why === "http" ? "http" : "ads", url: d.url, host, findings: [] });
  record(why === "http" ? "http" : "ads", host, d.tabId);
  noteBlocked(d.tabId, host);
}, { urls: ["http://*/*", "https://*/*"] });

// En-têtes de sécurité de la page (affichés dans la fenêtre de l'extension)
const HDR = new Set(["strict-transport-security", "content-security-policy", "content-security-policy-report-only", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy", "server", "x-powered-by", "x-aspnet-version", "set-cookie"]);
chrome.webRequest.onHeadersReceived.addListener(async (d) => {
  if (d.tabId < 0 || hidden(d) || (d.statusCode >= 300 && d.statusCode < 400)) return;
  await ready;
  const t = tabs.get(d.tabId), host = hostOf(d.url);
  if (!t || t.host !== host) return;
  const h = {};
  for (const x of d.responseHeaders || []) { const n = x.name.toLowerCase(); if (HDR.has(n)) (h[n] ||= []).push(n === "set-cookie" ? String(x.value || "").replace(/=[^;]*/, "=") : String(x.value || "").slice(0, 3000)); } // la valeur des cookies n'est jamais conservée
  t.hdr = h;
  saveTabSoon(d.tabId);
}, { urls: ["http://*/*", "https://*/*"], types: ["main_frame"] }, ["responseHeaders", "extraHeaders"]);

const isTop = (d) => d.frameId === 0 && !hidden(d), isWeb = (u) => /^https?:/i.test(u || "");
// La page a changé : le relevé de l'onglet doit être celui du site affiché (retour en arrière et page préchargée n'envoient aucune requête)
function settle(id, url) {
  const host = hostOf(url), t = tabs.get(id);
  if (!t || t.host !== host) { newTab(id, host, url); badge(id); } else t.url = url;
  commitTab(id);
}
chrome.webNavigation.onBeforeNavigate.addListener((d) => { if (isTop(d) && isWeb(d.url)) quiet(inspect(d.tabId, d.url, "start")); });
chrome.webNavigation.onCommitted.addListener(async (d) => {
  if (!isTop(d)) return;
  await ready;
  if (isWeb(d.url)) { settle(d.tabId, d.url); quiet(inspect(d.tabId, d.url, "commit")); } else commitTab(d.tabId);
});
chrome.webNavigation.onErrorOccurred.addListener(async (d) => {
  if (!isTop(d) || !isWeb(d.url)) return;
  await ready;
  if (d.error === "net::ERR_ABORTED") undoTab(d.tabId, d.url); else commitTab(d.tabId); // téléchargement ou annulation : l'ancienne page reste affichée
  quiet(onNavError(d.tabId, d.url, d.error));
});
chrome.tabs.onUpdated.addListener(async (id, c) => { // page préchargée qui devient visible
  if (!isWeb(c.url)) return;
  await ready;
  settle(id, c.url); quiet(inspect(id, c.url, "commit"));
});
chrome.tabs.onRemoved.addListener(forgetTab);

// ================= Menu clic droit et raccourci clavier =================
chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId === "sv-link" && info.linkUrl) quiet(analyzeLink(info.linkUrl));
  if (info.menuItemId === "sv-text" && info.selectionText) {
    const r = globalThis.svDetectCommand(info.selectionText);
    notify("Sentinel Vertex — commande analysée", !r ? "Rien de dangereux reconnu dans ce texte. Ne collez que des commandes que vous comprenez." : (r.level === "critical" ? "DANGER : " : "Prudence : ") + r.why.slice(0, 2).join(" · ") + ".");
  }
});
chrome.commands.onCommand.addListener(async (cmd) => {
  if (cmd !== "toggle-protection") return;
  const s = await getSettings();
  if (s.enabled) await pauseFor(60); else await resumeNow();
  notify("Sentinel Vertex", s.enabled ? "Protection en pause pendant 1 heure." : "Protection réactivée.", "sv-pause");
});

// ================= Surveillance des autres extensions (autorisation facultative) =================
let watching = false;
function watchExtensions() {
  if (watching || !chrome.management?.onInstalled) return;
  watching = true;
  chrome.management.onInstalled.addListener((e) => {
    if (e.id === chrome.runtime.id || e.type !== "extension") return;
    const r = extRisk(e);
    if (r.level !== "ok") notify("Extension installée ou mise à jour : " + e.name, "Elle " + (r.reasons.slice(0, 2).join(" et ") || "a des droits étendus") + ". Si vous ne l’avez pas voulu, retirez-la.", "sv-ext-" + e.id);
  });
}
watchExtensions();
chrome.permissions.onAdded.addListener(watchExtensions);

// ================= Messages =================
// Venant d'une page web (guard.js) : seulement ces demandes-là, et l'adresse est celle donnée par le navigateur
const FROM_PAGE = {
  "page:check": pageCheck, "clip:check": clipCheck, "link:check": linkCheck, "scam:check": scamCheck, "app:check": appCheck, "panel:relay": panelRelay,
  "clip:swap": (m, sender) => { record("swap", senderHost(sender), sender.tab.id); return { ok: true }; },
  "app:override": (m, sender) => remember("appOk", senderHost(sender)),
  "clip:override": (m, sender) => remember("clipOk", senderHost(sender)),
  "page:dismiss": (m, sender) => remember("pageOk", senderHost(sender)),
  "page:leave": (m, sender) => leavePage(sender.tab.id, sender.tab.windowId)
};
// Venant des pages de l'extension
const FROM_EXT = {
  "stats:get": () => stats,
  "stats:add": (m) => { if (m.key === "cookiesDeleted") { stats.cookiesDeleted += Math.max(0, Number(m.n) || 0); saveStatsSoon(); } return { ok: true }; },
  "stats:reset": async () => { await resetStats(); return { ok: true }; },
  "tab:info": (m) => tabs.get(Number(m.tabId)) || null,
  "rules:apply": () => applyRules(true),
  "lists:refresh": async (m) => { const r = await refreshLists({ url: m.url || null, force: true }); await applyRules(); return r; },
  "feeds:refresh": async (m) => { const r = await refreshFeeds({ id: m.id || null, force: !!m.force }); await applyRules(); return r; },
  "site:toggle": async (m) => {
    const h = normalizeHost(m.host);
    if (!h) return { ok: false };
    await updateSettings((s) => { const set = new Set(s.siteExceptions); if (m.disabled) set.add(h); else set.delete(h); return { siteExceptions: [...set] }; });
    await syncAll();
    return { ok: true };
  },
  "download:info": (m) => downloadInfo(Number(m.id)),
  "download:verify": (m) => verifyDownload(Number(m.id), m.code),
  "download:deny": async (m) => { await denyDownload(Number(m.id), "refusé par l'utilisateur"); return { ok: true }; },
  "download:hash": (m) => hashDownload(Number(m.id)),
  "download:expect": (m) => expectOwn(m.url, m.name),
  "dllog:get": async () => (await chrome.storage.session.get("dlLog")).dlLog || [],
  "verdict:get": (m) => siteVerdict(String(m.url || ""), m.tabId),
  "link:expand": (m) => expandLink(String(m.url || "")),
  "pause:set": (m) => pauseFor(Math.min(1440, Math.max(1, Number(m.minutes) || 15))),
  "pause:clear": resumeNow,
  "settings:import": async (m) => { const clean = sanitizeSettings(m.settings); await saveSettings(clean); await syncAll(); quiet(refreshAll(true)); return { ok: true, n: Object.keys(clean).length }; }
};
// Venant de la page d'avertissement : elle n'agit que sur ce qui a VRAIMENT été bloqué dans son propre onglet
const FROM_BLOCK = {
  "alert:get": (m, sender) => getAlert(sender.tab.id),
  "page:leave": (m, sender) => leavePage(sender.tab.id, sender.tab.windowId),
  "alert:continue": async (m, sender) => {
    const a = await getAlert(sender.tab.id);
    if (!a || !a.host) return { ok: false };
    if (a.reason === "http" || a.reason === "nohttps") await allowHttpSession(a.host);
    else if (a.reason === "ads") { const d = normalizeDomain(a.host); if (!d) return { ok: false }; await updateSettings((s) => (s.allowDomains.includes(d) ? {} : { allowDomains: [...s.allowDomains, d] })); await applyRules(); }
    else await trustSession(a.host);
    return { ok: true, url: a.url };
  }
};

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (sender.id !== chrome.runtime.id || !msg || typeof msg.type !== "string") return false;
  const own = String(sender.origin || sender.url || "").startsWith("chrome-extension://"); // donné par le navigateur : une page web ne peut pas l'imiter
  const table = !own ? FROM_PAGE : sender.tab && isBlockPage(sender.url) ? FROM_BLOCK : FROM_EXT;
  if (!Object.hasOwn(table, msg.type) || (table !== FROM_EXT && !sender.tab)) { reply({ error: "refusé" }); return false; }
  ready.then(() => table[msg.type](msg, sender)).then((r) => reply(r ?? null), (e) => { console.warn(msg.type, e); reply({ error: String(e && e.message || e) }); });
  return true;
});
