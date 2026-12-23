// Navigation : contrôle de chaque adresse ouverte (y compris après redirection), confiance temporaire, alertes, jugement des pages
import { getSettings, loadPopular, domainMatches, plural } from "./lib.js";
import { analyzeUrl, registrable, isAlerting, isPrivateHost } from "./analysis.js";
import { matchThreat, THREAT_TEXT } from "./lists.js";
import { judgePage, judgeLink, judgeLocal, judgeScam, gradeHeaders, tidyFacts, INNER_PATH } from "./page.js";
import { setSessionAllow } from "./rules.js";
import { BRANDS } from "./brands.js";
import { domainAge, shouldCheckAge } from "./rdap.js";
import { unwrapLink } from "./tools.js";
import { BLOCK_PAGE, hostOf, isPrivateTab, makeLock, notify, once, ready, record, saveTabSoon, shownTab, tabs } from "./state.js";

const HOUR = 3600e3;
const lock = makeLock();
const sGet = async (k, def) => { const o = await chrome.storage.session.get(k); return o[k] ?? def; };

// ================= Confiance =================
const inList = (list, host) => list.some((t) => domainMatches(host, t));
// « Continuer quand même » : valable jusqu'à la fermeture du navigateur, 2 h au maximum, jamais définitif
async function liveMap(key) {
  const m = await sGet(key, {}), now = Date.now();
  for (const k of Object.keys(m)) if (m[k] < now) delete m[k];
  return m;
}
export async function isTrusted(host, s) {
  return inList(s.trustedHosts, host) || inList(Object.keys(await liveMap("sessionTrust")), host);
}
const isExempt = (host, s) => inList(s.siteExceptions, host);
function grant(key, kind, host) {
  return lock(async () => {
    const m = await liveMap(key);
    m[host] = Date.now() + 2 * HOUR;
    await chrome.storage.session.set({ [key]: m });
    await chrome.alarms.create("trust-expire", { delayInMinutes: 121 });
    return setSessionAllow(kind, Object.keys(m));
  });
}
export const trustSession = (host) => grant("sessionTrust", "trust", host);
export const allowHttpSession = (host) => grant("sessionHttp", "http", host);
export const syncTrust = () => lock(async () => {
  const [a, b] = [await liveMap("sessionTrust"), await liveMap("sessionHttp")];
  await chrome.storage.session.set({ sessionTrust: a, sessionHttp: b });
  await setSessionAllow("trust", Object.keys(a)); await setSessionAllow("http", Object.keys(b));
  const next = Math.min(...Object.values(a), ...Object.values(b));
  if (Number.isFinite(next)) await chrome.alarms.create("trust-expire", { when: next + 1000 });
});
// Page d'un appareil local ouverte par l'utilisateur : elle peut dialoguer avec d'autres appareils locaux
const allowLan = (host) => lock(async () => {
  const l = await sGet("lanHosts", []);
  if (l.includes(host)) return;
  l.push(host); if (l.length > 100) l.shift();
  await chrome.storage.session.set({ lanHosts: l });
  await setSessionAllow("lan", l);
});

// ================= Alertes plein écran =================
export const getAlert = async (tabId) => sGet("alert:" + tabId, null);
export const setAlert = (tabId, alert) => chrome.storage.session.set({ ["alert:" + tabId]: { t: Date.now(), ...alert } });
const officialOf = (key) => BRANDS.find((b) => b.k === key)?.domains[0] || "";
// La page est prévenue juste avant : guard.js neutralise ses « Voulez-vous vraiment quitter ce site ? »
const release = (tabId) => once(250, chrome.tabs.sendMessage(tabId, { type: "guard:leaving" }).catch(() => null), null);
async function warnTab(tabId, alert) {
  await setAlert(tabId, alert);
  await release(tabId);
  try { await chrome.tabs.update(tabId, { url: BLOCK_PAGE + "?reason=" + alert.reason }); return true; } catch { return false; } // onglet fermé entre-temps
}
export async function threatAlert(url, s) {
  const m = await matchThreat(url, s);
  const [title, text] = THREAT_TEXT[m ? m.kind : "phish"];
  return { reason: "threat", kind: m ? m.kind : "phish", url, host: hostOf(url), findings: [{ level: m && m.kind === "suspect" ? "high" : "critical", title, detail: text + (m ? ` Source : ${m.name}.` : "") }] };
}

// ================= Contrôle de chaque adresse =================
const seen = new Map(); // onglet -> { url, quick, age }
export const forgetTab = (id) => { seen.delete(id); upgrades.delete(id); chrome.storage.session.remove(["up:" + id, "alert:" + id]).catch(() => {}); };

// étape : "start" (départ), "hop" (redirection : la cible n'a pas encore été contactée), "commit" (page affichée)
export async function inspect(tabId, url, phase) {
  if (tabId < 0 || !/^https?:/i.test(url)) return;
  let e = seen.get(tabId);
  if (!e || e.url !== url || phase === "start") { e = { url, quick: false, age: false }; seen.set(tabId, e); }
  const quick = !e.quick, age = phase !== "hop" && !e.age;
  if (!quick && !age) return;
  e.quick = true; if (age) e.age = true;
  await ready;
  const s = await getSettings(), host = hostOf(url);
  if (!s.enabled || !host) return;
  if (isPrivateHost(host)) { if (phase !== "hop" && s.lanShield) await allowLan(host); return; }
  if (await isTrusted(host, s)) return;
  const popular = await loadPopular(), a = analyzeUrl(url, { popular });

  if (quick) {
    if (s.phishProtection && (await matchThreat(url, s))) {
      const prior = await getAlert(tabId);
      if (prior && prior.url === url && Date.now() - prior.t < 5000) return; // déjà bloqué par une règle réseau
      record("phish", host, tabId);
      await warnTab(tabId, await threatAlert(url, s));
      return;
    }
    if (s.lookalikeAlerts && isAlerting(a.findings)) {
      record("lookalike", host, tabId);
      await warnTab(tabId, { reason: "lookalike", url, host, findings: a.findings, official: officialOf(a.findings.find((f) => f.brand)?.brand) });
      return;
    }
  }
  if (!age) return;
  const reg = registrable(host), doubt = a.findings.find((f) => f.level === "medium");
  if (doubt && s.restrictRisky) restrictSite(host);
  if (!s.domainAgeCheck || !shouldCheckAge(host, reg, popular)) return;
  const d = await domainAge(reg.domain, isPrivateTab(tabId));
  if (!d) return;
  // Une marque dans l'adresse d'un site de moins de six mois : le doute devient une alerte
  const brandy = s.lookalikeAlerts && doubt && doubt.brand && d.days < 180;
  if (d.days >= s.youngDays && !brandy) return;
  if (s.restrictRisky) restrictSite(host);
  let cur = "";
  try { const tab = await chrome.tabs.get(tabId); cur = tab.pendingUrl || tab.url || ""; } catch { return; }
  if (hostOf(cur) !== host || (await isTrusted(host, s))) return; // l'utilisateur est déjà ailleurs
  record("young", host, tabId);
  await warnTab(tabId, {
    reason: "young", url, host, ageDays: d.days,
    findings: [{ level: "high", title: `Domaine enregistré il y a ${plural(d.days, "jour")}`, detail: `« ${reg.domain} » est très récent. Les sites frauduleux utilisent souvent des domaines créés quelques jours avant leur campagne.` }, ...(brandy ? [doubt] : [])]
  });
}

// ================= HTTPS automatique : que faire quand le site ne le propose pas ? =================
const upgrades = new Map();
export function noteUpgrade(tabId, from, to) {
  try {
    const a = new URL(from), b = new URL(to);
    if (a.protocol !== "http:" || b.protocol !== "https:" || a.host !== b.host) return;
    const u = { http: from, https: to, t: Date.now() };
    upgrades.set(tabId, u);
    chrome.storage.session.set({ ["up:" + tabId]: u }).catch(() => {}); // si le service worker s'endort pendant une connexion lente
  } catch {}
}
// Toute panne de connexion compte, sauf celles qui n'ont rien à voir avec HTTPS (pas de réseau, nom inexistant, page abandonnée ou bloquée)
const OTHER_ERROR = /ERR_(?:ABORTED|BLOCKED_|NAME_|DNS_|INTERNET_DISCONNECTED|NETWORK_|PROXY_|NO_SUPPORTED_PROXIES|MANDATORY_PROXY|TOO_MANY_REDIRECTS|UNSAFE_PORT|INVALID_|DISALLOWED_|UNKNOWN_URL|FILE_|CACHE_|OUT_OF_MEMORY|INSUFFICIENT)/;
export async function onNavError(tabId, url, error) {
  await ready;
  const u = upgrades.get(tabId) || (await sGet("up:" + tabId, null));
  if (!u || Date.now() - u.t > 90000 || hostOf(u.https) !== hostOf(url) || !/^net::ERR_/.test(error || "") || OTHER_ERROR.test(error)) return;
  upgrades.delete(tabId); chrome.storage.session.remove("up:" + tabId).catch(() => {});
  const s = await getSettings();
  if (!s.enabled || !s.blockHttp || s.httpMode !== "upgrade") return;
  record("http", hostOf(url), tabId);
  await warnTab(tabId, { reason: "nohttps", url: u.http, host: hostOf(url), findings: [], note: /CERT|SSL/.test(error) ? "Son certificat de sécurité est invalide ou absent." : "Il ne répond pas en version sécurisée." });
}

// ================= Verdict complet (fenêtre de l'extension, outils) =================
export async function siteVerdict(url, tabId) {
  const s = await getSettings(), host = hostOf(url), empty = { host: "", findings: [], phish: null, threat: null, age: null, ageState: "skipped", popular: false, trusted: false };
  if (!host || !/^https?:/i.test(url)) return empty;
  const popular = await loadPopular(), reg = registrable(host), trusted = await isTrusted(host, s);
  const threat = await matchThreat(url, s), a = analyzeUrl(url, { popular });
  let age = null, ageState = "skipped";
  if (s.domainAgeCheck && shouldCheckAge(host, reg, popular)) {
    try { age = await once(9000, domainAge(reg.domain, tabId != null && isPrivateTab(tabId)), null); ageState = age ? "ok" : "unknown"; } catch { ageState = "unknown"; }
  }
  const t = tabId != null ? tabs.get(tabId) : null;
  return {
    host, domain: reg.domain, hosted: reg.hosted, local: isPrivateHost(host), popular: !reg.hosted && popular.has(reg.domain), common: !reg.hosted && popular.common(reg.domain), trusted,
    phish: threat ? threat.name : null, threat, findings: a.findings, age, ageState, youngDays: s.youngDays,
    headers: t && t.hdr && t.host === host ? gradeHeaders(t.hdr, { https: url.startsWith("https:") }) : null, page: t && t.host === host ? t.warn || null : null
  };
}

// ================= Messages des pages (guard.js) =================
// L'adresse vient toujours du navigateur (sender), jamais du message : une page ne peut pas se faire passer pour une autre
function pageOf(sender) {
  const own = hostOf(sender.origin || "") || hostOf(sender.url || "");
  return own || hostOf(sender.tab?.url || ""); // cadres about:blank ou isolés : la page qui les contient
}
// Domaines très connus où chacun publie sa propre page : leur réputation ne dit rien de l'auteur
const OPEN_PAGES = new Set(["googleusercontent.com", "free.fr"]);
const isKnown = (reg, popular) => !reg.hosted && !OPEN_PAGES.has(reg.domain) && (popular.has(reg.domain) || popular.common(reg.domain));
const LOCAL_FILE = "fichier local", isLan = (h) => h !== LOCAL_FILE && isPrivateHost(h), isFile = (sender) => /^file:/i.test(sender.url || sender.tab?.url || ""); // pièce jointe HTML ouverte depuis le disque
const tabFrame = (id, msg) => chrome.tabs.sendMessage(id, msg, { frameId: 0 }).catch(() => null);

// Avertissement demandé par un petit cadre : affiché par la page principale, seule assez grande
export function panelRelay(msg, sender) {
  const p = msg.spec, str = (x, n) => String(x ?? "").slice(0, n);
  if (!sender.frameId || !p || !Array.isArray(p.buttons)) return null;
  return tabFrame(sender.tab.id, { type: "guard:panel", spec: {
    mode: p.mode === "modal" ? "modal" : "bar", tone: p.tone === "bad" ? "bad" : "warn", title: str(p.title, 120), text: str(p.text, 500), list: (Array.isArray(p.list) ? p.list : []).slice(0, 5).map((x) => str(x, 300)), code: str(p.code, 600),
    buttons: p.buttons.slice(0, 3).map((b) => ({ id: str(b.id, 10), text: str(b.text, 40), cls: str(b.cls, 10) }))
  } });
}

export async function pageCheck(msg, sender) {
  const s = await getSettings(), host = pageOf(sender), tabId = sender.tab.id, none = { level: "none" };
  if (!s.enabled || !msg.f || typeof msg.f !== "object") return none;
  if (!host) {
    const r = isFile(sender) && s.pageGuard ? judgeLocal(tidyFacts(msg.f)) : none;
    if (r.level !== "none") record("fakelogin", LOCAL_FILE, tabId);
    return r;
  }
  const f = tidyFacts(msg.f), t = tabs.get(tabId);
  if (t) { t.login = true; saveTabSoon(tabId); }
  if (!s.pageGuard || isExempt(host, s) || (await isTrusted(host, s)) || (await liveMap("pageOk"))[host]) return none;
  const popular = await loadPopular(), reg = registrable(host), open = OPEN_PAGES.has(reg.domain);
  if (!open && !reg.hosted && popular.has(reg.domain) && !INNER_PATH.test(f.path)) return { ...none, known: true };
  const ar = registrable(hostOf(f.action) || host), findings = analyzeUrl("https://" + host + "/", { popular }).findings;
  const ctx = { host, open, common: !open && !reg.hosted && popular.common(reg.domain), findings, youngDays: s.youngDays, actionKnown: !ar.hosted && (popular.has(ar.domain) || popular.common(ar.domain)), age: null };
  let r = judgePage(f, ctx);
  // L'âge peut innocenter (vieux site) ou accabler (site d'hier) : on l'attend, sauf si le reste suffit déjà
  if (r.score < 11 && s.domainAgeCheck && shouldCheckAge(host, reg, popular)) {
    const age = await once(5000, domainAge(reg.domain, isPrivateTab(tabId)).catch(() => null), null);
    if (age) r = judgePage(f, { ...ctx, age: age.days });
  }
  if (r.level === "none") return none;
  record("fakelogin", host, tabId);
  if (t) { t.warn = { level: r.level, brand: r.brand }; saveTabSoon(tabId); }
  if (s.restrictRisky) restrictSite(host);
  if (r.level === "critical") {
    const url = sender.tab.url || sender.url || "";
    await warnTab(tabId, { reason: "fakelogin", url, host: hostOf(url) || host, brand: r.brand, official: officialOf(r.key), findings: r.reasons.map((x, i) => ({ level: i ? "high" : "critical", title: x, detail: "" })) });
    return { level: "critical", left: true };
  }
  if (sender.frameId) tabFrame(tabId, { type: "guard:warn", brand: r.brand, reasons: r.reasons });
  return { level: r.level, brand: r.brand, reasons: r.reasons };
}

export async function clipCheck(msg, sender) {
  const s = await getSettings(), host = pageOf(sender) || (isFile(sender) ? LOCAL_FILE : ""), tabId = sender.tab.id;
  if (!s.enabled || !s.clipGuard || !host || isExempt(host, s) || isLan(host) || (await isTrusted(host, s))) return { allow: true };
  const popular = await loadPopular(), known = isKnown(registrable(host), popular), instr = Number(msg.instr) || 0;
  // Site inconnu qui explique d'appuyer sur Windows+R après avoir copié une commande : c'est l'attaque, sans aucun doute.
  // Site connu : il faut en plus un faux « vérifiez que vous êtes humain ». Il a alors très probablement été piraté.
  const trap = msg.lure === true || instr >= (known ? 2 : 1);
  if (!trap && known) return { allow: true };                                        // documentation d'outils de développement
  if (!trap && msg.level !== "critical" && (await liveMap("clipOk"))[host]) return { allow: true };
  record("clickfix", host, tabId);
  if (!trap) return { allow: false };
  if (known) return { allow: false, hacked: true };
  const url = sender.tab.url || sender.url || "", why = (Array.isArray(msg.why) ? msg.why : []).slice(0, 4).map((x) => String(x).slice(0, 200));
  if (s.restrictRisky) restrictSite(host);
  await warnTab(tabId, { reason: "clickfix", url, host: hostOf(url) || host, code: String(msg.text || "").slice(0, 600), findings: why.map((x, i) => ({ level: i ? "high" : "critical", title: x, detail: "" })) });
  return { allow: false, left: true };
}

export async function linkCheck(msg, sender) {
  const s = await getSettings(), page = pageOf(sender) || (isFile(sender) ? LOCAL_FILE : ""), ok = { ok: true };
  if (!s.enabled || !s.linkGuard || !page || isExempt(page, s)) return ok;
  const real = unwrapLink(String(msg.href || "").slice(0, 8000)), target = hostOf(real), shown = hostOf("https://" + String(msg.shown || "").slice(0, 253));
  if (!target || !shown || (await isTrusted(target, s))) return ok;
  const popular = await loadPopular(), f = analyzeUrl(real, { popular }).findings, threat = await matchThreat(real, s);
  const r = judgeLink(shown, target, page, { known: (d) => popular.has(d) || popular.common(d), suspicious: !!threat || isAlerting(f) });
  if (!r) return ok;
  record("link", target, sender.tab.id);
  return { ok: false, ...r, reasons: [threat ? "Ce site figure dans une liste de sites dangereux." : "", ...f.filter((x) => x.level !== "info").map((x) => x.title + ".")].filter(Boolean) };
}

export async function scamCheck(msg, sender) {
  const s = await getSettings(), host = pageOf(sender) || (isFile(sender) ? LOCAL_FILE : ""), tabId = sender.tab.id, none = { level: "none" };
  if (!s.enabled || !s.scamGuard || !host || isLan(host) || isExempt(host, s) || (await isTrusted(host, s)) || (await liveMap("pageOk"))[host]) return none;
  if (isKnown(registrable(host), await loadPopular())) return { ...none, known: true };
  const r = judgeScam(String(msg.text || "").slice(0, 12000), { fullscreen: msg.full === true, front: String(msg.front || "").slice(0, 4000), official: msg.official === true });
  if (r.level === "none") return none;
  record(r.kind === "clickfix" ? "clickfix" : "scam", host, tabId);
  if (s.restrictRisky) restrictSite(host);
  if (r.level === "critical") {
    const url = sender.tab.url || "";
    await warnTab(tabId, { reason: r.kind === "clickfix" ? "clickfix" : "scam", url, host: hostOf(url) || host, findings: r.reasons.map((x, i) => ({ level: i ? "high" : "critical", title: x, detail: "" })) });
    return { ...r, left: true };
  }
  if (sender.frameId) tabFrame(tabId, { type: "guard:scam", kind: r.kind, reasons: r.reasons }); // cadre : la page principale affiche l'avertissement
  return r;
}

// Un site veut lancer un programme de l'ordinateur (guard.js l'a déjà arrêté et demande quoi faire)
export async function appCheck(msg, sender) {
  const s = await getSettings(), host = pageOf(sender) || (isFile(sender) ? LOCAL_FILE : ""), tabId = sender.tab.id, attack = msg.kind === "attack";
  if (!s.enabled || !s.appGuard || !host || isExempt(host, s) || (await isTrusted(host, s))) return { allow: true };
  if (!attack) {
    if (isLan(host) || isKnown(registrable(host), await loadPopular()) || (await liveMap("appOk"))[host]) return { allow: true };
  }
  record("app", host, tabId);
  if (attack && s.restrictRisky) restrictSite(host);
  return { allow: false };
}

// Page fermée à la demande de l'utilisateur : on ne « recule » pas, la page précédente peut être celle qui a mené au piège
export async function leavePage(tabId, windowId) {
  try {
    const list = await chrome.tabs.query({ windowId });
    if (list.length < 2) await chrome.tabs.create({ windowId });
    await chrome.tabs.remove(tabId);
  } catch {}
  return { ok: true };
}
export const remember = (key, host) => lock(async () => { const m = await liveMap(key); if (host) m[host] = Date.now() + 12 * HOUR; await chrome.storage.session.set({ [key]: m }); return { ok: true }; });
export const senderHost = pageOf;

// ================= Envoi de données vers un robot Telegram ou un salon Discord (bloqué par une règle réseau) =================
const EXFIL = /^https?:\/\/(?:[\w-]+\.)?(?:api\.telegram\.org\/bot|discord(?:app)?\.com\/api\/webhooks\/)/i;
export const isExfil = (url) => EXFIL.test(url);
export async function exfilAlert(tabId, url) {
  const t = shownTab(tabId); // un formulaire envoyé directement au robot change d'adresse : la page visible est la précédente
  if (!t || t.exfil) return;
  t.exfil = true; saveTabSoon(tabId);
  const where = /telegram/i.test(url) ? "un robot Telegram" : "un salon Discord";
  if (t.login || t !== tabs.get(tabId)) {
    await warnTab(tabId, { reason: "exfil", url: t.url, host: t.host, findings: [{ level: "critical", title: `Cette page a tenté d’envoyer des données à ${where}`, detail: "C’est la méthode la plus courante des pages de hameçonnage pour récupérer les mots de passe. L’envoi a été bloqué. Si vous avez déjà saisi un mot de passe ici, changez-le tout de suite." }] });
  } else tabFrame(tabId, { type: "guard:alert", title: "Envoi de données bloqué", text: `Cette page a tenté d’envoyer des informations à ${where}.`, list: ["Sur un site honnête, cela peut empêcher un formulaire de contact de fonctionner : dans ce cas, désactivez la protection pour ce site depuis la fenêtre de l’extension."] });
}

// ================= Sites douteux : autorisations sensibles refusées d'office (autorisation facultative « contentSettings ») =================
const RISKY_SETTINGS = ["notifications", "camera", "microphone", "location", "popups", "automaticDownloads"];
export async function restrictSite(host) {
  const cs = chrome.contentSettings;
  if (!cs || !host || isPrivateHost(host)) return;
  const done = await sGet("restricted", []);
  if (done.includes(host)) return;
  await chrome.storage.session.set({ restricted: [...done, host].slice(-300) });
  for (const k of RISKY_SETTINGS) for (const scheme of ["https", "http"]) { try { await cs[k]?.set({ primaryPattern: `${scheme}://${host}/*`, setting: "block" }); } catch {} }
}
export async function clearRestrictions() {
  if (!chrome.contentSettings) return;
  for (const k of RISKY_SETTINGS) { try { await chrome.contentSettings[k]?.clear({}); } catch {} }
  await chrome.storage.session.set({ restricted: [] });
}

// ================= Analyse d'un lien sans l'ouvrir =================
export function verdictSummary(v) {
  if (!v || !v.host) return { level: "info", text: "Adresse non analysable." };
  if (v.threat) return { level: "bad", text: THREAT_TEXT[v.threat.kind][0] + " (" + v.threat.name + "). Ne l’ouvrez pas." };
  const bad = v.findings.filter((f) => f.level === "critical" || f.level === "high");
  if (bad.length) return { level: "bad", text: bad.map((f) => f.title).slice(0, 2).join(" · ") };
  if (v.age && v.age.days < v.youngDays) return { level: "bad", text: `Domaine enregistré il y a ${plural(v.age.days, "jour")}.` };
  const mid = v.findings.filter((f) => f.level === "medium");
  if (mid.length) return { level: "warn", text: mid[0].title };
  return { level: "ok", text: "Rien de suspect détecté sur " + v.host + "." };
}
export async function analyzeLink(url) {
  await ready;
  const real = unwrapLink(String(url));
  const v = await siteVerdict(real).catch(() => null), sum = verdictSummary(v);
  notify("Sentinel Vertex — lien analysé", (real !== url && v && v.host ? "Mène à " + v.host + ". " : "") + sum.text);
  return { ...sum, host: v && v.host, url: real };
}

// Suit les redirections d'un lien court depuis l'extension, sans cookies et sans rien afficher
const hops = new Map();
export function noteHop(d) { const h = hops.get(d.url); if (h) { h.list.push(d.redirectUrl); hops.set(d.redirectUrl, h); } }
export async function expandLink(url) {
  let u;
  try { u = new URL(url); } catch { return { error: "Adresse invalide." }; }
  if (!/^https?:$/.test(u.protocol)) return { error: "Adresse invalide." };
  if (isPrivateHost(u.hostname)) return { error: "Adresse du réseau local." };
  const h = { list: [] }, ac = new AbortController(), t = setTimeout(() => ac.abort(), 12000);
  hops.set(u.href, h);
  let error = "", final = u.href;
  try {
    const r = await fetch(u.href, { signal: ac.signal, credentials: "omit", referrerPolicy: "no-referrer", cache: "no-store", redirect: "follow" });
    final = r.url || final;
    r.body?.cancel().catch(() => {});
  } catch { error = "Le dernier site de la chaîne n’a pas répondu ou a été bloqué."; }
  finally { clearTimeout(t); }
  await new Promise((r) => setTimeout(r, 150)); // dernières notifications de redirection
  for (const [k, v] of hops) if (v === h) hops.delete(k);
  const chain = [u.href, ...h.list];
  if (!error && chain[chain.length - 1] !== final) chain.push(final);
  return { chain: chain.slice(0, 20), final: unwrapLink(chain[chain.length - 1]), error };
}

