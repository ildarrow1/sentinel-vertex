// Protection des téléchargements
// Principe « tout est refusé par défaut », en plusieurs couches indépendantes :
//  1. RETENUE : Chrome attend notre réponse avant de choisir l'emplacement du fichier (onDeterminingFilename).
//     On ne répond qu'après la saisie du bon code : aucun fichier n'est écrit d'ici là.
//  2. QUARANTAINE : si malgré tout Chrome relâche le téléchargement, le premier signe (chemin du fichier choisi,
//     état « terminé ») déclenche l'annulation ET la suppression du fichier. Une surveillance toutes les
//     1,5 s double les événements de Chrome. Chaque décision est revérifiée sous verrou : un téléchargement
//     déjà autorisé ne peut jamais être détruit par erreur.
//  3. RELANCE : un téléchargement mis en quarantaine peut être relancé proprement après saisie du bon code.
//  4. EXPIRATION : sans code dans les 2 minutes (1 minute en file d'attente), la demande est refusée.
//  5. ANTI-DOUBLON : la page déclenche deux fois le même fichier ? Le second est annulé, jamais accepté en silence.
//  6. ANTI-BOUCLE : une seule fenêtre à la fois, refus d'un même lien pendant 10 s après un refus,
//     disjoncteur au-delà de 4 demandes en 30 s. L'utilisateur est prévenu dans les deux cas.
import { getSettings, loadPopular, plural } from "./lib.js";
import { analyzeUrl, registrable, isPrivateHost } from "./analysis.js";
import { judgeFile, dataUrlBytes, sniffBytes } from "./files.js";
import { isZip, listZip, TAIL_BYTES } from "./zip.js";
import { domainAge, shouldCheckAge } from "./rdap.js";
import { matchThreat, THREAT_TEXT } from "./lists.js";
import { setSessionAllow } from "./rules.js";
import { sha256 } from "./tools.js";
import { flags, hostOf, makeLock, notify, once, ready, record, sleep } from "./state.js";

const TTL = 120000;           // validité d'une demande une fois la fenêtre affichée
const QUEUE_TTL = 60000;      // attente maximale en file avant affichage
const HEAD_BYTES = 65536;
const workerStart = Date.now();
const lock = makeLock(), logLock = makeLock(), relLock = makeLock();
const holds = new Map();      // id -> suggest() en attente
const entryJobs = new Map();  // id -> création d'entrée (idempotente)
const deniedUrls = new Map(); // url -> date du dernier refus
const approvedAt = new Map(); // url -> date de la dernière autorisation
const passes = new Map();     // url -> laissez-passer à usage unique (fichier relancé ou créé par l'extension)
const ours = new Set();       // téléchargements reconnus comme les nôtres
const wanted = new Map();     // url -> nom voulu : Chrome oublie le nom demandé dès qu'une extension écoute onDeterminingFilename
let promptTimes = [], breakerUntil = 0, wd = 0, pumping = false, pumpAgain = false;

const getPending = async () => (await chrome.storage.session.get("pendingDownloads")).pendingDownloads || {};
const updPending = (fn) => lock(async () => {
  const p = await getPending(), r = await fn(p);
  await chrome.storage.session.set({ pendingDownloads: p });
  return r;
});
const isAbs = (f) => /^([a-zA-Z]:[\\/]|[\\/])/.test(f || "");
const safeName = (n) => String(n || "").split(/[\\/]/).pop().replace(/^\.+/, "").replace(/[<>:"|?*\x00-\x1f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "_").slice(0, 150);
const urlOf = (item) => item.finalUrl || item.url || "";
const stamp = (map, url) => { const now = Date.now(); for (const [k, t] of map) if (now - t > 60000) map.delete(k); if (url) map.set(url, now); };

// Laissez-passer valable une seule fois : autoriser un fichier n'autorise pas les suivants à la même adresse
function allowOnce(url) { const now = Date.now(); for (const [k, t] of passes) if (t < now) passes.delete(k); if (url) passes.set(url, now + 30000); }
function isOurs(item) {
  if (item.byExtensionId === chrome.runtime.id || ours.has(item.id)) return true;
  for (const u of [item.url, item.finalUrl]) if (u && (passes.get(u) || 0) > Date.now()) { passes.delete(u); ours.add(item.id); return true; }
  return false;
}
export function expectOwn(url, name) {
  if (!String(url).startsWith("blob:chrome-extension://" + chrome.runtime.id + "/")) return { ok: false };
  allowOnce(String(url));
  if (name) wanted.set(String(url), safeName(name));
  return { ok: true };
}

// Journal de diagnostic (40 derniers événements de la session), affiché dans le tableau de bord
export function dlLog(kind, id, url, note) {
  return logLock(async () => {
    const cur = (await chrome.storage.session.get("dlLog")).dlLog || [];
    cur.unshift({ t: Date.now(), kind, id, host: hostOf(url) || (String(url).startsWith("blob:") ? hostOf(String(url).slice(5)) : ""), note: note || "" });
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

const closeWin = async (win) => { if (win != null) { try { await chrome.windows.remove(win); } catch {} } };

// La demande n'a plus d'objet (téléchargement annulé ou effacé dans Chrome) : on l'oublie et on ferme sa fenêtre
async function dropEntry(id, why) {
  const e = await updPending((p) => { const x = p[id]; delete p[id]; return x; });
  if (!e) return;
  holds.delete(id);
  dlLog("dropped", id, e.url, why);
  await closeWin(e.win);
  pump();
}

export async function denyDownload(id, why) {
  const e = await updPending((p) => { const x = p[id]; delete p[id]; return x; });
  if (!e) return;
  stamp(deniedUrls, e.url);
  await killDownload(id);
  await ready;
  record("dlDenied", e.priv ? "" : hostOf(e.url));
  dlLog("denied", id, e.url, why);
  await closeWin(e.win);
  pump();
}

async function redownload(e) {
  if (!/^https?:/i.test(e.url || "")) return false; // blob:, data: ... ne peuvent pas être relancés
  try {
    allowOnce(e.url);                                // la copie relancée ne doit pas redéclencher de demande
    const opts = { url: e.url, conflictAction: "uniquify", saveAs: false }, name = safeName(e.name);
    if (name) { opts.filename = name; wanted.set(e.url, name); }
    const id = await chrome.downloads.download(opts);
    ours.add(id);
    await markReleased(id, e);
    return true;
  } catch { passes.delete(e.url); wanted.delete(e.url); return false; }
}

export async function verifyDownload(id, code) {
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
  const host = entry && !entry.priv ? hostOf(entry.url) : "";
  if (res.ok) {
    ours.add(id);
    stamp(approvedAt, entry.url);
    if (holds.has(id) && !entry.killed) {
      await markReleased(id, entry);
      releaseHold(id);                       // le téléchargement d'origine continue normalement
      record("dlAllowed", host);
      dlLog("approved", id, entry.url, "");
    } else {
      holds.delete(id);                      // il avait été mis en quarantaine : on le relance
      res.redownload = true;
      res.failed = !(await redownload(entry));
      record(res.failed ? "dlDenied" : "dlAllowed", host);
      dlLog(res.failed ? "denied" : "approved-redownload", id, entry.url, res.failed ? "relance impossible" : "");
    }
    pump();
  } else if (res.locked) {
    stamp(deniedUrls, entry.url);
    await killDownload(id);
    record("dlDenied", host);
    dlLog("denied", id, entry.url, "3 mauvais codes");
    pump();
  }
  return res;
}

export async function downloadInfo(id) {
  const p = await getPending(), e = p[id];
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
  try { do { pumpAgain = false; await pumpOnce(); } while (pumpAgain); } finally { pumping = false; }
}

async function pumpOnce() {
  const sorted = (o) => Object.entries(o).sort((a, b) => a[1].created - b[1].created);
  for (const [id, e] of sorted(await getPending())) {
    if (e.win == null) continue;
    try { await chrome.windows.get(e.win); return; }          // une fenêtre est déjà ouverte : on attend sa fin
    catch { await denyDownload(Number(id), "fenêtre disparue"); }
  }
  const next = sorted(await getPending()).find(([, e]) => e.win == null);
  if (!next) return;
  const id = Number(next[0]);
  try {
    const w = await chrome.windows.create({ url: chrome.runtime.getURL("confirm.html?id=" + id), type: "popup", width: 560, height: 600, left: 0, top: 0, focused: true });
    const still = await updPending((q) => { if (!q[id]) return false; q[id].win = w.id; q[id].shown = Date.now(); return true; });
    if (!still) { await closeWin(w.id); return; }              // refusé automatiquement pendant l'ouverture
    dlLog("prompt", id, next[1].url, "");
    try { await chrome.windows.get(w.id); } catch { await denyDownload(id, "fenêtre fermée aussitôt"); }
  } catch { await denyDownload(id, "fenêtre impossible à ouvrir"); }
}

// Un téléchargement a-t-il échappé à la retenue ? (chemin de fichier choisi = Chrome l'a laissé démarrer)
const escaped = (it) => !!it && (it.state === "complete" || isAbs(it.filename));

function startWatchdog() { if (!wd) wd = setInterval(() => tick().catch(() => {}), 1500); }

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
  let any = false;
  for (const [key, e] of Object.entries(await getPending())) {
    any = true;
    if (!holds.has(Number(key)) && !e.killed && e.created < workerStart) await quarantine(Number(key), "redémarrage");
  }
  if (any) { startWatchdog(); pump(); }
}).catch((e) => console.warn("téléchargements:", e));

// ================= Lecture partielle du fichier, AVANT de l'autoriser =================
const nameFromUrl = (u) => { try { return decodeURIComponent(new URL(u).pathname.split("/").filter(Boolean).pop() || ""); } catch { return ""; } };

// Nom de fichier annoncé par le serveur (en-tête Content-Disposition), utile quand Chrome ne l'a pas encore communiqué
export function dispositionName(h) {
  if (!h) return "";
  let m = /filename\*\s*=\s*(?:UTF-8|ISO-8859-1)?'[^']*'([^;]+)/i.exec(h);
  if (m) { try { return decodeURIComponent(m[1].trim().replace(/^"|"$/g, "")); } catch {} }
  m = /filename\s*=\s*("((?:[^"\\]|\\.)*)"|[^;]+)/i.exec(h);
  return m ? (m[2] != null ? m[2].replace(/\\(.)/g, "$1") : m[1]).trim() : "";
}

// Lit au plus « max » octets puis coupe la connexion : le fichier n'est jamais téléchargé en entier
async function readUrl(url, { range = "", max = HEAD_BYTES, ms = 6000, creds = "include" } = {}) {
  const ac = new AbortController(), t = setTimeout(() => ac.abort(), ms);
  try {
    const r = await fetch(url, { headers: range ? { Range: "bytes=" + range } : {}, credentials: creds, cache: "no-store", signal: ac.signal });
    if (!r.ok) return { why: "HTTP " + r.status };
    const cr = /bytes\s+(\d+)-(\d+)\/(\d+|\*)/i.exec(r.headers.get("content-range") || "");
    const reader = r.body.getReader(), parts = [];
    let n = 0;
    while (n < max) { const { done, value } = await reader.read(); if (done) break; parts.push(value); n += value.length; }
    reader.cancel().catch(() => {});
    const bytes = new Uint8Array(Math.min(n, max));
    let o = 0;
    for (const c of parts) { const take = Math.min(c.length, bytes.length - o); bytes.set(c.subarray(0, take), o); o += take; }
    const len = Number(r.headers.get("content-length")) || 0;
    return { bytes, partial: r.status === 206, start: cr ? Number(cr[1]) : 0, total: cr && cr[3] !== "*" ? Number(cr[3]) : r.status === 200 && !r.headers.get("content-encoding") ? len : 0, filename: dispositionName(r.headers.get("content-disposition")) };
  } catch (e) { return { why: e.name === "AbortError" ? "délai dépassé" : "lecture refusée par le site" }; }
  finally { clearTimeout(t); }
}

// Fichier fabriqué par la page elle-même (« blob: ») : lu depuis cette page, seule à pouvoir y accéder
async function readBlob(url, referrer, mode) {
  let origin = "";
  try { origin = new URL(url).origin; } catch {}
  if (!/^https?:/.test(origin)) return { why: "contenu généré par une page isolée" };
  const wanted = new Set([hostOf(origin), hostOf(referrer)].filter(Boolean)), tabs = [];
  for (const h of wanted) { try { tabs.push(...await chrome.tabs.query({ url: ["http://" + h + "/*", "https://" + h + "/*"] })); } catch {} }
  const grab = async (u, head, tail, mode) => {
    if (location.origin !== new URL(u).origin) return null;
    try {
      const b = await (await fetch(u)).blob();
      const b64 = async (x) => { const a = new Uint8Array(await x.arrayBuffer()); let s = ""; for (let i = 0; i < a.length; i += 8192) s += String.fromCharCode(...a.subarray(i, i + 8192)); return btoa(s); };
      if (mode === "hash") return b.size > 104857600 ? null : { hash: [...new Uint8Array(await crypto.subtle.digest("SHA-256", await b.arrayBuffer()))].map((x) => x.toString(16).padStart(2, "0")).join("") };
      return { size: b.size, head: await b64(b.slice(0, head)), tail: b.size > head ? await b64(b.slice(-tail)) : "" };
    } catch { return null; }
  };
  for (const t of tabs.slice(0, 6)) {
    try {
      const res = await once(5000, chrome.scripting.executeScript({ target: { tabId: t.id, allFrames: true }, func: grab, args: [url, HEAD_BYTES, TAIL_BYTES, mode || ""] }), []);
      const hit = res.find((x) => x && x.result);
      if (hit) return hit.result;
    } catch {}
  }
  return { why: "contenu généré par la page, déjà effacé" };
}
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

// -> { bytes, tail, zip, filename, why }
async function inspectContent(url, referrer) {
  if (url.startsWith("data:")) {
    const b = dataUrlBytes(url, 1 << 20);
    return b ? { bytes: b, tail: b.subarray(-TAIL_BYTES), zip: isZip(b) ? await listZip({ head: b, total: b.length }) : null } : { why: "contenu illisible" };
  }
  if (url.startsWith("blob:")) {
    const r = await readBlob(url, referrer);
    if (!r.head) return { why: r.why };
    const bytes = unb64(r.head), tail = r.tail ? unb64(r.tail) : bytes;
    return { bytes, tail, zip: isZip(bytes) ? await listZip({ head: bytes, total: r.size, readTail: async () => ({ bytes: tail, start: r.size - tail.length }) }) : null };
  }
  if (!/^https?:/i.test(url)) return { why: "adresse non vérifiable (" + url.split(":")[0] + ")" };
  if (isPrivateHost(hostOf(url))) await setSessionAllow("own", [hostOf(url)]);
  const r = await readUrl(url, { range: "0-" + (HEAD_BYTES - 1) });
  if (!r.bytes) return { why: r.why };
  const kind = sniffBytes(r.bytes)?.kind, whole = r.total && r.total <= r.bytes.length;
  let tail = whole ? r.bytes : null, zip = null;
  const readTail = async (n) => { const x = await readUrl(url, { range: "-" + n, max: n }); if (!x.bytes || !x.partial) return null; tail = x.bytes; return { bytes: x.bytes, start: x.start }; };
  if (kind === "zip") zip = await listZip({ head: r.bytes, total: r.total, readTail: r.partial && !whole ? readTail : null, readRange: async (a, b) => { const x = await readUrl(url, { range: a + "-" + b, max: b - a + 1 }); return x.bytes && x.partial && x.start === a ? x.bytes : null; } });
  else if ((kind === "pdf" || kind === "ole") && !whole && r.partial) await readTail(TAIL_BYTES);
  return { bytes: r.bytes, tail, zip, filename: r.filename };
}

// Le site qui propose le fichier est-il fiable ? -> { hosts, bad, risky }
async function judgeSource(url, referrer, priv) {
  const src = url.startsWith("blob:") ? url.slice(5) : url, hosts = [...new Set([hostOf(src), hostOf(referrer)].filter(Boolean))];
  const out = { hosts, bad: "", risky: "" }, s = await getSettings(), popular = await loadPopular();
  for (const u of [src, referrer].filter((x) => /^https?:/i.test(x || ""))) {
    const h = hostOf(u);
    if (isPrivateHost(h)) continue;
    const m = await matchThreat(u, s);
    if (m && m.kind !== "suspect") { out.bad ||= `Fichier proposé par un site signalé (${m.name}) : ${THREAT_TEXT[m.kind][0].toLowerCase()}.`; continue; }
    if (m) out.risky ||= "Ce fichier vient d’un domaine jugé suspect.";
    const reg = registrable(h), f = analyzeUrl(u, { popular }).findings, top = f[0];
    if (top && (top.level === "critical" || top.level === "high")) out.bad ||= `Fichier proposé par une adresse trompeuse : ${top.title.toLowerCase()}.`;
    else if (f.some((x) => x.id === "ip-host")) out.risky ||= "Ce fichier est proposé par une adresse IP sans nom de domaine.";
    else if (f.some((x) => x.id === "temp-host")) out.risky ||= "Ce fichier est proposé par une adresse temporaire.";
    else if (reg.hosted && !/github(?:usercontent)?\.(?:com|io)$|gitlab\.io$|amazonaws\.com$|cloudfront\.net$|googleapis\.com$|windows\.net$/.test(h)) out.risky ||= `Ce fichier vient d’un hébergeur ouvert à tous (${h}).`;
    else if (s.domainAgeCheck && shouldCheckAge(h, reg, popular)) {
      const a = await once(3500, domainAge(reg.domain, priv).catch(() => null), null);
      if (a && a.days < Math.max(30, s.youngDays)) out.risky ||= `Le site qui propose ce fichier a été créé il y a ${plural(a.days, "jour")}.`;
    }
  }
  return out;
}

async function analyzeEntry(id) {
  let info = null;
  await updPending((p) => {
    const e = p[id];
    if (!e || e.analysis) return;
    e.analysis = { state: "pending" };
    info = { name: e.name, mime: e.mime, url: e.url, referrer: e.referrer, priv: e.priv };
  });
  if (!info) return;
  const s = await getSettings();
  let analysis;
  try {
    const [c, source] = await Promise.all([s.contentSniff ? inspectContent(info.url, info.referrer) : { why: "analyse du contenu désactivée" }, judgeSource(info.url, info.referrer, info.priv)]);
    const name = info.name || c.filename || nameFromUrl(info.url);
    const j = judgeFile({ name, mime: info.mime, bytes: c.bytes || null, tail: c.tail || null, zip: c.zip || null, source });
    analysis = { state: "done", level: j.level, real: j.real ? j.real.label : "", reasons: j.reasons.slice(0, 6), checked: !!c.bytes, note: c.why || "", ack: j.ack, hint: j.note, contents: j.contents, name: info.name ? "" : c.filename || "" };
  } catch (e) { console.warn("analyse:", e); analysis = { state: "done", level: "info", real: "", reasons: [], checked: false, note: "analyse impossible", ack: false, hint: "", contents: null, name: "" }; }
  const still = await updPending((p) => { if (!p[id]) return false; p[id].analysis = analysis; if (!p[id].name && analysis.name) p[id].name = analysis.name; return true; });
  if (!still) return;
  dlLog("scanned", id, info.url, analysis.real ? analysis.real + (analysis.reasons[0] ? " · " + analysis.reasons[0] : "") : analysis.note || analysis.level);
  if (s.autoBlockDisguised && analysis.level === "critical") {
    await ready;
    record("disguised", info.priv ? "" : hostOf(info.url));
    notify("Fichier dangereux bloqué", analysis.reasons[0]);
    await denyDownload(id, "fichier dangereux : " + analysis.reasons[0]);
  }
}

// Empreinte SHA-256 du fichier en attente (à la demande), pour le chercher sur VirusTotal
export async function hashDownload(id) {
  const e = (await getPending())[id];
  if (!e) return { error: "Demande expirée." };
  if (e.size > 100 << 20) return { error: "Fichier trop gros pour calculer son empreinte (100 Mo maximum)." };
  try {
    if (e.url.startsWith("blob:")) { const r = await readBlob(e.url, e.referrer, "hash"); return r.hash ? { hash: r.hash } : { error: "Contenu déjà effacé par la page." }; }
    if (e.url.startsWith("data:")) { const b = dataUrlBytes(e.url, 100 << 20); return b ? { hash: await sha256(b) } : { error: "Contenu illisible." }; }
    const r = await readUrl(e.url, { max: (100 << 20) + 1, ms: 60000 });
    if (!r.bytes) return { error: "Lecture impossible : " + r.why + "." };
    if (r.bytes.length > 100 << 20) return { error: "Fichier trop gros pour calculer son empreinte (100 Mo maximum)." };
    return { hash: await sha256(r.bytes) };
  } catch { return { error: "Calcul impossible." }; }
}

// ================= Contrôle du fichier une fois enregistré =================
// Nécessite « Autoriser l'accès aux URL de fichiers » dans la page de l'extension
async function markReleased(id, e) {
  if (!id) return;
  await relLock(async () => {
    const rel = (await chrome.storage.session.get("released")).released || {};
    rel[id] = { name: e.name, mime: e.mime, url: e.url, priv: !!e.priv };
    const keys = Object.keys(rel);
    if (keys.length > 30) delete rel[keys[0]];
    await chrome.storage.session.set({ released: rel });
  });
}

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
  const p = it.filename.replace(/\\/g, "/"), url = "file://" + (p.startsWith("/") ? "" : "/") + encodeURI(p).replace(/[?#]/g, encodeURIComponent);
  const r = await readUrl(url, { max: 64 << 20, ms: 20000, creds: "omit" });
  if (!r.bytes) { dlLog("scan-skip", id, meta.url, r.why || "lecture impossible"); return; }
  const whole = r.bytes.length < 64 << 20, tail = whole ? r.bytes.subarray(-TAIL_BYTES) : null;
  const zip = isZip(r.bytes) ? await listZip({ head: r.bytes, total: whole ? r.bytes.length : 0 }) : null;
  const j = judgeFile({ name: it.filename, mime: it.mime || meta.mime, bytes: r.bytes.subarray(0, 1 << 20), tail, zip });
  if (j.level !== "critical") { dlLog("scan-ok", id, meta.url, j.real ? j.real.label : "contenu cohérent"); return; }
  await ready;
  record("disguised", meta.priv ? "" : hostOf(meta.url));
  if (s.autoBlockDisguised) {
    try { await chrome.downloads.removeFile(id); } catch {}
    try { await chrome.downloads.erase({ id }); } catch {}
    notify("Fichier dangereux supprimé", j.reasons[0]);
    dlLog("scan-bad", id, meta.url, "supprimé : " + j.reasons[0]);
  } else {
    notify("Fichier dangereux détecté", j.reasons[0] + " Il n'a pas été supprimé.");
    dlLog("scan-bad", id, meta.url, j.reasons[0]);
  }
}

// ================= Nouvelle demande =================
async function refuse(item, kind, note, tell) {
  await killDownload(item.id);
  await ready;
  record("dlDenied", item.incognito ? "" : hostOf(urlOf(item)));
  dlLog(kind, item.id, urlOf(item), note);
  if (tell) notify("Téléchargement refusé", tell, "sv-dl-" + kind); // identifiant fixe : une seule notification par type
}

async function createEntry(item) {
  await ready;
  const url = urlOf(item);
  if (isOurs(item)) { releaseHold(item.id); dlLog("passthrough", item.id, url, "déjà autorisé"); return; }
  const s = await getSettings();
  if (!s.enabled || !s.guardDownloads) { releaseHold(item.id); return; }

  const now = Date.now();
  promptTimes = promptTimes.filter((t) => now - t < 30000);
  if (Object.values(await getPending()).some((e) => e.url === url) || now - (approvedAt.get(url) || 0) < 2000) { await refuse(item, "dup-silent", ""); return; }
  if (now - (deniedUrls.get(url) || 0) < 10000) { await refuse(item, "cooldown-silent", "", "Vous venez de refuser ce fichier. Pour le télécharger quand même, réessayez dans 10 secondes."); return; }
  if (now < breakerUntil) { await refuse(item, "breaker", ""); return; }
  promptTimes.push(now);
  if (promptTimes.length > 4) {
    breakerUntil = now + 60000;
    await refuse(item, "breaker", "trop de demandes", "Plus de 4 téléchargements demandés en 30 secondes : les suivants sont refusés pendant 1 minute.");
    return;
  }

  const code = String((crypto.getRandomValues(new Uint32Array(1))[0] % 9000) + 1000);
  await updPending((p) => {
    p[item.id] = {
      code, tries: 0, win: null, shown: null, killed: false, created: now, url: url.length > 2 << 20 ? url.slice(0, 2 << 20) : url,
      name: item.filename || "", mime: item.mime || "", referrer: item.referrer || "", priv: !!item.incognito,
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
    if (entryJobs.size > 200) entryJobs.delete(entryJobs.keys().next().value);
  }
  return entryJobs.get(item.id);
}

chrome.downloads.onCreated.addListener((item) => {
  if (!flags.guard || isOurs(item)) return;
  startWatchdog();
  ensureEntry(item);
});

chrome.downloads.onDeterminingFilename.addListener((item, suggest) => {
  const own = isOurs(item), key = [item.url, item.finalUrl].find((u) => wanted.has(u));
  if (key && (own || !flags.guard)) { const filename = wanted.get(key); wanted.delete(key); suggest({ filename, conflictAction: "uniquify" }); return; }
  if (own || !flags.guard) return;
  holds.set(item.id, suggest);
  startWatchdog();
  ensureEntry(item).then(() => updPending((p) => {
    const e = p[item.id];
    if (!e) { holds.delete(item.id); return; }       // refusé en silence ou garde désactivée : rien à retenir
    e.name = item.filename || e.name || "";
    e.mime = item.mime || e.mime || "";
    if (item.totalBytes > 0) e.size = item.totalBytes;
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
  for (const [id, e] of Object.entries(await getPending())) if (e.win === wid) await denyDownload(Number(id), "fenêtre fermée");
});

