// Âge d'un nom de domaine, demandé au registre officiel (RDAP) uniquement pour les sites peu connus
import { isPrivateHost } from "./analysis.js";
import { makeLock } from "./state.js";

const lock = makeLock();
const inflight = new Map(), waiting = [];
let active = 0;
const DAY = 864e5;

export function shouldCheckAge(host, reg, popular) {
  return host.includes(".") && !/^\d+\.\d+\.\d+\.\d+$/.test(host) && !host.startsWith("[") && !isPrivateHost(host) && !reg.hosted && !popular.has(reg.domain) && !popular.common(reg.domain);
}

async function slot(fn) {
  if (active >= 3) await new Promise((r) => waiting.push(r));
  active++;
  try { return await fn(); } finally { active--; waiting.shift()?.(); }
}
async function get(url, ms, headers) {
  const ac = new AbortController(), t = setTimeout(() => ac.abort(), ms);
  try { return await fetch(url, { signal: ac.signal, headers, cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" }); } finally { clearTimeout(t); }
}

// Annuaire officiel IANA : quel serveur gère quelle extension (mis en cache 7 jours)
async function serverFor(tld) {
  let { rdapBootstrap: b } = await chrome.storage.local.get("rdapBootstrap");
  if (!b || !b.map || Date.now() - b.t > 7 * DAY) {
    try {
      const r = await get("https://data.iana.org/rdap/dns.json", 8000);
      if (!r.ok) throw new Error("IANA HTTP " + r.status);
      const j = await r.json(), map = {};
      for (const [tlds, urls] of j.services || []) { const u = urls.find((x) => String(x).startsWith("https://")); if (u) for (const t of tlds) map[t] = u; }
      b = { map, t: Date.now() };
      await chrome.storage.local.set({ rdapBootstrap: b });
    } catch (e) { if (!b || !b.map) throw e; } // annuaire périmé : encore bon à l'usage
  }
  return Object.hasOwn(b.map, tld) ? b.map[tld] : null;
}

async function lookup(domain) {
  const base = await serverFor(domain.split(".").pop());
  if (!base) return { created: null, st: "none" };
  const r = await get(base.replace(/\/?$/, "/") + "domain/" + encodeURIComponent(domain), 6000, { Accept: "application/rdap+json, application/json" });
  if (r.status === 404 || r.status === 400) return { created: null, st: "none" };
  if (!r.ok) throw new Error("RDAP HTTP " + r.status);
  const j = await r.json();
  const ts = (Array.isArray(j.events) ? j.events : []).filter((e) => e && e.eventAction === "registration").map((e) => Date.parse(e.eventDate)).filter((x) => Number.isFinite(x) && x > 0 && x < Date.now() + DAY);
  return { created: ts.length ? Math.max(...ts) : null, st: ts.length ? "ok" : "none" }; // la plus récente : un domaine expiré puis racheté est un domaine neuf
}

const ageOf = (created) => ({ created, days: Math.max(0, Math.floor((Date.now() - created) / DAY)) });

// -> { created, days } ou null si la date est inconnue. priv : onglet privé, rien n'est écrit sur le disque
export async function domainAge(domain, priv = false) {
  const area = priv ? chrome.storage.session : chrome.storage.local;
  const { rdapCache = {} } = await area.get("rdapCache");
  const c = Object.hasOwn(rdapCache, domain) ? rdapCache[domain] : null, now = Date.now();
  if (c) {
    if (c.created && (now - c.created > 400 * DAY ? now - c.t < 180 * DAY : now - c.t < 7 * DAY)) return ageOf(c.created);
    if (c.st === "none" && now - c.t < 7 * DAY) return null;
    if (c.st === "err" && now - c.t < 36e5) return null;
  }
  if (!inflight.has(domain)) {
    inflight.set(domain, slot(async () => {
      let res;
      try { res = await lookup(domain); } catch { res = { created: c?.created || null, st: "err" }; }
      await lock(async () => {
        const cur = (await area.get("rdapCache")).rdapCache || {};
        cur[domain] = { created: res.created, st: res.st, t: Date.now() };
        const keys = Object.keys(cur);
        if (keys.length > 2500) keys.sort((a, b) => cur[a].t - cur[b].t).slice(0, 500).forEach((k) => delete cur[k]);
        await area.set({ rdapCache: cur });
      });
      return res;
    }).finally(() => inflight.delete(domain)));
  }
  const r = await inflight.get(domain);
  return r.created ? ageOf(r.created) : null;
}
