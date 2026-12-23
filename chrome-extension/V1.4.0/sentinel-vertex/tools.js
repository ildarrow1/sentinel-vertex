// Petits outils de sécurité : liens emballés, mots de passe, empreintes. Fonctions pures (sauf les deux appels réseau signalés).

// ---------- Liens emballés : adresse finale cachée dans un relais (Outlook, Google, Facebook, Proofpoint...) ----------
const isHttp = (u) => { try { return /^https?:$/.test(new URL(u).protocol); } catch { return false; } };
export function unwrapLink(url, depth = 5) {
  let cur = String(url);
  for (let i = 0; i < depth; i++) {
    const next = unwrapOnce(cur);
    if (!next || next === cur) break;
    cur = next;
  }
  return cur;
}
function unwrapOnce(url) {
  let u;
  try { u = new URL(url); } catch { return null; }
  const h = u.hostname.replace(/^www\./, ""), p = u.searchParams;
  const pick = (...names) => { for (const n of names) { const v = p.get(n); if (v && isHttp(v)) return v; } return null; };
  if (h.endsWith("safelinks.protection.outlook.com")) return pick("url");
  if (/^google\.[a-z.]{2,6}$/.test(h) && u.pathname === "/url") return pick("q", "url");
  if (/^(?:l|lm)\.(?:facebook|instagram|messenger)\.com$/.test(h)) return pick("u");
  if (h === "youtube.com" && u.pathname === "/redirect") return pick("q");
  if (h === "out.reddit.com" || h === "exit.sc" || h === "slack-redir.net") return pick("url");
  if (h === "steamcommunity.com" && u.pathname.startsWith("/linkfilter")) return pick("u", "url");
  if (h === "vk.com" && u.pathname === "/away.php") return pick("to");
  if (h === "linkedin.com" && /^\/(?:redir|safety)\//.test(u.pathname)) return pick("url");
  if (h === "bing.com" && u.pathname.startsWith("/ck/")) { const v = p.get("u"); if (v && /^a1/.test(v)) { try { const d = atob(v.slice(2).replace(/-/g, "+").replace(/_/g, "/")); return isHttp(d) ? d : null; } catch {} } return null; }
  if (h === "urldefense.proofpoint.com") { const v = p.get("u"); if (v) { try { const d = decodeURIComponent(v.replace(/-/g, "%").replace(/_/g, "/")); return isHttp(d) ? d : null; } catch {} } return null; }
  if (h === "urldefense.com") { const m = /\/v3\/__(.+?)__;/.exec(url); return m && isHttp(m[1].replace(/^(https?:\/)(?=[^/])/, "$1/")) ? m[1].replace(/^(https?:\/)(?=[^/])/, "$1/") : null; }
  if (h === "statics.teams.cdn.office.net" && u.pathname.includes("safelinks")) return pick("url");
  if (h === "href.li") { try { const v = decodeURIComponent(u.search.slice(1)); return isHttp(v) ? v : null; } catch { return null; } }
  return null;
}
export const SHORTENERS = new Set("bit.ly tinyurl.com t.co goo.gl is.gd v.gd ow.ly buff.ly rebrand.ly cutt.ly shorturl.at t.ly rb.gy lnkd.in tiny.cc s.id bl.ink short.io qrco.de urlz.fr tinu.be u.to x.gd shorte.st adf.ly dub.sh".split(" "));

// ---------- Mots de passe ----------
const COMMON = /^(?:azerty|qwerty|motdepasse|password|passw0rd|admin|bonjour|soleil|doudou|marseille|loulou|chouchou|iloveyou|welcome|letmein|monkey|dragon|football|123|abc|000|111)/i;
export function passwordStrength(pw) {
  const p = String(pw || "");
  if (!p) return { bits: 0, level: "none", label: "" };
  let pool = 0;
  if (/[a-z]/.test(p)) pool += 26;
  if (/[A-Z]/.test(p)) pool += 26;
  if (/\d/.test(p)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(p)) pool += 33;
  let len = p.length;
  len -= (p.match(/(.)\1+/g) || []).reduce((a, x) => a + x.length - 1, 0);                                                     // aaaa
  for (const seq of ["abcdefghijklmnopqrstuvwxyz", "azertyuiopqsdfghjklmwxcvbn", "qwertyuiopasdfghjklzxcvbnm", "0123456789", "9876543210"]) for (let n = 8; n >= 3; n--) for (let i = 0; i + n <= seq.length; i++) if (p.toLowerCase().includes(seq.slice(i, i + n))) { len -= n - 1; i = seq.length; n = 0; }
  let bits = Math.max(0, len) * Math.log2(pool || 1);
  if (COMMON.test(p)) bits = Math.min(bits, 18);
  if (/^[a-zà-ÿ]+\d{1,4}[!?.*]?$/i.test(p) && p.length < 14) bits = Math.min(bits, 34); // mot + année
  const words = p.split(/[\s_.-]+/).filter((w) => w.length >= 4).length;
  if (words >= 4) bits = Math.max(bits, words * 12.9); // phrase de passe
  bits = Math.round(bits);
  const [level, label] = bits < 35 ? ["bad", "Très faible"] : bits < 55 ? ["warn", "Faible"] : bits < 75 ? ["good", "Correct"] : ["great", "Très solide"];
  return { bits, level, label };
}
export function generatePassword(len = 20, { symbols = true } = {}) {
  const sets = ["abcdefghijkmnopqrstuvwxyz", "ABCDEFGHJKLMNPQRSTUVWXYZ", "23456789", ...(symbols ? ["!#$%&*+-=?@_."] : [])]; // sans caractères qui se confondent
  const all = sets.join(""), n = Math.min(64, Math.max(12, len | 0));
  const pick = (s) => { const max = 256 - (256 % s.length), b = new Uint8Array(1); do crypto.getRandomValues(b); while (b[0] >= max); return s[b[0] % s.length]; }; // tirage sans biais
  for (;;) { const p = Array.from({ length: n }, () => pick(all)).join(""); if (sets.every((s) => [...p].some((c) => s.includes(c)))) return p; }
}
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
export const sha256 = async (data) => hex(await crypto.subtle.digest("SHA-256", data));

// Réseau : base « Have I Been Pwned ». Seuls les 5 premiers caractères de l'empreinte partent ; le mot de passe ne quitte jamais l'ordinateur.
export async function pwnedCount(pw) {
  const h = hex(await crypto.subtle.digest("SHA-1", new TextEncoder().encode(pw))).toUpperCase();
  const r = await fetch("https://api.pwnedpasswords.com/range/" + h.slice(0, 5), { headers: { "Add-Padding": "true" }, credentials: "omit", referrerPolicy: "no-referrer", cache: "no-store" });
  if (!r.ok) throw new Error("HTTP " + r.status);
  return parsePwned(await r.text(), h.slice(5));
}

// ---------- Version de Chrome ----------
export function compareVersions(a, b) {
  const x = String(a).split("."), y = String(b).split(".");
  for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (Number(x[i]) || 0) - (Number(y[i]) || 0); if (d) return Math.sign(d); }
  return 0;
}
// releases : versions actuellement distribuées. La référence est la plus récente proposée à tout le monde (une nouveauté en cours de déploiement ne compte pas encore).
export function judgeVersion(own, releases, now = Date.now()) {
  const live = (Array.isArray(releases) ? releases : []).filter((r) => r && /^\d+(?:\.\d+){3}$/.test(r.version)).sort((a, b) => compareVersions(b.version, a.version));
  if (!live.length || !/^\d+(?:\.\d+){3}$/.test(String(own))) return null;
  const ref = live.find((r) => r.fraction >= 1) || live[live.length - 1], since = Date.parse(ref.serving?.startTime) || now;
  const days = Math.max(0, Math.floor((now - since) / 864e5)), behind = compareVersions(own, ref.version) < 0;
  return { own, latest: ref.version, days, old: behind && days >= 2, behind };
}
// Réseau : service public « VersionHistory » de Google. Rien n'est transmis à part la demande elle-même.
export async function latestReleases(platform) {
  const ac = new AbortController(), t = setTimeout(() => ac.abort(), 6000);
  try {
    const r = await fetch(`https://versionhistory.googleapis.com/v1/chrome/platforms/${platform}/channels/stable/versions/all/releases?filter=endtime=none`, { credentials: "omit", referrerPolicy: "no-referrer", cache: "no-store", signal: ac.signal });
    if (!r.ok) throw new Error("HTTP " + r.status);
    return ((await r.json()).releases || []).slice(0, 20).map((x) => ({ version: x.version, fraction: x.fraction, serving: { startTime: x.serving?.startTime } }));
  } finally { clearTimeout(t); }
}

export function parsePwned(text, suffix) {
  for (const l of String(text).split(/\r?\n/)) { const [s, n] = l.split(":"); if (s && s.trim().toUpperCase() === suffix) return Number(n) || 0; }
  return 0;
}
