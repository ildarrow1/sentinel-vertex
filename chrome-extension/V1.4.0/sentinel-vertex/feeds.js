// Flux de menaces (hameçonnage, malwares, arnaques) : lecture, normalisation, index local et correspondance
import { registrable } from "./analysis.js";
import { publicSuffix } from "./psl.js";

export function parseCsvLine(line) {
  const out = [];
  let cur = "", q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) { if (c === '"') { if (line[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; }
    else if (c === '"') q = true;
    else if (c === ",") { out.push(cur); cur = ""; }
    else cur += c;
  }
  out.push(cur);
  return out;
}

const HOST_RE = /^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$/;

// -> { url, t } (adresse complète) ou { host, t } (domaine entier)
// format : "text" (une adresse, un domaine ou une ligne « hosts » par ligne) ou "phishtank" (CSV)
export function parseFeed(text, format, max = 250000) {
  const out = [];
  const lines = String(text).split(/\r?\n/);
  if (format === "phishtank") {
    const head = parseCsvLine(lines[0] || "").map((h) => h.trim().toLowerCase());
    const iu = head.indexOf("url"), it = head.indexOf("submission_time"), io = head.indexOf("online");
    if (iu < 0) return out;
    for (let i = 1; i < lines.length && out.length < max; i++) {
      if (!lines[i]) continue;
      const c = parseCsvLine(lines[i]);
      if (io >= 0 && c[io] && c[io].toLowerCase() !== "yes") continue;
      if (c[iu]) out.push({ url: c[iu].trim(), t: it >= 0 ? Date.parse(c[it]) || 0 : 0 });
    }
    return out;
  }
  for (const l of lines) {
    if (out.length >= max) break;
    const s = l.trim();
    if (!s || s[0] === "#" || s[0] === "!" || s[0] === "<") continue;
    if (/^https?:\/\//i.test(s)) { out.push({ url: s, t: 0 }); continue; }
    let d = s.toLowerCase().replace(/\s+#.*$/, "").replace(/^(?:0\.0\.0\.0|127\.0\.0\.1)\s+/, "").replace(/^\|\|/, "").replace(/^\*\./, "").replace(/\^.*$/, "");
    if (d.startsWith("www.")) d = d.slice(4);
    if (HOST_RE.test(d)) out.push({ host: d, t: 0 });
  }
  return out;
}

// Clé de comparaison : hôte sans « www. » + chemin (la casse du chemin compte : t.co/AbC et t.co/abc sont deux liens différents)
export function keyOf(urlStr) {
  let u;
  try { u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(urlStr) ? urlStr : "http://" + urlStr); } catch { return null; }
  if (!/^https?:$/.test(u.protocol)) return null;
  const host = u.hostname.toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
  if (!host || !host.includes(".") || host.startsWith("[")) return null;
  const path = u.pathname.replace(/\/+$/, "") || "/";
  return { host, path, search: u.search };
}

// Entrées -> { roots: [hôtes entièrement signalés], paths: ["hote/chemin", ...] } (ordre conservé : les plus récentes d'abord)
export function compileEntries(entries, isPopularDomain = () => false) {
  const roots = new Set(), paths = new Set();
  const big = (host) => { const reg = registrable(host); return !reg.hosted && isPopularDomain(reg.domain); };
  for (const e of entries) {
    if (e.host) { if (!big(e.host) && publicSuffix(e.host, true).suffix !== e.host) roots.add(e.host); continue; } // jamais tout un grand site, ni toute une extension (« co.uk »)
    const k = keyOf(e.url);
    if (!k) continue;
    const popular = big(k.host);
    if (k.path === "/") { if (!popular && publicSuffix(k.host, true).suffix !== k.host) roots.add(k.host); }
    // Sur un grand site, le chemin seul ne suffit pas (drive.google.com/uc?id=...) : l'adresse complète est exigée
    else paths.add(k.host + k.path + (popular ? k.search : ""));
  }
  return { roots: [...roots], paths: [...paths] };
}

// Stockage en texte : une recherche de sous-chaîne remplace un index de 200 000 entrées à reconstruire à chaque réveil
export const packFeed = ({ roots, paths }) => ({ roots: "\n" + roots.join("\n") + "\n", paths: "\n" + paths.join("\n") + "\n", nr: roots.length, np: paths.length });
export const unpack = (s) => (s && s.length > 2 ? s.slice(1, -1).split("\n") : []);

export function matchPacked(data, urlStr) {
  const k = keyOf(urlStr);
  if (!k || !data) return null;
  const reg = registrable(k.host).domain;
  if (data.nr) {
    let h = k.host;
    for (;;) {
      if (data.roots.includes("\n" + h + "\n")) return { kind: "host", key: h };
      if (h === reg || !h.includes(".")) break;
      h = h.slice(h.indexOf(".") + 1);
    }
  }
  if (data.np && data.paths.includes("\n" + k.host + "/")) {
    if (k.search && data.paths.includes("\n" + k.host + k.path + k.search + "\n")) return { kind: "url", key: k.host + k.path };
    const segs = k.path.split("/").filter(Boolean);
    for (let i = segs.length; i >= 1; i--) {
      const key = k.host + "/" + segs.slice(0, i).join("/");
      if (data.paths.includes("\n" + key + "\n")) return { kind: "url", key };
    }
  }
  return null;
}

// Motif declarativeNetRequest pour une adresse précise ("||hote/chemin"), ou null si inutilisable
export function dnrFilterFor(key) {
  if (!key || key.length > 400 || /[^\x21-\x7e]/.test(key) || /[*^|]/.test(key)) return null;
  return "||" + key;
}
