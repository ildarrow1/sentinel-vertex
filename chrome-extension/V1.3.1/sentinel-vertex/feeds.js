// Flux de hameçonnage (OpenPhish, PhishTank...) : lecture, normalisation, index local et correspondance
import { registrable } from "./analysis.js";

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

// -> [{ url, t }]   format : "text" (une adresse par ligne) ou "phishtank" (CSV)
export function parseFeed(text, format) {
  const out = [];
  const lines = String(text).split(/\r?\n/);
  if (format === "phishtank") {
    const head = parseCsvLine(lines[0] || "").map((h) => h.trim().toLowerCase());
    const iu = head.indexOf("url"), it = head.indexOf("submission_time"), io = head.indexOf("online");
    if (iu < 0) return out;
    for (let i = 1; i < lines.length; i++) {
      if (!lines[i]) continue;
      const c = parseCsvLine(lines[i]);
      if (io >= 0 && c[io] && c[io].toLowerCase() !== "yes") continue;
      if (c[iu]) out.push({ url: c[iu].trim(), t: it >= 0 ? Date.parse(c[it]) || 0 : 0 });
    }
    return out;
  }
  for (const l of lines) {
    const s = l.trim();
    if (s && s[0] !== "#" && /^https?:\/\//i.test(s)) out.push({ url: s, t: 0 });
  }
  return out;
}

// Clé de comparaison : hôte sans « www. » + chemin en minuscules, sans paramètres
export function keyOf(urlStr) {
  let u;
  try { u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(urlStr) ? urlStr : "http://" + urlStr); } catch { return null; }
  if (!/^https?:$/.test(u.protocol)) return null;
  const host = u.hostname.toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
  if (!host || !host.includes(".") || host.startsWith("[")) return null;
  const path = u.pathname.toLowerCase().replace(/\/+$/, "") || "/";
  return { host, path };
}

// Entrées -> { roots: [hôtes entièrement signalés], paths: ["hote/chemin", ...] } (ordre conservé : les plus récentes d'abord)
export function compileEntries(entries, isPopularDomain = () => false) {
  const roots = new Set(), paths = new Set();
  for (const e of entries) {
    const k = keyOf(e.url);
    if (!k) continue;
    if (k.path === "/") {
      const reg = registrable(k.host);
      if (!reg.hosted && isPopularDomain(reg.domain)) continue; // jamais bloquer tout un grand site
      roots.add(k.host);
    } else paths.add(k.host + k.path);
  }
  return { roots: [...roots], paths: [...paths] };
}

export function buildIndex(parts) {
  const roots = new Set(), paths = new Set();
  for (const p of parts) { p.roots.forEach((r) => roots.add(r)); p.paths.forEach((r) => paths.add(r)); }
  return { roots, paths };
}

export function matchIndex(index, urlStr) {
  const k = keyOf(urlStr);
  if (!k) return null;
  const reg = registrable(k.host).domain;
  let h = k.host;
  for (;;) {
    if (index.roots.has(h)) return { kind: "host", key: h };
    if (h === reg || !h.includes(".")) break;
    h = h.slice(h.indexOf(".") + 1);
  }
  const segs = k.path.split("/").filter(Boolean);
  for (let i = segs.length; i >= 1; i--) {
    const key = k.host + "/" + segs.slice(0, i).join("/");
    if (index.paths.has(key)) return { kind: "url", key };
  }
  return null;
}

// Motif declarativeNetRequest pour une clé ("||hote/chemin"), ou null si inutilisable
export function dnrFilterFor(key, isRoot) {
  if (!key || /[^\x21-\x7e]/.test(key) || /[*^|]/.test(key)) return null;
  return "||" + key + (isRoot ? "/" : "");
}
