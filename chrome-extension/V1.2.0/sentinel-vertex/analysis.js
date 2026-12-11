// Analyse des adresses : homographes, punycode, sous-domaines trompeurs, imitation de marques (fonctions pures)
import { baseDomain } from "./lib.js";
import { BRANDS, BRAND_DOMAINS } from "./brands.js";

// Hébergeurs où n'importe qui obtient un sous-domaine : le « vrai » nom est alors le libellé choisi par l'utilisateur
const HOSTING = new Set(("github.io gitlab.io netlify.app vercel.app pages.dev workers.dev web.app firebaseapp.com herokuapp.com glitch.me " +
  "repl.co onrender.com blogspot.com weebly.com wixsite.com wordpress.com webflow.io myshopify.com azurewebsites.net azurestaticapps.net " +
  "cloudfront.net s3.amazonaws.com notion.site 000webhostapp.com fly.dev railway.app surge.sh carrd.co square.site godaddysites.com " +
  "mystrikingly.com r2.dev duckdns.org ddns.net hopto.org zapto.org ngrok.io ngrok-free.app trycloudflare.com lovable.app bubbleapps.io " +
  "webcindario.com atwebpages.com infinityfreeapp.com epizy.com rf.gd wuaze.com").split(" "));

export function registrable(host) {
  const h = String(host).toLowerCase().replace(/\.$/, "");
  const parts = h.split(".");
  for (let i = 1; i < parts.length - 1; i++) {
    const suffix = parts.slice(i).join(".");
    if (HOSTING.has(suffix)) {
      const label = parts[i - 1];
      return { domain: label + "." + suffix, label, hosted: true };
    }
  }
  const domain = baseDomain(h);
  const label = domain.split(".")[0];
  return { domain, label, hosted: false };
}

// ---------- Punycode (RFC 3492) ----------
const BASE = 36, TMIN = 1, TMAX = 26, SKEW = 38, DAMP = 700;
const digitOf = (c) => (c >= 0x30 && c < 0x3a ? 26 + (c - 0x30) : c >= 0x41 && c < 0x5b ? c - 0x41 : c >= 0x61 && c < 0x7b ? c - 0x61 : BASE);
function adapt(delta, num, first) {
  let k = 0;
  delta = first ? Math.floor(delta / DAMP) : delta >> 1;
  delta += Math.floor(delta / num);
  for (; delta > (((BASE - TMIN) * TMAX) >> 1); k += BASE) delta = Math.floor(delta / (BASE - TMIN));
  return Math.floor(k + ((BASE - TMIN + 1) * delta) / (delta + SKEW));
}
export function punyDecode(input) {
  const out = [];
  let i = 0, n = 128, bias = 72;
  let basic = input.lastIndexOf("-");
  if (basic < 0) basic = 0;
  for (let j = 0; j < basic; j++) {
    if (input.charCodeAt(j) >= 0x80) throw new RangeError("not-basic");
    out.push(input.charCodeAt(j));
  }
  for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length;) {
    const oldi = i;
    for (let w = 1, k = BASE; ; k += BASE) {
      if (idx >= input.length) throw new RangeError("invalid-input");
      const d = digitOf(input.charCodeAt(idx++));
      if (d >= BASE) throw new RangeError("invalid-input");
      i += d * w;
      const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
      if (d < t) break;
      w *= BASE - t;
    }
    const len = out.length + 1;
    bias = adapt(i - oldi, len, oldi === 0);
    n += Math.floor(i / len);
    i %= len;
    out.splice(i++, 0, n);
  }
  return String.fromCodePoint(...out);
}
const decodeLabel = (l) => { if (!l.startsWith("xn--")) return l; try { return punyDecode(l.slice(4)); } catch { return l; } };
export const toUnicodeHost = (host) => host.split(".").map(decodeLabel).join(".");

// ---------- Alphabets et lettres qui se ressemblent ----------
const SCRIPT_RES = ["Latin", "Cyrillic", "Greek", "Armenian", "Hebrew", "Arabic", "Han", "Hiragana", "Katakana", "Hangul", "Thai", "Devanagari"]
  .map((n) => [n, new RegExp("\\p{Script=" + n + "}", "u")]);
export function scriptsOf(label) {
  const set = new Set();
  for (const ch of label) for (const [n, re] of SCRIPT_RES) if (re.test(ch)) { set.add(n); break; }
  return set;
}

const CONF = Object.fromEntries(("аa еe оo рp сc хx уy іi јj ѕs ԁd ԛq ԝw һh ӏl ɡg οo νv ρp αa ιi ʏy ᴠv ᴡw ᴢz ᴏo ᴘp ᴅd ᴇe ʜh ɪi ᴋk ʟl ᴍm ɴn ʀr ꜱs ᴛt ᴜu ɑa ϲc ϳj ѵv ѡw ցg հh օo սu ոn")
  .split(" ").map((p) => [p[0], p[1]]));

export function skeleton(s) {
  const t = [...String(s).normalize("NFKD").replace(/\p{M}/gu, "").toLowerCase()].map((c) => CONF[c] || c).join("");
  return t.replace(/rn/g, "m").replace(/vv/g, "w").replace(/[1i]/g, "l").replace(/0/g, "o");
}
const isFullyConfusable = (s) => /[^\x00-\x7f]/.test(s) && [...s].every((c) => /[a-z0-9-]/.test(c) || CONF[c]);

function within1(a, b) {
  const la = a.length, lb = b.length;
  if (Math.abs(la - lb) > 1) return false;
  let i = 0;
  while (i < la && i < lb && a[i] === b[i]) i++;
  if (la === lb) return a.slice(i + 1) === b.slice(i + 1) || (a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2));
  return la > lb ? a.slice(i + 1) === b.slice(i) : b.slice(i + 1) === a.slice(i);
}

const BR = BRANDS.map((b) => ({ ...b, sk: skeleton(b.k) }));
const BRAND_RES = BR.map((b) => ({ b, res: b.domains.map((d) => new RegExp("(^|[.-])" + d.replace(/\./g, "\\.") + "(?=$|[.-])")) }));

const LEVEL = { critical: 4, high: 3, medium: 2, info: 1 };
export const isAlerting = (findings) => findings.some((f) => f.level === "critical" || f.level === "high");
const PRIVATE_IP = /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/;

// ctx : { popular: Set de domaines connus, trusted: (host) => bool }
export function analyzeUrl(urlStr, ctx = {}) {
  let u;
  try { u = new URL(urlStr); } catch { return { host: "", domain: "", findings: [] }; }
  if (!/^https?:$/.test(u.protocol)) return { host: "", domain: "", findings: [] };
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  const f = [];
  const add = (id, level, title, detail) => f.push({ id, level, title, detail });
  const done = (domain = "") => ({ host, domain, findings: f.sort((a, b) => LEVEL[b.level] - LEVEL[a.level]) });

  let user = u.username;
  try { user = decodeURIComponent(u.username); } catch {}
  if (user && /[a-z0-9-]+\.[a-z]{2,}/i.test(user)) {
    add("userinfo", "high", "Faux nom de site avant le « @ »", `Ce qui précède le « @ » (${user}) n’est qu’un identifiant. Le vrai site est ${host}.`);
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) {
    if (!PRIVATE_IP.test(host) && host !== "[::1]") add("ip-host", "medium", "Adresse IP brute", "Le site n’a pas de nom de domaine : fréquent pour des pages frauduleuses temporaires.");
    return done(host);
  }
  if (ctx.trusted && ctx.trusted(host)) return { host, domain: "", findings: [] };

  const reg = registrable(host);
  if (!reg.hosted && ctx.popular && ctx.popular.has(reg.domain)) return done(reg.domain);
  if (!host.includes(".")) return done(reg.domain);

  // 1. Punycode et homographes
  for (const l of host.split(".")) {
    if (!l.startsWith("xn--")) continue;
    let dec;
    try { dec = punyDecode(l.slice(4)); } catch { add("punycode-invalid", "high", "Nom punycode invalide", `« ${l} » n’est pas du punycode valide.`); continue; }
    const sc = scriptsOf(dec);
    const risky = [...sc].filter((s) => s === "Cyrillic" || s === "Greek" || s === "Armenian");
    if (sc.has("Latin") && risky.length) {
      add("homograph-mixed", "critical", "Lettres d’alphabets mélangés (homographe)",
        `« ${dec} » mélange des lettres latines et ${risky.join("/")} qui se ressemblent : technique classique d’imitation d’un site connu. Adresse réelle : ${host}.`);
    } else if (isFullyConfusable(dec)) {
      add("punycode-confusable", "high", "Nom écrit avec des lettres imitant le latin",
        `« ${dec} » (${[...sc].join("/")}) ressemble à « ${skeleton(dec)} ». Adresse réelle : ${host}.`);
    } else {
      add("idn", "info", "Nom de domaine international", `« ${dec} » s’écrit « ${l} » en punycode.`);
    }
  }

  // 2. Imitation d'une marque par le nom de domaine lui-même
  const regLabel = decodeLabel(reg.label).toLowerCase();
  const flat = regLabel.replace(/-/g, "");
  let imitation = false;
  if (!BRAND_DOMAINS.has(reg.domain)) {
    const sk = skeleton(flat);
    let edit = null, hit = null;
    for (const b of BR) {
      if (b.k.length < 5 || flat === b.k) continue;
      if (sk === b.sk) { hit = b; break; }
      if (!edit && b.s >= 1 && b.k.length >= 6 && flat.length >= 6 && /^[a-z0-9]+$/.test(flat) && within1(flat, b.k)) edit = b;
    }
    imitation = !!(hit || edit);
    if (hit) {
      const ascii = /^[a-z0-9-]+$/.test(regLabel);
      add(ascii ? "typosquat-brand" : "homograph-brand", ascii ? "high" : "critical",
        ascii ? `Imite « ${hit.k} » avec des caractères échangés` : `Lettres imitant « ${hit.k} »`,
        `« ${toUnicodeHost(reg.domain)} » ressemble à ${hit.domains[0]} sans en être le site officiel.`);
    } else if (edit) {
      add("typosquat", "medium", `Très proche de « ${edit.k} »`, `« ${reg.domain} » ne diffère que d’une lettre de ${edit.domains[0]} : faute de frappe exploitée ou volontaire.`);
    }
    for (const b of BR) {
      if (b.s !== 2 || flat !== b.k) continue;
      add("brand-name-elsewhere", reg.hosted ? "high" : "medium", `Porte le nom « ${b.k} » sans être son site`,
        `Le site officiel est ${b.domains[0]}, pas ${reg.domain}.`);
      break;
    }
  }

  // 3. Sous-domaines trompeurs : la marque apparaît dans l'adresse, mais le site appartient à quelqu'un d'autre
  const subStart = host.length - reg.domain.length - 1;
  const sub = subStart > 0 ? host.slice(0, subStart) : "";
  let trompe = false;
  for (const { b, res } of BRAND_RES) {
    if (b.domains.includes(reg.domain)) continue;
    for (const re of res) {
      const m = re.exec(host);
      if (!m) continue;
      const end = m.index + m[0].length;
      if (end <= subStart || host[end] === "-") {
        add("brand-in-host", "critical", "Adresse en trompe-l’œil",
          `L’adresse contient « ${m[0].replace(/^[.-]/, "")} », mais le site appartient à « ${reg.domain} ». Seule la fin de l’adresse, avant le premier « / », identifie le propriétaire.`);
        trompe = true;
        break;
      }
    }
    if (trompe) break;
  }
  if (!trompe && !imitation) {
    const subTokens = sub.split(/[.-]/).filter(Boolean);
    const regTokens = reg.label.split("-");
    for (const b of BR) {
      if (b.s === 0 || b.k.length < 4 || b.domains.includes(reg.domain)) continue;
      const longStrong = b.s === 2 && b.k.length >= 6;
      if (subTokens.includes(b.k)) {
        add("brand-subdomain", b.s === 2 ? "high" : "medium", `Sous-domaine imitant « ${b.k} »`,
          `« ${b.k} » n’est ici qu’un sous-domaine de « ${reg.domain} », qui n’a aucun lien avec ${b.domains[0]}.`);
        break;
      }
      if (reg.hosted && (regTokens.includes(b.k) || (longStrong && flat.includes(b.k)))) {
        add("brand-hosted", "high", `Page hébergée imitant « ${b.k} »`,
          `N’importe qui peut créer « ${host} » sur ${reg.domain.split(".").slice(1).join(".")} : ce n’est pas le site de ${b.domains[0]}.`);
        break;
      }
      if (!reg.hosted && ((regTokens.includes(b.k) && regTokens.length > 1) || (longStrong && flat.includes(b.k) && flat !== b.k))) {
        add("brand-combo", "medium", `Nom accolé à « ${b.k} »`,
          `« ${reg.domain} » reprend « ${b.k} » mais n’est pas ${b.domains[0]}.`);
        break;
      }
    }
  }

  if (host.split(".").length >= 6 && !reg.hosted) add("deep-subdomains", "info", "Adresse très longue", "De nombreux sous-domaines servent parfois à noyer le vrai nom du site.");
  if ((reg.label.match(/-/g) || []).length >= 3) add("hyphens", "info", "Nom à rallonge", "Beaucoup de tirets : fréquent dans les noms de sites jetables.");
  return done(reg.domain);
}
