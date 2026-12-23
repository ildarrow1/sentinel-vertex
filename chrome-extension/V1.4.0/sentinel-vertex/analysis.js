// Analyse des adresses : homographes, punycode, sous-domaines trompeurs, imitation de marques (fonctions pures)
import { siteOf } from "./psl.js";
import { BRANDS, BRAND_DOMAINS } from "./brands.js";

// Hébergeurs où n'importe qui obtient un sous-domaine, absents de la liste officielle des suffixes
const HOSTING = new Set(("square.site godaddysites.com mystrikingly.com surge.sh infinityfreeapp.com epizy.com rf.gd wuaze.com " +
  "webcindario.com atwebpages.com notion.site lovable.app bubbleapps.io ngrok-free.app ngrok.app ngrok.dev trycloudflare.com wixstudio.com wixsite.com jimdosite.com " +
  "jimdofree.com yolasite.com ucoz.com site123.me tilda.ws canva.site base44.app webflow.io framer.app framer.website framer.ai typedream.app " +
  "blogspot.com blogspot.fr weebly.com 000webhostapp.com glitch.me repl.co replit.app hopto.org zapto.org ddns.net duckdns.org serveo.net loca.lt " +
  "myportfolio.com teachable.com zyrosite.com start.page bio.link hostingersite.com carrd.co strikingly.com simplesite.com vercel.app netlify.app " +
  "pages.dev workers.dev web.app firebaseapp.com github.io gitlab.io herokuapp.com onrender.com azurewebsites.net wordpress.com " +
  "webnode.com webnode.fr webnode.es webnode.it webnode.page webador.com webador.fr e-monsite.com over-blog.com canalblog.com eklablog.com hautetfort.com pagesperso-orange.fr tumblr.com neocities.org x10.mx " +
  "squarespace.com bio.site brizy.site mailchimpsites.com zohosites.com zohopublic.com clickfunnels.com hs-sites.com hubspotpagebuilder.com ghost.io jotform.com jsbin.com").split(" "));
// Tunnels temporaires et DNS dynamiques : la machine derrière l'adresse peut changer d'une heure à l'autre
const TEMP_HOST = new Set(("trycloudflare.com ngrok.io ngrok-free.app ngrok.app ngrok.dev loca.lt serveo.net duckdns.org ddns.net hopto.org zapto.org sytes.net " +
  "myftp.biz myftp.org no-ip.org no-ip.biz servehttp.com redirectme.net dynu.net freeddns.org").split(" "));
// Relais d'entreprise, traduction et catalogues d'applications : l'adresse contient volontairement le nom d'un autre service
const PROXIES = ["mcas.ms", "mcas-gov.ms", "mcas-gov.us", "goskope.com", "myshn.net", "translate.goog", "softonic.com", "uptodown.com", "aptoide.com", "appwesome.com", "apkpure.com", "malavida.com"];
const NOT_FAKE = new Set(["openal.org", "openal-soft.org"]); // bibliothèque audio OpenAL, pas une imitation d'OpenAI

export function registrable(host) {
  const h = String(host).toLowerCase().replace(/\.$/, "");
  const r = siteOf(h);
  if (r.hosted || !h.includes(".")) return r;
  const parts = h.split(".");
  for (let i = 1; i < parts.length - 1; i++) {
    const suffix = parts.slice(i).join(".");
    if (HOSTING.has(suffix)) return i === 1 && parts[0] === "www" ? r : { domain: parts[i - 1] + "." + suffix, label: parts[i - 1], hosted: true }; // « www.weebly.com » est le site du service lui-même
  }
  return r;
}

// Extensions où les domaines malveillants sont bien plus fréquents que la moyenne (mesuré sur des listes de menaces et de trafic réel).
// Ce n'est qu'un indice : il ne déclenche jamais une alerte à lui seul.
export const RISK_TLD = new Set(("bond casa cfd click courses cyou digital help icu live luxe qpon rest sbs shop surf top vu xyz yoga beer pro " +
  "zip mov quest monster autos boats hair makeup skin loan download stream racing review date faith lol buzz homes work cam support").split(" "));

// Mots typiques des adresses d'hameçonnage quand ils sont accolés à une marque
const RISK_WORDS = new Set(("login logon signin connexion connecter identification authentification authentication auth secure secured secur securite security " +
  "verif verifier verification verify validation valider confirm confirmation miseajour maj renouvellement renouveler remboursement rembourser refund suspendu suspension suspended " +
  "bloque deblocage unlock livraison delivery colis paiement payment facture facturation billing invoice amende amendes regularisation regulariser reglement " +
  "recuperation recovery restore restitution wallet airdrop giveaway cadeau gagnant support assistance helpdesk account compte moncompte monespace " +
  "webmail alerte alert notification notif urgent update suivi reexpedition douane frais").split(" "));
const STRONG_WORDS = /(?:^|[-.])(?:login|logon|signin|connexion|verif\w*|verify|secur\w*|confirm\w*|remboursement|refund|livraison|paiement|payment|amendes?|suspend\w*|unlock|deblocage|authent\w*)(?=$|[-.])/;
const RISK_PARTS = ["connexion", "verification", "livraison", "remboursement", "securite", "paiement", "authentif", "renouvellement", "regularisation", "espaceclient", "moncompte", "monespace", "identification", "suspension", "reexpedition"];
export const hasRiskWord = (label, brand = "") => {
  const rest = brand ? label.replace(brand, "-") : label;
  const tokens = rest.split(/[-_]/).filter(Boolean);
  const flat = rest.replace(/[-_]/g, "");
  return tokens.some((t) => RISK_WORDS.has(t) || RISK_WORDS.has(t.replace(/\d+$/, ""))) || RISK_PARTS.some((w) => flat.includes(w));
};

// Projets de développeurs autour d'un service : « discord-bot-panel.onrender.com ». Simple indice, le contenu de la page tranchera. (« netflix-clone » reste une alerte : la page a tout de l’original.)
const DEV_WORDS = /(?:^|[-_])(?:bots?|api|sdk|cli|wiki|docs?|documentation|tracker|stats|downloader|tutorial|tuto|portfolio|webhooks?|plugin|theme|wrapper|scraper|parser)(?=$|[-_\d])/;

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

const CONF = Object.fromEntries(("аa еe оo рp сc хx уy іi јj ѕs ԁd ԛq ԝw һh ӏl ɡg οo νv ρp αa ιi ʏy ᴠv ᴡw ᴢz ᴏo ᴘp ᴅd ᴇe ʜh ɪi ᴋk ʟl ᴍm ɴn ʀr ꜱs ᴛt ᴜu ɑa ϲc ϳj ѵv ѡw ցg հh օo սu ոn " +
  "ıi łl øo đd ħh ŧt ƙk ƚl ɩi ʋv ɯw κk τt ωw εe ηn υu χx мm тt кk вb нh гr бb ьb ѐe ԍg ԏt յj զq ղn ռn ıi ǝe ʂs ƞn ɓb ɗd ɠg ⲟo ⲣp ⲥc")
  .split(" ").map((p) => [p[0], p[1]]));

export function skeleton(s) {
  const t = [...String(s).normalize("NFKD").replace(/\p{M}/gu, "").toLowerCase()].map((c) => CONF[c] || c).join("");
  return t.replace(/rn/g, "m").replace(/vv/g, "w").replace(/[1i]/g, "l").replace(/0/g, "o");
}
const STRICT = new Set("аеорсхуіјѕԁԛԝһӏοναιυ");  // lettres quasi identiques au latin (les autres ne servent qu'à la comparaison avec une marque)
const isFullyConfusable = (s) => /[^\x00-\x7f]/.test(s) && [...s].every((c) => /[a-z0-9-]/.test(c) || STRICT.has(c));

function within1(a, b) {
  const la = a.length, lb = b.length;
  if (Math.abs(la - lb) > 1) return false;
  let i = 0;
  while (i < la && i < lb && a[i] === b[i]) i++;
  if (la === lb) return a.slice(i + 1) === b.slice(i + 1) || (a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2));
  return la > lb ? a.slice(i + 1) === b.slice(i) : b.slice(i + 1) === a.slice(i);
}

const BR = BRANDS.map((b) => ({ ...b, sk: skeleton(b.k) }));
const esc = (d) => d.replace(/\./g, "\\.");
const BRAND_RES = BR.map((b) => ({ b, res: b.domains.map((d) => new RegExp("(^|[.-])" + esc(d) + "(?=$|[.-])")) }));

const LEVEL = { critical: 4, high: 3, medium: 2, info: 1 };
export const isAlerting = (findings) => findings.some((f) => f.level === "critical" || f.level === "high");
const PRIVATE_IP = /^(10\.|127\.|0\.0\.0\.0$|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/;
const LOCAL_NAME = /^(?:localhost|[^.]+)$|\.(?:localhost|local|lan|home|internal|localdomain|home\.arpa|test|example|invalid)$/;

// Adresse d'un appareil du réseau local (box, imprimante, serveur de test...) : jamais sur Internet
export function isPrivateHost(host) {
  const h = String(host || "").toLowerCase().replace(/\.$/, "");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return PRIVATE_IP.test(h);
  if (h.startsWith("[")) return /^\[(?:::1?|::ffff:|f[cd]|fe[89ab])/.test(h);
  return !!h && LOCAL_NAME.test(h);
}

// ctx : { popular: { has(domaine) }, trusted: (host) => bool }
export function analyzeUrl(urlStr, ctx = {}) {
  let u;
  try { u = new URL(urlStr); } catch { return { host: "", domain: "", findings: [] }; }
  if (!/^https?:$/.test(u.protocol)) return { host: "", domain: "", findings: [] };
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  const f = [];
  const add = (id, level, title, detail, brand) => f.push(brand ? { id, level, title, detail, brand } : { id, level, title, detail });
  const done = (domain = "") => ({ host, domain, findings: f.sort((a, b) => LEVEL[b.level] - LEVEL[a.level]) });
  if (ctx.trusted && ctx.trusted(host)) return { host, domain: "", findings: [] };

  let user = u.username;
  try { user = decodeURIComponent(u.username); } catch {}
  if (user && /[a-z0-9-]+\.[a-z]{2,}/i.test(user)) {
    add("userinfo", "high", "Faux nom de site avant le « @ »", `Ce qui précède le « @ » (${user.slice(0, 80)}) n’est qu’un identifiant. Le vrai site est ${host}.`);
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) {
    if (!isPrivateHost(host)) add("ip-host", "medium", "Adresse IP brute", "Le site n’a pas de nom de domaine : fréquent pour des pages frauduleuses temporaires.");
    return done(host);
  }

  const reg = registrable(host);
  if (!reg.hosted && ctx.popular && ctx.popular.has(reg.domain)) return done(reg.domain);
  if (isPrivateHost(host) || PROXIES.some((d) => host === d || host.endsWith("." + d))) return done(reg.domain);
  const tld = reg.domain.slice(reg.domain.lastIndexOf(".") + 1);
  const riskyTld = RISK_TLD.has(tld);

  // 1. Punycode et homographes
  for (const l of host.split(".")) {
    if (!l.startsWith("xn--")) continue;
    let dec;
    try { dec = punyDecode(l.slice(4)); } catch { add("punycode-invalid", "high", "Nom punycode invalide", `« ${l} » n’est pas du punycode valide.`); continue; }
    const sc = scriptsOf(dec);
    const risky = [...sc].filter((x) => x === "Cyrillic" || x === "Greek" || x === "Armenian");
    if (sc.has("Latin") && risky.length) {
      add("homograph-mixed", "critical", "Lettres d’alphabets mélangés (homographe)",
        `« ${dec} » mélange des lettres latines et ${risky.join("/")} qui se ressemblent : technique classique d’imitation d’un site connu. Adresse réelle : ${host}.`);
    } else if (risky.length && !tld.startsWith("xn--") && isFullyConfusable(dec)) {
      add("punycode-confusable", "high", "Nom écrit avec des lettres imitant le latin",
        `« ${dec} » (${[...sc].join("/")}) ressemble à « ${skeleton(dec)} ». Adresse réelle : ${host}.`);
    } else {
      add("idn", "info", "Nom de domaine international", `« ${dec} » s’écrit « ${l} » en punycode.`);
    }
  }

  // 2. Imitation d'une marque par le nom de domaine lui-même
  const regLabel = decodeLabel(reg.label).toLowerCase();
  const flat = regLabel.replace(/-/g, "");
  const ascii = /^[a-z0-9-]+$/.test(regLabel);
  const official = BRAND_DOMAINS.has(reg.domain) || NOT_FAKE.has(reg.domain);
  let imitation = false;
  if (!official) {
    const sk = skeleton(flat), skTokens = regLabel.split("-").map(skeleton);
    // Marque cachée dans un nom plus long : mot entier, début ou fin (« medicalcloud » ne cache pas « icloud »)
    const hides = (b) => skTokens.includes(b.sk) || (b.k !== "icloud" && (b.k.length >= 8 ? sk.includes(b.sk) : sk.startsWith(b.sk) || sk.endsWith(b.sk)));
    let edit = null, hit = null, same = null, part = null;
    for (const b of BR) {
      if (flat === b.k) { if (!same || b.s > same.s) same = b; continue; }
      if (b.k.length < 5) continue;
      if (sk === b.sk && !hit) hit = b;
      else if (!part && b.s === 2 && b.k.length >= 6 && !flat.includes(b.k) && hides(b)) part = b; // « paypa1-login », « rnicrosoft-support »
      if (!edit && b.s >= 1 && b.k.length >= 6 && flat.length >= 6 && /^[a-z0-9]+$/.test(flat) && within1(flat, b.k)) edit = b;
    }
    if (same) hit = edit = part = null;
    imitation = !!(hit || edit || part);
    if (hit) {
      const sure = hit.k.length >= 6 || /\d|rn|vv/.test(flat) || riskyTld || hasRiskWord(regLabel); // « antal », « amell » : mots existants
      add(ascii ? "typosquat-brand" : "homograph-brand", !ascii ? "critical" : sure ? "high" : "medium",
        ascii ? `Imite « ${hit.k} » avec des caractères échangés` : `Lettres imitant « ${hit.k} »`,
        `« ${toUnicodeHost(reg.domain)} » ressemble à ${hit.domains[0]} sans en être le site officiel.`, hit.k);
    } else if (part) {
      const sure = !ascii || riskyTld || reg.hosted || hasRiskWord(regLabel);
      add(ascii ? "typosquat-brand" : "homograph-brand", sure ? "high" : "medium", `Imite « ${part.k} » avec des caractères échangés`, `« ${toUnicodeHost(reg.domain)} » cache « ${part.k} » sous une autre orthographe. Le site officiel est ${part.domains[0]}.`, part.k);
    } else if (edit) {
      // Une lettre d'écart : simple indice, sauf si l'extension est très abusée
      add("typosquat", riskyTld && edit.k.length >= 7 ? "high" : "medium", `Très proche de « ${edit.k} »`, `« ${reg.domain} » ne diffère que d’une lettre de ${edit.domains[0]} : faute de frappe exploitée ou volontaire.`, edit.k);
    } else if (same && same.s === 2) {
      const oddHyphen = regLabel !== same.k && !same.domains.some((d) => d.startsWith(regLabel + "."));
      const doubled = !same.global && /^com?\.[a-z]{2}$/.test(reg.domain.slice(reg.label.length + 1)); // roblox.com.pt : « .com » suivi d'une 2e extension
      const codeHost = /\.(?:github|gitlab)\.io$/.test(reg.domain);                                  // microsoft.github.io est bien à Microsoft
      add("brand-name-elsewhere", (reg.hosted && !codeHost) || riskyTld || oddHyphen || doubled ? "high" : "medium", `Porte le nom « ${same.k} » sans être son site`,
        `Le site officiel est ${same.domains[0]}, pas ${reg.domain}.`, same.k);
    }
    // « gouv » hors de gouv.fr : impots-gouv.fr, ameli-gouv.com...
    if (/-gouv(?:-?fr)?(?:-|$)|^gouv-?fr-|gouvfr$/.test(regLabel)) {
      add("fake-gov", "high", "Se fait passer pour un site du gouvernement", `Les sites de l’État français se terminent par « .gouv.fr ». « ${reg.domain} » n’en fait pas partie.`);
    }
  }

  // 3. Sous-domaines trompeurs : la marque apparaît dans l'adresse, mais le site appartient à quelqu'un d'autre
  const subStart = host.length - reg.domain.length - 1;
  const sub = subStart > 0 ? host.slice(0, subStart) : "";
  let trompe = false;
  if (!official) {
    for (const { b, res } of BRAND_RES) {
      if (b.domains.includes(reg.domain)) continue;
      for (const re of res) {
        const m = re.exec(host);
        if (!m || (b.s === 0 && m[1] === "-")) continue; // « driver-free.fr.softonic.com » ne vise pas free.fr
        const end = m.index + m[0].length;
        if (end <= subStart || host[end] === "-") {
          add("brand-in-host", "critical", "Adresse en trompe-l’œil",
            `L’adresse contient « ${m[0].replace(/^[.-]/, "")} », mais le site appartient à « ${reg.domain} ». Seule la fin de l’adresse, avant le premier « / », identifie le propriétaire.`, b.k);
          trompe = true;
          break;
        }
      }
      if (trompe) break;
    }
    if (!trompe && /(?:^|[.-])(?:[a-z0-9-]+[.-])?gouv[.-]fr[.-]/.test(host)) {
      add("gov-in-host", "critical", "Adresse en trompe-l’œil", `L’adresse contient « gouv.fr », mais le site appartient à « ${reg.domain} ».`);
      trompe = true;
    }
  }
  if (!trompe && !imitation && !official) {
    const subTokens = [...sub.split(/[.-]/), ...sub.split(".").map((l) => l.replace(/-/g, ""))].filter(Boolean); // « bnp-paribas. » vaut « bnpparibas. »
    const regTokens = regLabel.split("-");
    for (const b of BR) {
      if (b.k.length < 3 || b.domains.includes(reg.domain)) continue;
      if (b.s === 0) {
        // Mot courant (free, orange, visa...) : seulement s'il est accolé à un mot typique de l'hameçonnage
        if (regTokens.includes(b.k) && regTokens.length > 1 && hasRiskWord(regLabel, b.k)) { add("brand-combo", "medium", `Nom accolé à « ${b.k} »`, `« ${reg.domain} » reprend « ${b.k} » mais n’est pas ${b.domains[0]}.`, b.k); break; }
        continue;
      }
      const longStrong = b.s === 2 && b.k.length >= 6;
      if (b.k.length >= 4 && subTokens.includes(b.k)) {
        // paypal.exemple.com : courant pour une page d'état ou un connecteur, suspect si le reste l'est aussi
        const worse = b.s === 2 && (reg.hosted || riskyTld || hasRiskWord(regLabel) || STRONG_WORDS.test(sub));
        add("brand-subdomain", worse ? "high" : "medium", `Sous-domaine imitant « ${b.k} »`,
          `« ${b.k} » n’est ici qu’un sous-domaine de « ${reg.domain} », qui n’a aucun lien avec ${b.domains[0]}.`, b.k);
        break;
      }
      if (reg.hosted && (regTokens.includes(b.k) || (longStrong && flat.includes(b.k)))) {
        if (b.domains.some((d) => reg.domain.endsWith("." + d))) continue; // withgoogle.com appartient à Google
        // « paypal-com », « www-paypal-fr » : adresse officielle recopiée avec des tirets
        const copied = b.domains.some((d) => regLabel === d.replace(/\./g, "-") || regLabel === "www-" + d.replace(/\./g, "-") || regLabel.startsWith(d.replace(/\./g, "-") + "-"));
        const code = /\.(?:github|gitlab|gitbook|readthedocs)\.io$/.test(reg.domain); // pages de projets : nommer une marque y est courant
        add("brand-hosted", copied || hasRiskWord(regLabel, b.k) || (b.s === 2 && !code && !DEV_WORDS.test(regLabel)) ? "high" : "medium", `Page hébergée imitant « ${b.k} »`,
          `N’importe qui peut créer « ${host} » sur ${reg.domain.split(".").slice(1).join(".")} : ce n’est pas le site de ${b.domains[0]}.`, b.k);
        break;
      }
      if (!reg.hosted && ((regTokens.includes(b.k) && regTokens.length > 1) || (longStrong && flat.includes(b.k) && flat !== b.k))) {
        const worse = hasRiskWord(regLabel, b.k);
        add("brand-combo", worse ? "high" : "medium", worse ? `Imite « ${b.k} » avec un mot rassurant ou alarmant` : `Nom accolé à « ${b.k} »`,
          `« ${reg.domain} » reprend « ${b.k} » mais n’est pas ${b.domains[0]}.${worse ? " Marque + mot comme « connexion », « livraison » ou « remboursement » : schéma très courant d’hameçonnage." : ""}`, b.k);
        break;
      }
    }
  }

  if ([...TEMP_HOST].some((d) => host.endsWith("." + d))) add("temp-host", "medium", "Adresse temporaire", "Tunnel ou DNS dynamique : la machine derrière cette adresse peut changer à tout moment. Rare pour un vrai site.");
  if (riskyTld && !imitation && !trompe && STRONG_WORDS.test(host.slice(0, host.length - tld.length - 1))) add("login-words", "medium", "Mots de connexion sur une extension à risque", `« ${host} » emploie des mots comme « login » ou « verif » avec une extension souvent détournée.`);
  if (host.split(".").length >= 6 && !reg.hosted) add("deep-subdomains", "info", "Adresse très longue", "De nombreux sous-domaines servent parfois à noyer le vrai nom du site.");
  if ((reg.label.match(/-/g) || []).length >= 3) add("hyphens", "info", "Nom à rallonge", "Beaucoup de tirets : fréquent dans les noms de sites jetables.");
  if (riskyTld) add("risky-tld", "info", `Extension « .${tld} » souvent détournée`, "Cette extension est bien plus utilisée que la moyenne par des sites frauduleux. Ce n’est qu’un indice.");
  return done(reg.domain);
}
