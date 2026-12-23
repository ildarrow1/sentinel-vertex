// Analyse du contenu d'une page (fonctions pures) : fausse page de connexion, faux support technique, fausse mise à jour, en-têtes de sécurité.
// Les listes de hameçonnage ont toujours un temps de retard ; ces règles repèrent une page piégée dès sa première heure,
// en comparant ce que la page PRÉTEND être (titre, logos, liens) à ce qu'elle EST (adresse, âge, hébergeur).
import { BRANDS, BRAND_DOMAINS } from "./brands.js";
import { registrable, hasRiskWord, RISK_TLD, isPrivateHost } from "./analysis.js";

const plain = (s) => String(s || "").normalize("NFKD").replace(/\p{M}/gu, "").toLowerCase().replace(/[’`]/g, "'");
const wordsOf = (s) => plain(s).split(/[^a-z0-9]+/).filter(Boolean);
const same = (host, d) => host === d || host.endsWith("." + d);
const ownsHost = (b, host) => b.domains.some((d) => same(host, d));

// Une marque « tient » un segment de titre quand il ne contient presque rien d'autre : « PayPal – Connexion », « Se connecter à PayPal ».
// « Comment vendre sans PayPal : notre comparatif » n'en fait pas une page PayPal.
function claim(text, b) {
  const segs = String(text || "").slice(0, 300).split(/\s[-–—|·•:»«]+\s|[|–—·•»«]/).filter((x) => x.trim());
  let best = 0;
  for (const seg of segs) {
    const w = wordsOf(seg), flat = w.join("");
    if (!w.length) continue;
    for (const k of [b.k, ...b.alias]) {
      if (b.s === 0 && k === b.k) { if (w.includes(k) && w.length <= 3) best = Math.max(best, 2); continue; } // mot courant : segment très court exigé
      const hit = k.length >= 7 ? flat.includes(k) : w.includes(k) || (k.length >= 5 && w.some((x, i) => x + (w[i + 1] || "") === k));
      if (!hit) continue;
      const rest = Math.max(0, flat.length - k.length);
      best = Math.max(best, w.length <= 6 && rest <= 26 ? 3 : 1);
    }
  }
  return best;
}

// Nom affiché en grand dans la page : « PayPal », « Connexion à votre compte PayPal ». « Se connecter avec Google » n'est qu'un bouton.
const FILLER = new Set(("se connecter connectez vous connexion a au aux votre mon ma de du d l un une compte espace client clients abonne abonnes personnel particulier particuliers professionnel securise securisee identification authentification identifiez " +
  "bienvenue sur chez login log in sign signin to your on account secure secured welcome my online en ligne acces accedez portail service services officiel gouv fr com").split(" "));
function named(text, b) {
  const w = wordsOf(text);
  if (!w.length || w.length > 9 || w.some((x) => /^(?:avec|with|via|using|or|ou|sans|without)$/.test(x))) return false;
  const names = [b.k, ...b.alias], core = w.filter((x) => !FILLER.has(x));
  return names.includes(core.join("")) || names.includes(core.filter((x) => !/^(?:la|le|les|the)$/.test(x)).join(""));
}

const VIA = /\b(?:avec|with|via|using)\b/; // « Se connecter avec Google », « Payer avec PayPal »

const LOGIN_TXT = /connexion|connecter|s'identifier|identifi|authentifi|log ?in|sign ?in|mon compte|espace client|acceder a mon|webmail|verif|valid|mot de passe|password|paiement|payment|carte bancaire/;

// Remet un relevé dans la forme attendue : types vérifiés, tailles bornées. Rien de ce qui vient d'une page n'est supposé correct.
export function tidyFacts(raw) {
  const r = raw && typeof raw === "object" ? raw : {}, str = (x, n) => (typeof x === "string" ? x.slice(0, n) : ""), list = (x, n, len) => (Array.isArray(x) ? x : []).slice(0, n).map((v) => str(v, len)).filter(Boolean);
  const links = {};
  for (const [h, n] of Object.entries(r.links && typeof r.links === "object" ? r.links : {}).slice(0, 40)) if (Number.isFinite(n) && n > 0) links[h.slice(0, 253)] = n;
  return {
    title: str(r.title, 200), site: str(r.site, 100), heads: list(r.heads, 6, 120), alts: list(r.alts, 8, 80), buttons: list(r.buttons, 8, 40), pwd: Number(r.pwd) > 0 ? 1 : 0, card: r.card === true, otp: r.otp === true, email: r.email === true, seed: r.seed === true,
    action: str(r.action, 500), assets: list(r.assets, 60, 253), links, bars: list(r.bars, 8, 160), path: str(r.path, 300), insecure: r.insecure === true
  };
}

// Dossiers internes d'un site : une page de connexion n'a rien à y faire, sauf si le site a été piraté
export const INNER_PATH = /\/(?:wp-content|wp-includes|wp-admin\/(?:css|images|js)|\.well-known|cgi-bin|tmp|uploads)\//i;
// Services qui transmettent un formulaire par courriel ou dans un tableau : pratiques pour une page de contact, jamais utilisés par une vraie connexion
const RELAY = new RegExp("(?:^|\\.)(?:" + ("formspree.io formsubmit.co formsubmit.io submit-form.com formspark.io formcarry.com getform.io getform.com formbold.com web3forms.com staticforms.xyz un-static.com usebasin.com formbackend.com smartforms.dev " +
  "kwes.io kwesforms.com fabform.io herotofu.com formkeep.com formcake.com pageclip.co nocodeform.io emailjs.com webhook.site requestbin.com requestbin.net pipedream.net beeceptor.com").replace(/\./g, "\\.").split(" ").join("|") + ")$|^script\\.google\\.com$");
// Serveurs réservés aux pages de connexion de Microsoft. Les copies (et les relais qui interceptent la double authentification) les reprennent, avec un titre passe-partout : « Connectez-vous à votre compte »
const MS_LOGIN = /^(?:aadcdn|logincdn|acctcdn)\./;

// f : relevé fait par guard.js · ctx : { host, known, open, common, findings, age, youngDays }
// open : domaine connu où chacun publie sa propre page (Google Sites, pages perso Free)
// -> { level: "none" | "warn" | "critical", score, brand, reasons[] }
export function judgePage(f, ctx) {
  const none = { level: "none", score: 0, brand: "", reasons: [] };
  const host = ctx.host;
  if (!f || !host || ctx.known || isPrivateHost(host)) return none;
  const reg = registrable(host), hosted = reg.hosted || !!ctx.open, anyone = !!ctx.open && reg.domain === "googleusercontent.com"; // jamais une page écrite par Google
  if (BRAND_DOMAINS.has(reg.domain) && !hosted) return none;
  const login = f.pwd > 0 || f.card || f.otp || f.seed || (f.email && LOGIN_TXT.test(plain([f.title, ...(f.heads || []), ...(f.buttons || [])].join(" "))));
  if (!login) return none;

  const ids = new Set((ctx.findings || []).map((x) => x.id));
  const tld = reg.domain.split(".").pop();
  const risky = RISK_TLD.has(tld), temp = ids.has("temp-host"), ip = ids.has("ip-host");
  const age = ctx.age == null ? null : ctx.age, young = age != null && age < Math.max(ctx.youngDays || 14, 30);
  const shady = hosted || temp || young || risky;

  // ---- Quelle marque la page prétend-elle être ?
  let best = null;
  const links = Object.entries(f.links || {}), nLinks = links.reduce((a, [, n]) => a + n, 0);
  for (const b of BRANDS) {
    if (!anyone && (ownsHost(b, host) || ownsHost(b, reg.domain))) continue;
    const decor = b.k === "microsoft" && (f.assets || []).some((x) => MS_LOGIN.test(x)); // le décor de Microsoft vaut une signature
    const t = Math.max(claim(f.title, b), claim(f.site, b), decor || (shady && b.s > 0 && (f.heads || []).some((x) => named(x, b))) ? 2 : 0), h = (f.heads || []).concat(f.alts || []).some((x) => claim(x, b) >= 2 && !VIA.test(plain(x))) ? 1 : 0;
    const box = (f.bars || []).find((u) => { try { return ownsHost(b, new URL(/^https?:/i.test(u) ? u : "https://" + u).hostname.toLowerCase()); } catch { return false; } });
    if (!t && !h && !box) continue;
    const why = [];
    let sc = t + h;
    const soft = b.selfHost && !shady; // GitLab, Outlook web... installés par une entreprise sur son propre domaine : normal
    if (soft) sc = Math.min(sc, 1);
    if (t >= 2 || h) why.push(`La page se présente comme « ${nice(b)} », mais son adresse est ${anyone ? host : reg.domain}.`);
    const finding = (ctx.findings || []).find((x) => x.brand === b.k);
    if (finding && !soft) { sc += finding.level === "critical" || finding.level === "high" ? 4 : finding.id === "brand-name-elsewhere" ? 0 : 2; if (finding.id !== "brand-name-elsewhere") why.push(finding.title + "."); }
    if ((decor || (f.assets || []).some((x) => ownsHost(b, x))) && t + h >= 2) { sc += soft ? 1 : 2; why.push("Elle affiche des éléments copiés directement depuis le site officiel."); }
    const toBrand = links.filter(([x]) => ownsHost(b, x)).reduce((a, [, n]) => a + n, 0);
    if (toBrand >= 3 && toBrand >= nLinks * 0.5 && t + h >= 2) { sc += 2; why.push("Presque tous ses liens mènent au vrai site, pour faire illusion."); }
    if (box) { sc += /log-?in|sign-?in|oauth|\bauth|openid|account|session|connexion/i.test(box) && f.pwd ? 7 : 5; why.push(`Elle dessine une fausse fenêtre de navigateur affichant « ${String(box).slice(0, 60)} ».`); }
    if (!best || sc > best.sc) best = { b, sc, why, t, soft };
  }

  // ---- Contexte : l'adresse est-elle digne de confiance ?
  let score = 0, relay = false;
  const why = [];
  const add = (n, text) => { score += n; if (text) why.push(text); };
  if (hosted) add(best && best.t >= 2 ? 4 : 2, `Elle est installée chez un hébergeur ouvert à tous (${reg.hosted ? reg.domain.slice(reg.label.length + 1) : reg.domain}).`);
  if (temp) add(3, "Son adresse est temporaire (tunnel ou DNS dynamique).");
  if (ip) add(best && best.t >= 2 && !best.b.selfHost ? 4 : 2, "Elle n’a pas de nom de domaine, seulement une adresse IP.");
  if (best && best.t >= 2 && !best.soft && hasRiskWord(reg.label)) add(1, "Son nom emploie un mot typique de l’hameçonnage.");
  if (age != null) {
    if (age < (ctx.youngDays || 14)) add(4, `Ce site a été créé il y a ${age} jour${age > 1 ? "s" : ""}.`);
    else if (age < 90) add(best && best.t >= 2 && best.b.s === 2 ? 3 : 2, `Ce site a été créé il y a ${age} jours seulement.`);
    else if (age >= 730) add(-3); else if (age >= 365) add(-2);
  }
  if (risky && !reg.hosted) add(1);
  if (ctx.common) add(-3);
  if (f.insecure) add(3, "La connexion n’est pas chiffrée : ce que vous tapez peut être lu.");
  if (f.path && INNER_PATH.test(f.path) && best && best.t) add(best.t >= 2 ? 6 : 3, "Elle est cachée dans un dossier interne d’un site, probablement piraté.");
  if (f.action) {
    try {
      const a = new URL(f.action), ar = registrable(a.hostname.toLowerCase());
      relay = RELAY.test(a.hostname.toLowerCase()) && !!(f.pwd || f.card || f.otp || f.seed);
      if (relay) add(8, `Ce que vous saisissez part vers un service de formulaires (${a.hostname}) : une vraie page de connexion ne fait jamais cela.`);
      else if (/^https?:$/.test(a.protocol) && ar.domain !== reg.domain && !ctx.actionKnown) add(2, `Ce que vous saisissez est envoyé à un autre site : ${ar.domain}.`);
      if (a.protocol === "http:") add(2, "Le formulaire est envoyé sans chiffrement.");
    } catch {}
  }
  if (f.seed) add(8, "Elle demande la phrase secrète d’un portefeuille de cryptomonnaies : aucun service légitime ne la demande.");

  const total = score + (best ? best.sc : 0);
  const reasons = [...(best ? best.why : []), ...why];
  // Sans marque imitée ni phrase secrète, un mauvais contexte seul ne justifie qu'un avertissement
  const strong = (best && (best.t >= 2 || best.sc >= 5)) || f.seed;
  const level = strong && total >= 7 ? "critical" : ((strong || relay) && total >= 5) || total >= 8 ? "warn" : "none";
  return { level, score: total, brand: best && best.t + (best.sc >= 5 ? 1 : 0) ? nice(best.b) : "", key: best ? best.b.k : "", reasons: level === "none" ? [] : reasons.slice(0, 5) };
}

// Page ouverte depuis le disque (pièce jointe « facture.html ») : aucun service n'y demande un mot de passe
export function judgeLocal(f) {
  if (!f || !(f.pwd || f.card || f.otp || f.seed || f.email)) return { level: "none", brand: "", reasons: [] };
  const reasons = [];
  let best = null;
  for (const b of BRANDS) { const t = Math.max(claim(f.title, b), claim(f.site, b), ...f.heads.concat(f.alts).map((x) => (claim(x, b) >= 2 ? 2 : 0))); if (t >= 2 && (!best || t > best.t)) best = { b, t }; }
  if (best) reasons.push(`Ce document se présente comme « ${nice(best.b)} », mais c’est un simple fichier ouvert depuis votre ordinateur.`);
  try { const a = new URL(f.action), d = registrable(a.hostname.toLowerCase()).domain; if (/^https?:$/.test(a.protocol) && !isPrivateHost(a.hostname)) reasons.push(`Ce que vous y saisissez est envoyé à : ${d}.`); } catch {}
  if (f.seed) reasons.push("Il demande la phrase secrète d’un portefeuille de cryptomonnaies.");
  if (!reasons.length) return { level: "none", brand: "", reasons };
  return { level: "warn", brand: best ? nice(best.b) : "", reasons: [...reasons, "Aucun service ne demande un mot de passe par une pièce jointe."] };
}

const NICE = { paypal: "PayPal", creditagricole: "Crédit Agricole", bnpparibas: "BNP Paribas", societegenerale: "Société Générale", labanquepostale: "La Banque Postale", caisseepargne: "Caisse d’Epargne", caissedepargne: "Caisse d’Epargne",
  creditmutuel: "Crédit Mutuel", banquepopulaire: "Banque Populaire", americanexpress: "American Express", impots: "impots.gouv.fr", ameli: "Ameli (Assurance Maladie)", laposte: "La Poste", mondialrelay: "Mondial Relay", servicepublic: "Service-Public.fr",
  francetravail: "France Travail", moncompteformation: "Mon Compte Formation", certificatair: "Crit’Air", bouyguestelecom: "Bouygues Telecom", totalenergies: "TotalEnergies", disneyplus: "Disney+", primevideo: "Prime Video", canalplus: "Canal+",
  sncfconnect: "SNCF Connect", airfrance: "Air France", leroymerlin: "Leroy Merlin", metamask: "MetaMask", trustwallet: "Trust Wallet", steampowered: "Steam", steamcommunity: "Steam", epicgames: "Epic Games", riotgames: "Riot Games", linkedin: "LinkedIn",
  github: "GitHub", gitlab: "GitLab", youtube: "YouTube", whatsapp: "WhatsApp", tiktok: "TikTok", icloud: "iCloud", office365: "Microsoft 365", onedrive: "OneDrive", docusign: "DocuSign", wetransfer: "WeTransfer", chatgpt: "ChatGPT", openai: "OpenAI",
  hsbc: "HSBC", lcl: "LCL", cic: "CIC", sfr: "SFR", edf: "EDF", sncf: "SNCF", ups: "UPS", dhl: "DHL", dpd: "DPD", gls: "GLS", caf: "CAF", ants: "ANTS", antai: "ANTAI (amendes)", ebay: "eBay", ovh: "OVH", ovhcloud: "OVHcloud", aliexpress: "AliExpress", franceconnect: "FranceConnect" };
const nice = (b) => NICE[b.k] || b.k[0].toUpperCase() + b.k.slice(1);

// ---------- Lien trompeur : le texte affiche un site, le lien en ouvre un autre ----------
const REDIRECTORS = new Set(("t.co lnkd.in bit.ly tinyurl.com l.facebook.com lm.facebook.com l.instagram.com l.messenger.com out.reddit.com steamcommunity.com href.li safelinks.protection.outlook.com urldefense.com urldefense.proofpoint.com " +
  "click.mailchimp.com list-manage.com mailchi.mp mandrillapp.com sendgrid.net mailgun.org sparkpostmail.com sendibm1.com sendibm2.com sendibm3.com brevo.com sendinblue.com mjt.lu mailjet.com hubspotlinks.com hubspotemail.net klclick.com klclick1.com " +
  "rs6.net cmail19.com cmail20.com createsend.com activehosted.com getresponse.com mlsend.com awstrack.me exacttarget.com sfmc-content.com emsecure.net splio.com dolist.net sarbacane.com actito.be actito.com selligent.com customeriomail.com " +
  "outlook.com office.com google.com youtube.com facebook.com linkedin.com x.com twitter.com vk.com medium.com substack.com beehiiv.com").split(" "));
// -> null (lien normal) ou { shown, target }
export function judgeLink(shownHost, targetHost, pageHost, { known = () => false, suspicious = false } = {}) {
  const s = registrable(shownHost), t = registrable(targetHost), p = registrable(pageHost);
  if (!s.domain.includes(".") || s.domain === t.domain || t.domain === p.domain) return null;
  const bs = BRANDS.find((b) => ownsHost(b, shownHost));
  if (bs && ownsHost(bs, targetHost)) return null;
  const sensitive = !!bs || /(?:^|\.)gouv\.fr$/.test(shownHost);
  const relay = [...REDIRECTORS].some((d) => same(targetHost, d));
  if (suspicious && !relay) return { shown: s.domain, target: t.domain };
  if (!sensitive || relay || (!t.hosted && known(t.domain))) return null;
  return { shown: s.domain, target: t.domain };
}

// ---------- Faux support technique et fausses vérifications ----------
const URGENT = [
  /votre (?:ordinateur|pc|appareil|windows|mac|systeme|telephone)[^.!]{0,50}(?:bloque|verrouille|infecte|pirate|compromis|endommage|desactive|en danger)/, /acces a (?:cet|votre) (?:ordinateur|pc|appareil)[^.!]{0,40}(?:bloque|refuse|suspendu|verrouille)/,
  /n(?:e |')(?:pas )?(?:eteign|ferm|redemarr|ignor|etein)\w* (?:pas|cette|votre|l'|ce)/, /(?:virus|trojan|cheval de troie|logiciels? espions?|spyware|logiciel malveillant)[^.!]{0,60}(?:detecte|trouve|infect|identifie)/, /appelez (?:immediatement|le support|l'assistance|microsoft|windows|apple|maintenant|un technicien|nous (?:immediatement|dans))/,
  /(?:support|assistance|securite|technicien\w*|centre de securite)(?: technique)?(?: de)? (?:microsoft|windows|apple)/, /(?:donnees|informations|mots? de passe|photos|cartes? bancaires?)[^.!]{0,70}(?:voles?|derobe|en danger|en cours de vol|seront supprime|compromis)/, /alerte de securite (?:windows|microsoft|critique|apple)|code d'erreur\s*[:#]?\s*[a-z0-9]{4,}|erreur ?# ?[a-z0-9]{3,}/,
  /your (?:computer|pc|device|windows|mac|system|phone)[^.!]{0,50}(?:blocked|locked|infected|hacked|compromised|at risk|disabled|damaged)/, /access to this (?:pc|computer|system)[^.!]{0,40}blocked/, /do not (?:close|shut|restart|turn off|ignore|try to)/, /(?:virus|trojan|spyware|malware|adware)[^.!]{0,60}(?:detected|found|alert|infection)/,
  /call (?:microsoft|windows|apple|technical|support|immediately|now|us immediately|toll)/, /(?:microsoft|windows|apple)(?: defender)? (?:support|technicians?|security (?:alert|center|warning)|help ?line)/, /(?:passwords?|credit cards?|photos|data|credentials|banking)[^.!]{0,70}(?:stolen|at risk|being stolen|compromised)/
];
const PHONE = /(?:(?:\+|00)33[\s.-]?|\b0)[1-9](?:[\s.-]?\d{2}){4}\b|(?:\+?1[\s.-]?)?\(?\b8(?:00|33|44|55|66|77|88)\)?[\s.-]?\d{3}[\s.-]?\d{4}\b|\+\d{1,3}[\s.-]?\d[\d\s.-]{7,14}\d/;
const ABOUT = /clickfix|\bmalwares?\b|cybercrim|pirates informatiques|\bhackers?\b|arnaque|escroquerie|\bscams?\b|fraude|fraudulent|hameconnage|phishing|faux support|fake support|temoignage|que faire si|how to (?:remove|avoid|spot)|comment (?:supprimer|eviter|reconnaitre)/;
const BAIT = /(?:cliquez|appuyez|tapez|clique|appuie)\s+(?:simplement\s+)?sur\s*["«“'\s]*(?:autoriser|allow|accepter les notifications)(?!["»”'\s]*(?:les |la |le |l'|tous |all |the )?(?:cookies?|traceurs|geolocalisation|localisation|position|location|acces|access|camera|micro))|(?:click|press|tap)\s+(?:on\s+)?(?:the\s+)?["“'\s]*allow\b(?!["”'\s]*(?:all |the )?(?:cookies?|location|access|camera|micro))/;
const BAIT_WHY = /robot|18 ?(?:ans|\+|years)|continu|video|watch|regarder|telecharg|download|confirm|verif|acced|access|gagn|win |prix|prize/;

// Fausse vérification « appuyez sur Windows+R, puis Ctrl+V » (ClickFix), même sans copie automatique
const RUN = /(?:\bwin(?:dows)?|touche windows|⊞|\blogo)\s*(?:key|touche)?\s*(?:\+|\bet\b|\band\b|\bpuis\b|\bthen\b)?\s*\+?\s*["'(\[]?\s*[rx]\b|(?:⌘|\bcmd|\bcommande?)\s*\+\s*(?:space|espace)|\b(?:ouvrez|ouvrir|open|launch)\s+(?:le |un |the |a |l'application )?terminal\b|\bspotlight\b/g;
const PASTE = /\b(?:ctrl|control|cmd|command)\s*\+?\s*v\b|⌘\s*\+?\s*v\b|\bcolle[rz]\b|\bpaste\b/, ENTER = /\bentree\b|\benter\b|\breturn\b|↵|\bok\b/;
const HUMAN = /captcha|\brobots?\b|\bhuman\b|\bhumaine?\b|cloudflare|unusual (?:web )?(?:traffic|activity)|trafic inhabituel|\bray id\b/;
function clickfix(t) {
  RUN.lastIndex = 0;
  for (let m, i = 0; i < 6 && (m = RUN.exec(t)); i++) {
    const near = t.slice(Math.max(0, m.index - 700), m.index + 900);
    if (PASTE.test(near) && ENTER.test(near) && HUMAN.test(near)) return true;
  }
  return false;
}
// Fausse mise à jour du navigateur : aucun site ne peut mettre Chrome à jour, il le fait seul
const APP = "(?:google chrome|chrome|microsoft edge|edge|mozilla firefox|firefox|safari|flash player|navigateur|browser)";
const STALE = new RegExp(`(?:votre|your|this|cette version (?:de|du)|the) (?:version (?:de|du|of) )?(?:your |votre )?${APP}[^.!?]{0,60}(?:obsolete|perimee?|depassee?|pas a jour|plus a jour|plus prise? en charge|out ?-?dated|out of date|old version|no longer (?:supported|secure)|(?:needs?|requires?) (?:to be |an? )?updat|doit etre mis|necessite une mise a jour)`);
const UPDATE = new RegExp(`(?:mettre a jour|mettez a jour|mise a jour (?:de |du |requise|necessaire|critique|importante|disponible)|\\bupdate\\b)[^.!?]{0,30}${APP}|${APP}[^.!?]{0,30}(?:mise a jour (?:requise|necessaire|critique|importante|disponible)|\\bupdate (?:required|needed|available|now))|(?:font|police)[^.!?]{0,40}(?:was(?:n't| not) found|is missing|introuvable|manquante)`);

// ctx : fullscreen, front (texte de la fenêtre posée devant la page), official (la page renvoie vers le site d'un vrai navigateur)
// -> { level, kind: "support" | "notif" | "clickfix" | "update", reasons[] }
export function judgeScam(rawText, { fullscreen = false, front = "", official = false } = {}) {
  const none = { level: "none", kind: "", reasons: [] };
  const tidy = (x, n) => plain(x).replace(/\s+/g, " ").trim().slice(0, n);
  // La fenêtre posée devant la page est jugée seule d'abord : sur un site piraté, elle est noyée dans un long texte honnête
  const over = tidy(front, 3000), whole = tidy(rawText, 12000);
  return (over && judgeLure(over, fullscreen, official, true)) || judgeLure(whole, fullscreen, official, whole.length < 2200) || none;
}
function judgeLure(t, fullscreen, official, short) {
  const hits = URGENT.filter((re) => re.test(t)).length, phone = PHONE.test(t), article = ABOUT.test(t) || t.length > 9000;
  if (clickfix(t) && !article) return { level: "critical", kind: "clickfix", reasons: ["La page vous demande d’ouvrir une fenêtre de commande et d’y coller quelque chose. Aucune vérification honnête ne fonctionne ainsi.", "Ce qu’elle veut vous faire coller installerait un logiciel qui vole vos mots de passe."] };
  if (hits >= 3 && (phone || fullscreen) && (!article || fullscreen)) return { level: "critical", kind: "support", reasons: ["La page prétend que votre ordinateur est bloqué ou infecté. Un site web ne peut pas le savoir.", phone ? "Elle vous pousse à appeler un numéro : au bout du fil, un escroc demandera à prendre la main sur votre ordinateur ou à être payé." : "Elle occupe tout l’écran pour vous faire paniquer.", "Microsoft, Apple et votre banque n’affichent jamais ce type de message avec un numéro à appeler."] };
  if (hits >= 2 && phone && !article) return { level: "warn", kind: "support", reasons: ["La page cherche à vous alarmer et affiche un numéro à appeler : c’est la méthode du faux support technique. N’appelez pas."] };
  if (short && !official && !article && (STALE.test(t) || UPDATE.test(t)) && /telecharg|download|mettre a jour|mettez a jour|\bupdate\b|installe[rz]|\binstall\b/.test(t)) return { level: "warn", kind: "update", reasons: ["Cette page affirme que votre navigateur doit être mis à jour. Chrome se met à jour tout seul : aucun site ne peut le faire à sa place.", "Le fichier proposé installerait un logiciel malveillant. Pour vérifier votre version : menu ⋮, Aide, À propos de Google Chrome."] };
  const bait = BAIT.exec(t);
  if (bait && !article && BAIT_WHY.test(t.slice(Math.max(0, bait.index - 160), bait.index + 260))) return { level: "warn", kind: "notif", reasons: ["Cette page demande de cliquer sur « Autoriser » pour continuer : cela sert à vous envoyer de la publicité et des arnaques par notifications.", "Aucune vérification « je ne suis pas un robot » ne passe par une autorisation du navigateur. Choisissez « Bloquer »."] };
  return null;
}

// ---------- En-têtes de sécurité envoyés par le site ----------
// h : { nom en minuscules: [valeurs] }. Dit si le site est techniquement soigné, pas s'il est honnête.
export function gradeHeaders(h, { https = true } = {}) {
  const get = (n) => (h[n] || []).join(", "), items = [];
  let pts = 0;
  const add = (n, max, name, good, bad) => { pts += n; items.push({ state: n >= max ? "ok" : n > 0 ? "warn" : "bad", name, text: n >= max ? good : bad }); };
  const hsts = /max-age\s*=\s*"?(\d+)/i.exec(get("strict-transport-security")), sec = hsts ? Number(hsts[1]) : 0;
  add(!https ? 0 : sec >= 15552000 ? 20 : sec > 0 ? 10 : 0, 20, "HSTS", "Impose HTTPS à chaque visite.", sec ? "HTTPS imposé, mais pour une durée courte." : "HTTPS n’est pas imposé : la première visite peut être interceptée.");
  const csp = get("content-security-policy").toLowerCase(), scr = (/(?:^|[;,])\s*script-src(?:-elem)?\s([^;,]*)/.exec(csp) || /(?:^|[;,])\s*default-src\s([^;,]*)/.exec(csp) || [])[1];
  const strict = scr != null && (!/'unsafe-inline'/.test(scr) || /'nonce-|'sha(?:256|384|512)-|'strict-dynamic'/.test(scr)) && !/(?:^|\s)\*(?:\s|$)/.test(scr);
  add(strict ? 25 : csp ? 12 : 0, 25, "CSP", "Limite les scripts autorisés : protège du code injecté.", csp ? "Politique présente, mais trop permissive pour les scripts." : h["content-security-policy-report-only"] ? "En mode observation seulement." : "Aucune limite sur les scripts : une injection de code serait possible.");
  add(/deny|sameorigin/i.test(get("x-frame-options")) || /frame-ancestors/.test(csp) ? 15 : 0, 15, "Anti-détournement de clic", "Ne peut pas être affiché dans une page piégée.", "Peut être affiché caché dans une autre page (clickjacking).");
  add(/nosniff/i.test(get("x-content-type-options")) ? 10 : 0, 10, "Type des fichiers", "Le navigateur ne devine pas le type des fichiers.", "Le type des fichiers peut être mal interprété.");
  const rp = get("referrer-policy").toLowerCase();
  add(rp && !/unsafe-url|no-referrer-when-downgrade/.test(rp) ? 10 : /unsafe-url/.test(rp) ? 0 : 6, 10, "Adresse de provenance", "L’adresse complète des pages n’est pas transmise aux autres sites.", /unsafe-url/.test(rp) ? "Transmet l’adresse complète de vos pages aux autres sites." : "Pas de règle explicite (Chrome applique la sienne).");
  const ck = h["set-cookie"] || [], weak = ck.filter((c) => !/;\s*secure/i.test(c)).length, js = ck.filter((c) => !/;\s*httponly/i.test(c) && /sess|token|auth|sid|jwt|login/i.test(c.split("=")[0])).length;
  add(!ck.length ? 15 : weak ? 0 : js ? 8 : 15, 15, "Cookies", ck.length ? "Protégés (Secure, HttpOnly)." : "Aucun cookie posé par la page.", weak ? `${weak} cookie${weak > 1 ? "s" : ""} sans l’attribut Secure.` : "Un cookie de session est lisible par les scripts.");
  const leak = /\d+\.\d+/.test(get("server")) || h["x-powered-by"] || h["x-aspnet-version"];
  add(leak ? 0 : 5, 5, "Discrétion", "Ne révèle pas la version de ses logiciels.", `Révèle ses logiciels : ${(get("server") + " " + get("x-powered-by")).trim().slice(0, 60)}.`);
  const score = Math.min(100, pts);
  const grade = !https ? "F" : score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : score >= 20 ? "E" : "F";
  return { grade, score, items };
}
