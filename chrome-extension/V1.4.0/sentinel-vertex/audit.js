// Bilan de sécurité du navigateur et des autres extensions (fonctions pures)
import { plural } from "./text.js";

// snap : photo de la situation, prise par le tableau de bord. -> { score, items: [{ id, state, title, text, fix, weight }] }
export function buildAudit(snap) {
  const s = snap.settings, now = snap.now || Date.now(), items = [];
  const add = (id, ok, weight, title, good, bad, fix, state) => items.push({ id, state: ok ? "ok" : state || "bad", weight, title, text: ok ? good : bad, fix: ok ? null : fix || null });
  add("enabled", s.enabled, 25, "Protection active", "Toutes les règles sont appliquées.", s.pausedUntil > now ? "Protection en pause." : "La protection est éteinte.", { type: "enable", label: "Réactiver" });
  add("rules", !snap.rules || snap.rules.ok, 8, "Règles de blocage", snap.rules ? `${snap.rules.rules.toLocaleString("fr-FR")} règles installées.` : "Règles installées.", snap.rules ? snap.rules.error : "", { type: "rules", label: "Réinstaller" });
  add("https", s.blockHttp, 10, "HTTPS obligatoire", "Aucune page ne s’ouvre sans chiffrement.", "Vos échanges peuvent être lus sur un Wi-Fi public.", { type: "set", patch: { blockHttp: true }, label: "Activer" });
  const feeds = s.phishFeeds.filter((f) => f.enabled), freshest = Math.max(0, ...feeds.map((f) => f.updated)), age = now - freshest;
  add("feeds", s.phishProtection && feeds.length > 0 && age < 3 * 864e5, 12, "Listes de sites dangereux", `${feeds.reduce((a, f) => a + (f.count || 0), 0).toLocaleString("fr-FR")} adresses, à jour.`, !s.phishProtection ? "La protection contre les sites signalés est désactivée." : !feeds.length ? "Aucune liste activée." : freshest ? "Listes trop anciennes : les sites frauduleux changent chaque jour." : "Listes pas encore téléchargées.", s.phishProtection ? { type: "feeds", label: "Mettre à jour" } : { type: "set", patch: { phishProtection: true }, label: "Activer" });
  add("pages", s.pageGuard && s.lookalikeAlerts, 10, "Fausses pages de connexion", "Repérées par leur contenu, même inconnues des listes.", "Une fausse page de connexion récente ne serait pas repérée.", { type: "set", patch: { pageGuard: true, lookalikeAlerts: true }, label: "Activer" });
  add("clip", s.clipGuard, 8, "Presse-papiers piégé (ClickFix)", "Les commandes malveillantes copiées par un site sont bloquées.", "Un faux CAPTCHA pourrait vous faire exécuter une commande.", { type: "set", patch: { clipGuard: true }, label: "Activer" });
  add("apps", s.appGuard && s.linkGuard && s.scamGuard && s.exfilShield, 6, "Arnaques, liens trompeurs et programmes lancés par un site", "Faux supports, fausses mises à jour et lancements dangereux sont arrêtés.", "Au moins une de ces protections est éteinte.", { type: "set", patch: { appGuard: true, linkGuard: true, scamGuard: true, exfilShield: true }, label: "Activer" });
  add("downloads", s.guardDownloads && s.contentSniff && s.autoBlockDisguised, 10, "Téléchargements", "Vérifiés puis confirmés par un code.", "Un fichier piégé pourrait être enregistré sans contrôle.", { type: "set", patch: { guardDownloads: true, contentSniff: true, autoBlockDisguised: true }, label: "Activer" });
  add("lan", s.lanShield, 5, "Réseau local", "Les sites ne peuvent pas sonder votre box ni vos appareils.", "Un site peut chercher à joindre votre box ou un programme de votre PC.", { type: "set", patch: { lanShield: true }, label: "Activer" }, "warn");
  if (snap.chrome) add("chrome", !snap.chrome.old, 12, "Version de Chrome", snap.chrome.behind ? `Version ${snap.chrome.own}. La ${snap.chrome.latest} vient de sortir et s’installera au prochain redémarrage.` : `Version ${snap.chrome.own}, à jour.`, `Vous utilisez la version ${snap.chrome.own}. La ${snap.chrome.latest}, publiée il y a ${snap.chrome.days} jours, corrige des failles de sécurité.`, { type: "open", url: "chrome://settings/help", label: "Mettre à jour" });
  const lists = s.remoteLists.filter((l) => l.count > 0);
  add("ads", s.blockAds && lists.length > 0, 6, "Publicités et traqueurs", `${(snap.rules?.domains || 0).toLocaleString("fr-FR")} domaines bloqués.`, !s.blockAds ? "Le blocage est désactivé. Les publicités sont aussi un vecteur d’attaque." : "Seule la petite liste intégrée est active.", s.blockAds ? { type: "lists", label: "Télécharger la liste" } : { type: "set", patch: { blockAds: true }, label: "Activer" }, "warn");
  if (snap.safeBrowsing != null) add("sb", snap.safeBrowsing, 10, "Navigation sécurisée de Chrome", "Le filtre de Google contre les sites dangereux est actif.", "Le filtre intégré de Chrome est désactivé : c’est votre première ligne de défense.", { type: "sb", label: "Activer" });
  add("3p", s.blockThirdPartyCookies || snap.thirdPartyBlocked, 4, "Cookies tiers", "Bloqués.", "Les régies peuvent vous suivre d’un site à l’autre.", { type: "set", patch: { blockThirdPartyCookies: true }, label: "Bloquer" }, "warn");
  add("harden", s.hardenPrivacy, 4, "Fuites d’adresse IP et pistage", "Chrome est durci.", "Votre adresse IP locale peut fuiter (WebRTC) et Chrome partage des centres d’intérêt publicitaires.", { type: "set", patch: { hardenPrivacy: true }, label: "Durcir" }, "warn");
  add("file", snap.fileAccess, 3, "Contrôle des fichiers enregistrés", "Les fichiers illisibles avant téléchargement sont vérifiés après.", "Les fichiers fabriqués par une page ne sont pas toujours vérifiables. Activez « Autoriser l’accès aux URL de fichiers ».", { type: "ext", label: "Ouvrir le réglage" }, "info");
  add("incognito", snap.incognito, 2, "Navigation privée", "Vous êtes aussi protégé en navigation privée.", "L’extension ne vous protège pas dans les fenêtres privées tant que vous ne l’y autorisez pas.", { type: "ext", label: "Ouvrir le réglage" }, "info");
  const wide = s.trustedHosts.length + s.siteExceptions.length;
  add("exceptions", wide <= 15, 2, "Exceptions", wide ? `${plural(wide, "site")} en exception.` : "Aucune exception.", `${wide} sites échappent à une partie des protections. Faites le tri dans les listes.`, { type: "tab", tab: "phish", label: "Voir" }, "info");
  if (snap.extensions) {
    const bad = snap.extensions.filter((e) => e.enabled && e.risk.level === "bad"), mid = snap.extensions.filter((e) => e.enabled && e.risk.level === "warn");
    add("exts", !bad.length, 5, "Autres extensions", mid.length ? `${plural(mid.length, "extension a", "extensions ont")} accès à toutes vos pages. Gardez seulement celles que vous utilisez.` : "Aucune extension préoccupante.", `${plural(bad.length, "extension")} à examiner : ${bad.slice(0, 3).map((e) => e.name).join(", ")}.`, { type: "scroll", target: "ext-card", label: "Voir" }, "warn");
  }
  const total = items.reduce((a, i) => a + i.weight, 0), got = items.reduce((a, i) => a + (i.state === "ok" ? i.weight : i.state === "info" ? i.weight * 0.5 : 0), 0);
  const order = { bad: 0, warn: 1, info: 2, ok: 3 };
  items.sort((a, b) => order[a.state] - order[b.state] || b.weight - a.weight);
  let score = Math.round((got / total) * 100);
  if (!s.enabled) score = Math.min(score, 20);
  return { score, label: score >= 90 ? "Excellent" : score >= 75 ? "Bon" : score >= 50 ? "À améliorer" : "Faible", cls: score >= 75 ? "" : score >= 50 ? "warn" : "bad", items };
}

// Risque d'une extension installée, d'après ce qu'elle a le droit de faire et d'où elle vient. Ce n'est pas un verdict sur son honnêteté.
const POWER = {
  debugger: [4, "peut prendre le contrôle total des onglets"], nativeMessaging: [2, "communique avec un programme installé sur l’ordinateur"], proxy: [3, "peut détourner toute votre connexion"], management: [2, "peut désactiver vos autres extensions"],
  cookies: [2, "peut lire vos cookies de connexion"], webRequest: [1, "voit toutes les adresses contactées"], webRequestBlocking: [2, "peut modifier vos échanges avec les sites"], clipboardRead: [2, "peut lire le presse-papiers"], history: [2, "peut lire votre historique"],
  tabs: [1, "voit les pages ouvertes"], scripting: [1, "peut modifier les pages"], downloads: [1, "gère vos téléchargements"], desktopCapture: [2, "peut enregistrer l’écran"], tabCapture: [2, "peut enregistrer le contenu des onglets"], privacy: [1, "peut changer vos réglages de confidentialité"], contentSettings: [1, "peut changer les autorisations des sites"]
};
export function extRisk(e) {
  const perms = e.permissions || [], hosts = e.hostPermissions || [], reasons = [];
  let n = 0;
  const all = hosts.some((h) => /^(?:<all_urls>|\*:\/\/\*\/\*|https?:\/\/\*\/\*)$/.test(h));
  if (all) { n += 3; reasons.push("lit et modifie toutes les pages web"); }
  for (const p of perms) if (POWER[p]) { n += POWER[p][0]; reasons.push(POWER[p][1]); }
  const store = /^https:\/\/clients2\.google\.com\/service\/update2\/crx/.test(e.updateUrl || "");
  let origin = "";
  if (e.installType === "development") { n += 1; origin = "Chargée à la main (mode développeur)"; }
  else if (e.installType === "sideload") { n += 5; origin = "Installée par un autre programme, sans passer par Chrome"; }
  else if (e.installType === "admin") origin = "Installée par votre organisation";
  else if (!store) { n += 4; origin = "Ne vient pas du Chrome Web Store"; }
  const foreign = e.installType === "sideload" || (e.installType === "normal" && !store);
  const spy = all && (perms.includes("cookies") || perms.includes("debugger") || perms.includes("proxy")) && e.installType !== "development";
  const level = foreign || n >= 10 ? "bad" : spy || n >= 5 ? "warn" : "ok";
  return { level, points: n, origin, reasons: [...new Set(reasons)].slice(0, 6) };
}
