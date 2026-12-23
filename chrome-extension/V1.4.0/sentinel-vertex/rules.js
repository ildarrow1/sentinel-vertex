// Règles réseau (declarativeNetRequest), organisées en groupes indépendants :
//  - seul le groupe concerné par un changement est réinstallé (inutile de recharger 300 000 domaines pour un interrupteur) ;
//  - si Chrome refuse un groupe, les autres restent actifs ;
//  - tous les changements partent en un seul appel : quelques dixièmes de seconde au lieu de plusieurs secondes.
import { getSettings, loadBlockedDomains, plural } from "./lib.js";
import { dnrFilterFor, unpack } from "./feeds.js";
import { loadFeed } from "./lists.js";
import { BLOCK_PAGE, makeLock } from "./state.js";

const VERSION = 4; // à augmenter quand la forme des règles change
const CHUNK = 5000;
const ALL = ["main_frame", "sub_frame", "stylesheet", "script", "image", "font", "object", "xmlhttprequest", "ping", "csp_report", "media", "websocket", "webtransport", "webbundle", "other"];
const SUB = ALL.filter((t) => t !== "main_frame");
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// Priorités : la plus haute gagne. Une menace (15) passe devant une exception de publicité (10), mais pas devant un site de confiance (20)
const PRI = { base: 1, ads: 2, strip: 4, allow: 10, shield: 12, lanAllow: 13, threat: 15, trust: 20 };

// Paramètres de suivi retirés des adresses ouvertes (liste volontairement prudente : aucun n'est utile au fonctionnement d'un site)
export const TRACK_PARAMS = ["utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id", "utm_name", "utm_brand", "utm_social", "utm_social-type",
  "utm_creative_format", "utm_marketing_tactic", "fbclid", "gclid", "gclsrc", "dclid", "gbraid", "wbraid", "msclkid", "twclid", "ttclid", "li_fat_id",
  "igshid", "igsh", "mc_cid", "mc_eid", "_hsenc", "_hsmi", "__hssc", "__hstc", "__hsfp", "hsCtaTracking", "yclid", "ysclid", "vero_id", "mkt_tok", "oly_enc_id",
  "oly_anon_id", "rb_clickid", "s_cid", "_ga", "_gl", "fb_action_ids", "fb_action_types", "fb_source", "ocid", "epik", "ref_src", "ref_url", "srsltid", "at_medium", "at_campaign", "wickedid", "_openstat"];

const chunks = (list, n = CHUNK) => { const out = []; for (let i = 0; i < list.length; i += n) out.push(list.slice(i, i + n)); return out; };
const LOCAL_SITES = ["localhost", "local", "lan", "home", "internal", "127.0.0.1", "[::1]"];

const GROUPS = {
  // ---------- HTTPS obligatoire ----------
  http: {
    base: 1, size: 99,
    sig: (s) => [s.blockHttp, s.httpMode, s.httpAllow],
    async build(s) {
      if (!s.blockHttp) return { rules: [] };
      const rules = [];
      if (s.httpMode === "upgrade") {
        rules.push({ priority: PRI.base, action: { type: "upgradeScheme" }, condition: { regexFilter: "^(?:http|ws)://", resourceTypes: ALL } });
      } else {
        rules.push({ priority: PRI.base, action: { type: "redirect", redirect: { regexSubstitution: BLOCK_PAGE + "?reason=http&url=\\1" } }, condition: { regexFilter: "^(http://.*)", resourceTypes: ["main_frame"] } });
        rules.push({ priority: PRI.base, action: { type: "block" }, condition: { urlFilter: "|http://", excludedResourceTypes: ["main_frame"] } });
        rules.push({ priority: PRI.base, action: { type: "block" }, condition: { urlFilter: "|ws://", resourceTypes: ["websocket"] } });
      }
      for (const h of s.httpAllow.slice(0, 50)) rules.push({
        priority: PRI.allow, action: { type: "allow" },
        condition: { regexFilter: "^(?:http|ws)://(?:[^/@]*@)?" + (h === "localhost" ? "(?:[^/@:.]+\\.)*" : "") + escapeRe(h) + "(?::[0-9]+)?(?:[/?#]|$)", resourceTypes: ALL }
      });
      return { rules };
    }
  },
  // ---------- Liens propres ----------
  strip: {
    base: 100, size: 20,
    sig: (s) => [s.stripTracking, s.siteExceptions],
    async build(s) {
      if (!s.stripTracking) return { rules: [] };
      // Une expression régulière est limitée à 2 Ko une fois compilée : la liste est découpée. Chaque règle retire TOUTE la liste dès qu'un paramètre est présent.
      const rules = chunks(TRACK_PARAMS, 9).map((names) => {
        const condition = { regexFilter: "[?&](?:" + names.map(escapeRe).join("|") + ")=", isUrlFilterCaseSensitive: true, resourceTypes: ["main_frame"] };
        if (s.siteExceptions.length) condition.excludedRequestDomains = s.siteExceptions.slice(0, 1000);
        return { priority: PRI.strip, action: { type: "redirect", redirect: { transform: { queryTransform: { removeParams: TRACK_PARAMS } } } }, condition };
      });
      return { rules };
    }
  },
  // ---------- Réseau local : un site Internet n'a pas à parler à votre box, votre NAS ou un programme de votre PC ----------
  lan: {
    base: 130, size: 10,
    sig: (s) => [s.lanShield, s.siteExceptions, s.trustedHosts, s.httpAllow],
    async build(s) {
      if (!s.lanShield) return { rules: [] };
      const P = "^(?:http|ws)s?://", E = "[:/?#]";
      const res = [
        P + "(?:localhost|127\\.[0-9.]+|0\\.0\\.0\\.0|10\\.[0-9.]+|192\\.168\\.[0-9.]+|169\\.254\\.[0-9.]+)" + E,
        P + "172\\.(?:1[6-9]|2[0-9]|3[01])\\.[0-9.]+" + E,
        P + "[^/:?#]+\\.(?:localhost|local|lan|home|internal)" + E,
        P + "\\[(?:::1?|::ffff:[0-9a-f.:]+)\\]" + E,
        P + "\\[f(?:[cd]|e[89ab])[0-9a-f]*:[0-9a-f:]*\\]" + E
      ];
      const except = [...new Set([...LOCAL_SITES, ...s.httpAllow, ...s.siteExceptions, ...s.trustedHosts])].slice(0, 1000);
      return { rules: res.map((regexFilter) => ({ priority: PRI.shield, action: { type: "block" }, condition: { regexFilter, domainType: "thirdParty", excludedInitiatorDomains: except, excludedResourceTypes: ["main_frame"] } })) };
    }
  },
  // ---------- Vol de données : les kits de hameçonnage envoient les mots de passe à un robot Telegram ou à un salon Discord ----------
  exfil: {
    base: 145, size: 10,
    sig: (s) => [s.exfilShield, s.siteExceptions, s.trustedHosts],
    async build(s) {
      if (!s.exfilShield) return { rules: [] };
      const free = [...s.siteExceptions, ...s.trustedHosts].slice(0, 1000), rules = [];
      for (const [filters, own] of [[["||api.telegram.org/bot"], ["telegram.org", "t.me"]], [["||discord.com/api/webhooks/", "||discordapp.com/api/webhooks/"], ["discord.com", "discordapp.com"]]]) {
        for (const urlFilter of filters) {
          rules.push({ priority: PRI.shield, action: { type: "block" }, condition: { urlFilter, excludedInitiatorDomains: [...own, ...free], excludedResourceTypes: ["main_frame"] } });
          rules.push({ priority: PRI.shield, action: { type: "block" }, condition: { urlFilter, resourceTypes: ["main_frame"], requestMethods: ["post"], excludedInitiatorDomains: [...own, ...free] } });
        }
      }
      return { rules };
    }
  },
  // ---------- Confidentialité renforcée ----------
  privacy: {
    base: 160, size: 5,
    sig: (s) => [s.hardenPrivacy],
    async build(s) {
      if (!s.hardenPrivacy) return { rules: [] };
      return { rules: [
        // Signal légal « ne vendez pas et ne partagez pas mes données » (Global Privacy Control)
        { priority: PRI.base, action: { type: "modifyHeaders", requestHeaders: [{ header: "sec-gpc", operation: "set", value: "1" }] }, condition: { regexFilter: "^https?://", resourceTypes: ALL } },
        { priority: PRI.ads, action: { type: "block" }, condition: { domainType: "thirdParty", resourceTypes: ["ping", "csp_report"] } }
      ] };
    }
  },
  // ---------- Sites de confiance ----------
  trust: {
    base: 170, size: 5,
    sig: (s) => [s.trustedHosts],
    async build(s) {
      // « https:// » seulement : la confiance dans un site ne doit pas autoriser sa version non chiffrée
      return { rules: s.trustedHosts.length ? [{ priority: PRI.trust, action: { type: "allow" }, condition: { requestDomains: s.trustedHosts.slice(0, 2000), urlFilter: "|https://", resourceTypes: ALL } }] : [] };
    }
  },
  // ---------- Exceptions aux listes de blocage : à part, pour qu'un changement s'applique tout de suite sans réinstaller 100 000 domaines ----------
  free: {
    base: 180, size: 25,
    sig: (s) => [s.blockAds, s.allowDomains, s.siteExceptions],
    async build(s) {
      if (!s.blockAds) return { rules: [] };
      const rules = chunks(s.allowDomains.slice(0, 20000), 1000).map((c) => ({ priority: PRI.allow, action: { type: "allow" }, condition: { requestDomains: c, urlFilter: "|https://", resourceTypes: ALL } }));
      if (s.siteExceptions.length) rules.push({ priority: PRI.allow, action: { type: "allow" }, condition: { initiatorDomains: s.siteExceptions.slice(0, 2000), urlFilter: "|https://", resourceTypes: SUB } });
      return { rules };
    }
  },
  // ---------- Pubs et traqueurs ----------
  ads: {
    base: 1000, size: 900, chunked: true,
    sig: (s) => [s.blockAds, s.useBuiltinList, s.customDomains, s.remoteLists.map((l) => [l.url, l.updated])],
    async build(s) {
      if (!s.blockAds) return { rules: [], info: { domains: 0 } };
      const list = await loadBlockedDomains({ ...s, allowDomains: [] }), rules = [];
      for (const c of chunks(list)) {
        rules.push({ priority: PRI.ads, action: { type: "redirect", redirect: { regexSubstitution: BLOCK_PAGE + "?reason=ads&url=\\1" } }, condition: { requestDomains: c, regexFilter: "^(https?://.*)", resourceTypes: ["main_frame"] } });
        rules.push({ priority: PRI.ads, action: { type: "block" }, condition: { requestDomains: c, excludedResourceTypes: ["main_frame"] } });
      }
      return { rules, info: { domains: list.length } };
    }
  },
  // ---------- Domaines signalés (hameçonnage, malwares, arnaques) ----------
  threat: {
    base: 2000, size: 900, chunked: true,
    sig: (s) => [s.phishProtection, s.phishFeeds.map((f) => [f.id, f.enabled, f.updated, f.kind])],
    async build(s) {
      if (!s.phishProtection) return { rules: [], info: { hosts: 0 } };
      const rules = [];
      let hosts = 0;
      for (const f of s.phishFeeds.filter((x) => x.enabled)) {
        const data = await loadFeed(f.id);
        const roots = data ? unpack(data.roots).filter((d) => !/[^\x21-\x7e]/.test(d)) : [];
        hosts += roots.length;
        for (const c of chunks(roots)) {
          rules.push({ priority: PRI.threat, action: { type: "redirect", redirect: { extensionPath: "/blocked.html?reason=threat" } }, condition: { requestDomains: c, resourceTypes: ["main_frame"] } });
          // Contenu tiers (script, cadre...) venant d'un domaine dangereux : bloqué même sur un site honnête mais piraté
          rules.push({ priority: PRI.threat, action: { type: "block" }, condition: { requestDomains: c, resourceTypes: f.kind === "phish" || f.kind === "malware" ? SUB : ["sub_frame"] } });
        }
      }
      return { rules, info: { hosts } };
    }
  },
  // ---------- Pages précises signalées (sur un site par ailleurs normal) ----------
  paths: {
    base: 3000, size: 3600, chunked: true,
    sig: (s) => [s.phishProtection, s.phishFeeds.map((f) => [f.id, f.enabled, f.updated])],
    async build(s) {
      if (!s.phishProtection) return { rules: [], info: { paths: 0 } };
      const out = new Set();
      for (const f of s.phishFeeds.filter((x) => x.enabled)) {
        const data = await loadFeed(f.id);
        if (data && data.np) for (const p of unpack(data.paths)) { if (out.size >= 3500) break; const x = dnrFilterFor(p); if (x) out.add(x); }
      }
      return { rules: [...out].map((urlFilter) => ({ priority: PRI.threat, action: { type: "redirect", redirect: { extensionPath: "/blocked.html?reason=threat" } }, condition: { urlFilter, isUrlFilterCaseSensitive: true, resourceTypes: ["main_frame"] } })), info: { paths: out.size } };
    }
  }
};
const LABEL = { http: "HTTPS obligatoire", strip: "Liens propres", lan: "Réseau local", exfil: "Vol de données", privacy: "Confidentialité", trust: "Sites de confiance", free: "Exceptions", ads: "Pubs et traqueurs", threat: "Sites signalés", paths: "Pages signalées" };

const DNR = chrome.declarativeNetRequest;
const range = (base, n) => Array.from({ length: n }, (_, i) => base + i);

// Un groupe refusé par Chrome (une seule entrée invalide fait refuser tout l'envoi) : on réessaie par moitiés pour n'écarter que le morceau fautif
async function installAlone(t) {
  try { await DNR.updateDynamicRules({ removeRuleIds: t.remove, addRules: t.rules }); return { n: t.rules.length }; }
  catch (e) {
    if (!t.g.chunked || t.rules.length < 2) throw e;
    await DNR.updateDynamicRules({ removeRuleIds: t.remove });
    let lost = 0;
    const put = async (part) => { try { await DNR.updateDynamicRules({ addRules: part }); } catch { if (part.length === 1) { lost++; return; } const m = part.length >> 1; await put(part.slice(0, m)); await put(part.slice(m)); } };
    await put(t.rules);
    return { n: t.rules.length, warn: lost ? plural(lost, "règle refusée", "règles refusées") + " par Chrome" : "" };
  }
}

const lock = makeLock();
export function applyRules(force = false) {
  return lock(async () => {
    const s = await getSettings();
    let { rulesMeta: meta } = await chrome.storage.local.get("rulesMeta"), stale = [];
    if (force || !meta || meta.v !== VERSION) { stale = (await DNR.getDynamicRules()).map((r) => r.id); meta = { v: VERSION, groups: {} }; }

    // 1. Préparer les seuls groupes concernés par le changement
    const todo = [];
    for (const [name, g] of Object.entries(GROUPS)) {
      const cur = meta.groups[name] || { n: 0 }, sig = JSON.stringify(s.enabled ? g.sig(s) : ["off"]);
      if (cur.sig === sig && !cur.error) continue;
      try {
        const b = s.enabled ? await g.build(s) : { rules: [] }, rules = b.rules.slice(0, g.size);
        rules.forEach((r, i) => { r.id = g.base + i; });
        todo.push({ name, g, cur, sig, rules, info: b.info || {}, remove: range(g.base, Math.max(cur.n, rules.length)) });
      } catch (e) { meta.groups[name] = { ...cur, sig, error: String(e.message || e).slice(0, 200) }; } // les règles précédentes du groupe restent en place
    }

    // 2. Tout installer en un seul appel : Chrome réindexe l'ensemble à chaque fois, même pour une seule règle
    if (todo.length || stale.length) {
      for (const t of todo) meta.groups[t.name] = { ...t.cur, sig: "", n: t.remove.length }; // si le service worker s'arrête ici, rien n'est oublié
      await chrome.storage.local.set({ rulesMeta: meta });
      const done = (t, r) => { meta.groups[t.name] = { sig: t.sig, n: r.n, info: t.info, error: "", warn: r.warn || "" }; };
      try {
        await DNR.updateDynamicRules({ removeRuleIds: [...new Set([...stale, ...todo.flatMap((t) => t.remove)])], addRules: todo.flatMap((t) => t.rules) });
        for (const t of todo) done(t, { n: t.rules.length });
      } catch {
        if (stale.length) await DNR.updateDynamicRules({ removeRuleIds: stale });
        for (const t of todo) { try { done(t, await installAlone(t)); } catch (e) { meta.groups[t.name] = { ...t.cur, sig: t.sig, error: String(e.message || e).slice(0, 200) }; } }
      }
      await chrome.storage.local.set({ rulesMeta: meta });
    }

    const list = Object.entries(meta.groups);
    const errors = list.filter(([, x]) => x.error).map(([n, x]) => LABEL[n] + " : " + x.error);
    const status = {
      ok: !errors.length, error: errors.join(" | "), rules: list.reduce((a, [, x]) => a + x.n, 0), domains: meta.groups.ads?.info?.domains || 0,
      threats: (meta.groups.threat?.info?.hosts || 0) + (meta.groups.paths?.info?.paths || 0), at: Date.now()
    };
    if (todo.length || force) await chrome.storage.local.set({ rulesStatus: status });
    return status;
  });
}

// ---------- Règles de session (oubliées à la fermeture du navigateur) ----------
const SESSION = { trust: 1, lan: 2, http: 3, own: 4 };
export async function setSessionAllow(kind, hosts) {
  const id = SESSION[kind], list = hosts.slice(0, 500);
  const condition = kind === "lan" ? { initiatorDomains: list, resourceTypes: ALL }                                                 // appareils locaux que vous avez ouverts
    : kind === "own" ? { initiatorDomains: [chrome.runtime.id], requestDomains: list, resourceTypes: ["xmlhttprequest", "other"] } // vérification d'un fichier venant du réseau local
      : { requestDomains: list, urlFilter: kind === "http" ? "|http://" : "|https://", resourceTypes: ALL };
  const addRules = list.length ? [{ id, priority: kind === "lan" || kind === "own" ? PRI.lanAllow : PRI.trust, action: { type: "allow" }, condition }] : [];
  try { await DNR.updateSessionRules({ removeRuleIds: [id], addRules }); return true; } catch (e) { console.warn("règle de session:", e); return false; }
}
