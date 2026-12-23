import "./detect.js"; // analyse de commandes (outil) : fournit svDetectCommand
import {
  getSettings, saveSettings, updateSettings, sanitizeSettings, DEFAULTS, LEVELS, detectLevel, LIGHT_LIST, SCHEMA, normalizeDomain, normalizeHost, el, send, fmtNum, dayKey, formatBytes,
  getAllCookies, removeCookies, loadBlockedSet, isBlocked, domainMatches, plural
} from "./lib.js";
import { icon, hydrateIcons } from "./icons.js";
import { buildAudit, extRisk } from "./audit.js";
import { judgeFile, extOf } from "./files.js";
import { isZip, listZip, TAIL_BYTES } from "./zip.js";
import { unwrapLink, passwordStrength, generatePassword, pwnedCount, sha256, judgeVersion, latestReleases } from "./tools.js";

const view = document.getElementById("view");
const nav = document.getElementById("nav");
const TABS = [
  ["overview", "Vue d’ensemble", "grid", renderOverview],
  ["audit", "Bilan de sécurité", "check", renderAudit],
  ["phish", "Pages et sites piégés", "alert", renderPhish],
  ["dl", "Téléchargements et HTTP", "download", renderDl],
  ["ads", "Pubs et domaines", "ban", renderAds],
  ["privacy", "Confidentialité", "eyeoff", renderPrivacy],
  ["cookies", "Cookies", "cookie", renderCookies],
  ["data", "Mes données", "data", renderData],
  ["tools", "Outils", "tool", renderTools],
  ["settings", "Réglages", "sliders", renderSettings]
];
const KIND = {
  ads: ["Pub ou traqueur bloqué", "ban", ""], http: ["Connexion non chiffrée arrêtée", "lock", ""], dlAllowed: ["Téléchargement autorisé", "download", "ok"],
  dlDenied: ["Téléchargement refusé", "download", "bad"], phish: ["Site dangereux bloqué", "alert", "bad"], lookalike: ["Adresse trompeuse signalée", "alert", "warn"],
  young: ["Domaine récent signalé", "clock", "warn"], disguised: ["Fichier dangereux bloqué", "file", "bad"], clean: ["Lien nettoyé", "link", "ok"],
  clickfix: ["Commande piégée bloquée", "terminal", "bad"], fakelogin: ["Fausse page de connexion signalée", "key", "bad"], scam: ["Arnaque signalée", "phone", "bad"],
  link: ["Lien trompeur signalé", "link", "warn"], app: ["Lancement de programme arrêté", "terminal", "bad"], swap: ["Adresse de paiement falsifiée rétablie", "alert", "bad"], lan: ["Accès à votre réseau local bloqué", "wifi", "warn"], exfil: ["Vol de données bloqué", "key", "bad"]
};

const fmtDate = (t) => new Date(t).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" });
const fmtTime = (t) => new Date(t).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });
const getRulesStatus = async () => (await chrome.storage.local.get("rulesStatus")).rulesStatus;
let current = "overview";

// ---------- Briques d'interface ----------
const head = (title, sub, ...actions) => el("div", { class: "page-head" }, el("div", {}, el("h1", { text: title }), sub && el("p", { text: sub })), actions.length ? el("div", { class: "btns" }, ...actions) : null);
const card = (title, ic, ...kids) => el("div", { class: "card" }, title && el("h3", {}, ic && icon(ic, 18), title), ...kids);
const cardH = (title, ic, ...right) => el("div", { class: "card-h" }, el("h3", {}, ic && icon(ic, 18), title), right.length ? el("div", { class: "btns" }, ...right) : null);
const stat = (ic, n, label, cls = "") => el("div", { class: "stat " + cls }, el("div", { class: "stat-ic" }, icon(ic, 18)), el("b", { text: fmtNum(n) }), el("span", { class: "l", text: label }));

function toast(msg, bad) {
  const t = el("div", { class: "toast" + (bad ? " bad" : ""), role: "status", text: msg });
  document.body.append(t);
  setTimeout(() => t.remove(), 2600);
}
function ask({ title, text, ok = "Confirmer", danger = false }) {
  return new Promise((resolve) => {
    const before = document.activeElement;
    const onKey = (e) => { if (e.key === "Escape") done(false); };
    const done = (v) => { document.removeEventListener("keydown", onKey); bg.remove(); before?.focus?.(); resolve(v); };
    document.addEventListener("keydown", onKey);
    const bg = el("div", { class: "modal-bg", role: "dialog", "aria-modal": "true" },
      el("div", { class: "modal" }, el("h3", { text: title }), el("p", { class: "mut", text: text }),
        el("div", { class: "btns" }, el("button", { text: "Annuler", onclick: () => done(false) }), el("button", { class: danger ? "danger" : "primary", text: ok, onclick: () => done(true) }))));
    bg.addEventListener("click", (e) => { if (e.target === bg) done(false); });
    document.body.append(bg);
    bg.querySelector("button.danger,button.primary").focus();
  });
}

function toggle(s, key, label, desc, after) {
  const input = el("input", { type: "checkbox", "aria-label": label });
  input.checked = !!s[key];
  input.addEventListener("change", async () => { await saveSettings({ [key]: input.checked }); if (after) after(input.checked); });
  return el("div", { class: "row item setting" },
    el("div", {}, el("strong", { text: label }), desc && el("div", { class: "mut", text: desc })),
    el("label", { class: "sw" }, input, el("span")));
}

function listEditor(s, key, o) {
  let items = [...s[key]];
  const input = el("input", { type: "text", placeholder: o.placeholder, "aria-label": o.title });
  const msg = el("div", { class: "mut small" });
  const chips = el("div", { class: "chips" });
  const draw = () => {
    const shown = items.slice(0, 300).map((v) => el("span", { class: "chip" }, v,
      el("button", {
        class: "x", title: "Retirer", "aria-label": "Retirer " + v, text: "×",
        onclick: async () => { items = (await updateSettings((c) => ({ [key]: c[key].filter((i) => i !== v) })))[key]; draw(); }
      })));
    chips.replaceChildren(...shown);
    if (items.length > 300) chips.append(el("span", { class: "mut", text: `… et ${items.length - 300} autres` }));
    if (!items.length) chips.append(el("span", { class: "mut", text: "Aucune entrée." }));
  };
  const add = async () => {
    const parts = input.value.split(/[\s,;]+/).filter(Boolean);
    if (!parts.length) return;
    const bad = [];
    // Relu au moment d'écrire : un ajout fait ailleurs (fenêtre de l'extension) n'est pas perdu
    items = (await updateSettings((c) => {
      const next = [...c[key]];
      for (const p of parts) {
        const v = o.norm(p);
        if (!v || (o.max && next.length >= o.max && !next.includes(v))) bad.push(p);
        else if (!next.includes(v)) next.push(v);
      }
      return { [key]: next };
    }))[key];
    input.value = "";
    msg.textContent = bad.length ? `Ignoré (adresse invalide, extension entière ou limite atteinte) : ${bad.slice(0, 4).join(", ")}${bad.length > 4 ? "…" : ""}` : "";
    draw();
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") add(); });
  draw();
  return el("div", { class: "card" },
    el("h3", { text: o.title }), o.desc && el("p", { class: "mut", text: o.desc }),
    el("div", { class: "addrow" }, input, el("button", { class: "primary", text: "Ajouter", onclick: add })), msg, chips);
}

function pauseButtons() {
  return [["15 min", 15], ["1 heure", 60], ["24 h", 1440]].map(([t, m]) => el("button", { class: "sm", onclick: async () => { await send({ type: "pause:set", minutes: m }); toast("Protection en pause : " + t); } }, icon("pause", 14), t));
}

// ---------- Barre latérale : état en direct ----------
async function paintSide() {
  const s = await getSettings();
  const paused = s.pausedUntil > Date.now();
  const ver = chrome.runtime.getManifest().version;
  document.getElementById("side-foot").replaceChildren(
    el("div", { class: "row" }, el("span", { class: "pill " + (paused ? "warn" : s.enabled ? "" : "off") }, el("span", { class: "dot" }), paused ? "En pause" : s.enabled ? (LEVELS[detectLevel(s)]?.label || "Protégé") : "Désactivé"), el("span", { class: "mut small", text: "v" + ver })),
    el("div", { class: "mut small", text: paused ? "Reprise à " + fmtTime(s.pausedUntil) : "Raccourci : Alt+Maj+S pour mettre en pause." }));
}

// ---------- Vue d’ensemble ----------
function activityChart(daily) {
  const NS = "http://www.w3.org/2000/svg";
  const S = (tag, attrs = {}, ...kids) => { const n = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v); n.append(...kids); return n; };
  const days = [];
  for (let i = 6; i >= 0; i--) {
    const t = Date.now() - i * 864e5, d = daily[dayKey(t)] || {};
    days.push({ label: new Date(t).toLocaleDateString("fr-FR", { weekday: "short" }), full: new Date(t).toLocaleDateString("fr-FR", { weekday: "long", day: "numeric", month: "long" }), priv: (d.ads || 0) + (d.clean || 0), sec: d.sec || 0 });
  }
  const max = Math.max(1, ...days.map((d) => d.priv + d.sec));
  const W = 560, H = 210, base = 176, top = 28, slot = W / 7, bw = 38;
  const svg = S("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Activité des 7 derniers jours" });
  svg.append(S("line", { class: "axis", x1: 0, x2: W, y1: base, y2: base }));
  const round = (x, y, w, h, r) => { r = Math.min(r, h); return `M${x},${y + h}L${x},${y + r}Q${x},${y} ${x + r},${y}L${x + w - r},${y}Q${x + w},${y} ${x + w},${y + r}L${x + w},${y + h}Z`; };
  days.forEach((d, i) => {
    const x = i * slot + (slot - bw) / 2, total = d.priv + d.sec;
    const hp = Math.round((d.priv / max) * (base - top)), hs = Math.round((d.sec / max) * (base - top));
    const g = S("g", {}, S("title", {}, `${d.full} : ${fmtNum(d.priv)} confidentialité, ${fmtNum(d.sec)} sécurité`));
    g.append(S("rect", { x: i * slot, y: 0, width: slot, height: H, fill: "transparent" })); // zone de survol élargie
    if (d.priv) g.append(S("path", { class: "bar", d: round(x, base - hp, bw, Math.max(hp, 3) - (d.sec ? 2 : 0), d.sec ? 0.01 : 6) }));
    if (d.sec) g.append(S("path", { class: "bar sec", d: round(x, base - hp - hs, bw, Math.max(hs, 3), 6) }));
    if (total) g.append(S("text", { class: "v", x: x + bw / 2, y: base - hp - hs - 8, "text-anchor": "middle" }, fmtNum(total)));
    g.append(S("text", { x: x + bw / 2, y: base + 20, "text-anchor": "middle" }, d.label));
    svg.append(g);
  });
  const any = days.some((d) => d.priv + d.sec);
  return el("div", {}, svg, any ? null : el("p", { class: "mut small", text: "Aucune activité enregistrée sur les 7 derniers jours." }),
    el("div", { class: "legend" }, el("span", {}, el("i"), "Confidentialité (pubs, traqueurs, HTTP, liens)"), el("span", {}, el("i", { class: "sec" }), "Sécurité (hameçonnage, fichiers, téléchargements)")));
}

function levelPicker(s, redraw) {
  const cur = detectLevel(s);
  return card("Niveau de protection", "shield",
    el("p", { class: "mut", text: cur ? "Un clic règle toutes les protections. Chaque réglage reste modifiable ensuite." : "Vos réglages sont personnalisés. Choisir un niveau remplace les interrupteurs, pas vos listes ni vos exceptions." }),
    el("div", { class: "levels", role: "radiogroup", "aria-label": "Niveau de protection" }, ...Object.entries(LEVELS).map(([id, l]) => el("button", {
      class: "level" + (cur === id ? " on" : ""), role: "radio", "aria-checked": String(cur === id), "data-level": id,
      onclick: async () => { await saveSettings({ enabled: true, ...l.set }); toast("Niveau « " + l.label + " » appliqué."); redraw(); }
    }, el("span", { class: "lv-dots" }, ...[0, 1, 2].map((i) => el("i", { class: i <= Object.keys(LEVELS).indexOf(id) ? "on" : "" }))), el("strong", { text: l.label }), el("span", { class: "mut small", text: l.desc })))));
}

async function renderOverview() {
  const s = await getSettings();
  const st = (await send({ type: "stats:get" })) || {};
  const rs = await getRulesStatus();
  const recent = (st.recent || []).slice(0, 12);
  const paused = s.pausedUntil > Date.now();
  const state = paused ? "warn" : s.enabled ? "" : "off";
  const traps = (st.clickfixBlocked || 0) + (st.pagesWarned || 0) + (st.scamWarned || 0) + (st.linksWarned || 0) + (st.exfilBlocked || 0) + (st.appsBlocked || 0) + (st.swapsBlocked || 0);

  const sw = el("input", { type: "checkbox", "aria-label": "Protection active" });
  sw.checked = s.enabled;
  sw.addEventListener("change", async () => { await saveSettings({ enabled: sw.checked }); renderOverview(); });

  view.replaceChildren(
    head("Vue d’ensemble", "L’état de votre protection et ce qui a été arrêté pour vous."),
    el("div", { class: "hero " + state },
      el("div", { class: "hero-ic" }, icon(paused ? "pause" : s.enabled ? "shield" : "eyeoff", 40)),
      el("div", { class: "hero-txt" },
        el("h2", { text: paused ? "Protection en pause" : s.enabled ? "Vous êtes protégé" : "Protection désactivée" }),
        el("p", { class: "mut", style: "margin:0", text: paused ? "Reprise automatique à " + fmtTime(s.pausedUntil) + "." : s.enabled ? (rs && rs.threats ? `${fmtNum(rs.threats)} adresses dangereuses et ${fmtNum(rs.domains)} domaines publicitaires bloqués, listes mises à jour chaque jour.` : "Téléchargement des listes de protection en cours…") : "Plus aucune règle n’est appliquée tant que l’interrupteur est éteint." })),
      el("div", { class: "hero-act" },
        el("label", { class: "sw", title: "Interrupteur général" }, sw, el("span")),
        paused ? el("button", { class: "primary sm", onclick: async () => { await send({ type: "pause:clear" }); renderOverview(); } }, icon("play", 14), "Reprendre maintenant")
          : s.enabled ? el("div", { class: "btns" }, ...pauseButtons().map((b) => { b.addEventListener("click", () => setTimeout(renderOverview, 400)); return b; })) : null)),
    levelPicker(s, renderOverview),
    el("div", { class: "stat-grid" },
      stat("alert", st.phishBlocked, "sites dangereux bloqués", "bad"),
      stat("key", traps, "pièges déjoués", "bad"),
      stat("file", st.disguisedBlocked, "fichiers dangereux bloqués", "bad"),
      stat("ban", st.adsBlocked, "pubs et traqueurs bloqués")),
    el("div", { class: "stat-grid small" },
      stat("eye", st.lookalikeWarned, "adresses trompeuses signalées", "warn"),
      stat("clock", st.youngWarned, "domaines récents signalés", "warn"),
      stat("wifi", st.lanBlocked, "accès au réseau local bloqués", "warn"),
      stat("download", st.dlDenied, "téléchargements refusés", "warn"),
      stat("lock", st.httpBlocked, "connexions HTTP arrêtées"),
      stat("link", st.linksCleaned, "liens nettoyés"),
      stat("download", st.dlAllowed, "téléchargements confirmés"),
      stat("cookie", st.cookiesDeleted, "cookies supprimés")),
    el("div", { class: "cols" },
      card("Activité des 7 derniers jours", "activity", activityChart(st.daily || {})),
      card("État des règles de blocage", "shield",
        !rs ? el("p", { class: "mut", text: "Règles pas encore appliquées." })
          : rs.ok ? el("div", {}, el("p", {}, el("span", { class: "badge ok", text: "Actives" })), el("p", { text: `${fmtNum(rs.rules)} règles installées : ${fmtNum(rs.domains)} domaines publicitaires et ${fmtNum(rs.threats || 0)} adresses dangereuses.` }), el("p", { class: "mut small", text: "Mises à jour le " + fmtDate(rs.at) }))
            : el("p", { class: "err", text: rs.error }),
        el("button", { onclick: async (e) => { e.currentTarget.disabled = true; await send({ type: "rules:apply" }); renderOverview(); } }, icon("refresh", 16), "Reconstruire les règles"))),
    card("Derniers événements", "clock",
      recent.length ? el("div", {}, ...recent.map((r) => {
        const [label, ic, cls] = KIND[r.kind] || [r.kind, "info", ""];
        return el("div", { class: "ev" }, el("div", { class: "evi " + cls }, icon(ic, 16)), el("div", { class: "evt" }, el("div", { text: label + (r.n > 1 ? ` (×${fmtNum(r.n)})` : "") }), el("div", { text: r.host || "—" })), el("time", { text: fmtDate(r.t) }));
      })) : el("p", { class: "mut", text: "Rien pour l’instant : naviguez, l’activité apparaîtra ici." })),
    el("div", { class: "btns" }, el("button", {
      class: "danger", onclick: async () => { if (await ask({ title: "Réinitialiser les statistiques ?", text: "Tous les compteurs et le journal des événements seront remis à zéro.", ok: "Réinitialiser", danger: true })) { await send({ type: "stats:reset" }); renderOverview(); } }
    }, icon("trash", 16), "Réinitialiser les statistiques")));
}

// ---------- Bilan de sécurité ----------
const privGet = (x) => new Promise((r) => { try { x.get({}, (d) => { void chrome.runtime.lastError; r(d ? d.value : null); }); } catch { r(null); } });
// Chrome est-il à jour ? Réponse gardée 12 h ; null pour les autres navigateurs ou sans réseau
async function chromeState() {
  try {
    const list = (await navigator.userAgentData.getHighEntropyValues(["fullVersionList"])).fullVersionList, own = list.find((b) => b.brand === "Google Chrome")?.version;
    if (!own) return null;
    let { chromeVer: c } = await chrome.storage.local.get("chromeVer");
    if (!c || !Array.isArray(c.list) || Date.now() - c.t > 12 * 3600e3) {
      const { os, arch } = await chrome.runtime.getPlatformInfo();
      const platform = os === "win" ? (arch === "x86-32" ? "win" : arch === "arm64" ? "win_arm64" : "win64") : os === "mac" ? (arch === "arm64" ? "mac_arm64" : "mac") : os === "linux" ? "linux" : "";
      if (!platform) return null;
      c = { t: Date.now(), list: await latestReleases(platform) };
      await chrome.storage.local.set({ chromeVer: c });
    }
    return judgeVersion(own, c.list);
  } catch { return null; }
}
async function snapshot() {
  const x = chrome.extension, has = await chrome.permissions.contains({ permissions: ["management"] }).catch(() => false);
  const extensions = has && chrome.management ? (await chrome.management.getAll()).filter((e) => e.type === "extension" && e.id !== chrome.runtime.id).map((e) => ({ ...e, risk: extRisk(e) })) : null;
  return {
    settings: await getSettings(), rules: await getRulesStatus(), extensions, now: Date.now(), chrome: await chromeState(),
    fileAccess: await x.isAllowedFileSchemeAccess().catch(() => false), incognito: await x.isAllowedIncognitoAccess().catch(() => false),
    safeBrowsing: await privGet(chrome.privacy.services.safeBrowsingEnabled), thirdPartyBlocked: (await privGet(chrome.privacy.websites.thirdPartyCookiesAllowed)) === false
  };
}
const openExt = (id) => chrome.tabs.create({ url: "chrome://extensions/?id=" + (id || chrome.runtime.id) });

async function renderAudit() {
  const snap = await snapshot(), a = buildAudit(snap);
  const fixers = {
    enable: () => saveSettings({ enabled: true }), set: (f) => saveSettings(f.patch), rules: () => send({ type: "rules:apply" }), feeds: () => send({ type: "feeds:refresh", force: true }),
    lists: async () => { await updateSettings((c) => (c.remoteLists.length ? {} : { remoteLists: structuredClone(DEFAULTS.remoteLists) })); await send({ type: "lists:refresh" }); },
    sb: () => new Promise((r) => chrome.privacy.services.safeBrowsingEnabled.set({ value: true }, () => { void chrome.runtime.lastError; r(); })),
    ext: () => { openExt(); return "stay"; }, open: (f) => { chrome.tabs.create({ url: f.url }); return "stay"; }, tab: (f) => { show(f.tab); return "stay"; }, scroll: (f) => { document.getElementById(f.target)?.scrollIntoView({ behavior: "smooth" }); return "stay"; }
  };
  const run = async (e, f) => { const b = e.currentTarget; b.disabled = true; b.textContent = "…"; if ((await fixers[f.type](f)) !== "stay") setTimeout(renderAudit, 350); else { b.disabled = false; b.textContent = f.label; } };
  const todo = a.items.filter((i) => i.fix && i.fix.type === "set" && i.state !== "ok");
  const C = 226.2;
  const ring = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  ring.setAttribute("viewBox", "0 0 84 84"); ring.setAttribute("width", "118"); ring.setAttribute("height", "118");
  for (const [c, off] of [["track", 0], ["val", C * (1 - a.score / 100)]]) { const n = document.createElementNS("http://www.w3.org/2000/svg", "circle"); for (const [k, v] of [["class", c], ["cx", 42], ["cy", 42], ["r", 36], ["stroke-dasharray", C], ["stroke-dashoffset", off]]) n.setAttribute(k, v); ring.append(n); }
  const ICON = { ok: "check", info: "info", warn: "alert", bad: "x" };
  view.replaceChildren(
    head("Bilan de sécurité", "Ce qui vous protège, ce qui manque, et comment le corriger en un clic."),
    el("div", { class: "hero " + (a.cls === "" ? "" : a.cls === "warn" ? "warn" : "off") },
      el("div", { class: "ring big " + a.cls }, ring, el("b", {}, el("span", { text: String(a.score) }), el("small", { text: "sur 100" }))),
      el("div", { class: "hero-txt" }, el("h2", { text: a.label }), el("p", { class: "mut", style: "margin:0", text: todo.length ? `${plural(todo.length, "protection")} à activer pour améliorer votre note.` : "Toutes les protections essentielles sont en place." })),
      todo.length ? el("div", { class: "hero-act" }, el("button", { class: "primary", id: "fix-all", onclick: async (e) => { e.currentTarget.disabled = true; await saveSettings(Object.assign({}, ...todo.map((i) => i.fix.patch))); toast("Protections activées."); setTimeout(renderAudit, 400); } }, icon("shield", 16), "Tout corriger")) : null),
    card("Points de contrôle", "check", el("div", { class: "checks" }, ...a.items.map((i) => el("div", { class: "check " + i.state, "data-check": i.id },
      el("div", { class: "ck-ic" }, icon(ICON[i.state], 15)), el("div", { class: "ck-t" }, el("strong", { text: i.title }), el("div", { class: "mut small", text: i.text })),
      i.fix ? el("button", { class: "sm" + (i.state === "bad" ? " primary" : ""), onclick: (e) => run(e, i.fix), text: i.fix.label }) : null)))),
    el("div", { id: "ext-card" }, extensionsCard(snap.extensions)),
    card("À vérifier vous-même", "info",
      el("p", { class: "mut", text: "Une extension ne peut pas contrôler ces points à votre place." }),
      el("div", { class: "btns" },
        el("button", { class: "sm", onclick: () => chrome.tabs.create({ url: "chrome://settings/help" }) }, icon("refresh", 14), "Mettre Chrome à jour"),
        el("button", { class: "sm", onclick: () => chrome.tabs.create({ url: "chrome://settings/security" }) }, icon("lock", 14), "Protection renforcée et DNS sécurisé"),
        el("button", { class: "sm", onclick: () => chrome.tabs.create({ url: "chrome://settings/safetyCheck" }) }, icon("check", 14), "Contrôle de sécurité de Chrome"),
        el("button", { class: "sm", onclick: () => chrome.tabs.create({ url: "chrome://settings/content/notifications" }) }, icon("alert", 14), "Sites autorisés à notifier"),
        el("button", { class: "sm", onclick: () => show("tools") }, icon("key", 14), "Tester un mot de passe"))));
}

function extensionsCard(list) {
  if (!list) return card("Autres extensions installées", "puzzle",
    el("p", { class: "mut", text: "Une extension malveillante voit tout ce que vous faites. Sentinel Vertex peut examiner les droits et l’origine de vos autres extensions, et vous prévenir si l’une d’elles s’installe à votre insu. Chrome demandera votre accord ; rien n’est envoyé." }),
    el("button", { class: "primary", id: "ext-ask", onclick: async () => { const ok = await chrome.permissions.request({ permissions: ["management"] }).catch(() => false); if (ok) renderAudit(); else toast("Autorisation non accordée.", true); } }, icon("puzzle", 16), "Examiner mes extensions"));
  const rank = { bad: 0, warn: 1, ok: 2 }, LABEL = { bad: "À examiner", warn: "Droits étendus", ok: "Droits limités" };
  const rows = [...list].sort((a, b) => b.enabled - a.enabled || rank[a.risk.level] - rank[b.risk.level] || b.risk.points - a.risk.points);
  return card(`Autres extensions installées (${list.length})`, "puzzle",
    el("p", { class: "mut", text: "Classées d’après leurs droits et leur origine. « À examiner » ne veut pas dire malveillante : demandez-vous si vous l’avez installée et si vous vous en servez." }),
    rows.length ? el("div", {}, ...rows.map((e) => el("div", { class: "row item ext" + (e.enabled ? "" : " offx") },
      el("div", { style: "min-width:0" }, el("strong", { text: e.name }), " ", el("span", { class: "badge " + (e.risk.level === "bad" ? "bad" : e.risk.level === "warn" ? "warn" : "ok"), text: e.enabled ? LABEL[e.risk.level] : "Désactivée" }),
        el("div", { class: "mut small", text: [e.risk.origin, e.risk.reasons.length ? "Cette extension " + e.risk.reasons.slice(0, 4).join(", ") + "." : "Aucun droit sensible."].filter(Boolean).join(". ") })),
      el("div", { class: "btns", style: "flex-wrap:nowrap" },
        e.mayDisable ? el("button", { class: "sm", onclick: async () => { await chrome.management.setEnabled(e.id, !e.enabled).catch((x) => toast(String(x.message || x), true)); renderAudit(); }, text: e.enabled ? "Désactiver" : "Réactiver" }) : null,
        el("button", { class: "sm", onclick: () => openExt(e.id), text: "Détails" }))))) : el("p", { class: "mut", text: "Aucune autre extension." }));
}

// ---------- Pubs et domaines ----------
const PRESETS = [
  ["HaGeZi — Light", "Pubs, traqueurs et télémétrie, réglage prudent pour ne rien casser. Active par défaut (environ 100 000 domaines).", LIGHT_LIST],
  ["StevenBlack — liste unifiée", "Pubs, traqueurs et malwares, liste très répandue (environ 90 000 domaines).", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"],
  ["HaGeZi — Pop-up", "Fenêtres surgissantes et redirections publicitaires agressives (environ 70 000 domaines).", LIGHT_LIST.replace("light-", "popupads-")],
  ["Peter Lowe — serveurs publicitaires", "Liste compacte, très peu de faux positifs.", "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext"]
];

async function renderAds() {
  const s = await getSettings();
  const rs = await getRulesStatus();
  const listsBox = el("div");
  const status = el("p", { class: "mut small" });
  const urlIn = el("input", { type: "url", placeholder: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", "aria-label": "Adresse de la liste" });

  const drawLists = (lists) => {
    listsBox.replaceChildren(...lists.map((l) => el("div", { class: "row item" },
      el("div", {}, el("strong", { text: l.url.length > 70 ? l.url.slice(0, 70) + "…" : l.url }),
        el("div", { class: l.error ? "err small" : "mut small", text: l.error ? "Erreur : " + l.error : l.count ? `${fmtNum(l.count)} domaines, mis à jour ${fmtDate(l.updated)}` : "Pas encore téléchargée." })),
      el("div", { class: "btns" },
        el("button", { class: "sm", onclick: async (e) => { e.currentTarget.disabled = true; e.currentTarget.textContent = "Téléchargement…"; await send({ type: "lists:refresh", url: l.url }); renderAds(); } }, "Mettre à jour"),
        el("button", { class: "danger sm", onclick: async () => { await updateSettings((c) => ({ remoteLists: c.remoteLists.filter((x) => x.url !== l.url) })); renderAds(); } }, "Retirer")))));
    if (!lists.length) listsBox.append(el("p", { class: "mut", text: "Aucune liste distante." }));
  };
  drawLists(s.remoteLists);

  const addUrl = async (raw) => {
    let u;
    try { u = new URL(raw.trim()); } catch { status.textContent = "Adresse invalide."; return; }
    if (u.protocol !== "https:") { status.textContent = "Seules les adresses HTTPS sont acceptées."; return; }
    if (s.remoteLists.length >= 20) { status.textContent = "20 listes au maximum."; return; }
    let dup = false;
    await updateSettings((cur) => { dup = cur.remoteLists.some((l) => l.url === u.href); return dup ? {} : { remoteLists: [...cur.remoteLists, { url: u.href, count: 0, updated: 0, error: "" }] }; });
    if (dup) { status.textContent = "Cette liste est déjà ajoutée."; return; }
    status.textContent = "Téléchargement et application en cours, cela peut prendre quelques secondes…";
    await send({ type: "lists:refresh", url: u.href });
    renderAds();
  };

  const have = new Set(s.remoteLists.map((l) => l.url));
  view.replaceChildren(
    head("Pubs et domaines", "Bloquez les régies publicitaires, traqueurs et domaines malveillants, façon Pi-hole, directement dans Chrome."),
    card(null, null,
      toggle(s, "blockAds", "Bloquer les pubs et traqueurs", "Toute requête vers un domaine de vos listes est bloquée, sous-domaines compris."),
      toggle(s, "useBuiltinList", "Utiliser la liste intégrée", "Environ 200 domaines publicitaires, de suivi et de cryptominage parmi les plus courants."),
      el("div", { class: "item" },
        !rs ? null : rs.ok ? el("p", { class: "mut small", text: `${fmtNum(rs.domains)} domaines actuellement bloqués.` }) : el("p", { class: "err", text: rs.error }),
        el("button", { onclick: async (e) => { e.currentTarget.disabled = true; await send({ type: "rules:apply" }); renderAds(); } }, icon("refresh", 16), "Reconstruire les règles"))),
    card("Listes recommandées", "star",
      el("p", { class: "mut", text: "Ajoutez en un clic une liste réputée. Jusqu’à 300 000 domaines au total, mis à jour chaque jour." }),
      el("div", { class: "presets" }, ...PRESETS.map(([name, d, url]) => el("div", { class: "preset" }, el("strong", { text: name }), el("span", { class: "mut small", text: d }),
        have.has(url) ? el("span", { class: "badge ok", text: "Déjà ajoutée" }) : el("button", { class: "sm primary", onclick: (e) => { e.currentTarget.disabled = true; addUrl(url); } }, icon("plus", 14), "Ajouter"))))),
    card("Listes personnalisées", "globe",
      el("p", { class: "mut", text: "Format hosts ou liste de domaines, une adresse HTTPS par liste." }),
      listsBox,
      el("div", { class: "addrow" }, urlIn, el("button", { class: "primary", onclick: () => addUrl(urlIn.value) }, "Ajouter")), status),
    listEditor(s, "customDomains", { title: "Mes domaines bloqués", desc: "Un ou plusieurs domaines, séparés par un espace ou une virgule.", placeholder: "tracker.exemple.com", norm: normalizeDomain }),
    listEditor(s, "allowDomains", { title: "Domaines toujours autorisés", desc: "Prioritaires sur toutes les listes de blocage (HTTPS uniquement).", placeholder: "exemple.com", norm: normalizeDomain }),
    listEditor(s, "siteExceptions", { title: "Sites sans protection", desc: "Sur ces sites : pas de blocage de pubs, d’anti-empreinte, de nettoyage de liens ni d’analyse du contenu. Les sites signalés comme dangereux restent bloqués (réglable aussi depuis la fenêtre de l’extension).", placeholder: "monsite.com", norm: normalizeHost }));
}

// ---------- Confidentialité ----------
async function renderPrivacy() {
  const s = await getSettings();
  view.replaceChildren(
    head("Confidentialité", "Réduisez ce que les sites peuvent apprendre sur vous et sur vos habitudes."),
    card("Liens propres", "link",
      toggle(s, "stripTracking", "Retirer les paramètres de suivi des adresses", "Quand vous ouvrez un lien contenant utm_source, fbclid, gclid et autres identifiants de campagne, ils sont supprimés avant même l’envoi de la requête. La page affichée reste la même."),
      el("p", { class: "mut small", text: "Paramètres retirés :" }),
      el("div", { class: "chips" }, ...["utm_*", "fbclid", "gclid", "msclkid", "twclid", "ttclid", "mc_eid", "igshid", "_ga", "_gl", "yclid", "…"].map((p) => el("span", { class: "chip", style: "padding-right:12px", text: p })))),
    card("Anti-empreinte numérique", "fingerprint",
      toggle(s, "fingerprintProtect", "Brouiller les empreintes canvas, audio et carte graphique", "Les sites combinent des détails techniques de votre machine pour vous reconnaître sans cookie. Cette option ajoute un bruit invisible aux lectures canvas, audio et WebGL, et remplace carte graphique, processeur, mémoire, batterie et connexion par des valeurs courantes. S’applique aux pages ouvertes après l’activation."),
      el("p", { class: "mut small", text: "Si un site de dessin, de retouche photo ou de jeu se comporte mal, désactivez la protection pour lui depuis la fenêtre de l’extension : la liste « Sites sans protection » est dans la rubrique Pubs et domaines." })),
    card("Durcissement de Chrome", "shield",
      toggle(s, "hardenPrivacy", "Durcir la confidentialité de Chrome", "Empêche la fuite d’IP locale (WebRTC), le préchargement de sites, le pistage des liens, les centres d’intérêt publicitaires (Topics, Protected Audience) et la mesure publicitaire. Envoie le signal légal « ne partagez pas mes données » (GPC). Peut perturber certains appels vidéo.")),
    card("Réseau local", "wifi",
      toggle(s, "lanShield", "Interdire aux sites de contacter vos appareils", "Un site web peut chercher à joindre votre box, votre imprimante ou un programme de votre PC (localhost) pour les identifier ou les attaquer. Ces requêtes sont bloquées. Vos propres pages locales continuent de fonctionner."),
      el("p", { class: "mut small", text: "Un outil légitime ne trouve plus son programme installé sur le PC ? Ajoutez son site dans « Sites sans protection »." })));
}

// ---------- Cookies ----------
async function renderCookies() {
  const s = await getSettings();
  const all = await getAllCookies();
  const blocked = await loadBlockedSet(s);
  const groups = new Map();
  for (const c of all) {
    const d = c.domain.replace(/^\./, "");
    if (!groups.has(d)) groups.set(d, []);
    groups.get(d).push(c);
  }
  const entries = [...groups.entries()].sort((a, b) => b[1].length - a[1].length);
  const isKept = (d) => s.keepCookieDomains.some((k) => domainMatches(d, k)); // même règle que le nettoyage automatique
  const box = el("div");
  const search = el("input", { type: "search", placeholder: "Filtrer par domaine…", "aria-label": "Filtrer par domaine" });

  const purge = async (cookies) => {
    const n = await removeCookies(cookies);
    await send({ type: "stats:add", key: "cookiesDeleted", n });
    toast(plural(n, "cookie supprimé", "cookies supprimés"));
    renderCookies();
  };
  const cookieRow = (c) => el("tr", {}, el("td", { text: c.name }),
    el("td", { class: "mut", text: [c.secure && "Secure", c.httpOnly && "HttpOnly", c.sameSite && c.sameSite !== "unspecified" && "SameSite=" + c.sameSite,
      c.session ? "session" : "expire le " + new Date(c.expirationDate * 1000).toLocaleDateString("fr-FR")].filter(Boolean).join(" · ") }));

  const draw = () => {
    const q = search.value.trim().toLowerCase();
    const list = entries.filter(([d]) => !q || d.includes(q));
    box.replaceChildren(...list.slice(0, 200).map(([d, cookies]) => el("details", { class: "grp" },
      el("summary", {},
        el("span", { class: "dom", text: d }),
        el("span", { class: "mut small", text: plural(cookies.length, "cookie") }),
        isBlocked(blocked, d) && el("span", { class: "badge bad", text: "traqueur connu" }),
        el("span", { class: "sp" }),
        el("button", {
          class: "sm", title: "Les cookies conservés échappent au nettoyage automatique et au nettoyage en masse",
          onclick: async (e) => {
            e.preventDefault();
            const kept = isKept(d);
            await updateSettings((c) => ({ keepCookieDomains: kept ? c.keepCookieDomains.filter((x) => !domainMatches(d, x)) : [...c.keepCookieDomains, d] }));
            renderCookies();
          }
        }, icon("star", 14), isKept(d) ? "Conservé" : "Conserver"),
        el("button", { class: "danger sm", onclick: (e) => { e.preventDefault(); purge(cookies); } }, icon("trash", 14), "Supprimer")),
      el("table", {}, ...cookies.map(cookieRow)))));
    if (list.length > 200) box.append(el("p", { class: "mut", text: `${list.length - 200} autres domaines : affinez le filtre.` }));
    if (!list.length) box.append(el("p", { class: "mut", text: "Aucun cookie." }));
  };
  search.addEventListener("input", draw);
  draw();

  view.replaceChildren(
    head("Cookies", "Voyez qui a posé quoi, et faites le ménage."),
    card(null, null,
      toggle(s, "blockThirdPartyCookies", "Bloquer les cookies tiers", "Utilise le réglage de confidentialité de Chrome. Peut gêner certaines connexions via un compte externe."),
      toggle(s, "autoCleanCookies", "Nettoyer les cookies au démarrage de Chrome", "Supprime tous les cookies sauf ceux des domaines conservés. Vous serez déconnecté des autres sites.")),
    card(null, null, el("div", { class: "row" }, el("div", {}, el("strong", { text: `${plural(all.length, "cookie")} sur ${plural(groups.size, "domaine")}` }),
      el("div", { class: "mut", text: "Cliquez sur un domaine pour voir le détail." })),
      el("div", { class: "btns" },
        el("button", { onclick: () => purge(all.filter((c) => isBlocked(blocked, c.domain.replace(/^\./, "")))) }, "Supprimer les traqueurs connus"),
        el("button", { class: "danger", onclick: async () => { if (await ask({ title: "Supprimer tous les cookies ?", text: "Tous les cookies seront effacés, sauf ceux des domaines conservés. Vous serez déconnecté de la plupart des sites.", ok: "Tout supprimer", danger: true })) purge(all.filter((c) => !isKept(c.domain.replace(/^\./, "")))); } }, "Tout supprimer sauf conservés")))),
    search, el("div", { style: "height:12px" }), box);
}

// ---------- Mes données ----------
function gpu() {
  try {
    const gl = document.createElement("canvas").getContext("webgl");
    const x = gl.getExtension("WEBGL_debug_renderer_info");
    return x ? gl.getParameter(x.UNMASKED_RENDERER_WEBGL) : "masqué par le navigateur";
  } catch { return "indisponible"; }
}

async function renderData() {
  const s = await getSettings();
  const st = (await send({ type: "stats:get" })) || {};
  const all = await getAllCookies();
  const blocked = await loadBlockedSet(s);
  const doms = new Set(all.map((c) => c.domain.replace(/^\./, "")));
  const trackers = all.filter((c) => isBlocked(blocked, c.domain.replace(/^\./, "")));
  const conn = navigator.connection;
  const fp = [
    ["Navigateur (User-Agent)", navigator.userAgent],
    ["Système", (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform],
    ["Langues", (navigator.languages || [navigator.language]).join(", ")],
    ["Fuseau horaire", Intl.DateTimeFormat().resolvedOptions().timeZone],
    ["Écran", `${screen.width}×${screen.height}, densité ${window.devicePixelRatio}, ${screen.colorDepth} bits`],
    ["Processeur", (navigator.hardwareConcurrency || "?") + " cœurs logiques"],
    ["Mémoire (approx.)", navigator.deviceMemory ? navigator.deviceMemory + " Go" : "non communiquée"],
    ["Carte graphique (WebGL)", gpu()],
    ["Écran tactile", navigator.maxTouchPoints > 0 ? navigator.maxTouchPoints + " points" : "non"],
    ["Connexion", conn ? `${conn.effectiveType || "?"}, ${conn.downlink || "?"} Mbit/s` : "non communiquée"],
    ["Do Not Track", navigator.doNotTrack === "1" ? "activé" : "désactivé"]
  ];
  const top = Object.entries(st.byDomain || {}).sort((a, b) => b[1] - a[1]).slice(0, 15);

  view.replaceChildren(
    head("Mes données", "Ce que les sites savent de vous, et ce qui est stocké sur votre ordinateur."),
    card("Ce que n’importe quel site peut lire sur vous", "eye",
      el("p", { class: "mut", text: "Sans aucune autorisation, ces informations servent à vous reconnaître d’un site à l’autre (empreinte numérique). Votre adresse IP est en plus visible de chaque serveur contacté. L’option « Anti-empreinte » de la rubrique Confidentialité en brouille une partie." }),
      el("table", { class: "kv" }, ...fp.map(([k, v]) => el("tr", {}, el("td", { text: k }), el("td", { text: String(v) }))))),
    el("div", { class: "cols" },
      card("Stocké sur votre ordinateur", "cookie",
        el("p", { text: `${plural(all.length, "cookie")} provenant de ${plural(doms.size, "domaine")}, dont ${fmtNum(trackers.length)} de traqueurs connus.` }),
        el("p", { class: "mut", text: "Le détail et la suppression sont dans la rubrique Cookies." })),
      card("Domaines de suivi les plus sollicités", "ban",
        top.length
          ? el("table", {}, el("tr", {}, el("th", { text: "Domaine" }), el("th", { text: "Bloquées" })),
            ...top.map(([d, n]) => el("tr", {}, el("td", { text: d }), el("td", { text: fmtNum(n) }))))
          : el("p", { class: "mut", text: "Aucune requête bloquée pour l’instant." }))));
}

// ---------- Téléchargements et HTTP ----------
const LOG_LABEL = {
  created: "Téléchargement détecté", prompt: "Fenêtre de code affichée", approved: "Autorisé (code correct)",
  "approved-redownload": "Autorisé et relancé", denied: "Refusé et supprimé", escaped: "Échappé : annulé et supprimé",
  passthrough: "Export de l’extension", dropped: "Demande abandonnée", "dup-silent": "Doublon annulé",
  "cooldown-silent": "Relance annulée", breaker: "Disjoncteur",
  scanned: "Contenu du fichier analysé", "scan-ok": "Fichier enregistré vérifié", "scan-bad": "Fichier enregistré dangereux",
  "scan-skip": "Contrôle après enregistrement ignoré"
};

async function renderDl() {
  const s = await getSettings();
  const log = (await send({ type: "dllog:get" })) || [];
  const fileAccess = await chrome.extension.isAllowedFileSchemeAccess().catch(() => false);
  const mode = el("div", { class: "seg", role: "group", "aria-label": "Mode HTTPS" },
    ...[["upgrade", "Passer en HTTPS"], ["block", "Toujours avertir"]].map(([v, t]) => el("button", { class: s.httpMode === v ? "on" : "", "aria-pressed": String(s.httpMode === v), onclick: async () => { await saveSettings({ httpMode: v }); renderDl(); } }, t)));
  view.replaceChildren(
    head("Téléchargements et HTTP", "Aucun fichier n’arrive sur votre disque sans votre accord, aucune page n’est lue en clair."),
    card(null, null,
      toggle(s, "guardDownloads", "Confirmer chaque téléchargement par un code",
        "Le téléchargement est retenu : rien n’est enregistré tant que le code à 4 chiffres n’a pas été saisi. Sans code sous 2 minutes, ou après 3 erreurs, il est annulé et supprimé."),
      toggle(s, "blockHttp", "HTTPS obligatoire", "Les pages et ressources en http:// (et les WebSockets ws://) sont traitées selon le mode choisi ci-dessous."),
      el("div", { class: "row item setting" }, el("div", {}, el("strong", { text: "Mode HTTPS" }), el("div", { class: "mut", text: s.httpMode === "upgrade" ? "Les adresses http:// sont ouvertes en https:// automatiquement. Si le site ne le propose pas, une page vous prévient et vous laisse choisir." : "Une page d’avertissement s’affiche à chaque adresse http://, avec un bouton pour essayer la version HTTPS." })), mode)),
    card(null, null,
      toggle(s, "contentSniff", "Analyser les fichiers avant de les accepter", "Le début et la fin du fichier sont lus (seconde requête vers le site) sans le télécharger en entier : vrai type, contenu des archives ZIP, macros cachées, PDF et raccourcis piégés, faux installeurs. La réputation du site est aussi vérifiée."),
      toggle(s, "autoBlockDisguised", "Refuser automatiquement les fichiers dangereux", "Un programme déguisé en document, une archive piégée ou un fichier venant d’un site signalé est refusé et supprimé, avec une notification. Désactivé, il faut cocher une case en plus du code."),
      el("div", { class: "item" },
        el("strong", { text: "Contrôle après enregistrement : " }),
        el("span", { class: fileAccess ? "badge ok" : "badge", text: fileAccess ? "actif" : "inactif" }),
        el("div", { class: "mut small", style: "margin:6px 0", text: "Les fichiers illisibles avant téléchargement (liens à usage unique) peuvent être contrôlés une fois enregistrés. Cela demande d’activer « Autoriser l’accès aux URL de fichiers » dans la page de l’extension." }),
        !fileAccess && el("button", { class: "sm", onclick: () => openExt() }, "Ouvrir les réglages de l’extension"))),
    listEditor(s, "httpAllow", {
      title: "Exceptions HTTP", max: 50,
      desc: "Adresses locales de confiance autorisées en HTTP (tous ports). Ajoutez-en le moins possible.",
      placeholder: "192.168.1.1", norm: normalizeHost
    }),
    card(null, null, cardH("Journal des téléchargements", "clock", el("button", { class: "sm", onclick: renderDl }, icon("refresh", 14), "Actualiser")),
      el("p", { class: "mut", text: "Les 40 derniers événements de cette session de navigation. Utile pour comprendre une demande inattendue." }),
      log.length
        ? el("table", {}, el("tr", {}, el("th", { text: "Heure" }), el("th", { text: "Événement" }), el("th", { text: "N°" }), el("th", { text: "Domaine" }), el("th", { text: "Détail" })),
          ...log.map((r) => el("tr", {}, el("td", { text: new Date(r.t).toLocaleTimeString("fr-FR") }), el("td", { text: LOG_LABEL[r.kind] || r.kind }),
            el("td", { text: String(r.id) }), el("td", { text: r.host || "" }), el("td", { class: "mut", text: r.note || "" }))))
        : el("p", { class: "mut", text: "Aucun événement pour l’instant." })));
}

// ---------- Pages et sites piégés ----------
const FEED_HELP = {
  openphish: "Adresses de hameçonnage confirmées, renouvelées toutes les 12 heures. Usage non commercial.",
  "hagezi-tif": "Domaines diffusant malwares, hameçonnage et arnaques, réunis à partir de nombreuses sources de sécurité.",
  "hagezi-fake": "Faux magasins, abonnements piégés, fausses offres et faux sites de streaming.",
  redflag: "Nouveaux domaines en .fr dont le nom imite une marque ou un service public. Probables, pas certains : l’avertissement le précise. Licence CC BY-NC-SA 4.0.",
  phishtank: "Sans clé, PhishTank limite les téléchargements à quelques-uns par jour. Après inscription sur phishtank.com, remplacez l’adresse par la vôtre : https://data.phishtank.com/data/VOTRE_CLE/online-valid.csv"
};

async function renderPhish() {
  const s = await getSettings();
  const status = el("p", { class: "mut small", role: "status" });
  const feedsBox = el("div");
  const days = el("input", { type: "number", min: "1", max: "365", value: String(s.youngDays), style: "width:90px", "aria-label": "Nombre de jours" });
  days.addEventListener("change", async () => { const n = Math.min(365, Math.max(1, Math.round(Number(days.value)) || 14)); days.value = String(n); await saveSettings({ youngDays: n }); });

  const drawFeeds = (feeds) => feedsBox.replaceChildren(...feeds.map((f) => {
    const url = el("input", { type: "url", value: f.url, "aria-label": "Adresse du flux de " + f.name });
    const input = el("input", { type: "checkbox", "aria-label": "Activer " + f.name });
    input.checked = f.enabled;
    const patch = (fn) => updateSettings((c) => ({ phishFeeds: c.phishFeeds.map((x) => (x.id === f.id ? fn({ ...x }) : x)) }));
    input.addEventListener("change", async () => {
      await patch((x) => { x.enabled = input.checked; return x; });
      if (input.checked) { status.textContent = "Téléchargement de " + f.name + "…"; await send({ type: "feeds:refresh", id: f.id, force: true }); }
      renderPhish();
    });
    url.addEventListener("change", async () => {
      const v = url.value.trim();
      if (!/^https:\/\//i.test(v) || !URL.canParse(v)) { status.textContent = "Seules les adresses HTTPS sont acceptées."; url.value = f.url; return; }
      await patch((x) => { x.url = v; return x; });
      status.textContent = "Adresse enregistrée. Cliquez sur « Mettre à jour ».";
    });
    return el("div", { class: "item" },
      el("div", { class: "row" },
        el("div", {}, el("strong", { text: f.name }),
          el("div", { class: f.error ? "err small" : "mut small", text: f.error ? "Erreur : " + f.error + (f.count ? " — la version précédente reste active." : "") : f.count ? `${fmtNum(f.count)} entrées, mis à jour ${fmtDate(f.updated)}` : f.enabled ? "Pas encore téléchargé." : "Désactivé." })),
        el("div", { class: "btns" },
          el("label", { class: "sw" }, input, el("span")),
          el("button", { class: "sm", onclick: async (e) => { e.currentTarget.disabled = true; e.currentTarget.textContent = "Téléchargement…"; await send({ type: "feeds:refresh", id: f.id, force: true }); renderPhish(); } }, "Mettre à jour"),
          f.id.startsWith("custom-") && el("button", { class: "danger sm", onclick: async () => { await updateSettings((c) => ({ phishFeeds: c.phishFeeds.filter((x) => x.id !== f.id) })); renderPhish(); } }, "Retirer"))),
      FEED_HELP[f.id] && el("div", { class: "mut small", text: FEED_HELP[f.id] }),
      f.id === "phishtank" || f.id.startsWith("custom-") ? el("div", { class: "addrow" }, url) : null);
  }));
  drawFeeds(s.phishFeeds);

  const customIn = el("input", { type: "url", placeholder: "https://exemple.org/liste.txt (une adresse ou un domaine par ligne)", "aria-label": "Adresse d’un flux personnalisé" });
  const addFeed = async () => {
    let u;
    try { u = new URL(customIn.value.trim()); } catch { status.textContent = "Adresse invalide."; return; }
    if (u.protocol !== "https:") { status.textContent = "Seules les adresses HTTPS sont acceptées."; return; }
    const f = { id: "custom-" + Date.now(), name: u.hostname, url: u.href, format: "text", kind: "phish", hours: 24, enabled: true, count: 0, updated: 0, error: "" };
    let dup = false;
    await updateSettings((cur) => { dup = cur.phishFeeds.some((x) => x.url === u.href) || cur.phishFeeds.length >= 15; return dup ? {} : { phishFeeds: [...cur.phishFeeds, f] }; });
    if (dup) { status.textContent = "Flux déjà présent, ou limite de 15 atteinte."; return; }
    status.textContent = "Téléchargement…";
    await send({ type: "feeds:refresh", id: f.id, force: true });
    renderPhish();
  };

  const restrict = el("input", { type: "checkbox", "aria-label": "Restreindre les sites douteux" });
  restrict.checked = s.restrictRisky;
  restrict.addEventListener("change", async () => {
    if (restrict.checked && !(await chrome.permissions.request({ permissions: ["contentSettings"] }).catch(() => false))) { restrict.checked = false; toast("Autorisation non accordée.", true); return; }
    await saveSettings({ restrictRisky: restrict.checked });
  });

  view.replaceChildren(
    head("Pages et sites piégés", "Les listes arrêtent les menaces connues ; l’analyse des pages repère les nouvelles."),
    card("Analyse des pages", "eye",
      toggle(s, "pageGuard", "Repérer les fausses pages de connexion", "Quand une page demande un mot de passe, un code ou une carte, Sentinel Vertex compare ce qu’elle prétend être (titre, logos, liens) à ce qu’elle est (adresse, âge, hébergeur). Il ne lit jamais ce que vous tapez."),
      toggle(s, "clipGuard", "Bloquer les commandes piégées (ClickFix)", "De faux CAPTCHA copient une commande dans votre presse-papiers puis demandent d’appuyer sur Windows+R et Ctrl+V. La copie est arrêtée avant d’atteindre le presse-papiers. Une adresse de paiement (IBAN, cryptomonnaie) remplacée pendant la copie est aussi rétablie."),
      toggle(s, "linkGuard", "Signaler les liens trompeurs", "Un lien qui affiche « impots.gouv.fr » mais ouvre un autre site est arrêté au moment du clic. Utile dans les messageries web."),
      toggle(s, "scamGuard", "Reconnaître les arnaques", "Faux support technique (« Votre ordinateur est bloqué, appelez Microsoft »), fausse mise à jour de Chrome, fausse vérification (« Cliquez sur Autoriser pour continuer ») : ces pages sont reconnues à leur texte."),
      toggle(s, "appGuard", "Empêcher un site de lancer un programme", "Certaines adresses spéciales (search-ms:, ms-msdt:, anydesk:…) ouvrent un programme de votre ordinateur. Les plus dangereuses sont bloquées ; pour les outils de prise en main à distance, un site inconnu doit obtenir votre accord."),
      toggle(s, "exfilShield", "Bloquer l’envoi de données vers Telegram et Discord", "Les kits de hameçonnage envoient les mots de passe volés à un robot Telegram ou à un salon Discord. Ces envois sont coupés."),
      el("div", { class: "row item setting" }, el("div", {}, el("strong", { text: "Restreindre les sites douteux" }), el("div", { class: "mut", text: "Refuse d’office les notifications, la caméra, le micro, la position et les fenêtres surgissantes aux sites jugés suspects. Chrome demandera une autorisation supplémentaire." })), el("label", { class: "sw" }, restrict, el("span")))),
    card("Contrôle des adresses", "globe",
      toggle(s, "phishProtection", "Bloquer les sites signalés comme dangereux", "Chaque adresse est comparée aux listes ci-dessous, stockées sur votre ordinateur : aucune adresse visitée n’est envoyée à ces services."),
      toggle(s, "lookalikeAlerts", "Alerter sur les adresses trompeuses", "Lettre cyrillique à la place d’un « a », sous-domaines trompeurs (paypal.com.autre-site.net), marque accolée à « connexion » ou « livraison », faux « gouv »… Contrôlé aussi après chaque redirection."),
      toggle(s, "domainAgeCheck", "Prévenir pour un domaine enregistré depuis peu", "Pour les sites peu connus uniquement, le registre officiel du domaine (RDAP) est interrogé sur la date d’enregistrement. Ce registre voit donc le nom du domaine demandé, depuis votre adresse IP."),
      el("div", { class: "row item setting" }, el("div", {}, el("strong", { text: "Seuil « domaine récent »" }), el("div", { class: "mut", text: "Avertir si le domaine a moins de ce nombre de jours." })), days)),
    card(null, null,
      cardH("Listes de sites dangereux", "alert", el("button", { class: "sm", onclick: async (e) => { e.currentTarget.disabled = true; e.currentTarget.textContent = "Téléchargement…"; await send({ type: "feeds:refresh", force: true }); renderPhish(); } }, icon("refresh", 14), "Tout mettre à jour")),
      feedsBox,
      el("div", { class: "addrow" }, customIn, el("button", { class: "primary", onclick: addFeed }, "Ajouter une liste")), status),
    listEditor(s, "trustedHosts", { title: "Sites de confiance", desc: "Aucune alerte pour ces sites et leurs sous-domaines, même s’ils figurent dans une liste. À réserver aux sites que vous connaissez parfaitement.", placeholder: "monentreprise.fr", norm: normalizeHost }));
}

// ---------- Outils ----------
async function renderTools() {
  view.replaceChildren(head("Outils", "Vérifiez un lien, une commande, un fichier ou un mot de passe avant de leur faire confiance."),
    linkTool(), el("div", { class: "cols even" }, commandTool(), fileTool()), el("div", { class: "cols even" }, passwordTool(), generatorTool()));
}

function verdictRows(v) {
  const rows = [], row = (lvl, title, detail) => rows.push(el("li", { class: "lv-" + lvl }, el("strong", { text: title }), detail && el("div", { class: "mut small", text: detail })));
  if (v.threat) row("critical", "Site signalé comme dangereux", "Présent dans la liste « " + v.threat.name + " ».");
  for (const f of v.findings) row(f.level, f.title, f.detail);
  if (v.age) row(v.age.days < v.youngDays ? "high" : v.age.days < 90 ? "medium" : "info", `Domaine enregistré il y a ${v.age.days < 730 ? v.age.days + " jours" : Math.floor(v.age.days / 365) + " ans"}`, v.age.days < v.youngDays ? "Plus récent que votre seuil d’alerte." : "");
  else if (v.ageState === "unknown") row("info", "Âge du domaine inconnu", "Le registre n’a pas donné de date d’enregistrement.");
  if (v.hosted) row("info", "Hébergeur ouvert à tous", "N’importe qui peut créer une page à cette adresse.");
  if (v.popular) row("info", "Site très connu", "Aucune vérification d’imitation ni d’âge.");
  if (v.local) row("info", "Appareil de votre réseau local", "");
  if (!rows.length) row("info", "Rien de suspect détecté", "Aucune imitation, aucun signalement.");
  return el("ul", { class: "findings" }, ...rows);
}

function linkTool() {
  const input = el("input", { type: "text", placeholder: "Collez un lien : https://bit.ly/… ou paypal.com.securite-login.net", "aria-label": "Adresse à tester", id: "t-link" }), out = el("div", { id: "t-link-out" });
  const parse = () => { let u = input.value.trim(); if (!u) return ""; if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(u)) u = "https://" + u; return URL.canParse(u) ? u : ""; };
  const analyse = async (url, before = []) => {
    const v = await send({ type: "verdict:get", url });
    if (!v || !v.host) { out.replaceChildren(...before, el("p", { class: "err", text: "Adresse non analysable." })); return; }
    out.replaceChildren(...before, el("p", { class: "mut small", text: "Site analysé : " + v.host + (v.domain !== v.host ? " — propriétaire du domaine : " + v.domain : "") }), verdictRows(v),
      el("div", { class: "btns" }, el("button", { class: "sm", onclick: () => chrome.tabs.create({ url: "https://www.virustotal.com/gui/domain/" + encodeURIComponent(v.host) }) }, icon("external", 14), "Voir l’avis de VirusTotal")));
  };
  const run = async () => {
    const url = parse();
    if (!url) { out.replaceChildren(el("p", { class: "err", text: "Adresse invalide." })); return; }
    out.replaceChildren(el("p", { class: "mut", text: "Analyse en cours…" }));
    const real = unwrapLink(url);
    await analyse(real, real !== url ? [el("p", { class: "small" }, "Lien emballé. Destination réelle : ", el("strong", { text: real.slice(0, 160) }))] : []);
  };
  const follow = async (e) => {
    const url = parse(), b = e.currentTarget;
    if (!url) { out.replaceChildren(el("p", { class: "err", text: "Adresse invalide." })); return; }
    b.disabled = true; out.replaceChildren(el("p", { class: "mut", text: "Suivi des redirections…" }));
    const r = await send({ type: "link:expand", url });
    b.disabled = false;
    if (!r || !r.chain) { out.replaceChildren(el("p", { class: "err", text: (r && r.error) || "Impossible de suivre ce lien." })); return; }
    await analyse(r.final, [el("ol", { class: "chain" }, ...r.chain.map((c) => el("li", { text: c.length > 140 ? c.slice(0, 140) + "…" : c }))), r.error ? el("p", { class: "mut small", text: r.error }) : null].filter(Boolean));
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
  return card("Vérifier un lien sans l’ouvrir", "link",
    el("p", { class: "mut", text: "« Suivre » déroule un lien raccourci jusqu’à sa destination : la requête part de l’extension, sans vos cookies, et rien ne s’affiche. Astuce : clic droit sur un lien d’une page, puis « Analyser ce lien »." }),
    el("div", { class: "testrow" }, input, el("button", { class: "primary", onclick: run }, "Analyser"), el("button", { onclick: follow }, "Suivre")), out);
}

function commandTool() {
  const area = el("textarea", { rows: "4", placeholder: "Collez ici une commande trouvée sur un site…", "aria-label": "Commande à analyser", id: "t-cmd", spellcheck: "false" }), out = el("div", { id: "t-cmd-out" });
  const run = () => {
    const t = area.value.trim();
    if (!t) { out.replaceChildren(); return; }
    const r = globalThis.svDetectCommand(t);
    out.replaceChildren(el("ul", { class: "findings" }, ...(r ? r.why.map((w, i) => el("li", { class: "lv-" + (r.level === "critical" ? "critical" : "medium") }, el("strong", { text: w }), !i && el("div", { class: "mut small", text: r.level === "critical" ? "Ne l’exécutez pas." : "Normal sur la page d’installation d’un outil connu, dangereux ailleurs." }))) : [el("li", { class: "lv-info" }, el("strong", { text: "Aucun comportement dangereux reconnu" }), el("div", { class: "mut small", text: "Ce n’est pas une garantie : n’exécutez que ce que vous comprenez." }))])));
  };
  area.addEventListener("input", run);
  return card("Cette commande est-elle dangereuse ?", "terminal", el("p", { class: "mut", text: "PowerShell, cmd, Terminal, bash : reconnaît les méthodes utilisées par les attaquants. L’analyse est locale." }), area, out);
}

function fileTool() {
  const file = el("input", { type: "file", id: "t-file", hidden: true }), out = el("div", { id: "t-file-out" });
  file.addEventListener("change", async () => {
    const f = file.files[0];
    file.value = "";
    if (!f) return;
    out.replaceChildren(el("p", { class: "mut", text: "Analyse en cours…" }));
    try {
      const part = async (a, b) => new Uint8Array(await f.slice(a, b).arrayBuffer());
      const bytes = await part(0, 1 << 20), start = Math.max(0, f.size - TAIL_BYTES), tail = await part(start, f.size);
      const zip = isZip(bytes) ? await listZip({ head: bytes, total: f.size, readTail: async () => ({ bytes: tail, start }), readRange: (a, b) => part(a, b + 1) }) : null;
      const j = judgeFile({ name: f.name, mime: f.type, bytes, tail, zip });
      const hash = f.size <= 200 << 20 ? await sha256(await f.arrayBuffer()) : "";
      const label = { ok: "Rien d’anormal", info: "Rien d’anormal", warn: "À vérifier", critical: "Fichier très probablement piégé" }[j.level];
      out.replaceChildren(el("p", {}, el("strong", { text: f.name }), " ", el("span", { class: "mut small", text: formatBytes(f.size) }), " ", el("span", { class: "badge " + ({ warn: "warn", critical: "bad" }[j.level] || "ok"), text: label })),
        el("ul", { class: "findings" }, el("li", { class: "lv-info" }, el("strong", { text: "Vrai type : " + (j.real ? j.real.label : "inconnu") }), j.contents && el("div", { class: "mut small", text: `${plural(j.contents.files, "fichier")} à l’intérieur.` })),
          ...j.reasons.map((r) => el("li", { class: "lv-" + (j.level === "critical" ? "critical" : j.level === "warn" ? "medium" : "info") }, el("strong", { text: r }))), j.note ? el("li", { class: "lv-info", text: j.note }) : null),
        hash ? el("div", {}, el("p", { class: "mut small hash", text: "SHA-256 : " + hash }), el("div", { class: "btns" }, el("button", { class: "sm", onclick: () => chrome.tabs.create({ url: "https://www.virustotal.com/gui/file/" + hash }) }, icon("external", 14), "Chercher sur VirusTotal"), el("button", { class: "sm", onclick: async () => { await navigator.clipboard.writeText(hash); toast("Empreinte copiée."); } }, "Copier l’empreinte"))) : null);
    } catch (e) { out.replaceChildren(el("p", { class: "err", text: "Lecture impossible : " + (e.message || e) })); }
  });
  return card("Analyser un fichier de votre ordinateur", "file", el("p", { class: "mut", text: "Vrai type, contenu des archives, macros, doubles extensions, empreinte SHA-256. Le fichier ne quitte pas votre ordinateur." }), el("button", { onclick: () => file.click() }, icon("upload", 16), "Choisir un fichier"), file, out);
}

function passwordTool() {
  const input = el("input", { type: "password", placeholder: "Mot de passe à tester", autocomplete: "off", "aria-label": "Mot de passe à tester", id: "t-pw" }), meter = el("div", { class: "meter" }, el("i")), label = el("span", { class: "mut small" }), out = el("div", { id: "t-pw-out" });
  input.addEventListener("input", () => { const r = passwordStrength(input.value); meter.className = "meter " + r.level; meter.firstChild.style.width = (r.level === "none" ? 0 : Math.max(8, Math.min(100, r.bits))) + "%"; label.textContent = r.label; out.replaceChildren(); });
  const run = async (e) => {
    if (!input.value) return;
    const b = e.currentTarget; b.disabled = true; out.replaceChildren(el("p", { class: "mut", text: "Recherche…" }));
    try { const n = await pwnedCount(input.value); out.replaceChildren(el("ul", { class: "findings" }, n ? el("li", { class: "lv-critical" }, el("strong", { text: `Ce mot de passe a fuité ${fmtNum(n)} fois` }), el("div", { class: "mut small", text: "Il figure dans les listes des pirates. Changez-le partout où vous l’utilisez." })) : el("li", { class: "lv-info" }, el("strong", { text: "Introuvable dans les fuites connues" }), el("div", { class: "mut small", text: "Bon signe, à condition qu’il soit long et différent sur chaque site." })))); }
    catch { out.replaceChildren(el("p", { class: "err", text: "Service injoignable. Réessayez plus tard." })); }
    b.disabled = false;
  };
  return card("Ce mot de passe a-t-il fuité ?", "key", el("p", { class: "mut", text: "Comparé à la base « Have I Been Pwned ». Le mot de passe n’est ni envoyé ni enregistré : seuls les 5 premiers caractères de son empreinte (sur 40) sont transmis." }),
    el("div", { class: "testrow" }, input, el("button", { class: "primary", onclick: run }, "Vérifier")), meter, label, out);
}

function generatorTool() {
  const out = el("input", { type: "text", readonly: true, "aria-label": "Mot de passe généré", id: "t-gen", class: "mono" }), len = el("input", { type: "range", min: "12", max: "40", value: "20", "aria-label": "Longueur" }), n = el("span", { class: "mut small" }), sym = el("input", { type: "checkbox" });
  sym.checked = true;
  const draw = () => { out.value = generatePassword(Number(len.value), { symbols: sym.checked }); n.textContent = len.value + " caractères"; };
  len.addEventListener("input", draw); sym.addEventListener("change", draw); draw();
  return card("Générer un mot de passe solide", "refresh", el("p", { class: "mut", text: "Tirage au hasard sur votre ordinateur. Enregistrez-le dans un gestionnaire de mots de passe." }),
    el("div", { class: "testrow" }, out, el("button", { class: "primary", onclick: async () => { await navigator.clipboard.writeText(out.value); toast("Mot de passe copié."); } }, "Copier"), el("button", { onclick: draw, title: "Nouveau", "aria-label": "Nouveau mot de passe" }, icon("refresh", 16))),
    el("div", { class: "row" }, el("div", { style: "flex:1" }, len, n), el("label", { class: "small" }, sym, " symboles")));
}

// ---------- Réglages : sauvegarde, restauration, raccourcis ----------
async function renderSettings() {
  const s = await getSettings();
  const cmds = await (chrome.commands ? chrome.commands.getAll() : Promise.resolve([]));
  const file = el("input", { type: "file", accept: "application/json,.json", hidden: true });
  file.addEventListener("change", async () => {
    const f = file.files[0];
    file.value = "";
    if (!f) return;
    let data;
    try { if (f.size > 5e6) throw 0; data = JSON.parse(await f.text()); } catch { toast("Fichier illisible ou trop volumineux.", true); return; }
    const raw = data && typeof data === "object" && data.settings ? data.settings : data, clean = sanitizeSettings(raw);
    const n = Object.keys(clean).length;
    if (!n) { toast("Aucun réglage valide dans ce fichier.", true); return; }
    if (!(await ask({ title: "Importer ces réglages ?", text: `${plural(n, "réglage valide trouvé", "réglages valides trouvés")}. Ils remplaceront les réglages actuels correspondants. Les listes distantes seront retéléchargées.`, ok: "Importer" }))) return;
    await send({ type: "settings:import", settings: raw });
    toast("Réglages importés.");
    renderSettings();
  });
  const names = { "toggle-protection": "Pause 1 h / réactivation", _execute_action: "Ouvrir Sentinel Vertex" };

  view.replaceChildren(
    head("Réglages", "Sauvegardez votre configuration, changez de poste, ou repartez de zéro."),
    card("Sauvegarde et restauration", "save",
      el("p", { class: "mut", text: "Le fichier contient vos réglages et vos listes (domaines bloqués, exceptions, sites de confiance, adresses de listes). Il ne contient ni statistiques, ni cookies, ni historique." }),
      el("div", { class: "btns" },
        el("button", {
          class: "primary", onclick: async () => {
            const cur = await getSettings();
            const blob = new Blob([JSON.stringify({ app: "sentinel-vertex", version: chrome.runtime.getManifest().version, exported: new Date().toISOString(), settings: cur }, null, 2)], { type: "application/json" });
            // Via l'API de l'extension : ce téléchargement-là n'est pas soumis à la demande de code
            const href = URL.createObjectURL(blob), name = "sentinel-vertex-reglages-" + dayKey() + ".json";
            await send({ type: "download:expect", url: href, name });
            try { await chrome.downloads.download({ url: href, filename: name, saveAs: false, conflictAction: "uniquify" }); toast("Réglages exportés dans votre dossier Téléchargements."); }
            catch (e) { toast("Export impossible : " + (e.message || e), true); }
            setTimeout(() => URL.revokeObjectURL(href), 15000);
          }
        }, icon("save", 16), "Exporter mes réglages"),
        el("button", { onclick: () => file.click() }, icon("upload", 16), "Importer un fichier"), file)),
    card("Raccourcis clavier", "keyboard",
      cmds.length ? el("table", {}, ...cmds.map((c) => el("tr", {}, el("td", { text: names[c.name] || c.description || c.name }), el("td", {}, el("span", { class: "badge", text: c.shortcut || "non défini" }))))) : el("p", { class: "mut", text: "Aucun raccourci." }),
      el("div", { style: "margin-top:12px" }, el("button", { class: "sm", onclick: () => chrome.tabs.create({ url: "chrome://extensions/shortcuts" }) }, icon("external", 14), "Modifier les raccourcis"))),
    card("Pause de la protection", "pause",
      el("p", { class: "mut", text: s.pausedUntil > Date.now() ? "Protection en pause jusqu’à " + fmtTime(s.pausedUntil) + "." : "Désactive temporairement toutes les règles, puis les réactive toute seule. Utile quand un site est cassé par un blocage." }),
      el("div", { class: "btns" }, ...(s.pausedUntil > Date.now() ? [el("button", { class: "primary sm", onclick: async () => { await send({ type: "pause:clear" }); renderSettings(); } }, icon("play", 14), "Reprendre maintenant")] : pauseButtons().map((b) => { b.addEventListener("click", () => setTimeout(renderSettings, 400)); return b; })))),
    card("Réinitialisation", "refresh",
      el("p", { class: "mut", text: "Remet tous les réglages d’origine (listes personnalisées, exceptions et sites de confiance effacés). Les statistiques sont conservées." }),
      el("button", { class: "danger", onclick: async () => { if (await ask({ title: "Réinitialiser tous les réglages ?", text: "Cette action efface vos listes, exceptions et préférences.", ok: "Réinitialiser", danger: true })) { await chrome.storage.local.set({ settings: { ...structuredClone(DEFAULTS), schema: SCHEMA, welcomed: true } }); send({ type: "feeds:refresh", force: true }); send({ type: "lists:refresh" }); toast("Réglages réinitialisés."); renderSettings(); } } }, icon("trash", 16), "Réinitialiser les réglages")),
    card("À propos", "info",
      el("p", {}, el("strong", { text: "Sentinel Vertex " }), "version " + chrome.runtime.getManifest().version),
      el("p", { class: "mut", text: "Tout est traité localement sur votre ordinateur : aucun compte, aucun serveur, aucune statistique envoyée. Connexions sortantes : téléchargement des listes, registre officiel (RDAP) pour l’âge des sites peu connus, lecture partielle d’un fichier à télécharger, dernière version de Chrome (en ouvrant le bilan), et les outils que vous lancez vous-même (mot de passe, suivi d’un lien)." })));
}

// ---------- Navigation ----------
async function show(id) {
  id = String(id || "").replace(/[^a-z]/g, "");
  const t = TABS.find((x) => x[0] === id) || TABS[0];
  current = t[0];
  for (const b of nav.children) { const on = b.dataset.tab === current; b.classList.toggle("on", on); if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current"); }
  history.replaceState(null, "", "#" + t[0]);
  await t[3]();
  hydrateIcons(view);
  window.scrollTo({ top: 0 });
}

for (const [id, label, ic] of TABS) nav.append(el("button", { "data-tab": id, onclick: () => show(id) }, icon(ic, 19), label));
let repaint = 0;
chrome.storage.onChanged.addListener((ch, area) => {
  if (area !== "local") return;
  if (ch.settings) { paintSide(); const o = ch.settings.oldValue || {}, n = ch.settings.newValue || {}; if (current === "overview" && (o.enabled !== n.enabled || o.pausedUntil !== n.pausedUntil)) renderOverview(); }
  if ((ch.stats || ch.rulesStatus) && current === "overview" && !document.querySelector(".modal-bg")) { clearTimeout(repaint); repaint = setTimeout(() => { if (current === "overview") renderOverview(); }, 1500); }
});
paintSide();
show(location.hash.slice(1) || "overview");
