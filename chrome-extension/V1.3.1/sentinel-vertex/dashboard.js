import {
  getSettings, saveSettings, updateSettings, sanitizeSettings, DEFAULTS, normalizeDomain, normalizeHost, el, send, fmtNum, dayKey,
  getAllCookies, removeCookies, loadBlockedSet, isBlocked, domainMatches
} from "./lib.js";
import { icon, hydrateIcons } from "./icons.js";

const view = document.getElementById("view");
const nav = document.getElementById("nav");
const TABS = [
  ["overview", "Vue d’ensemble", "grid", renderOverview],
  ["ads", "Pubs et domaines", "ban", renderAds],
  ["privacy", "Confidentialité", "eyeoff", renderPrivacy],
  ["cookies", "Cookies", "cookie", renderCookies],
  ["data", "Mes données", "data", renderData],
  ["dl", "Téléchargements et HTTP", "download", renderDl],
  ["phish", "Hameçonnage et fichiers", "alert", renderPhish],
  ["settings", "Réglages", "sliders", renderSettings]
];
const KIND = {
  ads: ["Pub ou traqueur bloqué", "ban", ""], http: ["Connexion HTTP bloquée", "lock", ""], dlAllowed: ["Téléchargement autorisé", "download", "ok"],
  dlDenied: ["Téléchargement refusé", "download", "bad"], phish: ["Site de hameçonnage bloqué", "alert", "bad"], lookalike: ["Adresse suspecte signalée", "alert", "warn"],
  young: ["Domaine récent signalé", "clock", "warn"], disguised: ["Fichier déguisé bloqué", "file", "bad"], clean: ["Lien nettoyé", "link", "ok"]
};

const fmtDate = (t) => new Date(t).toLocaleString("fr-FR");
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
    const done = (v) => { bg.remove(); resolve(v); };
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
        onclick: async () => { items = items.filter((i) => i !== v); await saveSettings({ [key]: items }); draw(); }
      })));
    chips.replaceChildren(...shown);
    if (items.length > 300) chips.append(el("span", { class: "mut", text: `… et ${items.length - 300} autres` }));
    if (!items.length) chips.append(el("span", { class: "mut", text: "Aucune entrée." }));
  };
  const add = async () => {
    const parts = input.value.split(/[\s,;]+/).filter(Boolean);
    let bad = 0;
    for (const p of parts) {
      const v = o.norm(p);
      if (!v || (o.max && items.length >= o.max && !items.includes(v))) { bad++; continue; }
      if (!items.includes(v)) items.push(v);
    }
    if (parts.length) await saveSettings({ [key]: items });
    input.value = "";
    msg.textContent = bad ? `${bad} entrée(s) invalide(s) ou en trop ignorée(s).` : "";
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
    el("div", { class: "row" }, el("span", { class: "pill " + (paused ? "warn" : s.enabled ? "" : "off") }, el("span", { class: "dot" }), paused ? "En pause" : s.enabled ? "Protégé" : "Désactivé"), el("span", { class: "mut small", text: "v" + ver })),
    el("div", { class: "mut small", text: paused ? "Reprise à " + new Date(s.pausedUntil).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" }) : "Raccourci : Alt+Maj+S pour mettre en pause." }));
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

async function renderOverview() {
  const s = await getSettings();
  const st = (await send({ type: "stats:get" })) || {};
  const rs = await getRulesStatus();
  const recent = (st.recent || []).slice(0, 12);
  const paused = s.pausedUntil > Date.now();
  const state = paused ? "warn" : s.enabled ? "" : "off";

  const sw = el("input", { type: "checkbox", "aria-label": "Protection active" });
  sw.checked = s.enabled;
  sw.addEventListener("change", async () => { await saveSettings({ enabled: sw.checked }); renderOverview(); });

  view.replaceChildren(
    head("Vue d’ensemble", "L’état de votre protection et ce qui a été arrêté pour vous."),
    el("div", { class: "hero " + state },
      el("div", { class: "hero-ic" }, icon(paused ? "pause" : s.enabled ? "shield" : "eyeoff", 40)),
      el("div", { class: "hero-txt" },
        el("h2", { text: paused ? "Protection en pause" : s.enabled ? "Vous êtes protégé" : "Protection désactivée" }),
        el("p", { class: "mut", style: "margin:0", text: paused ? "Reprise automatique à " + new Date(s.pausedUntil).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" }) + "." : s.enabled ? `${fmtNum(st.adsBlocked)} pubs et traqueurs, ${fmtNum(st.phishBlocked)} sites de hameçonnage et ${fmtNum(st.httpBlocked)} connexions non sécurisées bloqués depuis le ${new Date(st.since || Date.now()).toLocaleDateString("fr-FR")}.` : "Plus aucune règle n’est appliquée tant que l’interrupteur est éteint." })),
      el("div", { class: "hero-act" },
        el("label", { class: "sw", title: "Interrupteur général" }, sw, el("span")),
        paused ? el("button", { class: "primary sm", onclick: async () => { await send({ type: "pause:clear" }); renderOverview(); } }, icon("play", 14), "Reprendre maintenant")
          : s.enabled ? el("div", { class: "btns" }, ...pauseButtons().map((b) => { b.addEventListener("click", () => setTimeout(renderOverview, 400)); return b; })) : null)),
    el("div", { class: "stat-grid" },
      stat("ban", st.adsBlocked, "pubs et traqueurs bloqués"),
      stat("alert", st.phishBlocked, "sites de hameçonnage bloqués", "bad"),
      stat("lock", st.httpBlocked, "connexions HTTP bloquées"),
      stat("download", st.dlDenied, "téléchargements refusés", "warn")),
    el("div", { class: "stat-grid small" },
      stat("link", st.linksCleaned, "liens nettoyés"),
      stat("download", st.dlAllowed, "téléchargements confirmés"),
      stat("cookie", st.cookiesDeleted, "cookies supprimés"),
      stat("eye", st.lookalikeWarned, "adresses piégées signalées", "warn"),
      stat("clock", st.youngWarned, "domaines récents signalés", "warn"),
      stat("file", st.disguisedBlocked, "fichiers déguisés bloqués", "bad")),
    el("div", { class: "cols" },
      card("Activité des 7 derniers jours", "activity", activityChart(st.daily || {})),
      card("État des règles de blocage", "shield",
        !rs ? el("p", { class: "mut", text: "Règles pas encore appliquées." })
          : rs.ok ? el("div", {}, el("p", {}, el("span", { class: "badge ok", text: "Actives" })), el("p", { text: `${fmtNum(rs.rules)} règles installées, ${fmtNum(rs.domains)} domaines publicitaires bloqués${rs.phish ? ", " + fmtNum(rs.phish) + " adresses de hameçonnage" : ""}.` }), el("p", { class: "mut small", text: "Mises à jour le " + fmtDate(rs.at) }))
            : el("p", { class: "err", text: rs.error }),
        el("button", { onclick: async (e) => { e.currentTarget.disabled = true; await send({ type: "rules:apply" }); renderOverview(); } }, icon("refresh", 16), "Reconstruire les règles"))),
    card("Derniers événements", "clock",
      recent.length ? el("div", {}, ...recent.map((r) => {
        const [label, ic, cls] = KIND[r.kind] || [r.kind, "info", ""];
        return el("div", { class: "ev" }, el("div", { class: "evi " + cls }, icon(ic, 16)), el("div", { class: "evt" }, el("div", { text: label }), el("div", { text: r.host || "—" })), el("time", { text: fmtDate(r.t) }));
      })) : el("p", { class: "mut", text: "Rien pour l’instant : naviguez, l’activité apparaîtra ici." })),
    el("div", { class: "btns" }, el("button", {
      class: "danger", onclick: async () => { if (await ask({ title: "Réinitialiser les statistiques ?", text: "Tous les compteurs et le journal des événements seront remis à zéro.", ok: "Réinitialiser", danger: true })) { await send({ type: "stats:reset" }); renderOverview(); } }
    }, icon("trash", 16), "Réinitialiser les statistiques")));
}

// ---------- Pubs et domaines ----------
const PRESETS = [
  ["StevenBlack — liste unifiée", "Pubs, traqueurs et malwares. La plus répandue.", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"],
  ["Peter Lowe — serveurs publicitaires", "Liste compacte et très fiable, peu de faux positifs.", "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext"],
  ["URLhaus (abuse.ch) — malwares", "Domaines diffusant des logiciels malveillants, mise à jour en continu.", "https://urlhaus.abuse.ch/downloads/hostfile/"],
  ["HaGeZi — Light", "Traqueurs et pubs, réglage prudent pour ne rien casser.", "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/light.txt"]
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
      toggle(s, "blockAds", "Bloquer les pubs et traqueurs", "Toute requête vers un domaine de la liste est bloquée, sous-domaines compris."),
      toggle(s, "useBuiltinList", "Utiliser la liste intégrée", "Environ 200 domaines publicitaires, de suivi et de cryptominage parmi les plus courants."),
      el("div", { class: "item" },
        !rs ? null : rs.ok ? el("p", { class: "mut small", text: `${fmtNum(rs.domains)} domaines actuellement bloqués.` }) : el("p", { class: "err", text: rs.error }),
        el("button", { onclick: async (e) => { e.currentTarget.disabled = true; await send({ type: "rules:apply" }); renderAds(); } }, icon("refresh", 16), "Reconstruire les règles"))),
    card("Listes recommandées", "star",
      el("p", { class: "mut", text: "Ajoutez en un clic une liste réputée. Le total est limité à 100 000 domaines, mis à jour tous les 3 jours." }),
      el("div", { class: "presets" }, ...PRESETS.map(([name, d, url]) => el("div", { class: "preset" }, el("strong", { text: name }), el("span", { class: "mut small", text: d }),
        have.has(url) ? el("span", { class: "badge ok", text: "Déjà ajoutée" }) : el("button", { class: "sm primary", onclick: (e) => { e.currentTarget.disabled = true; addUrl(url); } }, icon("plus", 14), "Ajouter"))))),
    card("Listes personnalisées", "globe",
      el("p", { class: "mut", text: "Format hosts ou liste de domaines, une adresse HTTPS par liste." }),
      listsBox,
      el("div", { class: "addrow" }, urlIn, el("button", { class: "primary", onclick: () => addUrl(urlIn.value) }, "Ajouter")), status),
    listEditor(s, "customDomains", { title: "Mes domaines bloqués", desc: "Un ou plusieurs domaines, séparés par un espace ou une virgule.", placeholder: "tracker.exemple.com", norm: normalizeDomain }),
    listEditor(s, "allowDomains", { title: "Domaines toujours autorisés", desc: "Prioritaires sur toutes les listes de blocage (HTTPS uniquement).", placeholder: "exemple.com", norm: normalizeDomain }),
    listEditor(s, "siteExceptions", { title: "Sites sans protection", desc: "Sur ces sites : pas de blocage de pubs, d’anti-empreinte ni de nettoyage de liens (réglable aussi depuis la fenêtre de l’extension).", placeholder: "monsite.com", norm: normalizeDomain }));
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
      toggle(s, "fingerprintProtect", "Brouiller les empreintes canvas, audio et carte graphique", "Les sites combinent des détails techniques de votre machine pour vous reconnaître sans cookie. Cette option ajoute un bruit invisible aux lectures canvas et audio, masque le modèle de carte graphique WebGL et arrondit les cœurs et la mémoire annoncés. S’applique aux pages ouvertes après l’activation."),
      el("p", { class: "mut small", text: "Si un site de dessin, de retouche photo ou de jeu se comporte mal, désactivez la protection pour lui depuis la fenêtre de l’extension : la liste « Sites sans protection » est dans la rubrique Pubs et domaines." })),
    card("Durcissement de Chrome", "shield",
      toggle(s, "hardenPrivacy", "Durcir la confidentialité de Chrome", "Empêche la fuite d’IP locale via WebRTC, désactive le pistage des liens (hyperlink auditing), les Topics, Protected Audience et la mesure publicitaire, et active Do Not Track. Peut perturber certains appels vidéo.")));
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
    toast(n + " cookie(s) supprimé(s)");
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
        el("span", { class: "mut small", text: cookies.length + " cookie(s)" }),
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
    card(null, null, el("div", { class: "row" }, el("div", {}, el("strong", { text: `${fmtNum(all.length)} cookies sur ${fmtNum(groups.size)} domaines` }),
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
        el("p", { text: `${fmtNum(all.length)} cookies provenant de ${fmtNum(doms.size)} domaines, dont ${fmtNum(trackers.length)} de traqueurs connus.` }),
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
  passthrough: "Laissé passer", dropped: "Demande abandonnée", "dup-silent": "Doublon annulé",
  "cooldown-silent": "Relance annulée", breaker: "Disjoncteur",
  scanned: "Contenu du fichier analysé", "scan-ok": "Fichier enregistré vérifié", "scan-bad": "Fichier enregistré déguisé",
  "scan-skip": "Contrôle après enregistrement ignoré"
};

async function renderDl() {
  const s = await getSettings();
  const log = (await send({ type: "dllog:get" })) || [];
  const mode = el("div", { class: "seg", role: "group", "aria-label": "Mode HTTPS" },
    ...[["block", "Bloquer et avertir"], ["upgrade", "Passer en HTTPS"]].map(([v, t]) => el("button", { class: s.httpMode === v ? "on" : "", "aria-pressed": String(s.httpMode === v), onclick: async () => { await saveSettings({ httpMode: v }); renderDl(); } }, t)));
  view.replaceChildren(
    head("Téléchargements et HTTP", "Aucun fichier n’arrive sur votre disque sans votre accord, aucune page n’est lue en clair."),
    card(null, null,
      toggle(s, "guardDownloads", "Confirmer chaque téléchargement par un code",
        "Le téléchargement est retenu : rien n’est enregistré tant que le code à 4 chiffres n’a pas été saisi. Sans code sous 2 minutes, ou après 3 erreurs, il est annulé et supprimé."),
      toggle(s, "blockHttp", "HTTPS obligatoire", "Les pages et ressources en http:// (et les WebSockets ws://) sont traitées selon le mode choisi ci-dessous."),
      el("div", { class: "row item setting" }, el("div", {}, el("strong", { text: "Mode HTTPS" }), el("div", { class: "mut", text: s.httpMode === "upgrade" ? "Les adresses http:// sont ouvertes en https:// automatiquement. Si le site ne propose pas HTTPS, la page ne s’ouvre pas." : "Une page d’avertissement s’affiche, avec un bouton pour essayer la version HTTPS." })), mode)),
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

// ---------- Hameçonnage et fichiers ----------
const FEED_HELP = {
  openphish: "Flux communautaire gratuit d’OpenPhish, mis à jour toutes les 12 heures. Réservé à un usage non commercial.",
  phishtank: "Sans clé, PhishTank limite les téléchargements à quelques-uns par jour. Après inscription sur phishtank.com, remplacez l’adresse par la vôtre : https://data.phishtank.com/data/VOTRE_CLE/online-valid.csv"
};

async function renderPhish() {
  const s = await getSettings();
  const fileAccess = await (chrome.extension && chrome.extension.isAllowedFileSchemeAccess ? chrome.extension.isAllowedFileSchemeAccess() : Promise.resolve(false)).catch(() => false);
  const status = el("p", { class: "mut small" });
  const feedsBox = el("div");

  const days = el("input", { type: "number", min: "1", max: "365", value: String(s.youngDays), style: "width:90px", "aria-label": "Nombre de jours" });
  days.addEventListener("change", () => saveSettings({ youngDays: Math.min(365, Math.max(1, Math.round(Number(days.value)) || 14)) }));

  const drawFeeds = (feeds) => feedsBox.replaceChildren(...feeds.map((f) => {
    const url = el("input", { type: "url", value: f.url, "aria-label": "Adresse du flux de " + f.name });
    const input = el("input", { type: "checkbox", "aria-label": "Activer " + f.name });
    input.checked = f.enabled;
    const patch = (fn) => updateSettings((c) => ({ phishFeeds: c.phishFeeds.map((x) => (x.id === f.id ? fn({ ...x }) : x)) }));
    input.addEventListener("change", async () => {
      await patch((x) => { x.enabled = input.checked; return x; });
      if (input.checked) { status.textContent = "Téléchargement de " + f.name + "…"; await send({ type: "phish:refresh", id: f.id, force: true }); }
      renderPhish();
    });
    url.addEventListener("change", async () => {
      if (!/^https:\/\//i.test(url.value.trim())) { status.textContent = "Seules les adresses HTTPS sont acceptées."; url.value = f.url; return; }
      await patch((x) => { x.url = url.value.trim(); return x; });
      status.textContent = "Adresse enregistrée. Cliquez sur « Mettre à jour ».";
    });
    return el("div", { class: "item" },
      el("div", { class: "row" },
        el("div", {}, el("strong", { text: f.name }),
          el("div", { class: f.error ? "err small" : "mut small", text: f.error ? "Erreur : " + f.error : f.count ? `${fmtNum(f.count)} entrées, mis à jour ${fmtDate(f.updated)}` : f.enabled ? "Pas encore téléchargé." : "Désactivé." })),
        el("div", { class: "btns" },
          el("label", { class: "sw" }, input, el("span")),
          el("button", { class: "sm", onclick: async (e) => { e.currentTarget.disabled = true; e.currentTarget.textContent = "Téléchargement…"; await send({ type: "phish:refresh", id: f.id, force: true }); renderPhish(); } }, "Mettre à jour"),
          f.id.startsWith("custom-") && el("button", { class: "danger sm", onclick: async () => { await updateSettings((c) => ({ phishFeeds: c.phishFeeds.filter((x) => x.id !== f.id) })); renderPhish(); } }, "Retirer"))),
      el("div", { class: "addrow" }, url),
      FEED_HELP[f.id] && el("div", { class: "mut small", text: FEED_HELP[f.id] }));
  }));
  drawFeeds(s.phishFeeds);

  const customIn = el("input", { type: "url", placeholder: "https://exemple.org/liste-hameconnage.txt (une adresse par ligne)", "aria-label": "Adresse d’un flux personnalisé" });
  const addFeed = async () => {
    let u;
    try { u = new URL(customIn.value.trim()); } catch { status.textContent = "Adresse invalide."; return; }
    if (u.protocol !== "https:") { status.textContent = "Seules les adresses HTTPS sont acceptées."; return; }
    const f = { id: "custom-" + Date.now(), name: u.hostname, url: u.href, format: "text", enabled: true, count: 0, updated: 0, error: "" };
    let dup = false;
    await updateSettings((cur) => { dup = cur.phishFeeds.some((x) => x.url === u.href); return dup ? {} : { phishFeeds: [...cur.phishFeeds, f] }; });
    if (dup) { status.textContent = "Ce flux est déjà ajouté."; return; }
    status.textContent = "Téléchargement…";
    await send({ type: "phish:refresh", id: f.id, force: true });
    renderPhish();
  };

  // Outil de test d'une adresse
  const testIn = el("input", { type: "text", placeholder: "https://paypal.com.securite-login.net/connexion", "aria-label": "Adresse à tester" });
  const testOut = el("div");
  const runTest = async () => {
    let url = testIn.value.trim();
    if (!url) return;
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(url)) url = "https://" + url;
    testOut.replaceChildren(el("p", { class: "mut", text: "Analyse en cours…" }));
    const v = await send({ type: "verdict:get", url });
    if (!v || !v.host) { testOut.replaceChildren(el("p", { class: "err", text: "Adresse non analysable." })); return; }
    const rows = [];
    const row = (lvl, title, detail) => rows.push(el("li", { class: "lv-" + lvl }, el("strong", { text: title }), detail && el("div", { class: "mut small", text: detail })));
    if (v.phish) row("critical", "Signalé comme hameçonnage", "Présent dans la liste " + v.phish + ".");
    for (const f of v.findings) row(f.level, f.title, f.detail);
    if (v.age) row(v.age.days < v.youngDays ? "high" : "info", `Domaine enregistré il y a ${v.age.days} jour(s)`, v.age.days < v.youngDays ? "Plus récent que votre seuil d’alerte." : "");
    else if (v.ageState === "unknown" && !v.popular) row("info", "Âge du domaine inconnu", "Le registre n’a pas donné de date d’enregistrement.");
    if (v.popular) row("info", "Site très connu", "Présent dans la liste des sites connus : aucune vérification d’imitation ni d’âge.");
    if (!rows.length) row("info", "Rien de suspect détecté", "Aucune imitation, aucun signalement, domaine ancien ou non vérifiable.");
    testOut.replaceChildren(el("p", { class: "mut small", text: "Domaine analysé : " + (v.domain || v.host) }), el("ul", { class: "findings" }, ...rows));
  };
  testIn.addEventListener("keydown", (e) => { if (e.key === "Enter") runTest(); });

  view.replaceChildren(
    head("Hameçonnage et fichiers", "Repérez les sites piégés et les fichiers qui ne sont pas ce qu’ils prétendent."),
    card(null, null,
      toggle(s, "phishProtection", "Bloquer les sites de hameçonnage connus", "Compare chaque page ouverte aux listes ci-dessous, mises à jour et stockées sur votre ordinateur (aucune adresse visitée n’est envoyée à ces services)."),
      toggle(s, "lookalikeAlerts", "Alerter sur les adresses piégées", "Détecte les homographes (lettre cyrillique à la place d’un « a »), le punycode suspect, les sous-domaines trompeurs (paypal.com.autre-site.net) et les noms de marques imités."),
      toggle(s, "domainAgeCheck", "Prévenir pour un domaine enregistré depuis peu", "Pour les sites peu connus uniquement, le registre officiel du domaine (RDAP) est interrogé sur la date d’enregistrement. Ce registre voit donc le nom du domaine demandé, depuis votre adresse IP. Les sites très connus et les hébergeurs ouverts ne sont jamais interrogés."),
      el("div", { class: "row item setting" }, el("div", {}, el("strong", { text: "Seuil « domaine récent »" }), el("div", { class: "mut", text: "Avertir si le domaine a moins de ce nombre de jours." })), days)),
    card(null, null,
      cardH("Listes de hameçonnage", "alert", el("button", { class: "sm", onclick: async (e) => { e.currentTarget.disabled = true; e.currentTarget.textContent = "Téléchargement…"; await send({ type: "phish:refresh", force: true }); renderPhish(); } }, icon("refresh", 14), "Tout mettre à jour")),
      feedsBox,
      el("div", { class: "addrow" }, customIn, el("button", { class: "primary", onclick: addFeed }, "Ajouter un flux")), status),
    card(null, null,
      toggle(s, "contentSniff", "Vérifier le vrai type des fichiers", "Avant d’autoriser un téléchargement, les 1 024 premiers octets du fichier sont lus (seconde requête vers le site) et comparés à son nom : un « .pdf » qui est en réalité un exécutable est repéré."),
      toggle(s, "autoBlockDisguised", "Bloquer automatiquement les fichiers déguisés", "Un exécutable présenté comme un document ou une image est refusé et supprimé sans demander de code. Désactivé, il faut cocher une case de confirmation en plus du code."),
      el("div", { class: "item" },
        el("strong", { text: "Contrôle après enregistrement : " }),
        el("span", { class: fileAccess ? "badge ok" : "badge bad", text: fileAccess ? "actif" : "inactif" }),
        el("div", { class: "mut small", style: "margin:6px 0", text: "Les téléchargements dont le contenu n’a pas pu être lu avant (liens à usage unique, contenus générés par la page) peuvent être contrôlés une fois enregistrés. Cela demande d’activer « Autoriser l’accès aux URL de fichiers » dans la page de l’extension." }),
        !fileAccess && el("button", { class: "sm", onclick: () => chrome.tabs.create({ url: "chrome://extensions/?id=" + chrome.runtime.id }) }, "Ouvrir les réglages de l’extension"))),
    listEditor(s, "trustedHosts", { title: "Sites de confiance", desc: "Aucune alerte d’adresse, de hameçonnage ou de domaine récent pour ces sites et leurs sous-domaines. À réserver aux sites que vous connaissez parfaitement.", placeholder: "monentreprise.fr", norm: normalizeDomain }),
    card("Tester une adresse", "globe",
      el("p", { class: "mut", text: "Voyez ce que l’extension pense d’une adresse sans l’ouvrir. Astuce : clic droit sur n’importe quel lien d’une page, puis « Analyser ce lien »." }),
      el("div", { class: "testrow" }, testIn, el("button", { class: "primary", onclick: runTest }, "Analyser")), testOut));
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
    const clean = sanitizeSettings(data && data.settings ? data.settings : data);
    const n = Object.keys(clean).length;
    if (!n) { toast("Aucun réglage valide dans ce fichier.", true); return; }
    if (!(await ask({ title: "Importer ces réglages ?", text: `${n} réglage(s) valides trouvés. Ils remplaceront les réglages actuels correspondants. Les listes distantes seront retéléchargées.`, ok: "Importer" }))) return;
    await saveSettings(clean);
    send({ type: "lists:refresh" }); send({ type: "phish:refresh", force: true });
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
            const href = URL.createObjectURL(blob);
            await send({ type: "download:expect", url: href });
            try { await chrome.downloads.download({ url: href, filename: "sentinel-vertex-reglages-" + dayKey() + ".json", saveAs: false, conflictAction: "uniquify" }); toast("Réglages exportés dans votre dossier Téléchargements."); }
            catch (e) { toast("Export impossible : " + (e.message || e), true); }
            setTimeout(() => URL.revokeObjectURL(href), 15000);
          }
        }, icon("save", 16), "Exporter mes réglages"),
        el("button", { onclick: () => file.click() }, icon("upload", 16), "Importer un fichier"), file)),
    card("Raccourcis clavier", "keyboard",
      cmds.length ? el("table", {}, ...cmds.map((c) => el("tr", {}, el("td", { text: names[c.name] || c.description || c.name }), el("td", {}, el("span", { class: "badge", text: c.shortcut || "non défini" }))))) : el("p", { class: "mut", text: "Aucun raccourci." }),
      el("div", { style: "margin-top:12px" }, el("button", { class: "sm", onclick: () => chrome.tabs.create({ url: "chrome://extensions/shortcuts" }) }, icon("external", 14), "Modifier les raccourcis"))),
    card("Pause de la protection", "pause",
      el("p", { class: "mut", text: s.pausedUntil > Date.now() ? "Protection en pause jusqu’à " + new Date(s.pausedUntil).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" }) + "." : "Désactive temporairement toutes les règles, puis les réactive toute seule. Utile quand un site est cassé par un blocage." }),
      el("div", { class: "btns" }, ...(s.pausedUntil > Date.now() ? [el("button", { class: "primary sm", onclick: async () => { await send({ type: "pause:clear" }); renderSettings(); } }, icon("play", 14), "Reprendre maintenant")] : pauseButtons().map((b) => { b.addEventListener("click", () => setTimeout(renderSettings, 400)); return b; })))),
    card("Réinitialisation", "refresh",
      el("p", { class: "mut", text: "Remet tous les réglages d’origine (listes personnalisées, exceptions et sites de confiance effacés). Les statistiques sont conservées." }),
      el("button", { class: "danger", onclick: async () => { if (await ask({ title: "Réinitialiser tous les réglages ?", text: "Cette action efface vos listes, exceptions et préférences.", ok: "Réinitialiser", danger: true })) { await chrome.storage.local.set({ settings: structuredClone(DEFAULTS) }); send({ type: "phish:refresh", force: true }); toast("Réglages réinitialisés."); renderSettings(); } } }, icon("trash", 16), "Réinitialiser les réglages")),
    card("À propos", "info",
      el("p", {}, el("strong", { text: "Sentinel Vertex " }), "version " + chrome.runtime.getManifest().version),
      el("p", { class: "mut", text: "Tout est traité localement sur votre ordinateur. Les seules connexions sortantes sont celles que vous activez : listes de blocage et de hameçonnage, registre RDAP du domaine pour les sites peu connus, et lecture des premiers octets d’un fichier à télécharger." })));
}

// ---------- Navigation ----------
async function show(id) {
  const t = TABS.find((x) => x[0] === id) || TABS[0];
  current = t[0];
  for (const b of nav.children) { const on = b.dataset.tab === current; b.classList.toggle("on", on); if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current"); }
  history.replaceState(null, "", "#" + t[0]);
  await t[3]();
  hydrateIcons(view);
  window.scrollTo({ top: 0 });
}

for (const [id, label, ic] of TABS) nav.append(el("button", { "data-tab": id, onclick: () => show(id) }, icon(ic, 19), label));
chrome.storage.onChanged.addListener((ch, area) => {
  if (area !== "local") return;
  if (ch.settings) { paintSide(); const o = ch.settings.oldValue || {}, n = ch.settings.newValue || {}; if (current === "overview" && (o.enabled !== n.enabled || o.pausedUntil !== n.pausedUntil)) renderOverview(); }
  if (ch.stats && current === "overview") { clearTimeout(window.__t); window.__t = setTimeout(renderOverview, 1500); }
});
paintSide();
show(location.hash.slice(1) || "overview");
