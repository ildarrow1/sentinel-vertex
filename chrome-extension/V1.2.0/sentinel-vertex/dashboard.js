import {
  getSettings, saveSettings, normalizeDomain, normalizeHost, el, send, formatBytes,
  getAllCookies, removeCookies, loadBlockedSet, isBlocked
} from "./lib.js";

const view = document.getElementById("view");
const nav = document.getElementById("nav");
const TABS = [
  ["overview", "Vue d’ensemble", renderOverview],
  ["ads", "Pubs et domaines", renderAds],
  ["cookies", "Cookies", renderCookies],
  ["data", "Mes données", renderData],
  ["dl", "Téléchargements et HTTP", renderDl],
  ["phish", "Hameçonnage et fichiers", renderPhish]
];
const KIND = { ads: "Pub ou traqueur bloqué", http: "Connexion HTTP bloquée", dlAllowed: "Téléchargement autorisé", dlDenied: "Téléchargement refusé",
  phish: "Site de hameçonnage bloqué", lookalike: "Adresse suspecte signalée", young: "Domaine récent signalé", disguised: "Fichier déguisé bloqué" };

const fmtDate = (t) => new Date(t).toLocaleString("fr-FR");
const stat = (n, label) => el("div", { class: "stat" }, el("b", { text: Number(n).toLocaleString("fr-FR") }), el("span", { text: label }));
const getRulesStatus = async () => (await chrome.storage.local.get("rulesStatus")).rulesStatus;

function toggle(s, key, label, desc) {
  const input = el("input", { type: "checkbox", "aria-label": label });
  input.checked = !!s[key];
  input.addEventListener("change", () => saveSettings({ [key]: input.checked }));
  return el("div", { class: "row item" },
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

// ---------------- Vue d’ensemble ----------------
async function renderOverview() {
  const s = await getSettings();
  const st = (await send({ type: "stats:get" })) || {};
  const rs = await getRulesStatus();
  const recent = (st.recent || []).slice(0, 15);
  view.replaceChildren(
    el("h2", { text: "Vue d’ensemble" }),
    el("div", { class: "card" }, toggle(s, "enabled", "Protection active", "Interrupteur général. Désactivé, plus aucune règle n’est appliquée.")),
    el("div", { class: "grid" },
      stat(st.adsBlocked || 0, "pubs et traqueurs bloqués"),
      stat(st.httpBlocked || 0, "connexions HTTP bloquées"),
      stat(st.dlDenied || 0, "téléchargements refusés"),
      stat(st.dlAllowed || 0, "téléchargements confirmés"),
      stat(st.cookiesDeleted || 0, "cookies supprimés"),
      stat(st.phishBlocked || 0, "sites de hameçonnage bloqués"),
      stat(st.lookalikeWarned || 0, "adresses piégées signalées"),
      stat(st.youngWarned || 0, "domaines récents signalés"),
      stat(st.disguisedBlocked || 0, "fichiers déguisés bloqués")),
    el("div", { class: "card" }, el("h3", { text: "État des règles de blocage" }),
      !rs ? el("p", { class: "mut", text: "Règles pas encore appliquées." })
        : rs.ok ? el("p", { text: `${rs.rules} règles actives, ${rs.domains.toLocaleString("fr-FR")} domaines publicitaires bloqués (mis à jour ${fmtDate(rs.at)}).` })
          : el("p", { class: "err", text: rs.error })),
    el("div", { class: "card" }, el("h3", { text: "Derniers événements" }),
      recent.length
        ? el("table", {}, el("tr", {}, el("th", { text: "Heure" }), el("th", { text: "Événement" }), el("th", { text: "Domaine" })),
          ...recent.map((r) => el("tr", {}, el("td", { text: fmtDate(r.t) }), el("td", { text: KIND[r.kind] || r.kind }), el("td", { text: r.host || "" }))))
        : el("p", { class: "mut", text: "Rien pour l’instant." })),
    el("p", { class: "mut small", text: st.since ? "Statistiques depuis le " + fmtDate(st.since) : "" }),
    el("button", {
      class: "danger", text: "Réinitialiser les statistiques",
      onclick: async () => { if (confirm("Réinitialiser toutes les statistiques ?")) { await send({ type: "stats:reset" }); renderOverview(); } }
    }));
}

// ---------------- Pubs et domaines ----------------
async function renderAds() {
  const s = await getSettings();
  const rs = await getRulesStatus();
  const listsBox = el("div");
  const status = el("p", { class: "mut small" });
  const urlIn = el("input", { type: "url", placeholder: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", "aria-label": "Adresse de la liste" });

  const drawLists = (lists) => {
    listsBox.replaceChildren(...lists.map((l) => el("div", { class: "row item" },
      el("div", {}, el("strong", { text: l.url }),
        el("div", { class: l.error ? "err small" : "mut small", text: l.error ? "Erreur : " + l.error : l.count ? `${l.count.toLocaleString("fr-FR")} domaines, mis à jour ${fmtDate(l.updated)}` : "Pas encore téléchargée." })),
      el("div", { class: "btns" },
        el("button", { text: "Mettre à jour", onclick: async (e) => { e.target.disabled = true; e.target.textContent = "Téléchargement…"; await send({ type: "lists:refresh", url: l.url }); renderAds(); } }),
        el("button", { class: "danger", text: "Retirer", onclick: async () => { const cur = (await getSettings()).remoteLists.filter((x) => x.url !== l.url); await saveSettings({ remoteLists: cur }); renderAds(); } })))));
    if (!lists.length) listsBox.append(el("p", { class: "mut", text: "Aucune liste distante." }));
  };
  drawLists(s.remoteLists);

  const addList = async () => {
    let u;
    try { u = new URL(urlIn.value.trim()); } catch { status.textContent = "Adresse invalide."; return; }
    if (u.protocol !== "https:") { status.textContent = "Seules les adresses HTTPS sont acceptées."; return; }
    const cur = await getSettings();
    if (cur.remoteLists.some((l) => l.url === u.href)) { status.textContent = "Cette liste est déjà ajoutée."; return; }
    await saveSettings({ remoteLists: [...cur.remoteLists, { url: u.href, count: 0, updated: 0, error: "" }] });
    status.textContent = "Téléchargement et application en cours, cela peut prendre quelques secondes…";
    await send({ type: "lists:refresh", url: u.href });
    renderAds();
  };

  view.replaceChildren(
    el("h2", { text: "Pubs et domaines" }),
    el("div", { class: "card" },
      toggle(s, "blockAds", "Bloquer les pubs et traqueurs", "Fonctionne comme un Pi-hole : toute requête vers un domaine de la liste est bloquée, sous-domaines compris."),
      toggle(s, "useBuiltinList", "Utiliser la liste intégrée", "Environ 150 domaines publicitaires et de suivi courants."),
      !rs ? null : rs.ok ? el("p", { class: "mut small", text: `${rs.domains.toLocaleString("fr-FR")} domaines actuellement bloqués.` }) : el("p", { class: "err", text: rs.error }),
      el("button", { text: "Reconstruire les règles", onclick: async (e) => { e.target.disabled = true; await send({ type: "rules:apply" }); renderAds(); } })),
    el("div", { class: "card" },
      el("h3", { text: "Listes distantes" }),
      el("p", { class: "mut", text: "Ajoutez une liste au format hosts ou une liste de domaines (limite : 100 000 domaines au total). Elles sont mises à jour tous les 3 jours." }),
      listsBox,
      el("div", { class: "addrow" }, urlIn, el("button", { class: "primary", text: "Ajouter", onclick: addList })), status),
    listEditor(s, "customDomains", { title: "Mes domaines bloqués", desc: "Un ou plusieurs domaines, séparés par un espace ou une virgule.", placeholder: "tracker.exemple.com", norm: normalizeDomain }),
    listEditor(s, "allowDomains", { title: "Domaines toujours autorisés", desc: "Prioritaires sur toutes les listes de blocage (HTTPS uniquement).", placeholder: "exemple.com", norm: normalizeDomain }),
    listEditor(s, "siteExceptions", { title: "Sites sans blocage de pubs", desc: "Sites où le blocage est désactivé (également réglable depuis la fenêtre de l’extension).", placeholder: "monsite.com", norm: normalizeDomain }));
}

// ---------------- Cookies ----------------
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
  const isKept = (d) => s.keepCookieDomains.includes(d);
  const box = el("div");
  const search = el("input", { type: "search", placeholder: "Filtrer par domaine", "aria-label": "Filtrer par domaine" });

  const purge = async (cookies) => {
    const n = await removeCookies(cookies);
    await send({ type: "stats:add", key: "cookiesDeleted", n });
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
        el("span", { class: "mut", text: cookies.length + " cookie(s)" }),
        isBlocked(blocked, d) && el("span", { class: "badge bad", text: "traqueur connu" }),
        el("span", { class: "sp" }),
        el("button", {
          text: isKept(d) ? "★ Conservé" : "☆ Conserver", title: "Les cookies conservés échappent au nettoyage automatique et au nettoyage en masse",
          onclick: async (e) => {
            e.preventDefault();
            const cur = (await getSettings()).keepCookieDomains;
            await saveSettings({ keepCookieDomains: isKept(d) ? cur.filter((x) => x !== d) : [...cur, d] });
            renderCookies();
          }
        }),
        el("button", { class: "danger", text: "Supprimer", onclick: (e) => { e.preventDefault(); purge(cookies); } })),
      el("table", {}, ...cookies.map(cookieRow)))));
    if (list.length > 200) box.append(el("p", { class: "mut", text: `${list.length - 200} autres domaines : affinez le filtre.` }));
    if (!list.length) box.append(el("p", { class: "mut", text: "Aucun cookie." }));
  };
  search.addEventListener("input", draw);
  draw();

  view.replaceChildren(
    el("h2", { text: "Cookies" }),
    el("div", { class: "card" },
      toggle(s, "blockThirdPartyCookies", "Bloquer les cookies tiers", "Utilise le réglage de confidentialité de Chrome. Peut gêner certaines connexions via un compte externe."),
      toggle(s, "autoCleanCookies", "Nettoyer les cookies au démarrage de Chrome", "Supprime tous les cookies sauf ceux des domaines conservés (★). Vous serez déconnecté des autres sites.")),
    el("div", { class: "card" },
      el("div", { class: "row" }, el("div", {}, el("strong", { text: `${all.length.toLocaleString("fr-FR")} cookies sur ${groups.size.toLocaleString("fr-FR")} domaines` }),
        el("div", { class: "mut", text: "Cliquez sur un domaine pour voir le détail." })),
        el("div", { class: "btns" },
          el("button", { text: "Supprimer les cookies de traqueurs connus", onclick: () => purge(all.filter((c) => isBlocked(blocked, c.domain.replace(/^\./, "")))) }),
          el("button", { class: "danger", text: "Tout supprimer sauf conservés", onclick: () => { if (confirm("Supprimer tous les cookies, sauf ceux des domaines conservés ?")) purge(all.filter((c) => !isKept(c.domain.replace(/^\./, "")))); } })))),
    search, el("div", { style: "height:10px" }), box);
}

// ---------------- Mes données ----------------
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
    el("h2", { text: "Mes données" }),
    el("div", { class: "card" },
      el("h3", { text: "Ce que n’importe quel site peut lire sur vous" }),
      el("p", { class: "mut", text: "Sans aucune autorisation, ces informations servent à vous reconnaître d’un site à l’autre (empreinte numérique). Votre adresse IP est en plus visible de chaque serveur contacté." }),
      el("table", { class: "kv" }, ...fp.map(([k, v]) => el("tr", {}, el("td", { text: k }), el("td", { text: String(v) }))))),
    el("div", { class: "card" },
      el("h3", { text: "Ce qui est stocké sur votre ordinateur" }),
      el("p", { text: `${all.length.toLocaleString("fr-FR")} cookies provenant de ${doms.size.toLocaleString("fr-FR")} domaines, dont ${trackers.length.toLocaleString("fr-FR")} de traqueurs connus.` }),
      el("p", { class: "mut", text: "Le détail et la suppression sont dans la rubrique Cookies." })),
    el("div", { class: "card" },
      el("h3", { text: "Domaines de suivi les plus sollicités" }),
      top.length
        ? el("table", {}, el("tr", {}, el("th", { text: "Domaine" }), el("th", { text: "Requêtes bloquées" })),
          ...top.map(([d, n]) => el("tr", {}, el("td", { text: d }), el("td", { text: String(n) }))))
        : el("p", { class: "mut", text: "Aucune requête bloquée pour l’instant." })),
    el("div", { class: "card" },
      toggle(s, "hardenPrivacy", "Durcir la confidentialité de Chrome",
        "Empêche la fuite d’IP locale via WebRTC, désactive le pistage des liens (hyperlink auditing), les Topics, Protected Audience et la mesure publicitaire, et active Do Not Track. Peut perturber certains appels vidéo.")));
}

// ---------------- Téléchargements et HTTP ----------------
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
  view.replaceChildren(
    el("h2", { text: "Téléchargements et HTTP" }),
    el("div", { class: "card" },
      toggle(s, "guardDownloads", "Confirmer chaque téléchargement par un code",
        "Le téléchargement est retenu : rien n’est enregistré tant que le code à 4 chiffres n’a pas été saisi. Sans code sous 2 minutes, ou après 3 erreurs, il est annulé et supprimé."),
      toggle(s, "blockHttp", "Interdire les sites en HTTP",
        "Toute page ou ressource en http:// est bloquée. Seul HTTPS est autorisé.")),
    listEditor(s, "httpAllow", {
      title: "Exceptions HTTP", max: 50,
      desc: "Adresses locales de confiance autorisées en HTTP (tous ports). Ajoutez-en le moins possible.",
      placeholder: "192.168.1.1", norm: normalizeHost
    }),
    el("div", { class: "card" },
      el("div", { class: "row" }, el("h3", { text: "Journal des téléchargements" }), el("button", { text: "Actualiser", onclick: renderDl })),
      el("p", { class: "mut", text: "Les 40 derniers événements de cette session de navigation. Utile pour comprendre une demande inattendue." }),
      log.length
        ? el("table", {}, el("tr", {}, el("th", { text: "Heure" }), el("th", { text: "Événement" }), el("th", { text: "N°" }), el("th", { text: "Domaine" }), el("th", { text: "Détail" })),
          ...log.map((r) => el("tr", {}, el("td", { text: new Date(r.t).toLocaleTimeString("fr-FR") }), el("td", { text: LOG_LABEL[r.kind] || r.kind }),
            el("td", { text: String(r.id) }), el("td", { text: r.host || "" }), el("td", { class: "mut", text: r.note || "" }))))
        : el("p", { class: "mut", text: "Aucun événement pour l’instant." })));
}

// ---------------- Hameçonnage et fichiers ----------------
const FEED_HELP = {
  openphish: "Flux communautaire gratuit d’OpenPhish, mis à jour toutes les 12 heures. Réservé à un usage non commercial.",
  phishtank: "Sans clé, PhishTank limite les téléchargements à quelques-uns par jour. Après inscription sur phishtank.com, remplacez l’adresse par la vôtre : https://data.phishtank.com/data/VOTRE_CLE/online-valid.csv"
};

async function renderPhish() {
  const s = await getSettings();
  const fileAccess = await (chrome.extension && chrome.extension.isAllowedFileSchemeAccess ? chrome.extension.isAllowedFileSchemeAccess() : Promise.resolve(false)).catch(() => false);
  const status = el("p", { class: "mut small" });
  const feedsBox = el("div");

  const days = el("input", { type: "number", min: "1", max: "365", value: String(s.youngDays), style: "width:80px", "aria-label": "Nombre de jours" });
  days.addEventListener("change", () => saveSettings({ youngDays: Math.min(365, Math.max(1, Math.round(Number(days.value)) || 14)) }));

  const drawFeeds = (feeds) => feedsBox.replaceChildren(...feeds.map((f) => {
    const url = el("input", { type: "url", value: f.url, "aria-label": "Adresse du flux de " + f.name });
    const input = el("input", { type: "checkbox", "aria-label": "Activer " + f.name });
    input.checked = f.enabled;
    const patch = async (fn) => { const cur = (await getSettings()).phishFeeds.map((x) => (x.id === f.id ? fn({ ...x }) : x)); await saveSettings({ phishFeeds: cur }); };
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
          el("div", { class: f.error ? "err small" : "mut small", text: f.error ? "Erreur : " + f.error : f.count ? `${f.count.toLocaleString("fr-FR")} entrées, mis à jour ${fmtDate(f.updated)}` : f.enabled ? "Pas encore téléchargé." : "Désactivé." })),
        el("div", { class: "btns" },
          el("label", { class: "sw" }, input, el("span")),
          el("button", { text: "Mettre à jour", onclick: async (e) => { e.target.disabled = true; e.target.textContent = "Téléchargement…"; await send({ type: "phish:refresh", id: f.id, force: true }); renderPhish(); } }),
          f.id.startsWith("custom-") && el("button", { class: "danger", text: "Retirer", onclick: async () => { await saveSettings({ phishFeeds: (await getSettings()).phishFeeds.filter((x) => x.id !== f.id) }); renderPhish(); } }))),
      el("div", { class: "addrow" }, url),
      FEED_HELP[f.id] && el("div", { class: "mut small", text: FEED_HELP[f.id] }));
  }));
  drawFeeds(s.phishFeeds);

  const customIn = el("input", { type: "url", placeholder: "https://exemple.org/liste-hameconnage.txt (une adresse par ligne)", "aria-label": "Adresse d’un flux personnalisé" });
  const addFeed = async () => {
    let u;
    try { u = new URL(customIn.value.trim()); } catch { status.textContent = "Adresse invalide."; return; }
    if (u.protocol !== "https:") { status.textContent = "Seules les adresses HTTPS sont acceptées."; return; }
    const cur = await getSettings();
    if (cur.phishFeeds.some((f) => f.url === u.href)) { status.textContent = "Ce flux est déjà ajouté."; return; }
    const f = { id: "custom-" + Date.now(), name: u.hostname, url: u.href, format: "text", enabled: true, count: 0, updated: 0, error: "" };
    await saveSettings({ phishFeeds: [...cur.phishFeeds, f] });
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
    el("h2", { text: "Hameçonnage et fichiers" }),
    el("div", { class: "card" },
      toggle(s, "phishProtection", "Bloquer les sites de hameçonnage connus", "Compare chaque page ouverte aux listes ci-dessous, mises à jour et stockées sur votre ordinateur (aucune adresse visitée n’est envoyée à ces services)."),
      toggle(s, "lookalikeAlerts", "Alerter sur les adresses piégées", "Détecte les homographes (lettre cyrillique à la place d’un « a »), le punycode suspect, les sous-domaines trompeurs (paypal.com.autre-site.net) et les noms de marques imités."),
      toggle(s, "domainAgeCheck", "Prévenir pour un domaine enregistré depuis peu", "Pour les sites peu connus uniquement, le registre officiel du domaine (RDAP) est interrogé sur la date d’enregistrement. Ce registre voit donc le nom du domaine demandé, depuis votre adresse IP. Les sites très connus et les hébergeurs ouverts ne sont jamais interrogés."),
      el("div", { class: "row item" }, el("div", {}, el("strong", { text: "Seuil « domaine récent »" }), el("div", { class: "mut", text: "Avertir si le domaine a moins de ce nombre de jours." })), days)),
    el("div", { class: "card" },
      el("div", { class: "row" }, el("h3", { text: "Listes de hameçonnage" }),
        el("button", { text: "Tout mettre à jour", onclick: async (e) => { e.target.disabled = true; e.target.textContent = "Téléchargement…"; await send({ type: "phish:refresh", force: true }); renderPhish(); } })),
      feedsBox,
      el("div", { class: "addrow" }, customIn, el("button", { class: "primary", text: "Ajouter un flux", onclick: addFeed })), status),
    el("div", { class: "card" },
      toggle(s, "contentSniff", "Vérifier le vrai type des fichiers", "Avant d’autoriser un téléchargement, les 1 024 premiers octets du fichier sont lus (seconde requête vers le site) et comparés à son nom : un « .pdf » qui est en réalité un exécutable est repéré."),
      toggle(s, "autoBlockDisguised", "Bloquer automatiquement les fichiers déguisés", "Un exécutable présenté comme un document ou une image est refusé et supprimé sans demander de code. Désactivé, il faut cocher une case de confirmation en plus du code."),
      el("div", { class: "item" },
        el("strong", { text: "Contrôle après enregistrement : " }),
        el("span", { class: fileAccess ? "" : "err", text: fileAccess ? "actif" : "inactif" }),
        el("div", { class: "mut small", text: "Les téléchargements dont le contenu n’a pas pu être lu avant (liens à usage unique, contenus générés par la page) peuvent être contrôlés une fois enregistrés. Cela demande d’activer « Autoriser l’accès aux URL de fichiers » dans la page de l’extension." }),
        !fileAccess && el("button", { text: "Ouvrir les réglages de l’extension", onclick: () => chrome.tabs.create({ url: "chrome://extensions/?id=" + chrome.runtime.id }) }))),
    listEditor(s, "trustedHosts", { title: "Sites de confiance", desc: "Aucune alerte d’adresse, de hameçonnage ou de domaine récent pour ces sites et leurs sous-domaines. À réserver aux sites que vous connaissez parfaitement.", placeholder: "monentreprise.fr", norm: normalizeDomain }),
    el("div", { class: "card" },
      el("h3", { text: "Tester une adresse" }),
      el("p", { class: "mut", text: "Voyez ce que l’extension pense d’une adresse sans l’ouvrir." }),
      el("div", { class: "testrow" }, testIn, el("button", { class: "primary", text: "Analyser", onclick: runTest })), testOut));
}

// ---------------- Navigation ----------------
async function show(id) {
  for (const b of nav.children) b.classList.toggle("on", b.dataset.tab === id);
  const t = TABS.find((x) => x[0] === id) || TABS[0];
  history.replaceState(null, "", "#" + t[0]);
  await t[2]();
}

for (const [id, label] of TABS) nav.append(el("button", { "data-tab": id, text: label, onclick: () => show(id) }));
show(location.hash.slice(1) || "overview");
