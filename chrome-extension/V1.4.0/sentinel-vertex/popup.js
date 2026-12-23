import { getSettings, saveSettings, el, send, baseDomain, removeCookies, fmtNum, plural } from "./lib.js";
import { siteScore } from "./score.js";
import { hydrateIcons } from "./icons.js";

const $ = (id) => document.getElementById(id);
hydrateIcons();

const TRAPS = ["pageGuard", "clipGuard", "linkGuard", "scamGuard", "exfilShield", "appGuard"];
const TOGGLES = [["t-enabled", ["enabled"]], ["t-guard", TRAPS], ["t-dl", ["guardDownloads"]], ["t-http", ["blockHttp"]], ["t-ads", ["blockAds"]], ["t-lan", ["lanShield"]], ["t-strip", ["stripTracking"]], ["t-3p", ["blockThirdPartyCookies"]], ["t-fp", ["fingerprintProtect"]]];

function paintSettings(s) {
  document.body.classList.toggle("off", !s.enabled);
  for (const [id, keys] of TOGGLES) $(id).checked = keys.every((k) => s[k]);
  const paused = s.pausedUntil && s.pausedUntil > Date.now();
  $("paused").hidden = !paused;
  $("pause-sec").hidden = !!paused || !s.enabled;
  if (paused) $("paused-t").textContent = "Protection en pause jusqu’à " + new Date(s.pausedUntil).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });
}

function paintScore(r) {
  $("score").textContent = r.score;
  const cls = r.grade === "bad" ? "bad" : r.grade === "warn" ? "warn" : "";
  $("ring").className = "ring " + cls;
  $("card").className = "site-card " + cls;
  $("grade").textContent = r.label;
  $("arc").style.strokeDashoffset = String(226.2 * (1 - r.score / 100));
}
const ageText = (d) => (d < 60 ? `Site créé il y a ${d} jour${d > 1 ? "s" : ""}` : d < 730 ? `Site créé il y a ${Math.round(d / 30)} mois` : `Site créé il y a ${Math.floor(d / 365)} ans`);

async function main() {
  const s = await getSettings();
  paintSettings(s);
  for (const [id, keys] of TOGGLES) $(id).addEventListener("change", () => saveSettings(Object.fromEntries(keys.map((k) => [k, $(id).checked]))));
  const openDash = () => { chrome.runtime.openOptionsPage(); window.close(); };
  $("open").addEventListener("click", openDash);
  $("open2").addEventListener("click", openDash);
  $("resume").addEventListener("click", () => send({ type: "pause:clear" }));
  for (const b of document.querySelectorAll("[data-min]")) b.addEventListener("click", async () => { await send({ type: "pause:set", minutes: Number(b.dataset.min) }); window.close(); });
  chrome.storage.onChanged.addListener((ch, area) => { if (area === "local" && ch.settings) paintSettings(Object.assign({}, s, ch.settings.newValue)); });

  const st = (await send({ type: "stats:get" })) || {};
  $("g-ads").textContent = fmtNum(st.adsBlocked);
  $("g-sec").textContent = fmtNum(["phishBlocked", "disguisedBlocked", "clickfixBlocked", "pagesWarned", "scamWarned", "linksWarned", "exfilBlocked", "lookalikeWarned", "appsBlocked", "swapsBlocked"].reduce((a, k) => a + (st[k] || 0), 0));

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  let url = null;
  try { url = new URL(tab.url); } catch {}
  if (!url || !/^https?:$/.test(url.protocol)) { $("site").hidden = true; $("nosite").hidden = false; return; }

  const host = url.hostname, base = baseDomain(host), secure = url.protocol === "https:";
  $("host").textContent = host;
  $("proto").textContent = secure ? "HTTPS" : "HTTP non sécurisé";
  $("proto").className = "badge " + (secure ? "ok" : "bad");
  $("site-base").textContent = base;

  const info = await send({ type: "tab:info", tabId: tab.id });
  const third = info ? Object.entries(info.third) : [];
  third.sort((a, b) => b[1].blocked - a[1].blocked || b[1].n - a[1].n);
  $("n-third").textContent = third.length;
  $("n-blocked").textContent = info ? info.blocked : 0;
  const ul = $("third");
  ul.replaceChildren(...third.slice(0, 6).map(([d, v]) => el("li", {},
    el("span", { text: d }),
    v.blocked ? el("span", { class: "badge bad", text: "bloqué" }) : el("span", { class: "mut small", text: v.n + " req." }))));
  if (third.length > 6) ul.append(el("li", { class: "mut" }, el("span", { text: `… et ${plural(third.length - 6, "autre")}` })));
  if (!third.length) ul.append(el("li", { class: "mut" }, el("span", { text: "Aucun domaine tiers (ou page chargée avant l’activation)." })));
  const thirdUnblocked = third.filter(([, v]) => !v.blocked).length;

  let cookies = [];
  const countCookies = async () => {
    const domain = base.replace(/^\[|\]$/g, "");
    try { cookies = await chrome.cookies.getAll({ domain, partitionKey: {} }); } catch { try { cookies = await chrome.cookies.getAll({ domain }); } catch { cookies = []; } } // cookies partitionnés compris
    $("n-cookies").textContent = cookies.length;
  };
  await countCookies();

  const input = { secure, thirdCount: third.length, thirdUnblocked, cookies: cookies.length, youngDays: s.youngDays, verdict: {} };
  paintScore(siteScore(input));

  send({ type: "verdict:get", url: tab.url, tabId: tab.id }).then((v) => {
    const rep = $("rep");
    rep.replaceChildren();
    const line = (cls, text) => rep.append(el("li", {}, el("span", { class: "dot " + cls }), el("span", { text })));
    if (!v || !v.host) { line("", "Analyse indisponible."); return; }
    input.verdict = v; input.youngDays = v.youngDays || 14; input.cookies = cookies.length; input.secure = secure || v.local;
    paintScore(siteScore(input));
    if (v.threat) line("bad", "Signalé comme dangereux (" + v.threat.name + ").");
    if (v.page) line(v.page.level === "critical" ? "bad" : "warn", v.page.brand ? `Se présente comme « ${v.page.brand} » sans en avoir l’adresse.` : "Page de connexion douteuse.");
    for (const f of v.findings) line(f.level === "critical" || f.level === "high" ? "bad" : f.level === "medium" ? "warn" : "", f.title);
    if (v.trusted) line("ok", "Site de confiance (autorisé par vous).");
    if (v.popular) line("ok", "Site très connu."); else if (v.common) line("ok", "Site fréquenté en France.");
    if (v.local) line("ok", "Appareil de votre réseau local.");
    if (v.hosted) line("", "Page créée chez un hébergeur ouvert à tous.");
    if (v.age) line(v.age.days < v.youngDays ? "bad" : v.age.days < 90 ? "warn" : "ok", ageText(v.age.days)); else if (v.ageState === "unknown") line("", "Âge du site inconnu.");
    if (!secure && !v.local) line("bad", "Page non chiffrée : évitez d’y saisir un mot de passe.");
    if (!rep.children.length) line("ok", "Rien de suspect détecté.");
    if (v.popular || v.common) { $("tag2").textContent = v.popular ? "Très connu" : "Fréquenté"; $("tag2").className = "badge ok"; $("tag2").hidden = false; }
    if (v.headers) {
      $("hdrs").hidden = false; $("hdr-g").textContent = v.headers.grade; $("hdr-g").className = "gr g" + v.headers.grade;
      $("hdr-l").replaceChildren(...v.headers.items.map((i) => el("li", { title: i.text }, el("span", { class: "dot " + i.state }), el("span", {}, el("b", { text: i.name + " : " }), i.text))));
    }
  });

  $("del-cookies").addEventListener("click", async () => {
    const n = await removeCookies(cookies);
    await send({ type: "stats:add", key: "cookiesDeleted", n });
    await countCookies();
    $("del-cookies").lastChild.textContent = n ? " " + plural(n, "supprimé") : " Aucun";
    setTimeout(() => { $("del-cookies").lastChild.textContent = "Cookies"; }, 1800);
  });

  const site = $("t-site");
  site.checked = !s.siteExceptions.includes(base);
  site.addEventListener("change", async () => {
    const r = await send({ type: "site:toggle", host: base, disabled: !site.checked });
    if (!r || !r.ok) { site.checked = !site.checked; return; }
    chrome.tabs.reload(tab.id);
  });
}

main();
