import { getSettings, saveSettings, el, send, baseDomain, removeCookies, fmtNum } from "./lib.js";
import { siteScore } from "./score.js";
import { hydrateIcons } from "./icons.js";

const $ = (id) => document.getElementById(id);
hydrateIcons();

const TOGGLES = [["t-enabled", "enabled"], ["t-http", "blockHttp"], ["t-ads", "blockAds"], ["t-dl", "guardDownloads"], ["t-fp", "fingerprintProtect"], ["t-strip", "stripTracking"], ["t-3p", "blockThirdPartyCookies"]];

function paintSettings(s) {
  document.body.classList.toggle("off", !s.enabled);
  for (const [id, key] of TOGGLES) $(id).checked = !!s[key];
  const paused = s.pausedUntil && s.pausedUntil > Date.now();
  $("paused").hidden = !paused;
  $("pause-sec").hidden = !!paused;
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

async function main() {
  const s = await getSettings();
  paintSettings(s);
  for (const [id, key] of TOGGLES) $(id).addEventListener("change", () => saveSettings({ [key]: $(id).checked }));
  const openDash = () => { chrome.runtime.openOptionsPage(); window.close(); };
  $("open").addEventListener("click", openDash);
  $("open2").addEventListener("click", openDash);
  $("resume").addEventListener("click", () => send({ type: "pause:clear" }));
  for (const b of document.querySelectorAll("[data-min]")) b.addEventListener("click", async () => { await send({ type: "pause:set", minutes: Number(b.dataset.min) }); window.close(); });
  chrome.storage.onChanged.addListener((ch, area) => { if (area === "local" && ch.settings) paintSettings(Object.assign({}, s, ch.settings.newValue)); });

  const st = (await send({ type: "stats:get" })) || {};
  $("g-ads").textContent = fmtNum(st.adsBlocked);
  $("g-http").textContent = fmtNum(st.httpBlocked);
  $("g-clean").textContent = fmtNum(st.linksCleaned);

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  let url = null;
  try { url = new URL(tab.url); } catch {}
  if (!url || !/^https?:$/.test(url.protocol)) { $("site").hidden = true; $("nosite").hidden = false; return; }

  const host = url.hostname, base = baseDomain(host);
  $("host").textContent = host;
  const secure = url.protocol === "https:";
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
  if (third.length > 6) ul.append(el("li", { class: "mut" }, el("span", { text: `… et ${third.length - 6} autre(s)` })));
  if (!third.length) ul.append(el("li", { class: "mut" }, el("span", { text: "Aucun domaine tiers (ou page chargée avant l’activation)." })));
  const thirdUnblocked = third.filter(([, v]) => !v.blocked).length;

  let cookies = [];
  const countCookies = async () => {
    try { cookies = await chrome.cookies.getAll({ domain: base }); } catch { cookies = []; }
    $("n-cookies").textContent = cookies.length;
  };
  await countCookies();

  const input = { secure, thirdCount: third.length, thirdUnblocked, cookies: cookies.length, youngDays: 14, verdict: {} };
  paintScore(siteScore(input));

  send({ type: "verdict:get", url: tab.url }).then((v) => {
    const rep = $("rep");
    rep.replaceChildren();
    const line = (cls, text) => rep.append(el("li", {}, el("span", { class: "dot " + cls }), el("span", { text })));
    if (!v || !v.host) { line("", "Analyse indisponible."); return; }
    input.verdict = v; input.youngDays = v.youngDays || 14; input.cookies = cookies.length;
    const r = siteScore(input);
    paintScore(r);
    if (v.trusted) line("ok", "Site de confiance (autorisé par vous).");
    if (v.phish) line("bad", "Signalé comme hameçonnage par " + v.phish + ".");
    for (const f of v.findings) line(f.level === "critical" || f.level === "high" ? "bad" : f.level === "medium" ? "warn" : "", f.title);
    if (v.age) {
      const d = v.age.days;
      line(d < v.youngDays ? "bad" : d < 90 ? "warn" : "ok", d < 60 ? `Domaine enregistré il y a ${d} jour(s)` : d < 730 ? `Domaine enregistré depuis ${Math.round(d / 30)} mois` : `Domaine enregistré depuis ${Math.floor(d / 365)} ans`);
    } else if (v.ageState === "unknown" && !v.popular) line("", "Âge du domaine inconnu.");
    if (v.popular) { line("ok", "Site très connu."); $("tag2").textContent = "Site connu"; $("tag2").className = "badge ok"; $("tag2").hidden = false; }
    if (!secure) line("bad", "Page non chiffrée : évitez d’y saisir un mot de passe.");
    if (!rep.children.length) line("ok", "Rien de suspect détecté.");
  });

  $("del-cookies").addEventListener("click", async () => {
    const n = await removeCookies(cookies);
    await send({ type: "stats:add", key: "cookiesDeleted", n });
    await countCookies();
    $("del-cookies").lastChild.textContent = n ? ` ${n} supprimé(s)` : " Aucun";
    setTimeout(() => { $("del-cookies").lastChild.textContent = "Cookies"; }, 1800);
  });

  const site = $("t-site");
  site.checked = !s.siteExceptions.includes(base);
  site.addEventListener("change", async () => {
    await send({ type: "site:toggle", host: base, disabled: !site.checked });
    chrome.tabs.reload(tab.id);
  });
}

main();
