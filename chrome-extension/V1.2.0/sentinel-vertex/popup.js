import { getSettings, saveSettings, el, send, baseDomain, removeCookies } from "./lib.js";

const $ = (id) => document.getElementById(id);

async function main() {
  const s = await getSettings();
  document.body.classList.toggle("off", !s.enabled);
  for (const [id, key] of [["t-enabled", "enabled"], ["t-http", "blockHttp"], ["t-ads", "blockAds"], ["t-dl", "guardDownloads"]]) {
    const i = $(id);
    i.checked = !!s[key];
    i.addEventListener("change", async () => {
      const n = await saveSettings({ [key]: i.checked });
      document.body.classList.toggle("off", !n.enabled);
    });
  }
  $("open").addEventListener("click", () => { chrome.runtime.openOptionsPage(); window.close(); });

  const st = (await send({ type: "stats:get" })) || {};
  $("g-ads").textContent = (st.adsBlocked || 0).toLocaleString("fr-FR");
  $("g-http").textContent = (st.httpBlocked || 0).toLocaleString("fr-FR");

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  let url = null;
  try { url = new URL(tab.url); } catch {}
  if (!url || !/^https?:$/.test(url.protocol)) { $("site").hidden = true; $("nosite").hidden = false; return; }

  const host = url.hostname, base = baseDomain(host);
  $("host").textContent = host;
  const secure = url.protocol === "https:";
  $("proto").textContent = secure ? "Connexion HTTPS" : "Connexion non sécurisée (HTTP)";
  $("proto").className = "badge " + (secure ? "ok" : "bad");

  const info = await send({ type: "tab:info", tabId: tab.id });
  const third = info ? Object.entries(info.third) : [];
  third.sort((a, b) => b[1].blocked - a[1].blocked || b[1].n - a[1].n);
  $("n-third").textContent = third.length;
  $("n-blocked").textContent = info ? info.blocked : 0;
  const ul = $("third");
  ul.replaceChildren(...third.slice(0, 8).map(([d, v]) => el("li", {},
    el("span", { text: d }),
    v.blocked ? el("span", { class: "badge bad", text: "bloqué" }) : el("span", { class: "mut", text: v.n + " req." }))));
  if (!third.length) ul.append(el("li", { class: "mut", text: "Aucun domaine tiers contacté (ou page chargée avant l’activation)." }));

  send({ type: "verdict:get", url: tab.url }).then((v) => {
    const rep = $("rep");
    rep.replaceChildren();
    const line = (cls, text) => rep.append(el("li", {}, el("span", { class: "dot " + cls }), el("span", { text })));
    if (!v || !v.host) { line("info", "Analyse indisponible."); return; }
    if (v.trusted) line("ok", "Site de confiance (autorisé par vous).");
    if (v.phish) line("bad", "Signalé comme hameçonnage par " + v.phish + ".");
    for (const f of v.findings) line(f.level === "critical" || f.level === "high" ? "bad" : f.level === "medium" ? "warn" : "info", f.title);
    if (v.age) {
      const d = v.age.days;
      const txt = d < 60 ? `Domaine enregistré il y a ${d} jour(s)` : d < 730 ? `Domaine enregistré depuis ${Math.round(d / 30)} mois` : `Domaine enregistré depuis ${Math.floor(d / 365)} ans`;
      line(d < v.youngDays ? "bad" : d < 90 ? "warn" : "ok", txt);
    } else if (v.ageState === "unknown" && !v.popular) line("info", "Âge du domaine inconnu.");
    if (v.popular) line("ok", "Site très connu.");
    if (!rep.children.length) line("ok", "Rien de suspect détecté.");
  });

  let cookies = [];
  const countCookies = async () => {
    cookies = await chrome.cookies.getAll({ domain: base });
    $("n-cookies").textContent = cookies.length;
  };
  await countCookies();
  $("del-cookies").addEventListener("click", async () => {
    const n = await removeCookies(cookies);
    await send({ type: "stats:add", key: "cookiesDeleted", n });
    await countCookies();
  });

  const site = $("t-site");
  site.checked = !s.siteExceptions.includes(base);
  site.addEventListener("change", async () => {
    await send({ type: "site:toggle", host: base, disabled: !site.checked });
    chrome.tabs.reload(tab.id);
  });
}

main();
