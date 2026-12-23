// Page d'avertissement. Les détails viennent du service worker, qui a vu le blocage ; ceux de l'adresse ne servent qu'à l'affichage.
(() => {
  "use strict";
  if (window.top !== window) { document.body.replaceChildren(); return; } // jamais affichée dans une autre page
  const $ = (id) => document.getElementById(id);
  const nb = (s) => String(s).replace(/« /g, "«\u00a0").replace(/ »/g, "\u00a0»").replace(/ ([:;?!])(?=\s|$)/g, "\u00a0$1"); // espaces insécables
  const ask = (m) => chrome.runtime.sendMessage(m).catch(() => null);
  const params = new URLSearchParams(location.search), reason = params.get("reason") || "";
  const isWeb = (u) => { try { return /^https?:$/.test(new URL(u).protocol); } catch { return false; } };

  const T = {
    http: { title: "Connexion non sécurisée bloquée", why: "Ce site utilise HTTP : ce que vous lisez et saisissez peut être lu ou modifié en chemin, par exemple sur un Wi-Fi public.", tone: "warn" },
    nohttps: { title: "Ce site ne propose pas de connexion sécurisée", why: "Sentinel Vertex a essayé la version chiffrée (HTTPS), sans succès. Les échanges avec ce site pourraient être lus ou modifiés en chemin.", tone: "warn" },
    ads: { title: "Domaine bloqué (publicité ou traqueur)", why: "Ce domaine figure dans vos listes de blocage. Aucune donnée ne lui a été envoyée.", tone: "warn" },
    threat: { title: "Site dangereux signalé", why: "Cette adresse figure dans une liste de sites frauduleux ou malveillants.", tone: "bad", leave: true },
    lookalike: { title: "Adresse trompeuse", why: "L’adresse imite un site connu, ou cherche à cacher à qui elle appartient vraiment. C’est la technique d’hameçonnage la plus courante.", tone: "bad", leave: true },
    young: { title: "Site créé très récemment", why: "Ce n’est pas forcément une fraude, mais la plupart des sites d’escroquerie ont moins de quelques semaines. Vérifiez avant de payer ou de vous connecter.", tone: "warn" },
    fakelogin: { title: "Fausse page de connexion", why: "Ce que cette page prétend être ne correspond pas à son adresse. Tout ce que vous y saisiriez pourrait être volé.", tone: "bad", leave: true },
    clickfix: { title: "Piège bloqué : ce site voulait vous faire exécuter une commande", why: "Il a tenté de copier une commande malveillante, puis de vous la faire coller dans Windows ou un terminal. Aucun site honnête ne demande cela pour « vérifier que vous êtes humain ».", tone: "bad", leave: true },
    scam: { title: "Arnaque au faux support technique", why: "Votre ordinateur n’est ni bloqué ni infecté par cette page. C’est une simple page web faite pour vous faire paniquer.", tone: "bad", leave: true },
    exfil: { title: "Vol de données bloqué", why: "Cette page a tenté d’envoyer discrètement des informations à un compte de messagerie anonyme.", tone: "bad", leave: true }
  };
  const ADVICE = {
    clickfix: ["Si vous avez déjà collé la commande", ["Coupez Internet (Wi-Fi ou câble).", "Lancez une analyse complète avec votre antivirus.", "Changez vos mots de passe importants depuis un autre appareil."]],
    fakelogin: ["Si vous avez déjà saisi un mot de passe ici", ["Changez-le tout de suite sur le vrai site, et partout où vous l’avez réutilisé.", "Activez la double authentification.", "Si vous avez donné une carte bancaire, appelez votre banque pour faire opposition."]],
    exfil: ["Si vous avez déjà saisi un mot de passe ici", ["Changez-le tout de suite sur le vrai site, et partout où vous l’avez réutilisé.", "Si vous avez donné une carte bancaire, appelez votre banque pour faire opposition."]],
    scam: ["Si vous avez déjà appelé ou laissé quelqu’un prendre la main", ["Raccrochez et coupez Internet.", "Désinstallez le logiciel de prise en main à distance.", "Changez vos mots de passe et prévenez votre banque si vous avez payé."]]
  };
  const t = T[reason] || { title: "Page bloquée", why: "", tone: "warn" };
  document.title = t.title + " — Sentinel Vertex";
  $("title").textContent = nb(t.title);
  $("why").textContent = nb(t.why);
  if (t.tone === "bad") { $("panel").classList.add("danger"); $("bigic").classList.add("bad"); }
  const back = () => (history.length > 1 ? history.back() : ask({ type: "page:leave" }));
  const leave = () => ask({ type: "page:leave" });
  $("main").textContent = t.leave ? "Quitter ce site" : "Retour";
  $("main").addEventListener("click", t.leave ? leave : back);
  $("main").focus();
  const showUrl = (u) => { $("url").hidden = !u; $("url").textContent = String(u || "").slice(0, 300); };
  if (params.get("url") && isWeb(params.get("url"))) showUrl(params.get("url"));

  async function goOn(button, needTwo) {
    let armed = !needTwo;
    button.addEventListener("click", async () => {
      if (!armed) { armed = true; button.textContent = "Cliquez encore pour confirmer : je prends le risque"; return; }
      button.disabled = true;
      const r = await ask({ type: "alert:continue" });
      if (r && r.ok && isWeb(r.url)) location.replace(r.url); else { button.disabled = false; $("hint").textContent = "Impossible de continuer : revenez en arrière et rouvrez le lien."; }
    });
  }

  (async () => {
    // L'alerte est écrite par le service worker au moment du blocage : on réessaie brièvement si elle n'est pas encore là
    let a = null;
    for (let i = 0; i < 8 && !a; i++) { a = await ask({ type: "alert:get" }); if (a && a.error) a = null; if (!a) await new Promise((r) => setTimeout(r, 200)); }
    if (!a || a.reason !== reason) { $("hint").textContent = "Les détails de ce blocage ne sont plus disponibles. Revenez en arrière."; return; }
    showUrl(a.url);
    const list = a.findings || [];
    if (reason === "threat" && list[0]) { $("title").textContent = nb(list[0].title); $("why").textContent = nb(list[0].detail); if (a.kind === "suspect") { $("panel").classList.remove("danger"); $("bigic").classList.remove("bad"); } }
    if (reason === "fakelogin" && a.brand) $("title").textContent = nb("Cette page se fait passer pour « " + a.brand + " »");
    if (a.note) $("hint").textContent = a.note;
    const ul = $("findings");
    for (const f of reason === "threat" ? [] : list.filter((x) => x.level !== "info").slice(0, 5)) {
      const li = document.createElement("li"), b = document.createElement("strong");
      li.className = "lv-" + f.level; b.textContent = nb(f.title); li.append(b);
      if (f.detail) { const p = document.createElement("div"); p.className = "mut small"; p.textContent = nb(f.detail); li.append(p); }
      ul.append(li);
    }
    if (a.code) { $("cmd").hidden = false; $("code").textContent = a.code; }
    const adv = ADVICE[reason];
    if (adv) { $("advice").hidden = false; $("advice-t").textContent = adv[0]; $("advice-l").append(...adv[1].map((x) => { const li = document.createElement("li"); li.textContent = x; return li; })); }
    if (a.official) { $("real").hidden = false; $("real").textContent = "Ouvrir le vrai site : " + a.official; $("real").addEventListener("click", () => location.replace("https://" + a.official + "/")); }

    if (reason === "http") {
      const h = new URL(a.url); h.protocol = "https:";
      $("https").hidden = false; $("https").classList.add("primary"); $("main").classList.remove("primary");
      $("https").addEventListener("click", () => location.replace(h.href));
    }
    if (reason === "ads") { $("allow").hidden = false; goOn($("allow"), false); return; }
    $("adv").hidden = false;
    if (reason === "http" || reason === "nohttps") {
      $("adv-text").textContent = "À réserver à un appareil de votre réseau ou à un site où vous ne saisissez rien. L’autorisation dure 2 heures au plus.";
      $("cont").textContent = "Ouvrir quand même sans chiffrement";
      if (!$("hint").textContent) $("hint").textContent = "Pour une adresse locale de confiance (box, serveur de test), ajoutez une exception durable dans le tableau de bord, rubrique « Téléchargements et HTTP ».";
    } else $("adv-text").textContent = t.leave ? "Déconseillé. L’autorisation dure jusqu’à la fermeture du navigateur, 2 heures au plus." : "À faire seulement si vous êtes certain de l’adresse. L’autorisation dure jusqu’à la fermeture du navigateur, 2 heures au plus.";
    goOn($("cont"), !!t.leave);
  })();
})();
