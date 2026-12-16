(() => {
  const $ = (id) => document.getElementById(id);
  const ask = (m) => chrome.runtime.sendMessage(m).catch(() => null);
  $("back").addEventListener("click", () => (history.length > 1 ? history.back() : window.close()));

  // ----- Blocages réseau (HTTP, pubs) : l'adresse arrive dans le lien
  const m = location.search.match(/^\?reason=(\w+)&url=([\s\S]*)$/);
  if (m) {
    const reason = m[1];
    const raw = m[2] + location.hash;
    let u = null;
    try { u = new URL(raw); } catch {}
    $("url").textContent = raw.slice(0, 300);
    if (reason === "http") {
      $("title").textContent = "Connexion non sécurisée bloquée";
      $("why").textContent = "Ce site utilise HTTP : les données échangées ne sont ni chiffrées ni protégées contre la modification. Sentinel Vertex n’autorise que HTTPS.";
      if (u) { const h = new URL(u.href); h.protocol = "https:"; $("https").href = h.href; $("https").hidden = false; }
      $("hint").textContent = "Pour une adresse locale de confiance (routeur, serveur de test), ajoutez une exception dans le tableau de bord, rubrique « Téléchargements et HTTP ».";
    } else {
      $("title").textContent = "Domaine bloqué (publicité ou traqueur)";
      $("why").textContent = "Ce domaine figure dans votre liste de blocage. Aucune donnée n’a été envoyée vers ce serveur.";
      if (u) {
        $("allow").hidden = false;
        $("allow").addEventListener("click", async () => { await ask({ type: "domain:allow", host: u.hostname }); location.replace(raw); });
      }
    }
    return;
  }

  // ----- Alertes de sécurité (hameçonnage, adresse piégée, domaine récent) : détails fournis par l'extension
  const reason = (location.search.match(/^\?reason=(\w+)$/) || [])[1] || "";
  const TITLE = {
    phishing: "Site de hameçonnage signalé",
    lookalike: "Adresse suspecte : imitation d’un autre site possible",
    young: "Site créé très récemment"
  };
  const WHY = {
    phishing: "Cette page figure dans une liste de sites frauduleux. Ne saisissez aucun mot de passe ni numéro de carte.",
    lookalike: "L’adresse ressemble à celle d’un site connu, ou cherche à tromper sur le véritable propriétaire du site. C’est une technique courante de hameçonnage.",
    young: "Ce nom de domaine a été enregistré il y a très peu de temps. Ce n’est pas forcément frauduleux, mais c’est typique des campagnes d’escroquerie."
  };
  (async () => {
    // L'alerte est écrite par le service worker au moment de la redirection : on réessaie brièvement si elle n'est pas encore là
    let a = null;
    for (let i = 0; i < 6 && !a; i++) { a = await ask({ type: "alert:get" }); if (!a) await new Promise((r) => setTimeout(r, 250)); }
    $("title").textContent = TITLE[reason] || "Alerte de sécurité";
    $("why").textContent = WHY[reason] || "";
    if (reason === "phishing") document.querySelector(".panel").classList.add("danger");
    if (reason === "phishing" || reason === "lookalike") $("bigic").classList.add("bad");
    if (!a) { $("why").textContent = "Les détails de cette alerte ne sont plus disponibles. Revenez en arrière."; return; }
    $("url").textContent = String(a.url).slice(0, 300);
    const ul = $("findings");
    for (const f of a.findings || []) {
      const li = document.createElement("li");
      li.className = "lv-" + f.level;
      const b = document.createElement("strong"); b.textContent = f.title;
      const p = document.createElement("div"); p.className = "mut small"; p.textContent = f.detail;
      li.append(b, p);
      ul.append(li);
    }
    $("adv").hidden = false;
    $("adv-text").textContent = reason === "phishing"
      ? "Déconseillé. Sur un site de hameçonnage, tout ce que vous saisissez est récupéré par des escrocs."
      : "À faire seulement si vous êtes certain de l’adresse. L’autorisation ne dure que jusqu’à la fermeture du navigateur.";
    let armed = false;
    $("cont").addEventListener("click", async () => {
      if (reason === "phishing" && !armed) { armed = true; $("cont").textContent = "Cliquez encore pour confirmer : je prends le risque"; return; }
      const r = await ask({ type: "alert:continue" });
      if (r && r.ok) location.replace(r.url);
    });
  })();
})();
