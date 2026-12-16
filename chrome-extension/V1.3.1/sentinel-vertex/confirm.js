(() => {
  const $ = (id) => document.getElementById(id);
  const id = Number(new URLSearchParams(location.search).get("id"));
  const EXEC = /\.(exe|msi|bat|cmd|com|scr|pif|js|jse|vbs|vbe|wsf|ps1|psm1|jar|apk|dmg|pkg|app|sh|run|bin|hta|lnk|reg|dll|iso|docm|xlsm|pptm|crx)$/i;
  const ask = (msg) => chrome.runtime.sendMessage(msg);

  function fmt(n) {
    if (!(n > 0)) return "taille inconnue";
    const u = ["o", "Ko", "Mo", "Go"]; let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return n.toFixed(i ? 1 : 0).replace(".", ",") + " " + u[i];
  }
  function nameFromUrl(u) {
    try {
      const x = new URL(u);
      if (x.protocol === "http:" || x.protocol === "https:") return decodeURIComponent(x.pathname.split("/").filter(Boolean).pop() || "") || x.hostname;
      return "contenu généré par la page (" + x.protocol.replace(":", "") + ")";
    } catch { return "(nom inconnu)"; }
  }
  const close = (ms) => setTimeout(() => window.close(), ms);
  const say = (t, cls) => { const m = $("msg"); m.textContent = t; m.className = "msg " + (cls || ""); };

  let timer = 0, expires = 0, total = 120000;
  function startTimer(t) {
    expires = t;
    if (timer) return;
    const upd = () => {
      const s = Math.max(0, Math.ceil((expires - Date.now()) / 1000));
      $("bar").style.width = Math.min(100, Math.max(0, ((expires - Date.now()) / total) * 100)) + "%";
      $("timer").textContent = s > 0
        ? `Cette demande expire dans ${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}. Sans code, le téléchargement est annulé.`
        : "Demande expirée : le téléchargement est annulé.";
      if (s <= 0) { clearInterval(timer); $("ok").disabled = true; $("inp").disabled = true; close(1500); }
    };
    upd();
    timer = setInterval(upd, 1000);
  }

  async function fill(first) {
    const r = await ask({ type: "download:info", id });
    if (!r || r.gone) { $("main").hidden = true; $("gone").hidden = false; close(2500); return false; }
    const it = r.item || {};
    const file = (it.filename || "").split(/[\\/]/).pop() || nameFromUrl(it.url || "");
    $("file").textContent = file;
    document.title = "Confirmer : " + file;
    $("queue").textContent = r.others > 0 ? `${r.others} autre(s) téléchargement(s) en attente après celui-ci.` : "";
    $("size").textContent = fmt(it.totalBytes);
    $("mime").textContent = it.mime || "inconnu";
    $("src").textContent = (it.url || "").slice(0, 200) || "inconnue";
    $("from").textContent = it.referrer ? it.referrer.slice(0, 200) : "aucune";
    $("warn").hidden = !(EXEC.test(file) || (it.danger && it.danger !== "safe" && it.danger !== "accepted"));
    if (r.expires) startTimer(r.expires);
    showScan(r.analysis);
    if (first) {
      $("code").replaceChildren(...r.code.split("").map((d) => { const i = document.createElement("i"); i.textContent = d; return i; }));
      $("code").setAttribute("aria-label", "Code à saisir : " + r.code.split("").join(" "));
    }
    return true;
  }

  let ackRequired = false;
  const updateOk = () => { $("ok").disabled = !/^\d{4}$/.test($("inp").value) || (ackRequired && !$("ack-box").checked); };
  function showScan(a) {
    const box = $("scan"), title = $("scan-title"), ul = $("scan-list");
    box.hidden = false;
    ul.replaceChildren();
    box.className = "scan";
    if (!a || a.state !== "done") { title.textContent = "Analyse du contenu du fichier…"; return; }
    const lvl = a.level;
    box.classList.add("lv-" + lvl);
    if (lvl === "critical") $("warn").hidden = true; // le bloc rouge « DANGER » suffit
    if (lvl === "critical") title.textContent = "DANGER : le fichier n’est pas ce qu’il prétend être";
    else if (lvl === "warn") title.textContent = "Attention : incohérence détectée";
    else if (a.checked) title.textContent = lvl === "info" ? "Contenu vérifié : " + a.real : "Contenu vérifié : " + a.real + ", cohérent avec le nom.";
    else title.textContent = "Contenu non vérifié" + (a.note ? " (" + a.note + ")" : "") + " : seul le nom du fichier a été analysé.";
    for (const t of a.reasons || []) { const li = document.createElement("li"); li.className = "lv-" + (lvl === "ok" ? "info" : lvl === "info" ? "info" : lvl === "warn" ? "medium" : "high"); li.textContent = t; ul.append(li); }
    if (lvl === "critical" && !ackRequired) { ackRequired = true; $("ack").hidden = false; updateOk(); }
  }

  async function submit() {
    const v = $("inp").value.trim();
    if (!/^\d{4}$/.test(v)) return;
    $("ok").disabled = true;
    const r = (await ask({ type: "download:verify", id, code: v })) || {};
    if (r.ok && r.failed) { say("Ce téléchargement avait été bloqué par sécurité et n’a pas pu être relancé automatiquement. Relancez-le depuis le site.", "bad"); close(5000); }
    else if (r.ok && r.redownload) { say("Code correct : téléchargement relancé.", "ok"); close(1200); }
    else if (r.ok) { say("Téléchargement autorisé.", "ok"); close(700); }
    else if (r.locked) { say("Trop d’essais : le téléchargement est annulé.", "bad"); $("inp").disabled = true; close(1800); }
    else if (r.gone) { say("Demande expirée : le téléchargement est annulé.", "bad"); close(1500); }
    else { say(`Code incorrect. ${r.left} essai(s) restant(s).`, "bad"); $("inp").value = ""; $("inp").focus(); }
  }

  $("inp").addEventListener("input", () => {
    $("inp").value = $("inp").value.replace(/\D/g, "").slice(0, 4);
    updateOk();
  });
  $("ack-box").addEventListener("change", updateOk);
  $("inp").addEventListener("paste", (e) => e.preventDefault());
  $("inp").addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
  $("ok").addEventListener("click", submit);
  $("no").addEventListener("click", async () => { await ask({ type: "download:deny", id }); window.close(); });

  fill(true).then((ok) => {
    if (!ok) return;
    $("inp").focus();
    let n = 0;
    const poll = setInterval(async () => { // l'analyse du contenu arrive après l'ouverture de la fenêtre
      const r = await ask({ type: "download:info", id });
      if (!r || r.gone) { clearInterval(poll); return; }
      showScan(r.analysis);
      if ((r.analysis && r.analysis.state === "done") || ++n > 10) clearInterval(poll);
    }, 1000);
  });
})();
