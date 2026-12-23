import { extNote, extOf, RISKY_EXT } from "./files.js";
import { formatBytes, nb, plural, send as ask } from "./lib.js";

const $ = (id) => document.getElementById(id);
const id = Number(new URLSearchParams(location.search).get("id"));
const close = (ms) => setTimeout(() => window.close(), ms);
const say = (t, cls) => { const m = $("msg"); m.textContent = t; m.className = "msg " + (cls || ""); };

function nameFromUrl(u) {
  try {
    const x = new URL(u);
    if (/^https?:$/.test(x.protocol)) return decodeURIComponent(x.pathname.split("/").filter(Boolean).pop() || "") || x.hostname;
    return "Contenu généré par la page";
  } catch { return "(nom inconnu)"; }
}
function sourceOf(u) {
  try { const x = new URL(u); if (x.protocol === "blob:") return new URL(u.slice(5)).hostname + " (créé par la page)"; if (x.protocol === "data:") return "intégré à la page"; return x.hostname; } catch { return "inconnue"; }
}

// La fenêtre prend exactement la taille du contenu : rien à faire défiler, pas de vide inutile.
// Pendant l'analyse, elle ne fait que s'agrandir : le code ne doit pas bouger sous les doigts.
let settled = false;
function fit() {
  requestAnimationFrame(() => {
    const mid = $("mid"), panel = document.querySelector(".panel"), frame = window.outerHeight - window.innerHeight;
    const need = Math.ceil(panel.getBoundingClientRect().height + Math.max(0, mid.scrollHeight - mid.clientHeight) + 16 + frame);
    const height = Math.min(screen.availHeight || 2000, need), gap = height - window.outerHeight;
    if (gap > 0 || (settled && gap < -8)) chrome.windows.getCurrent().then((w) => chrome.windows.update(w.id, { height })).catch(() => {});
  });
}
document.fonts?.ready.then(fit);
document.querySelector("details.more").addEventListener("toggle", fit);

let timer = 0, expires = 0, ackRequired = false, noteShown = "";
function startTimer(t) {
  expires = t;
  if (timer) return;
  const upd = () => {
    const s = Math.max(0, Math.ceil((expires - Date.now()) / 1000));
    $("bar").style.width = Math.min(100, Math.max(0, ((expires - Date.now()) / 120000) * 100)) + "%";
    $("timer").textContent = s > 0 ? `Sans code, annulé dans ${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}.` : "Demande expirée : le téléchargement est annulé.";
    if (s <= 0) { clearInterval(timer); $("ok").disabled = true; $("inp").disabled = true; close(1500); }
  };
  upd();
  timer = setInterval(upd, 1000);
}

const updateOk = () => { $("ok").disabled = !/^\d{4}$/.test($("inp").value) || (ackRequired && !$("ack-box").checked); };

function showScan(a, file) {
  const box = $("scan"), title = $("scan-title"), ul = $("scan-list");
  ul.replaceChildren();
  box.className = "scan";
  if (!a || a.state !== "done") { title.textContent = nb("Analyse du fichier…"); return; }
  const lvl = a.level, c = a.contents;
  box.classList.add("lv-" + lvl);
  const inside = c && c.kind === "archive" ? ` (${c.partial ? "au moins " : ""}${plural(c.files, "fichier")})` : "";
  if (lvl === "critical") title.textContent = nb("DANGER : ce fichier est très probablement piégé");
  else if (lvl === "warn") title.textContent = nb("Attention, à vérifier avant d’accepter");
  else if (a.checked) title.textContent = nb("Contenu vérifié : " + a.real + inside + ".");
  else title.textContent = nb("Contenu non vérifié" + (a.note ? " (" + a.note + ")" : "") + " : seuls le nom et la source ont été analysés.");
  if (!a.checked && lvl === "ok") box.className = "scan lv-warn";
  const reasons = a.reasons || [], max = 3;
  for (const t of reasons.slice(0, max)) { const li = document.createElement("li"); li.className = "lv-" + ({ critical: "high", warn: "medium" }[lvl] || "info"); li.textContent = nb(t); ul.append(li); }
  if (reasons.length > max) { const li = document.createElement("li"); li.className = "lv-info"; li.textContent = `et ${plural(reasons.length - max, "autre raison", "autres raisons")}`; ul.append(li); }
  noteShown = a.hint || "";
  $("warn").textContent = nb(noteShown); $("warn").hidden = !noteShown || lvl === "critical";
  if (a.ack && !ackRequired) { ackRequired = true; $("ack").hidden = false; updateOk(); }
  settled = true;
}

async function fill(first) {
  const r = await ask({ type: "download:info", id });
  if (!r || r.gone || r.error) { $("main").hidden = true; $("gone").hidden = false; close(2000); return null; }
  const it = r.item || {}, file = (it.filename || "").split(/[\\/]/).pop() || nameFromUrl(it.url || "");
  $("file").textContent = file; $("file").title = file;
  document.title = "Confirmer : " + file;
  $("queue").textContent = r.others > 0 ? `${plural(r.others, "autre")} en attente ensuite.` : "";
  $("size").textContent = formatBytes(it.totalBytes);
  $("mime").textContent = it.mime || "inconnu";
  $("src").textContent = sourceOf(it.url || "");
  $("full").textContent = (it.url || "").slice(0, 200); $("full").title = (it.url || "").slice(0, 1000);
  $("from").textContent = it.referrer ? it.referrer.slice(0, 200) : "aucune";
  if (r.expires) startTimer(r.expires);
  if (first) {
    const n = extNote(extOf(file));
    $("warn").textContent = nb(n); $("warn").hidden = !(n && RISKY_EXT.has(extOf(file)));
    $("code").replaceChildren(...r.code.split("").map((d) => { const i = document.createElement("i"); i.textContent = d; return i; }));
    $("code").setAttribute("aria-label", "Code à saisir : " + r.code.split("").join(" "));
  }
  showScan(r.analysis, file);
  fit();
  return r;
}

let sending = false;
async function submit() {
  const v = $("inp").value.trim();
  if ($("ok").disabled || !/^\d{4}$/.test(v) || sending) return;
  sending = true; $("ok").disabled = true;
  const r = (await ask({ type: "download:verify", id, code: v })) || {};
  sending = false;
  if (r.ok && r.failed) { say("Bloqué par sécurité entre-temps et impossible à relancer. Relancez-le depuis le site.", "bad"); close(5000); }
  else if (r.ok && r.redownload) { say("Code correct : téléchargement relancé.", "ok"); close(1200); }
  else if (r.ok) { say("Téléchargement autorisé.", "ok"); close(700); }
  else if (r.locked) { say("Trop d’essais : le téléchargement est annulé.", "bad"); $("inp").disabled = true; close(1800); }
  else if (r.gone) { say("Demande expirée : le téléchargement est annulé.", "bad"); close(1500); }
  else if (r.left) { say(`Code incorrect. ${plural(r.left, "essai restant", "essais restants")}.`, "bad"); $("inp").value = ""; $("inp").focus(); }
  else { say("L’extension n’a pas répondu. Réessayez.", "bad"); updateOk(); }
}

$("inp").addEventListener("input", () => { $("inp").value = $("inp").value.replace(/\D/g, "").slice(0, 4); updateOk(); });
$("ack-box").addEventListener("change", updateOk);
$("inp").addEventListener("paste", (e) => e.preventDefault());
$("inp").addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
$("ok").addEventListener("click", submit);
$("no").addEventListener("click", async () => { $("no").disabled = true; await ask({ type: "download:deny", id }); window.close(); });
$("hash").addEventListener("click", async () => {
  $("hash").disabled = true; $("hash-t").textContent = "Calcul de l’empreinte…";
  const r = await ask({ type: "download:hash", id });
  $("hash").disabled = false;
  if (!r || !r.hash) { $("hash-t").textContent = (r && r.error) || "Calcul impossible."; return; }
  $("hash-t").textContent = "SHA-256 : " + r.hash.slice(0, 24) + "…"; $("hash-t").title = r.hash; fit();
  chrome.tabs.create({ url: "https://www.virustotal.com/gui/file/" + r.hash });
});

const first = await fill(true);
if (first) {
  $("inp").focus();
  if (!first.analysis || first.analysis.state !== "done") { // l'analyse arrive après l'ouverture de la fenêtre
    let n = 0;
    const poll = setInterval(async () => {
      const r = await fill(false);
      if (!r || (r.analysis && r.analysis.state === "done") || ++n > 40) clearInterval(poll);
    }, 600);
  }
}
