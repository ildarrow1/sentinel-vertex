// Sentinel Vertex : gardien de page. S'exécute à part des scripts du site (monde isolé) : la page ne peut ni le voir ni le modifier.
// Il relève des indices (titre, liens, présence d'un champ mot de passe) et laisse l'extension juger. Il ne lit JAMAIS ce que vous tapez :
// seul un texte que la page ou vous êtes en train de COPIER est examiné, sur place.
(() => {
  "use strict";
  if (globalThis.__svGuard) return;
  globalThis.__svGuard = true;

  // Une page hostile peut masquer document.title ou document.querySelector en nommant un élément ainsi (« DOM clobbering ») :
  // on utilise donc toujours les fonctions d'origine.
  const doc = document, win = window, D = Document.prototype, E = Element.prototype, N = Node.prototype, T = EventTarget.prototype;
  const q = D.querySelector.bind(doc), qa = D.querySelectorAll.bind(doc), make = D.createElement.bind(doc), makeNS = D.createElementNS.bind(doc);
  const listen = T.addEventListener, unlisten = T.removeEventListener, dispatch = T.dispatchEvent;
  const getter = (o, k) => Object.getOwnPropertyDescriptor(o, k).get;
  const attr = (n, a) => E.getAttribute.call(n, a) || "";
  const titleOf = getter(D, "title"), textGet = getter(N, "textContent"), activeOf = getter(D, "activeElement"), fullOf = getter(D, "fullscreenElement");
  const nb = (s) => String(s).replace(/« /g, "«\u00a0").replace(/ »/g, "\u00a0»").replace(/ ([:;?!])(?=\s|$)/g, "\u00a0$1"); // espaces insécables
  const textOf = (n, max = 200) => String(textGet.call(n) || "").replace(/\s+/g, " ").trim().slice(0, max);
  const TOP = win.top === win;
  const send = (m) => { try { return chrome.runtime.sendMessage(m).catch(() => null); } catch { return Promise.resolve(null); } }; // extension rechargée : silence
  const hostOf = (u) => { try { const x = new URL(u, location.href); return /^https?:$/.test(x.protocol) ? x.hostname.toLowerCase() : ""; } catch { return ""; } };

  // Un formulaire ou un message rangé dans un « shadow DOM » échappe à une recherche ordinaire, surtout s'il est fermé.
  // Chrome permet à une extension d'y entrer : ces zones sont retenues ici, puis examinées comme le reste de la page.
  const zones = new Set(), qaIn = DocumentFragment.prototype.querySelectorAll;
  const zoneOf = (n) => { try { return n instanceof HTMLElement ? chrome.dom.openOrClosedShadowRoot(n) : null; } catch { return null; } };
  function addZone(n, depth = 0) {
    const z = depth < 6 ? zoneOf(n) : null;
    if (!z) return null;
    zones.add(z);
    if (zones.size > 60) zones.delete(zones.values().next().value);
    return z;
  }
  // Recherche complète, réservée aux pages courtes sans aucun champ visible : c'est là qu'un formulaire caché se remarque
  function findZones() {
    const list = qa("*");
    if (list.length > 1500 || qa("input").length) return;
    const dig = (nodes, depth) => { for (const n of nodes) { const z = addZone(n, depth); if (z) dig([...qaIn.call(z, "*")].slice(0, 500), depth + 1); } };
    dig(list, 0);
  }
  const live = () => [...zones].filter((z) => z.host.isConnected);
  const all = (sel) => (zones.size ? [...qa(sel), ...live().flatMap((z) => [...qaIn.call(z, sel)])] : [...qa(sel)]);

  // Texte visible, parcouru avec des limites strictes pour ne jamais ralentir une grosse page
  function pageText(maxChars, maxNodes = 2500, root = q("body")) {
    if (!root) return "";
    let out = "", n = 0;
    for (const r of root === q("body") ? [root, ...live()] : [root, zoneOf(root)]) {
      const w = r && D.createTreeWalker.call(doc, r, NodeFilter.SHOW_TEXT);
      while (w && out.length < maxChars && n++ < maxNodes && w.nextNode()) {
        const p = w.currentNode.parentElement;
        if (p && /^(?:SCRIPT|STYLE|NOSCRIPT|TEMPLATE|TEXTAREA)$/.test(p.tagName)) continue;
        const t = w.currentNode.data.trim();
        if (t) out += t + " ";
      }
    }
    return out.slice(0, maxChars);
  }

  // ================= Interface affichée dans la page =================
  const CSS_TEXT = `:host{all:initial}*{box-sizing:border-box}
  .bg{position:fixed;inset:0;display:grid;place-items:center;padding:20px;background:rgba(5,9,18,.82);backdrop-filter:blur(4px)}
  .bar{position:fixed;top:14px;left:50%;transform:translateX(-50%);width:min(620px,calc(100vw - 28px))}
  .box{font:400 14.5px/1.5 "Space Grotesk",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#F5F7FA;background:#101B2D;border:1px solid #243653;border-radius:18px;padding:20px 22px;box-shadow:0 30px 80px -20px #000;width:100%;max-width:620px;max-height:calc(100vh - 40px);overflow:auto;color-scheme:dark}
  .box.warn{border-color:rgba(245,185,74,.6)}.box.bad{border-color:rgba(255,122,122,.7)}
  .head{display:flex;gap:14px;align-items:flex-start}.ic{flex:none;width:44px;height:44px;border-radius:13px;display:grid;place-items:center;background:rgba(245,185,74,.14);color:#F5B94A}
  .bad .ic{background:rgba(255,122,122,.14);color:#FF7A7A}
  h2{all:unset;display:block;font-weight:700;font-size:18px;line-height:1.25;margin-bottom:4px}p{margin:0 0 8px;color:#C9D5E5}
  .brand{font-weight:700;font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:#F5F7FA;margin-bottom:6px}.brand b{color:#2DD4BF}
  ul{margin:10px 0 0;padding:0;list-style:none}li{border-left:3px solid #F5B94A;background:#16243A;border-radius:0 9px 9px 0;padding:7px 12px;margin-bottom:6px;color:#F5F7FA;font-size:13.5px;overflow-wrap:anywhere}.bad li{border-color:#FF7A7A}
  pre{margin:10px 0 0;padding:10px 12px;background:#0E1729;border:1px solid #1A2A44;border-radius:10px;font:12.5px/1.45 ui-monospace,Consolas,monospace;color:#FFB4B4;white-space:pre-wrap;word-break:break-all;max-height:110px;overflow:auto}
  .btns{display:flex;flex-wrap:wrap;gap:8px;margin-top:16px;justify-content:flex-end}
  button{font-family:inherit;font-weight:600;font-size:13.5px;line-height:1.3;cursor:pointer;border:1px solid #243653;background:#14223A;color:#F5F7FA;border-radius:10px;padding:9px 15px}
  button:hover{border-color:#2DD4BF}button:focus-visible{outline:2px solid #2DD4BF;outline-offset:2px}button.main{background:#2DD4BF;border-color:#2DD4BF;color:#0B1220;font-weight:700}button.quiet{background:transparent;color:#9FB0C6}`;
  let sheet = null, current = null;

  // Dans un petit cadre, l'avertissement serait illisible : c'est la page principale qui l'affiche et renvoie la réponse
  async function panel(spec) {
    if (!TOP && (win.innerWidth < 520 || win.innerHeight < 400)) { const r = await send({ type: "panel:relay", spec }); if (r && typeof r.act === "string") return r.act; }
    return draw(spec);
  }
  // mode : "bar" (bandeau) ou "modal" · renvoie l'action choisie
  function draw({ mode = "bar", tone = "warn", title, text, list = [], code = "", buttons }) {
    if (current) current.close("");
    return new Promise((resolve) => {
      const host = make("div"), root = E.attachShadow.call(host, { mode: "closed" });
      if (!sheet) { sheet = new CSSStyleSheet(); sheet.replaceSync(CSS_TEXT); }
      root.adoptedStyleSheets = [sheet];
      const h = (tag, cls, txt, ...kids) => { const n = make(tag); if (cls) n.className = cls; if (txt) n.textContent = tag === "pre" ? txt : nb(txt); n.append(...kids); return n; };
      const svg = makeNS("http://www.w3.org/2000/svg", "svg"), path = makeNS("http://www.w3.org/2000/svg", "path");
      for (const [k, v] of [["viewBox", "0 0 24 24"], ["width", "24"], ["height", "24"], ["fill", "none"], ["stroke", "currentColor"], ["stroke-width", "2"], ["stroke-linecap", "round"], ["stroke-linejoin", "round"]]) svg.setAttribute(k, v);
      path.setAttribute("d", "M12 3l7.5 3v5.2c0 4.6-3.1 8-7.5 9.8-4.4-1.8-7.5-5.2-7.5-9.8V6L12 3zM12 8.5v4M12 15.5v.01");
      svg.append(path);
      const brand = h("div", "brand", "Sentinel ", h("b", "", "Vertex"));
      const box = h("div", "box " + tone, "", h("div", "head", "", h("div", "ic", "", svg), h("div", "", "", brand, h("h2", "", title), text ? h("p", "", text) : "")));
      box.setAttribute("role", "alertdialog"); box.setAttribute("aria-label", title);
      if (list.length) box.append(h("ul", "", "", ...list.map((x) => h("li", "", String(x)))));
      if (code) box.append(h("pre", "", code.slice(0, 600)));
      const born = performance.now();
      const done = (v) => { if (current !== me) return; current = null; clearInterval(keep); try { host.remove(); } catch {} resolve(v); };
      const row = h("div", "btns");
      for (const b of buttons) {
        const n = h("button", b.cls || "", b.text);
        // Seul un vrai clic, sur un message affiché depuis assez longtemps pour être lu, est pris en compte
        listen.call(n, "click", (e) => { if (e.isTrusted && performance.now() - born > 500) done(b.id); });
        row.append(n);
      }
      box.append(row);
      root.append(h("div", mode === "modal" ? "bg" : "bar", "", box));
      const force = () => {
        host.setAttribute("popover", "manual");
        for (const [k, v] of [["display", "block"], ["position", "fixed"], ["inset", mode === "modal" ? "0" : "0 0 auto 0"], ["width", "100vw"], ["max-width", "none"], ["max-height", "none"], ["height", mode === "modal" ? "100vh" : "0"], ["margin", "0"], ["padding", "0"], ["border", "0"], ["background", "none"], ["overflow", "visible"], ["opacity", "1"], ["visibility", "visible"], ["z-index", "2147483647"], ["pointer-events", "auto"], ["filter", "none"], ["transform", "none"], ["clip-path", "none"]]) host.style.setProperty(k, v, "important");
        const parent = q("html");
        if (parent && !host.isConnected) N.appendChild.call(parent, host);
        try { host.showPopover(); } catch {} // passe au-dessus de tout, y compris du plein écran
      };
      let tries = 0;
      const keep = setInterval(() => { if (!host.isConnected && tries++ < 20) force(); }, 400); // la page ne peut pas effacer l'avertissement
      const me = { close: done };
      current = me;
      force();
      if (mode === "modal") setTimeout(() => { const m = root.querySelector("button.main"); if (m) m.focus(); }, 60);
    });
  }
  const LEAVE = { id: "leave", text: "Quitter ce site", cls: "main" };
  let leaving = false; // une page piégée ne doit pas retenir l'utilisateur avec « Voulez-vous vraiment quitter ? »
  const goAway = () => { leaving = true; setTimeout(() => { leaving = false; }, 4000); };
  const leave = () => { goAway(); return send({ type: "page:leave" }); };

  // ================= 1. Presse-papiers piégé (ClickFix) =================
  // detect.js n'est présent que si la protection est active. La ligne privée vers clip.js est un élément hors de la page.
  const detect = globalThis.svDetectCommand || null;
  let wire = null, mine = false, picked = "", lastText = "", lastAt = 0, pickTimer = 0;
  const okTexts = new Set(), okApps = new Set();

  // 0 : rien · 1 : la page explique d'ouvrir une fenêtre de commande · 2 : elle prétend en plus vérifier que vous êtes humain
  const RUN = /(?:win(?:dows)?|touche windows|⊞|logo)\s*(?:\+|et|and|key|puis|then)?\s*\+?\s*[«"'(\[]?\s*[rx]\b|(?:boîte|fenêtre|commande) exécuter|run dialog|invite de commande|command prompt|spotlight|(?:⌘|cmd|command)\s*\+\s*(?:space|espace)|ouvrez (?:le |un )?terminal|open (?:the |a )?terminal|barre d.adresse de l.explorateur|file explorer/g;
  const BAIT = /captcha|robot|human|humain|v[ée]rifi|cloudflare|unusual (?:traffic|activity)|erreur|error|mise à jour|update|ctrl\s*\+\s*v|coller|paste/;
  const HUMAN = /captcha|not a robot|pas un robot|(?:you are|you're|[eê]tes|prove|verify|confirm\w*)[^.]{0,24}\b(?:human|humain)|v[ée]rif\w*[^.]{0,24}humain|unusual (?:web )?traffic|trafic inhabituel|\bray id\b/;
  function instructions() {
    const t = (frontText() + " " + pageText(9000)).toLowerCase(); // la fenêtre posée devant la page d'abord : sur un site piraté, c'est elle le piège
    if (!BAIT.test(t)) return 0;
    let level = 0;
    for (const m of [...t.matchAll(RUN)].slice(0, 8)) { level = 1; if (HUMAN.test(t.slice(Math.max(0, m.index - 700), m.index + 900))) return 2; }
    return level;
  }

  async function copyText(text) {
    try { if (navigator.clipboard) { await navigator.clipboard.writeText(text); return true; } } catch {}
    // Page non chiffrée ou cadre restreint : ancien mécanisme
    const box = make("textarea"), before = activeOf.call(doc);
    try {
      box.value = text;
      for (const [k, v] of [["position", "fixed"], ["top", "-200px"], ["opacity", "0"]]) box.style.setProperty(k, v, "important");
      N.appendChild.call(q("html"), box);
      box.select(); mine = true;
      return D.execCommand.call(doc, "copy");
    } catch { return false; } finally { mine = false; box.remove(); try { before?.focus?.({ preventScroll: true }); } catch {} }
  }
  function selected() {
    const a = activeOf.call(doc);
    try { if ((a instanceof HTMLTextAreaElement || (a instanceof HTMLInputElement && a.type !== "password")) && a.selectionEnd > a.selectionStart) return a.value.slice(a.selectionStart, a.selectionEnd); } catch {}
    return String(win.getSelection() || "");
  }

  // Texte dangereux ? Si oui, la copie est arrêtée tout de suite et l'extension tranche ensuite
  function suspect(text, manual) {
    if (!detect || okTexts.has(text)) return false;
    const f = detect(text), now = Date.now();
    if (!f || (manual && f.level !== "critical")) return false;
    if (text === lastText && now - lastAt < 2500) return true; // même texte par un autre chemin : déjà traité
    lastText = text; lastAt = now;
    onCommand(text, f, manual);
    return true;
  }
  async function onCommand(text, f, manual) {
    const bad = f.level === "critical";
    const r = await send({ type: "clip:check", level: f.level, why: f.why.slice(0, 4), lure: f.lure, instr: instructions(), text: text.slice(0, 600) });
    if (r ? r.allow : !bad) { okTexts.add(text); await copyText(text); return; }
    if (r && r.left) return; // l'extension remplace la page par un avertissement
    const hacked = !!(r && r.hacked); // site connu qui se comporte comme un faux CAPTCHA
    const act = await panel({
      mode: "modal", tone: bad || hacked ? "bad" : "warn",
      title: hacked ? "Piège sur un site connu" : manual ? "Vous alliez copier une commande dangereuse" : bad ? "Copie dangereuse bloquée" : "Ce site veut copier une commande",
      text: hacked ? "Cette page imite une vérification « êtes-vous humain ? » pour vous faire lancer une commande. Le site a probablement été piraté : ne collez rien et revenez plus tard."
        : manual ? "Ce texte est une commande capable de prendre le contrôle de votre ordinateur. Ne la collez nulle part, même si la page vous le demande."
        : bad ? "Ce site a tenté de placer dans votre presse-papiers une commande capable de prendre le contrôle de votre ordinateur. Ne la collez nulle part."
          : "Ce site place dans votre presse-papiers une commande qui télécharge et lance un programme. C’est normal sur la page d’installation d’un outil que vous connaissez, dangereux partout ailleurs.",
      list: f.why.slice(0, 3), code: text.trim(),
      buttons: [{ id: "copy", text: "Copier quand même", cls: "quiet" }, { id: "close", text: bad ? "Rester ici" : "Ne pas copier" }, LEAVE]
    });
    if (act === "leave") leave();
    else if (act === "copy") { okTexts.add(text); await copyText(text); if (!bad) send({ type: "clip:override" }); } // commande dangereuse : l'accord ne vaut que pour ce texte précis
  }

  // Adresse de paiement remplacée pendant la copie (portefeuille de cryptomonnaies, IBAN) : l'argent partirait ailleurs
  const flat = (s) => s.replace(/\s+/g, "");
  const PAY = [["iban", /^[a-z]{2}\d{2}[a-z0-9]{11,30}$/i], ["evm", /^0x[0-9a-f]{40}$/i], ["btc", /^(?:bc1[a-z0-9]{25,71}|[13][1-9A-HJ-NP-Za-km-z]{25,34})$/], ["tron", /^T[1-9A-HJ-NP-Za-km-z]{33}$/], ["ltc", /^(?:ltc1[a-z0-9]{25,71}|[LM][1-9A-HJ-NP-Za-km-z]{26,33})$/], ["xmr", /^[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}$/], ["sol", /^[1-9A-HJ-NP-Za-km-z]{43,44}$/]];
  const payKind = (s) => { const x = flat(s); return x.length < 15 || x.length > 110 ? "" : (PAY.find(([, re]) => re.test(x)) || [""])[0]; };
  const swapped = (now) => !!picked && payKind(now) === payKind(picked) && flat(now).toLowerCase() !== flat(picked).toLowerCase();
  function onSwap() {
    const good = picked, iban = payKind(good) === "iban";
    picked = "";
    setTimeout(() => copyText(good), 0); // après l'événement en cours, l'adresse affichée est remise en place
    send({ type: "clip:swap" });
    panel({ tone: "bad", title: "Ce site a voulu changer l’adresse copiée", text: `Vous avez copié ${iban ? "un IBAN" : "une adresse de paiement"}, et la page a tenté de mettre une autre adresse à la place. L’adresse d’origine a été rétablie. Vérifiez-la avant tout paiement.`, list: ["Copié : " + good.slice(0, 80)], buttons: [{ id: "ok", text: "Compris", cls: "quiet" }, LEAVE] }).then((x) => { if (x === "leave") leave(); });
  }

  function judgeWire(d) {
    const kind = d[0];
    let text = d.slice(1);
    if (kind === "o") return !stopApp(text);
    if (kind === "x") text = selected();
    if (kind === "h") text = String(new DOMParser().parseFromString(text, "text/html").body?.textContent || "");
    if (kind !== "x" && swapped(text)) { onSwap(); return false; }
    return !suspect(text, false);
  }
  const onWire = (e) => {
    let ok = true;
    try { ok = judgeWire(String(e.detail)); } catch {}
    dispatch.call(wire, new CustomEvent("r", { detail: ok ? "1" : "0" }));
  };
  const onHello = (e) => {
    if (wire || !(e.relatedTarget instanceof Element)) return;
    wire = e.relatedTarget;
    listen.call(wire, "q", onWire);
    dispatch.call(wire, new CustomEvent("r", { detail: "ok" }));
    unlisten.call(doc, "sv-hello", onHello);
  };
  if (detect) { listen.call(doc, "sv-hello", onHello); dispatch.call(doc, new CustomEvent("sv-ask")); }

  // Copie faite par l'utilisateur lui-même (Ctrl+C) d'une commande affichée par la page. Vu avant tous les scripts du site.
  const onCopy = (e) => {
    if (mine || !e.isTrusted || !detect) return;
    const a = activeOf.call(doc), text = a instanceof HTMLTextAreaElement || a instanceof HTMLInputElement ? "" : String(win.getSelection() || "");
    if (!text) return;
    if (payKind(text)) { picked = text.trim(); clearTimeout(pickTimer); pickTimer = setTimeout(() => { picked = ""; }, 1000); }
    if (text.length <= 3000 && suspect(text, true)) { e.preventDefault(); e.stopImmediatePropagation(); }
  };

  // ================= 2. Programmes de l'ordinateur lancés par un site =================
  const ATTACK = /^(?:search|search-ms|ms-msdt|ms-officecmd|ms-its|mk|hcp|shell|vbscript|ms-cxh|ms-cxh-full|ldaps?)$/;
  const REMOTE = /^(?:anydesk\w*|teamviewer\w*|tv(?:control|chat|filetransfer|presentation|sendfile|videocall|vpn|joinv)\d*|rustdesk|hoptodesk|ms-quick-assist|rdp|ms-rd|supremo\w*|ultraviewer\w*|splashtop\w*|aeroadmin|dwagent)$/;
  const INSTALL = /^(?:ms-appinstaller|jnlps?|ms-(?:word|excel|powerpoint|visio|access|project|publisher|infopath|spd))$/;
  function stopApp(url) {
    let u;
    try { u = new URL(url, location.href); } catch { return false; }
    const scheme = u.protocol.slice(0, -1), kind = ATTACK.test(scheme) ? "attack" : REMOTE.test(scheme) ? "remote" : INSTALL.test(scheme) ? "install" : "";
    if (!kind || okApps.has(scheme)) return false;
    askApp(u.href, scheme, kind);
    return true;
  }
  let asking = "";
  async function askApp(href, scheme, kind) {
    if (asking === scheme) return; // la page insiste : une seule question à la fois
    asking = scheme;
    try {
      const r = await send({ type: "app:check", scheme, kind });
      const launch = () => { okApps.add(scheme); location.href = href; };
      if (r ? r.allow : kind !== "attack") { launch(); return; }
      const act = await panel({
        mode: "modal", tone: kind === "install" ? "warn" : "bad",
        title: kind === "attack" ? "Lancement dangereux bloqué" : kind === "remote" ? "Ce site veut ouvrir un outil de prise en main à distance" : "Ce site veut ouvrir un programme de votre ordinateur",
        text: kind === "attack" ? "Ce site a tenté d’ouvrir une fonction interne de Windows, connue pour servir à installer des virus à distance. Rien n’a été lancé."
          : kind === "remote" ? "Avec ce type de logiciel, une autre personne contrôle votre ordinateur. Ni votre banque, ni Microsoft, ni la police ne vous le demanderont."
            : "N’acceptez que si vous connaissez ce site et que vous attendiez ce document ou cette installation.",
        list: ["Commande : " + href.slice(0, 160)],
        buttons: kind === "attack" ? [{ id: "ok", text: "Rester ici", cls: "quiet" }, LEAVE] : [{ id: "go", text: "Ouvrir quand même", cls: "quiet" }, { id: "ok", text: "Ne pas ouvrir" }, LEAVE]
      });
      if (act === "leave") leave();
      else if (act === "go") { send({ type: "app:override" }); launch(); }
    } finally { asking = ""; }
  }
  // Changement d'adresse demandé par un script, un formulaire ou une redirection de la page
  try { listen.call(win.navigation, "navigate", (e) => { if (e.cancelable && stopApp(e.destination.url)) e.preventDefault(); }); } catch {}

  // ================= 3. Fausses pages de connexion =================
  // Un champ « mot de passe » ne porte pas toujours ce type : les pages piégées le déguisent en texte ordinaire pour ne pas être repérées
  const field = (...list) => "input:is(" + list.join(",") + "):not([type=hidden],[type=checkbox],[type=radio],[type=submit],[type=button],[type=reset],[type=search])";
  const PWD = field("[type=password]", '[autocomplete="current-password"]', '[autocomplete="new-password"]', '[name*="passw" i]', '[id*="passw" i]', '[name="pass" i]', '[name="pwd" i]', '[name="mdp" i]', '[placeholder*="mot de passe" i]', '[placeholder*="password" i]');
  const CARD = field('[autocomplete^="cc-n"]', '[autocomplete="cc-csc"]', '[name*="cardnumber" i]', '[name*="card_number" i]', '[name*="card-number" i]', '[id*="cardnumber" i]', '[id*="card-number" i]', '[id*="card_number" i]', '[name*="ccnum" i]', '[name*="creditcard" i]', '[name*="numcarte" i]', '[name*="numero_carte" i]',
    '[name*="cvv" i]', '[name*="cvc" i]', '[id*="cvv" i]', '[name*="cryptogramme" i]', '[placeholder*="numéro de carte" i]', '[placeholder*="numero de carte" i]', '[placeholder*="card number" i]', '[placeholder*="1234 5678" i]', '[placeholder*="0000 0000" i]', '[placeholder*="xxxx xxxx" i]', '[placeholder*="cvv" i]', '[placeholder*="cryptogramme" i]');
  const OTP = field('[autocomplete="one-time-code"]', '[name^="otp" i]', '[name$="otp" i]', '[id^="otp" i]', '[name*="smscode" i]', '[name*="code_sms" i]', '[name*="codesms" i]', '[placeholder*="code sms" i]', '[placeholder*="code reçu" i]'), MAIL = 'input[type=email],input[autocomplete="username"],input[name*="email" i],input[name="loginfmt"],input[name*="login" i],input[name*="identifiant" i],input[name*="username" i]';
  const visible = (sel) => { for (const n of all(sel)) { try { if (E.checkVisibility.call(n)) return n; } catch { return n; } } return null; };
  // Texte remplacé par des points à l'aide d'une feuille de style : un mot de passe qui ne dit pas son nom
  const masked = () => all("input:not([type]),input[type=text],input[type=tel],input[type=number]").slice(0, 40).find((n) => { try { const v = getComputedStyle(n).webkitTextSecurity; return !!v && v !== "none" && E.checkVisibility.call(n); } catch { return false; } }) || null;
  const uniq = (a, n) => [...new Set(a.filter(Boolean))].slice(0, n);

  const SEED = /(?:seed|recovery|secret|backup|mnemonic)[\s_-]+(?:recovery[\s_-]+)?(?:phrase|words)|phrase (?:secrète|de récupération|mnémonique|de sauvegarde)|(?:12|24|douze|vingt-quatre)[\s-]*(?:words?|mots)\b/i;
  function collect() {
    findZones();
    const pwd = visible(PWD) || masked(), card = visible(CARD), otp = visible(OTP), email = visible(MAIL);
    // Phrase secrète d'un portefeuille : une grille de 12 à 24 cases, ou une zone de texte qui la demande (un simple commentaire sous un article ne compte pas)
    const boxes = all("input[type=text],input:not([type]),input[type=password]").length, area = visible("textarea");
    const seed = (boxes >= 10 && boxes <= 40 && SEED.test(pageText(6000))) || (!!area && SEED.test([attr(area, "placeholder"), attr(area, "aria-label"), attr(area, "name"), textOf(E.closest.call(area, "form") || area.parentElement || area, 400)].join(" ")));
    if (!pwd && !card && !otp && !seed && !email) return null;
    const first = pwd || card || otp || email;
    const form = first && E.closest.call(first, "form");
    const act = form ? attr(form, "action") : "";
    const assets = [], links = {};
    let n = 0;
    for (const x of all("img[src],link[rel~=icon][href],link[rel=stylesheet][href],script[src]")) { if (n++ > 250) break; const h = hostOf(attr(x, "src") || attr(x, "href")); if (h && h !== location.hostname) assets.push(h); }
    n = 0;
    for (const a of all("a[href]")) { if (n++ > 300) break; const h = hostOf(attr(a, "href")); if (h) links[h] = (links[h] || 0) + 1; }
    // Fausse barre d'adresse dessinée dans la page (« browser in the browser »)
    const bars = [], body = q("body");
    if (body && (pwd || email)) {
      const w = D.createTreeWalker.call(doc, body, NodeFilter.SHOW_TEXT);
      for (let i = 0; i < 2500 && bars.length < 6 && w.nextNode(); i++) {
        const t = w.currentNode.data.trim();
        if (t.length < 12 || t.length > 160 || !/^(?:https:\/\/)?[a-z0-9-]+(?:\.[a-z0-9-]+)+\/\S*$/i.test(t)) continue;
        const p = w.currentNode.parentElement;
        if (p && !E.closest.call(p, "a,code,pre,script,style,textarea,li,td,article,p")) bars.push(t.slice(0, 160));
      }
      for (const x of qa("input[readonly],input[disabled]")) { const v = attr(x, "value"); if (/^https:\/\/[a-z0-9.-]+\//i.test(v) && bars.length < 8) bars.push(v.slice(0, 160)); }
    }
    const top = Object.entries(links).sort((a, b) => b[1] - a[1]).slice(0, 25);
    const site = q('meta[property="og:site_name"]');
    let action = "";
    try { if (act) action = new URL(act, location.href).href.slice(0, 500); } catch {}
    return {
      title: String(titleOf.call(doc) || "").slice(0, 200), site: site ? attr(site, "content").slice(0, 100) : "",
      heads: uniq(all("h1,h2").slice(0, 6).map((x) => textOf(x, 120)), 4), alts: uniq(all("img[alt]").slice(0, 12).map((x) => attr(x, "alt").slice(0, 80)), 6),
      buttons: uniq(all("button,input[type=submit]").slice(0, 8).map((x) => (textOf(x, 40) || attr(x, "value").slice(0, 40))), 6),
      pwd: pwd ? 1 : 0, card: !!card, otp: !!otp, email: !!email, seed, action,
      assets: uniq(assets, 60), links: Object.fromEntries(top), bars, path: location.pathname.slice(0, 300), insecure: location.protocol === "http:"
    };
  }

  let lastSig = "", muted = false, busy = false, again = false, known = false; // known : site très connu, plus rien à surveiller ici
  async function check() {
    if (muted || known) return;
    if (busy) { again = true; return; } // l'âge du site est encore demandé au registre : la page sera relue juste après
    let f = null;
    try { f = collect(); } catch { return; }
    if (!f) return;
    const sig = JSON.stringify([location.href, f.title, f.pwd, f.card, f.otp, f.seed, f.email, f.heads, f.action]);
    if (sig === lastSig) return;
    lastSig = sig; busy = true;
    const r = await send({ type: "page:check", f });
    busy = false;
    if (r && r.known) known = true;
    if (again) { again = false; setTimeout(check, 50); }
    if (!r || r.level !== "warn" || muted) return;
    if (!TOP) return; // dans un cadre, l'extension prévient la page principale
    muted = true;
    showPageWarning(r);
  }
  async function showPageWarning(r) {
    const act = await panel({
      tone: "warn", title: r.brand ? `Est-ce vraiment ${r.brand} ?` : "Prudence avant de saisir vos identifiants", text: "Vérifiez l’adresse avant de taper un mot de passe, un code ou un numéro de carte.", list: r.reasons || [],
      buttons: [{ id: "ok", text: "Je connais ce site", cls: "quiet" }, LEAVE]
    });
    if (act === "leave") leave(); else if (act === "ok") send({ type: "page:dismiss" });
  }

  // ================= 4. Liens trompeurs =================
  const FILES = /\.(?:md|py|sh|rs|zip|mov|pl|so|ps|js|ts|json|txt|html?|php|java|cc|app|exe|bat|cfg|ini|conf|yml|yaml|xml|css|pdf|docx?|xlsx?|png|jpe?g|gif|mp[34])$/i;
  function shownHost(a) {
    const t = textOf(a, 260);
    const m = /^[«"'(<]?(?:(https?:\/\/)|(www\.))?((?:[a-z0-9-]{1,63}\.)+[a-z]{2,24})(?::\d+)?(?:[/?#]\S*)?[»"')>.]?$/i.exec(t);
    if (!m || (!m[1] && !m[2] && FILES.test(m[3]))) return "";
    return ((m[2] ? "www." : "") + m[3]).toLowerCase();
  }
  const passing = new WeakSet();
  // Rejoue le clic à l'identique : Ctrl+clic et clic du milieu ouvrent toujours un nouvel onglet
  function replay(a, e) {
    const middle = e.type === "auxclick";
    passing.add(a);
    try { a.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, composed: true, view: win, detail: 1, ctrlKey: e.ctrlKey || middle, metaKey: e.metaKey, shiftKey: e.shiftKey, altKey: e.altKey })); } finally { setTimeout(() => passing.delete(a), 300); }
  }
  const onClick = (e) => {
    const a = e.composedPath().find((n) => n instanceof HTMLAnchorElement && attr(n, "href")) || null;
    if (e.isTrusted) afterClick();
    if (!a || e.defaultPrevented || (e.type === "auxclick" ? e.button !== 1 : e.button !== 0)) return;
    if (stopApp(attr(a, "href"))) { e.preventDefault(); e.stopImmediatePropagation(); return; }
    if (!e.isTrusted || passing.has(a)) return;
    const target = hostOf(attr(a, "href"));
    if (!target || target === location.hostname) return;
    const shown = shownHost(a);
    if (!shown) return;
    const s = shown.replace(/^www\./, ""), t = target.replace(/^www\./, "");
    if (s === t || t.endsWith("." + s) || s.endsWith("." + t)) return;
    e.preventDefault(); e.stopImmediatePropagation();
    const href = new URL(attr(a, "href"), location.href).href;
    const slow = new Promise((r) => setTimeout(() => r({ ok: true }), 1500)); // l'extension ne répond pas : ne pas bloquer la navigation
    Promise.race([send({ type: "link:check", shown: s, href }), slow]).then(async (r) => {
      if (!r || r.ok !== false) { replay(a, e); return; }
      const act = await panel({
        mode: "modal", tone: "bad", title: "Ce lien ne mène pas où il le dit", text: "Le texte du lien affiche une adresse, mais il en ouvre une autre. C’est une méthode classique d’hameçonnage dans les messages.",
        list: [`Adresse affichée : ${r.shown}`, `Adresse réelle : ${r.target}`, ...(r.reasons || []).slice(0, 2)], buttons: [{ id: "go", text: "Ouvrir quand même", cls: "quiet" }, { id: "stay", text: "Ne pas ouvrir", cls: "main" }]
      });
      if (act === "go") replay(a, e);
    });
  };

  // ================= 5. Arnaques reconnues à leur texte : faux support, fausse vérification, fausse mise à jour =================
  const HINT = new RegExp(["(?:votre|your|this|cet)\\s+(?:ordinateur|pc|computer|windows|device|appareil|mac|syst|phone|navigateur|browser)", "(?:microsoft|windows|apple)\\s+(?:support|defender|security|technic)", "(?:support|assistance|sécurité)[^.]{0,20}(?:microsoft|windows|apple)",
    "sur\\s*[«\"“'\\s]*autoriser", "(?:click|press|tap)\\s+(?:on\\s+)?[“\"'\\s]*allow", "(?:win(?:dows)?|⊞|logo)\\s*(?:key|touche)?\\s*(?:\\+|et|and|puis|then)\\s*[«\"'(\\[]?\\s*[rx]\\b", "terminal|spotlight", "(?:mise à jour|mettre à jour|mettez à jour|update|obsol|out ?dated|out of date)[^.]{0,40}(?:chrome|navigateur|browser|firefox|edge|flash)", "(?:chrome|navigateur|browser|firefox|edge|flash)[^.]{0,40}(?:mise à jour|mettre à jour|à jour|update|obsol|out ?dated|out of date)"].join("|"), "i");
  let scamSeen = "";
  // Ce qui est posé devant la page (fenêtre superposée) : c'est là qu'un site piraté affiche la fausse mise à jour
  function frontText() {
    let n = D.elementFromPoint.call(doc, win.innerWidth / 2, win.innerHeight / 2);
    for (let i = 0; n && i < 15; i++, n = n.parentElement) {
      if (n === q("body") || n === q("html")) return "";
      if (getComputedStyle(n).position !== "fixed") continue;
      const r = E.getBoundingClientRect.call(n);
      if (r.width * r.height > win.innerWidth * win.innerHeight * 0.12) return pageText(3000, 600, n);
    }
    return "";
  }
  async function scanScam() {
    if (known || muted || (!TOP && (win.innerWidth < 380 || win.innerHeight < 260))) return;
    const front = frontText(), text = front + " " + pageText(9500), full = !!fullOf.call(doc);
    if (!HINT.test(text)) return;
    const sig = [text.length, text.slice(0, 200), text.slice(-200), front.length, full].join("|");
    if (sig === scamSeen) return;
    scamSeen = sig;
    const official = [...qa("a[href]")].slice(0, 200).some((a) => /(?:^|\.)(?:google|mozilla|microsoft|apple|opera|brave|vivaldi)\.(?:com|org)$|browsehappy|outdatedbrowser|browser-update\.org|whatismybrowser/.test(hostOf(attr(a, "href"))));
    const r = await send({ type: "scam:check", text, front, full, official });
    if (r && r.known) known = true;
    if (!r || !r.kind || r.left || !TOP) return;
    showScam(r);
  }
  async function showScam(r) {
    if (muted) return;
    muted = true;
    if (fullOf.call(doc)) { try { await doc.exitFullscreen(); } catch {} }
    const act = await panel({ tone: "bad", title: { notif: "Fausse vérification", update: "Fausse mise à jour" }[r.kind] || "Probable arnaque au faux support", list: r.reasons || [], buttons: [{ id: "ok", text: "Ignorer", cls: "quiet" }, LEAVE] });
    if (act === "leave") leave(); else if (act === "ok") send({ type: "page:dismiss" });
  }

  // ================= Déclencheurs =================
  const later = (ms) => setTimeout(() => { check(); scanScam(); }, ms);
  let focusTimer = 0, clickTimer = 0, clicks = 0;
  const onFocus = (e) => {
    let n = e.target;
    if (!(n instanceof HTMLInputElement)) { for (let i = 0; n && i < 6; i++) { const z = addZone(n); if (!z) break; n = z.activeElement; } } // champ rangé dans un « shadow DOM »
    if (n instanceof HTMLInputElement && !focusTimer) focusTimer = setTimeout(() => { focusTimer = 0; check(); }, 120);
  };
  const afterClick = () => { if (!known && !clickTimer && clicks++ < 25) clickTimer = setTimeout(() => { clickTimer = 0; check(); scanScam(); }, 900); }; // la suite du piège apparaît souvent après un clic
  const onFull = () => { if (fullOf.call(doc)) setTimeout(scanScam, 200); };
  const onLeave = (e) => { if (leaving) e.stopImmediatePropagation(); };
  // document.open() efface tous les écouteurs de la page : ils sont remis dès que le document change (sans effet s'ils sont déjà là)
  function arm() {
    listen.call(win, "click", onClick, true); listen.call(win, "auxclick", onClick, true); listen.call(win, "copy", onCopy, true); listen.call(win, "cut", onCopy, true);
    listen.call(win, "beforeunload", onLeave, true); listen.call(doc, "focusin", onFocus, true); listen.call(doc, "fullscreenchange", onFull);
  }
  arm();
  let root = q("html"), started = false;
  new MutationObserver(() => { arm(); const r = q("html"); if (r !== root) { root = r; if (started) { lastSig = scamSeen = ""; later(250); later(1500); } } }).observe(doc, { childList: true });
  const start = () => { started = true; later(150); later(1800); };
  if (doc.readyState === "loading") listen.call(doc, "DOMContentLoaded", start, { once: true }); else start();
  listen.call(win, "load", () => later(700), { once: true });

  // Messages de l'extension
  try {
    chrome.runtime.onMessage.addListener((m, sender, reply) => {
      if (!m) return;
      if (m.type === "guard:leaving") { goAway(); return; }
      if (!TOP) return;
      if (m.type === "guard:panel") { draw(m.spec).then((act) => reply({ act })); return true; }
      if (m.type === "guard:warn" && !muted) { muted = true; showPageWarning(m); }
      if (m.type === "guard:scam") showScam(m);
      if (m.type === "guard:alert") panel({ tone: "bad", title: String(m.title || ""), text: String(m.text || ""), list: m.list || [], buttons: [{ id: "ok", text: "Fermer", cls: "quiet" }, LEAVE] }).then((x) => { if (x === "leave") leave(); });
    });
  } catch {}
})();
