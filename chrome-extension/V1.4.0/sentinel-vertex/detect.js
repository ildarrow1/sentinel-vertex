// Sentinel Vertex : reconnaît une commande piégée (« ClickFix », faux CAPTCHA, faux support).
// L'attaque : une page place en douce une commande dans le presse-papiers, puis demande d'appuyer sur Windows+R et Ctrl+V.
// Fonction pure, fournie sous le nom svDetectCommand(texte) :
//  - à guard.js, dans l'espace isolé de l'extension : la page ne peut ni la lire, ni la modifier, ni la détourner ;
//  - au service worker et au tableau de bord (fichiers à télécharger, menu clic droit, outil « commande »).
(() => {
  "use strict";
  if (globalThis.svDetectCommand) return;

  // ---------- Détection (fonction pure) : null, ou { level: "critical" | "warn", why: [...], lure } ----------
  // Chaque règle est une liste de critères simples qui doivent TOUS être présents. Pas de « .* » enchaînés : le temps de calcul
  // reste proportionnel à la longueur du texte, même si une page fournit un texte conçu pour tout ralentir.
  const PS = /\b(?:powershell|pwsh)\b/, EXEC = /\b(?:iex|invoke-expression)\b/, URL_ = /https?:\/\//, UNC = /\\\\\w/;
  const GET = /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer|downloadstring|downloadfile)\b|net\.webclient/;
  const PIPE_SH = /\|\s?(?:sudo\s)?(?:-\S{1,20}\s){0,3}(?:ba|z|da|fi)?sh\b/;
  const PUBLIC_IP = /https?:\/\/(?!10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}\b/;
  const SHELL = /\b(?:powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil|bitsadmin|curl|wget|bash|zsh|sh|osascript|python3?|wt|conhost|forfiles|pcalua|finger|nslookup|iex|irm|iwr|invoke-\w{1,30}|start-process)\b/;
  const RULES = [
    // --- Toujours suspect, quel que soit le site
    ["critical", "Lance une page distante avec les droits d’un programme (mshta)", /\bmshta(?:\.exe)?["']?\s["']?[^\s"']/],
    ["critical", "Ouvre PowerShell dans une fenêtre cachée", PS, /\s[-/]w(?:i\w{0,10})?\s["']?(?:h\w{0,6}|1|mi\w{0,8}|2)\b/],
    ["critical", "Exécute une commande PowerShell encodée pour être illisible", PS, /\s[-/]e(?:c|n\w{0,14})?\s["']?[a-z0-9+/=]{16,}/],
    ["critical", "Exécute une commande sans fenêtre visible (conhost)", /\bconhost\b/, /\s--headless\b/],
    ["critical", "Récupère une commande sur un serveur distant (finger)", /\bfinger(?:\.exe)?\s[^\s@]{0,200}@\S/],
    ["critical", "Récupère une commande cachée dans une réponse DNS", /\b(?:nslookup|resolve-dnsname)\b/, /\b(?:iex|invoke-expression|findstr)\b|\bfor \/f\b|\|\s?(?:cmd|powershell|bash|sh)\b/],
    ["critical", "Charge un programme distant (rundll32)", /\brundll32(?:\.exe)?\s["']?(?:\\\\|https?:|javascript:|[^\s,]{1,200},\s?#\d)/],
    ["critical", "Charge un script distant (regsvr32)", /\bregsvr32\b/, /\/i:\s?["']?(?:https?:|\\\\)|\bscrobj\b/],
    ["critical", "Installe en silence un programme venu d’Internet (msiexec)", /\bmsiexec\b/, /https?:\/\/|\\\\\w/, /\s[-/]q/],
    ["critical", "Télécharge ou décode un programme en détournant un outil de Windows (certutil)", /\bcertutil\b/, /\s[-/]urlcache\b|\s[-/]decode(?:hex)?\s[^\n]{0,240}\.(?:exe|dll|bat|cmd|ps1|vbs|js|msi|scr|hta)\b/],
    ["critical", "Télécharge un programme en détournant un outil de Windows (bitsadmin)", /\bbitsadmin\b/, /\s\/(?:transfer|addfile)\b/],
    ["critical", "Lance un programme par un intermédiaire pour échapper aux protections", /\b(?:forfiles|pcalua)\b/, /\s[-/][ac]\b/],
    ["critical", "Exécute un fichier depuis un serveur distant (WebDAV)", /\\\\[\w.-]{1,200}(?:@(?:ssl|\d{2,5})(?:@\d{1,5})?\\|\\davwwwroot\b)/],
    ["critical", "Connecte un dossier distant puis en exécute le contenu (WebDAV)", /\bnet\s?(?:\.exe\s)?use\b/, URL_, /(?:&&?|;|\|)\s?["']?(?:[a-z]:\\|[a-z]:\s|\\\\|start\b|cmd\b|powershell\b|call\b|rundll32\b|mshta\b)/],
    ["critical", "Exécute un fichier depuis un partage réseau distant", /\b(?:cmd|start|explorer|powershell|wscript|cscript|call)\b/, /(?:^|["'\s;&|(])\\\\[\w.-]{1,200}\\[^\s"']{1,300}\.(?:exe|dll|js|jse|vbs|vbe|bat|cmd|ps1|lnk|hta|msi|scr)\b/],
    ["critical", "Commande découpée en morceaux pour être illisible", /\bcmd\b/, /\s\/v/, /![\w#$]{1,40}(?::~[-\d,]{1,12})?!/],
    ["critical", "Exécute ce qui se trouve dans le presse-papiers", /\bget-clipboard\b/, EXEC],
    ["critical", "Télécharge un programme dans un dossier temporaire puis l’exécute", GET, /%(?:temp|tmp|appdata|localappdata|public|programdata)%|\$env:(?:temp|tmp|appdata|localappdata|public|programdata)/,
      /(?:&&?|;|\|)\s?(?:(?:start|call|cmd|powershell|wscript|cscript|mshta|rundll32|saps|start-process)\b|["']?[%$][^\s"']{1,200}\.(?:exe|bat|cmd|vbs|js|msi|scr)\b)/],
    ["critical", "Lance une commande réduite ou cachée", /\bcmd(?:\.exe)?\s\/[ck]\b/, /\bstart\s(?:""\s)?\/(?:min|b)\b/, /\b(?:powershell|curl|mshta|iwr|irm)\b|https?:/],
    ["critical", "Script macOS qui télécharge un programme ou demande votre mot de passe", /\bosascript\b/, /do shell script|\bcurl\b|\bpassword\b|hidden answer/],
    ["critical", "Décode puis exécute une commande cachée (base64)", /\bbase64\s(?:-d|--decode)\b/, PIPE_SH],
    ["critical", "Exécute un script venant d’une adresse IP brute", /\b(?:curl|wget)\b/, PUBLIC_IP, PIPE_SH],
    ["critical", "Télécharge et exécute un programme depuis une adresse IP brute", GET, PUBLIC_IP, /\b(?:iex|invoke-expression|start-process|saps)\b|\bstart\s/],
    ["critical", "Désactive la protection de macOS puis lance un programme", /\bxattr\s-\w{0,6}[cd]/, /(?:&&|;)\s?(?:open|chmod|sudo|\.\/)/],
    ["critical", "Exécute du code Python téléchargé ou masqué", /\bpython3?(?:\.exe)?\s-c\b/, /\b(?:exec|eval)\s?\(/, /urlopen|requests\.get|b64decode/],
    ["critical", "Vole votre session (code à coller dans la console du navigateur)", /webpackchunkdiscord_app/],
    ["critical", "Vole votre session (code à coller dans la console du navigateur)", /document\.cookie|\blocalstorage\b/, /discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot/],
    ["critical", "Désactive votre antivirus", /\b(?:add|set)-mppreference\b/, /-(?:exclusion|disable)/],
    ["critical", "Désactive votre pare-feu", /\bnetsh\sadvfirewall\b/, /\bstate\soff\b/],
    // --- Dépend du site : c'est aussi la façon normale d'installer certains outils de développement
    ["warn", "Télécharge un script et l’exécute aussitôt (PowerShell)", EXEC, GET],
    ["warn", "Télécharge un script et l’exécute aussitôt (terminal)", /\b(?:curl|wget)\b/, PIPE_SH],
    ["warn", "Télécharge un script et l’exécute aussitôt (terminal)", /\b(?:ba|z)?sh\s(?:-\w{1,4}\s)?["']?(?:\$\(|<\()\s?(?:curl|wget)\b/],
    ["warn", "Commande PowerShell masquée", /\bfrombase64string\b|\[char\]\s?\(?\d|-bxor\b|\[scriptblock\]::create/, /\b(?:powershell|pwsh|iex|invoke-expression)\b|-join\b/],
    ["warn", "Installe un programme venu d’Internet (msiexec)", /\bmsiexec\b/, /https?:\/\/|\\\\\w/],
    ["warn", "Installe un programme qui se relance à chaque démarrage", /\bschtasks\b/, /\s\/create\b/],
    ["warn", "Installe un programme qui se relance à chaque démarrage", /\breg(?:\.exe)?\sadd\b/, /\\run\b/],
    ["warn", "Efface des données", /\brm\s-(?=[a-z]{0,6}r)[a-z]{1,6}\s(?:--no-preserve-root\s)?(?:\/|~|\$home)(?:\s|$|\*)|\bdd\sif=\S{1,200}\sof=\/dev\/|\bmkfs\.|\bformat\sc:|\bvssadmin\sdelete\b/]
  ];
  // Phrase de fausse vérification cachée DERRIÈRE la commande (commentaire, « echo »...) : dans la petite fenêtre « Exécuter »,
  // c'est la seule partie visible. Une adresse d'API contenant « verification » ou « captcha » n'a rien d'anormal.
  const NOTE = /(?:^|[\s"';&|)])(?:#|::|rem\s|<#|[✅☑✔]|echo\s|write-(?:host|output)\s|title\s)/g;
  const LURE = /captcha|not a robot|pas un robot|(?:you are|i am|i'm|[eê]tes|suis|prove|verify)[^\n]{0,24}\bhuman|human (?:verif|check)|v[eé]rif\w*[^\n]{0,24}humain|humain\w*[^\n]{0,16}v[eé]rif|cloudflare (?:ray|verif|security|captcha|turnstile|protection)|\bray[\s-]?id\b|security check|contr[oô]le de s[eé]curit[eé]|guest access|v[eé]rification\s*(?:id\b|uid\b|hash\b|n[°o]\b|r[eé]ussie|success|complete)/;
  const RUNNER = /\b(?:cmd|powershell|pwsh|mshta|curl|wget|iwr|irm|bash|sh|zsh|msiexec|rundll32|wscript|cscript|conhost|osascript|finger|nslookup)\b/;
  const START = /^\W*(?:[a-z]:\\\S{1,120}\\)?(?:powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|msiexec|conhost|wt|curl|wget|bash|sh|zsh|iex|irm|iwr|osascript|python3?)(?:\.exe)?(?=["'\s])/i;

  const normalize = (raw) => raw.normalize("NFKC")
    .replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad]/g, "") // caractères invisibles
    .replace(/\^(?=\S)/g, "")                                                             // cmd : p^ow^er^shell
    .replace(/`(?=\w)/g, "")                                                              // PowerShell : i`e`x
    .replace(/[^\S\n]+/g, " ").replace(/\\\n/g, " ")
    .replace(/(["'])\1(?=\w)/g, "")                                                       // po""wershell
    .replace(/(["']) ?\+ ?\1/g, "")                                                       // 'ie'+'x'
    .toLowerCase();

  function scan(cut) {
    const line = normalize(cut).replace(/\n+/g, " ; ");
    const shell = SHELL.test(line);
    if (!shell && !/webpackchunk|localstorage|document\.cookie|\brm -|\bmkfs|\bdd if|\bxattr|\bnet use|\bschtasks|\breg(?:\.exe)? add|mppreference|\bnetsh|\\\\/.test(line)) return null;
    const why = [];
    let level = "";
    for (const [lv, text, ...need] of RULES) {
      if (level === "critical" && lv === "warn") break;       // les règles « critical » sont en premier
      if (!need.every((re) => re.test(line))) continue;
      level ||= lv;
      if (!why.includes(text)) why.push(text);
    }
    // Commande accompagnée d'une phrase de vérification, d'un faux chemin de fichier ou d'une longue suite d'espaces : piège certain
    let lure = false;
    if (shell) for (const at of [...line.slice(0, 9000).matchAll(NOTE)].slice(0, 12)) {
      const body = line.slice(0, at.index);
      if (RUNNER.test(body) && (why.length > 0 || URL_.test(body) || UNC.test(body)) && LURE.test(line.slice(at.index, at.index + 400))) { lure = true; break; }
    }
    const rows = shell ? cut.split("\n").filter((l) => START.test(l)) : [];
    const fakePath = rows.some((l) => /# ?["']?[a-z]:\\[^\n#]{1,240}\.(?:docx?|pdf|xlsx?|pptx?|txt)\b/i.test(l));
    const padded = rows.some((l) => /\S[^\S\n]{40,}\S/.test(l.replace(/^\W*\S+\s+/, ""))) && (why.length > 0 || URL_.test(line));
    if (lure) { level = "critical"; why.unshift("Commande déguisée en vérification « je ne suis pas un robot »"); }
    if (padded) { level = "critical"; why.push("Le début de la commande est caché par une longue suite d’espaces"); }
    if (fakePath) { level = "critical"; why.push("La commande est déguisée en chemin de fichier"); }
    return level ? { level, why, lure: lure || padded || fakePath } : null;
  }

  // Texte long : examiné par tranches qui se chevauchent. Une commande noyée au milieu de 50 pages est trouvée quand même,
  // et deux mots sans rapport, à des pages d'écart, ne forment pas une fausse alerte.
  const WHOLE = 6000, SLICE = 4000, STEP = 2500, MAX = 200000;
  function detect(raw) {
    if (typeof raw !== "string" || raw.length < 8) return null;
    if (raw.length <= WHOLE) return scan(raw);
    let best = null;
    for (let i = 0; i < Math.min(raw.length, MAX); i += STEP) {
      const r = scan(raw.slice(i, i + SLICE));
      if (r && r.level === "critical") return r;
      best ||= r;
    }
    return best;
  }

  globalThis.svDetectCommand = detect;
})();
