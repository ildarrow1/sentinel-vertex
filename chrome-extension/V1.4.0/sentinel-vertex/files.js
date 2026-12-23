// Analyse d'un fichier à télécharger : vrai type (signature), nom, contenu des archives, macros, faux installeurs. Fonctions pures.
import { SOFTWARE } from "./brands.js";
const R = { ok: 0, info: 1, warn: 2, critical: 3 };
const words = (s) => new Set(s.split(" "));

// Programmes, scripts, et formats qui lancent quelque chose à l'ouverture
export const PROGRAM_EXT = words("exe com scr pif cpl dll ocx sys msi msp mst msix msixbundle appx appxbundle appinstaller application jar jnlp apk xapk apkm ipa dmg pkg mpkg app deb rpm run bin appimage crx xpi");
export const SCRIPT_EXT = words("bat cmd ps1 psm1 psd1 vbs vbe js jse mjs wsf wsh wsc ws sct hta reg inf sh bash zsh command py pyw rb pl ahk au3 scpt applescript desktop");
const DISK_EXT = words("iso img vhd vhdx udf");
const MACRO_EXT = words("docm dotm xlsm xltm xlsb pptm potm ppsm xlam ppam");
// Formats presque jamais échangés honnêtement et qui exécutent du code au double-clic
const TRAP_EXT = words("lnk scf pif vbe jse wsf wsh wsc sct hta library-ms search-ms searchconnector-ms settingcontent-ms diagcab diagcfg gadget");
const OTHER_RISK = words("chm hlp msc url website iqy slk xll wll one onepkg rdp mht mhtml theme themepack");
export const EXEC_EXT = new Set([...PROGRAM_EXT, ...SCRIPT_EXT, ...TRAP_EXT]);
export const RISKY_EXT = new Set([...EXEC_EXT, ...DISK_EXT, ...MACRO_EXT, ...OTHER_RISK]);

export const extOf = (name) => (String(name).toLowerCase().replace(/[\s.]+$/, "").match(/\.([a-z0-9][a-z0-9-]{0,17})$/) || [])[1] || "";

// Ce que l'utilisateur doit savoir du format, même si rien d'anormal n'est détecté
export function extNote(ext) {
  if (!ext) return "";
  if (TRAP_EXT.has(ext)) return `Un fichier « .${ext} » lance un programme au double-clic et ne sert presque jamais à partager un document.`;
  if (DISK_EXT.has(ext)) return "Image disque : les programmes qu’elle contient échappent à l’avertissement habituel de Windows.";
  if (MACRO_EXT.has(ext)) return "Document avec macros : n’activez jamais les macros d’un fichier que vous n’attendiez pas.";
  if (SCRIPT_EXT.has(ext)) return `Un script « .${ext} » s’exécute avec tous vos droits. Ne l’ouvrez que si vous savez ce qu’il fait.`;
  if (PROGRAM_EXT.has(ext)) return "Ce fichier est un programme. Ne l’autorisez que s’il vient du site officiel.";
  if (OTHER_RISK.has(ext)) return `Le format « .${ext} » peut ouvrir une connexion ou lancer une commande.`;
  return "";
}

const EXPECT = {
  pdf: ["pdf"], jpg: ["jpeg"], jpeg: ["jpeg"], png: ["png"], gif: ["gif"], webp: ["webp"], tif: ["tiff"], tiff: ["tiff"],
  mp3: ["mp3"], mp4: ["mp4"], m4a: ["mp4"], m4v: ["mp4"], mov: ["mp4"], mkv: ["mkv"], webm: ["mkv"], ogg: ["ogg"], wav: ["wav"], avi: ["avi"], flac: ["flac"],
  doc: ["ole", "rtf"], xls: ["ole"], ppt: ["ole"], msg: ["ole"], docx: ["zip"], xlsx: ["zip"], pptx: ["zip"], odt: ["zip"], ods: ["zip"], odp: ["zip"], epub: ["zip"], zip: ["zip"],
  rar: ["rar"], "7z": ["7z"], gz: ["gzip"], tgz: ["gzip"], bz2: ["bzip2"], xz: ["xz"], rtf: ["rtf"],
  txt: ["text", "html"], csv: ["text"], log: ["text"], json: ["text"], xml: ["text", "html"], html: ["text", "html"], htm: ["text", "html"], css: ["text"], md: ["text", "html"], svg: ["text", "html"]
};
const ARCHIVES = new Set(["zip", "rar", "7z", "gzip", "bzip2", "xz", "cab"]);
const IMAGES = new Set(["png", "jpeg", "gif", "webp", "tiff"]);
const MEDIA_EXT = words("pdf jpg jpeg png gif webp mp3 mp4 txt csv doc xls ppt mov mkv webm ogg rtf log json md wav avi flac");

const SIGS = [
  ["pe", "exécutable Windows (MZ)", true, [0x4d, 0x5a]],
  ["elf", "exécutable Linux (ELF)", true, [0x7f, 0x45, 0x4c, 0x46]],
  ["macho", "exécutable macOS (Mach-O)", true, [0xfe, 0xed, 0xfa, 0xce]],
  ["macho", "exécutable macOS (Mach-O)", true, [0xfe, 0xed, 0xfa, 0xcf]],
  ["macho", "exécutable macOS (Mach-O)", true, [0xce, 0xfa, 0xed, 0xfe]],
  ["macho", "exécutable macOS (Mach-O)", true, [0xcf, 0xfa, 0xed, 0xfe]],
  ["java", "programme Java ou Mach-O universel", true, [0xca, 0xfe, 0xba, 0xbe]],
  ["lnk", "raccourci Windows (.lnk) pouvant lancer un programme", true, [0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0]],
  ["script", "script exécutable (#!)", true, [0x23, 0x21]],
  ["pdf", "document PDF", false, [0x25, 0x50, 0x44, 0x46, 0x2d]],
  ["png", "image PNG", false, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]],
  ["jpeg", "image JPEG", false, [0xff, 0xd8, 0xff]],
  ["gif", "image GIF", false, [0x47, 0x49, 0x46, 0x38]],
  ["tiff", "image TIFF", false, [0x49, 0x49, 0x2a, 0x00]],
  ["tiff", "image TIFF", false, [0x4d, 0x4d, 0x00, 0x2a]],
  ["zip", "archive ZIP (ou document Office, JAR, APK)", false, [0x50, 0x4b, 0x03, 0x04]],
  ["zip", "archive ZIP vide", false, [0x50, 0x4b, 0x05, 0x06]],
  ["rar", "archive RAR", false, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07]],
  ["7z", "archive 7-Zip", false, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]],
  ["gzip", "archive GZIP", false, [0x1f, 0x8b]],
  ["bzip2", "archive BZIP2", false, [0x42, 0x5a, 0x68]],
  ["xz", "archive XZ", false, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]],
  ["cab", "archive CAB (peut contenir un installeur)", false, [0x4d, 0x53, 0x43, 0x46]],
  ["ole", "ancien document Office ou installeur MSI", false, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]],
  ["rtf", "document RTF", false, [0x7b, 0x5c, 0x72, 0x74]],
  ["onenote", "bloc-notes OneNote", false, [0xe4, 0x52, 0x5c, 0x7b, 0x8c, 0xd8, 0xa7, 0x4d]],
  ["chm", "aide Windows compilée (.chm) pouvant lancer une commande", true, [0x49, 0x54, 0x53, 0x46]],
  ["crx", "extension Chrome", true, [0x43, 0x72, 0x32, 0x34]],
  ["vhdx", "disque virtuel VHDX", false, [0x76, 0x68, 0x64, 0x78, 0x66, 0x69, 0x6c, 0x65]],
  ["mkv", "vidéo Matroska/WebM", false, [0x1a, 0x45, 0xdf, 0xa3]],
  ["ogg", "média Ogg", false, [0x4f, 0x67, 0x67, 0x53]],
  ["flac", "audio FLAC", false, [0x66, 0x4c, 0x61, 0x43]],
  ["mp3", "audio MP3", false, [0x49, 0x44, 0x33]]
];
const startsWith = (b, sig, off = 0) => sig.every((v, i) => b[off + i] === v);

export function sniffBytes(bytes) {
  const b = bytes;
  if (!b || !b.length) return null;
  for (const [kind, label, exec, sig] of SIGS) {
    if (!startsWith(b, sig)) continue;
    if (kind === "pe") {
      const at = b.length >= 0x40 ? (b[0x3c] | (b[0x3d] << 8) | (b[0x3e] << 16) | (b[0x3f] << 24)) >>> 0 : 0;
      const pe = at > 0 && at + 4 <= b.length && startsWith(b, [0x50, 0x45, 0, 0], at);
      // « MZ » suffit pour bloquer un faux document, mais un simple texte commençant par ces lettres n'est pas un programme
      if (!pe && looksText(b)) break;
      return { kind, label: pe ? "exécutable Windows (PE)" : label, exec };
    }
    return { kind, label, exec };
  }
  if (b.length >= 12 && startsWith(b, [0x52, 0x49, 0x46, 0x46])) {
    if (startsWith(b, [0x57, 0x45, 0x42, 0x50], 8)) return { kind: "webp", label: "image WebP", exec: false };
    if (startsWith(b, [0x57, 0x41, 0x56, 0x45], 8)) return { kind: "wav", label: "audio WAV", exec: false };
    if (startsWith(b, [0x41, 0x56, 0x49, 0x20], 8)) return { kind: "avi", label: "vidéo AVI", exec: false };
  }
  if (b.length >= 12 && startsWith(b, [0x66, 0x74, 0x79, 0x70], 4)) return { kind: "mp4", label: "vidéo ou audio MP4/MOV", exec: false };
  if (b.length >= 0x8006 && startsWith(b, [0x43, 0x44, 0x30, 0x30, 0x31], 0x8001)) return { kind: "iso", label: "image disque (ISO)", exec: false };
  if (b.length >= 2 && b[0] === 0xff && (b[1] & 0xe0) === 0xe0 && b[1] !== 0xfe && b[1] !== 0xff) return { kind: "mp3", label: "audio MP3", exec: false };
  if (looksText(b)) {
    const txt = textOf(b, 1024).trimStart().toLowerCase();
    if (/^(?:<!--[\s\S]*?-->\s*)*(?:<!doctype html|<html|<head|<body|<script)/.test(txt)) return { kind: "html", label: "page web (HTML)", exec: false };
    return { kind: "text", label: "texte brut", exec: false };
  }
  return { kind: "unknown", label: "format non reconnu", exec: false };
}
function looksText(b) {
  const utf16 = (b[0] === 0xff && b[1] === 0xfe) || (b[0] === 0xfe && b[1] === 0xff);
  if (utf16) return true;
  const head = b.subarray(0, Math.min(b.length, 512));
  let bad = 0;
  for (const v of head) if (v < 9 || (v > 13 && v < 32 && v !== 27)) bad++;
  return bad / head.length <= 0.02;
}
function textOf(b, max = 1 << 20) {
  const enc = b[0] === 0xff && b[1] === 0xfe ? "utf-16le" : b[0] === 0xfe && b[1] === 0xff ? "utf-16be" : "utf-8";
  return new TextDecoder(enc, { fatal: false }).decode(b.subarray(0, max));
}
const latinOf = (b) => (b ? new TextDecoder("latin1").decode(b) : "");

export function dataUrlBytes(url, max = 65536) {
  const m = /^data:([^,]*),([\s\S]*)$/.exec(url);
  if (!m) return null;
  try {
    if (/;base64\s*$/i.test(m[1])) {
      const clean = decodeURIComponent(m[2].slice(0, max * 2)).replace(/\s+/g, "").slice(0, Math.ceil(max / 3) * 4);
      return Uint8Array.from(atob(clean.slice(0, clean.length - (clean.length % 4))), (c) => c.charCodeAt(0));
    }
    return new TextEncoder().encode(decodeURIComponent(m[2].slice(0, max * 3).replace(/%[0-9a-f]?$/i, ""))).subarray(0, max);
  } catch { return null; }
}

const DOC_WORDS = /(?:^|[^a-z])(?:facture|invoice|devis|bon[ _-]?de[ _-]?commande|commande|releve|relevé|contrat|document|scan(?:ne)?|paiement|payment|receipt|recu|reçu|amende|colis|livraison|cv|resume|salaire|bulletin|fiche[ _-]?de[ _-]?paie|convocation|attestation|photo|image|img|video)(?:[^a-z]|$)/i;
const DOUBLE_EXT = /\.(pdf|docx?|xlsx?|pptx?|odt|rtf|jpe?g|png|gif|txt|csv|mp3|mp4|avi|mkv|zip|rar|html?)[\s._-]*\.(exe|scr|bat|cmd|com|pif|js|jse|vbs|vbe|wsf|ps1|msi|jar|lnk|hta|iso|img|url|cpl|scf)$/;
const BIDI = /[\u200e\u200f\u202a-\u202e\u2066-\u2069]/;

// ---------- Contenu d'une archive ----------
export function judgeArchive(entries, { ext = "", complete = true } = {}) {
  const out = []; // { level, text }
  const files = entries.filter((e) => !e.dir);
  const add = (level, text) => out.push({ level, text });
  const short = (n) => { const x = n.split("/").pop(); return x.length > 48 ? x.slice(0, 22) + "…" + x.slice(-22) : x; };
  const names = files.map((f) => f.name);
  const has = (re) => names.some((n) => re.test(n));

  if (names.some((n) => /(?:^|[\\/])\.\.(?:[\\/]|$)|^[a-z]:[\\/]|^[\\/]/i.test(n))) add("critical", "L’archive contient un chemin qui sort de son dossier : technique utilisée pour écraser des fichiers système.");
  const office = has(/^\[Content_Types\]\.xml$/i);
  if (office) {
    if (has(/(?:^|\/)vbaProject\.bin$/i)) add(MACRO_EXT.has(ext) ? "warn" : "critical", MACRO_EXT.has(ext) ? "Ce document contient des macros : n’activez jamais les macros d’un fichier que vous n’attendiez pas." : `Des macros sont cachées dans un « .${ext || "document"} », un format qui n’est pas censé en contenir.`);
    if (has(/(?:^|\/)embeddings\/.*\.(?:exe|scr|bat|cmd|js|vbs|ps1|lnk|hta|msi)$/i)) add("critical", "Un programme est incorporé dans ce document.");
    else if (has(/(?:^|\/)activeX\//i)) add("warn", "Ce document contient des contrôles ActiveX.");
    return { out, kind: "office", files: files.length };
  }
  const isApk = has(/^AndroidManifest\.xml$/) && has(/^classes\.dex$/), isJar = has(/^META-INF\/MANIFEST\.MF$/i) && has(/\.class$/);
  if (isApk && !["apk", "xapk", "apkm"].includes(ext)) add("critical", "Application Android cachée sous un autre nom.");
  else if (isJar && !["jar", "war", "ear", "apk"].includes(ext)) add("warn", "Programme Java caché dans une archive.");
  if (["apk", "xapk", "apkm", "jar", "war", "crx", "xpi", "epub", "odt", "ods", "odp", "ipa", "nupkg", "vsix", "whl", "msix", "appx"].includes(ext) || isApk) return { out, kind: "package", files: files.length };

  const bidi = files.find((f) => BIDI.test(f.name));
  if (bidi) add("critical", "Un fichier de l’archive a une extension truquée (texte inversé).");
  const dbl = files.find((f) => DOUBLE_EXT.test(f.name.toLowerCase()) || /\s{4,}\.\w{2,4}$/.test(f.name));
  if (dbl) add("critical", `Programme déguisé en document dans l’archive : « ${short(dbl.name)} ».`);
  const trap = files.find((f) => TRAP_EXT.has(extOf(f.name)));
  if (trap && !dbl) add(files.length <= 5 ? "critical" : "warn", `L’archive contient un fichier piège : « ${short(trap.name)} ».`);
  const progs = files.filter((f) => PROGRAM_EXT.has(extOf(f.name)) && !["dll", "sys", "ocx", "bin", "app"].includes(extOf(f.name)));
  const scripts = files.filter((f) => ["bat", "cmd", "ps1", "vbs", "js", "reg"].includes(extOf(f.name)));
  const enc = files.some((f) => f.enc);
  if (enc && (progs.length || scripts.length)) add("warn", "Archive protégée par mot de passe contenant un programme : méthode courante pour échapper aux antivirus.");
  else if (enc) add("info", "Archive protégée par mot de passe : son contenu ne peut pas être vérifié.");
  if (!dbl && !trap && files.length === 1 && scripts.length === 1) add(DOC_WORDS.test(scripts[0].name) ? "critical" : "warn", `L’archive ne contient qu’un script : « ${short(scripts[0].name)} ».`);
  else if (!dbl && !trap && files.length <= 3 && progs.length === 1 && DOC_WORDS.test(progs[0].name)) add("critical", `Un programme se fait passer pour un document : « ${short(progs[0].name)} ».`);
  const disk = files.find((f) => DISK_EXT.has(extOf(f.name)));
  if (disk && files.length <= 3) add("warn", `Image disque dans une archive (« ${short(disk.name)} ») : double emballage souvent utilisé pour contourner Windows.`);
  const total = files.reduce((a, f) => a + f.size, 0), packed = files.reduce((a, f) => a + f.csize, 0);
  if (packed > 0 && total > 2 ** 30 && total / packed > 150) add("warn", "Archive anormalement compressée : elle pourrait saturer votre disque une fois ouverte.");
  if (!out.length && progs.length) add("info", `Contient ${progs.length > 1 ? progs.length + " programmes, dont" : "un programme :"} « ${short(progs[0].name)} ».`);
  return { out, kind: "archive", files: files.length, progs: progs.length, partial: !complete };
}

// ---------- Contenu texte (scripts, pages, images SVG, raccourcis) ----------
export function judgeText(txt, ext, name = "") {
  const out = [];
  const t = txt.slice(0, 262144);
  if (/\[InternetShortcut\]/i.test(t.slice(0, 4096))) {
    if (/^\s*(?:URL|IconFile|WorkingDirectory)\s*=\s*(?:file:|\\\\|search-ms:|ms-\w+:)/im.test(t)) out.push({ level: "critical", text: "Raccourci qui se connecte à un ordinateur distant : il peut voler votre mot de passe Windows ou lancer un programme." });
    else out.push({ level: "warn", text: "Raccourci Internet : il ouvre une adresse au double-clic, sans la montrer." });
  }
  if (/<svg[\s>]/i.test(t.slice(0, 8192)) && (ext === "svg" || !ext)) {
    if (/<script[\s>]|\bon(?:load|click|error|begin)\s*=|javascript:|<foreignObject/i.test(t)) out.push({ level: "warn", text: "Image SVG contenant du code : méthode récente pour ouvrir une fausse page de connexion." });
  } else if (/<(?:html|script|body|!doctype)/i.test(t.slice(0, 8192))) {
    const smuggle = /\batob\s*\(|new\s+Blob\s*\(|createObjectURL|msSaveOrOpenBlob/i.test(t) && (/\.download\s*=|\bdownload=|\.click\s*\(/i.test(t) || /[A-Za-z0-9+/]{4000,}/.test(t));
    if (smuggle) out.push({ level: "critical", text: "Cette page fabrique elle-même un fichier caché une fois ouverte (« HTML smuggling »)." });
    else if (/type\s*=\s*["']?password/i.test(t)) out.push({ level: "critical", text: "Page web locale demandant un mot de passe : hameçonnage par pièce jointe." });
    else if (/\b(?:eval|unescape|document\.write)\s*\(\s*(?:atob|unescape|decodeURIComponent)/i.test(t)) out.push({ level: "warn", text: "Page web dont le contenu est masqué." });
  }
  if (/^\{\\rt/.test(t) && /\\objdata|\\objupdate|\\objautlink|\\objocx/i.test(t)) out.push({ level: "warn", text: "Document RTF contenant un objet incorporé, souvent utilisé pour exploiter une faille d’Office." });
  const detect = globalThis.svDetectCommand; // detect.js
  if (detect && SCRIPT_EXT.has(ext)) {
    const d = detect(t);
    // .js, .vbs, .hta... au double-clic : presque toujours un piège. Un .ps1 ou un .bat d'administration peut faire la même chose honnêtement : à vous de juger.
    const admin = ["ps1", "psm1", "bat", "cmd", "sh", "bash", "zsh", "py", "command"].includes(ext) && !DOC_WORDS.test(name) && !(d && d.lure);
    if (d && d.level === "critical") out.push({ level: admin ? "warn" : "critical", text: (admin ? "Ce script fait une action risquée : " : "Script au comportement malveillant : ") + d.why[0][0].toLowerCase() + d.why[0].slice(1) + "." });
    else if (d) out.push({ level: "warn", text: "Ce script télécharge et lance un autre programme." });
  }
  return out;
}

function judgePdf(raw) {
  const out = [];
  const names = raw.replace(/#([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
  const js = /\/JavaScript\b/.test(names), launch = /\/Launch\b/.test(names);
  const hidden = (js && !/\/JavaScript\b/.test(raw)) || (launch && !/\/Launch\b/.test(raw));
  if (launch && /\/(?:Win|F)\s*(?:<<|\()[^>]{0,200}(?:cmd|powershell|mshta|\.exe)/i.test(names)) out.push({ level: "critical", text: "Ce PDF essaie de lancer un programme à l’ouverture." });
  else if (hidden) out.push({ level: "warn", text: "Ce PDF masque des instructions actives : signe fréquent d’un document piégé." });
  else if (launch) out.push({ level: "warn", text: "Ce PDF peut lancer un autre fichier." });
  else if (js) out.push({ level: "info", text: "Ce PDF contient du JavaScript (courant dans les formulaires)." });
  return out;
}

// Le fichier porte le nom d'un logiciel connu mais ne vient pas de son site
export function softwareOrigin(name, hosts) {
  const n = String(name).split(/[\\/]/).pop();
  const ext = extOf(n);
  if (!(PROGRAM_EXT.has(ext) || ext === "zip" || ext === "iso" || SCRIPT_EXT.has(ext))) return null;
  const soft = SOFTWARE.find((s) => s.re.test(n));
  if (!soft) return null;
  const same = (h, d) => h === d || h.endsWith("." + d) || (d === "github.com" && h.endsWith("githubusercontent.com"));
  return { name: soft.name, site: soft.domains[0], official: hosts.some((h) => h && soft.domains.some((d) => same(h, d))) };
}

// -> { level: ok|info|warn|critical, real, reasons[], ack (case à cocher exigée), note (sur le format), contents }
// bytes : début du fichier ; tail : fin ; zip : { entries, complete, count } ; source : { hosts[], risky (texte), bad (texte) }
export function judgeFile({ name = "", mime = "", bytes = null, tail = null, zip = null, source = null }) {
  const found = []; // { level, text, ack }
  const bump = (level, text, ack = false) => found.push({ level, text, ack });
  const clean = String(name).split(/[\\/]/).pop();
  if (BIDI.test(clean)) bump("critical", "Le nom contient un caractère invisible qui inverse le texte : l’extension affichée est truquée.");
  if (/\s{4,}\.\w{2,4}$/.test(clean)) bump("critical", "De nombreux espaces repoussent la vraie extension hors de l’écran.");
  else if (/[\s.]$/.test(clean)) bump("warn", "Le nom se termine par un espace ou un point, ce qui masque l’extension réelle.");
  const low = clean.toLowerCase().replace(/[\s.]+$/, "");
  const ext = extOf(clean);
  const dbl = low.match(DOUBLE_EXT);
  if (dbl) bump("critical", `Double extension « .${dbl[1]}.${dbl[2]} » : un programme déguisé en document.`);
  else if (TRAP_EXT.has(ext)) bump("critical", extNote(ext));
  else if (EXEC_EXT.has(ext) && DOC_WORDS.test(clean) && !/setup|install|viewer|reader|editor|manager|generat|convert|player|driver|scanner|update/i.test(clean)) bump("warn", "Porte un nom de document, mais c’est un programme.", true);

  const real = bytes && bytes.length ? sniffBytes(bytes) : null;
  if (real) {
    const claimsPlain = (ext && !EXEC_EXT.has(ext) && EXPECT[ext]) || (!ext && /^(application\/pdf|image\/|audio\/|video\/|text\/(plain|csv))/i.test(mime));
    if (real.exec && claimsPlain && !(real.kind === "script" && EXPECT[ext]?.includes("text"))) {
      bump("critical", `Se présente comme ${ext ? "« ." + ext + " »" : "« " + mime + " »"} mais son contenu est un ${real.label}.`);
    } else if (real.exec && !ext) {
      bump("warn", `Sans extension, mais son contenu est un ${real.label}.`, true);
    } else if (real.kind === "iso" && EXPECT[ext]) {
      bump("critical", `Annoncé « .${ext} », mais c’est une image disque.`);
    } else if (!real.exec && ext && EXPECT[ext] && !EXPECT[ext].includes(real.kind) && real.kind !== "unknown") {
      const want = EXPECT[ext][0];
      if (real.kind === "html" && want !== "text") bump("warn", `Annoncé « .${ext} », mais le site a envoyé une page web (lien expiré, connexion demandée ou page piégée).`);
      else if (ARCHIVES.has(real.kind) && MEDIA_EXT.has(ext)) bump("warn", `Annoncé « .${ext} » mais c’est une ${real.label} : un contenu peut y être caché.`, true);
      else if ((IMAGES.has(want) && IMAGES.has(real.kind)) || (["zip", "ole"].includes(want) && ["zip", "ole"].includes(real.kind))) bump("info", `Annoncé « .${ext} », contenu réel : ${real.label}.`);
      else bump("warn", `Annoncé « .${ext} », mais le contenu ressemble à : ${real.label}.`);
    }
    if (real.kind === "text" || real.kind === "html" || real.kind === "rtf" || real.kind === "script") for (const r of judgeText(textOf(bytes), ext, clean)) bump(r.level, r.text, r.level === "warn");
    if (real.kind === "pdf") for (const r of judgePdf(latinOf(bytes) + "\n" + latinOf(tail))) bump(r.level, r.text);
    if (real.kind === "ole" && !["msi", "msp", "msg"].includes(ext)) {
      const vba = "_\0V\0B\0A\0_\0P\0R\0O\0J\0E\0C\0T\0";
      if (latinOf(bytes).includes(vba) || (tail && latinOf(tail).includes(vba))) bump("warn", "Ce document contient des macros : n’activez jamais les macros d’un fichier que vous n’attendiez pas.");
    }
    if (real.kind === "onenote" && ext !== "one" && ext) bump("warn", "Bloc-notes OneNote sous un autre nom : ce format peut cacher un programme.", true);
  }
  let contents = null;
  if (zip && zip.entries && zip.entries.length) {
    const a = judgeArchive(zip.entries, { ext, complete: zip.complete });
    for (const r of a.out) bump(r.level, r.text, r.level === "warn");
    contents = { kind: a.kind, files: Math.max(a.files, zip.complete ? 0 : zip.count || 0), progs: a.progs || 0, partial: !zip.complete };
  }
  if (source) {
    if (source.bad) bump("critical", source.bad);
    const o = softwareOrigin(clean, source.hosts || []);
    if (o && !o.official) bump(source.risky ? "critical" : "warn", `Se présente comme « ${o.name} », mais ne vient pas du site officiel (${o.site}). Les faux installeurs sont un moyen d’infection très courant.`, true);
    else if (source.risky && RISKY_EXT.has(ext)) bump("warn", source.risky, true);
  }
  found.sort((a, b) => R[b.level] - R[a.level]);
  const seen = new Set();
  const reasons = found.filter((f) => !seen.has(f.text) && seen.add(f.text));
  const level = reasons.length ? reasons[0].level : "ok";
  return { level, real, reasons: reasons.map((f) => f.text), ack: level === "critical" || reasons.some((f) => f.ack), note: reasons.length && level !== "info" ? "" : extNote(ext), contents };
}
