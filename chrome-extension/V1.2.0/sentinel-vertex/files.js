// Détection du vrai type d'un fichier par sa signature (octets de début), comparé à son nom et à son type MIME annoncés
const R = { ok: 0, info: 1, warn: 2, critical: 3 };

export const EXEC_EXT = new Set("exe dll scr com pif bat cmd msi msp ps1 psm1 vbs vbe js jse wsf hta lnk reg jar apk sh run bin app dmg pkg cpl sys ocx".split(" "));
const EXPECT = {
  pdf: ["pdf"], jpg: ["jpeg"], jpeg: ["jpeg"], png: ["png"], gif: ["gif"], webp: ["webp"], tif: ["tiff"], tiff: ["tiff"],
  mp3: ["mp3"], mp4: ["mp4"], m4a: ["mp4"], m4v: ["mp4"], mov: ["mp4"], mkv: ["mkv"], webm: ["mkv"], ogg: ["ogg"],
  doc: ["ole"], xls: ["ole"], ppt: ["ole"], msg: ["ole"], docx: ["zip"], xlsx: ["zip"], pptx: ["zip"], odt: ["zip"], ods: ["zip"], odp: ["zip"], epub: ["zip"], zip: ["zip"],
  rar: ["rar"], "7z": ["7z"], gz: ["gzip"], tgz: ["gzip"], bz2: ["bzip2"], xz: ["xz"], rtf: ["rtf"],
  txt: ["text", "html"], csv: ["text"], log: ["text"], json: ["text"], xml: ["text", "html"], html: ["text", "html"], htm: ["text", "html"], css: ["text"], md: ["text"], svg: ["text", "html"]
};
const ARCHIVES = new Set(["zip", "rar", "7z", "gzip", "bzip2", "xz", "cab"]);
const IMAGES = new Set(["png", "jpeg", "gif", "webp", "tiff"]);
const MEDIA_EXT = new Set(["pdf", "jpg", "jpeg", "png", "gif", "webp", "mp3", "mp4", "txt", "csv", "doc", "xls", "ppt", "mov", "mkv", "webm", "ogg", "rtf", "log", "json", "md"]);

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
  ["rar", "archive RAR", false, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07]],
  ["7z", "archive 7-Zip", false, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]],
  ["gzip", "archive GZIP", false, [0x1f, 0x8b]],
  ["bzip2", "archive BZIP2", false, [0x42, 0x5a, 0x68]],
  ["xz", "archive XZ", false, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]],
  ["cab", "archive CAB (peut contenir un installeur)", false, [0x4d, 0x53, 0x43, 0x46]],
  ["ole", "ancien document Office ou installeur MSI", false, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]],
  ["rtf", "document RTF", false, [0x7b, 0x5c, 0x72, 0x74, 0x66]],
  ["mkv", "vidéo Matroska/WebM", false, [0x1a, 0x45, 0xdf, 0xa3]],
  ["ogg", "média Ogg", false, [0x4f, 0x67, 0x67, 0x53]],
  ["mp3", "audio MP3", false, [0x49, 0x44, 0x33]]
];
const startsWith = (b, sig, off = 0) => sig.every((v, i) => b[off + i] === v);

export function sniffBytes(bytes) {
  const b = bytes;
  if (!b || !b.length) return null;
  for (const [kind, label, exec, sig] of SIGS) {
    if (!startsWith(b, sig)) continue;
    if (kind === "pe") {
      const at = b.length >= 0x40 ? b[0x3c] | (b[0x3d] << 8) | (b[0x3e] << 16) : -1;
      const pe = at > 0 && at + 4 <= b.length && startsWith(b, [0x50, 0x45, 0, 0], at);
      return { kind, label: pe ? "exécutable Windows (PE)" : label, exec };
    }
    return { kind, label, exec };
  }
  if (b.length >= 12 && startsWith(b, [0x52, 0x49, 0x46, 0x46]) && startsWith(b, [0x57, 0x45, 0x42, 0x50], 8)) return { kind: "webp", label: "image WebP", exec: false };
  if (b.length >= 12 && startsWith(b, [0x66, 0x74, 0x79, 0x70], 4)) return { kind: "mp4", label: "vidéo ou audio MP4/MOV", exec: false };
  if (b.length >= 2 && b[0] === 0xff && (b[1] & 0xe0) === 0xe0) return { kind: "mp3", label: "audio MP3", exec: false };
  const head = b.subarray(0, Math.min(b.length, 512));
  let bad = 0;
  for (const v of head) if (v === 0 || (v < 9) || (v > 13 && v < 32)) bad++;
  if (bad / head.length <= 0.02) {
    const txt = new TextDecoder("utf-8", { fatal: false }).decode(head).trimStart().toLowerCase();
    if (txt.startsWith("<!doctype html") || txt.startsWith("<html")) return { kind: "html", label: "page web (HTML)", exec: false };
    return { kind: "text", label: "texte brut", exec: false };
  }
  return { kind: "unknown", label: "format non reconnu", exec: false };
}

export function dataUrlBytes(url) {
  const m = /^data:([^,]*),([\s\S]*)$/.exec(url);
  if (!m) return null;
  try {
    if (/;base64$/i.test(m[1])) return Uint8Array.from(atob(decodeURIComponent(m[2]).slice(0, 2048)), (c) => c.charCodeAt(0)).subarray(0, 1024);
    return new TextEncoder().encode(decodeURIComponent(m[2]).slice(0, 1024));
  } catch { return null; }
}

// -> { level: ok|info|warn|critical, real, reasons[] }
export function judgeFile({ name = "", mime = "", bytes = null }) {
  const reasons = [];
  let level = "ok";
  const bump = (l, msg) => { if (R[l] > R[level]) level = l; reasons.push(msg); };
  const clean = String(name).split(/[\\/]/).pop();
  if (/[\u202a-\u202e\u2066-\u2069]/.test(clean)) bump("critical", "Le nom contient un caractère de renversement de texte (U+202E) : l’extension affichée est truquée.");
  if (/[\s.]$/.test(clean)) bump("warn", "Le nom se termine par un espace ou un point, ce qui masque l’extension réelle.");
  const low = clean.toLowerCase().replace(/[\s.]+$/, "");
  const ext = (low.match(/\.([a-z0-9]{1,8})$/) || [])[1] || "";
  const dbl = low.match(/\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp3|mp4|zip|rar)\s*\.(exe|scr|bat|cmd|com|pif|js|vbs|ps1|msi|jar|lnk|hta)$/);
  if (dbl) bump("warn", `Double extension « .${dbl[1]}.${dbl[2]} » : un programme déguisé en document.`);

  const real = bytes && bytes.length ? sniffBytes(bytes) : null;
  if (real) {
    const claimsPlain = (ext && !EXEC_EXT.has(ext) && EXPECT[ext]) || /^(application\/pdf|image\/|audio\/|video\/|text\/(plain|csv))/i.test(mime);
    if (real.exec && claimsPlain) {
      bump("critical", `Se présente comme ${ext ? "« ." + ext + " »" : "« " + mime + " »"} mais son contenu est un ${real.label}.`);
    } else if (real.exec && !ext) {
      bump("warn", `Sans extension, mais son contenu est un ${real.label}.`);
    } else if (!real.exec && ext && EXPECT[ext] && !EXPECT[ext].includes(real.kind) && real.kind !== "unknown") {
      const want = EXPECT[ext][0];
      if (ARCHIVES.has(real.kind) && MEDIA_EXT.has(ext)) bump("warn", `Annoncé « .${ext} » mais c’est une archive (${real.label}) : un contenu peut y être caché.`);
      else if ((IMAGES.has(want) && IMAGES.has(real.kind)) || (["zip", "ole"].includes(want) && ["zip", "ole"].includes(real.kind))) bump("info", `Annoncé « .${ext} », contenu réel : ${real.label}.`);
      else bump("warn", `Annoncé « .${ext} », mais le contenu ressemble à : ${real.label}.`);
    }
  }
  return { level, real, reasons };
}
