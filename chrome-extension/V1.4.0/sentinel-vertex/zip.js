// Lecture de la table des matières d'une archive ZIP (fonctions pures, sans décompression).
// Un ZIP range la liste de ses fichiers à la FIN : quelques Ko suffisent pour savoir ce qu'il contient sans le télécharger.
const u16 = (b, o) => b[o] | (b[o + 1] << 8);
const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const u64 = (b, o) => u32(b, o) + u32(b, o + 4) * 4294967296;
const SIG_LOCAL = 0x04034b50, SIG_CENTRAL = 0x02014b50, SIG_EOCD = 0x06054b50, SIG_LOC64 = 0x07064b50, SIG_EOCD64 = 0x06064b50;
export const TAIL_BYTES = 65557 + 20; // commentaire maximal (65 535) + enregistrement de fin (22) + localisateur ZIP64 (20)

const utf8 = new TextDecoder("utf-8", { fatal: true }), latin = new TextDecoder("latin1");
function nameOf(b, o, n) {
  const raw = b.subarray(o, o + n);
  try { return utf8.decode(raw); } catch { return latin.decode(raw); }
}

export const isZip = (b) => !!b && b.length >= 4 && (u32(b, 0) === SIG_LOCAL || u32(b, 0) === SIG_EOCD);

// Enregistrement de fin -> { cdOffset, cdSize, count } ; tailStart = position du premier octet de « tail » dans le fichier
export function findEnd(tail, tailStart = 0) {
  for (let i = tail.length - 22; i >= 0; i--) {
    if (tail[i] !== 0x50 || u32(tail, i) !== SIG_EOCD) continue;
    if (i + 22 + u16(tail, i + 20) > tail.length) continue; // longueur de commentaire incohérente : fausse signature
    let count = u16(tail, i + 10), cdSize = u32(tail, i + 12), cdOffset = u32(tail, i + 16);
    if ((cdOffset === 0xffffffff || count === 0xffff || cdSize === 0xffffffff) && i >= 20 && u32(tail, i - 20) === SIG_LOC64) {
      const at = u64(tail, i - 20 + 8) - tailStart;
      if (at >= 0 && at + 56 <= tail.length && u32(tail, at) === SIG_EOCD64) { count = u64(tail, at + 32); cdSize = u64(tail, at + 40); cdOffset = u64(tail, at + 48); }
      else return null;
    }
    return { count, cdSize, cdOffset };
  }
  return null;
}

// Table des matières complète -> entrées ; s'arrête proprement si les données sont tronquées ou abîmées
export function parseCentral(b, max = 5000) {
  const out = [];
  let o = 0;
  while (o + 46 <= b.length && out.length < max && u32(b, o) === SIG_CENTRAL) {
    const n = u16(b, o + 28), e = u16(b, o + 30), c = u16(b, o + 32);
    if (o + 46 + n > b.length) break;
    const name = nameOf(b, o + 46, n);
    out.push({ name, enc: !!(u16(b, o + 8) & 1), csize: u32(b, o + 20), size: u32(b, o + 24), dir: name.endsWith("/") });
    o += 46 + n + e + c;
  }
  return out;
}

// Secours quand le serveur ne sait pas envoyer la fin du fichier : en-têtes locaux présents au début
export function parseLocal(b, max = 200) {
  const out = [];
  let o = 0;
  while (o + 30 <= b.length && out.length < max) {
    if (u32(b, o) !== SIG_LOCAL) break;
    const flags = u16(b, o + 6), n = u16(b, o + 26), e = u16(b, o + 28), csize = u32(b, o + 18);
    if (!n || n > 1024 || o + 30 + n > b.length) break;
    const name = nameOf(b, o + 30, n);
    out.push({ name, enc: !!(flags & 1), csize, size: u32(b, o + 22), dir: name.endsWith("/") });
    let next = o + 30 + n + e + csize;
    if ((flags & 8 && !csize) || next <= o) { // taille inconnue : on cherche l'en-tête suivant
      next = -1;
      for (let i = o + 30 + n + e; i + 30 <= b.length; i++) if (b[i] === 0x50 && u32(b, i) === SIG_LOCAL && u16(b, i + 26) > 0 && u16(b, i + 26) < 1024) { next = i; break; }
      if (next < 0) break;
    }
    o = next;
  }
  return out;
}

// readRange(début, fin) -> Uint8Array ou null. Renvoie { entries, complete, count } ou null si illisible.
export async function listZip({ head, total, readTail, readRange }) {
  if (!isZip(head)) return null;
  // Petit fichier déjà lu en entier
  if (total && head.length >= total) {
    const end = findEnd(head);
    if (end && end.cdOffset < head.length) { const entries = parseCentral(head.subarray(end.cdOffset)); if (entries.length) return { entries, complete: entries.length >= Math.min(end.count, 5000), count: end.count }; }
  }
  if (readTail) {
    const t = await readTail(TAIL_BYTES); // { bytes, start }
    const end = t && t.bytes && findEnd(t.bytes, t.start);
    if (end && end.cdSize > 0 && end.cdSize < 8 << 20) {
      let cd = null;
      if (end.cdOffset >= t.start) cd = t.bytes.subarray(end.cdOffset - t.start);
      else if (readRange) cd = await readRange(end.cdOffset, end.cdOffset + Math.min(end.cdSize, 1 << 20) - 1);
      const entries = cd ? parseCentral(cd) : [];
      if (entries.length) return { entries, complete: entries.length >= Math.min(end.count, 5000), count: end.count };
    }
  }
  const entries = parseLocal(head);
  return entries.length ? { entries, complete: false, count: entries.length } : null;
}
