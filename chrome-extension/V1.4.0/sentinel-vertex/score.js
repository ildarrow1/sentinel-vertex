import { plural } from "./text.js";
// Score de sécurité d'un site (0 à 100) : fonction pure, testable hors navigateur
// entrée : { secure, verdict, thirdCount, thirdUnblocked, cookies, youngDays }
export function siteScore(i) {
  let score = 100;
  const reasons = []; // { level: "ok" | "info" | "warn" | "bad", text }
  const v = i.verdict || {};
  const lose = (n, level, text) => { score -= n; reasons.push({ level, text }); };

  if (i.secure) reasons.push({ level: "ok", text: "Connexion chiffrée (HTTPS)." });
  else lose(40, "bad", "Connexion non chiffrée (HTTP) : tout ce que vous saisissez peut être lu.");

  if (v.phish) { score = Math.min(score, 3); reasons.push({ level: "bad", text: "Signalé comme dangereux par " + v.phish + "." }); }
  if (v.page) lose(v.page.level === "critical" ? 60 : 35, "bad", "Page de connexion douteuse.");
  for (const f of v.findings || []) {
    if (f.level === "critical") lose(50, "bad", f.title);
    else if (f.level === "high") lose(30, "bad", f.title);
    else if (f.level === "medium") lose(15, "warn", f.title);
  }
  if (v.age) {
    const d = v.age.days, young = i.youngDays || 14;
    if (d < young) lose(25, "bad", `Domaine enregistré il y a ${plural(d, "jour")}.`);
    else if (d < 90) lose(8, "warn", `Domaine récent (${d} jours).`);
    else reasons.push({ level: "ok", text: d < 730 ? `Domaine enregistré depuis ${Math.round(d / 30)} mois.` : `Domaine enregistré depuis ${Math.floor(d / 365)} ans.` });
  }
  if (v.hosted) lose(5, "info", "Page créée chez un hébergeur ouvert à tous.");
  if (v.popular) reasons.push({ level: "ok", text: "Site très connu." });
  if (v.trusted) reasons.push({ level: "ok", text: "Site de confiance (autorisé par vous)." });

  const open = Math.max(0, i.thirdUnblocked || 0);
  if (open >= 25) lose(15, "warn", `${open} domaines tiers non bloqués contactés.`);
  else if (open >= 10) lose(8, "warn", `${open} domaines tiers non bloqués contactés.`);
  else if (open >= 4) lose(3, "info", `${open} domaines tiers non bloqués contactés.`);
  if (v.headers && /^[EF]$/.test(v.headers.grade) && !v.local) lose(4, "info", "Peu de protections techniques sur ce site.");
  if ((i.cookies || 0) > 60) lose(5, "info", `${i.cookies} cookies stockés pour ce site.`);

  score = Math.max(0, Math.min(100, Math.round(score)));
  const grade = score >= 85 ? { id: "great", label: "Excellent" } : score >= 65 ? { id: "good", label: "Correct" } : score >= 40 ? { id: "warn", label: "Prudence" } : { id: "bad", label: "Risqué" };
  return { score, grade: grade.id, label: grade.label, reasons };
}
