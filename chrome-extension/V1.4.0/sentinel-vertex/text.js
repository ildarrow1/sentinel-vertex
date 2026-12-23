// Petites règles d'écriture en français
// 0 cookie, 1 cookie, 2 cookies
export const plural = (n, one, many = one + "s") => `${(Number(n) || 0).toLocaleString("fr-FR")} ${Number(n) > 1 ? many : one}`;
// Espace insécable avant « : ; ? ! » et à l'intérieur des guillemets : jamais de ponctuation seule en début de ligne
export const nb = (s) => String(s).replace(/« /g, "«\u00a0").replace(/ »/g, "\u00a0»").replace(/ ([:;?!])(?=\s|$)/g, "\u00a0$1");
