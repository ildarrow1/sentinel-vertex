// Jeu d'icônes en trait (24×24), dessinées sans dépendance. Usage : icon("shield") ou <i data-icon="shield"> + hydrateIcons()
const P = {
  shield: "M12 3l7.5 3v5.2c0 4.6-3.1 8-7.5 9.8-4.4-1.8-7.5-5.2-7.5-9.8V6L12 3z",
  check: "M5 12.5l4.5 4.5L19 7.5",
  x: "M6 6l12 12M18 6L6 18",
  grid: "M4 4h6.5v6.5H4zM13.5 4H20v4h-6.5zM13.5 11H20v9h-6.5zM4 13.5h6.5V20H4z",
  ban: "M12 3a9 9 0 100 18 9 9 0 000-18zM5.6 5.6l12.8 12.8",
  lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 017 0v3",
  cookie: "M12 3a9 9 0 109 9 4 4 0 01-4-4 4 4 0 01-4-4zM8.5 10.5v.01M12 15v.01M15.5 13v.01M9 15.5v.01",
  data: "M12 3c4.4 0 8 1.3 8 3s-3.6 3-8 3-8-1.3-8-3 3.6-3 8-3zM4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6",
  download: "M12 4v11M7.5 11l4.5 4.5 4.5-4.5M5 20h14",
  alert: "M12 4l9 16H3L12 4zM12 10v4M12 17v.01",
  sliders: "M4 7h9M17 7h3M4 17h3M11 17h9M13 4.5v5M7 14.5v5",
  pause: "M8.5 5v14M15.5 5v14",
  play: "M8 5l11 7-11 7V5z",
  eye: "M2 12s3.7-7 10-7 10 7 10 7-3.7 7-10 7S2 12 2 12zM12 9.2a2.8 2.8 0 100 5.6 2.8 2.8 0 000-5.6z",
  eyeoff: "M4 4l16 16M9.9 5.2A9.6 9.6 0 0112 5c6.3 0 10 7 10 7a17 17 0 01-3.1 4M6.2 6.8C3.5 8.6 2 12 2 12s3.7 7 10 7c1.5 0 2.8-.4 4-.9",
  link: "M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1",
  activity: "M3 12h4l3-8 4 16 3-8h4",
  trash: "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6",
  refresh: "M20 11a8 8 0 00-14.3-4M4 4v4h4M4 13a8 8 0 0014.3 4M20 20v-4h-4",
  globe: "M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c3.2 3.4 3.2 14.6 0 18M12 3c-3.2 3.4-3.2 14.6 0 18",
  external: "M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 01-1 1H5a1 1 0 01-1-1V7a1 1 0 011-1h5",
  fingerprint: "M6 18c0-3 .5-5 1.5-7M9 21c1-2 1.5-4.5 1.5-7.5a2 2 0 014 0c0 3-.5 6-2 9M12 4a7 7 0 017 7c0 2-.3 4-1 6M5 9a7 7 0 013-4M3.5 14c.3-1.3.5-2.2.5-3",
  upload: "M12 16V5M7.5 9L12 4.5 16.5 9M5 20h14",
  save: "M5 4h11l3 3v13H5zM8 4v5h7V4M8 20v-6h8v6",
  keyboard: "M3 7h18v10H3zM7 11h.01M11 11h.01M15 11h.01M7 14h10",
  star: "M12 4l2.4 5 5.4.7-4 3.8 1 5.4L12 16.3 7.2 18.9l1-5.4-4-3.8 5.4-.7L12 4z",
  info: "M12 3a9 9 0 100 18 9 9 0 000-18zM12 11v5M12 8v.01",
  clock: "M12 3a9 9 0 100 18 9 9 0 000-18zM12 7v5l3 2",
  wifi: "M3 9a14 14 0 0118 0M6 12.5a9.5 9.5 0 0112 0M9 16a5 5 0 016 0M12 19.5v.01",
  file: "M6 3h8l4 4v14H6zM14 3v4h4",
  plus: "M12 5v14M5 12h14",
  key: "M15.5 4a4.5 4.5 0 00-4.3 5.8L4 17v3h3l1-1v-2h2v-2h2l1.2-1.2A4.5 4.5 0 1015.5 4zM16.5 7.5v.01",
  terminal: "M4 5h16v14H4zM7.5 9l3 3-3 3M12.5 15h4",
  phone: "M6 4h3l1.5 4.5L8.5 10a11 11 0 005.5 5.5l1.5-2L20 15v3a2 2 0 01-2 2A14 14 0 014 6a2 2 0 012-2z",
  puzzle: "M9.5 5.5a2 2 0 014 0V7H18v4.5h-1.5a2 2 0 000 4H18V20h-4.5v-1.5a2 2 0 00-4 0V20H5v-4.5h1.5a2 2 0 000-4H5V7h4.5z",
  tool: "M14.5 6.5a4 4 0 015-1.2l-2.6 2.6 1.2 1.2 2.6-2.6a4 4 0 01-5.4 5l-7.2 7.2a1.8 1.8 0 01-2.6-2.6l7.2-7.2a4 4 0 011.8-2.4z",
  chevron: "M9 6l6 6-6 6"
};

const NS = "http://www.w3.org/2000/svg";
export function icon(name, size = 20) {
  const s = document.createElementNS(NS, "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("width", size); s.setAttribute("height", size);
  s.setAttribute("fill", "none"); s.setAttribute("stroke", "currentColor");
  s.setAttribute("stroke-width", "1.8"); s.setAttribute("stroke-linecap", "round"); s.setAttribute("stroke-linejoin", "round");
  s.setAttribute("aria-hidden", "true"); s.classList.add("ic");
  const p = document.createElementNS(NS, "path");
  p.setAttribute("d", P[name] || P.info);
  s.append(p);
  return s;
}
export function hydrateIcons(root = document) {
  for (const n of root.querySelectorAll("[data-icon]:not([data-done])")) {
    n.append(icon(n.dataset.icon, Number(n.dataset.size) || 20));
    n.dataset.done = "1";
  }
}
