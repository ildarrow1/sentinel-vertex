// Sentinel Vertex : protection contre l'empreinte numérique (exécuté dans la page, avant ses propres scripts).
// Ajoute un bruit imperceptible aux lectures canvas / audio / WebGL et remplace les caractéristiques de la machine par des
// valeurs courantes. Le bruit change à chaque page mais reste identique au sein d'une page : un site qui lit deux fois la même
// image obtient deux fois la même réponse et ne peut pas déceler la protection. Aucune variable n'est ajoutée à la page.
(() => {
  "use strict";
  const { apply, getOwnPropertyDescriptor: gopd, defineProperty: define } = Reflect;
  const seed = crypto.getRandomValues(new Uint32Array(1))[0] | 1;
  const mix = (a, b, c) => { let h = Math.imul(a ^ seed, 0x9e3779b1) ^ Math.imul(b + 0x7f4a7c15, 0x85ebca6b) ^ Math.imul(c + 0x165667b1, 0xc2b2ae35); h ^= h >>> 15; h = Math.imul(h, 0x2c1b3c6d); return (h ^ (h >>> 13)) >>> 0; };

  // Remplace une fonction par un Proxy : nom, nombre d'arguments et attributs restent ceux de l'originale.
  const nativeText = Function.prototype.toString, texts = new WeakMap();
  const wrap = (proto, name, handler) => {
    const d = proto && gopd(proto, name);
    if (!d) return;
    if (typeof d.value === "function") { const p = new Proxy(d.value, { apply: handler }); texts.set(p, apply(nativeText, d.value, [])); define(proto, name, { ...d, value: p }); }
    else if (typeof d.get === "function") { const p = new Proxy(d.get, { apply: handler }); texts.set(p, apply(nativeText, d.get, [])); define(proto, name, { ...d, get: p }); }
  };
  wrap(Function.prototype, "toString", (t, self, a) => texts.get(self) ?? apply(t, self, a));
  const constant = (proto, name, f) => wrap(proto, name, (t, self, a) => f(apply(t, self, a))); // l'original est appelé d'abord : mêmes erreurs qu'à l'origine

  // ---- Canvas : on modifie d'une unité un pixel par bloc de 8 × 8, sur une copie, jamais sur le canvas affiché.
  // Les tout petits canvas (conversion de couleurs, icônes) ne sont pas touchés : ils ne servent pas à identifier.
  const SMALL = 256;
  function noise(data, w, h, x0, y0) {
    for (let by = Math.floor(y0 / 8); by * 8 < y0 + h; by++) for (let bx = Math.floor(x0 / 8); bx * 8 < x0 + w; bx++) {
      const r = mix(bx, by, 1), x = bx * 8 + (r & 7) - x0, y = by * 8 + ((r >>> 3) & 7) - y0;
      if (x < 0 || y < 0 || x >= w || y >= h) continue;
      const p = (y * w + x) * 4;
      if (data[p + 3]) data[p + ((r >>> 6) % 3)] ^= 1; // zones transparentes laissées telles quelles
    }
  }
  const C2D = window.CanvasRenderingContext2D, OC = window.OffscreenCanvas, OC2D = window.OffscreenCanvasRenderingContext2D;
  const rawGet = C2D && C2D.prototype.getImageData, rawPut = C2D && C2D.prototype.putImageData, rawDraw = C2D && C2D.prototype.drawImage, rawCtx = HTMLCanvasElement.prototype.getContext;
  const make = Document.prototype.createElement, doc = document;
  const copyOf = (canvas) => {
    const w = canvas.width, h = canvas.height;
    if (!w || !h || w * h <= SMALL || w * h > 4096 * 4096) return null;
    try {
      const c = apply(make, doc, ["canvas"]);
      c.width = w; c.height = h;
      const x = apply(rawCtx, c, ["2d", { willReadFrequently: true }]);
      apply(rawDraw, x, [canvas, 0, 0]);
      const img = apply(rawGet, x, [0, 0, w, h]);
      noise(img.data, w, h, 0, 0);
      apply(rawPut, x, [img, 0, 0]);
      return c;
    } catch { return null; } // canvas protégé (image d'un autre site) : l'original répondra par une erreur, comme d'habitude
  };
  if (C2D) {
    for (const n of ["toDataURL", "toBlob"]) wrap(HTMLCanvasElement.prototype, n, (t, self, a) => apply(t, (self instanceof HTMLCanvasElement && copyOf(self)) || self, a));
    const reader = (t, self, a) => {
      const img = apply(t, self, a);
      if (img.width * img.height > SMALL && img.data instanceof Uint8ClampedArray) noise(img.data, img.width, img.height, Math.trunc(Number(a[0])) || 0, Math.trunc(Number(a[1])) || 0);
      return img;
    };
    wrap(C2D.prototype, "getImageData", reader);
    if (OC2D) wrap(OC2D.prototype, "getImageData", reader);
    if (OC) wrap(OC.prototype, "convertToBlob", (t, self, a) => {
      try {
        const w = self.width, h = self.height;
        if (w * h > SMALL && w * h <= 4096 * 4096) {
          const c = new OC(w, h), x = c.getContext("2d");
          x.drawImage(self, 0, 0);
          const img = x.getImageData(0, 0, w, h); // déjà bruité par la fonction ci-dessus
          x.putImageData(img, 0, 0);
          return apply(t, c, a);
        }
      } catch {}
      return apply(t, self, a);
    });
  }

  // ---- WebGL : fabricant et modèle remplacés par une carte très répandue sur ce système, pixels lus légèrement bruités
  // (annoncer une carte Windows sur un Mac serait plus reconnaissable que de ne rien cacher)
  const system = navigator.platform || "", mac = system.startsWith("Mac");
  const VENDOR = mac ? "Google Inc. (Apple)" : "Google Inc. (Intel)";
  const RENDERER = mac ? "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)" : system.startsWith("Win") ? "ANGLE (Intel, Intel(R) UHD Graphics (0x00009BC4) Direct3D11 vs_5_0 ps_5_0, D3D11)" : "ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL 4.6)";
  for (const C of [window.WebGLRenderingContext, window.WebGL2RenderingContext]) {
    if (!C) continue;
    wrap(C.prototype, "getParameter", (t, self, a) => {
      const v = apply(t, self, a);
      if (a[0] === 0x9245 && v != null) return VENDOR;
      if (a[0] === 0x9246 && v != null) return RENDERER;
      return v;
    });
    wrap(C.prototype, "readPixels", (t, self, a) => {
      const r = apply(t, self, a), buf = a[6];
      if (buf instanceof Uint8Array && a[4] === 0x1908 && a[2] * a[3] > SMALL && buf.length >= a[2] * a[3] * 4) noise(buf, a[2], a[3], a[0], a[1]);
      return r;
    });
  }
  if (window.GPUAdapterInfo) for (const k of ["vendor", "architecture", "device", "description"]) constant(GPUAdapterInfo.prototype, k, () => (k === "vendor" ? (mac ? "apple" : "intel") : k === "architecture" ? (mac ? "metal-3" : "gen-9") : ""));

  // ---- Audio : bruit très inférieur à l'audible (−120 dB), une seule fois par échantillon ; les silences restent des silences
  const heard = new WeakMap();
  const hiss = (arr, salt) => { for (let i = salt % 13; i < arr.length; i += 13) if (arr[i]) arr[i] += (mix(i, salt, 3) / 4294967296 - 0.5) * 2e-6; };
  if (window.AudioBuffer) {
    const rawChan = AudioBuffer.prototype.getChannelData;
    const once = (buf, ch) => { const s = heard.get(buf) || new Set(); if (!s.has(ch)) { s.add(ch); heard.set(buf, s); try { hiss(apply(rawChan, buf, [ch]), ch); } catch {} } };
    wrap(AudioBuffer.prototype, "getChannelData", (t, self, a) => { const arr = apply(t, self, a); once(self, Number(a[0]) || 0); return arr; });
    wrap(AudioBuffer.prototype, "copyFromChannel", (t, self, a) => { if (self instanceof AudioBuffer) once(self, Number(a[1]) || 0); return apply(t, self, a); });
  }
  if (window.AnalyserNode) for (const n of ["getFloatFrequencyData", "getFloatTimeDomainData"]) wrap(AnalyserNode.prototype, n, (t, self, a) => { const r = apply(t, self, a); if (a[0] instanceof Float32Array) for (let i = 0; i < a[0].length; i += 7) if (Number.isFinite(a[0][i])) a[0][i] += ((mix(i, 9, 5) / 4294967296) - 0.5) * 1e-4; return r; });

  // ---- Matériel : valeurs communes à la plupart des ordinateurs
  constant(Navigator.prototype, "hardwareConcurrency", (n) => (n >= 8 ? 8 : 4));
  if ("deviceMemory" in Navigator.prototype) constant(Navigator.prototype, "deviceMemory", () => 8);
  if (window.BatteryManager) for (const [k, v] of [["charging", true], ["chargingTime", 0], ["dischargingTime", Infinity], ["level", 1]]) constant(BatteryManager.prototype, k, () => v);
  if (window.NetworkInformation) for (const [k, v] of [["effectiveType", "4g"], ["rtt", 50], ["downlink", 10]]) constant(NetworkInformation.prototype, k, () => v);
  // Signal légal « ne vendez pas mes données » : l'en-tête est ajouté par l'extension quand Chrome est durci
})();
