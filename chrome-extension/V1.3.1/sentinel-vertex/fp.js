// Sentinel Vertex : protection contre l'empreinte numérique (exécuté dans la page, avant ses propres scripts).
// Ajoute un bruit imperceptible aux lectures canvas / audio, masque la carte graphique WebGL et arrondit les
// caractéristiques matérielles. Désactivable globalement ou par site depuis l'extension.
(() => {
  "use strict";
  if (window.__svFp) return;
  Object.defineProperty(window, "__svFp", { value: true });

  const seedBuf = crypto.getRandomValues(new Uint32Array(4));
  let st = seedBuf[0] ^ seedBuf[1] ^ seedBuf[2] ^ seedBuf[3] || 1;
  const rnd = () => { st ^= st << 13; st ^= st >>> 17; st ^= st << 5; return (st >>> 0) / 4294967296; };

  const define = (obj, name, value) => {
    try { Object.defineProperty(obj, name, { value, configurable: true, writable: true, enumerable: false }); } catch {}
  };
  // Les fonctions de remplacement gardent le nom et l'aspect « natif » des originales
  const nativeToString = Function.prototype.toString;
  const fakes = new WeakMap();
  const patchedToString = function toString() { return fakes.has(this) ? fakes.get(this) : nativeToString.call(this); };
  define(Function.prototype, "toString", patchedToString);
  fakes.set(patchedToString, "function toString() { [native code] }");
  const wrap = (obj, name, make) => {
    const orig = obj && obj[name];
    if (typeof orig !== "function") return;
    const fn = make(orig);
    try { Object.defineProperty(fn, "name", { value: orig.name }); } catch {}
    fakes.set(fn, nativeToString.call(orig));
    define(obj, name, fn);
  };

  // ---- Canvas : on perturbe quelques pixels d'une copie, jamais le canvas affiché
  function noisy(imageData) {
    const d = imageData.data;
    const n = Math.min(64, Math.max(6, d.length >> 12));
    for (let i = 0; i < n; i++) {
      const p = ((rnd() * (d.length >> 2)) | 0) * 4 + ((rnd() * 3) | 0);
      d[p] = d[p] ^ 1;
    }
    return imageData;
  }
  const copyOf = (canvas) => {
    if (!canvas.width || !canvas.height || canvas.width * canvas.height > 4096 * 4096) return null;
    try {
      const c = document.createElement("canvas");
      c.width = canvas.width; c.height = canvas.height;
      const x = c.getContext("2d");
      x.drawImage(canvas, 0, 0);
      const img = Reflect.apply(CanvasRenderingContext2D.prototype.getImageData, x, [0, 0, c.width, c.height]);
      x.putImageData(noisy(img), 0, 0);
      return c;
    } catch { return null; }
  };
  wrap(HTMLCanvasElement.prototype, "toDataURL", (o) => function toDataURL(...a) { const c = copyOf(this); return Reflect.apply(o, c || this, a); });
  wrap(HTMLCanvasElement.prototype, "toBlob", (o) => function toBlob(...a) { const c = copyOf(this); return Reflect.apply(o, c || this, a); });
  wrap(CanvasRenderingContext2D.prototype, "getImageData", (o) => function getImageData(...a) { return noisy(Reflect.apply(o, this, a)); });
  if (window.OffscreenCanvasRenderingContext2D) wrap(OffscreenCanvasRenderingContext2D.prototype, "getImageData", (o) => function getImageData(...a) { return noisy(Reflect.apply(o, this, a)); });

  // ---- WebGL : on masque le fabricant et le modèle de carte graphique
  const UNMASKED_VENDOR = 0x9245, UNMASKED_RENDERER = 0x9246;
  for (const C of [window.WebGLRenderingContext, window.WebGL2RenderingContext]) {
    if (!C) continue;
    wrap(C.prototype, "getParameter", (o) => function getParameter(p) {
      if (p === UNMASKED_VENDOR) return "Google Inc.";
      if (p === UNMASKED_RENDERER) return "ANGLE (Generic Renderer)";
      return Reflect.apply(o, this, [p]);
    });
  }

  // ---- Audio : bruit infime sur les échantillons lus
  if (window.AudioBuffer) wrap(AudioBuffer.prototype, "getChannelData", (o) => function getChannelData(...a) {
    const arr = Reflect.apply(o, this, a);
    if (!this.__svDone) { define(this, "__svDone", true); for (let i = 0; i < arr.length; i += 100) arr[i] += (rnd() - 0.5) * 1e-7; }
    return arr;
  });
  if (window.AnalyserNode) {
    wrap(AnalyserNode.prototype, "getFloatFrequencyData", (o) => function getFloatFrequencyData(arr) { Reflect.apply(o, this, [arr]); for (let i = 0; i < arr.length; i += 7) arr[i] += (rnd() - 0.5) * 0.01; });
    wrap(AnalyserNode.prototype, "getByteFrequencyData", (o) => function getByteFrequencyData(arr) { Reflect.apply(o, this, [arr]); });
  }

  // ---- Matériel : valeurs arrondies, communes à la plupart des machines
  const cap = (proto, name, f) => {
    try {
      const d = Object.getOwnPropertyDescriptor(proto, name);
      if (!d || !d.get) return;
      const g = function () { return f(Reflect.apply(d.get, this, [])); };
      Object.defineProperty(g, "name", { value: d.get.name });
      fakes.set(g, nativeToString.call(d.get));
      Object.defineProperty(proto, name, { get: g, set: d.set, configurable: true, enumerable: d.enumerable });
    } catch {}
  };
  cap(Navigator.prototype, "hardwareConcurrency", (n) => Math.min(n || 4, 4));
  cap(Navigator.prototype, "deviceMemory", (n) => Math.min(n || 8, 8));
})();
