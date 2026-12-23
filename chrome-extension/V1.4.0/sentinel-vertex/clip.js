// Sentinel Vertex : capteurs posés dans la page, avant ses propres scripts.
// Ils n'analysent rien : chaque copie est décrite à guard.js, qui travaille dans un espace séparé que la page ne peut pas atteindre,
// et qui répond immédiatement « 1 » (laisser faire) ou « 0 » (je m'en occupe).
// Une page hostile peut remplacer n'importe quelle fonction de JavaScript (Promise.then, Array, RegExp...). Ce fichier n'utilise donc que
// des fonctions d'origine mises de côté dès le départ, et transmet toujours au navigateur le texte même qui a été contrôlé.
(() => {
  "use strict";
  const { apply, getOwnPropertyDescriptor: gopd, defineProperty: define } = Reflect;
  const doc = document, win = window, Str = String, P = Promise, CE = CustomEvent, Px = Proxy;
  const dispatch = EventTarget.prototype.dispatchEvent, listen = EventTarget.prototype.addEventListener, unlisten = EventTarget.prototype.removeEventListener;
  const detailOf = gopd(CE.prototype, "detail").get, then = P.prototype.then, lower = Str.prototype.toLowerCase, iter = Symbol.iterator, isArray = Array.isArray;

  // Ligne privée : un élément jamais ajouté à la page. Le site n'en a aucune référence, et document.open() ne coupe pas ses écouteurs.
  const wire = Document.prototype.createElement.call(doc, "i");
  let answer = "";
  apply(listen, wire, ["r", (e) => { answer = apply(detailOf, e, []); }]);
  const hello = () => {
    answer = "";
    apply(dispatch, doc, [new MouseEvent("sv-hello", { relatedTarget: wire })]);
    if (answer === "ok") apply(unlisten, doc, ["sv-ask", hello]); // relié : plus personne ne peut redemander la ligne
  };
  apply(listen, doc, ["sv-ask", hello]);
  hello();
  const ask = (kind, text) => { answer = "1"; apply(dispatch, wire, [new CE("q", { detail: kind + text })]); return answer !== "0"; };

  // Un Proxy garde le nom, le nombre d'arguments et le comportement de la fonction d'origine
  const wrap = (obj, name, handler) => {
    const d = obj && gopd(obj, name);
    if (d && typeof d.value === "function") { try { define(obj, name, { ...d, value: new Px(d.value, { apply: handler }) }); } catch {} }
  };
  const settled = () => new P((r) => r()); // la page croit que la copie a réussi : elle n'essaie pas un autre moyen
  const failed = (e) => new P((_, r) => r(e));

  // w : texte · h : HTML · s : texte ajouté pendant une copie · x : copie de la sélection · o : ouverture d'une fenêtre
  if (win.Clipboard) {
    wrap(Clipboard.prototype, "writeText", (t, self, a) => {
      if (!a.length) return apply(t, self, a);
      let text;
      try { text = Str(a[0]); } catch (e) { return failed(e); }
      return ask("w", text) ? apply(t, self, [text]) : settled();
    });
    const getType = win.ClipboardItem && ClipboardItem.prototype.getType, blobText = Blob.prototype.text;
    if (getType) wrap(Clipboard.prototype, "write", (t, self, a) => {
      let item, end = true;
      // Un tableau est lu par position : la page a pu remplacer la façon dont les tableaux se parcourent
      try { const src = a[0]; if (isArray(src)) { if (src.length) { item = src[0]; end = false; } } else for (const x of src) { item = x; end = false; break; } } catch (e) { return failed(e); }
      // Liste à usage unique contenant exactement l'élément contrôlé (ou rien)
      const none = end, list = { [iter]: () => ({ next: () => { const r = { done: end, value: end ? undefined : item }; end = true; return r; } }) };
      if (none) return apply(t, self, [list]);
      return new P((resolve) => {
        let left = 2, safe = true;
        const part = (type, kind) => {
          const next = (text) => {
            if (safe && text && !ask(kind, text)) safe = false;
            if (!--left) resolve(safe ? apply(t, self, [list]) : undefined);
          };
          const blank = () => next("");
          let p;
          try { p = apply(getType, item, [type]); } catch { blank(); return; }
          apply(then, p, [(b) => { let q; try { q = apply(blobText, b, []); } catch { blank(); return; } apply(then, q, [next, blank]); }, blank]);
        };
        part("text/plain", "w"); part("text/html", "h");
      });
    });
  }
  // Ancien mécanisme : document.execCommand("copy") et événements « copy »
  wrap(DataTransfer.prototype, "setData", (t, self, a) => {
    if (a.length < 2) return apply(t, self, a);
    const type = Str(a[0]), text = Str(a[1]);
    return ask(apply(lower, type, []) === "text/html" ? "h" : "s", text) ? apply(t, self, [type, text]) : undefined;
  });
  if (win.DataTransferItemList) wrap(DataTransferItemList.prototype, "add", (t, self, a) => {
    if (a.length < 2) return apply(t, self, a);
    const text = Str(a[0]), type = Str(a[1]);
    return ask(apply(lower, type, []) === "text/html" ? "h" : "s", text) ? apply(t, self, [text, type]) : null;
  });
  wrap(Document.prototype, "execCommand", (t, self, a) => {
    if (!a.length) return apply(t, self, a);
    const cmd = Str(a[0]), low = apply(lower, cmd, []);
    if ((low === "copy" || low === "cut") && !ask("x", "")) return true;
    return apply(t, self, a.length > 2 ? [cmd, a[1], a[2]] : a.length > 1 ? [cmd, a[1]] : [cmd]);
  });
  // Lancement d'un programme de l'ordinateur par une nouvelle fenêtre (« search-ms: », « anydesk: »...)
  wrap(win, "open", (t, self, a) => {
    if (!a.length || a[0] == null) return apply(t, self, a);
    const url = Str(a[0]);
    return ask("o", url) ? apply(t, self, a.length > 2 ? [url, a[1], a[2]] : a.length > 1 ? [url, a[1]] : [url]) : null;
  });
})();
