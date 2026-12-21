// Förderkompass Notizen (K2) – iPad-PWA.
// Format: AUSTAUSCHFORMAT.md (fk-notizen v1, mit Anhängen v2). Richtung nur iPad → PC.
// K2c: Anhänge (Fotos → JPEG, max. 1600 px; PDF-Scans) liegen in einem
// eigenen IndexedDB-Speicher „anhaenge“; die Notiz kennt nur ihre Liste.
// Notizen liegen bis zum Export unverschlüsselt in IndexedDB (Entscheidung
// 17.12.2026). Das Passwort wird nie gespeichert, nur ein verschlüsselter
// Prüfwert, damit Tippfehler beim Export auffallen.
"use strict";

const APP_VERSION = "1.2.1";   // 1.1: Formatierung (K2b); 1.2: Anhänge (K2c); 1.2.1: Hänger bei langen Texten
const FORMAT = "fk-notizen";
const FORMAT_V = 1;            // Pakete ohne Anhänge
const FORMAT_V_ANHANG = 2;     // Pakete mit Anhängen (ältere PC-Versionen lehnen sie ab)
const FOTO_MAX = 1600;         // längste Seite in Pixel
const FOTO_QUALI = 0.82;
const PDF_MAX = 25 * 1024 * 1024;
const KDF_ITER = 200000;
const PW_MIN = 10;
const ARTEN = ["Beobachtung", "Vorfall", "Absprache Lehrkräfte", "Gespräch mit SoS", "Sonstiges"];
const K_PRUEF = "fk_notizen_pruefwert";
const K_ENTWURF = "fk_notizen_entwurf";
const K_OFFEN = "fk_notizen_offenes_paket";

let passwort = null;        // nur im Arbeitsspeicher
let bearbeiteId = null;     // id der Notiz, die gerade bearbeitet wird
let letzteDatei = null;     // zuletzt erzeugtes Paket (für „nochmal speichern“)
let formAnhaenge = [];      // Anhänge im Formular: [{id, name, typ, groesse}]

const $ = (id) => document.getElementById(id);

// ---------- Hilfen ----------
const zwei = (n) => String(n).padStart(2, "0");
function lokalDatum(d = new Date()) {
  return `${d.getFullYear()}-${zwei(d.getMonth() + 1)}-${zwei(d.getDate())}`;
}
function lokalZeit(d = new Date()) {
  return `${lokalDatum(d)}T${zwei(d.getHours())}:${zwei(d.getMinutes())}:${zwei(d.getSeconds())}`;
}
function uuid() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
function istStandalone() {
  return window.navigator.standalone === true ||
    window.matchMedia("(display-mode: standalone)").matches;
}
function datumDeutsch(iso) {
  const [j, m, t] = iso.split("-");
  return `${t}.${m}.${j}`;
}

// ---------- Kryptografie (wie P0, Format fk-notizen) ----------
function b64(buf) {
  const a = new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000));
  return btoa(s);
}
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function schluessel(pw, salt) {
  const basis = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: KDF_ITER, hash: "SHA-256" },
    basis, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

async function verschluesseln(obj, pw) {   // Hülle trägt dieselbe Version wie der Inhalt
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await schluessel(pw, salt);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key,
    new TextEncoder().encode(JSON.stringify(obj)));
  return JSON.stringify({ format: FORMAT, v: obj.v || FORMAT_V, kdf: "PBKDF2-SHA256", iter: KDF_ITER,
    salt: b64(salt), iv: b64(iv), ct: b64(ct) });
}

async function entschluesseln(text, pw) {
  const p = JSON.parse(text);
  const key = await schluessel(pw, unb64(p.salt));
  const klar = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(p.iv) }, key, unb64(p.ct));
  return JSON.parse(new TextDecoder().decode(klar));
}

// Prüfwert: kleines verschlüsseltes Objekt. Lässt es sich mit dem
// eingegebenen Passwort öffnen, stimmt das Passwort.
async function pruefwertAnlegen(pw) {
  localStorage.setItem(K_PRUEF, await verschluesseln({ pruef: FORMAT }, pw));
}
async function passwortStimmt(pw) {
  try { return (await entschluesseln(localStorage.getItem(K_PRUEF), pw)).pruef === FORMAT; }
  catch (e) { return false; }
}

// ---------- Speicher (IndexedDB) ----------
let dbPromise = null;
function db() {
  if (!dbPromise) {
    dbPromise = new Promise((ok, nein) => {
      const r = indexedDB.open("fk_notizen", 2);   // v2 (K2c): Speicher „anhaenge“
      r.onupgradeneeded = () => {
        const d = r.result;
        if (!d.objectStoreNames.contains("notizen")) d.createObjectStore("notizen", { keyPath: "id" });
        if (!d.objectStoreNames.contains("anhaenge")) d.createObjectStore("anhaenge", { keyPath: "id" });
      };
      r.onsuccess = () => ok(r.result);
      r.onerror = () => nein(r.error);
    });
  }
  return dbPromise;
}
async function lies(speicher, art = "getAll", schluessel) {
  const d = await db();
  return new Promise((ok, nein) => {
    const st = d.transaction(speicher).objectStore(speicher);
    const q = art === "get" ? st.get(schluessel) : st[art]();
    q.onsuccess = () => ok(q.result); q.onerror = () => nein(q.error);
  });
}
const alleNotizen = () => lies("notizen");
async function schreibe(fn, speicher = "notizen") {
  const d = await db();
  return new Promise((ok, nein) => {
    const tx = d.transaction(speicher, "readwrite");
    fn(tx.objectStore(speicher));
    tx.oncomplete = () => ok(); tx.onerror = () => nein(tx.error); tx.onabort = () => nein(tx.error);
  });
}
const speichereNotiz = (n) => schreibe((s) => s.put(n));
const loescheNotizen = (ids) => schreibe((s) => ids.forEach((id) => s.delete(id)));

// ---------- Anhänge (K2c) ----------
// Daten (Base64) im Speicher „anhaenge“; Notiz/Entwurf halten nur die Liste.
const groesseText = (b) => b >= 1048576 ? `${(b / 1048576).toFixed(1).replace(".", ",")} MB` : `${Math.max(1, Math.round(b / 1024))} KB`;

async function fotoVerkleinern(datei) {
  const url = URL.createObjectURL(datei);
  try {
    const img = new Image();
    await new Promise((ok, nein) => {
      img.onload = ok; img.onerror = () => nein(new Error("Bild nicht lesbar"));
      img.src = url;
    });
    const f = Math.min(1, FOTO_MAX / Math.max(img.naturalWidth, img.naturalHeight));
    const c = document.createElement("canvas");
    c.width = Math.max(1, Math.round(img.naturalWidth * f));
    c.height = Math.max(1, Math.round(img.naturalHeight * f));
    const g = c.getContext("2d");
    g.fillStyle = "#fff"; g.fillRect(0, 0, c.width, c.height);   // Transparenz → weiß
    g.drawImage(img, 0, 0, c.width, c.height);
    const blob = await new Promise((ok) => c.toBlob(ok, "image/jpeg", FOTO_QUALI));
    if (!blob) throw new Error("Umwandeln in JPEG fehlgeschlagen");
    return new Uint8Array(await blob.arrayBuffer());
  } finally {
    URL.revokeObjectURL(url);
  }
}

async function anhaengeHinzufuegen(dateien) {
  const fehler = $("anhangFehler");
  fehler.textContent = "";
  const knoepfe = [$("anhangFoto"), $("anhangDatei")];
  knoepfe.forEach((k) => { k.disabled = true; });
  try {
    for (const datei of dateien) {
      try {
        let typ, daten;
        const istPdf = datei.type === "application/pdf" || /\.pdf$/i.test(datei.name || "");
        if (istPdf) {
          if (datei.size > PDF_MAX) throw new Error(`zu groß (max. ${groesseText(PDF_MAX)})`);
          daten = new Uint8Array(await datei.arrayBuffer());
          if (String.fromCharCode(...daten.subarray(0, 5)) !== "%PDF-") throw new Error("keine PDF-Datei");
          typ = "pdf";
        } else if ((datei.type || "").startsWith("image/") || !datei.type) {
          daten = await fotoVerkleinern(datei);
          typ = "foto";
        } else {
          throw new Error("nur Fotos und PDF");
        }
        const nr = formAnhaenge.filter((a) => a.typ === typ).length + 1;
        const meta = { id: uuid(), typ, groesse: daten.length,
          name: typ === "pdf" ? (datei.name || `Scan ${nr}.pdf`) : `Foto ${nr}` };
        await schreibe((s) => s.put({ id: meta.id, daten: b64(daten) }), "anhaenge");
        formAnhaenge.push(meta);
      } catch (e) {
        fehler.textContent += `${datei.name || "Datei"}: ${e && (e.message || e.name)}. `;
      }
    }
  } finally {
    knoepfe.forEach((k) => { k.disabled = false; });
    zeigeAnhaenge();
    entwurfSichern();
  }
}

async function zeigeAnhaenge() {
  const ul = $("anhaengeListe");
  ul.textContent = "";
  for (const a of formAnhaenge) {
    const li = document.createElement("li");
    if (a.typ === "foto") {
      const img = document.createElement("img");
      img.alt = "";
      lies("anhaenge", "get", a.id).then((r) => { if (r) img.src = "data:image/jpeg;base64," + r.daten; });
      li.appendChild(img);
    } else {
      const sym = document.createElement("span");
      sym.className = "sym"; sym.textContent = "PDF";
      li.appendChild(sym);
    }
    const t = document.createElement("span");
    t.className = "aname"; t.textContent = `${a.name} · ${groesseText(a.groesse)}`;
    const weg = document.createElement("button");
    weg.type = "button"; weg.className = "rot"; weg.textContent = "Entfernen";
    weg.addEventListener("click", () => {
      formAnhaenge = formAnhaenge.filter((x) => x.id !== a.id);
      zeigeAnhaenge(); entwurfSichern();
    });
    li.append(t, weg);
    ul.appendChild(li);
  }
  const fotos = formAnhaenge.filter((a) => a.typ === "foto").length;
  $("anhangHinweis").hidden = fotos < 2;
}

// Löscht Anhang-Daten, auf die keine Notiz, kein Entwurf und das Formular
// mehr verweisen (z. B. nach Export, Löschen, Entfernen, Abbrechen).
async function aufraeumen() {
  try {
    const behalten = new Set(formAnhaenge.map((a) => a.id));
    (await alleNotizen()).forEach((n) => (n.anhaenge || []).forEach((a) => behalten.add(a.id)));
    try {
      (JSON.parse(localStorage.getItem(K_ENTWURF) || "{}").anhaenge || []).forEach((a) => behalten.add(a.id));
    } catch (e) { /* egal */ }
    const ids = await lies("anhaenge", "getAllKeys");
    const weg = ids.filter((id) => !behalten.has(id));
    if (weg.length) await schreibe((s) => weg.forEach((id) => s.delete(id)), "anhaenge");
  } catch (e) { /* Aufräumen ist nicht kritisch */ }
}

// ---------- Formatierter Text (K2b) ----------
// Erlaubt sind nur: p, br, strong, em, u, ul, ol, li. Alles andere wird
// ausgepackt (Inhalt bleibt), script/style fallen ganz weg. Der PC
// bereinigt beim Import noch einmal selbst.
const ERLAUBT = { STRONG: "strong", B: "strong", EM: "em", I: "em", U: "u",
  UL: "ul", OL: "ol", LI: "li", P: "p", DIV: "p", BR: "br" };
const WEG = new Set(["SCRIPT", "STYLE", "TEMPLATE", "IFRAME", "OBJECT", "IMG"]);

function bereinige(html) {
  const quelle = document.createElement("template");
  quelle.innerHTML = html || "";
  const ziel = document.createElement("div");
  const kopiere = (von, nach) => {
    for (const k of von.childNodes) {
      if (k.nodeType === 3) { nach.appendChild(document.createTextNode(k.nodeValue)); continue; }
      if (k.nodeType !== 1 || WEG.has(k.tagName)) continue;
      let tag = ERLAUBT[k.tagName] || null;
      if (k.tagName === "SPAN") {   // Safari formatiert manchmal per style
        const st = k.getAttribute("style") || "";
        if (/font-weight:\s*(bold|[6-9]00)/.test(st)) tag = "strong";
        else if (/font-style:\s*italic/.test(st)) tag = "em";
        else if (/underline/.test(st)) tag = "u";
      }
      if (tag === "p" && k.querySelector("ul,ol,li,p,div")) tag = null;  // Block in Block: auspacken
      if (!tag) {
        if (/^(DIV|P)$/.test(k.tagName)) nach.appendChild(document.createComment("grenze"));
        kopiere(k, nach);
        if (/^(DIV|P)$/.test(k.tagName)) nach.appendChild(document.createComment("grenze"));
        continue;
      }
      const neu = document.createElement(tag);
      nach.appendChild(neu);
      if (tag !== "br") kopiere(k, neu);
    }
  };
  kopiere(quelle.content, ziel);
  // Lose Textstücke auf oberster Ebene zu Absätzen bündeln; Kommentare
  // markieren Grenzen ausgepackter Blöcke und fallen danach weg.
  let lauf = null;
  for (const k of [...ziel.childNodes]) {
    const block = k.nodeType === 1 && /^(P|UL|OL)$/.test(k.nodeName);
    if (k.nodeType === 8 || block) { if (k.nodeType === 8) k.remove(); lauf = null; continue; }
    if (k.nodeType === 3 && !k.nodeValue.trim() && !lauf) { k.remove(); continue; }
    if (k.nodeName === "BR" && !lauf) { ziel.replaceChild(document.createElement("p"), k); continue; }
    if (k.nodeName === "LI") {   // verirrter Listenpunkt
      const ul = document.createElement("ul"); ziel.replaceChild(ul, k); ul.appendChild(k); lauf = null; continue;
    }
    if (!lauf) { lauf = document.createElement("p"); ziel.insertBefore(lauf, k); }
    lauf.appendChild(k);
  }
  ziel.querySelectorAll("p").forEach((p) => {   // abschließendes <br> im Absatz ist überflüssig
    if (p.lastChild && p.lastChild.nodeName === "BR" && p.textContent.trim()) p.lastChild.remove();
  });
  // Leerzeilen behalten (leerer Absatz → <p><br></p>), am Ende abschneiden.
  ziel.querySelectorAll("p").forEach((p) => {
    if (!p.textContent.trim() && !p.querySelector("br")) p.appendChild(document.createElement("br"));
  });
  while (ziel.lastChild && ziel.lastChild.nodeName === "P" && !ziel.lastChild.textContent.trim()) {
    ziel.removeChild(ziel.lastChild);
  }
  return ziel.innerHTML;
}

// Reiner Text aus dem HTML: Pflichtfeld „text“ im Paket, Vorschau, Prüfung.
function klartext(html) {
  const t = document.createElement("template");
  t.innerHTML = html || "";
  let aus = "";
  const lauf = (knoten, nr) => {
    for (const k of knoten.childNodes) {
      if (k.nodeType === 3) { aus += k.nodeValue.replace(/\s+/g, " "); continue; }
      if (k.nodeType !== 1) continue;
      const tag = k.tagName;
      if (tag === "BR") { aus += "\n"; continue; }
      if (tag === "LI") {
        if (aus && !aus.endsWith("\n")) aus += "\n";
        aus += k.parentNode && k.parentNode.tagName === "OL" ? `${nr.n++}. ` : "• ";
        lauf(k, { n: 1 });
        aus += "\n";
        continue;
      }
      const block = ["P", "DIV", "UL", "OL"].includes(tag);
      if (block && aus && !aus.endsWith("\n")) aus += "\n";
      lauf(k, tag === "OL" ? { n: 1 } : nr);
      if (block && aus && !aus.endsWith("\n")) aus += "\n";
    }
  };
  lauf(t.content, { n: 1 });
  return aus.replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
}

// Alte Notizen (nur reiner Text) in Editor-HTML umwandeln.
function textZuHtml(text) {
  return (text || "").split("\n").map((z) => {
    const d = document.createElement("div");
    if (z) d.textContent = z; else d.appendChild(document.createElement("br"));
    return d.outerHTML;
  }).join("");
}

function formatKnoepfe() {
  document.querySelectorAll("#werkzeuge button").forEach((b) => {
    try { b.classList.toggle("an", document.queryCommandState(b.dataset.cmd)); } catch (e) { /* egal */ }
  });
}

// ---------- Formular ----------
function feldwerte() {
  const html = bereinige($("text").innerHTML);
  return {
    datum: $("datum").value,
    vorname: $("vorname").value.trim(),
    klasse: $("klasse").value.trim(),
    art: $("art").value || "Sonstiges",
    text: klartext(html),
    html,
    anhaenge: formAnhaenge.map((a) => ({ ...a })),
  };
}
function setzeFelder(w) {
  $("datum").value = w.datum || lokalDatum();
  $("vorname").value = w.vorname || "";
  $("klasse").value = w.klasse || "";
  $("art").value = ARTEN.includes(w.art) ? w.art : "Beobachtung";
  $("text").innerHTML = w.html ? bereinige(w.html) : textZuHtml(w.text);
  formAnhaenge = (w.anhaenge || []).map((a) => ({ ...a }));
  $("anhangFehler").textContent = "";
  zeigeAnhaenge();
}
// 1.2.1: Der Entwurf wird nicht mehr bei jedem Tastendruck komplett
// aufbereitet und gespeichert (bei langen Texten blockierte das die Eingabe),
// sondern erst nach einer kurzen Tipp-Pause – und sofort beim Verlassen der App.
let entwurfTimer = null;
function entwurfSofortSichern() {
  clearTimeout(entwurfTimer); entwurfTimer = null;
  if (bearbeiteId) return;   // beim Bearbeiten keinen Entwurf überschreiben
  try { localStorage.setItem(K_ENTWURF, JSON.stringify(feldwerte())); } catch (e) { /* egal */ }
}
function entwurfSichern() {
  if (bearbeiteId) return;
  clearTimeout(entwurfTimer);
  entwurfTimer = setTimeout(entwurfSofortSichern, 1000);
}
function entwurfVerwerfen() { clearTimeout(entwurfTimer); entwurfTimer = null; }
function formularLeeren() {
  entwurfVerwerfen();   // sonst schreibt ein wartender Timer den alten Entwurf zurück
  bearbeiteId = null;
  setzeFelder({});
  localStorage.removeItem(K_ENTWURF);
  $("formTitel").textContent = "Neue Notiz";
  $("abbrechen").hidden = true;
  $("formFehler").textContent = "";
}

async function notizSpeichern() {
  const w = feldwerte();
  const fehlt = [];
  if (!/^\d{4}-\d{2}-\d{2}$/.test(w.datum)) fehlt.push("Datum");
  if (!w.vorname) fehlt.push("Vorname");
  if (!w.text) fehlt.push("Text");
  if (fehlt.length) { $("formFehler").textContent = "Bitte ausfüllen: " + fehlt.join(", "); return; }
  let alt = null;
  if (bearbeiteId) alt = (await alleNotizen()).find((n) => n.id === bearbeiteId) || null;
  const notiz = {
    id: alt ? alt.id : uuid(),
    datum: w.datum, vorname: w.vorname, klasse: w.klasse, art: w.art, text: w.text,
    html: w.html, erstellt: alt ? alt.erstellt : lokalZeit(),
    anhaenge: w.anhaenge,
  };
  try {
    await speichereNotiz(notiz);
  } catch (e) {
    $("formFehler").textContent = `Speichern fehlgeschlagen: ${e && e.message}`;
    return;
  }
  formularLeeren();
  await liste();
  await aufraeumen();
}

async function bearbeiten(id) {
  const n = (await alleNotizen()).find((x) => x.id === id);
  if (!n) return;
  bearbeiteId = id;
  setzeFelder(n);
  $("formTitel").textContent = "Notiz bearbeiten";
  $("abbrechen").hidden = false;
  $("formFehler").textContent = "";
  $("formular").scrollIntoView({ behavior: "smooth" });
}

async function einzelnLoeschen(id) {
  const n = (await alleNotizen()).find((x) => x.id === id);
  if (!n) return;
  if (!confirm(`Notiz zu ${n.vorname} vom ${datumDeutsch(n.datum)} wirklich löschen? Sie wurde noch nicht exportiert.`)) return;
  await loescheNotizen([id]);
  if (bearbeiteId === id) formularLeeren();
  await liste();
  await aufraeumen();
}

// ---------- Liste ----------
async function liste() {
  const notizen = (await alleNotizen()).sort((a, b) =>
    b.datum.localeCompare(a.datum) || b.erstellt.localeCompare(a.erstellt));
  const ul = $("liste");
  ul.textContent = "";
  for (const n of notizen) {
    // Kompakt (K2b): Kopf + erste Textzeile; Antippen öffnet zum Bearbeiten.
    const li = document.createElement("li");
    const inhalt = document.createElement("div");
    inhalt.className = "eintrag";
    const kopf = document.createElement("div");
    kopf.className = "kopf";
    kopf.textContent = `${datumDeutsch(n.datum)} · ${n.vorname}${n.klasse ? " (" + n.klasse + ")" : ""} · `;
    const art = document.createElement("span");
    art.className = "art"; art.textContent = n.art;
    kopf.appendChild(art);
    if ((n.anhaenge || []).length) {
      const an = document.createElement("span");
      an.className = "art"; an.textContent = ` · Anhänge: ${n.anhaenge.length}`;
      kopf.appendChild(an);
    }
    const text = document.createElement("div");
    text.className = "text";
    text.textContent = (n.text.split("\n").find((z) => z.trim()) || "").trim();
    inhalt.append(kopf, text);
    inhalt.addEventListener("click", () => bearbeiten(n.id));
    const b2 = document.createElement("button");
    b2.className = "rot"; b2.textContent = "Löschen";
    b2.addEventListener("click", () => einzelnLoeschen(n.id));
    li.append(inhalt, b2);
    ul.appendChild(li);
  }
  $("anzahl").textContent = String(notizen.length);
  $("leer").hidden = notizen.length > 0;
  $("exportieren").disabled = notizen.length === 0 || !$("bestaetigen").hidden;
  return notizen;
}

// ---------- Passwortbereich ----------
function passwortAnzeige() {
  const hatPruef = !!localStorage.getItem(K_PRUEF);
  $("pwNeu").hidden = !!passwort || hatPruef;
  $("pwAlt").hidden = !!passwort || !hatPruef;
  $("pwBereit").hidden = !passwort;
}

// Liefert das Passwort oder null (Fehler steht dann in exportFehler).
async function passwortHolen() {
  if (passwort) return passwort;
  const fehler = $("exportFehler");
  if (!localStorage.getItem(K_PRUEF)) {
    const p1 = $("pw1").value, p2 = $("pw2").value;
    if (p1.length < PW_MIN) { fehler.textContent = `Passwort zu kurz (mindestens ${PW_MIN} Zeichen).`; return null; }
    if (p1 !== p2) { fehler.textContent = "Die beiden Eingaben stimmen nicht überein."; return null; }
    await pruefwertAnlegen(p1);
    passwort = p1;
  } else {
    const p = $("pw").value;
    if (!p) { fehler.textContent = "Bitte Passwort eingeben."; return null; }
    if (!(await passwortStimmt(p))) { fehler.textContent = "Passwort stimmt nicht."; $("pw").value = ""; return null; }
    passwort = p;
  }
  $("pw1").value = $("pw2").value = $("pw").value = "";
  passwortAnzeige();
  return passwort;
}

function passwortNeu() {
  if (!confirm("Passwort neu festlegen? Pakete, die noch mit dem alten Passwort auf IServ liegen, kann der PC dann nur noch mit dem alten Passwort öffnen.")) return;
  localStorage.removeItem(K_PRUEF);
  passwort = null;
  passwortAnzeige();
  $("exportFehler").textContent = "";
}

// ---------- Export ----------
function speichernAlsDatei(datei) {
  const url = URL.createObjectURL(datei);
  const a = document.createElement("a");
  a.href = url; a.download = datei.name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

async function exportieren() {
  const fehler = $("exportFehler");
  fehler.textContent = "";
  const knopf = $("exportieren");
  knopf.disabled = true;
  try {
    const pw = await passwortHolen();
    if (!pw) return;
    const notizen = await liste();
    if (!notizen.length) { fehler.textContent = "Keine Notizen zum Exportieren."; return; }
    const jetzt = new Date();
    const mitAnhang = notizen.some((n) => (n.anhaenge || []).length);
    const paketNotizen = [];
    for (const n of notizen) {
      const eintrag = { id: n.id, datum: n.datum, vorname: n.vorname,
        klasse: n.klasse || "", art: n.art || "Sonstiges", text: n.text,
        html: n.html || "", erstellt: n.erstellt };
      if ((n.anhaenge || []).length) {
        eintrag.anhaenge = [];
        for (const a of n.anhaenge) {
          const r = await lies("anhaenge", "get", a.id);
          if (!r) throw new Error(`Anhang „${a.name}“ bei ${n.vorname} fehlt – bitte Notiz öffnen und prüfen`);
          eintrag.anhaenge.push({ name: a.name, typ: a.typ, daten: r.daten });
        }
      }
      paketNotizen.push(eintrag);
    }
    const paket = {
      format: FORMAT, v: mitAnhang ? FORMAT_V_ANHANG : FORMAT_V, paket_id: uuid(),
      erstellt: lokalZeit(jetzt), app_version: APP_VERSION, notizen: paketNotizen,
    };
    const name = `fk-notizen_${lokalZeit(jetzt).replace(/[-:]/g, "")}.txt`;
    const inhalt = await verschluesseln(paket, pw);
    letzteDatei = new File([inhalt], name, { type: "text/plain" });
    // Merken, welche Notizen in welchem Stand im Paket stecken – auch über
    // einen Neustart der App hinweg (iPadOS beendet PWAs gern im Hintergrund).
    const stand = {};
    notizen.forEach((n) => { stand[n.id] = JSON.stringify(n); });
    localStorage.setItem(K_OFFEN, JSON.stringify({ name, anzahl: notizen.length, stand }));
    speichernAlsDatei(letzteDatei);
    zeigeBestaetigung();
  } catch (e) {
    fehler.textContent = `Export fehlgeschlagen: ${e && (e.message || e.name)}`;
  } finally {
    await liste();
  }
}

function offenesPaket() {
  try { return JSON.parse(localStorage.getItem(K_OFFEN) || "null"); } catch (e) { return null; }
}

function zeigeBestaetigung() {
  const o = offenesPaket();
  if (!o) { $("bestaetigen").hidden = true; return; }
  $("bestText").textContent =
    `Paket „${o.name}“ mit ${o.anzahl} Notiz(en) erstellt. Liegt die Datei im IServ-Ordner? ` +
    "Dann werden diese Notizen am iPad gelöscht.";
  $("bestNochmal").hidden = !letzteDatei;   // nach Neustart ist die Datei nicht mehr da
  $("bestaetigen").hidden = false;
  $("exportieren").disabled = true;
}

async function bestaetigt(ja) {
  const o = offenesPaket();
  localStorage.removeItem(K_OFFEN);
  $("bestaetigen").hidden = true;
  if (ja && o) {
    // Nur Notizen löschen, die seit dem Export unverändert sind.
    const aktuell = await alleNotizen();
    const weg = aktuell.filter((n) => o.stand[n.id] === JSON.stringify(n)).map((n) => n.id);
    const geaendert = aktuell.filter((n) => o.stand[n.id] && o.stand[n.id] !== JSON.stringify(n)).length;
    await loescheNotizen(weg);
    if (bearbeiteId && weg.includes(bearbeiteId)) formularLeeren();
    await aufraeumen();
    $("exportFehler").textContent = geaendert
      ? `${geaendert} Notiz(en) wurden nach dem Export geändert und bleiben deshalb in der Liste.` : "";
  }
  letzteDatei = null;
  await liste();
}

// ---------- Hinweise ----------
async function warnungen() {
  const box = $("warnungen");
  box.textContent = "";
  const add = (t) => { const d = document.createElement("div"); d.className = "warnung"; d.textContent = t; box.appendChild(d); };
  if (!window.crypto || !crypto.subtle) add("Verschlüsselung nicht verfügbar – Export geht hier nicht (nur über HTTPS).");
  if (!istStandalone()) add("Bitte vom Home-Bildschirm starten (Teilen → „Zum Home-Bildschirm“). Im Safari-Tab kann iPadOS gespeicherte Notizen nach einigen Tagen ohne Besuch löschen.");
  if (navigator.storage && navigator.storage.persist) {
    try { await navigator.storage.persist(); } catch (e) { /* egal */ }
  }
}

// ---------- Start ----------
window.addEventListener("load", async () => {
  const sel = $("art");
  ARTEN.forEach((a) => { const o = document.createElement("option"); o.value = o.textContent = a; sel.appendChild(o); });
  let entwurf = {};
  try { entwurf = JSON.parse(localStorage.getItem(K_ENTWURF) || "{}"); } catch (e) { entwurf = {}; }
  setzeFelder(entwurf);
  ["datum", "vorname", "klasse", "art", "text"].forEach((id) => $(id).addEventListener("input", entwurfSichern));
  $("art").addEventListener("change", entwurfSichern);
  $("speichern").addEventListener("click", notizSpeichern);
  $("abbrechen").addEventListener("click", () => { formularLeeren(); aufraeumen(); });
  // Anhänge (K2c): zwei versteckte Dateifelder, eins direkt für die Kamera.
  $("anhangFoto").addEventListener("click", () => $("dateiKamera").click());
  $("anhangDatei").addEventListener("click", () => $("dateiWahl").click());
  ["dateiKamera", "dateiWahl"].forEach((id) => $(id).addEventListener("change", async (e) => {
    const dateien = [...e.target.files];
    e.target.value = "";
    if (dateien.length) await anhaengeHinzufuegen(dateien);
  }));
  $("leeren").addEventListener("click", () => {
    if (($("text").textContent.trim() || formAnhaenge.length) && !confirm("Eingaben (auch Anhänge) verwerfen?")) return;
    formularLeeren();
    aufraeumen();
  });
  // Formatleiste: pointerdown verhindern, damit Auswahl/Tastatur bleiben.
  document.querySelectorAll("#werkzeuge button").forEach((b) => {
    b.addEventListener("pointerdown", (e) => e.preventDefault());
    b.addEventListener("mousedown", (e) => e.preventDefault());
    b.addEventListener("click", () => {
      $("text").focus();
      document.execCommand(b.dataset.cmd, false, null);
      formatKnoepfe();
      entwurfSichern();
    });
  });
  document.addEventListener("selectionchange", formatKnoepfe);
  // Einfügen nur als reiner Text (kein fremdes Format aus anderen Apps).
  $("text").addEventListener("paste", (e) => {
    const t = e.clipboardData && e.clipboardData.getData("text/plain");
    if (t == null) return;
    e.preventDefault();
    // 1.2.1: Mehrzeiligen Text als fertige Absätze in einem Schritt einsetzen –
    // insertText mit vielen Zeilenumbrüchen ist in Safari sehr langsam.
    if (t.includes("\n")) document.execCommand("insertHTML", false, textZuHtml(t.replace(/\r\n?/g, "\n")));
    else document.execCommand("insertText", false, t);
  });
  // 1.2.1: Beim Verlassen der App Entwurf sofort sichern; beim Zurückkehren
  // das Textfeld neu aktivieren (iPadOS verliert sonst manchmal die Tastatureingabe).
  let warImText = false;
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") {
      warImText = document.activeElement === $("text");
      entwurfSofortSichern();
    } else if (warImText) {
      const t = $("text");
      const sel = window.getSelection();
      const r = sel && sel.rangeCount ? sel.getRangeAt(0).cloneRange() : null;
      t.blur();
      setTimeout(() => {
        t.focus();
        if (r && t.contains(r.startContainer)) { sel.removeAllRanges(); sel.addRange(r); }
      }, 50);
    }
  });
  window.addEventListener("pagehide", entwurfSofortSichern);
  $("exportieren").addEventListener("click", exportieren);
  $("bestJa").addEventListener("click", () => bestaetigt(true));
  $("bestNein").addEventListener("click", () => bestaetigt(false));
  $("bestNochmal").addEventListener("click", () => { if (letzteDatei) speichernAlsDatei(letzteDatei); });
  $("pwReset").addEventListener("click", passwortNeu);
  $("fuss").textContent = `Version ${APP_VERSION} · Format ${FORMAT} v${FORMAT_V}/v${FORMAT_V_ANHANG}`;

  passwortAnzeige();
  await warnungen();
  await liste();
  await aufraeumen();
  zeigeBestaetigung();
  if ("serviceWorker" in navigator) {
    try { await navigator.serviceWorker.register("sw.js"); } catch (e) { /* offline-Start geht dann nicht */ }
  }
});
