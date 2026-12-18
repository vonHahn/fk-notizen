// Förderkompass Notizen (K2) – iPad-PWA.
// Format: AUSTAUSCHFORMAT.md (fk-notizen v1). Richtung nur iPad → PC.
// Notizen liegen bis zum Export unverschlüsselt in IndexedDB (Entscheidung
// 17.12.2026). Das Passwort wird nie gespeichert, nur ein verschlüsselter
// Prüfwert, damit Tippfehler beim Export auffallen.
"use strict";

const APP_VERSION = "1.0.0";
const FORMAT = "fk-notizen";
const FORMAT_V = 1;
const KDF_ITER = 200000;
const PW_MIN = 10;
const ARTEN = ["Beobachtung", "Vorfall", "Absprache Lehrkräfte", "Gespräch mit SoS", "Sonstiges"];
const K_PRUEF = "fk_notizen_pruefwert";
const K_ENTWURF = "fk_notizen_entwurf";
const K_OFFEN = "fk_notizen_offenes_paket";

let passwort = null;        // nur im Arbeitsspeicher
let bearbeiteId = null;     // id der Notiz, die gerade bearbeitet wird
let letzteDatei = null;     // zuletzt erzeugtes Paket (für „nochmal speichern“)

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

async function verschluesseln(obj, pw) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await schluessel(pw, salt);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key,
    new TextEncoder().encode(JSON.stringify(obj)));
  return JSON.stringify({ format: FORMAT, v: FORMAT_V, kdf: "PBKDF2-SHA256", iter: KDF_ITER,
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
      const r = indexedDB.open("fk_notizen", 1);
      r.onupgradeneeded = () => r.result.createObjectStore("notizen", { keyPath: "id" });
      r.onsuccess = () => ok(r.result);
      r.onerror = () => nein(r.error);
    });
  }
  return dbPromise;
}
async function alleNotizen() {
  const d = await db();
  return new Promise((ok, nein) => {
    const q = d.transaction("notizen").objectStore("notizen").getAll();
    q.onsuccess = () => ok(q.result); q.onerror = () => nein(q.error);
  });
}
async function schreibe(fn) {
  const d = await db();
  return new Promise((ok, nein) => {
    const tx = d.transaction("notizen", "readwrite");
    fn(tx.objectStore("notizen"));
    tx.oncomplete = () => ok(); tx.onerror = () => nein(tx.error); tx.onabort = () => nein(tx.error);
  });
}
const speichereNotiz = (n) => schreibe((s) => s.put(n));
const loescheNotizen = (ids) => schreibe((s) => ids.forEach((id) => s.delete(id)));

// ---------- Formular ----------
function feldwerte() {
  return {
    datum: $("datum").value,
    vorname: $("vorname").value.trim(),
    klasse: $("klasse").value.trim(),
    art: $("art").value || "Sonstiges",
    text: $("text").value.trim(),
  };
}
function setzeFelder(w) {
  $("datum").value = w.datum || lokalDatum();
  $("vorname").value = w.vorname || "";
  $("klasse").value = w.klasse || "";
  $("art").value = ARTEN.includes(w.art) ? w.art : "Beobachtung";
  $("text").value = w.text || "";
}
function entwurfSichern() {
  if (bearbeiteId) return;   // beim Bearbeiten keinen Entwurf überschreiben
  try { localStorage.setItem(K_ENTWURF, JSON.stringify(feldwerte())); } catch (e) { /* egal */ }
}
function formularLeeren() {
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
    erstellt: alt ? alt.erstellt : lokalZeit(),
  };
  try {
    await speichereNotiz(notiz);
  } catch (e) {
    $("formFehler").textContent = `Speichern fehlgeschlagen: ${e && e.message}`;
    return;
  }
  formularLeeren();
  await liste();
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
}

// ---------- Liste ----------
async function liste() {
  const notizen = (await alleNotizen()).sort((a, b) =>
    b.datum.localeCompare(a.datum) || b.erstellt.localeCompare(a.erstellt));
  const ul = $("liste");
  ul.textContent = "";
  for (const n of notizen) {
    const li = document.createElement("li");
    const kopf = document.createElement("div");
    kopf.className = "kopf";
    kopf.textContent = `${datumDeutsch(n.datum)} · ${n.vorname}${n.klasse ? " (" + n.klasse + ")" : ""} · `;
    const art = document.createElement("span");
    art.className = "art"; art.textContent = n.art;
    kopf.appendChild(art);
    const text = document.createElement("div");
    text.className = "text";
    text.textContent = n.text.length > 300 ? n.text.slice(0, 300) + " …" : n.text;
    const b1 = document.createElement("button");
    b1.className = "zweit"; b1.textContent = "Bearbeiten";
    b1.addEventListener("click", () => bearbeiten(n.id));
    const b2 = document.createElement("button");
    b2.className = "rot"; b2.textContent = "Löschen";
    b2.addEventListener("click", () => einzelnLoeschen(n.id));
    li.append(kopf, text, b1, b2);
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
    const paket = {
      format: FORMAT, v: FORMAT_V, paket_id: uuid(), erstellt: lokalZeit(jetzt),
      app_version: APP_VERSION,
      notizen: notizen.map((n) => ({ id: n.id, datum: n.datum, vorname: n.vorname,
        klasse: n.klasse || "", art: n.art || "Sonstiges", text: n.text, erstellt: n.erstellt })),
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
  $("abbrechen").addEventListener("click", formularLeeren);
  $("leeren").addEventListener("click", () => {
    if ($("text").value.trim() && !confirm("Eingaben verwerfen?")) return;
    formularLeeren();
  });
  $("exportieren").addEventListener("click", exportieren);
  $("bestJa").addEventListener("click", () => bestaetigt(true));
  $("bestNein").addEventListener("click", () => bestaetigt(false));
  $("bestNochmal").addEventListener("click", () => { if (letzteDatei) speichernAlsDatei(letzteDatei); });
  $("pwReset").addEventListener("click", passwortNeu);
  $("fuss").textContent = `Version ${APP_VERSION} · Format ${FORMAT} v${FORMAT_V}`;

  passwortAnzeige();
  await warnungen();
  await liste();
  zeigeBestaetigung();
  if ("serviceWorker" in navigator) {
    try { await navigator.serviceWorker.register("sw.js"); } catch (e) { /* offline-Start geht dann nicht */ }
  }
});
