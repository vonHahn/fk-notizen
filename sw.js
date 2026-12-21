// Service Worker der Notizen-PWA: alle Dateien beim Installieren speichern,
// danach zuerst aus dem Speicher liefern (offline-fähig).
// Bei jeder Code-Änderung CACHE hochzählen, sonst bekommt das iPad das Update nicht.
const CACHE = "fk-notizen-v4";   // v3: K2c Anhänge; v4: 1.2.1 Hänger bei langen Texten
const FILES = [
  "./", "./index.html", "./app.js", "./manifest.json",
  "./icon-180.png", "./icon-512.png"
];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES)));
  self.skipWaiting();
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (e) => {
  if (e.request.method !== "GET") return;
  if (new URL(e.request.url).origin !== self.location.origin) return;
  e.respondWith(
    caches.match(e.request, { ignoreSearch: true }).then((hit) => hit || fetch(e.request))
  );
});
