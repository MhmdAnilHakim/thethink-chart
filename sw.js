/* THETHINK CHART service worker: cache tampilan saja.
   Data/API (server HP via Funnel, origin lain) tidak pernah di-cache;
   server.json selalu dari jaringan supaya alamat server tidak basi. */
const CACHE = "thethink-chart-v1";
const SHELL = [
  "./",
  "index.html",
  "manifest.webmanifest",
  "ikon/ikon-192.png",
  "ikon/ikon-512.png",
  "ikon/ikon-maskable-512.png",
  "ikon/apple-touch-icon.png"
];
self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys()
      .then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});
self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== self.location.origin) return;
  if (url.pathname.endsWith("server.json")) return; // selalu jaringan
  if (e.request.mode === "navigate") {
    // Halaman: jaringan dulu (versi terbaru), cache hanya cadangan offline.
    e.respondWith(
      fetch(e.request)
        .then((r) => {
          const salin = r.clone();
          caches.open(CACHE).then((c) => c.put("index.html", salin));
          return r;
        })
        .catch(() => caches.match("index.html"))
    );
    return;
  }
  e.respondWith(
    caches.match(e.request).then((ada) => {
      const jaringan = fetch(e.request)
        .then((r) => {
          if (r.ok) {
            const salin = r.clone();
            caches.open(CACHE).then((c) => c.put(e.request, salin));
          }
          return r;
        })
        .catch(() => ada);
      return ada || jaringan;
    })
  );
});
