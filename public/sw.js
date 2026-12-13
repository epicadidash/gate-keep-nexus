// Service worker: makes the pages load with no internet.
// Strategy: network first (so updates arrive), but fall back to the cache after 3.5 s or on failure.
// API calls are never cached.
const VERSION = "gp-v2";
const SHELL = [
  "/", "/admin", "/scan", "/ticket",
  "/css/app.css",
  "/js/common.js", "/js/gp-core.js", "/js/scan.js", "/js/ticket.js", "/js/admin.js",
  "/vendor/qrcode.js", "/vendor/jsQR.js", "/vendor/nacl-fast.min.js",
  "/manifest.webmanifest", "/manifest-scan.webmanifest",
  "/icons/icon.svg", "/icons/icon-192.png", "/icons/icon-512.png",
];

self.addEventListener("install", (e) => {
  e.waitUntil(
    caches.open(VERSION)
      .then((c) => Promise.all(SHELL.map((u) => c.add(u).catch(() => {}))))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== location.origin || url.pathname.startsWith("/api/")) return;

  e.respondWith((async () => {
    const network = fetch(req).then(async (res) => {
      if (res.ok) {
        const cache = await caches.open(VERSION);
        cache.put(req, res.clone()).catch(() => {});
      }
      return res;
    });
    const cached = () => caches.match(req, { ignoreSearch: true });
    try {
      return await Promise.race([
        network,
        new Promise((_, rej) => setTimeout(() => rej(new Error("slow")), 3500)),
      ]);
    } catch {
      const hit = await cached();
      if (hit) return hit;
      try { return await network; } catch { return Response.error(); }
    }
  })());
});
