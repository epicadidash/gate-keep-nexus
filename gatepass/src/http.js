// Minimal HTTP server: /api/* -> API handler, everything else -> static files from /public.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
};

const SEC_HEADERS = {
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "permissions-policy": "camera=(self), geolocation=()",
  "x-frame-options": "DENY",
};

export function createHttpServer(api, publicDir) {
  const root = path.resolve(publicDir);

  function resolveFile(urlPath) {
    let p;
    try { p = decodeURIComponent(urlPath); } catch { return null; }
    if (p.includes("\0")) return null;
    if (p === "/" || p === "") p = "/index.html";
    const candidates = path.extname(p) ? [p] : [p + ".html", path.join(p, "index.html")];
    for (const c of candidates) {
      const full = path.resolve(root, "." + c);
      if (full !== root && !full.startsWith(root + path.sep)) return null; // path traversal guard
      try {
        if (fs.statSync(full).isFile()) return full;
      } catch { /* try next */ }
    }
    return null;
  }

  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, "http://localhost");

      if (url.pathname.startsWith("/api/") || url.pathname === "/api") {
        const chunks = [];
        let size = 0;
        for await (const c of req) {
          size += c.length;
          if (size > 1_000_000) {
            res.writeHead(413, SEC_HEADERS);
            return res.end();
          }
          chunks.push(c);
        }
        const out = await api.handle({
          method: req.method,
          path: url.pathname,
          query: Object.fromEntries(url.searchParams),
          headers: req.headers,
          rawBody: Buffer.concat(chunks).toString("utf8"),
        });
        res.writeHead(out.status, { ...SEC_HEADERS, ...out.headers });
        return res.end(out.body);
      }

      if (req.method !== "GET" && req.method !== "HEAD") {
        res.writeHead(405, SEC_HEADERS);
        return res.end();
      }
      const file = resolveFile(url.pathname);
      if (!file) {
        res.writeHead(404, { ...SEC_HEADERS, "content-type": "text/plain; charset=utf-8" });
        return res.end("Not found");
      }
      const ext = path.extname(file);
      const immutable = file.includes(`${path.sep}vendor${path.sep}`) || file.includes(`${path.sep}icons${path.sep}`);
      res.writeHead(200, {
        ...SEC_HEADERS,
        "content-type": MIME[ext] || "application/octet-stream",
        "cache-control": immutable ? "public, max-age=86400" : "no-cache",
        ...(path.basename(file) === "sw.js" ? { "service-worker-allowed": "/" } : {}),
      });
      if (req.method === "HEAD") return res.end();
      fs.createReadStream(file).pipe(res);
    } catch (e) {
      console.error(e);
      if (!res.headersSent) res.writeHead(500, SEC_HEADERS);
      res.end("Server error");
    }
  });
}
