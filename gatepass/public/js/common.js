// Small helpers shared by all pages (no framework).

export const $ = (sel, root = document) => root.querySelector(sel);

/** Create an element safely: text goes through textContent, never innerHTML. */
export function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    n.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return n;
}

export const pad = (n) => String(n).padStart(2, "0");
export function fmtTime(ms) {
  if (!ms) return "";
  const d = new Date(ms);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
export function fmtDateTime(ms) {
  if (!ms) return "";
  const d = new Date(ms);
  return `${d.getDate()} ${d.toLocaleString(undefined, { month: "short" })} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** fetch wrapper: JSON in/out, timeout, errors carry .status (undefined = network failure). */
export async function api(path, { method = "GET", body, headers = {}, timeout = 8000 } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(path, {
      method,
      headers: { ...(body ? { "content-type": "application/json" } : {}), ...headers },
      body: body ? JSON.stringify(body) : undefined,
      signal: ctrl.signal,
      cache: "no-store",
    });
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { /* not json */ }
    if (!res.ok) {
      const e = new Error((data && data.error) || `HTTP ${res.status}`);
      e.status = res.status;
      throw e;
    }
    return data;
  } finally {
    clearTimeout(timer);
  }
}

let toastTimer;
export function toast(msg, ms = 2600) {
  document.querySelectorAll(".toast").forEach((t) => t.remove());
  const t = el("div", { class: "toast", text: msg });
  document.body.append(t);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.remove(), ms);
}

/* ------------------------------------------------------------------ IndexedDB */
export function openDb(name, version, stores) {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(name, version);
    req.onupgradeneeded = () => {
      const db = req.result;
      for (const [store, keyPath] of Object.entries(stores)) {
        if (!db.objectStoreNames.contains(store)) db.createObjectStore(store, { keyPath });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
const wrap = (req) => new Promise((res, rej) => { req.onsuccess = () => res(req.result); req.onerror = () => rej(req.error); });
export const idb = {
  get: (db, s, k) => wrap(db.transaction(s).objectStore(s).get(k)),
  all: (db, s) => wrap(db.transaction(s).objectStore(s).getAll()),
  put: (db, s, v) => wrap(db.transaction(s, "readwrite").objectStore(s).put(v)),
  del: (db, s, k) => wrap(db.transaction(s, "readwrite").objectStore(s).delete(k)),
  clear: (db, s) => wrap(db.transaction(s, "readwrite").objectStore(s).clear()),
  putMany(db, s, vals) {
    return new Promise((res, rej) => {
      const tx = db.transaction(s, "readwrite");
      const st = tx.objectStore(s);
      for (const v of vals) st.put(v);
      tx.oncomplete = () => res();
      tx.onerror = () => rej(tx.error);
    });
  },
};

/* ------------------------------------------------------------------------ QR */
/** Draw text as a QR code on a canvas (uses the bundled qrcode-generator, global `qrcode`). */
export function drawQr(canvas, text, { ecc = "L", targetPx = 600, margin = 2 } = {}) {
  const qr = qrcode(0, ecc);
  qr.addData(text);
  qr.make();
  const n = qr.getModuleCount();
  const total = n + margin * 2;
  const scale = Math.max(2, Math.floor(targetPx / total));
  canvas.width = canvas.height = total * scale;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#fff";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#000";
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (qr.isDark(r, c)) ctx.fillRect((c + margin) * scale, (r + margin) * scale, scale, scale);
    }
  }
}

/* --------------------------------------------------------------------- sound */
let actx;
export function beep(kind = "ok") {
  try {
    actx = actx || new (window.AudioContext || window.webkitAudioContext)();
    const tones = kind === "ok" ? [[880, 0, .09], [1320, .09, .12]] : kind === "warn" ? [[520, 0, .18]] : [[220, 0, .16], [160, .17, .22]];
    for (const [f, at, dur] of tones) {
      const o = actx.createOscillator(), g = actx.createGain();
      o.type = kind === "ok" ? "sine" : "square";
      o.frequency.value = f;
      g.gain.value = 0.12;
      o.connect(g); g.connect(actx.destination);
      o.start(actx.currentTime + at); o.stop(actx.currentTime + at + dur);
    }
  } catch { /* audio not available */ }
}
export const vibrate = (pattern) => {
  try {
    if (navigator.vibrate && (!navigator.userActivation || navigator.userActivation.hasBeenActive)) navigator.vibrate(pattern);
  } catch { /* ignore */ }
};

export function registerSW() {
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
}
