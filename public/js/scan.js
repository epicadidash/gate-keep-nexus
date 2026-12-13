// Scanner PWA.
//  - Verifies tickets on the device in ~1-3 ms (Ed25519 issuer + ECDSA phone signature), no network needed.
//  - Keeps a local copy of "who is checked in / revoked / linked to a phone" by polling /api/feed.
//  - Online: asks the server (authoritative, first scan wins). Offline: accepts locally and queues for /api/sync.
//  - Optional home-gate routing so two offline gates can never both admit the same ticket.
import { $, el, api, openDb, idb, fmtTime, beep, vibrate, registerSW } from "./common.js";
import { b64u, verifyScan, shardOf, parseQr } from "./gp-core.js";

registerSW();

/* ------------------------------------------------------------------ config */
const CFG_KEY = "gp.scanner.cfg";
const SINCE_KEY = "gp.scanner.since";
const OFFSET_KEY = "gp.scanner.offset";
const LOG_KEY = "gp.scanner.log";
const DEFAULTS = { key: "", eventId: "", pk: "", gate: "Gate 1", gateNo: 1, gateCount: 1, mode: "confirm", strict: false, sound: true };
const parse = (s, d) => { try { return JSON.parse(s) ?? d; } catch { return d; } };
let cfg = { ...DEFAULTS, ...parse(localStorage.getItem(CFG_KEY), {}) };
const saveCfg = () => localStorage.setItem(CFG_KEY, JSON.stringify(cfg));

// Setup link from the admin page: /scan#k=<scannerKey>&e=<eventId>&pk=<issuerPublicKey>
if (location.hash.length > 1) {
  const p = new URLSearchParams(location.hash.slice(1));
  if (p.get("k")) cfg.key = p.get("k");
  if (p.get("e")) cfg.eventId = p.get("e");
  if (p.get("pk")) cfg.pk = p.get("pk");
  saveCfg();
  history.replaceState(null, "", location.pathname);
}

/* ------------------------------------------------------------------- state */
let db;
const tickets = new Map();      // ticketId -> { ticketId, b: linked to phone, r: revoked, c: checked-in time, g: gate }
let pending = new Set();        // ticketIds with scans not yet synced
let queueLen = 0;
let issuerPub = cfg.pk ? b64u.dec(cfg.pk) : null;
let offset = Number(localStorage.getItem(OFFSET_KEY) || 0); // server clock minus local clock
let online = false;
let since = 0;
let flushing = false, polling = false, busy = false;
let lastKey = "", lastSeen = 0;
const nowMs = () => Date.now() + offset;
const headers = () => ({ "x-scanner-key": cfg.key });

const REASONS = {
  not_a_ticket: ["NOT A TICKET", "This QR is not a GatePass code"],
  wrong_event: ["WRONG EVENT", "Ticket belongs to another event"],
  bad_signature: ["FAKE TICKET", "Signature check failed"],
  bad_device_signature: ["FAKE TICKET", "Phone signature check failed"],
  qr_expired: ["EXPIRED QR", "Screenshot? Ask the guest to open their live ticket"],
  qr_future: ["CLOCK MISMATCH", "Ask the guest to reload their ticket"],
  revoked: ["CANCELLED", "This ticket was cancelled"],
  device_required: ["OPEN LIVE TICKET", "Linked to a phone: static QR not accepted"],
  device_mismatch: ["WRONG PHONE", "Ticket is linked to a different phone"],
  device_unlinked: ["TICKET RESET", "Ticket was reset: guest must re-link"],
  not_found: ["UNKNOWN TICKET", "Not in this event"],
};

/* -------------------------------------------------------------------- UI */
const resultEl = $("#result");
let resultTimer;
function show(kind, big, name, sub, ms) {
  resultEl.className = `result show ${kind}`;
  resultEl.querySelector(".big").textContent = big;
  resultEl.querySelector(".name").textContent = name || "";
  resultEl.querySelector(".sub").textContent = sub || "";
  resultEl.querySelector(".ms").textContent = ms || "";
  clearTimeout(resultTimer);
  resultTimer = setTimeout(() => resultEl.classList.remove("show"), kind === "ok" ? 1300 : 2600);
  if (cfg.sound) { beep(kind); vibrate(kind === "ok" ? 60 : [120, 60, 120]); }
}
resultEl.addEventListener("click", () => resultEl.classList.remove("show"));

const logEntries = parse(localStorage.getItem(LOG_KEY), []);
function addLog(kind, text, sub) {
  logEntries.unshift({ t: Date.now(), kind, text, sub });
  logEntries.length = Math.min(logEntries.length, 40);
  localStorage.setItem(LOG_KEY, JSON.stringify(logEntries));
  renderLog();
}
function renderLog() {
  $("#log").replaceChildren(...logEntries.map((e) =>
    el("div", { class: "logitem" },
      el("span", { class: "t", text: fmtTime(e.t) }),
      el("span", { class: `chip ${e.kind}`, text: e.text }),
      el("span", { class: "muted", text: e.sub || "" }))));
}

function showAlert(text, bad = false) {
  const a = $("#alertbar");
  a.textContent = text;
  a.className = `alertbar show${bad ? " bad" : ""}`;
}
$("#alertbar").addEventListener("click", () => $("#alertbar").classList.remove("show"));

function setOnline(v) {
  const was = online;
  online = v;
  $("#dot").classList.toggle("on", v);
  $("#net").textContent = v ? "online" : "offline";
  if (v && !was) { refreshPubKey(); }
}

function updateHeader() {
  let checked = 0;
  for (const t of tickets.values()) if (t.c) checked++;
  $("#count").textContent = `${checked} / ${tickets.size}`;
  $("#gatechip").textContent = cfg.gateCount > 1 ? `${cfg.gate} (${cfg.gateNo}/${cfg.gateCount})` : cfg.gate;
  const p = $("#pending");
  p.hidden = queueLen === 0;
  p.textContent = `${queueLen} queued`;
}

/* ----------------------------------------------------------- local storage */
async function loadLocal() {
  db = await openDb("gatepass-scanner", 1, { queue: "scanId", tickets: "ticketId" });
  const meta = parse(localStorage.getItem(SINCE_KEY), {});
  if (meta.eventId === cfg.eventId) since = meta.since || 0;
  else await idb.clear(db, "tickets");
  for (const t of await idb.all(db, "tickets")) tickets.set(t.ticketId, t);
  await recountQueue();
}
async function recountQueue() {
  const q = await idb.all(db, "queue");
  queueLen = q.length;
  pending = new Set(q.map((x) => x.ticketId));
  updateHeader();
}
function markLocal(ticketId, at, gate) {
  const rec = { ...(tickets.get(ticketId) || { ticketId, b: 0, r: 0 }), c: at || 1, g: gate || "" };
  tickets.set(ticketId, rec);
  idb.put(db, "tickets", rec).catch(() => {});
  updateHeader();
}

/* ------------------------------------------------------------- network sync */
async function refreshPubKey() {
  try {
    const r = await api("/api/pubkey", { timeout: 4000 });
    if (r.publicKey && r.publicKey !== cfg.pk) {
      cfg.pk = r.publicKey;
      saveCfg();
    }
    issuerPub = b64u.dec(cfg.pk);
  } catch { /* offline: keep cached key */ }
}

async function pollFeed() {
  if (polling || !cfg.key || !cfg.eventId || !db) return;
  polling = true;
  try {
    const t0 = Date.now();
    const f = await api(`/api/feed?eventId=${encodeURIComponent(cfg.eventId)}&since=${since}`, { headers: headers(), timeout: 4000 });
    setOnline(true);
    offset = f.now - (t0 + Date.now()) / 2;
    localStorage.setItem(OFFSET_KEY, String(offset));
    const upserts = [];
    for (const c of f.changes) {
      const old = tickets.get(c.t);
      const keep = pending.has(c.t); // our own unsynced scan wins locally until it is synced
      const rec = { ticketId: c.t, b: c.b, r: c.r, c: keep ? (old && old.c) || c.c : c.c, g: keep ? (old && old.g) || c.g : c.g };
      tickets.set(c.t, rec);
      upserts.push(rec);
    }
    if (upserts.length) await idb.putMany(db, "tickets", upserts);
    since = Math.max(0, f.now - 3000);
    localStorage.setItem(SINCE_KEY, JSON.stringify({ eventId: cfg.eventId, since }));
    updateHeader();
    if (queueLen) flushQueue();
  } catch (e) {
    if (e.status === 401) { showAlert("Scanner key rejected by server. Check Settings.", true); setOnline(true); }
    else setOnline(false);
  } finally {
    polling = false;
  }
}

async function flushQueue() {
  if (flushing || !db) return;
  flushing = true;
  try {
    for (;;) {
      const items = (await idb.all(db, "queue")).sort((a, b) => a.scannedAt - b.scannedAt).slice(0, 50);
      if (!items.length) break;
      const byId = new Map(items.map((i) => [i.scanId, i]));
      const res = await api("/api/sync", {
        method: "POST", headers: headers(), timeout: 12000,
        body: { scans: items.map(({ scanId, qr, scannedAt, gate }) => ({ scanId, qr, scannedAt, gate })) },
      });
      setOnline(true);
      for (const r of res.results) {
        const item = byId.get(r.scanId);
        if (!item) continue;
        await idb.del(db, "queue", r.scanId);
        if (r.result === "ok") continue;
        const who = r.name || item.ticketId.slice(0, 7);
        if (r.result === "duplicate") {
          markLocal(item.ticketId, r.firstScannedAt, r.firstGate);
          const msg = `Conflict: ${who} was already checked in at ${r.firstGate || "another gate"} ${fmtTime(r.firstScannedAt)}`;
          showAlert(msg + ". They may have entered twice.", true);
          addLog("bad", "CONFLICT", msg);
        } else {
          const why = (REASONS[r.reason] || [r.reason])[0];
          showAlert(`Late rejection: ${who} (${why}). Check the guest.`, true);
          addLog("bad", "LATE REJECT", `${who}: ${why}`);
        }
      }
      await recountQueue();
    }
  } catch (e) {
    if (e.status === 401) showAlert("Scanner key rejected by server. Check Settings.", true);
    else setOnline(false);
  } finally {
    flushing = false;
    await recountQueue();
  }
}

/* --------------------------------------------------------- scan decision */
// Tell the server about an attempt we rejected locally so it shows up in the admin fraud log.
function reportAttempt(qr, scannedAt) {
  if (!online || !cfg.key) return;
  api("/api/report", { method: "POST", headers: headers(), timeout: 4000, body: { qr, scanId: crypto.randomUUID(), scannedAt, gate: cfg.gate } }).catch(() => {});
}

async function handleCode(text, force = false) {
  if (busy) return;
  // The camera keeps seeing the same phone for seconds, and a live ticket's QR text changes every 10 s.
  // So de-duplicate per TICKET with a sliding window: while the same ticket stays in view we stay quiet;
  // only after it has left the frame for 3 s does the next sighting count as a new attempt.
  const parsed = parseQr(text);
  const key = parsed ? parsed.ticketId : text;
  const seenAt = Date.now();
  if (!force && key === lastKey && seenAt - lastSeen < 3000) { lastSeen = seenAt; return; }
  busy = true;
  try {
    lastKey = key; lastSeen = seenAt;
    const t0 = performance.now();
    const ms = () => `${Math.max(1, Math.round(performance.now() - t0))} ms`;

    if (!cfg.key || !cfg.eventId || !issuerPub) {
      show("warn", "SETUP NEEDED", "", "Open Settings, enter key + event and connect once while online");
      return;
    }
    const scannedAt = nowMs();
    const v = await verifyScan(text, { issuerPub, eventId: cfg.eventId, now: scannedAt });
    if (!v.ok) {
      const [big, sub] = REASONS[v.reason] || ["INVALID", v.reason];
      show("bad", big, "", sub, ms() + " · checked on device");
      addLog("bad", big, v.ticketId ? v.ticketId.slice(0, 7) : "");
      if (v.reason === "qr_expired") reportAttempt(text, scannedAt);
      return;
    }
    const id = v.ticketId;
    const short = id.slice(0, 7) + "…" + id.slice(-3);
    const local = tickets.get(id);

    if (local && local.r) { show("bad", "CANCELLED", "", "This ticket was cancelled", ms()); addLog("bad", "CANCELLED", short); reportAttempt(text, scannedAt); return; }
    if (local && local.c) {
      show("bad", "ALREADY USED", "", `Checked in ${fmtTime(local.c)}${local.g ? " · " + local.g : ""}`, ms());
      addLog("bad", "USED", short);
      reportAttempt(text, scannedAt);
      return;
    }
    if (v.type === "static" && (cfg.strict || (local && local.b))) {
      const [big, sub] = REASONS.device_required;
      show("bad", big, "", sub, ms());
      addLog("bad", "STATIC QR", short);
      reportAttempt(text, scannedAt);
      return;
    }

    const scanId = crypto.randomUUID();
    let viaFallback = false;

    if (cfg.mode === "confirm" && navigator.onLine !== false) {
      try {
        const r = await api("/api/checkin", {
          method: "POST", headers: headers(), timeout: 1500,
          body: { qr: text, scanId, scannedAt, gate: cfg.gate },
        });
        setOnline(true);
        if (r.result === "ok") {
          markLocal(id, scannedAt, cfg.gate);
          show("ok", "VALID", r.name || "", v.type === "device" ? "Live phone ticket" : "Static ticket", ms() + " · confirmed by server");
          addLog("ok", "OK", `${r.name || short}`);
        } else if (r.result === "duplicate") {
          markLocal(id, r.firstScannedAt, r.firstGate);
          show("bad", "ALREADY USED", r.name || "", `First scan ${fmtTime(r.firstScannedAt)}${r.firstGate ? " · " + r.firstGate : ""}`, ms() + " · server");
          addLog("bad", "USED", `${r.name || short} (${r.firstGate || "?"})`);
        } else {
          const [big, sub] = REASONS[r.reason] || ["REJECTED", r.reason];
          show("bad", big, r.name || "", sub, ms() + " · server");
          addLog("bad", big, r.name || short);
        }
        return;
      } catch (e) {
        if (e.status === 401) { showAlert("Scanner key rejected by server. Check Settings.", true); show("warn", "KEY REJECTED", "", "Fix the scanner key in Settings"); return; }
        if (e.status) { show("warn", "SERVER ERROR", "", e.message, ms()); return; }
        viaFallback = true; // network failure or timeout: decide locally
        setOnline(false);
      }
    }

    // Local decision (offline, slow network, or instant mode)
    if (cfg.gateCount > 1 && (viaFallback || !online)) {
      const home = shardOf(id, cfg.gateCount);
      if (home !== cfg.gateNo) {
        show("warn", `GO TO GATE ${home}`, "", "Offline: this ticket is admitted at its home gate only", ms());
        addLog("warn", `GATE ${home}`, short);
        return;
      }
    }
    const entry = { scanId, qr: text, scannedAt, gate: cfg.gate, ticketId: id };
    await idb.put(db, "queue", entry);
    markLocal(id, scannedAt, cfg.gate);
    await recountQueue();
    show("ok", "VALID", "", `Ticket ${short} · ${viaFallback || !online ? "saved offline" : "syncing"}`, ms() + " · verified on device");
    addLog("ok", viaFallback || !online ? "OK offline" : "OK", short);
    flushQueue();
  } catch (e) {
    console.error(e);
    show("warn", "ERROR", "", String(e.message || e));
  } finally {
    busy = false;
  }
}

/* ------------------------------------------------------------------ camera */
const video = $("#video");
const grab = document.createElement("canvas");
const gctx = grab.getContext("2d", { willReadFrequently: true });
let stream, detector = null, scanning = false, frame = 0;

async function startCamera() {
  const msg = $("#camMsg");
  if (!navigator.mediaDevices?.getUserMedia) {
    msg.textContent = "Camera needs HTTPS. Open this page through the https:// address.";
    return;
  }
  try {
    stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: { ideal: "environment" }, width: { ideal: 1280 }, height: { ideal: 720 } },
      audio: false,
    });
    video.srcObject = stream;
    await video.play();
  } catch (e) {
    msg.textContent = `Camera unavailable: ${e.name === "NotAllowedError" ? "permission denied. Allow camera access in the browser settings." : e.message}`;
    return;
  }
  if ("BarcodeDetector" in window) {
    try {
      const fmts = await BarcodeDetector.getSupportedFormats();
      if (fmts.includes("qr_code")) detector = new BarcodeDetector({ formats: ["qr_code"] });
    } catch { /* fall back to jsQR */ }
  }
  $("#camOverlay").classList.remove("show");
  scanning = true;
  loop();
}

async function loop() {
  if (!scanning) return;
  try {
    if (video.readyState >= 2 && video.videoWidth) {
      let text = null;
      if (detector) {
        const codes = await detector.detect(video);
        if (codes.length) text = codes[0].rawValue;
      }
      if (!text && (!detector || frame % 3 === 0)) {
        const w = Math.min(video.videoWidth, 960);
        const h = Math.round((w * video.videoHeight) / video.videoWidth);
        grab.width = w; grab.height = h;
        gctx.drawImage(video, 0, 0, w, h);
        const code = jsQR(gctx.getImageData(0, 0, w, h).data, w, h, { inversionAttempts: "dontInvert" });
        if (code) text = code.data;
      }
      frame++;
      if (text) await handleCode(text);
    }
  } catch (e) {
    console.error(e);
  }
  setTimeout(loop, detector ? 60 : 90);
}
$("#btnCam").addEventListener("click", startCamera);
window.addEventListener("pagehide", () => { scanning = false; stream && stream.getTracks().forEach((t) => t.stop()); });

/* ---------------------------------------------------------------- dialogs */
const dlg = $("#settings");
function fillSettings() {
  $("#s_key").value = cfg.key; $("#s_event").value = cfg.eventId; $("#s_gate").value = cfg.gate;
  $("#s_gateNo").value = cfg.gateNo; $("#s_gateCount").value = cfg.gateCount; $("#s_mode").value = cfg.mode;
  $("#s_strict").checked = cfg.strict; $("#s_sound").checked = cfg.sound;
  $("#diag").textContent = `tickets cached: ${tickets.size} · queued: ${queueLen} · clock offset: ${Math.round(offset)} ms · issuer key: ${cfg.pk ? cfg.pk.slice(0, 10) + "…" : "not loaded"}`;
}
$("#btnSettings").addEventListener("click", () => { fillSettings(); dlg.showModal(); });
$("#s_close").addEventListener("click", () => dlg.close());
$("#s_save").addEventListener("click", async () => {
  const eventChanged = $("#s_event").value.trim() !== cfg.eventId;
  cfg = {
    ...cfg,
    key: $("#s_key").value.trim(), eventId: $("#s_event").value.trim(),
    gate: $("#s_gate").value.trim() || "Gate 1",
    gateNo: Math.max(1, Number($("#s_gateNo").value) || 1),
    gateCount: Math.max(1, Number($("#s_gateCount").value) || 1),
    mode: $("#s_mode").value, strict: $("#s_strict").checked, sound: $("#s_sound").checked,
  };
  saveCfg();
  if (eventChanged) { tickets.clear(); await idb.clear(db, "tickets"); since = 0; }
  dlg.close();
  updateHeader();
  await refreshPubKey();
  pollFeed();
});
$("#s_sync").addEventListener("click", async () => { since = 0; await refreshPubKey(); await pollFeed(); await flushQueue(); fillSettings(); });
$("#s_clear").addEventListener("click", async () => {
  if (queueLen && !confirm(`${queueLen} scans have not synced yet. Delete them anyway?`)) return;
  await idb.clear(db, "tickets"); await idb.clear(db, "queue");
  tickets.clear(); since = 0; await recountQueue(); updateHeader(); fillSettings();
});
const mdlg = $("#manual");
$("#btnManual").addEventListener("click", () => mdlg.showModal());
$("#m_close").addEventListener("click", () => mdlg.close());
$("#m_go").addEventListener("click", () => { const t = $("#m_text").value.trim(); mdlg.close(); if (t) handleCode(t, true); });

/* -------------------------------------------------------------------- boot */
window.addEventListener("online", () => { pollFeed(); flushQueue(); });
window.addEventListener("offline", () => setOnline(false));
renderLog();
updateHeader();
loadLocal().then(async () => {
  updateHeader();
  if (!cfg.key || !cfg.eventId) { fillSettings(); dlg.showModal(); }
  await refreshPubKey();
  pollFeed();
  setInterval(pollFeed, 3000);
  setInterval(() => { if (queueLen) flushQueue(); }, 5000);
  if (navigator.permissions?.query) {
    navigator.permissions.query({ name: "camera" }).then((p) => { if (p.state === "granted") startCamera(); }).catch(() => {});
  }
});
window.__gp = { handleCode, tickets, get cfg() { return cfg; } }; // handy for debugging in DevTools
