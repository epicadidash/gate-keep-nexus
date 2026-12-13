// Attendee ticket page.
//  1. First open (online): create a NON-EXTRACTABLE ECDSA P-256 key in this browser and link it to the ticket.
//  2. Afterwards (online or offline): show a QR that is re-signed with that key every 10 seconds.
// A screenshot dies in ~30 s and cannot be re-signed on another phone.
import { $, el, api, openDb, idb, drawQr, fmtDateTime, registerSW } from "./common.js";
import { b64u, msgDevice, buildDeviceQr, TICKET_RE } from "./gp-core.js";

registerSW();
const ROTATE_SEC = 10;
const app = $("#app");
const id = new URLSearchParams(location.search).get("id") || "";
let db, rec, offset = 0;
let qrCanvas, ringBar, banner, chip, lastSlot = -1, timer, poll;

const shell = (...kids) => {
  app.replaceChildren(el("div", { class: "brand", style: "justify-content:center;margin-bottom:10px" }, el("i"), " GatePass"), ...kids);
};
const fatal = (msg) => shell(el("div", { class: "banner bad", text: msg }));
const message = (msg) => shell(el("p", { class: "muted", text: msg }));

async function generateKey() {
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const devPub = b64u.enc(new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey)));
  return { privateKey: kp.privateKey, publicKey: kp.publicKey, devPub };
}

async function link() {
  const t0 = Date.now();
  const out = await api("/api/bind", { method: "POST", body: { ticketId: id, publicKey: rec.devPub } });
  offset = out.serverTime - (t0 + Date.now()) / 2;
  Object.assign(rec, { cert: out.cert, eventId: out.eventId, eventName: out.eventName, name: out.name, offset });
  await idb.put(db, "keys", rec);
}

async function init() {
  if (!TICKET_RE.test(id)) return fatal("This ticket link is not valid. Open the link the organiser sent you.");
  if (!window.crypto?.subtle || !window.indexedDB) return fatal("This browser cannot create a secure ticket. Open the link in Chrome or Safari.");
  try {
    db = await openDb("gatepass-ticket", 1, { keys: "ticketId" });
    rec = await idb.get(db, "keys", id);
  } catch {
    return fatal("Your browser blocked secure storage (private mode?). Open the link in a normal tab.");
  }

  if (rec && rec.cert) {
    offset = rec.offset || 0;
    showTicket();
    refreshInfo();
    return;
  }

  message("Linking this ticket to your phone…");
  let info;
  try {
    info = await api(`/api/ticket?id=${id}`);
  } catch (e) {
    return fatal(e.status ? e.message : "Connect to the internet once to activate your ticket, then it works offline.");
  }
  if (info.status !== "valid") return fatal("This ticket was cancelled. Please contact the organiser.");
  if (info.bound && !(rec && rec.devPub === info.devicePub)) {
    return fatal("This ticket is already linked to another phone or browser. Ask the organiser to reset it.");
  }
  try {
    if (!rec) {
      rec = { ticketId: id, ...(await generateKey()) };
      await idb.put(db, "keys", rec);
    }
    await link();
  } catch (e) {
    return fatal(e.message || "Could not link the ticket. Check your connection and reload.");
  }
  showTicket();
  refreshInfo();
}

function showTicket() {
  qrCanvas = el("canvas", { width: 10, height: 10 });
  ringBar = el("div");
  banner = el("div");
  chip = el("span", { class: "chip ok", text: "Works offline" });
  shell(
    el("div", { class: "event", text: rec.eventName || rec.eventId }),
    el("div", { class: "who", text: rec.name }),
    el("div", { class: "qrbox", id: "qrbox" }, qrCanvas),
    el("div", { class: "ring" }, ringBar),
    el("div", { class: "muted", text: "Live code. Refreshes every 10 seconds, screenshots will not work." }),
    banner,
    el("div", { class: "row", style: "justify-content:center;margin-top:6px" }, chip,
      el("span", { class: "chip mono", text: id.slice(0, 7) + "…" + id.slice(-4) }))
  );
  lastSlot = -1;
  clearInterval(timer);
  timer = setInterval(tick, 200);
  tick();
  clearInterval(poll);
  poll = setInterval(refreshInfo, 5000);
  keepAwake();
}

async function tick() {
  const nowSec = (Date.now() + offset) / 1000;
  const slot = Math.floor(nowSec / ROTATE_SEC);
  if (slot !== lastSlot && rec) {
    lastSlot = slot;
    try {
      const ts = Math.floor(nowSec);
      const msg = new TextEncoder().encode(msgDevice(rec.eventId, id, rec.devPub, ts));
      const sig = b64u.enc(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, rec.privateKey, msg)));
      drawQr(qrCanvas, buildDeviceQr({ eventId: rec.eventId, ticketId: id, devPub: rec.devPub, cert: rec.cert, ts, sig }), { ecc: "L" });
    } catch (e) {
      console.error(e);
    }
  }
  if (ringBar) ringBar.style.transform = `scaleX(${1 - (nowSec % ROTATE_SEC) / ROTATE_SEC})`;
}

function setBanner(kind, text) {
  banner.className = kind ? `banner ${kind}` : "";
  banner.textContent = text || "";
}

async function refreshInfo() {
  if (!rec || document.hidden) return;
  try {
    const t0 = Date.now();
    const info = await api(`/api/ticket?id=${id}`, { timeout: 4000 });
    offset = info.serverTime - (t0 + Date.now()) / 2;
    rec.offset = offset;
    idb.put(db, "keys", rec).catch(() => {});
    chip.className = "chip ok";
    chip.textContent = "Online";
    const qrbox = $("#qrbox");
    if (info.status !== "valid") {
      qrbox.style.display = "none";
      return setBanner("bad", "This ticket was cancelled.");
    }
    if (!info.bound) {
      qrbox.style.display = "none";
      banner.className = "banner warn";
      banner.replaceChildren("The organiser reset this ticket. ",
        el("button", { class: "small", text: "Re-link this phone", onclick: async () => { try { await link(); showTicket(); } catch (e) { setBanner("bad", e.message); } } }));
      return;
    }
    if (info.devicePub !== rec.devPub) {
      qrbox.style.display = "none";
      return setBanner("bad", "This ticket is now linked to a different phone.");
    }
    qrbox.style.display = "";
    if (info.checkedIn) setBanner("ok", `✓ Checked in ${fmtDateTime(info.scannedAt)}${info.gate ? " · " + info.gate : ""}`);
    else setBanner("", "");
  } catch (e) {
    if (chip) { chip.className = "chip warn"; chip.textContent = "Offline, still valid"; }
  }
}

let wake;
async function keepAwake() {
  try { if ("wakeLock" in navigator) wake = await navigator.wakeLock.request("screen"); } catch { /* optional */ }
}
document.addEventListener("visibilitychange", () => { if (!document.hidden) { keepAwake(); refreshInfo(); } });

init();
