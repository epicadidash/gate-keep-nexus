// GatePass core: QR formats + offline verification.
// Shared by the server (Node) and the browser. No DOM access at import time.
//
// QR formats (all ASCII, parts joined by "."; base64url never contains ".")
//   Static ticket (printed / not yet linked to a phone)
//     GP1.<eventId>.<ticketId>.<issuerSig>
//   Device-bound rotating ticket (shown by the attendee's phone, refreshed every 10 s)
//     GP2.<eventId>.<ticketId>.<devicePub>.<issuerCert>.<ts>.<deviceSig>
//
// Signatures
//   issuerSig  = Ed25519(issuerKey, "GP1|event|ticket")
//   issuerCert = Ed25519(issuerKey, "GP2C|event|ticket|devicePub")     (issued when the phone is linked)
//   deviceSig  = ECDSA-P256-SHA256(deviceKey, "GP2|event|ticket|devicePub|ts")   (raw r||s, 64 bytes)
//
// A screenshot of a GP2 code stops working after ~30 s, and it cannot be re-created
// without the phone's non-extractable private key.

export const EVENT_RE = /^[A-Za-z0-9_-]{1,40}$/;
export const TICKET_RE = /^T[0-9a-f]{16}$/;
const B64U_RE = /^[A-Za-z0-9_-]+$/;

export const b64u = {
  enc(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
  dec(str) {
    const pad = "=".repeat((4 - (str.length % 4)) % 4);
    const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  },
};

export const msgStatic = (e, t) => `GP1|${e}|${t}`;
export const msgCert = (e, t, dp) => `GP2C|${e}|${t}|${dp}`;
export const msgDevice = (e, t, dp, ts) => `GP2|${e}|${t}|${dp}|${ts}`;

export function buildDeviceQr({ eventId, ticketId, devPub, cert, ts, sig }) {
  return `GP2.${eventId}.${ticketId}.${devPub}.${cert}.${ts}.${sig}`;
}

/** Parse a QR string. Returns null if it is not a well-formed GatePass code. */
export function parseQr(text) {
  if (typeof text !== "string") return null;
  const s = text.trim();
  if (s.length > 600) return null;
  const p = s.split(".");
  if (p[0] === "GP1" && p.length === 4) {
    const [, eventId, ticketId, sig] = p;
    if (!EVENT_RE.test(eventId) || !TICKET_RE.test(ticketId)) return null;
    if (sig.length !== 86 || !B64U_RE.test(sig)) return null;
    return { type: "static", eventId, ticketId, sig };
  }
  if (p[0] === "GP2" && p.length === 7) {
    const [, eventId, ticketId, devPub, cert, ts, sig] = p;
    if (!EVENT_RE.test(eventId) || !TICKET_RE.test(ticketId)) return null;
    if (devPub.length !== 87 || !B64U_RE.test(devPub)) return null;
    if (cert.length !== 86 || !B64U_RE.test(cert)) return null;
    if (sig.length !== 86 || !B64U_RE.test(sig)) return null;
    if (!/^\d{9,11}$/.test(ts)) return null;
    return { type: "device", eventId, ticketId, devPub, cert, ts: Number(ts), sig };
  }
  return null;
}

/* ------------------------------------------------------------ verification */

let webEd; // undefined = untested, true/false after first attempt
let webEdKey = null;
let webEdKeyFor = "";

async function ed25519Verify(pub, msg, sig) {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (subtle && webEd !== false) {
    try {
      const id = b64u.enc(pub);
      if (webEdKeyFor !== id) {
        webEdKey = await subtle.importKey("raw", pub, { name: "Ed25519" }, false, ["verify"]);
        webEdKeyFor = id;
      }
      const ok = await subtle.verify({ name: "Ed25519" }, webEdKey, sig, msg);
      webEd = true;
      return ok;
    } catch {
      webEd = false; // browser has no Ed25519 in WebCrypto: use the bundled TweetNaCl
    }
  }
  const nacl = globalThis.nacl;
  if (!nacl) throw new Error("No Ed25519 implementation available");
  return nacl.sign.detached.verify(msg, sig, pub);
}

const ecKeyCache = new Map();
async function ecdsaVerify(devPubB64u, msg, sig) {
  try {
    const subtle = globalThis.crypto.subtle;
    let key = ecKeyCache.get(devPubB64u);
    if (!key) {
      key = await subtle.importKey(
        "raw",
        b64u.dec(devPubB64u),
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"]
      );
      if (ecKeyCache.size > 500) ecKeyCache.clear();
      ecKeyCache.set(devPubB64u, key);
    }
    return await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, msg);
  } catch {
    return false;
  }
}

/**
 * Verify a scanned QR fully offline.
 * @param text       scanned string
 * @param opts.issuerPub  Uint8Array(32) issuer Ed25519 public key
 * @param opts.eventId    expected event (optional)
 * @param opts.now        ms epoch (server-adjusted if possible)
 * @param opts.maxAgeSec  how old a rotating code may be
 * @param opts.skewSec    how far in the future a rotating code may be
 * @returns { ok, reason?, type?, eventId?, ticketId?, devPub? }
 */
export async function verifyScan(text, opts) {
  const { issuerPub, eventId, now = Date.now(), maxAgeSec = 30, skewSec = 20 } = opts;
  const p = parseQr(text);
  if (!p) return { ok: false, reason: "not_a_ticket" };
  if (eventId && p.eventId !== eventId) {
    return { ok: false, reason: "wrong_event", ticketId: p.ticketId, eventId: p.eventId };
  }
  const enc = new TextEncoder();
  const base = { type: p.type, eventId: p.eventId, ticketId: p.ticketId };

  if (p.type === "static") {
    const ok = await ed25519Verify(issuerPub, enc.encode(msgStatic(p.eventId, p.ticketId)), b64u.dec(p.sig));
    return ok ? { ok: true, ...base } : { ok: false, reason: "bad_signature", ...base };
  }

  const certOk = await ed25519Verify(
    issuerPub,
    enc.encode(msgCert(p.eventId, p.ticketId, p.devPub)),
    b64u.dec(p.cert)
  );
  if (!certOk) return { ok: false, reason: "bad_signature", ...base };

  const devOk = await ecdsaVerify(
    p.devPub,
    enc.encode(msgDevice(p.eventId, p.ticketId, p.devPub, p.ts)),
    b64u.dec(p.sig)
  );
  if (!devOk) return { ok: false, reason: "bad_device_signature", ...base };

  const age = now / 1000 - p.ts;
  if (age > maxAgeSec) return { ok: false, reason: "qr_expired", ...base, devPub: p.devPub };
  if (age < -skewSec) return { ok: false, reason: "qr_future", ...base, devPub: p.devPub };
  return { ok: true, ...base, devPub: p.devPub };
}

/* ------------------------------------------------------------------ sharding */

/** Home gate (1..n) of a ticket. Used so that offline gates never both accept the same ticket. */
export function shardOf(ticketId, n) {
  if (!n || n < 2) return 1;
  let h = 2166136261;
  for (let i = 0; i < ticketId.length; i++) {
    h ^= ticketId.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return (h % n) + 1;
}
