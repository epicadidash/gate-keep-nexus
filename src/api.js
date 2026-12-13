// GatePass API: framework-free request handler backed by ONE DynamoDB table.
//
// Items in the table (partition key: ticketId, no sort key)
//   ticket: ticketId, eventId, eventName?, name, email?, status (valid|revoked), createdAt, updatedAt,
//           devicePub?, boundAt?, checkedIn?, scannedAt?, scanId?, gate?, scanMode?
//   flag  : ticketId = "FLAG#<scanId>", kind = "flag", eventId, target, reason, gate, at, name, updatedAt
//
// "Works only once" = a DynamoDB conditional write. Earliest scan time wins when two
// offline gates sync late. Re-sending a scan (same scanId) is idempotent.

import crypto from "node:crypto";
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import {
  DynamoDBDocumentClient,
  PutCommand,
  GetCommand,
  UpdateCommand,
  ScanCommand,
} from "@aws-sdk/lib-dynamodb";
import { parseQr, msgStatic, msgCert, msgDevice, EVENT_RE, TICKET_RE } from "../public/js/gp-core.js";

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET,POST,OPTIONS",
  "access-control-allow-headers": "content-type,x-admin-key,x-scanner-key",
};
const reply = (status, data, headers = {}) => ({
  status,
  headers: { "content-type": "application/json", "cache-control": "no-store", ...CORS, ...headers },
  body: JSON.stringify(data),
});

const safeEq = (a, b) => {
  const x = Buffer.from(String(a || ""));
  const y = Buffer.from(String(b || ""));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

export function createApi(cfg = {}) {
  for (const k of ["signingSecret", "adminKey", "scannerKey"]) {
    if (!cfg[k]) throw new Error(`Missing config: ${k} (set SIGNING_SECRET, ADMIN_KEY, SCANNER_KEY)`);
  }
  const TABLE = cfg.tableName || "GatePass";
  const MAX_AGE = Number(cfg.qrMaxAgeSec ?? 30);
  const SKEW = Number(cfg.qrSkewSec ?? 20);

  const ddb = DynamoDBDocumentClient.from(new DynamoDBClient(cfg.dynamo || {}), {
    marshallOptions: { removeUndefinedValues: true },
  });

  /* ------------------------------------------------------------ crypto keys */
  const seed = crypto.createHash("sha256").update(cfg.signingSecret).digest();
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = crypto.createPublicKey(privateKey);
  const spki = publicKey.export({ format: "der", type: "spki" });
  const pubRawB64u = spki.subarray(12).toString("base64url");

  const sign = (msg) => crypto.sign(null, Buffer.from(msg), privateKey).toString("base64url");
  const verifyIssuer = (msg, sigB64u) =>
    crypto.verify(null, Buffer.from(msg), publicKey, Buffer.from(sigB64u, "base64url"));

  const makeStaticQr = (eventId, ticketId) =>
    `GP1.${eventId}.${ticketId}.${sign(msgStatic(eventId, ticketId))}`;
  const makeCert = (eventId, ticketId, devPub) => sign(msgCert(eventId, ticketId, devPub));

  function deviceKeyObject(devPubB64u) {
    const raw = Buffer.from(devPubB64u, "base64url");
    if (raw.length !== 65 || raw[0] !== 4) throw new HttpError(400, "Invalid device key");
    try {
      return crypto.createPublicKey({
        key: {
          kty: "EC",
          crv: "P-256",
          x: raw.subarray(1, 33).toString("base64url"),
          y: raw.subarray(33, 65).toString("base64url"),
        },
        format: "jwk",
      });
    } catch {
      throw new HttpError(400, "Invalid device key");
    }
  }
  const verifyDevice = (devPubB64u, msg, sigB64u) => {
    try {
      return crypto.verify(
        "sha256",
        Buffer.from(msg),
        { key: deviceKeyObject(devPubB64u), dsaEncoding: "ieee-p1363" },
        Buffer.from(sigB64u, "base64url")
      );
    } catch {
      return false;
    }
  };

  /* ------------------------------------------------------------------- auth */
  const hdr = (h, k) => h[k] || h[k.toLowerCase()] || "";
  const isAdmin = (h) => safeEq(hdr(h, "x-admin-key"), cfg.adminKey);
  const requireAdmin = (h) => {
    if (!isAdmin(h)) throw new HttpError(401, "Unauthorized (admin key)");
  };
  const requireScanner = (h) => {
    if (!isAdmin(h) && !safeEq(hdr(h, "x-scanner-key"), cfg.scannerKey)) {
      throw new HttpError(401, "Unauthorized (scanner key)");
    }
  };

  /* ---------------------------------------------------------------- helpers */
  const cleanEvent = (v) => {
    const id = String(v || "").trim();
    if (!EVENT_RE.test(id)) throw new HttpError(400, "eventId: 1-40 chars, letters, digits, _ or -");
    return id;
  };
  const cleanTicketId = (v) => {
    const id = String(v || "");
    if (!TICKET_RE.test(id)) throw new HttpError(400, "Invalid ticketId");
    return id;
  };
  const firstName = (n) => String(n || "").trim().split(/\s+/)[0] || "";
  const isCondFail = (e) => e && e.name === "ConditionalCheckFailedException";

  // One-second cache of the per-event scan so many scanners polling /feed don't multiply reads.
  const cache = new Map();
  const bust = () => cache.clear();

  async function scanAll(params) {
    const items = [];
    let key;
    do {
      const r = await ddb.send(new ScanCommand({ TableName: TABLE, ...params, ExclusiveStartKey: key }));
      items.push(...(r.Items || []));
      key = r.LastEvaluatedKey;
    } while (key);
    return items;
  }

  async function eventTickets(eventId) {
    const hit = cache.get(eventId);
    if (hit && Date.now() - hit.at < 1000) return hit.items;
    const items = await scanAll({
      FilterExpression: "#ev = :e AND attribute_not_exists(#k)",
      ProjectionExpression: "ticketId, #n, email, #s, createdAt, updatedAt, devicePub, boundAt, #ci, #sa, #g, #sm, eventName",
      ExpressionAttributeNames: {
        "#ev": "eventId", "#k": "kind", "#n": "name", "#s": "status",
        "#ci": "checkedIn", "#sa": "scannedAt", "#g": "gate", "#sm": "scanMode",
      },
      ExpressionAttributeValues: { ":e": eventId },
    });
    cache.set(eventId, { at: Date.now(), items });
    return items;
  }

  const publicTicket = (i) => ({
    ticketId: i.ticketId,
    name: i.name,
    email: i.email || "",
    status: i.status,
    bound: !!i.devicePub,
    boundAt: i.boundAt || null,
    checkedIn: !!i.checkedIn,
    scannedAt: i.scannedAt || null,
    gate: i.gate || "",
    scanMode: i.scanMode || "",
    eventName: i.eventName || "",
  });

  const getTicketItem = async (ticketId) =>
    (await ddb.send(new GetCommand({ TableName: TABLE, Key: { ticketId }, ConsistentRead: true }))).Item;

  const readBody = (raw) => {
    if (!raw) return {};
    try {
      const b = JSON.parse(raw);
      return b && typeof b === "object" ? b : {};
    } catch {
      throw new HttpError(400, "Body must be valid JSON");
    }
  };

  /* --------------------------------------------------------- core scan logic */
  async function putFlag(scanId, ticketId, eventId, reason, gate, at, name) {
    try {
      await ddb.send(
        new PutCommand({
          TableName: TABLE,
          Item: {
            ticketId: `FLAG#${scanId}`, kind: "flag", eventId, target: ticketId,
            reason, gate, at, name: firstName(name), updatedAt: Date.now(),
          },
        })
      );
      bust();
    } catch (e) {
      console.error("flag write failed", e.message);
    }
  }

  // Shared by /checkin, /sync and /report: parse + cryptographically verify a scan.
  // Returns { early } (a final result) or { p, ts, gate, scanId }.
  function validateScan(scan) {
    const scanId = String(scan?.scanId || crypto.randomUUID()).slice(0, 64);
    const p = parseQr(scan?.qr);
    if (!p) return { early: { scanId, result: "invalid", reason: "not_a_ticket" } };

    let ts = Number(scan.scannedAt);
    if (!Number.isFinite(ts) || ts <= 0) ts = Date.now();
    ts = Math.min(ts, Date.now() + 60_000);
    const gate = String(scan.gate || "unknown").slice(0, 40);
    const { eventId, ticketId } = p;

    if (p.type === "static") {
      if (!verifyIssuer(msgStatic(eventId, ticketId), p.sig)) {
        return { early: { scanId, result: "invalid", reason: "bad_signature" } };
      }
    } else {
      if (!verifyIssuer(msgCert(eventId, ticketId, p.devPub), p.cert)) {
        return { early: { scanId, result: "invalid", reason: "bad_signature" } };
      }
      if (!verifyDevice(p.devPub, msgDevice(eventId, ticketId, p.devPub, p.ts), p.sig)) {
        return { early: { scanId, result: "invalid", reason: "bad_device_signature" } };
      }
      const age = ts / 1000 - p.ts;
      if (age > MAX_AGE) return { early: { scanId, result: "invalid", reason: "qr_expired", ticketId, eventId } };
      if (age < -SKEW) return { early: { scanId, result: "invalid", reason: "qr_future", ticketId, eventId } };
    }
    return { p, ts, gate, scanId };
  }

  async function processScan(scan) {
    const v = validateScan(scan);
    if (v.early) return v.early;
    const { p, ts, gate, scanId } = v;
    const { eventId, ticketId } = p;
    const mode = p.type;

    const names = {
      "#s": "status", "#ci": "checkedIn", "#sa": "scannedAt", "#sid": "scanId",
      "#g": "gate", "#sm": "scanMode", "#u": "updatedAt", "#ev": "eventId", "#dp": "devicePub",
    };
    const values = {
      ":t": true, ":ts": ts, ":sid": scanId, ":g": gate, ":m": mode,
      ":now": Date.now(), ":ev": eventId, ":valid": "valid",
    };
    let deviceCond = "attribute_not_exists(#dp)";
    if (mode === "device") {
      deviceCond = "#dp = :dp";
      values[":dp"] = p.devPub;
    }

    try {
      const r = await ddb.send(
        new UpdateCommand({
          TableName: TABLE,
          Key: { ticketId },
          UpdateExpression: "SET #ci = :t, #sa = :ts, #sid = :sid, #g = :g, #sm = :m, #u = :now",
          ConditionExpression:
            "attribute_exists(ticketId) AND #ev = :ev AND #s = :valid AND " +
            `(attribute_not_exists(#ci) OR #sa > :ts) AND ${deviceCond}`,
          ExpressionAttributeNames: names,
          ExpressionAttributeValues: values,
          ReturnValues: "ALL_NEW",
        })
      );
      bust();
      return {
        scanId, result: "ok", ticketId, eventId, mode,
        name: firstName(r.Attributes?.name), scannedAt: ts,
      };
    } catch (e) {
      if (!isCondFail(e)) throw e;
    }

    // Conditional write failed: find out why.
    const item = await getTicketItem(ticketId);
    if (!item || item.eventId !== eventId) return { scanId, result: "invalid", reason: "not_found" };
    const name = firstName(item.name);
    if (item.status !== "valid") {
      await putFlag(scanId, ticketId, eventId, "revoked_ticket_scanned", gate, ts, item.name);
      return { scanId, result: "invalid", reason: "revoked", ticketId, name };
    }
    if (item.scanId === scanId) return { scanId, result: "ok", ticketId, eventId, mode, name, idempotent: true };
    if (mode === "static" && item.devicePub) {
      await putFlag(scanId, ticketId, eventId, "static_qr_on_bound_ticket", gate, ts, item.name);
      return { scanId, result: "invalid", reason: "device_required", ticketId, name };
    }
    if (mode === "device" && item.devicePub !== p.devPub) {
      await putFlag(scanId, ticketId, eventId, "device_mismatch", gate, ts, item.name);
      return { scanId, result: "invalid", reason: item.devicePub ? "device_mismatch" : "device_unlinked", ticketId, name };
    }
    await putFlag(scanId, ticketId, eventId, "duplicate_scan", gate, ts, item.name);
    return {
      scanId, result: "duplicate", ticketId, eventId, name,
      firstScannedAt: item.scannedAt, firstGate: item.gate,
    };
  }

  /* ----------------------------------------------------------------- routes */
  async function issue(h, raw) {
    requireAdmin(h);
    const b = readBody(raw);
    const eventId = cleanEvent(b.eventId);
    const eventName = b.eventName ? String(b.eventName).trim().slice(0, 100) : undefined;
    const list = Array.isArray(b.attendees) ? b.attendees : b.name ? [b] : [];
    if (!list.length) throw new HttpError(400, "Send attendees: [{ name, email }]");
    if (list.length > 500) throw new HttpError(400, "Max 500 attendees per call");
    const now = Date.now();
    const items = list.map((a) => {
      const name = String(a?.name || "").trim().slice(0, 100);
      if (!name) throw new HttpError(400, "Every attendee needs a name");
      return {
        ticketId: "T" + crypto.randomBytes(8).toString("hex"),
        eventId, eventName, name,
        email: a.email ? String(a.email).trim().slice(0, 200) : undefined,
        status: "valid", createdAt: now, updatedAt: now,
      };
    });
    for (let i = 0; i < items.length; i += 25) {
      await Promise.all(
        items.slice(i, i + 25).map((Item) =>
          ddb.send(new PutCommand({ TableName: TABLE, Item, ConditionExpression: "attribute_not_exists(ticketId)" }))
        )
      );
    }
    bust();
    return reply(201, {
      eventId, count: items.length,
      tickets: items.map((it) => ({
        ticketId: it.ticketId, name: it.name, email: it.email || "",
        staticQr: makeStaticQr(eventId, it.ticketId),
      })),
    });
  }

  async function getTicket(q) {
    const ticketId = cleanTicketId(q.id);
    const it = await getTicketItem(ticketId);
    if (!it) throw new HttpError(404, "Ticket not found");
    return reply(200, {
      ticketId, eventId: it.eventId, eventName: it.eventName || it.eventId, name: it.name,
      status: it.status, bound: !!it.devicePub, devicePub: it.devicePub || null,
      cert: it.devicePub ? makeCert(it.eventId, ticketId, it.devicePub) : null,
      checkedIn: !!it.checkedIn, scannedAt: it.scannedAt || null, gate: it.gate || "",
      serverTime: Date.now(),
    });
  }

  async function bind(h, raw) {
    const b = readBody(raw);
    const ticketId = cleanTicketId(b.ticketId);
    const devPub = String(b.publicKey || "");
    deviceKeyObject(devPub); // validates the point is on the curve
    const it = await getTicketItem(ticketId);
    if (!it) throw new HttpError(404, "Ticket not found");
    if (it.status !== "valid") throw new HttpError(403, "This ticket was cancelled");
    const done = (item) =>
      reply(200, {
        ticketId, eventId: item.eventId, eventName: item.eventName || item.eventId, name: item.name,
        devicePub: devPub, cert: makeCert(item.eventId, ticketId, devPub), serverTime: Date.now(),
      });
    if (it.devicePub) {
      if (it.devicePub === devPub) return done(it);
      throw new HttpError(409, "This ticket is already linked to another phone. Ask the organiser to reset it.");
    }
    try {
      await ddb.send(
        new UpdateCommand({
          TableName: TABLE,
          Key: { ticketId },
          UpdateExpression: "SET #dp = :dp, #ba = :now, #u = :now",
          ConditionExpression: "attribute_exists(ticketId) AND attribute_not_exists(#dp) AND #s = :valid",
          ExpressionAttributeNames: { "#dp": "devicePub", "#ba": "boundAt", "#u": "updatedAt", "#s": "status" },
          ExpressionAttributeValues: { ":dp": devPub, ":now": Date.now(), ":valid": "valid" },
        })
      );
    } catch (e) {
      if (!isCondFail(e)) throw e;
      const again = await getTicketItem(ticketId);
      if (again?.devicePub === devPub) return done(again);
      throw new HttpError(409, "This ticket is already linked to another phone. Ask the organiser to reset it.");
    }
    bust();
    return done(it);
  }

  async function checkin(h, raw) {
    requireScanner(h);
    return reply(200, await processScan(readBody(raw)));
  }

  // Scanner tells us about an attempt it rejected locally (reused ticket, screenshot, ...).
  // Writes a fraud-log entry only; never changes check-in state.
  async function report(h, raw) {
    requireScanner(h);
    const body = readBody(raw);
    const v = validateScan(body);
    if (v.early && v.early.reason !== "qr_expired") return reply(200, { logged: false, reason: v.early.reason });
    const expired = !!v.early;
    const info = expired
      ? { eventId: v.early.eventId, ticketId: v.early.ticketId, scanId: v.early.scanId,
          gate: String(body.gate || "unknown").slice(0, 40), ts: Number(body.scannedAt) || Date.now() }
      : { eventId: v.p.eventId, ticketId: v.p.ticketId, scanId: v.scanId, gate: v.gate, ts: v.ts };
    const item = await getTicketItem(info.ticketId);
    if (!item || item.eventId !== info.eventId) return reply(200, { logged: false, reason: "not_found" });
    let reason = null;
    if (expired) reason = "expired_qr_presented";
    else if (item.status !== "valid") reason = "revoked_ticket_scanned";
    else if (v.p.type === "static" && item.devicePub) reason = "static_qr_on_bound_ticket";
    else if (v.p.type === "device" && item.devicePub !== v.p.devPub) reason = "device_mismatch";
    else if (item.checkedIn && item.scanId !== info.scanId) reason = "duplicate_scan";
    if (!reason) return reply(200, { logged: false, reason: "no_issue" });
    await putFlag(info.scanId, info.ticketId, info.eventId, reason, info.gate, info.ts, item.name);
    return reply(200, { logged: true, reason });
  }

  async function sync(h, raw) {
    requireScanner(h);
    const { scans } = readBody(raw);
    if (!Array.isArray(scans) || !scans.length) throw new HttpError(400, "Send scans: [{ qr, scanId, scannedAt, gate }]");
    if (scans.length > 200) throw new HttpError(400, "Max 200 scans per sync");
    const sorted = [...scans].sort((a, b) => (Number(a?.scannedAt) || 0) - (Number(b?.scannedAt) || 0));
    const results = [];
    for (let i = 0; i < sorted.length; i += 10) {
      results.push(...(await Promise.all(sorted.slice(i, i + 10).map(processScan))));
    }
    const summary = {};
    for (const r of results) summary[r.result] = (summary[r.result] || 0) + 1;
    return reply(200, { results, summary, now: Date.now() });
  }

  // Replication feed for scanners: everything that changed since `since`.
  // c = check-in time (0 = not checked in), b = linked to a phone, r = revoked.
  async function feed(h, q) {
    requireScanner(h);
    const eventId = cleanEvent(q.eventId);
    const since = Number(q.since) || 0;
    const items = await eventTickets(eventId);
    return reply(200, {
      now: Date.now(),
      total: items.length,
      checkedIn: items.filter((i) => i.checkedIn).length,
      changes: items
        .filter((i) => (i.updatedAt || 0) > since)
        .map((i) => ({
          t: i.ticketId, b: i.devicePub ? 1 : 0, r: i.status === "revoked" ? 1 : 0,
          c: i.checkedIn ? i.scannedAt || 1 : 0, g: i.gate || "",
        })),
    });
  }

  async function count(h, q) {
    requireScanner(h);
    const eventId = cleanEvent(q.eventId);
    const items = await eventTickets(eventId);
    return reply(200, {
      eventId, total: items.length,
      checkedIn: items.filter((i) => i.checkedIn).length,
      bound: items.filter((i) => i.devicePub).length,
      at: Date.now(),
    });
  }

  async function tickets(h, q) {
    requireAdmin(h);
    const eventId = cleanEvent(q.eventId);
    const items = [...(await eventTickets(eventId))].sort((a, b) => (a.name || "").localeCompare(b.name || ""));
    return reply(200, {
      eventId, count: items.length,
      checkedIn: items.filter((i) => i.checkedIn).length,
      bound: items.filter((i) => i.devicePub).length,
      tickets: items.map((i) => ({ ...publicTicket(i), staticQr: makeStaticQr(eventId, i.ticketId) })),
    });
  }

  async function flags(h, q) {
    requireAdmin(h);
    const eventId = cleanEvent(q.eventId);
    const items = await scanAll({
      FilterExpression: "#k = :f AND #ev = :e",
      ExpressionAttributeNames: { "#k": "kind", "#ev": "eventId" },
      ExpressionAttributeValues: { ":f": "flag", ":e": eventId },
    });
    items.sort((a, b) => (b.at || 0) - (a.at || 0));
    return reply(200, {
      eventId, count: items.length,
      flags: items.slice(0, 300).map((f) => ({
        id: f.ticketId, ticketId: f.target, reason: f.reason, gate: f.gate, at: f.at, name: f.name,
      })),
    });
  }

  // Admin mutation helper: SET/REMOVE on one ticket, then bump updatedAt so scanners pick it up.
  async function mutate(h, raw, build) {
    requireAdmin(h);
    const ticketId = cleanTicketId(readBody(raw).ticketId);
    const { update, names = {}, values = {} } = build();
    try {
      await ddb.send(
        new UpdateCommand({
          TableName: TABLE,
          Key: { ticketId },
          UpdateExpression: update,
          ConditionExpression: "attribute_exists(ticketId)",
          ExpressionAttributeNames: { "#u": "updatedAt", ...names },
          ExpressionAttributeValues: { ":now": Date.now(), ...values },
        })
      );
    } catch (e) {
      if (isCondFail(e)) throw new HttpError(404, "Ticket not found");
      throw e;
    }
    bust();
    return ticketId;
  }

  const revoke = async (h, raw) => {
    const ticketId = await mutate(h, raw, () => ({
      update: "SET #s = :r, #u = :now", names: { "#s": "status" }, values: { ":r": "revoked" },
    }));
    return reply(200, { ticketId, status: "revoked" });
  };
  const restore = async (h, raw) => {
    const ticketId = await mutate(h, raw, () => ({
      update: "SET #s = :v, #u = :now", names: { "#s": "status" }, values: { ":v": "valid" },
    }));
    return reply(200, { ticketId, status: "valid" });
  };
  const unbind = async (h, raw) => {
    const ticketId = await mutate(h, raw, () => ({
      update: "REMOVE #dp, #ba SET #u = :now", names: { "#dp": "devicePub", "#ba": "boundAt" },
    }));
    return reply(200, { ticketId, bound: false });
  };
  const uncheckin = async (h, raw) => {
    const ticketId = await mutate(h, raw, () => ({
      update: "REMOVE #ci, #sa, #sid, #g, #sm SET #u = :now",
      names: { "#ci": "checkedIn", "#sa": "scannedAt", "#sid": "scanId", "#g": "gate", "#sm": "scanMode" },
    }));
    return reply(200, { ticketId, checkedIn: false });
  };

  const csvCell = (v) => {
    let s = v === undefined || v === null ? "" : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  async function exportCsv(h, q) {
    requireAdmin(h);
    const eventId = cleanEvent(q.eventId);
    const items = [...(await eventTickets(eventId))].sort((a, b) => (a.name || "").localeCompare(b.name || ""));
    const header = ["ticketId", "name", "email", "status", "attended", "checkedInAt", "gate", "method", "phoneLinked"];
    const rows = items.map((i) =>
      [
        i.ticketId, i.name, i.email, i.status, i.checkedIn ? "YES" : "NO",
        i.scannedAt ? new Date(i.scannedAt).toISOString() : "", i.gate,
        i.scanMode === "device" ? "phone-bound" : i.scanMode === "static" ? "static" : "",
        i.devicePub ? "YES" : "NO",
      ].map(csvCell).join(",")
    );
    return {
      status: 200,
      headers: {
        "content-type": "text/csv; charset=utf-8",
        "content-disposition": `attachment; filename="attendance-${eventId}.csv"`,
        "cache-control": "no-store", ...CORS,
      },
      body: [header.join(","), ...rows].join("\n"),
    };
  }

  /* ------------------------------------------------------------------ router */
  async function handle({ method = "GET", path = "/", query = {}, headers = {}, rawBody = "" }) {
    try {
      if (method === "OPTIONS") return { status: 204, headers: CORS, body: "" };
      const route = `${method} ${path.replace(/^\/api/, "").replace(/\/+$/, "") || "/"}`;
      switch (route) {
        case "GET /health":
          return reply(200, { ok: true, service: "gatepass", time: Date.now() });
        case "GET /pubkey":
          return reply(200, { algorithm: "Ed25519", publicKey: pubRawB64u, maxAgeSec: MAX_AGE, skewSec: SKEW });
        case "GET /ticket": return await getTicket(query);
        case "POST /bind": return await bind(headers, rawBody);
        case "POST /checkin": return await checkin(headers, rawBody);
        case "POST /sync": return await sync(headers, rawBody);
        case "POST /report": return await report(headers, rawBody);
        case "GET /feed": return await feed(headers, query);
        case "GET /count": return await count(headers, query);
        case "GET /config":
          requireAdmin(headers);
          return reply(200, { scannerKey: cfg.scannerKey, publicKey: pubRawB64u, maxAgeSec: MAX_AGE, table: TABLE });
        case "POST /issue": return await issue(headers, rawBody);
        case "GET /tickets": return await tickets(headers, query);
        case "GET /flags": return await flags(headers, query);
        case "POST /revoke": return await revoke(headers, rawBody);
        case "POST /restore": return await restore(headers, rawBody);
        case "POST /unbind": return await unbind(headers, rawBody);
        case "POST /uncheckin": return await uncheckin(headers, rawBody);
        case "GET /export": return await exportCsv(headers, query);
        default:
          throw new HttpError(404, `No route for ${route}`);
      }
    } catch (err) {
      if (err instanceof HttpError) return reply(err.status, { error: err.message });
      console.error(err);
      const msg = err?.name === "ResourceNotFoundException"
        ? `DynamoDB table "${TABLE}" not found in this region`
        : "Internal error";
      return reply(500, { error: msg });
    }
  }

  return { handle, publicKey: pubRawB64u, ddb, table: TABLE };
}
