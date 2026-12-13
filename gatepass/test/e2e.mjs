// End-to-end test: real HTTP server + real AWS SDK calls against an in-memory DynamoDB (dynalite).
// A fake attendee phone uses WebCrypto exactly like the browser does.
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import dynalite from "dynalite";
import { DynamoDBClient, CreateTableCommand } from "@aws-sdk/client-dynamodb";
import { createApi } from "../src/api.js";
import { createHttpServer } from "../src/http.js";
import * as GP from "../public/js/gp-core.js";

const require = createRequire(import.meta.url);
globalThis.nacl = require("tweetnacl"); // same fallback the browser bundles
const here = path.dirname(fileURLToPath(import.meta.url));

const ddbServer = dynalite({ createTableMs: 0 });
await new Promise((r) => ddbServer.listen(4599, r));
const dynamo = { endpoint: "http://127.0.0.1:4599", region: "us-east-1", credentials: { accessKeyId: "x", secretAccessKey: "x" } };
await new DynamoDBClient(dynamo).send(new CreateTableCommand({
  TableName: "GatePass",
  AttributeDefinitions: [{ AttributeName: "ticketId", AttributeType: "S" }],
  KeySchema: [{ AttributeName: "ticketId", KeyType: "HASH" }],
  BillingMode: "PAY_PER_REQUEST",
}));

const api = createApi({ signingSecret: "s3cret", adminKey: "adm", scannerKey: "scn", dynamo });
const server = createHttpServer(api, path.join(here, "..", "public"));
await new Promise((r) => server.listen(0, r));
const base = `http://127.0.0.1:${server.address().port}`;

const A = { "x-admin-key": "adm", "content-type": "application/json" };
const S = { "x-scanner-key": "scn", "content-type": "application/json" };
const call = async (method, p, body, headers = {}) => {
  const r = await fetch(base + p, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json; try { json = JSON.parse(text); } catch { json = null; }
  return { s: r.status, j: json, text, h: r.headers };
};

let pass = 0, fail = 0;
const t = (name, cond, extra = "") => { cond ? pass++ : fail++; console.log(cond ? "PASS" : "FAIL", name, cond ? "" : extra); };

/* ---------- fake attendee phone (what ticket.js does) ---------- */
async function newPhone() {
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const pub = GP.b64u.enc(new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey)));
  return { kp, pub };
}
async function phoneQr(phone, eventId, ticketId, cert, tsSec) {
  const msg = new TextEncoder().encode(GP.msgDevice(eventId, ticketId, phone.pub, tsSec));
  const sig = GP.b64u.enc(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, phone.kp.privateKey, msg)));
  return GP.buildDeviceQr({ eventId, ticketId, devPub: phone.pub, cert, ts: tsSec, sig });
}
const nowSec = () => Math.floor(Date.now() / 1000);

/* ---------- basics ---------- */
t("health", (await call("GET", "/api/health")).j?.ok === true);
const pk = (await call("GET", "/api/pubkey")).j;
t("pubkey is 32 bytes", GP.b64u.dec(pk.publicKey).length === 32);
const issuerPub = GP.b64u.dec(pk.publicKey);
t("issue needs admin key", (await call("POST", "/api/issue", { eventId: "ev1", name: "x" }, S)).s === 401);
t("scanner endpoints need key", (await call("GET", "/api/feed?eventId=ev1")).s === 401);
t("bad eventId rejected", (await call("POST", "/api/issue", { eventId: "a.b", name: "x" }, A)).s === 400);

const iss = await call("POST", "/api/issue", {
  eventId: "ev1", eventName: "Tech Fest",
  attendees: [{ name: "Asha Rao", email: "asha@x.com" }, { name: "=HYPERLINK(1) Bob" }, { name: "Cara Das" }, { name: "Dev Roy" }, { name: "Esha Sen" }],
}, A);
t("issue 201 with 5 tickets", iss.s === 201 && iss.j.tickets.length === 5);
const [T1, T2, T3, T4, T5] = iss.j.tickets;

/* ---------- static tickets: offline verify (client code) + server ---------- */
const opts = { issuerPub, eventId: "ev1" };
t("client verifies static QR offline", (await GP.verifyScan(T1.staticQr, opts)).ok === true);
const tampered = T1.staticQr.replace(T1.ticketId, T2.ticketId);
t("tampered static QR rejected by client", (await GP.verifyScan(tampered, opts)).reason === "bad_signature");
t("wrong event rejected by client", (await GP.verifyScan(T1.staticQr, { issuerPub, eventId: "other" })).reason === "wrong_event");
t("garbage rejected by client", (await GP.verifyScan("hello", opts)).reason === "not_a_ticket");

const c1 = await call("POST", "/api/checkin", { qr: T1.staticQr, scanId: "s1", scannedAt: Date.now(), gate: "A" }, S);
t("static check-in ok + first name", c1.j.result === "ok" && c1.j.name === "Asha");
t("same scanId is idempotent", (await call("POST", "/api/checkin", { qr: T1.staticQr, scanId: "s1", scannedAt: Date.now() }, S)).j.idempotent === true);
const d1 = await call("POST", "/api/checkin", { qr: T1.staticQr, scanId: "s2", scannedAt: Date.now() + 1000, gate: "B" }, S);
t("second scan -> duplicate with first gate", d1.j.result === "duplicate" && d1.j.firstGate === "A");
t("tampered QR rejected by server", (await call("POST", "/api/checkin", { qr: tampered }, S)).j.reason === "bad_signature");

/* ---------- earliest scan wins on late sync ---------- */
const base0 = Date.now();
const sy = await call("POST", "/api/sync", { scans: [
  { qr: T2.staticQr, scanId: "g2-late", scannedAt: base0 - 1000, gate: "Gate 2" },
  { qr: T2.staticQr, scanId: "g1-early", scannedAt: base0 - 9000, gate: "Gate 1" },
  { qr: T3.staticQr, scanId: "g1-c", scannedAt: base0 - 5000, gate: "Gate 1" },
] }, S);
t("sync: 2 ok + 1 duplicate", sy.j.summary.ok === 2 && sy.j.summary.duplicate === 1, JSON.stringify(sy.j.summary));
const afterSync = (await call("GET", "/api/tickets?eventId=ev1", null, A)).j.tickets.find((x) => x.ticketId === T2.ticketId);
t("sync: earliest scan owns the check-in", afterSync.gate === "Gate 1");

/* ---------- device-bound rotating ticket ---------- */
const phone = await newPhone();
const bind = await call("POST", "/api/bind", { ticketId: T4.ticketId, publicKey: phone.pub });
t("bind returns cert", bind.s === 200 && bind.j.cert?.length === 86);
t("bind is idempotent for same phone", (await call("POST", "/api/bind", { ticketId: T4.ticketId, publicKey: phone.pub })).s === 200);
const phone2 = await newPhone();
t("second phone cannot bind (409)", (await call("POST", "/api/bind", { ticketId: T4.ticketId, publicKey: phone2.pub })).s === 409);
t("garbage key rejected", (await call("POST", "/api/bind", { ticketId: T5.ticketId, publicKey: "AAAA" })).s === 400);
const tk = (await call("GET", `/api/ticket?id=${T4.ticketId}`)).j;
t("ticket info shows bound + cert", tk.bound === true && tk.cert === bind.j.cert && tk.eventName === "Tech Fest");

const q1 = await phoneQr(phone, "ev1", T4.ticketId, bind.j.cert, nowSec());
t("QR length fits a QR code (<= 330 chars)", q1.length <= 330, String(q1.length));
const vOk = await GP.verifyScan(q1, opts);
t("client verifies rotating QR offline", vOk.ok === true && vOk.type === "device");
const oldQr = await phoneQr(phone, "ev1", T4.ticketId, bind.j.cert, nowSec() - 120);
t("client rejects old screenshot (expired)", (await GP.verifyScan(oldQr, opts)).reason === "qr_expired");
const futureQr = await phoneQr(phone, "ev1", T4.ticketId, bind.j.cert, nowSec() + 300);
t("client rejects far-future QR", (await GP.verifyScan(futureQr, opts)).reason === "qr_future");
const forged = q1.split("."); forged[3] = phone2.pub; // swap in another phone's key, keep cert
t("swapped device key fails cert check", (await GP.verifyScan(forged.join("."), opts)).reason === "bad_signature");
const forged2 = (await phoneQr(phone2, "ev1", T4.ticketId, bind.j.cert, nowSec()));
t("other phone signing with stolen cert fails", (await GP.verifyScan(forged2, opts)).ok === false);

t("static QR on a linked ticket is refused by server",
  (await call("POST", "/api/checkin", { qr: T4.staticQr, scanId: "x1", scannedAt: Date.now() }, S)).j.reason === "device_required");
t("server rejects expired rotating QR",
  (await call("POST", "/api/checkin", { qr: oldQr, scanId: "x2", scannedAt: Date.now() }, S)).j.reason === "qr_expired");
const dOk = await call("POST", "/api/checkin", { qr: q1, scanId: "d1", scannedAt: Date.now(), gate: "Main" }, S);
t("server accepts rotating QR", dOk.j.result === "ok" && dOk.j.mode === "device");
const q2 = await phoneQr(phone, "ev1", T4.ticketId, bind.j.cert, nowSec());
t("fresh rotating QR of same ticket -> duplicate",
  (await call("POST", "/api/checkin", { qr: q2, scanId: "d2", scannedAt: Date.now() }, S)).j.result === "duplicate");
const tk2 = (await call("GET", `/api/ticket?id=${T4.ticketId}`)).j;
t("attendee page sees checked-in", tk2.checkedIn === true && tk2.gate === "Main");

/* ---------- replication feed ---------- */
const f0 = (await call("GET", "/api/feed?eventId=ev1&since=0", null, S)).j;
t("feed since=0 lists all tickets", f0.changes.length === 5 && f0.total === 5);
t("feed: check-ins and links flagged", f0.changes.find((c) => c.t === T4.ticketId)?.b === 1 && f0.changes.find((c) => c.t === T1.ticketId)?.c > 0);
t("feed since=now is empty", (await call("GET", `/api/feed?eventId=ev1&since=${f0.now}`, null, S)).j.changes.length === 0);

/* ---------- admin actions propagate through the feed ---------- */
await new Promise((r) => setTimeout(r, 1100)); // let the 1 s cache expire
t("revoke", (await call("POST", "/api/revoke", { ticketId: T5.ticketId }, A)).j.status === "revoked");
const f1 = (await call("GET", `/api/feed?eventId=ev1&since=${f0.now}`, null, S)).j;
t("feed shows revoked ticket", f1.changes.find((c) => c.t === T5.ticketId)?.r === 1);
t("revoked ticket cannot check in", (await call("POST", "/api/checkin", { qr: T5.staticQr, scanId: "r1", scannedAt: Date.now() }, S)).j.reason === "revoked");
t("restore", (await call("POST", "/api/restore", { ticketId: T5.ticketId }, A)).j.status === "valid");
t("uncheckin", (await call("POST", "/api/uncheckin", { ticketId: T1.ticketId }, A)).j.checkedIn === false);
await new Promise((r) => setTimeout(r, 1100));
const f2 = (await call("GET", `/api/feed?eventId=ev1&since=${f1.now}`, null, S)).j;
t("feed shows check-in cleared", f2.changes.find((c) => c.t === T1.ticketId)?.c === 0);
t("re-scan after reset works", (await call("POST", "/api/checkin", { qr: T1.staticQr, scanId: "again", scannedAt: Date.now() }, S)).j.result === "ok");
t("unbind", (await call("POST", "/api/unbind", { ticketId: T4.ticketId }, A)).j.bound === false);
t("new phone can bind after reset", (await call("POST", "/api/bind", { ticketId: T4.ticketId, publicKey: phone2.pub })).s === 200);

/* ---------- scanner-side rejections get logged without changing state ---------- */
const rp = await call("POST", "/api/report", { qr: T4.staticQr, scanId: "rep1", scannedAt: Date.now(), gate: "Side" }, S);
t("report: static QR on linked ticket logged", rp.j.logged === true && rp.j.reason === "static_qr_on_bound_ticket" || rp.j.reason === "no_issue", JSON.stringify(rp.j));
const staleQr = await phoneQr(phone2, "ev1", T4.ticketId, (await call("GET", `/api/ticket?id=${T4.ticketId}`)).j.cert, nowSec() - 300);
const rp2 = await call("POST", "/api/report", { qr: staleQr, scanId: "rep2", scannedAt: Date.now(), gate: "Side" }, S);
t("report: expired (screenshot) QR logged", rp2.j.logged === true && rp2.j.reason === "expired_qr_presented", JSON.stringify(rp2.j));
t("report: needs scanner key", (await call("POST", "/api/report", { qr: staleQr })).s === 401);
t("report: garbage not logged", (await call("POST", "/api/report", { qr: "zzz" }, S)).j.logged === false);

/* ---------- reporting ---------- */
await new Promise((r) => setTimeout(r, 1100));
const cnt = (await call("GET", "/api/count?eventId=ev1", null, S)).j;
t("count totals", cnt.total === 5 && cnt.checkedIn >= 3 && cnt.bound === 1, JSON.stringify(cnt));
const fl = (await call("GET", "/api/flags?eventId=ev1", null, A)).j;
const reasons = fl.flags.map((f) => f.reason);
t("fraud flags recorded", reasons.includes("duplicate_scan") && reasons.includes("static_qr_on_bound_ticket") && reasons.includes("revoked_ticket_scanned"), reasons.join());
const csv = await call("GET", "/api/export?eventId=ev1", null, A);
t("CSV export + formula escaping", csv.text.split("\n").length === 6 && csv.text.includes("'=HYPERLINK") && csv.h.get("content-type").startsWith("text/csv"));
t("tickets list needs admin", (await call("GET", "/api/tickets?eventId=ev1", null, S)).s === 401);
t("config needs admin", (await call("GET", "/api/config", null, S)).s === 401 && (await call("GET", "/api/config", null, A)).j.scannerKey === "scn");

/* ---------- browsers without WebCrypto Ed25519 must fall back to TweetNaCl ---------- */
{
  const realImport = crypto.subtle.importKey.bind(crypto.subtle);
  crypto.subtle.importKey = (fmt, key, alg, ...rest) => {
    if (alg && alg.name === "Ed25519") return Promise.reject(new DOMException("unsupported", "NotSupportedError"));
    return realImport(fmt, key, alg, ...rest);
  };
  const GP2 = await import("../public/js/gp-core.js?fallback"); // fresh module instance
  const o = { issuerPub, eventId: "ev1" };
  t("nacl fallback: static QR verifies", (await GP2.verifyScan(T2.staticQr, o)).ok === true);
  t("nacl fallback: tampered QR rejected", (await GP2.verifyScan(tampered, o)).ok === false);
  const qf = await phoneQr(phone2, "ev1", T4.ticketId, (await call("GET", `/api/ticket?id=${T4.ticketId}`)).j.cert, nowSec());
  t("nacl fallback: rotating QR verifies", (await GP2.verifyScan(qf, o)).ok === true);
  crypto.subtle.importKey = realImport;
}

/* ---------- sharding ---------- */
const buckets = [0, 0, 0];
for (let i = 0; i < 3000; i++) buckets[GP.shardOf("T" + i.toString(16).padStart(16, "0"), 3) - 1]++;
t("shardOf spreads evenly over 3 gates", buckets.every((b) => b > 800), buckets.join());
t("shardOf is stable", GP.shardOf(T1.ticketId, 4) === GP.shardOf(T1.ticketId, 4));

/* ---------- static file server ---------- */
t("GET / serves HTML", (await call("GET", "/")).h.get("content-type")?.startsWith("text/html"));
t("path traversal blocked", (await call("GET", "/..%2f..%2fpackage.json")).s === 404 && (await call("GET", "/js/../../package.json")).s === 404);
t("unknown api route 404", (await call("GET", "/api/nope")).s === 404);

console.log(`\n${pass} passed, ${fail} failed`);
server.close(); ddbServer.close();
process.exit(fail ? 1 : 0);
