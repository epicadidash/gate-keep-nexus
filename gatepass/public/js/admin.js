import { $, el, api, fmtDateTime, fmtTime, toast, drawQr, registerSW } from "./common.js";

registerSW();
let adminKey = sessionStorage.getItem("gp.admin") || "";
let eventId = localStorage.getItem("gp.admin.event") || "demo";
let eventName = localStorage.getItem("gp.admin.eventName") || "";
let info = null;       // { scannerKey, publicKey }
let tickets = [];
let timer;
const H = () => ({ "x-admin-key": adminKey });
const linkFor = (id) => `${location.origin}/ticket?id=${id}`;
const EVENT_RE = /^[A-Za-z0-9_-]{1,40}$/;

$("#eventId").value = eventId;
$("#eventName").value = eventName;

/* --------------------------------------------------------------------- login */
async function unlock() {
  try {
    info = await api("/api/config", { headers: H() });
    $("#login").close();
    $("#pubkey").textContent = info.publicKey;
    updateSetup();
    refresh();
    clearInterval(timer);
    timer = setInterval(() => { if (!document.hidden) refresh(); }, 4000);
  } catch (e) {
    adminKey = "";
    sessionStorage.removeItem("gp.admin");
    $("#loginErr").textContent = e.status === 401 ? "Wrong admin key." : `Cannot reach server: ${e.message}`;
    if (!$("#login").open) $("#login").showModal();
  }
}
$("#loginBtn").addEventListener("click", () => {
  adminKey = $("#keyInput").value.trim();
  sessionStorage.setItem("gp.admin", adminKey);
  unlock();
});
$("#keyInput").addEventListener("keydown", (e) => { if (e.key === "Enter") $("#loginBtn").click(); });
$("#logout").addEventListener("click", () => {
  sessionStorage.removeItem("gp.admin");
  location.reload();
});

/* --------------------------------------------------------------------- event */
function readEvent() {
  const id = $("#eventId").value.trim();
  if (!EVENT_RE.test(id)) { toast("Event ID: 1-40 letters, digits, - or _"); return false; }
  eventId = id;
  eventName = $("#eventName").value.trim();
  localStorage.setItem("gp.admin.event", eventId);
  localStorage.setItem("gp.admin.eventName", eventName);
  return true;
}
$("#eventId").addEventListener("change", () => { if (readEvent()) { updateSetup(); refresh(); } });
$("#eventName").addEventListener("change", readEvent);

function updateSetup() {
  if (!info || !EVENT_RE.test(eventId)) return;
  const link = `${location.origin}/scan#k=${encodeURIComponent(info.scannerKey)}&e=${encodeURIComponent(eventId)}&pk=${info.publicKey}`;
  $("#setupLink").value = link;
  $("#openSetup").href = link;
  drawQr($("#setupQr"), link, { ecc: "M", targetPx: 400 });
}
$("#copySetup").addEventListener("click", () => copy($("#setupLink").value, "Scanner link copied"));

async function copy(text, msg) {
  try { await navigator.clipboard.writeText(text); toast(msg); }
  catch { prompt("Copy this:", text); }
}

/* -------------------------------------------------------------------- issue */
$("#issue").addEventListener("click", async () => {
  if (!readEvent()) return;
  const attendees = $("#people").value.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
    const [name, ...rest] = l.split(",");
    return { name: name.trim(), email: rest.join(",").trim() };
  });
  if (!attendees.length) return toast("Add at least one name");
  $("#issue").disabled = true;
  try {
    const out = await api("/api/issue", { method: "POST", headers: H(), timeout: 30000, body: { eventId, eventName: eventName || undefined, attendees } });
    $("#people").value = "";
    $("#issueMsg").textContent = `Created ${out.count} ticket${out.count === 1 ? "" : "s"}.`;
    await refresh();
    toast(`Created ${out.count} tickets`);
  } catch (e) {
    toast(e.message);
  } finally {
    $("#issue").disabled = false;
  }
});
$("#copyLinks").addEventListener("click", () =>
  copy(tickets.map((t) => `${t.name}\t${t.email}\t${linkFor(t.ticketId)}`).join("\n"), `Copied ${tickets.length} links`));

const csvCell = (v) => {
  let s = String(v ?? "");
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};
function download(name, text, type = "text/csv") {
  const a = el("a", { href: URL.createObjectURL(new Blob([text], { type })), download: name });
  document.body.append(a); a.click(); a.remove();
}
$("#dlLinks").addEventListener("click", () => {
  const rows = [["name", "email", "ticket_link"], ...tickets.map((t) => [t.name, t.email, linkFor(t.ticketId)])];
  download(`tickets-${eventId}.csv`, rows.map((r) => r.map(csvCell).join(",")).join("\n"));
});
$("#export").addEventListener("click", async () => {
  try {
    const res = await fetch(`/api/export?eventId=${encodeURIComponent(eventId)}`, { headers: H() });
    if (!res.ok) throw new Error("Export failed");
    download(`attendance-${eventId}.csv`, await res.text());
  } catch (e) { toast(e.message); }
});

/* ------------------------------------------------------------------- tables */
async function refresh() {
  if (!adminKey || !EVENT_RE.test(eventId)) return;
  try {
    const [t, f] = await Promise.all([
      api(`/api/tickets?eventId=${encodeURIComponent(eventId)}`, { headers: H() }),
      api(`/api/flags?eventId=${encodeURIComponent(eventId)}`, { headers: H() }),
    ]);
    tickets = t.tickets;
    $("#st_total").textContent = t.count;
    $("#st_in").textContent = t.checkedIn;
    $("#st_bound").textContent = t.bound;
    $("#st_flags").textContent = f.count;
    renderTickets();
    renderFlags(f.flags);
  } catch (e) {
    if (e.status === 401) { sessionStorage.removeItem("gp.admin"); unlock(); }
  }
}

async function act(path, id, confirmText) {
  if (confirmText && !confirm(confirmText)) return;
  try { await api(path, { method: "POST", headers: H(), body: { ticketId: id } }); await refresh(); }
  catch (e) { toast(e.message); }
}

function renderTickets() {
  const q = $("#filter").value.trim().toLowerCase();
  const list = tickets.filter((t) => !q || t.name.toLowerCase().includes(q) || t.email.toLowerCase().includes(q));
  $("#emptyMsg").hidden = tickets.length > 0;
  $("#rows").replaceChildren(...list.map((t) =>
    el("tr", {},
      el("td", {}, el("div", { text: t.name }), el("div", { class: "muted", text: t.email })),
      el("td", {},
        t.status === "revoked" ? el("span", { class: "chip bad", text: "cancelled" }) : el("span", { class: "chip ok", text: "valid" }), " ",
        t.bound ? el("span", { class: "chip blue", text: "phone linked" }) : el("span", { class: "chip", text: "not linked" })),
      el("td", {}, t.checkedIn
        ? el("span", { class: "chip ok", text: `${fmtDateTime(t.scannedAt)}${t.gate ? " · " + t.gate : ""}` })
        : el("span", { class: "muted", text: "-" })),
      el("td", {}, el("div", { class: "row" },
        el("button", { class: "ghost small", text: "Copy link", onclick: () => copy(linkFor(t.ticketId), "Link copied") }),
        el("button", { class: "ghost small", text: "Static QR", onclick: () => showQr(t) }),
        t.status === "revoked"
          ? el("button", { class: "ghost small", text: "Restore", onclick: () => act("/api/restore", t.ticketId) })
          : el("button", { class: "ghost small", text: "Cancel", onclick: () => act("/api/revoke", t.ticketId, `Cancel ticket for ${t.name}?`) }),
        t.bound ? el("button", { class: "ghost small", text: "Unlink phone", onclick: () => act("/api/unbind", t.ticketId, `Unlink ${t.name}'s phone? They can link a new phone from their ticket link.`) }) : null,
        t.checkedIn ? el("button", { class: "ghost small", text: "Reset check-in", onclick: () => act("/api/uncheckin", t.ticketId, `Reset check-in for ${t.name}?`) }) : null)))));
}
$("#filter").addEventListener("input", renderTickets);

const REASON_TEXT = {
  duplicate_scan: "Second scan of a used ticket",
  static_qr_on_bound_ticket: "Static QR used on a phone-linked ticket",
  revoked_ticket_scanned: "Cancelled ticket scanned",
  device_mismatch: "Scanned from a different phone",
  expired_qr_presented: "Expired QR shown (screenshot?)",
};
function renderFlags(flags) {
  $("#flags").replaceChildren(...flags.slice(0, 100).map((f) =>
    el("tr", {},
      el("td", { text: fmtDateTime(f.at) + " " + fmtTime(f.at).slice(-3) }),
      el("td", {}, el("span", { class: "chip warn", text: REASON_TEXT[f.reason] || f.reason })),
      el("td", { text: f.name || f.ticketId }),
      el("td", { text: f.gate }))));
  if (!flags.length) $("#flags").replaceChildren(el("tr", {}, el("td", { colspan: 4, class: "muted", text: "Nothing suspicious so far." })));
}

function showQr(t) {
  $("#qrTitle").textContent = t.name;
  drawQr($("#qrCanvas"), t.staticQr, { ecc: "M", targetPx: 500 });
  $("#qrDlg").showModal();
}
$("#qrClose").addEventListener("click", () => $("#qrDlg").close());

/* ---------------------------------------------------------------------- boot */
if (adminKey) unlock(); else $("#login").showModal();
