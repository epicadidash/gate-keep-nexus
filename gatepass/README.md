# GatePass: offline-first, un-screenshot-able event entry

One Node app on one EC2 instance + one DynamoDB table. It serves the API **and** three web apps:

| Page | Who | What it does |
|---|---|---|
| `/admin` | Organiser | Issue tickets, get the scanner setup link, live stats, cancel/reset tickets, fraud log, attendance CSV |
| `/ticket?id=…` | Guest | Links the ticket to the guest's phone, then shows a **live QR that re-signs every 10 s** (works offline) |
| `/scan` | Gate volunteer | Camera scanner. Verifies on the device in tens of milliseconds, works offline, syncs in the background (installable PWA) |

## What is built (and tested)

* **Ed25519-signed tickets.** The scanner holds only the issuer *public* key, so verification needs no server.
* **Phone-bound rotating QR.** The guest's browser creates a **non-extractable** ECDSA P-256 key and the server certifies it once.
  The QR carries `ticket + phone key + certificate + timestamp + phone signature`. A screenshot expires in ~30 s and cannot be re-signed on another phone.
* **Offline verification** in the scanner (WebCrypto, with a bundled TweetNaCl fallback for older browsers).
* **Single use, enforced by DynamoDB.** A conditional write means the first scan wins. When two offline gates sync late, the **earliest scan wins**; re-sending a scan is idempotent.
* **Replication feed.** Every scanner pulls "what changed" every 3 s (checked-in, cancelled, phone-linked), so an offline scanner still knows about check-ins that happened elsewhere before it lost signal. It also gives a live headcount.
* **Online-confirm or instant mode.** *Confirm*: ask the server first (authoritative), fall back to local when offline/slow. *Instant*: decide on the device, sync in the background.
* **Home-gate routing.** With N gates, an *offline* gate only admits tickets whose home gate (hash of ticket id) is itself, and tells everyone else "Go to Gate k". Two offline gates can then never both admit the same ticket.
* **Fraud log.** Duplicate scans, static QR on a phone-linked ticket, cancelled tickets, wrong phone, expired (screenshot) QR.
* **Server-adjusted clocks.** Phones sync their clock to the server, so a wrong phone clock doesn't break the 10-second rotation.
* **Privacy.** QR codes contain no names. Offline scans show only the ticket id; online scans show just the first name.
* Offline app shell (service worker), IndexedDB queue, CSV export with spreadsheet-formula injection protection, no HTML injection in the admin UI.

### Deliberately NOT included
These were in the design slides but need extra AWS services and setup; add them after the core works:
SES email sending (use "Download links CSV" + mail merge), KMS-held signing key, Merkle-root tickets, IoT Core MQTT gate mesh, AppSync push, Athena analytics, Bedrock incident summaries, WebAuthn passkeys, two-way challenge/response QR handshake.
The rotating phone-signed QR + replication feed + home-gate routing give the same practical protection for a campus event.

## Architecture

```
 Guest phone (/ticket)        Volunteer phone (/scan)          Organiser (/admin)
   key in browser               verify offline, queue, sync       issue, reset, export
        │  HTTPS (Cloudflare quick tunnel or your own proxy)            │
        └───────────────────────────────┬───────────────────────────────┘
                                 EC2  :3000  Node 20  (server.js + src/api.js + public/)
                                        │  IAM instance role, no keys on disk
                                   DynamoDB table "GatePass"  (partition key: ticketId)
```

Two item kinds live in the same table: tickets (`ticketId = T…`) and fraud flags (`ticketId = FLAG#…`).

---

## A. Try it on your laptop in 1 minute (no AWS)

```bash
npm install
npm run dev          # in-memory DynamoDB emulator
# open http://localhost:3000   admin key: admin   scanner key: scanner
npm test             # 61 backend checks
```

## B. Deploy on EC2

### 1. DynamoDB table
Console → DynamoDB → Create table: name **`GatePass`**, partition key **`ticketId`** (String), no sort key, on-demand. Note the **region**.

### 2. IAM role for the instance
IAM → Roles → Create role → *AWS service → EC2* → create → add inline policy from `deploy/iam-policy.json` (replace `REGION` and `ACCOUNT_ID`). Name it `gatepass-ec2`.

### 3. Launch the instance
Amazon Linux 2023, `t3.micro` (or `t4g.micro`), **same region as the table**, IAM instance profile = `gatepass-ec2`, security group: **SSH (22) from your IP only**. No web ports are needed when you use the tunnel.

### 4. Upload and run
```bash
# on your computer
scp -i yourkey.pem gatepass.zip ec2-user@EC2_PUBLIC_IP:~
# on the instance
sudo dnf install -y unzip
unzip -q gatepass.zip && cd gatepass
bash deploy/setup-ec2.sh
```
The script installs Node 20, runs `npm install`, generates the secrets in `/etc/gatepass.env`, starts the `gatepass` service, checks that DynamoDB is reachable, starts an HTTPS tunnel and prints:

```
Public URL   : https://something.trycloudflare.com
Admin page   : https://something.trycloudflare.com/admin
Admin key    : …        Scanner key : …
```
Run `bash deploy/show-urls.sh` any time to see them again. The quick-tunnel URL changes if the tunnel restarts, so start it once before the event and leave it running. For a permanent address, run with `--no-tunnel` and put any HTTPS reverse proxy (Caddy, nginx, ALB, CloudFront) in front of `localhost:3000`.

> **HTTPS is required.** Browsers only allow the camera and secure phone keys on HTTPS pages.

---

## C. Running an event

1. **/admin** → unlock with the admin key → set **Event ID** (e.g. `techfest`) → paste `Name, email` lines → **Create tickets**.
2. **Download links CSV** (or *Copy all links*) and send each guest their personal link (mail-merge, WhatsApp...).
3. **Scanner setup** card: volunteers open the link or scan its QR with their phone camera. It fills in the key and event. Add to home screen.
4. Each guest opens their link **once while online** (this links the ticket to their phone). After that the ticket works with no internet.
5. At the gate: volunteer points the camera at the guest's screen: green **VALID** (with first name) or red with the reason.
6. Watch **checked in / tickets / phones linked / fraud flags** live on /admin. **Export attendance CSV** afterwards.

If a guest changes phone or clears their browser data: /admin → **Unlink phone**, then they open their link on the new phone.
If someone is scanned by mistake: **Reset check-in**.

### 5-minute demo script
1. Show a guest's phone: the QR re-draws every 10 s.
2. Take a screenshot, wait ~35 s, scan it → red **EXPIRED QR** (and it appears in the admin fraud log).
3. Scan the live phone → green with the guest's name in ~100-300 ms.
4. Scan it again → red **ALREADY USED** with the time and gate.
5. Put the scanner phone in **airplane mode**, scan another guest → green, "saved offline", **1 queued**, well under 100 ms.
6. Turn the network back on → queue drains, admin headcount jumps.
7. Scan a printed/static QR of a phone-linked ticket → red **OPEN LIVE TICKET**.
8. Optional: set *Total gates = 2* on two scanners, go offline → the wrong gate says **GO TO GATE 2**.

---

## Configuration (`/etc/gatepass.env`)

| Variable | Meaning |
|---|---|
| `TABLE_NAME` | DynamoDB table (default `GatePass`) |
| `AWS_REGION` | Region of the table |
| `SIGNING_SECRET` | Derives the Ed25519 signing key. **Never change it after issuing tickets** (all old tickets become invalid) |
| `ADMIN_KEY` | Password for `/admin` and admin API calls (`x-admin-key` header) |
| `SCANNER_KEY` | Shared by volunteers' scanners (`x-scanner-key` header) |
| `PORT` | Default 3000 |
| `QR_MAX_AGE_SEC` / `QR_SKEW_SEC` | Live-QR lifetime (30) and tolerated clock skew (20) |

After editing: `sudo systemctl restart gatepass`.

## API reference (all under `/api`)

| Route | Auth | Purpose |
|---|---|---|
| `GET /health`, `GET /pubkey` | none | liveness, issuer public key |
| `GET /ticket?id=` | ticket id | ticket info for the guest page |
| `POST /bind` | ticket id | link a phone key, returns certificate |
| `POST /checkin` | scanner | one scan: `ok` / `duplicate` / `invalid` |
| `POST /sync` | scanner | batch of offline scans (earliest wins) |
| `POST /report` | scanner | log a locally-rejected attempt (no state change) |
| `GET /feed?eventId&since` | scanner | changes since a time + counts |
| `GET /count?eventId` | scanner | headcount |
| `GET /config` | admin | scanner key + issuer key |
| `POST /issue` | admin | create tickets |
| `GET /tickets?eventId`, `GET /flags?eventId` | admin | list tickets / fraud log |
| `POST /revoke`, `/restore`, `/unbind`, `/uncheckin` | admin | `{ticketId}` |
| `GET /export?eventId` | admin | attendance CSV |

QR formats are documented at the top of `public/js/gp-core.js` (shared by server and browser).

## Operations

```bash
sudo journalctl -u gatepass -f              # app logs
sudo systemctl restart gatepass             # after config/code change
sudo journalctl -u gatepass-tunnel | grep trycloudflare | tail -1   # current public URL
```
To update code: copy the new files over, `npm install --omit=dev`, restart. To stop paying: stop the instance (the table keeps its data; on-demand DynamoDB costs ~nothing idle).

## Troubleshooting

| Symptom | Fix |
|---|---|
| Admin says "Cannot reach server" | `systemctl status gatepass`, check `journalctl -u gatepass -n 40` |
| 500 "table not found" | Wrong `AWS_REGION` in `/etc/gatepass.env` or table name differs |
| `AccessDeniedException` in logs | Instance has no role, or policy resource ARN is wrong |
| Camera does not start | Page is not HTTPS (use the tunnel URL), or camera permission denied |
| Scanner says "Scanner key rejected" | Key in Settings differs from `SCANNER_KEY`; re-open the setup link from /admin |
| Guest sees "already linked to another phone" | Admin → **Unlink phone**, guest reopens the link |
| Guest ticket says "Connect to the internet once" | First open must be online (it links the phone) |
| All old tickets "FAKE" after a restart | `SIGNING_SECRET` changed. Restore the old value |
| Tunnel URL changed | `bash deploy/show-urls.sh` and re-share the scanner link |

## Limits to know about
* Admin/feed reads use a DynamoDB `Scan` filtered by event with a 1 s cache. Comfortable to a few thousand tickets per table; use a GSI on `eventId` beyond that.
* A scanner key is shared by all volunteers. Rotate it by changing `SCANNER_KEY` and restarting.
* Quick-tunnel URLs are public and unauthenticated by design; protection comes from the keys and signatures.
* A volunteer's scanner is trusted: whoever has the scanner key can submit scans.

## Project layout
```
server.js            production entry (env vars)      dev.js   local demo with in-memory DynamoDB
src/api.js           all API logic + DynamoDB          src/http.js   static files + /api
public/js/gp-core.js QR formats + offline verification (shared by server and browser)
public/js/scan.js    scanner  | ticket.js guest page  | admin.js organiser page
public/sw.js         offline app shell                 public/vendor/  QR + Ed25519 libs (licenses included)
deploy/              setup-ec2.sh, show-urls.sh, iam-policy.json
test/e2e.mjs         61 checks against a DynamoDB emulator
```
