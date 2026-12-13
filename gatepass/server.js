// Production entry point. Configuration comes from environment variables
// (on EC2 they are loaded from /etc/gatepass.env by systemd).
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createApi } from "./src/api.js";
import { createHttpServer } from "./src/http.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const env = process.env;

const api = createApi({
  tableName: env.TABLE_NAME || "GatePass",
  signingSecret: env.SIGNING_SECRET,
  adminKey: env.ADMIN_KEY,
  scannerKey: env.SCANNER_KEY,
  qrMaxAgeSec: env.QR_MAX_AGE_SEC,
  qrSkewSec: env.QR_SKEW_SEC,
});

const port = Number(env.PORT || 3000);
createHttpServer(api, path.join(here, "public")).listen(port, "0.0.0.0", () => {
  console.log(`GatePass listening on :${port}  table=${api.table}  region=${env.AWS_REGION || "(default)"}`);
});
