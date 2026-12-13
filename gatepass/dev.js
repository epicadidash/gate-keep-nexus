// Local demo mode: runs the whole app against an in-memory DynamoDB emulator (dynalite).
// No AWS account needed.   npm install && npm run dev   ->   http://localhost:3000
import path from "node:path";
import { fileURLToPath } from "node:url";
import dynalite from "dynalite";
import { DynamoDBClient, CreateTableCommand } from "@aws-sdk/client-dynamodb";
import { createApi } from "./src/api.js";
import { createHttpServer } from "./src/http.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const DDB_PORT = 4567;
await new Promise((r) => dynalite({ createTableMs: 0 }).listen(DDB_PORT, r));

const dynamo = {
  endpoint: `http://127.0.0.1:${DDB_PORT}`,
  region: "us-east-1",
  credentials: { accessKeyId: "local", secretAccessKey: "local" },
};
await new DynamoDBClient(dynamo).send(
  new CreateTableCommand({
    TableName: "GatePass",
    AttributeDefinitions: [{ AttributeName: "ticketId", AttributeType: "S" }],
    KeySchema: [{ AttributeName: "ticketId", KeyType: "HASH" }],
    BillingMode: "PAY_PER_REQUEST",
  })
);

const keys = { signingSecret: "dev-signing-secret", adminKey: "admin", scannerKey: "scanner" };
const api = createApi({ ...keys, dynamo });
createHttpServer(api, path.join(here, "public")).listen(3000, () => {
  console.log("GatePass DEV mode (in-memory DynamoDB)");
  console.log("  App:        http://localhost:3000");
  console.log("  Admin key:  admin      Scanner key: scanner");
  console.log("  Note: camera needs HTTPS except on localhost.");
});
