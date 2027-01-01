// Opens the store as a node does at start and prints what it holds in memory.
"use strict";
const path = require("path");
const root = path.resolve(__dirname, "../..");
const { KnexAdapter } = require(path.join(root, "node/src/db/knex-adapter"));
const constants = require(path.join(root, "shared/protocol-constants"));
const { getGenesisPayload } = require(path.join(root, "node/src/genesis"));

(async () => {
  await require(path.join(root, "shared/crypto")).initCrypto();
  constants.init(getGenesisPayload().protocol_constants);
  const store = new KnexAdapter("postgres", {
    dbHost: process.env.DB_HOST, dbPort: Number(process.env.DB_PORT || 5432),
    dbName: process.env.DB_NAME, dbUser: process.env.DB_USER, dbPassword: process.env.DB_PASSWORD,
  });
  await store.migrate();
  if (process.argv[2] === "schema") process.exit(0);
  global.gc();
  const mb = (n) => Math.round(n / 1e6);
  const m = process.memoryUsage();
  console.log(`started; certificates in memory ${store.certificateCount()}, heap ${mb(m.heapUsed)} MB, process ${mb(m.rss)} MB`);
  process.exit(0);
})().catch((err) => { console.error(err); process.exit(1); });
