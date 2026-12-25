#!/usr/bin/env node
/**
 * @file scripts/check-boot-root.js
 * @description Pre-restart gate: rebuild the state root from this node's database
 * exactly as boot does and compare it with the live attested root. Read-only.
 *
 * A node whose database does not rebuild to the live root halts on restart and
 * must snapshot-recover, so restart only on a match. Run inside the node image:
 *
 *   sudo docker compose run --rm --no-deps -T --entrypoint node tip-node \
 *     scripts/check-boot-root.js --peer https://node2.theailab.org
 *
 * Flags: --peer <url> (compare with that node's /v1/state-root) or --expect <root>;
 * --migrate applies pending migrations first (run with the node stopped).
 * Exit 0 on a match, 1 on a mismatch, 2 on an error. On anything but a match never start the
 * new release: the text says whether the one that ran before may be started again.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");

const ROOT = path.resolve(__dirname, "..");

function _arg(name) {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : null;
}

async function _expectedRoot() {
  const expect = _arg("--expect");
  if (expect) return { root: expect, source: "--expect" };
  const peer = _arg("--peer") || "http://localhost:4000";
  const res = await fetch(`${peer.replace(/\/$/, "")}/v1/state-root`, { signal: AbortSignal.timeout(10_000) });
  const body = await res.json();
  const data = body.data || body;
  return { root: data.state_merkle_root, source: `${peer} at round ${data.round}` };
}

async function main() {
  const PC = require(path.join(ROOT, "shared/protocol-constants"));
  PC.init(require(path.join(ROOT, "node/src/genesis")).getGenesisPayload().protocol_constants);
  await require(path.join(ROOT, "shared/crypto")).initCrypto();
  const { KnexAdapter } = require(path.join(ROOT, "node/src/db/knex-adapter"));
  const { computeStateMerkleRootPerTable } = require(path.join(ROOT, "node/src/consensus/state-root"));
  const cfg = { dbUrl: process.env.DATABASE_URL || null, dbName: process.env.DB_NAME || null };   // the rest comes from DB_* in the adapter

  const expected = await _expectedRoot();
  const quiet = () => {};
  const adapter = new KnexAdapter(process.env.DB_DRIVER || "postgres", cfg,
    { info: quiet, debug: quiet, notice: quiet, warn: console.warn, error: console.error });
  // --migrate applies pending migrations first, exactly as the next boot would.
  if (process.argv.includes("--migrate")) await adapter.migrate(); else await adapter.hydrateOnly();
  const rebuilt = adapter.mirror.stateRoot();

  console.log(`database : ${cfg.dbUrl ? "(DATABASE_URL)" : cfg.dbName || "tip_protocol"}`);
  console.log(`rebuilt  : ${rebuilt}`);
  console.log(`expected : ${expected.root}  (${expected.source})`);
  for (const t of computeStateMerkleRootPerTable(adapter.mirror)) {
    console.log(`  ${t.table.padEnd(24)} ${t.root}  rows=${t.count}`);
  }
  const { SNAPSHOT_INSTALL_MARKER_KEY } = require(path.join(ROOT, "shared/constants"));
  const install = String(adapter.mirror.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY) || "");
  if (install.startsWith("in_progress")) {
    console.log(`A snapshot install is not finished (${install}). Start the release that ran here before, let it finish and try again.`);
    console.log("MISMATCH: do not restart on this check");
    return 1;
  }
  if (rebuilt === expected.root) { console.log("MATCH: safe to restart"); return 0; }
  const own = await adapter.knex("commits").orderBy("round", "desc").first("round", "state_merkle_root");
  console.log(own && own.state_merkle_root === rebuilt
    ? `The database is as its own last commit, round ${own.round}, left it. If the other node is at a later round it has moved on: start the release that ran here before, wait until it is ready and try again.`
    : "The database does not rebuild to its own last commit either.");
  console.log("MISMATCH: do not restart on this check");
  return 1;
}

main().then((code) => process.exit(code)).catch((err) => {
  console.error(`check-boot-root failed: ${err.stack || err.message}`);
  process.exit(2);
});
