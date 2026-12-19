/**
 * One TIP node on this machine, for the consent example and its tests.
 *
 * It serves the node's own HTTP API (node/src/api.js createApp) over an
 * in-memory DAG with the node's own commit handler, so the example registers,
 * reads and retracts records through the same public endpoints a real client
 * uses. Consensus is replaced by a queue that the caller commits on demand.
 * Nothing here talks to the network. The pattern follows
 * examples/agentic-provenance/local_tip_node.js.
 *
 * addIdentity() stands in for a Verification Provider: it seeds an identity
 * row the way the node's own tests do. Everything else goes through the API.
 *
 * License: TIPCL-1.0 (see LICENSE.txt at the repository root).
 */

"use strict";

const path = require("path");
const express = require("express");

const ROOT = path.resolve(__dirname, "..", "..");
const SHARED = path.join(ROOT, "shared");
const SRC = path.join(ROOT, "node", "src");

const { initCrypto, shake256 } = require(path.join(SHARED, "crypto"));
const { nowMs } = require(path.join(SHARED, "time"));
const PC = require(path.join(SHARED, "protocol-constants"));
const { getGenesisPayload } = require(path.join(SRC, "genesis"));
const { loadConfig } = require(path.join(SRC, "config"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const { createApp } = require(path.join(SRC, "api"));

const NODE_ID = "tip://node/n_local_consent";
const VP_ID = "tip://vp/v_local_consent";
const T0 = 1767225600000; // 2026-01-01 00:00 UTC

let _mlDsa = null;

/** FIPS 204 key generation from a 32-byte seed, so runs are repeatable. */
async function keypairFromSeed(seedHex) {
  if (!_mlDsa) ({ ml_dsa65: _mlDsa } = await import("@noble/post-quantum/ml-dsa.js"));
  const { publicKey, secretKey } = _mlDsa.keygen(Buffer.from(seedHex, "hex"));
  return { publicKey: Buffer.from(publicKey).toString("hex"), privateKey: Buffer.from(secretKey).toString("hex") };
}

/**
 * Start a node. Returns { url, addIdentity, commit, revoke, close }.
 */
async function startNode() {
  await initCrypto();
  try { PC._resetForTesting(); } catch { /* not initialized yet */ }
  PC.init(getGenesisPayload().protocol_constants);

  const dag = initDAG({ dbPath: ":memory:" });
  const nodeKp = await keypairFromSeed(shake256("local consent node").slice(0, 64));
  const vpKp = await keypairFromSeed(shake256("local consent vp").slice(0, 64));
  dag.saveNode({ node_id: NODE_ID, name: "local", public_key: nodeKp.publicKey, status: "active", registered_at: T0 });
  dag.saveVP({
    vp_id: VP_ID, name: "Local VP", jurisdiction: "US", jurisdiction_tier: "green",
    public_key: vpKp.publicKey, status: "active", registered_at: T0,
  });

  const config = {
    ...loadConfig(),
    nodeId: NODE_ID, nodeRegisteredId: NODE_ID, nodePrivateKey: nodeKp.privateKey,
    rateLimitMax: 100000,
  };
  const scoring = initScoring(dag, config);

  const queued = [];
  const consensus = { current: { addTx: (tx) => { queued.push(tx); dag.saveMempoolTx(tx); return { added: true }; } } };
  const commitHandler = createCommitHandler({ dag, scoring, config, nodeId: NODE_ID });
  let round = 0;

  const app = express();
  app.use(createApp({ dag, scoring, config, consensus }));
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });

  return {
    url: `http://127.0.0.1:${server.address().port}`,

    /** What a Verification Provider does outside the node: admit a verified person. */
    async addIdentity(tipId, seedHex) {
      const kp = await keypairFromSeed(seedHex);
      const { seedAnchorTx } = require(path.join(ROOT, "node", "tests", "helpers", "seed-anchor-tx"));
      dag.saveIdentity({
        tip_id: tipId, region: "US", public_key: kp.publicKey, root_public_key: kp.publicKey,
        vp_id: VP_ID, verification_tier: "T1", tip_id_type: "personal", founding: false, status: "active",
        reviewer_consent: false, juror_consent: false, expert_consent: false,
        registered_at: T0, tx_id: seedAnchorTx(dag, "REGISTER_IDENTITY", { tip_id: tipId }, T0),
      });
      dag.setScore(tipId, 700, 0, T0);
      return { tip_id: tipId, ...kp };
    },

    /** Order and commit whatever the API has accepted so far. */
    commit() {
      round += 1;
      const txs = queued.splice(0);
      commitHandler.commitOrderedTxs(txs, round, { certTimestamp: nowMs() });
      return txs.map((t) => t.tx_type);
    },

    /** A revoked identity, as a committed revocation would leave it. */
    revoke(tipId) {
      dag.addRevocation(tipId, "REVOKE_VOLUNTARY", nowMs(), null);
    },

    close() {
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

module.exports = { startNode, keypairFromSeed };
