/**
 * @file tests/consensus/narwhal-join-state-mempool.test.js
 * @description Records a node accepted do not age out while it syncs: leaving
 * "ready" pauses the mempool's expiry and coming back resumes it.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");

const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { createNarwhal } = require(path.join(SRC, "consensus", "narwhal"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
});

test("sync and catch-up pause the mempool's expiry; ready resumes it", () => {
  const kp = generateMLDSAKeypair();
  const SELF = "tip://node/self";
  const dag = initDAG({ dbPath: ":memory:" });
  dag.saveNode({ node_id: SELF, name: "self", public_key: kp.publicKey, status: "active", registered_at: 1767225600000 });
  const calls = [];
  const mempool = createMempool(dag);
  const pause = mempool.pauseExpiry, resume = mempool.resumeExpiry;
  mempool.pauseExpiry = () => { calls.push("pause"); pause(); };
  mempool.resumeExpiry = () => { calls.push("resume"); resume(); };
  const narwhal = createNarwhal({
    dag, mempool,
    network: { TOPICS: { MEMPOOL: "m", CERTIFICATES: "c", CONSENSUS: "x" }, publish: () => { }, authorizedPeers: () => ({}) },
    config: { nodeId: SELF, nodeRegisteredId: SELF, nodePrivateKey: kp.privateKey, nodePublicKey: kp.publicKey },
    getNodeKey: (id) => dag.getNode(id)?.public_key || null,
    getNodeCount: () => 1,
    getCommittee: () => [SELF],
    onCommit: () => { }, onCertSaved: () => { },
  });
  narwhal.start();
  narwhal.enterSyncMode();
  expect(narwhal.joinState()).toBe("syncing");
  narwhal.markSnapshotInstalled(10, 10);
  expect(narwhal.joinState()).toBe("catching_up");
  narwhal.exitSyncMode(10);
  expect(narwhal.joinState()).toBe("ready");
  narwhal.stop();
  expect(calls).toEqual(["pause", "pause", "resume"]);
});
