/**
 * @file tests/consensus/narwhal-join-cap.test.js
 * @description From the deterministic-commit activation a node that sees a
 * peer batch from a later round joins only as far as it can seal: one past
 * the newest round holding a committee quorum of stored certificates. Found in
 * the local trial on 2026-12-12: every node jumped to the activation round
 * before the round below had a quorum, and the network stalled for good.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { nowMs } = require("../../../shared/time");
const path = require("path");
const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { createNarwhal } = require(path.join(SRC, "consensus", "narwhal"));
const { createBatch, createBatchAck, createCertificate } = require(path.join(SRC, "consensus", "certificate"));
const { serializeBatch } = require(path.join(SRC, "consensus", "certificate-codec"));
const { loadTypes, encode } = require(path.join(SRC, "network", "proto"));
const { getActiveCommittee } = require(path.join(SRC, "consensus", "participants"));

const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
beforeAll(async () => { await initCrypto(); await loadTypes(); });
afterEach(() => { delete process.env[ENV]; });

const A = "tip://node/a", B = "tip://node/b", C = "tip://node/c";

function setup() {
  const kp = { [A]: generateMLDSAKeypair(), [B]: generateMLDSAKeypair(), [C]: generateMLDSAKeypair() };
  const dag = initDAG({ inMemory: true });
  for (const id of [A, B, C]) dag.saveNode({ node_id: id, name: id, public_key: kp[id].publicKey, status: "active", registered_at: 1767225600000 });
  dag.saveCommitteeRotation({
    rotation_number: 1, effective_round: 1,
    committee: [A, B, C].map((id) => ({ node_id: id, public_key: kp[id].publicKey })),
    prev_rotation: 0, signer_node_ids: [], signatures: [], payload_hash: "test-join-cap", committed_at: 1767225600000,
  });
  const cert = (round, author, parents) => {
    const b = createBatch(round, author, [], kp[author].privateKey, parents);
    const acks = [author, author === A ? B : A].map((id) => createBatchAck(b.hash, id, nowMs(), kp[id].privateKey));
    return createCertificate(round, author, b, acks, parents, kp[author].privateKey);
  };
  const narwhal = createNarwhal({
    dag, mempool: createMempool({ dag }),
    network: { TOPICS: { MEMPOOL: "m", CERTIFICATES: "c", CONSENSUS: "x" }, publish: () => { }, authorizedPeers: () => ({}) },
    config: { nodeId: C, nodeRegisteredId: C, nodePrivateKey: kp[C].privateKey, nodePublicKey: kp[C].publicKey },
    getNodeKey: (id) => dag.getNode(id)?.public_key || null,
    getNodeCount: () => 3,
    getCommittee: (r) => getActiveCommittee(dag, r != null ? r : 1),
    onCommit: () => { }, onCertSaved: () => { },
  });
  return { kp, dag, cert, narwhal };
}

function peerBatch(kp, round, author) {
  return encode("Batch", serializeBatch(createBatch(round, author, [], kp[author].privateKey, [])));
}

describe("join cap after the activation", () => {
  test("a node jumps only to one past the newest round with a parent quorum", async () => {
    process.env[ENV] = "1";
    const { kp, dag, cert, narwhal } = setup();
    // Rounds 1..3 complete (2 of 3 authors each = quorum), round 4 has one cert only.
    let prev = [];
    for (let r = 1; r <= 3; r++) { const cs = [A, B].map(a => cert(r, a, prev.map(c => c.hash))); cs.forEach(c => dag.saveCertificate(c)); prev = cs; }
    dag.saveCertificate(cert(4, A, prev.map(c => c.hash)));
    narwhal.start();
    narwhal.exitSyncMode(0);
    await narwhal.handleIncomingBatch(peerBatch(kp, 9, A));
    expect(narwhal.currentRound()).toBe(4);        // round 3 holds a quorum, round 4 does not
    narwhal.stop();
  });

  test("before the activation the jump is not capped (as today)", async () => {
    const { kp, dag, cert, narwhal } = setup();
    let prev = [];
    for (let r = 1; r <= 3; r++) { const cs = [A, B].map(a => cert(r, a, prev.map(c => c.hash))); cs.forEach(c => dag.saveCertificate(c)); prev = cs; }
    narwhal.start();
    narwhal.exitSyncMode(0);
    await narwhal.handleIncomingBatch(peerBatch(kp, 9, A));
    expect(narwhal.currentRound()).toBe(9);
    narwhal.stop();
  });
});
