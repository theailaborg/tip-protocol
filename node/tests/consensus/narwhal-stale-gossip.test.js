/**
 * @file tests/consensus/narwhal-stale-gossip.test.js
 * @description What the network may decline to forward: a batch narwhal would
 * reject as past the stale horizon, and a certificate it already stores from
 * well below its round. Anything narwhal still uses is never called stale.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");

const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { nowMs } = require(path.join(SHARED, "time"));
const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
const { GOSSIP_STALE_CERT_ROUNDS } = require(path.join(SHARED, "constants"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { createNarwhal } = require(path.join(SRC, "consensus", "narwhal"));
const { createBatch, createBatchAck, createCertificate } = require(path.join(SRC, "consensus", "certificate"));
const { serializeBatch, serializeCertificate } = require(path.join(SRC, "consensus", "certificate-codec"));
const { loadTypes, encode } = require(path.join(SRC, "network", "proto"));

const SELF = "tip://node/self";
const PEER = "tip://node/peerB";
const TOPICS = { MEMPOOL: "tip/mempool", CERTIFICATES: "tip/certificates", CONSENSUS: "tip/consensus" };
let kp;

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
  kp = { [SELF]: generateMLDSAKeypair(), [PEER]: generateMLDSAKeypair() };
});

function setup(atRound) {
  const dag = initDAG({ dbPath: ":memory:" });
  for (const id of [SELF, PEER]) dag.saveNode({ node_id: id, name: id, public_key: kp[id].publicKey, status: "active", registered_at: 1767225600000 });
  const narwhal = createNarwhal({
    dag,
    mempool: createMempool({ dag }),
    network: { TOPICS, publish: () => { }, authorizedPeers: () => ({ [PEER]: { publicKey: kp[PEER].publicKey } }) },
    config: { nodeId: SELF, nodeRegisteredId: SELF, nodePrivateKey: kp[SELF].privateKey, nodePublicKey: kp[SELF].publicKey },
    getNodeKey: (id) => dag.getNode(id)?.public_key || null,
    getNodeCount: () => 2,
    getCommittee: () => [SELF, PEER],
    onCommit: () => { },
    onCertSaved: () => { },
  });
  narwhal.start();
  narwhal.exitSyncMode(atRound - 1);
  expect(narwhal.currentRound()).toBe(atRound);
  return { dag, narwhal };
}

const batchBytes = (round) => encode("Batch", serializeBatch(createBatch(round, PEER, [], kp[PEER].privateKey)));

function peerCert(round) {
  const b = createBatch(round, PEER, [], kp[PEER].privateKey);
  const acks = [createBatchAck(b.hash, SELF, nowMs(), kp[SELF].privateKey)];
  return createCertificate(round, PEER, b, acks, [], kp[PEER].privateKey);
}

describe("isStaleGossip", () => {
  test("a batch is stale exactly when handleIncomingBatch rejects it as past the horizon", () => {
    const { narwhal } = setup(100);
    const edge = 100 - CONSENSUS.VOTES_RETENTION_ROUNDS;
    expect(narwhal.isStaleGossip(TOPICS.MEMPOOL, batchBytes(edge - 1))).toBe(true);
    expect(narwhal.isStaleGossip(TOPICS.MEMPOOL, batchBytes(edge))).toBe(false);
    expect(narwhal.isStaleGossip(TOPICS.MEMPOOL, batchBytes(100))).toBe(false);

    const before = narwhal.stats().metrics.batches_rejected_too_old;
    narwhal.handleIncomingBatch(batchBytes(edge - 1));
    expect(narwhal.stats().metrics.batches_rejected_too_old).toBe(before + 1);
    narwhal.handleIncomingBatch(batchBytes(edge));
    expect(narwhal.stats().metrics.batches_rejected_too_old).toBe(before + 1);
    narwhal.stop();
  });

  test("a certificate is stale only when it is already stored and well below the current round", () => {
    const { dag, narwhal } = setup(200);
    const old = peerCert(200 - GOSSIP_STALE_CERT_ROUNDS);
    const recent = peerCert(200 - GOSSIP_STALE_CERT_ROUNDS + 1);
    const missing = peerCert(100);
    dag.saveCertificate(old);
    dag.saveCertificate(recent);
    const bytes = (c) => encode("Certificate", serializeCertificate(c));
    expect(narwhal.isStaleGossip(TOPICS.CERTIFICATES, bytes(old))).toBe(true);
    expect(narwhal.isStaleGossip(TOPICS.CERTIFICATES, bytes(recent))).toBe(false);   // a resend may still help a peer
    expect(narwhal.isStaleGossip(TOPICS.CERTIFICATES, bytes(missing))).toBe(false);  // this node still needs it
    narwhal.stop();
  });

  test("a message over the field limit is not forwarded, and not decoded", () => {
    const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
    const saved = process.env[ENV];
    process.env[ENV] = "1";
    try {
      const { narwhal } = setup(100);
      const many = (n) => Array(n).fill({});
      const batch = (n) => ({ round: 100, authorNodeId: PEER, txs: many(n) });
      const at = { round: 100, authorNodeId: PEER };
      for (const [n, over] of [[100001, true], [10, false]]) {
        expect(narwhal.isStaleGossip(TOPICS.MEMPOOL, encode("Batch", batch(n)))).toBe(over);
        expect(narwhal.isStaleGossip(TOPICS.CERTIFICATES, encode("Certificate", { ...at, batch: batch(n) }))).toBe(over);
      }
      narwhal.stop();
    } finally {
      if (saved === undefined) delete process.env[ENV]; else process.env[ENV] = saved;
    }
  });

  test("other topics, and a stopped node, call nothing stale", () => {
    const { narwhal } = setup(100);
    expect(narwhal.isStaleGossip(TOPICS.CONSENSUS, batchBytes(1))).toBe(false);
    narwhal.stop();
    expect(narwhal.isStaleGossip(TOPICS.MEMPOOL, batchBytes(1))).toBe(false);
  });
});
