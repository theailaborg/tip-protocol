/**
 * @file tests/consensus/narwhal-own-cert-requeue.test.js
 * @description Adopting an own certificate that already exists for this round
 * never drops the transactions of the batch cut for the round (#371). Based on
 * the requeue test in PR 374 (Tushar Bhendarkar).
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { nowMs } = require("../../../shared/time");
const path = require("path");

const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto, generateMLDSAKeypair, shake256, computeTxId } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { createNarwhal } = require(path.join(SRC, "consensus", "narwhal"));
const { createBatch, createBatchAck, createCertificate } = require(path.join(SRC, "consensus", "certificate"));
const { serializeBatchAck, deserializeBatch } = require(path.join(SRC, "consensus", "certificate-codec"));
const { loadTypes, encode, decode } = require(path.join(SRC, "network", "proto"));
const { getActiveCommittee } = require(path.join(SRC, "consensus", "participants"));

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
});

const SELF = "tip://node/self";
const B = "tip://node/peerB";
const C = "tip://node/peerC";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function build(shared = null) {
  const kp = shared ? shared.kp : { [SELF]: generateMLDSAKeypair(), [B]: generateMLDSAKeypair(), [C]: generateMLDSAKeypair() };
  const dag = shared ? shared.dag : initDAG({ inMemory: true });
  const published = [];
  if (!shared) {
    for (const id of [SELF, B, C]) {
      dag.saveNode({ node_id: id, name: id, public_key: kp[id].publicKey, status: "active", registered_at: 1767225600000 });
    }
    dag.saveCommitteeRotation({
      rotation_number: 1, effective_round: 1,
      committee: [SELF, B, C].map((id) => ({ node_id: id, public_key: kp[id].publicKey })),
      prev_rotation: 0, signer_node_ids: [], signatures: [], payload_hash: "test-own-cert-requeue", committed_at: 1767225600000,
    });
  }
  const network = {
    TOPICS: { MEMPOOL: "tip/mempool", CERTIFICATES: "tip/certificates", CONSENSUS: "tip/consensus" },
    publish: (topic, buf) => { published.push({ topic, buf }); },
    authorizedPeers: () => ({ [B]: { publicKey: kp[B].publicKey }, [C]: { publicKey: kp[C].publicKey } }),
  };
  const mempool = createMempool({ dag });
  const narwhal = createNarwhal({
    dag, mempool, network,
    config: { nodeId: SELF, nodeRegisteredId: SELF, nodePrivateKey: kp[SELF].privateKey, nodePublicKey: kp[SELF].publicKey },
    getNodeKey: (id) => dag.getNode(id)?.public_key || null,
    getNodeCount: () => 3,
    getCommittee: (round) => getActiveCommittee(dag, round != null ? round : narwhal.currentRound()),
    onCommit: () => {},
    onCertSaved: () => {},
  });
  return { narwhal, dag, kp, mempool, published };
}

function testTx(i) {
  const body = { tx_type: "REGISTER_CONTENT", timestamp: 1767225600000 + i, prev: [], data: { ctid: `tip://content/requeue-${i}`, content_hash: shake256(`requeue-${i}`), seq: i } };
  body.tx_id = computeTxId(body);
  return body;
}

describe("narwhal: adopting an existing own cert never drops the new batch's txs", () => {
  test("txs of a batch superseded by an already-sealed own cert go back to the mempool", async () => {
    const fx = build();
    const tx = testTx(1);
    expect(fx.mempool.add(tx).added).toBe(true);
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    const sent = fx.published.filter((m) => m.topic === "tip/mempool").map((m) => deserializeBatch(decode("Batch", m.buf)));
    const mine = sent.find((b) => b.round === r);
    expect(mine.txs.map((t) => t.tx_id)).toEqual([tx.tx_id]);
    expect(fx.mempool.has(tx.tx_id)).toBe(false);

    // An earlier batch was already sealed under this round's label.
    const earlier = createBatch(r - 1, SELF, [], fx.kp[SELF].privateKey);
    const acks = [SELF, B].map((id) => createBatchAck(earlier.hash, id, nowMs(), fx.kp[id].privateKey));
    fx.dag.saveCertificate(createCertificate(r, SELF, earlier, acks, [], fx.kp[SELF].privateKey));

    fx.narwhal.handleIncomingAck(encode("BatchAck", serializeBatchAck(createBatchAck(mine.hash, B, nowMs(), fx.kp[B].privateKey))));
    await sleep(20);
    expect(fx.mempool.has(tx.tx_id)).toBe(true);
    expect(fx.narwhal.stats().my_batches_superseded ?? fx.narwhal.stats().metrics?.my_batches_superseded).toBe(1);
    fx.narwhal.stop();
  }, 10000);

  test("re-adopting the same batch requeues nothing", async () => {
    const fx = build();
    const tx = testTx(2);
    fx.mempool.add(tx);
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    const mine = fx.published.filter((m) => m.topic === "tip/mempool").map((m) => deserializeBatch(decode("Batch", m.buf))).find((b) => b.round === r);
    const acks = [SELF, B].map((id) => createBatchAck(mine.hash, id, nowMs(), fx.kp[id].privateKey));
    fx.dag.saveCertificate(createCertificate(r, SELF, mine, acks, [], fx.kp[SELF].privateKey));
    fx.narwhal.handleIncomingAck(encode("BatchAck", serializeBatchAck(createBatchAck(mine.hash, B, nowMs(), fx.kp[B].privateKey))));
    await sleep(20);
    expect(fx.mempool.has(tx.tx_id)).toBe(false);
    fx.narwhal.stop();
  }, 10000);
});

describe("narwhal: own uncommitted certificates survive a restart", () => {
  function ownCert(fx, round, txs) {
    const batch = createBatch(round, SELF, txs, fx.kp[SELF].privateKey);
    const acks = [SELF, B].map((id) => createBatchAck(batch.hash, id, nowMs(), fx.kp[id].privateKey));
    return createCertificate(round, SELF, batch, acks, [], fx.kp[SELF].privateKey);
  }

  test("a restarted node tracks its own sealed certificates whose txs never committed", () => {
    const fx = build();
    const open = testTx(10);
    const done = testTx(11);
    fx.dag.saveCertificate(ownCert(fx, 3, [open]));
    fx.dag.saveCertificate(ownCert(fx, 4, [done]));
    fx.dag.saveCertificate(ownCert(fx, 5, []));
    fx.dag.addTx(done);                 // committed: nothing to recover
    // A peer certificate with an open tx is not ours to requeue.
    const pb = createBatch(6, B, [testTx(12)], fx.kp[B].privateKey);
    fx.dag.saveCertificate(createCertificate(6, B, pb, [B, C].map((id) => createBatchAck(pb.hash, id, nowMs(), fx.kp[id].privateKey)), [], fx.kp[B].privateKey));

    const restarted = build({ kp: fx.kp, dag: fx.dag });
    restarted.narwhal.start();
    expect(restarted.narwhal.stats().sealedAwaitingCommit).toBe(1);
    restarted.narwhal.stop();
  });

  test("after the activation the join cap can start it on its own last certificate's round: that one is tracked too", () => {
    const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
    process.env[ENV] = "1";
    try {
      const fx = build();
      const bound = (round, author, txs, parents) => {
        const batch = createBatch(round, author, txs, fx.kp[author].privateKey, parents);
        const acks = [author, author === SELF ? B : SELF].map((id) => createBatchAck(batch.hash, id, nowMs(), fx.kp[id].privateKey));
        return createCertificate(round, author, batch, acks, parents, fx.kp[author].privateKey);
      };
      // Rounds 1 to 3 hold a quorum (2 of 3); round 4 only this node's certificate, with an
      // open tx, sealed just before its process stopped (no later certificate names it).
      let prev = [];
      for (let r = 1; r <= 3; r++) {
        const cs = [SELF, B].map((a) => bound(r, a, [], prev.map((c) => c.hash)));
        cs.forEach((c) => fx.dag.saveCertificate(c));
        prev = cs;
      }
      fx.dag.saveCertificate(bound(4, SELF, [testTx(20)], prev.map((c) => c.hash)));

      const restarted = build({ kp: fx.kp, dag: fx.dag });
      restarted.narwhal.start();
      expect(restarted.narwhal.currentRound()).toBe(4);   // the join cap: round 4 has no quorum
      expect(restarted.narwhal.stats().sealedAwaitingCommit).toBe(1);
      restarted.narwhal.stop();
    } finally {
      delete process.env[ENV];
    }
  });
});
