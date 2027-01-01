/**
 * @file tests/sync/snapshot-requeue.test.js
 * @description A record this node accepted and committed on its own side of a
 * split must not disappear when the node repairs itself from a snapshot.
 *
 * The install makes the node hold exactly the peer's state, so it deletes the
 * record ("reconcile pruned 1 local tx row(s) absent from the snapshot").
 * The certificate that carries it is still stored, but the sealed recovery had
 * stopped tracking it when it looked committed, so nothing proposed it again:
 * gone on every node, after the client was told "committed". Seen with a
 * TIP-ID revocation on three real nodes, after which the revoked TIP-ID's
 * agent was accepted again.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto, generateMLDSAKeypair, shake256, computeTxId } = require(path.join(SHARED, "crypto"));
const { nowMs } = require(path.join(SHARED, "time"));
const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { createNarwhal } = require(path.join(SRC, "consensus", "narwhal"));
const { createBatch, createBatchAck, createCertificate } = require(path.join(SRC, "consensus", "certificate"));
const { getActiveCommittee } = require(path.join(SRC, "consensus", "participants"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { buildCommittedDag } = require("../helpers/commit-builder");
const { attemptInstall } = require("../helpers/snapshot-install");

const GATE = "TIP_SEALED_REQUEUE_ACTIVATION_MS";
let savedGate;
beforeAll(async () => { await initCrypto(); await loadTypes(); savedGate = process.env[GATE]; });
afterAll(() => { if (savedGate === undefined) delete process.env[GATE]; else process.env[GATE] = savedGate; });
beforeEach(() => { process.env[GATE] = "0"; });

const A = "tip://node/a", ME = "tip://node/me";
const T0 = 1767225600000;

function revocation(tag) {
  const body = {
    tx_type: "REVOKE_VOLUNTARY", timestamp: nowMs(), prev: [],
    data: { tx_type: "REVOKE_VOLUNTARY", tip_id: `tip://id/US-${shake256(tag).slice(0, 16)}`, issuing_vp_id: "tip://vp/x", reason_code: "user_request" },
  };
  body.tx_id = computeTxId(body);
  return body;
}

/** This node with its own certificate of `round` holding `txs`, already past the 30-round check. */
function node({ round = 10, at = 60, txs, author = ME, on = "memory" }) {
  const kp = { [A]: generateMLDSAKeypair(), [ME]: generateMLDSAKeypair() };
  const dag = on === "memory" ? initDAG({ inMemory: true }) : initDAG({ dbPath: ":memory:" });
  for (const id of [A, ME]) dag.saveNode({ node_id: id, name: id, public_key: kp[id].publicKey, status: "active", registered_at: T0 });
  dag.saveCommitteeRotation({
    rotation_number: 1, effective_round: 1,
    committee: [A, ME].map((id) => ({ node_id: id, public_key: kp[id].publicKey })),
    prev_rotation: 0, signer_node_ids: [], signatures: [], payload_hash: "test-snapshot-requeue", committed_at: T0,
  });
  const save = (r, who, list) => {
    const b = createBatch(r, who, list, kp[who].privateKey, []);
    const c = createCertificate(r, who, b, [A, ME].map((id) => createBatchAck(b.hash, id, nowMs(), kp[id].privateKey)), [], kp[who].privateKey);
    dag.saveCertificate(c);
    return c;
  };
  const cert = save(round, author, txs);
  save(at, A, []);
  const mempool = createMempool({ dag });
  const narwhal = createNarwhal({
    dag, mempool,
    network: { TOPICS: { MEMPOOL: "m", CERTIFICATES: "c", CONSENSUS: "x" }, publish: () => { }, authorizedPeers: () => ({}) },
    config: { nodeId: ME, nodeRegisteredId: ME, nodePrivateKey: kp[ME].privateKey, nodePublicKey: kp[ME].publicKey },
    getNodeKey: (id) => dag.getNode(id)?.public_key || null,
    getNodeCount: () => 2,
    getCommittee: (r) => getActiveCommittee(dag, r != null ? r : 1),
    onCommit: () => { }, onCertSaved: () => { },
  });
  for (const t of txs) dag.addTx(t);              // recorded on this node's side
  narwhal.start();
  narwhal.exitSyncMode(at);
  narwhal._checkSealedAwaiting();
  expect(narwhal.stats().sealedAwaitingCommit).toBe(0);   // it looked settled
  return { dag, mempool, narwhal, cert };
}

/** What an install does to this node's history: everything the peer does not have goes. */
const repair = (n, keep = [], head = 60) => {
  n.narwhal.enterSyncMode();
  n.dag.pruneTransactionsExcept(new Set(keep));
  n.narwhal.markSnapshotInstalled(head, head);
  n.narwhal.exitSyncMode(head);
  n.narwhal._checkSealedAwaiting();
};

describe("a record of this node that a snapshot repair removed", () => {
  test.each(["memory", "sqlite"])("goes back to the mempool (%s)", (on) => {
    const lost = [revocation("one"), revocation("two")];
    const n = node({ txs: lost, on });
    repair(n);
    expect(lost.map((t) => n.dag.getTx(t.tx_id))).toEqual([null, null]);
    expect(lost.map((t) => n.mempool.has(t.tx_id))).toEqual([true, true]);
    expect(n.narwhal.stats().metrics.sealed_txs_requeued).toBe(2);
    n.narwhal.stop();
  });

  test("a record the snapshot also holds is not proposed again", () => {
    const kept = revocation("kept"), lost = revocation("lost");
    const n = node({ txs: [kept, lost] });
    repair(n, [kept.tx_id]);
    expect(n.mempool.has(kept.tx_id)).toBe(false);
    expect(n.mempool.has(lost.tx_id)).toBe(true);
    n.narwhal.stop();
  });

  test("a record this node rejected is not proposed again", () => {
    const tx = revocation("rejected");
    const n = node({ txs: [tx] });
    n.dag.saveTxRejection({ tx_id: tx.tx_id, reason: "revalidation_failed", dropper_node_id: ME });
    repair(n);
    expect(n.mempool.has(tx.tx_id)).toBe(false);
    n.narwhal.stop();
  });

  test("another node's certificate is left to that node", () => {
    const tx = revocation("theirs");
    const n = node({ txs: [tx], author: A });
    repair(n);
    expect(n.mempool.has(tx.tx_id)).toBe(false);
    n.narwhal.stop();
  });

  test("a split found late: certificates are searched as far back as they are kept", () => {
    const tx = revocation("late");
    const n = node({ round: 10, at: 2000, txs: [tx] });
    repair(n, [], 2000);
    expect(n.mempool.has(tx.tx_id)).toBe(true);
    n.narwhal.stop();
  });

  test("with a gc_depth above the retention floor the search goes back that far", () => {
    const depth = jest.spyOn(CONSENSUS, "GC_DEPTH", "get").mockReturnValue(8000);
    const tx = revocation("deep");
    const n = node({ round: 10, at: 6000, txs: [tx] });
    repair(n, [], 6000);
    expect(n.mempool.has(tx.tx_id)).toBe(true);
    n.narwhal.stop();
    depth.mockRestore();
  });

  test("before the sealed-requeue activation time nothing is proposed again", () => {
    const tx = revocation("gate");
    const n = node({ txs: [tx] });
    process.env[GATE] = String(nowMs() + 24 * 60 * 60 * 1000);
    repair(n);
    expect(n.mempool.has(tx.tx_id)).toBe(false);
    n.narwhal.stop();
  });

  test("a real install between two nodes: pruned here, then proposed again", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const tx = revocation("real-install");
    const n = node({ txs: [tx], on: "sqlite" });
    n.narwhal.enterSyncMode();
    await attemptInstall(fx.sourceDag, n.dag, { chunkSize: 4096, destOptions: { narwhal: n.narwhal } });
    expect(n.dag.getTx(tx.tx_id)).toBeNull();
    expect(n.narwhal.joinState()).toBe("catching_up");
    n.narwhal.exitSyncMode(60);
    n.narwhal._checkSealedAwaiting();
    expect(n.mempool.has(tx.tx_id)).toBe(true);
    n.narwhal.stop();
  });
});
