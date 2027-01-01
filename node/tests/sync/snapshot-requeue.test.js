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

const fs = require("fs");
const os = require("os");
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
const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-requeue-"));
const savedEnv = process.env[ENV];
let savedGate, files = 0;
beforeAll(async () => { await initCrypto(); await loadTypes(); savedGate = process.env[GATE]; });
afterAll(() => { if (savedGate === undefined) delete process.env[GATE]; else process.env[GATE] = savedGate; fs.rmSync(dir, { recursive: true, force: true }); });
afterEach(() => { if (savedEnv === undefined) delete process.env[ENV]; else process.env[ENV] = savedEnv; });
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
function node({ round = 10, at = 60, txs, author = ME, on = "memory", more = [], maxSize }) {
  const kp = { [A]: generateMLDSAKeypair(), [ME]: generateMLDSAKeypair() };
  const dag = on === "memory" ? initDAG({ inMemory: true }) : initDAG({ dbPath: path.join(dir, `${++files}.db`) });
  for (const id of [A, ME]) dag.saveNode({ node_id: id, name: id, public_key: kp[id].publicKey, status: "active", registered_at: T0 });
  dag.saveCommitteeRotation({
    rotation_number: 1, effective_round: 1,
    committee: [A, ME].map((id) => ({ node_id: id, public_key: kp[id].publicKey })),
    prev_rotation: 0, signer_node_ids: [], signatures: [], payload_hash: "test-snapshot-requeue", committed_at: T0,
  });
  const save = (r, who, list, parents = []) => {
    const b = createBatch(r, who, list, kp[who].privateKey, parents);
    const c = createCertificate(r, who, b, [A, ME].map((id) => createBatchAck(b.hash, id, nowMs(), kp[id].privateKey)), parents, kp[who].privateKey);
    dag.saveCertificate(c);
    return c;
  };
  const cert = save(round, author, txs);
  for (const [atRound, list] of more) save(atRound, ME, list);
  save(at, A, []);
  const boot = () => {                            // the process, again on the same store after a stop
    const mempool = createMempool(dag, { nodeId: ME, ...(maxSize ? { maxSize } : {}) });
    const narwhal = createNarwhal({
      dag, mempool,
      network: { TOPICS: { MEMPOOL: "m", CERTIFICATES: "c", CONSENSUS: "x" }, publish: () => { }, authorizedPeers: () => ({}) },
      config: { nodeId: ME, nodeRegisteredId: ME, nodePrivateKey: kp[ME].privateKey, nodePublicKey: kp[ME].publicKey },
      getNodeKey: (id) => dag.getNode(id)?.public_key || null,
      getNodeCount: () => 2,
      getCommittee: (r) => getActiveCommittee(dag, r != null ? r : 1),
      onCommit: () => { }, onCertSaved: () => { },
    });
    narwhal.start();
    return { mempool, narwhal };
  };
  for (const t of [...txs, ...more.flatMap(([, list]) => list)]) dag.addTx(t);   // recorded on this node's side
  const { mempool, narwhal } = boot();
  narwhal.exitSyncMode(at);
  narwhal._checkSealedAwaiting();
  expect(narwhal.stats().sealedAwaitingCommit).toBe(0);   // it looked settled
  return { dag, mempool, narwhal, cert, boot, save, saveMine: (r, list) => save(r, ME, list) };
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

  test.each([["never committed", false], ["committed here only", true]])("away for more rounds than certificates are kept: a record %s goes back", (_what, committed) => {
    const tx = revocation("away");
    const n = node({ txs: [tx], on: "sqlite" });
    if (!committed) {
      n.narwhal.stop();
      n.dag.pruneTransactionsExcept(new Set());
      Object.assign(n, n.boot());
      expect(n.narwhal.stats().sealedAwaitingCommit).toBe(1);
    }
    repair(n, [], 60 + 100000);
    expect(n.mempool.has(tx.tx_id)).toBe(true);
    n.narwhal.stop();
  });

  test("the note for the next start is refused: no install has begun, the node goes on", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const n = node({ txs: [revocation("noted")], on: "sqlite" });
    const write = n.dag.setConsensusMeta;
    n.dag.setConsensusMeta = (k, v, ...rest) => { if (k === "narwhal_replay_due" && v === "1") throw new Error("busy"); return write(k, v, ...rest); };
    n.narwhal.enterSyncMode();
    await attemptInstall(fx.sourceDag, n.dag, { chunkSize: 4096, destOptions: { narwhal: n.narwhal } }).catch(() => { });
    n.dag.setConsensusMeta = write;
    n.narwhal.exitSyncMode(60);
    expect(n.narwhal.joinState()).toBe("ready");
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
    const due = [], write = n.dag.setConsensusMeta;
    n.dag.setConsensusMeta = (k, v, ...rest) => { if (k === "narwhal_replay_due") due.push(v); return write(k, v, ...rest); };
    n.narwhal.enterSyncMode();
    await attemptInstall(fx.sourceDag, n.dag, { chunkSize: 4096, destOptions: { narwhal: n.narwhal } });
    expect(n.dag.getTx(tx.tx_id)).toBeNull();
    expect(n.narwhal.joinState()).toBe("catching_up");
    expect(due).toEqual(["1", ""]);                 // set before the install's first row, cleared once this node looked
    n.narwhal.exitSyncMode(60);
    n.narwhal._checkSealedAwaiting();
    expect(n.mempool.has(tx.tx_id)).toBe(true);
    n.narwhal.stop();
  });

  describe("one certificate at a time, oldest first: a later record can need an earlier one", () => {
    const ROTATION = { tx_id: "ab".repeat(32), tx_type: "COMMITTEE_ROTATION", timestamp: T0, prev: [], data: { rotation_number: 2 } };
    const three = () => [revocation("first"), revocation("second"), revocation("third")];
    const inMempool = (n, txs) => txs.map((t) => n.mempool.has(t.tx_id));
    const next = (n, round) => { if (round) { n.narwhal.enterSyncMode(); n.narwhal.exitSyncMode(round); } n.narwhal._checkSealedAwaiting(); };
    const setup = (o = {}) => {
      const txs = three();
      return { txs, n: node({ txs: [txs[0]], more: [[15, [txs[1]]], [20, [txs[2]]]], ...o }) };
    };

    test.each(["memory", "sqlite"])("the next goes back once the one before it is committed or refused (%s)", (on) => {
      const { txs, n } = setup({ on });
      repair(n);
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      expect(n.narwhal.stats().sealedAwaitingCommit).toBe(2);
      next(n);
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      n.dag.addTx(txs[0]); n.mempool.remove([txs[0].tx_id]);
      next(n);
      expect(inMempool(n, txs)).toEqual([false, true, false]);
      n.dag.saveTxRejection({ tx_id: txs[1].tx_id, reason: "revalidation_failed", dropper_node_id: ME }); n.mempool.remove([txs[1].tx_id]);
      next(n);
      expect(inMempool(n, txs)).toEqual([false, false, true]);
      n.dag.addTx(txs[2]); n.mempool.remove([txs[2].tx_id]);
      next(n);
      expect(n.narwhal.stats().sealedAwaitingCommit).toBe(0);
      expect(n.dag.getMempoolTxs()).toEqual([]);
      n.narwhal.stop();
      Object.assign(n, n.boot());
      n.narwhal.exitSyncMode(60);
      next(n);
      expect(n.narwhal.stats().sealedAwaitingCommit).toBe(0);
      expect(inMempool(n, txs)).toEqual([false, false, false]);
      n.narwhal.stop();
    });

    test("the records of one certificate go back together, in their order", () => {
      const txs = three();
      const n = node({ txs });
      repair(n);
      expect(n.mempool.getAll().map((t) => t.tx_id)).toEqual(txs.map((t) => t.tx_id));
      n.narwhal.stop();
    });

    test("one that has not left this node holds the others, however long that takes", () => {
      const { txs, n } = setup();
      repair(n);
      for (let i = 0; i < 400; i++) next(n);
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      n.narwhal.stop();
    });

    test("one that expired in the mempool goes back again, and the others wait", () => {
      const { txs, n } = setup();
      repair(n);
      n.mempool.remove([txs[0].tx_id]);
      n.dag.saveTxRejection({ tx_id: txs[0].tx_id, reason: "mempool_ttl_expired", dropper_node_id: ME });
      next(n);
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      n.narwhal.stop();
    });

    /** Its record is sealed again, `times` times, and settles nowhere; `reached` = the other member's certificates name that one. */
    const sealedInVain = (n, tx, times, { reached = false, ahead = 31 } = {}) => {
      for (let k = 0; k < times && n.mempool.has(tx.tx_id); k++) {
        n.mempool.drain(250);
        const round = n.narwhal.currentRound();
        let named = n.saveMine(round, [tx]);
        n.narwhal._noteOwnCertSealed(named);
        if (reached) for (let r = round + 1; r <= round + 4; r++) named = n.save(r, A, [], [named.hash]);
        next(n, round + 4);
        next(n, round + ahead);
        next(n);
      }
    };

    test("one whose certificates others have and that never settles holds the others for all its tries, no longer", () => {
      process.env[ENV] = "1";
      const { txs, n } = setup();
      repair(n);
      sealedInVain(n, txs[0], 3, { reached: true });
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      sealedInVain(n, txs[0], 1, { reached: true });
      expect(inMempool(n, txs)).toEqual([false, true, false]);
      n.narwhal.stop();
    });

    test.each([
      ["before the binding round, where that is not known", undefined, { reached: true }],
      ["the node carried forward past where it can tell", "1", { ahead: 70 }],
    ])("one not known to have reached the others is never given up (%s)", (_what, binding, how) => {
      if (binding) process.env[ENV] = binding;
      const { txs, n } = setup();
      repair(n);
      if (how.ahead) sealedInVain(n, txs[0], 1, { ahead: 70 });
      sealedInVain(n, txs[0], 12, how);
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      n.narwhal.stop();
    });

    test.each([["a stop at once", 0], ["a full mempool for ten rounds, then a stop", 10]])("one that expired after its old certificate was pruned is still on disk (%s)", (_what, rounds) => {
      const { txs, n } = setup({ on: "sqlite", maxSize: 5 });
      repair(n);
      n.dag.pruneCertificatesBefore(59);
      const clock = jest.spyOn(Date, "now"), at = nowMs() + 301_000;
      clock.mockImplementation(() => at);
      try {
        expect(n.mempool.drain(250)).toEqual([]);
        expect(n.dag.getTxRejection(txs[0].tx_id).reason).toBe("mempool_ttl_expired");
        if (rounds) for (let i = 0; i < 5; i++) n.mempool.add(revocation(`new${i}`));
        for (let i = 0; i < rounds; i++) next(n);
        n.narwhal.stop();
        Object.assign(n, n.boot());
        n.narwhal.exitSyncMode(61);
        for (let i = 0; i < 5; i++) { if (rounds) n.mempool.drain(250); next(n); }
        expect(inMempool(n, txs)).toEqual([true, false, false]);
      } finally { clock.mockRestore(); n.narwhal.stop(); }
    });

    describe.each([["before", undefined], ["from", "1"]])("one refused while its row was kept (%s the binding round)", (_what, binding) => {
      const refusedAfterExpiry = () => {
        if (binding) process.env[ENV] = binding;
        const txs = three().slice(0, 2);
        const n = node({ txs, on: "sqlite" });
        repair(n);
        const clock = jest.spyOn(Date, "now"), at = nowMs() + 301_000;
        clock.mockImplementation(() => at);
        n.mempool.drain(250);                        // both expire
        clock.mockRestore();
        expect(n.dag.getMempoolTxs().length).toBe(2);
        n.dag.saveTxRejection({ tx_id: txs[0].tx_id, reason: "revalidation_failed", dropper_node_id: ME });
        return { n, txs };
      };

      test("is not proposed again after a stop", () => {
        const { n, txs } = refusedAfterExpiry();
        n.narwhal.stop();
        Object.assign(n, n.boot());
        expect(inMempool(n, txs)).toEqual([false, true]);
        expect(n.dag.getMempoolTx(txs[0].tx_id)).toBeFalsy();
        n.narwhal.stop();
      });

      test("leaves the disk at another install", () => {
        const { n, txs } = refusedAfterExpiry();
        repair(n);
        expect(n.dag.getMempoolTx(txs[0].tx_id)).toBeFalsy();
        expect(n.dag.getMempoolTx(txs[1].tx_id)).toBeTruthy();
        n.narwhal.stop();
      });
    });

    test("one refused at the commit whose first refusal was only that it had no room: the next one goes back", () => {
      const { txs, n } = setup();
      n.dag.saveTxRejection({ tx_id: txs[0].tx_id, reason: "mempool_full", dropper_node_id: ME });
      repair(n);
      n.mempool.drain(250);
      n.mempool.tombstone(txs[0].tx_id);
      next(n);
      expect(inMempool(n, txs)).toEqual([false, true, false]);
      n.narwhal.stop();
    });

    test("a stop in between: the ones still waiting are on disk and keep their turn", () => {
      const { txs, n } = setup({ on: "sqlite" });
      repair(n);
      expect(n.dag.getMempoolTxs().map((t) => t.tx_id).sort()).toEqual(txs.map((t) => t.tx_id).sort());
      n.narwhal.stop();
      Object.assign(n, n.boot());
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      n.narwhal.exitSyncMode(60);
      next(n);
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      n.dag.addTx(txs[0]); n.mempool.remove([txs[0].tx_id]);
      next(n);
      expect(inMempool(n, txs)).toEqual([false, true, false]);
      n.narwhal.stop();
      Object.assign(n, n.boot());
      n.dag.addTx(txs[1]); n.mempool.remove([txs[1].tx_id]);
      n.narwhal.exitSyncMode(60);
      next(n);
      expect(inMempool(n, txs)).toEqual([false, false, true]);
      n.narwhal.stop();
    });

    test("a stop right after the install, before this node looked: the next start looks as far back", () => {
      const { txs, n } = setup({ on: "sqlite", at: 2000 });
      n.narwhal.stop();
      n.dag.pruneTransactionsExcept(new Set());
      n.dag.setConsensusMeta("narwhal_replay_due", "1");
      Object.assign(n, n.boot());
      n.narwhal.exitSyncMode(2000);
      next(n);
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      expect(n.narwhal.stats().sealedAwaitingCommit).toBe(2);
      expect(n.dag.getConsensusMeta("narwhal_replay_due")).toBe("");
      n.narwhal.stop();
    });

    test("a row the disk lost comes from its certificate again", () => {
      const { txs, n } = setup({ on: "sqlite" });
      repair(n);
      n.narwhal.stop();
      n.dag.deleteMempoolTxs([txs[1].tx_id]);
      Object.assign(n, n.boot());
      n.dag.addTx(txs[0]); n.mempool.remove([txs[0].tx_id]);
      n.narwhal.exitSyncMode(60);
      next(n);
      expect(inMempool(n, txs)).toEqual([false, true, false]);
      n.narwhal.stop();
    });

    test("a second install before all are back: every one still goes back, in the first order", () => {
      const { txs, n } = setup();
      repair(n);
      n.dag.addTx(txs[0]); n.mempool.remove([txs[0].tx_id]);
      next(n);
      expect(inMempool(n, txs)).toEqual([false, true, false]);
      repair(n);                                    // the first is gone again, the second waits in the mempool
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      for (const t of txs) { expect(n.mempool.has(t.tx_id)).toBe(true); n.dag.addTx(t); n.mempool.remove([t.tx_id]); next(n); }
      n.narwhal.stop();
    });

    test("a record still waiting in the mempool can need a removed one: it goes after them", () => {
      const { txs, n } = setup();
      const later = revocation("later");
      const rotation = { ...ROTATION };
      n.mempool.add(later); n.mempool.add(rotation);
      repair(n);
      expect(inMempool(n, [...txs, later])).toEqual([true, false, false, false]);
      expect(n.mempool.has(rotation.tx_id)).toBe(true);
      for (const t of txs) { n.dag.addTx(t); n.mempool.remove([t.tx_id]); next(n); }
      next(n, 60 + 31);
      expect(n.mempool.has(later.tx_id)).toBe(true);
      n.narwhal.stop();
    });

    test("nothing removed: a waiting record stays where it is", () => {
      const { txs, n } = setup();
      const later = revocation("later");
      n.mempool.add(later);
      repair(n, txs.map((t) => t.tx_id));
      expect(n.mempool.has(later.tx_id)).toBe(true);
      expect(n.narwhal.stats().sealedAwaitingCommit).toBe(0);
      n.narwhal.stop();
    });

    test("a second install that brings the held records: nothing is left to put back, also after a restart", () => {
      const { txs, n } = setup({ on: "sqlite" });
      repair(n);
      for (const t of txs) n.dag.addTx(t);
      repair(n, txs.map((t) => t.tx_id));
      expect(n.narwhal.stats().sealedAwaitingCommit).toBe(0);
      expect(JSON.parse(n.dag.getConsensusMeta("narwhal_replay"))).toEqual([]);
      n.narwhal.stop();
    });

    test("a second install after a held record's certificate was dropped: it still goes back, in its turn", () => {
      const { txs, n } = setup();
      repair(n);
      n.dag.pruneCertificatesBefore(16);
      repair(n);
      for (const t of txs) { expect(n.mempool.has(t.tx_id)).toBe(true); n.dag.addTx(t); n.mempool.remove([t.tx_id]); next(n); }
      n.narwhal.stop();
    });

    test("a full mempool: they go back all the same, in their order", () => {
      const { txs, n } = setup({ maxSize: 1 });
      const other = { ...ROTATION };                // stays in the mempool over an install
      n.mempool.add(other);
      repair(n);
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      expect(n.mempool.add(revocation("new")).reason).toBe("mempool_full");
      expect(n.dag.getTxRejection(txs[0].tx_id)).toBeFalsy();
      n.narwhal.stop();
    });

    test("rounds this node could not propose in do not count: being carried over 200 of them, before and after a restart", () => {
      const { txs, n } = setup({ on: "sqlite" });
      repair(n);
      next(n, 60 + 200);
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      n.narwhal.stop();
      Object.assign(n, n.boot());
      next(n, 60 + 500);
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      n.narwhal.stop();
    });

    test("nothing goes back while this node only follows the others", () => {
      const { txs, n } = setup();
      n.narwhal.enterSyncMode();
      n.dag.pruneTransactionsExcept(new Set());
      n.narwhal.markSnapshotInstalled(60, 60);
      for (let i = 0; i < 200; i++) n.narwhal._checkSealedAwaiting();
      expect(inMempool(n, txs)).toEqual([false, false, false]);
      n.narwhal.exitSyncMode(60);
      n.narwhal._checkSealedAwaiting();
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      n.narwhal.stop();
    });

    test.each([["the mempool", false], ["a newer certificate of this node", true]])("a second install while the first one is in %s and its old certificate is dropped", (_where, sealed) => {
      const { txs, n } = setup({ on: "sqlite" });
      repair(n);
      if (!sealed) { n.narwhal.stop(); Object.assign(n, n.boot()); n.narwhal.exitSyncMode(60); }   // known after a restart too
      n.dag.pruneCertificatesBefore(11);
      if (sealed) { n.mempool.remove([txs[0].tx_id]); n.saveMine(58, [txs[0]]); }
      repair(n);
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      n.narwhal.stop();
    });

    test("its old certificate dropped uncommitted while its new one is under way: not settled by that", () => {
      const { createBullshark } = require(path.join(SRC, "consensus", "bullshark"));
      const { txs, n } = setup({ on: "sqlite" });
      repair(n);
      expect(n.mempool.drain(250).map((t) => t.tx_id)).toEqual([txs[0].tx_id]);
      n.narwhal._noteOwnCertSealed(n.saveMine(61, [txs[0]]));
      createBullshark({ dag: n.dag, getNodeIds: () => [A, ME], onOrderedTxs: () => ({}), proposer: { nodeId: ME } })._recordUnorderedBeforePrune(12);
      expect(n.dag.getTxRejection(txs[0].tx_id).reason).toBe("sealed_never_committed");
      next(n);
      expect(inMempool(n, txs)).toEqual([false, false, false]);
      n.narwhal.stop();
    });

    test("a stop between the two writes of a second install: the old progress does not count for the new list", () => {
      const txs = ["1", "2", "3", "4", "5"].map(revocation);
      const n = node({ txs: [txs[0]], more: [[15, [txs[1]]], [20, [txs[2]]], [25, [txs[3]]], [28, [txs[4]]]], on: "sqlite" });
      repair(n);
      for (const t of txs.slice(0, 3)) { n.dag.addTx(t); n.mempool.remove([t.tx_id]); if (t !== txs[2]) next(n); }
      expect(JSON.parse(n.dag.getConsensusMeta("narwhal_replay_at")).done).toBe(3);
      n.dag.pruneCertificatesBefore(29);
      n.narwhal.enterSyncMode();
      n.dag.setConsensusMeta("narwhal_replay_due", "1");
      const write = n.dag.setConsensusMeta, save = n.dag.saveMempoolTx;
      let writes = 0;
      n.dag.setConsensusMeta = (k, ...rest) => { if (/^narwhal_replay/.test(k) && ++writes > 1) return; write(k, ...rest); };
      n.dag.saveMempoolTx = () => { };
      n.narwhal.markSnapshotInstalled(60, 60);
      n.narwhal.stop();
      n.dag.setConsensusMeta = write; n.dag.saveMempoolTx = save;
      Object.assign(n, n.boot());
      n.narwhal.exitSyncMode(60);
      next(n);
      expect(inMempool(n, txs.slice(3))).toEqual([true, false]);
      n.narwhal.stop();
    });

    test("the list is refused by the store: the next start holds them again", () => {
      const { txs, n } = setup({ on: "sqlite" });
      const write = n.dag.setConsensusMeta;
      n.dag.setConsensusMeta = (k, ...rest) => { if (k === "narwhal_replay") throw new Error("disk is full"); return write(k, ...rest); };
      n.dag.setConsensusMeta("narwhal_replay_due", "1");
      repair(n);
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      n.narwhal.stop();
      n.dag.setConsensusMeta = write;
      Object.assign(n, n.boot());
      n.narwhal.exitSyncMode(60);
      next(n);
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      n.narwhal.stop();
    });

    test("the records of a batch of this node without a certificate wait behind them", () => {
      const { txs, n } = setup();
      const later = revocation("in my batch");
      n.mempool.add(later);
      jest.useFakeTimers();
      try {
        n.narwhal.exitSyncMode(60);                  // round 61: the record leaves in this node's batch
        jest.advanceTimersByTime(5);
        expect(n.mempool.has(later.tx_id)).toBe(false);
        n.narwhal.enterSyncMode();
        n.dag.pruneTransactionsExcept(new Set());
        n.narwhal.markSnapshotInstalled(60, 60);
        n.narwhal.exitSyncMode(61);                  // on to the next round without a certificate
        expect(inMempool(n, [...txs, later])).toEqual([false, false, false, false]);
        n.narwhal._checkSealedAwaiting();
        expect(inMempool(n, [...txs, later])).toEqual([true, false, false, false]);
        expect(n.narwhal.stats().sealedAwaitingCommit).toBe(3);
      } finally { n.narwhal.stop(); jest.useRealTimers(); }
    });

    test.each([["with room", 10], ["without", 1]])("one put back whose batch got no certificate is on disk again before the next batch (mempool %s)", (_what, maxSize) => {
      const { txs, n } = setup({ on: "sqlite", maxSize });
      jest.useFakeTimers();
      try {
        n.narwhal.enterSyncMode();
        n.dag.pruneTransactionsExcept(new Set());
        n.narwhal.markSnapshotInstalled(60, 60);
        n.narwhal.exitSyncMode(60);
        n.narwhal._checkSealedAwaiting();
        jest.advanceTimersByTime(5);                 // round 61: it leaves in this node's batch
        expect(n.mempool.has(txs[0].tx_id)).toBe(false);
        n.dag.deleteMempoolTxs([txs[0].tx_id]);
        n.mempool.add(revocation("fills the mempool"));
        n.narwhal.enterSyncMode();
        n.narwhal.exitSyncMode(61);                  // on without a certificate
        expect(n.dag.getMempoolTxs().map((t) => t.tx_id)).toContain(txs[0].tx_id);
        expect(n.mempool.has(txs[0].tx_id)).toBe(true);
      } finally { n.narwhal.stop(); jest.useRealTimers(); }
    });

    test("the same for a stored batch after a stop right after the install", () => {
      const { txs, n } = setup({ on: "sqlite" });
      const later = revocation("in my stored batch");
      n.narwhal.stop();
      n.dag.pruneTransactionsExcept(new Set());
      n.dag.setConsensusMeta("narwhal_replay_due", "1");
      n.dag.setConsensusMeta("narwhal_own_batch", JSON.stringify({ round: 61, txs: [later] }));
      Object.assign(n, n.boot());
      expect(inMempool(n, [...txs, later])).toEqual([false, false, false, false]);
      expect(n.narwhal.stats().sealedAwaitingCommit).toBe(4);
      n.narwhal.stop();
    });

    test.each(["stored own batch", "newer certificate"])("a stop while the first is only in the %s and its old certificate is gone: the next one waits for it", (where) => {
      const { txs, n } = setup({ on: "sqlite" });
      repair(n);
      n.mempool.drain(250);
      if (where === "newer certificate") n.saveMine(61, [txs[0]]);
      else n.dag.setConsensusMeta("narwhal_own_batch", JSON.stringify({ round: 61, txs: [txs[0]] }));
      n.narwhal.stop();
      n.dag.pruneCertificatesBefore(11);
      Object.assign(n, n.boot());
      n.narwhal.exitSyncMode(61);
      next(n, 63);
      expect(inMempool(n, txs)).toEqual([where === "stored own batch", false, false]);
      n.dag.addTx(txs[0]); n.mempool.remove([txs[0].tx_id]);
      next(n);
      expect(inMempool(n, txs)).toEqual([false, true, false]);
      n.narwhal.stop();
    });

    test("the write of an own batch, refused at first, goes through after an install held its record: it stays on disk", () => {
      const env = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND", was = process.env[env];
      process.env[env] = "61";
      const { n } = setup({ on: "sqlite" });
      jest.useFakeTimers();
      try {
        const own = revocation("in my batch");
        n.saveMine(60, []);
        n.mempool.add(own);
        const write = n.dag.setConsensusMeta;
        let refused = true;
        n.dag.setConsensusMeta = (k, v) => { if (refused && k === "narwhal_own_batch") throw new Error("busy"); return write(k, v); };
        n.narwhal.enterSyncMode();
        n.narwhal.exitSyncMode(60);
        jest.advanceTimersByTime(10);
        expect(n.mempool.has(own.tx_id)).toBe(false);
        repair(n);
        refused = false;
        jest.advanceTimersByTime(250);
        expect(n.dag.getConsensusMeta("narwhal_own_batch")).toContain(own.tx_id);
        expect(n.dag.getMempoolTx(own.tx_id)).not.toBeNull();
      } finally {
        n.narwhal.stop();
        jest.useRealTimers();
        if (was === undefined) delete process.env[env]; else process.env[env] = was;
      }
    });

    test("one the mempool refuses for what it is: its row leaves the disk, the next one goes back", () => {
      const { txs, n } = setup({ on: "sqlite" });
      n.mempool.tombstone(txs[0].tx_id);
      repair(n);
      next(n);
      expect(inMempool(n, txs)).toEqual([false, true, false]);
      expect(n.dag.getMempoolTx(txs[0].tx_id)).toBeNull();
      n.narwhal.stop();
    });

    test("a full mempool goes behind them in parts of one batch each", () => {
      const { n } = setup();
      for (let i = 0; i < 300; i++) n.mempool.add(revocation(`waiting ${i}`));
      repair(n);
      expect(n.narwhal.stats().sealedAwaitingCommit).toBe(2 + 2);
      n.narwhal.stop();
    });

    test.each(["memory", "sqlite"])("a record in an old and a new certificate has the old one's turn (%s)", (on) => {
      const { txs, n } = setup({ on });
      n.saveMine(59, [txs[0]]);
      repair(n, [], 100);
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      n.narwhal.stop();
    });

    test("a held record the store refuses: the next start holds it again", () => {
      const { n } = setup({ on: "sqlite" });
      const save = n.dag.saveMempoolTx;
      n.dag.saveMempoolTx = () => { throw new Error("busy"); };
      n.dag.setConsensusMeta("narwhal_replay_due", "1");
      repair(n);
      expect(n.dag.getConsensusMeta("narwhal_replay_due")).toBe("1");
      n.dag.saveMempoolTx = save;
      n.narwhal.stop();
      Object.assign(n, n.boot());
      expect(n.dag.getConsensusMeta("narwhal_replay_due")).toBe("");
      expect(n.dag.getMempoolTxs()).toHaveLength(3);
      n.narwhal.stop();
    });

    test("a record this node still followed in a certificate it does not hold goes after them too", () => {
      const { txs, n } = setup();
      const later = revocation("in a certificate elsewhere");
      n.narwhal._noteOwnCertSealed({ hash: "cd".repeat(32), round: 58, batch: { txs: [later] } });
      repair(n);
      expect(n.narwhal.stats().sealedAwaitingCommit).toBe(3);
      next(n, 60 + 31);                             // old enough to be put back by itself
      expect(inMempool(n, [...txs, later])).toEqual([true, false, false, false]);
      for (const t of txs) { expect(inMempool(n, [t, later])).toEqual([true, false]); n.dag.addTx(t); n.mempool.remove([t.tx_id]); next(n); }
      next(n, 60 + 62);
      expect(n.mempool.has(later.tx_id)).toBe(true);
      n.narwhal.stop();
    });

    test("a second install removes one that was back, and its first certificate is gone: it keeps its turn", () => {
      const { txs, n } = setup({ on: "sqlite" });
      repair(n);
      for (const [i, t] of txs.entries()) { n.mempool.drain(250); n.saveMine(61 + i, [t]); n.dag.addTx(t); next(n); }
      expect(n.narwhal.stats().sealedAwaitingCommit).toBe(0);
      n.narwhal.stop();
      Object.assign(n, n.boot());
      n.narwhal.exitSyncMode(63);
      n.dag.pruneCertificatesBefore(11);
      repair(n, [], 100);
      expect(inMempool(n, txs)).toEqual([true, false, false]);
      n.narwhal.stop();
    });

    test("a committee change waiting here stays, also when a certificate of this node holds it", () => {
      const { tx_id: _id, ...body } = ROTATION;
      const rotation = { ...body, tx_id: computeTxId(body) };
      const tx = revocation("beside it");
      const n = node({ txs: [tx], more: [[59, [rotation]]] });
      n.dag.pruneTransactionsExcept(new Set());
      n.mempool.add(rotation);
      repair(n);
      expect(n.mempool.has(rotation.tx_id)).toBe(true);
      expect(n.mempool.has(tx.tx_id)).toBe(true);
      n.narwhal.stop();
    });
  });
});
