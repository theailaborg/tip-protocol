"use strict";

// A round in which a step fails keeps its timer: once the cause is gone it goes on,
// however long that took, before the activation and from it.

const path = require("path");
const SRC = path.resolve(__dirname, "../../src"), SHARED = path.resolve(__dirname, "../../../shared");
let failing = null;
const CERT = path.join(SRC, "consensus", "certificate");
const real = require(CERT);
// Each step fails on its own while `failing` names it.
const orFail = (step, f) => (...a) => { if (failing === step) throw new Error(`no ${step}`); return f(...a); };
const steps = ["createBatch", "createBatchAck", "createCertificate"];
jest.doMock(CERT, () => ({ ...real, ...Object.fromEntries(steps.map((s) => [s, orFail(s, real[s])])) }));
const { initCrypto, generateMLDSAKeypair, computeTxId } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { createNarwhal } = require(path.join(SRC, "consensus", "narwhal"));
const { serializeCertificate, serializeBatchAck, deserializeBatch } = require(path.join(SRC, "consensus", "certificate-codec"));
const { loadTypes, encode, decode } = require(path.join(SRC, "network", "proto"));
const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
const { nowMs } = require(path.join(SHARED, "time"));
const { getActiveCommittee } = require(path.join(SRC, "consensus", "participants"));

const IDS = ["self", "b", "c"].map((x) => `tip://node/${x}`);
const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
let kp, was;
beforeAll(async () => { await initCrypto(); await loadTypes(); kp = Object.fromEntries(IDS.map((i) => [i, generateMLDSAKeypair()])); });
beforeEach(() => { was = process.env[ENV]; jest.useFakeTimers(); });
afterEach(() => { jest.restoreAllMocks(); jest.useRealTimers(); failing = null; if (was === undefined) delete process.env[ENV]; else process.env[ENV] = was; });

// One node alone seals and advances by itself; three wait for the others.
const node = (ids) => {
  const dag = initDAG({ dbPath: ":memory:" });
  for (const id of ids) dag.saveNode({ node_id: id, name: id, public_key: kp[id].publicKey, status: "active", registered_at: 1767225600000 });
  dag.saveCommitteeRotation({ rotation_number: 1, effective_round: 1, committee: ids.map((id) => ({ node_id: id, public_key: kp[id].publicKey })),
    prev_rotation: 0, signer_node_ids: [], signatures: [], payload_hash: "x", committed_at: 1767225600000 });
  const n = { sent: 0, batches: new Map() };   // round -> the hashes of the batches signed for it
  const network = { TOPICS: { MEMPOOL: "m", CERTIFICATES: "c", CONSENSUS: "k" }, publish: (t, buf) => {
    if (t !== "m") return;
    n.sent++;
    const b = deserializeBatch(decode("Batch", buf));
    n.batches.set(b.round, (n.batches.get(b.round) || new Set()).add(b.hash));
    n.own = b.hash;
  }, authorizedPeers: () => ({}) };
  const self = kp[ids[0]];
  const mempool = createMempool(dag, {});
  n.narwhal = createNarwhal({ dag, mempool: { ...mempool, addFront: orFail("addFront", mempool.addFront) }, network, getNodeCount: () => ids.length, onCommit: () => {}, onCertSaved: () => {},
    config: { nodeId: ids[0], nodeRegisteredId: ids[0], nodePrivateKey: self.privateKey, nodePublicKey: self.publicKey },
    getNodeKey: (id) => dag.getNode(id)?.public_key || null,
    getCommittee: orFail("getCommittee", (r) => getActiveCommittee(dag, r != null ? r : n.narwhal.currentRound())) });
  n.mempool = mempool;
  /** The two peers' certificates of the node's round, a quorum without its own: sent, or found in the store after a catch-up. */
  n.peers = async (stored) => {
    const r = n.narwhal.currentRound(), [, B, C] = ids, before = n.last || [];
    const certs = [B, C].map((id) => {
      const b = real.createBatch(r, id, [], kp[id].privateKey, before);
      return real.createCertificate(r, id, b, [B, C].map((a) => real.createBatchAck(b.hash, a, nowMs(), kp[a].privateKey)), before, kp[id].privateKey);
    });
    n.last = certs.map((c) => c.hash);
    if (stored) for (const c of certs) dag.saveCertificate(c);
    else for (const c of certs) await n.narwhal.handleIncomingCertificate(encode("Certificate", serializeCertificate(c)));
  };
  /** A peer's acknowledgment of the node's last batch; the step named fails once the certificate it completes is stored. */
  n.ackThenFail = (step) => {
    const save = dag.saveCertificate.bind(dag);
    jest.spyOn(dag, "saveCertificate").mockImplementation((c) => { save(c); if (c.author_node_id === ids[0]) failing = step; });
    try { n.narwhal.handleIncomingAck(encode("BatchAck", serializeBatchAck(real.createBatchAck(n.own, ids[1], nowMs(), kp[ids[1]].privateKey)))); } catch { /* the step failed */ }
    failing = null;
    return dag.getCertificateByAuthorRound(ids[0], n.narwhal.currentRound());
  };
  n.start = () => { n.narwhal.start(); try { n.narwhal.exitSyncMode(0); } catch { /* not in sync mode */ } };
  return n;
};
/** Stops the node; it must never have signed two batches for one round. */
const stop = (n) => { n.narwhal.stop(); expect([...n.batches].filter(([, hashes]) => hashes.size > 1)).toEqual([]); };
const RULES = [["before the activation", undefined], ["from the activation", "1"]];

describe.each(RULES)("%s", (_name, activation) => {
  beforeEach(() => { if (activation === undefined) delete process.env[ENV]; else process.env[ENV] = activation; });

  test.each([1_000, 10_000, 60_000])("no batch can be made for %i ms", (lasts) => {
    const n = node(IDS);
    failing = "createBatch";
    n.start();
    jest.advanceTimersByTime(lasts);
    expect(n.sent).toBe(0);
    failing = null;
    jest.advanceTimersByTime(5_000);
    expect(n.sent).toBeGreaterThan(0);
    stop(n);
  });

  test.each([...steps, "getCommittee", "addFront"])("rounds go on after %s failed for a while", (step) => {
    const n = node(IDS.slice(0, 1));
    n.start();
    jest.advanceTimersByTime(3_000);
    expect(n.narwhal.currentRound()).toBeGreaterThan(2);
    for (const lasts of [700, 15_000]) {
      failing = step;
      jest.advanceTimersByTime(lasts);
      failing = null;
      jest.advanceTimersByTime(3_000);   // the retry timer's turn
      const from = n.narwhal.currentRound();
      jest.advanceTimersByTime(3_000);
      expect(n.narwhal.currentRound()).toBeGreaterThan(from + 2);
    }
    stop(n);
  });

  test("the peers' quorum passes a round whose records cannot go back to the queue", async () => {
    const n = node(IDS);
    const tx = { tx_type: "REGISTER_CONTENT", timestamp: 1767225600000, prev: [], data: { ctid: "tip://content/timer" } };
    tx.tx_id = computeTxId(tx);
    n.mempool.add(tx);
    n.start();
    jest.advanceTimersByTime(700);
    expect([n.sent, n.mempool.size()]).toEqual([1, 0]);   // the record is in the node's own batch, which nobody acknowledges
    failing = "addFront";
    await n.peers();
    jest.advanceTimersByTime(5_000);
    failing = null;
    expect([n.narwhal.currentRound(), [...n.batches.keys()]]).toEqual([2, [1, 2]]);
    stop(n);
  });

  test("a round held for the node's own certificate ends when the committee can be read again", async () => {
    const n = node(IDS);
    n.start();
    jest.advanceTimersByTime(700);
    await n.peers();
    jest.advanceTimersByTime(1_900);                             // past the round's timer, before the hold ends
    expect(n.narwhal.currentRound()).toBe(activation ? 1 : 2);   // the hold is part of the activation
    failing = "getCommittee";
    jest.advanceTimersByTime(20_000);
    failing = null;
    jest.advanceTimersByTime(5_000);
    expect(n.narwhal.currentRound()).toBe(2);
    stop(n);
  });

  test("a round whose own certificate came late, and whose next step failed, goes on", async () => {
    if (!activation) return;                                     // the wait for it is part of the activation
    const n = node(IDS);
    n.start();
    jest.advanceTimersByTime(700);
    await n.peers();
    jest.advanceTimersByTime(1_900);
    expect(n.narwhal.currentRound()).toBe(1);
    expect(n.ackThenFail("getCommittee")).toBeTruthy();
    expect(n.narwhal.currentRound()).toBe(1);
    jest.advanceTimersByTime(5_000);
    expect(n.narwhal.currentRound()).toBe(2);
    stop(n);
  });

  test("a pause between rounds longer than the retry: still one batch a round", async () => {
    let pause = 500;
    jest.spyOn(CONSENSUS, "BATCH_WAIT_MS", "get").mockImplementation(() => pause);
    const n = node(IDS);
    const tx = { tx_type: "REGISTER_CONTENT", timestamp: 1767225600000, prev: [], data: { ctid: "tip://content/pause" } };
    tx.tx_id = computeTxId(tx);
    failing = "createBatch";                 // no batch in round 1, so nothing but the pause holds back the next
    n.start();
    jest.advanceTimersByTime(600);
    pause = 30_000;
    await n.peers(true);
    for (let t = 0; t < 10_000 && n.narwhal.currentRound() < 2; t += 100) jest.advanceTimersByTime(100);
    expect(n.narwhal.currentRound()).toBe(2);
    failing = null;
    jest.advanceTimersByTime(25_000);        // retries, all inside the pause
    if (!activation) expect(n.batches.has(2)).toBe(false);   // from it, a batch may leave early and is kept
    n.mempool.add(tx);
    jest.advanceTimersByTime(6_000);         // round 2 begins
    expect(n.batches.get(2)?.size).toBe(1);
    stop(n);
  });

  test("three nodes: a committee that cannot be read for a while", () => {
    const n = node(IDS);
    n.start();
    jest.advanceTimersByTime(500);
    failing = "getCommittee";
    jest.advanceTimersByTime(20_000);
    failing = null;
    const sent = n.sent;
    jest.advanceTimersByTime(5_000);
    expect(n.sent).toBeGreaterThan(sent);
    stop(n);
  });
});
