/**
 * @file tests/consensus/sealed-unreachable-requeue.test.js
 * @description From the binding round an own certificate that no other
 * committee member's certificate reaches is requeued at once, not after 30
 * rounds. A slow node's certificate lands after the others fixed their next
 * parents, and once the slow node skips a round its own next certificate
 * cannot name it, so nothing ever orders it. Waiting 30 rounds and resending
 * it in the slow node's next certificate lost records after three tries
 * (far node, 3 nodes).
 *
 * The DAG is built by hand: A and B certify every round, C (this node)
 * certifies round 3, which nobody names, and round 4, which A names in round 5.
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
const { initDAG } = require(path.join(SRC, "dag"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { createNarwhal } = require(path.join(SRC, "consensus", "narwhal"));
const { createBatch, createBatchAck, createCertificate } = require(path.join(SRC, "consensus", "certificate"));
const { serializeCertificate } = require(path.join(SRC, "consensus", "certificate-codec"));
const { loadTypes, encode } = require(path.join(SRC, "network", "proto"));
const { getActiveCommittee } = require(path.join(SRC, "consensus", "participants"));

const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
const GATE = "TIP_SEALED_REQUEUE_ACTIVATION_MS";
const saved = {};
beforeAll(async () => {
  await initCrypto(); await loadTypes();
  for (const k of [ENV, GATE]) saved[k] = process.env[k];
});
afterAll(() => { for (const k of [ENV, GATE]) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; } });
beforeEach(() => { process.env[GATE] = "0"; });
afterEach(() => { delete process.env[ENV]; });

const A = "tip://node/a", B = "tip://node/b", C = "tip://node/c";
const D = "tip://node/d";   // registered, not in the committee

function makeTx(tag) {
  const body = {
    tx_type: "REGISTER_CONTENT", timestamp: nowMs(), prev: [],
    data: { ctid: `tip://content/unreach-${tag}`, content_hash: shake256(`unreach-${tag}`) },
  };
  body.tx_id = computeTxId(body);
  return body;
}

/**
 * Rounds 1..top by A and B; C at round 3 (named by nobody) and round 4 (named
 * by A at 5). ownChain: C also certifies rounds 7 to 10, each naming its own
 * previous certificate, and neither A nor B names any of them.
 */
function setup(top = 8, { ownChain = false, before = null, maxSize } = {}) {
  const kp = { [A]: generateMLDSAKeypair(), [B]: generateMLDSAKeypair(), [C]: generateMLDSAKeypair(), [D]: generateMLDSAKeypair() };
  const dag = initDAG({ inMemory: true });
  for (const id of [A, B, C, D]) dag.saveNode({ node_id: id, name: id, public_key: kp[id].publicKey, status: "active", registered_at: 1767225600000 });
  dag.saveCommitteeRotation({
    rotation_number: 1, effective_round: 1,
    committee: [A, B, C].map((id) => ({ node_id: id, public_key: kp[id].publicKey })),
    prev_rotation: 0, signer_node_ids: [], signatures: [], payload_hash: "test-unreachable", committed_at: 1767225600000,
  });
  const cert = (round, author, parents) => {
    const hashes = parents.map(c => c.hash);
    const b = createBatch(round, author, [], kp[author].privateKey, hashes);
    const acks = [author, author === A ? B : A].map((id) => createBatchAck(b.hash, id, nowMs(), kp[id].privateKey));
    const c = createCertificate(round, author, b, acks, hashes, kp[author].privateKey);
    dag.saveCertificate(c);
    return c;
  };
  const byRound = {};
  let prev = [];
  for (let r = 1; r <= top; r++) {
    const row = {};
    if (r === 5) {
      row[A] = cert(r, A, [byRound[4][A], byRound[4][B], byRound[4][C]]);
      row[B] = cert(r, B, [byRound[4][A], byRound[4][B]]);
    } else {
      for (const a of [A, B]) row[a] = cert(r, a, prev);
    }
    if (r === 3) row[C] = cert(r, C, prev);
    if (r === 4) row[C] = cert(r, C, [byRound[3][A], byRound[3][B]]);   // skipped its own round 3
    if (ownChain && r >= 7 && r <= 10) row[C] = cert(r, C, r === 7 ? prev : [...prev, byRound[r - 1][C]]);
    byRound[r] = row;
    prev = [row[A], row[B]];
  }
  const mempool = createMempool(dag, maxSize ? { maxSize } : {});
  const narwhal = createNarwhal({
    dag, mempool,
    network: { TOPICS: { MEMPOOL: "m", CERTIFICATES: "c", CONSENSUS: "x" }, publish: () => { }, authorizedPeers: () => ({}) },
    config: { nodeId: C, nodeRegisteredId: C, nodePrivateKey: kp[C].privateKey, nodePublicKey: kp[C].publicKey },
    getNodeKey: (id) => dag.getNode(id)?.public_key || null,
    getNodeCount: () => 3,
    getCommittee: (r) => getActiveCommittee(dag, r != null ? r : 1),
    onCommit: () => { }, onCertSaved: () => { },
  });
  if (before) before(mempool);
  narwhal.start();
  narwhal.exitSyncMode(0);
  // D's certificate of round 4 with these records; nobody names it.
  const fromD = (txs) => {
    const hashes = [byRound[3][A].hash, byRound[3][B].hash];
    const b = createBatch(4, D, txs, kp[D].privateKey, hashes);
    const c = createCertificate(4, D, b, [A, B].map((id) => createBatchAck(b.hash, id, nowMs(), kp[id].privateKey)), hashes, kp[D].privateKey);
    return narwhal.handleIncomingCertificate(encode("Certificate", serializeCertificate(c))).then(() => expect(dag.getCertificate(c.hash)).toBeTruthy());
  };
  return { dag, mempool, narwhal, byRound, fromD };
}

const track = (narwhal, cert, tx) => narwhal._noteOwnCertSealed({ hash: cert.hash, round: cert.round, batch: { txs: [tx] } });

describe("own certificate no other member reaches (from the binding round)", () => {
  test("is requeued at once; one the others reach waits for the 30-round requeue", () => {
    process.env[ENV] = "1";
    const { mempool, narwhal, byRound } = setup();
    expect(narwhal.currentRound()).toBe(9);
    const lost = makeTx("c3"), reached = makeTx("c4");
    track(narwhal, byRound[3][C], lost);
    track(narwhal, byRound[4][C], reached);
    narwhal._checkSealedAwaiting();

    expect(mempool.has(lost.tx_id)).toBe(true);
    expect(mempool.has(reached.tx_id)).toBe(false);
    const st = narwhal.stats();
    expect(st.metrics.sealed_certs_unreachable).toBe(1);
    expect(st.metrics.sealed_unreachable_txs_requeued).toBe(1);
    expect(st.metrics.sealed_txs_requeued).toBe(0);
    expect(st.sealedAwaitingCommit).toBe(1);     // round 4 stays tracked

    // Checked once: a second pass changes nothing.
    mempool.remove([lost.tx_id]);
    narwhal._checkSealedAwaiting();
    expect(mempool.has(reached.tx_id)).toBe(false);
    expect(narwhal.stats().metrics.sealed_certs_unreachable).toBe(1);
    narwhal.stop();
  });

  test("its own later certificates do not count: only other members' reach it", () => {
    process.env[ENV] = "1";
    const { mempool, narwhal, byRound } = setup(10, { ownChain: true });
    expect(narwhal.currentRound()).toBe(11);
    const tx = makeTx("own-chain");
    track(narwhal, byRound[7][C], tx);           // reached by C's 8, 9 and 10 only
    narwhal._checkSealedAwaiting();
    expect(mempool.has(tx.tx_id)).toBe(true);
    expect(narwhal.stats().metrics.sealed_certs_unreachable).toBe(1);
    narwhal.stop();
  });

  test("not before UNREACHABLE_CHECK_ROUNDS rounds have passed", () => {
    process.env[ENV] = "1";
    const { mempool, narwhal, byRound } = setup(6);
    expect(narwhal.currentRound()).toBe(7);      // newest full round 6 = 3 + 3: due
    const t3 = makeTx("due"), t4 = makeTx("early");
    track(narwhal, byRound[3][C], t3);
    // A certificate of round 4 nobody reaches yet is not due at round 7.
    narwhal._noteOwnCertSealed({ hash: "f".repeat(64), round: 4, batch: { txs: [t4] } });
    narwhal._checkSealedAwaiting();
    expect(mempool.has(t3.tx_id)).toBe(true);
    expect(mempool.has(t4.tx_id)).toBe(false);
    expect(narwhal.stats().sealedAwaitingCommit).toBe(1);
    narwhal.stop();
  });

  test("before the binding round nothing is requeued early (as on main)", () => {
    const { mempool, narwhal, byRound } = setup();
    const tx = makeTx("off");
    track(narwhal, byRound[3][C], tx);
    narwhal._checkSealedAwaiting();
    expect(mempool.has(tx.tx_id)).toBe(false);
    expect(narwhal.stats().metrics.sealed_certs_unreachable).toBe(0);
    expect(narwhal.stats().sealedAwaitingCommit).toBe(1);
    narwhal.stop();
  });

  test("before the sealed-requeue activation time nothing is requeued", () => {
    process.env[ENV] = "1";
    process.env[GATE] = String(nowMs() + 24 * 60 * 60 * 1000);
    const { mempool, narwhal, byRound } = setup();
    const tx = makeTx("gate");
    track(narwhal, byRound[3][C], tx);
    narwhal._checkSealedAwaiting();
    expect(mempool.has(tx.tx_id)).toBe(false);
    expect(narwhal.stats().metrics.sealed_certs_unreachable).toBe(0);
    narwhal.stop();
  });

  test("settled txs are not requeued", () => {
    process.env[ENV] = "1";
    const { dag, mempool, narwhal, byRound } = setup();
    const done = makeTx("done");
    dag.addTx(done);
    track(narwhal, byRound[3][C], done);
    narwhal._checkSealedAwaiting();
    expect(mempool.has(done.tx_id)).toBe(false);
    expect(narwhal.stats().metrics.sealed_unreachable_txs_requeued).toBe(0);
    narwhal.stop();
  });

  test.each(["mempool_full", "mempool_ttl_expired"])("one refused with %s was never judged: it goes back", (reason) => {
    process.env[ENV] = "1";
    const { dag, mempool, narwhal, byRound } = setup();
    const own = makeTx(reason);
    dag.saveTxRejection({ tx_id: own.tx_id, reason, dropper_node_id: C, tx_type: own.tx_type, tx_data: own });
    track(narwhal, byRound[3][C], own);
    narwhal._checkSealedAwaiting();
    expect(mempool.has(own.tx_id)).toBe(true);
    narwhal.stop();
  });

  test("64 requeues at once per tx, from then on one every 30 rounds, for as long as nobody reaches it", () => {
    process.env[ENV] = "1";
    const { mempool, narwhal } = setup();
    const tx = makeTx("budget");
    for (let i = 0; i < 65; i++) {
      narwhal._noteOwnCertSealed({ hash: shake256(`budget-${i}`), round: 3, batch: { txs: [tx] } });
      narwhal._checkSealedAwaiting();
      mempool.remove([tx.tx_id]);
    }
    narwhal._checkSealedAwaiting();                 // looked at every round, counted once
    const m = narwhal.stats().metrics;
    expect(m.sealed_unreachable_txs_requeued).toBe(64);
    expect(m.sealed_unreachable_budget_spent).toBe(1);
    // Another record in its certificate goes back at once, without it.
    const other = makeTx("other");
    narwhal._noteOwnCertSealed({ hash: shake256("both"), round: 3, batch: { txs: [tx, other] } });
    narwhal._checkSealedAwaiting();
    expect([tx, other].map((t) => mempool.has(t.tx_id))).toEqual([false, true]);
    expect(narwhal.stats().sealedAwaitingCommit).toBe(2);        // it stays followed
    mempool.remove([other.tx_id]);
    for (let i = 1; i <= 12; i++) {
      narwhal.exitSyncMode(8 + 40 * i);
      narwhal._checkSealedAwaiting();
      expect(mempool.has(tx.tx_id)).toBe(true);
      mempool.remove([tx.tx_id]);
      narwhal._noteOwnCertSealed({ hash: shake256(`slow-${i}`), round: narwhal.currentRound(), batch: { txs: [tx] } });
      narwhal._checkSealedAwaiting();
      expect(mempool.has(tx.tx_id)).toBe(false);
    }
    expect(narwhal.stats().metrics.sealed_requeue_budget_spent).toBe(0);
    expect(narwhal.stats().metrics.sealed_unreachable_budget_spent).toBe(1);
    narwhal.stop();
  });
});

describe("a full mempool (from the binding round)", () => {
  beforeEach(() => { process.env[ENV] = "1"; });
  const fill = (mempool) => { for (const k of ["x", "y", "z"]) mempool.add(makeTx(k)); };

  test("a record of a certificate nobody reaches goes back at once", () => {
    const { dag, mempool, narwhal, byRound } = setup(8, { maxSize: 3 });
    const own = makeTx("own");
    fill(mempool);
    track(narwhal, byRound[3][C], own);
    narwhal._checkSealedAwaiting();
    expect([mempool.has(own.tx_id), !!dag.getMempoolTx(own.tx_id), !!dag.getTxRejection(own.tx_id)]).toEqual([true, true, false]);
    narwhal.stop();
  });

  test("so does one of a certificate that did not commit in 30 rounds", () => {
    const { dag, mempool, narwhal, byRound } = setup(8, { maxSize: 3 });
    const own = makeTx("slow");
    fill(mempool);
    track(narwhal, byRound[4][C], own);
    narwhal._checkSealedAwaiting();                 // A names it: it is reached
    expect(mempool.has(own.tx_id)).toBe(false);
    narwhal.exitSyncMode(48);
    narwhal._checkSealedAwaiting();
    expect([mempool.has(own.tx_id), !!dag.getMempoolTx(own.tx_id), !!dag.getTxRejection(own.tx_id)]).toEqual([true, true, false]);
    narwhal.stop();
  });
});

describe("records that share a certificate nobody gets, all past their quick tries", () => {
  test("those of a certificate the others reach go back together", () => {
    process.env[ENV] = "1";
    const { mempool, narwhal, byRound } = setup();
    const txs = [1, 2, 3, 4].map((i) => makeTx(`together-${i}`));
    const back = () => txs.map((t) => mempool.has(t.tx_id));
    for (let i = 0; i < 65; i++) {
      narwhal._noteOwnCertSealed({ hash: shake256(`together-${i}`), round: 3, batch: { txs } });
      if (i === 64) narwhal._noteOwnCertSealed({ ...byRound[4][C], batch: { txs } });
      narwhal._checkSealedAwaiting();
      mempool.remove(txs.map((t) => t.tx_id));
    }
    narwhal.exitSyncMode(48);
    narwhal._checkSealedAwaiting();
    expect(back()).toEqual([true, true, true, true]);
    narwhal.stop();
  });

  test("a certificate of which it cannot be told goes back whole", () => {
    process.env[ENV] = "1";
    const { mempool, narwhal } = setup();
    const txs = [1, 2, 3, 4].map((i) => makeTx(`untold-${i}`));
    narwhal.exitSyncMode(48);
    narwhal._noteOwnCertSealed({ hash: shake256("untold"), round: 9, batch: { txs } });
    narwhal._checkSealedAwaiting();
    expect(txs.map((t) => mempool.has(t.tx_id))).toEqual([true, true, true, true]);
    narwhal.stop();
  });

  // A certificate that holds one of `bad` is never reached; any other commits at once.
  const roundsUntilOthersCommit = (size, bad, max) => {
    process.env[ENV] = "1";
    const { dag, mempool, narwhal, byRound } = setup();
    const txs = Array.from({ length: size }, (_, i) => makeTx(`spread-${i}`)), isBad = new Set(bad.map((i) => txs[i].tx_id));
    for (const t of txs) mempool.add(t);
    let k = 0;
    for (let left = size - bad.length; k < max && left > 0; k++) {
      const batch = mempool.drain(250), r = narwhal.currentRound();
      if (batch.some((t) => isBad.has(t.tx_id))) narwhal._noteOwnCertSealed({ hash: shake256(`spread-${k}`), round: r, batch: { txs: batch } });
      else { for (const t of batch) dag.addTx(t); left -= batch.length; }
      const at = (q, a) => (byRound[q] ? byRound[q][a].hash : shake256(`${a}${q}`));
      for (const a of [A, B]) {
        dag.saveCertificate({ hash: shake256(`${a}${r}`), round: r, author_node_id: a, parent_hashes: [at(r - 1, A), at(r - 1, B)], signature: "00", timestamp: 1767225600000, acknowledgments: [],
          batch: { round: r, author_node_id: a, txs: [], hash: shake256(`b${a}${r}`), signature: "00" } });
      }
      narwhal.exitSyncMode(r);
      narwhal._checkSealedAwaiting();
    }
    narwhal.stop();
    return k;
  };
  test.each([[16, [0]], [16, [1]], [16, [5]], [16, [6]], [16, [12]], [16, [15]], [32, [3, 20]], [60, [0, 30, 59]]])("%i records of which %j are why nobody gets it: the others are all committed", (size, bad) => {
    expect(roundsUntilOthersCommit(size, bad, 1500)).toBeLessThan(1500);
  }, 60000);

  test("they go back in the order they had", () => {
    process.env[ENV] = "1";
    const { mempool, narwhal, byRound } = setup();
    const txs = [1, 2, 3, 4].map((i) => makeTx(`order-${i}`)), ids = txs.map((t) => t.tx_id);
    narwhal._noteOwnCertSealed({ ...byRound[3][C], batch: { txs } });
    narwhal._checkSealedAwaiting();                 // nobody reaches it
    expect(mempool.drain(10).map((t) => t.tx_id)).toEqual(ids);
    narwhal.exitSyncMode(48);
    narwhal._noteOwnCertSealed({ hash: shake256("order"), round: 9, batch: { txs } });
    narwhal._checkSealedAwaiting();                 // 30 rounds without a commit
    expect(mempool.drain(10).map((t) => t.tx_id)).toEqual(ids);
    narwhal.stop();
  });

  test("so do those of two certificates looked at together, the older one's first", () => {
    process.env[ENV] = "1";
    const { mempool, narwhal, byRound } = setup();
    const txs = [1, 2, 3, 4].map((i) => makeTx(`two-${i}`)), ids = txs.map((t) => t.tx_id);
    narwhal._noteOwnCertSealed({ ...byRound[3][C], batch: { txs: txs.slice(0, 2) } });
    narwhal._noteOwnCertSealed({ hash: shake256("two"), round: 5, batch: { txs: txs.slice(2) } });
    narwhal._checkSealedAwaiting();                 // nobody reaches either
    expect(mempool.drain(10).map((t) => t.tx_id)).toEqual(ids);
    narwhal.exitSyncMode(48);
    narwhal._noteOwnCertSealed({ hash: shake256("two-a"), round: 9, batch: { txs: txs.slice(0, 2) } });
    narwhal._noteOwnCertSealed({ hash: shake256("two-b"), round: 10, batch: { txs: txs.slice(2) } });
    narwhal._checkSealedAwaiting();                 // 30 rounds without a commit
    expect(mempool.drain(10).map((t) => t.tx_id)).toEqual(ids);
    narwhal.stop();
  });

  test("half goes back, and the rest 30 rounds later: one that is why nobody gets it ends up alone", () => {
    process.env[ENV] = "1";
    const { mempool, narwhal } = setup();
    const txs = [1, 2, 3, 4].map((i) => makeTx(`shared-${i}`));
    const back = () => txs.map((t) => mempool.has(t.tx_id));
    const clear = () => mempool.remove(txs.map((t) => t.tx_id));
    for (let i = 0; i < 65; i++) {
      narwhal._noteOwnCertSealed({ hash: shake256(`shared-${i}`), round: 3, batch: { txs } });
      narwhal._checkSealedAwaiting();
      clear();
    }
    expect(narwhal.stats().sealedAwaitingCommit).toBe(1);
    narwhal.exitSyncMode(48);
    const r = narwhal.currentRound();
    narwhal._checkSealedAwaiting();
    expect(back()).toEqual([true, true, false, false]);
    expect(narwhal.stats().sealedAwaitingCommit).toBe(1);        // the others are still followed
    clear();
    narwhal._checkSealedAwaiting();
    expect(back()).toEqual([false, false, false, false]);
    narwhal.exitSyncMode(r + 29);                  // the round the first half is looked at again
    narwhal._checkSealedAwaiting();
    expect(back()).toEqual([false, false, false, false]);
    narwhal.exitSyncMode(r + 30);
    expect(narwhal.currentRound()).toBe(r + 31);
    narwhal._checkSealedAwaiting();
    expect(back()).toEqual([false, false, true, true]);
    expect(narwhal.stats().sealedAwaitingCommit).toBe(0);
    narwhal.stop();
  });
});

describe("a record waiting here that a peer's certificate holds (from the binding round)", () => {
  beforeEach(() => { process.env[ENV] = "1"; });
  const waits = ({ dag, mempool }, tx) => [mempool.has(tx.tx_id), !!dag.getMempoolTx(tx.tx_id)];

  test("waits here again when nobody reaches that certificate, and is on disk all along", async () => {
    const fx = setup();
    const tx = makeTx("peer");
    expect(fx.mempool.add(tx).added).toBe(true);
    await fx.fromD([tx]);
    expect(waits(fx, tx)).toEqual([false, true]);
    expect(createMempool(fx.dag).has(tx.tx_id)).toBe(true);   // as after a restart
    fx.narwhal._checkSealedAwaiting();
    expect(waits(fx, tx)).toEqual([true, true]);
    expect(fx.narwhal.stats().sealedAwaitingCommit).toBe(0);
    fx.narwhal.stop();
  });

  test("also when it was refused once before it was accepted", async () => {
    const fx = setup();
    const tx = makeTx("peer-again");
    fx.dag.saveTxRejection({ tx_id: tx.tx_id, reason: "revalidation_failed", dropper_node_id: C, tx_type: tx.tx_type, tx_data: tx });
    expect(fx.mempool.add(tx).added).toBe(true);
    await fx.fromD([tx]);
    fx.narwhal._checkSealedAwaiting();
    expect(waits(fx, tx)).toEqual([true, true]);
    fx.narwhal.stop();
  });

  test("those past their quick tries are on disk while their half waits, and leave it once committed", async () => {
    const fx = setup();
    const { dag, mempool, narwhal } = fx;
    const txs = [1, 2, 3, 4].map((i) => makeTx(`peer-half-${i}`)), ids = txs.map((t) => t.tx_id);
    const onDisk = () => ids.map((id) => !!dag.getMempoolTx(id));
    for (let i = 0; i < 65; i++) {
      narwhal._noteOwnCertSealed({ hash: shake256(`peer-half-${i}`), round: 3, batch: { txs } });
      narwhal._checkSealedAwaiting();
      mempool.remove(ids);
    }
    for (const r of [48, 90]) { narwhal.exitSyncMode(r); narwhal._checkSealedAwaiting(); mempool.remove(ids); }
    expect(narwhal.stats().sealedAwaitingCommit).toBe(0);
    for (const t of txs) mempool.add(t);
    await fx.fromD(txs);
    narwhal._checkSealedAwaiting();
    expect(ids.map((id) => mempool.has(id))).toEqual([true, true, false, false]);
    expect(onDisk()).toEqual([true, true, true, true]);
    for (const t of txs.slice(2)) dag.addTx(t);
    narwhal._checkSealedAwaiting();
    expect(onDisk()).toEqual([true, true, false, false]);
    narwhal.stop();
  });

  test("leaves the disk once it is committed, and only then", async () => {
    const fx = setup();
    const tx = makeTx("peer-done"), other = makeTx("peer-other");
    for (const t of [tx, other]) fx.mempool.add(t);
    process.env[GATE] = String(nowMs() + 24 * 60 * 60 * 1000);   // nothing is put back yet
    await fx.fromD([tx, other]);
    fx.dag.addTx(tx);
    fx.narwhal._checkSealedAwaiting();
    expect(waits(fx, tx)).toEqual([false, true]);
    fx.dag.addTx(other);
    fx.narwhal._checkSealedAwaiting();
    expect([waits(fx, tx), waits(fx, other)]).toEqual([[false, false], [false, false]]);
    expect(fx.narwhal.stats().sealedAwaitingCommit).toBe(0);
    fx.narwhal.stop();
  });

  test("only what waited here is followed", async () => {
    const fx = setup();
    const tx = { ...makeTx("copy"), signature: "aa" };
    fx.mempool.add(tx);
    await fx.fromD([{ ...tx, signature: "bb" }, makeTx("unknown")]);
    expect(waits(fx, tx)).toEqual([true, true]);
    expect(fx.narwhal.stats().sealedAwaitingCommit).toBe(0);
    fx.narwhal.stop();
  });

  test("one committed before a restart does not wait again", () => {
    const tx = makeTx("restart"), open = makeTx("restart-open");
    const fx = setup(8, { before: (mempool) => { mempool.add(tx); mempool.add(open); } });
    fx.narwhal.stop();
    fx.dag.addTx(tx);
    fx.narwhal.start();
    expect(waits(fx, tx)).toEqual([false, false]);
    expect(open && fx.dag.getMempoolTx(open.tx_id) ? true : fx.dag.getConsensusMeta("narwhal_own_batch").includes(open.tx_id)).toBe(true);
    fx.narwhal.stop();
  });
});
