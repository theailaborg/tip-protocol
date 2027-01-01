/**
 * @file tests/consensus/deterministic-commit-binding.test.js
 * @description A binding round R_b later than the activation round R*
 * (TIP_DETERMINISTIC_COMMIT_BINDING_ROUND), for a network that already ran the
 * rule from R* without parent-bound batches. Between R* and R_b: the batch
 * hash does not cover the parents, a seal waits for a parent quorum, an
 * anchor's index is its wave and votes count on the propose round's
 * committee. From R_b: as with one activation round. Unset: R_b = R*, the
 * released behaviour.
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
const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createBullshark } = require(path.join(SRC, "consensus", "bullshark"));
const det = require(path.join(SRC, "consensus", "deterministic-commit"));
const {
  createBatch, createBatchAck, createCertificate, verifyCertificate, parentsBoundAt,
} = require(path.join(SRC, "consensus", "certificate"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));

const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
const BIND = "TIP_DETERMINISTIC_COMMIT_BINDING_ROUND";
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-binding-"));   // real SQLite files
let files = 0;
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));
beforeAll(async () => { await initCrypto(); await loadTypes(); });
afterEach(() => { delete process.env[ENV]; delete process.env[BIND]; jest.useRealTimers(); });

describe("the binding round", () => {
  test("unset: the activation round (one activation, as released)", () => {
    process.env[ENV] = "21";
    expect(det.bindingRound()).toBe(21);
    expect(det.bindingWave()).toBe(10);
    expect(det.checkBindingConfig()).toBeNull();
    expect(det.bindingActiveAtRound(20)).toBe(false);
    expect(det.bindingActiveAtRound(21)).toBe(true);
  });

  test("unset: the release's activation round", () => {
    const { DETERMINISTIC_COMMIT_ACTIVATION_ROUND: R } = require(path.join(SHARED, "constants"));
    expect(det.bindingRound()).toBe(R);
    expect(det.bindingWave()).toBe((R - 1) / 2);
    expect(det.checkBindingConfig()).toBeNull();
  });

  test("a release with no activation: never, whatever the binding setting", () => {
    jest.isolateModules(() => {
      jest.doMock(path.join(SHARED, "constants"), () => ({ ...jest.requireActual(path.join(SHARED, "constants")), DETERMINISTIC_COMMIT_ACTIVATION_ROUND: Number.MAX_SAFE_INTEGER }));
      const off = require(path.join(SRC, "consensus", "deterministic-commit"));
      expect(off.bindingRound()).toBe(off.NEVER);
      expect(off.bindingWave()).toBe(Infinity);
      expect(off.bindingActiveAtRound(10 ** 12)).toBe(false);
      process.env[BIND] = "41";
      expect(off.bindingRound()).toBe(off.NEVER);
      expect(off.checkBindingConfig()).toMatch(/no deterministic-commit activation/);
    });
  });

  test("a later round is taken, an even one made odd as the activation is", () => {
    process.env[ENV] = "21";
    process.env[BIND] = "41";
    expect(det.bindingRound()).toBe(41);
    expect(det.bindingWave()).toBe(20);
    expect(det.bindingActiveAtRound(40)).toBe(false);
    expect(det.bindingActiveAtRound(41)).toBe(true);
    expect(det.checkBindingConfig()).toBeNull();
    process.env[BIND] = "40";
    expect(det.bindingRound()).toBe(41);
    process.env[BIND] = " 41 ";
    expect(det.bindingRound()).toBe(41);
  });

  test("a value below the activation or not a round stops the node at startup", () => {
    process.env[ENV] = "21";
    for (const bad of ["19", "abc", "4.5e3", "-41", "41x", "1e30"]) {
      process.env[BIND] = bad;
      expect(det.checkBindingConfig()).toEqual(expect.any(String));
      // Read as R* meanwhile (the startup check exits before anything runs).
      expect(det.bindingRound()).toBe(21);
    }
    process.env[BIND] = "";
    expect(det.checkBindingConfig()).toBeNull();
  });

  test("an activation round that is not a round number stops the node at startup", () => {
    for (const bad of ["12a", "1,000", "4.5e3", "-21", "abc", "9007199254740991", "99999999999999999999"]) {
      process.env[ENV] = bad;
      expect(det.checkActivationConfig()).toEqual(expect.any(String));
    }
    process.env[ENV] = "1,000";
    expect(det.activationRound()).toBe(det.NEVER);     // what the node would run without the check
    for (const ok of ["21", " 21 ", "0", ""]) {
      process.env[ENV] = ok;
      expect(det.checkActivationConfig()).toBeNull();
    }
    delete process.env[ENV];
    expect(det.checkActivationConfig()).toBeNull();
  });

  test("the activation round and its wave do not move", () => {
    process.env[ENV] = "21";
    process.env[BIND] = "1001";
    expect(det.activationRound()).toBe(21);
    expect(det.activationWave()).toBe(10);
    expect(det.activeAtRound(21)).toBe(true);
  });
});

describe("batches between R* and R_b", () => {
  const A = "tip://node/a", B = "tip://node/b", C = "tip://node/c";
  const KP = {};
  beforeAll(() => { for (const id of [A, B, C]) KP[id] = generateMLDSAKeypair(); });
  const getKey = (id) => (KP[id] ? KP[id].publicKey : null);
  const T = 1_800_000_000_000;
  const tx = (i) => {
    const body = { tx_type: "REGISTER_CONTENT", timestamp: T + i, prev: [], data: { ctid: `tip://content/bind-${i}`, content_hash: shake256(`bind-${i}`), seq: i } };
    body.tx_id = computeTxId(body);
    return body;
  };
  const unboundHash = (round, author, txs) => shake256(`batch:${round}:${author}:${txs.map(t => t.tx_id).sort().join(",")}`);
  const acks = (b) => [A, B, C].map((id, k) => createBatchAck(b.hash, id, T + k, KP[id].privateKey));

  test("before R_b a batch names no parents and its hash is the unbound one; certificates verify as before", () => {
    process.env[ENV] = "21";
    process.env[BIND] = "41";
    const txs = [tx(1)];
    expect(parentsBoundAt(39)).toBe(false);
    const b = createBatch(39, A, txs, KP[A].privateKey);
    expect(b.parent_hashes).toBeUndefined();
    expect(b.hash).toBe(unboundHash(39, A, txs));
    const parents = [shake256("p1"), shake256("p2")];
    const cert = createCertificate(39, A, b, acks(b), parents, KP[A].privateKey);
    expect(verifyCertificate(cert, getKey, 2).valid).toBe(true);
    // The same certificate under one activation round (R_b = R*) is refused: this is
    // what a stored certificate past R* would meet without the binding round.
    delete process.env[BIND];
    expect(verifyCertificate(cert, getKey, 2).valid).toBe(false);
  });

  test("from R_b a batch must carry its parents and is bound", () => {
    process.env[ENV] = "21";
    process.env[BIND] = "41";
    expect(() => createBatch(41, A, [tx(2)], KP[A].privateKey)).toThrow(/must carry its parents/);
    const parents = [shake256("p3"), shake256("p4")];
    const b = createBatch(41, A, [tx(2)], KP[A].privateKey, parents);
    expect(b.parent_hashes).toEqual([...parents].sort());
    expect(b.hash).not.toBe(unboundHash(41, A, b.txs));
    const cert = createCertificate(41, A, b, acks(b), parents, KP[A].privateKey);
    expect(verifyCertificate(cert, getKey, 2).valid).toBe(true);
    expect(() => createCertificate(41, A, b, acks(b), [shake256("other")], KP[A].privateKey)).toThrow(/parents or time differ/);
  });
});

// ── bullshark on hand-built DAGs ──────────────────────────────────────────────

const NODES = ["tip://node/a", "tip://node/b", "tip://node/c", "tip://node/d"];
const T = CONSENSUS.BFT_TIME_GENESIS_MS + 10_000_000;

function cert(round, author, parents, ts = T + round * 1000, txs = []) {
  const parentHashes = parents.map(p => p.hash);
  return {
    hash: shake256(`cert:${round}:${author}:${parentHashes.join(",")}:${ts}`),
    round, author_node_id: author, parent_hashes: parentHashes, timestamp: ts,
    batch: { hash: shake256(`batch:${round}:${author}`), txs }, acknowledgments: [], signature: "00",
  };
}

function fullDag(rounds, opts = {}) {
  const byRound = [[]];
  for (let r = 1; r <= rounds; r++) {
    const prev = byRound[r - 1];
    byRound.push(NODES.filter(a => !(opts.skip && opts.skip(r, a))).map(a => cert(r, a, prev, opts.ts ? opts.ts(r, a) : undefined)));
  }
  return byRound;
}

function feed(dag, b, byRound, from = 1, upto = byRound.length - 1) {
  for (let r = from; r <= upto; r++) {
    for (const c of byRound[r]) dag.saveCertificate(c);
    if (r % 2 === 0) b.onRoundComplete(byRound[r], r);
  }
}

const mk = (dag, getNodeIds = () => NODES) => createBullshark({ dag, getNodeIds, onOrderedTxs: (txs) => ({ committed: txs.length, dropped: 0 }) });

describe("anchor index", () => {
  test("wave before the binding wave, wave + 1 from it; unique and increasing", () => {
    jest.useFakeTimers();
    process.env[ENV] = "9";                          // W* = 4
    process.env[BIND] = "21";                        // W_b = 10
    const dag = initDAG({ dbPath: path.join(dir, `${++files}.db`) });
    const b = mk(dag);
    // Wave 0's anchor is missing: the old rule's counter stays below W*, as on
    // a network whose old rule skipped waves (index = wave would otherwise meet it at W*).
    feed(dag, b, fullDag(40, { skip: (r, a) => r === 1 && a === NODES[0] }));
    const applied = b.detAppliedAnchors();
    expect(applied[0].wave).toBe(4);
    for (const a of applied) expect(a.index).toBe(a.wave < 10 ? a.wave : a.wave + 1);
    const idx = applied.map(a => a.index);
    for (let i = 1; i < idx.length; i++) expect(idx[i]).toBeGreaterThan(idx[i - 1]);
    expect(b.stats().metrics.det_index_floor_lifts).toBe(0);
    expect(b.stats().deterministic.binding_wave).toBe(10);
  });

  test("unset: wave + 1 from the activation wave, as released", () => {
    jest.useFakeTimers();
    process.env[ENV] = "9";
    const dag = initDAG({ dbPath: path.join(dir, `${++files}.db`) });
    const b = mk(dag);
    feed(dag, b, fullDag(30));
    const applied = b.detAppliedAnchors();
    expect(applied.map(a => a.index)).toEqual(applied.map(a => a.wave + 1));
    expect(b.stats().deterministic.binding_wave).toBe(4);
  });

  test("a restart on a store whose rows use index = wave continues without a clash", () => {
    jest.useFakeTimers();
    process.env[ENV] = "9";
    process.env[BIND] = "31";                        // W_b = 15
    const byRound = fullDag(50, { skip: (r, a) => r === 1 && a === NODES[0] });
    const dag = initDAG({ dbPath: path.join(dir, `${++files}.db`) });
    let b = mk(dag);
    feed(dag, b, byRound, 1, 20);
    const before = b.detAppliedAnchors();
    expect(before[before.length - 1].index).toBe(before[before.length - 1].wave);
    b = mk(dag);                                     // restart
    feed(dag, b, byRound, 21, 50);
    const after = b.detAppliedAnchors();
    expect(after[0].wave).toBe(before[before.length - 1].wave + 1);
    for (const a of after) expect(a.index).toBe(a.wave < 15 ? a.wave : a.wave + 1);
    expect(b.stats().metrics.det_index_floor_lifts).toBe(0);
  });
});

describe("votes before the binding wave", () => {
  // Wave 2 (anchor by c at round 5); a rotation takes effect at vote round 6 and d,
  // who leaves, votes for the anchor at round 6 (as in deterministic-commit-rules).
  function run(bind) {
    jest.useFakeTimers();
    process.env[ENV] = "3";                          // W* = 1
    if (bind) process.env[BIND] = bind; else delete process.env[BIND];
    const C0 = ["tip://node/a", "tip://node/b", "tip://node/c", "tip://node/d"];
    const C1 = ["tip://node/a", "tip://node/b", "tip://node/c", "tip://node/e"];
    const committeeAt = (r) => (r >= 6 ? C1 : C0);
    const dag = initDAG({ dbPath: path.join(dir, `${++files}.db`) });
    const b = mk(dag, (r) => committeeAt(r == null ? 99 : r));
    const byRound = [[]];
    for (let r = 1; r <= 12; r++) {
      const prev = byRound[r - 1];
      byRound.push(committeeAt(r).map(a => {
        let parents = prev.filter(p => committeeAt(r - 1).includes(p.author_node_id));
        if (r === 6 && a !== "tip://node/a") parents = parents.filter(p => p.author_node_id !== "tip://node/c");
        return cert(r, a, parents);
      }));
      if (r === 6) byRound[6].push(cert(6, "tip://node/d", byRound[5]));
    }
    feed(dag, b, byRound);
    return b.detAppliedAnchors().find(a => a.wave === 2);
  }

  test("from the binding wave (unset: from W*): counted on the vote round's committee", () => {
    const w2 = run(null);
    expect(w2).toBeTruthy();
    expect(w2.direct).toBe(false);
  });

  test("before a later binding wave: counted on the propose round's committee, as the network did", () => {
    const w2 = run("101");
    expect(w2).toBeTruthy();
    expect(w2.direct).toBe(true);
  });
});

describe("restart on a store without det_last_anchor_ts", () => {
  test("the floor is the last applied anchor's time, so a lifted anchor is lifted alike", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5";                          // W* = 2
    process.env[BIND] = "41";
    // Wave 6's anchor (round 13, leader NODES[6 % 4] = c) carries a time older than wave 5's.
    const byRound = fullDag(24, { ts: (r, a) => (r === 13 && a === NODES[2] ? T + 1 : T + r * 1000) });
    const straight = (() => {
      const dag = initDAG({ dbPath: path.join(dir, `${++files}.db`) });
      const b = mk(dag);
      feed(dag, b, byRound);
      return b.detAppliedAnchors();
    })();
    const restarted = (() => {
      const dag = initDAG({ dbPath: path.join(dir, `${++files}.db`) });
      let b = mk(dag);
      feed(dag, b, byRound, 1, 12);                  // wave 5 applied (vote round 12)
      expect(b.detAppliedAnchors().pop().wave).toBe(5);
      dag.setConsensusMeta("det_last_anchor_ts", null);   // a store from before the key existed
      dag.setConsensusMeta("det_cursor", "");
      b = mk(dag);
      feed(dag, b, byRound, 13, 24);
      return b.detAppliedAnchors();
    })();
    const w5 = straight.find(a => a.wave === 5);
    const w6 = straight.find(a => a.wave === 6);
    expect(w6.time).toBe(w5.time + 1);              // lifted
    expect(restarted.find(a => a.wave === 6).time).toBe(w6.time);
    for (const a of restarted) expect(straight.find(s => s.wave === a.wave)).toEqual(a);
  });
});

describe("the cursor of the last applied anchor", () => {
  const KEYS = ["det_cursor", "det_last_applied_wave", "det_last_applied_anchor", "det_last_anchor_ts"];
  /** Rounds 1 to 12, a restart, then 13 to 24. `between` changes the store before the restart. */
  function run({ refuse = [], between = () => { }, more = 0 } = {}) {
    jest.useFakeTimers();
    process.env[ENV] = "5";
    process.env[BIND] = "41";
    const byRound = fullDag(24, { ts: (r, a) => (r === 13 && a === NODES[2] ? T + 1 : T + r * 1000) });
    const dag = initDAG({ dbPath: path.join(dir, `${++files}.db`) });
    let b = mk(dag);
    feed(dag, b, byRound, 1, 11);
    const write = dag.setConsensusMeta;
    dag.setConsensusMeta = (k, ...rest) => { if (refuse.includes(k)) throw new Error("refused"); return write(k, ...rest); };
    feed(dag, b, byRound, 12, 12);                   // wave 5's anchor
    dag.setConsensusMeta = write;
    if (more) { feed(dag, b, byRound, 13, 12 + more); b.onRoundComplete(byRound[12 + more], 12 + more); }
    between(dag);
    const before = b.detAppliedAnchors();
    b = mk(dag);
    feed(dag, b, byRound, 13 + more, 24);
    return { all: [...before, ...b.detAppliedAnchors()], after: b.detAppliedAnchors().map((a) => a.wave), lifts: b.stats().metrics.det_index_floor_lifts };
  }
  const right = () => run();

  test("every anchor is applied once over a restart", () => {
    const waves = right().all.map((a) => a.wave);
    expect(waves).toEqual([...new Set(waves)]);
    expect(waves).toContain(5);
  });

  test.each(KEYS.slice(1).map((k) => [k]))("%s refused: the restart still resumes after the right anchor, at its time", (key) => {
    expect(run({ refuse: [key] })).toEqual(right());
  });

  test("the one value refused: it is written again at the next round", () => {
    expect(run({ refuse: KEYS, more: 1 })).toEqual(right());
  });

  test("a store of a release with the separate keys only", () => {
    expect(run({ between: (dag) => dag.setConsensusMeta("det_cursor", "") })).toEqual(right());
  });

  test("such a release ran after this one: its later anchor is the last one", () => {
    const stale = JSON.stringify({ wave: 4, anchor: "x", ts: 1 });
    expect(run({ between: (dag) => dag.setConsensusMeta("det_cursor", stale) })).toEqual(right());
  });

  test("such a release went back to a snapshot below this one's last anchor: the state is there, and so it resumes there", () => {
    const got = run({ between: (dag) => {
      const at = dag.getCertificatesByRound(7)[0];
      for (const [k, v] of [["wave", 3], ["anchor", at.hash]]) dag.setConsensusMeta(`det_last_applied_${k}`, v);
      dag.setConsensusMeta("det_last_anchor_ts", at.timestamp);
    } });
    expect(got.after).toEqual([4, 5, 6, 7, 8, 9, 10, 11]);
  });

  test("such a release went back to exactly the anchor before this one's last", () => {
    const got = run({ between: (dag) => {
      for (const [k, v] of [["wave", 4], ["anchor", dag.getCertificatesByRound(9)[0].hash]]) dag.setConsensusMeta(`det_last_applied_${k}`, v);
    } });
    expect(got.after).toEqual([5, 6, 7, 8, 9, 10, 11]);
  });

  test("a snapshot from before the activation, installed after the rule applied anchors here: they are applied again", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5"; process.env[BIND] = "41";
    const byRound = fullDag(24);
    const dag = initDAG({ dbPath: path.join(dir, `${++files}.db`) });
    let b = mk(dag);
    feed(dag, b, byRound, 1, 12);
    expect(b.detAppliedAnchors().at(-1).wave).toBeGreaterThan(2);
    b.alignToSnapshot(4, 2, T + 3 * 1000);
    b = mk(dag);
    feed(dag, b, byRound, 13, 24);
    expect(b.detAppliedAnchors()[0].wave).toBe(2);
  });

  test.each([
    ["det_cursor", false], ["det_last_applied_wave", true], ["det_last_applied_anchor", true],
  ])("the same, the write of %s refused once: stored or not is told, and what is stored is right", (key, stored) => {
    jest.useFakeTimers();
    process.env[ENV] = "5"; process.env[BIND] = "41";
    const byRound = fullDag(24);
    const dag = initDAG({ dbPath: path.join(dir, `${++files}.db`) });
    let b = mk(dag);
    feed(dag, b, byRound, 1, 12);
    const write = dag.setConsensusMeta;
    let refused = false;
    dag.setConsensusMeta = (k, v) => { if (k === key && !refused) { refused = true; throw new Error("refused"); } return write(k, v); };
    expect(b.alignToSnapshot(4, 2, T + 3 * 1000)).toBe(stored);
    dag.setConsensusMeta = write;
    if (!stored) expect(b.alignToSnapshot(4, 2, T + 3 * 1000)).toBe(true);   // the install is tried again
    b = mk(dag);
    feed(dag, b, byRound, 13, 24);
    expect(b.detAppliedAnchors()[0].wave).toBe(2);
  });

  test.each([["det_prev_anchor", 4], ["det_cursor", 20], ["det_prev_anchor_round", 20], ["last_consensus_index", 20]])("a snapshot install whose write of %s is refused is told so (round %i)", (key, boundary) => {
    process.env[ENV] = "5"; process.env[BIND] = "41";
    const byRound = fullDag(24);
    const dag = initDAG({ dbPath: path.join(dir, `${++files}.db`) });
    for (let r = 1; r <= 24; r++) for (const c of byRound[r]) dag.saveCertificate(c);
    const b = mk(dag);
    const write = dag.setConsensusMeta;
    dag.setConsensusMeta = (k, v) => { if (k === key) throw new Error("refused"); return write(k, v); };
    expect(b.alignToSnapshot(boundary, 9, T + 19 * 1000)).toBe(false);
    dag.setConsensusMeta = write;
    expect(b.alignToSnapshot(boundary, 9, T + 19 * 1000)).toBe(true);
  });

  test("refused at a snapshot install: what follows is applied from the snapshot's anchor on", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5"; process.env[BIND] = "41";
    const byRound = fullDag(30);
    const dag = initDAG({ dbPath: path.join(dir, `${++files}.db`) });
    const b = mk(dag);
    feed(dag, b, byRound, 1, 10);
    for (let r = 11; r <= 30; r++) for (const c of byRound[r]) dag.saveCertificate(c);
    const write = dag.setConsensusMeta;
    dag.setConsensusMeta = () => { throw new Error("refused"); };
    b.alignToSnapshot(20, 9, T + 19 * 1000);
    b.resetBftTimeFloor();
    dag.setConsensusMeta = write;
    const n = b.detAppliedAnchors().length;
    b.driveCommit(30);
    expect(b.detAppliedAnchors().slice(n).map((a) => [a.wave, a.index])[0]).toEqual([10, 10]);
  });

  test("an anchor that fails after one whose cursor was refused: that cursor is still written", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5"; process.env[BIND] = "41";
    const byRound = fullDag(16);
    for (const c of byRound[12]) c.batch.txs = [{ tx_id: shake256(c.hash), tx_type: "TEST", timestamp: T, data: {} }];
    const dag = initDAG({ dbPath: path.join(dir, `${++files}.db`) });
    let fail = false;
    const b = createBullshark({ dag, getNodeIds: () => NODES, onOrderedTxs: (txs) => { if (fail) throw new Error("not applied"); return { committed: txs.length, dropped: 0 }; } });
    feed(dag, b, byRound, 1, 10);
    for (let r = 11; r <= 15; r++) for (const c of byRound[r]) dag.saveCertificate(c);
    const write = dag.setConsensusMeta;
    dag.setConsensusMeta = (k, ...rest) => { if (/^det_/.test(k)) { fail = true; throw new Error("refused"); } return write(k, ...rest); };
    b.driveCommit(14);                               // wave 5 applied, its cursor refused, wave 6 fails
    dag.setConsensusMeta = write;
    const last = b.detAppliedAnchors().at(-1).wave;
    expect(b.stats().metrics.det_apply_failures).toBe(1);
    b.onRoundComplete(byRound[15], 15);
    expect(JSON.parse(dag.getConsensusMeta("det_cursor")).wave).toBe(last);
  });
});
