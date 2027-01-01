/**
 * @file tests/consensus/deterministic-commit.test.js
 * @description Phase 1: from the activation round every node commits the same
 * anchors in the same order, numbers them alike, and applies the same state,
 * whatever order messages arrive in. Runs the real narwhal, bullshark and
 * commit-handler on the in-process cluster with a virtual clock.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
// Fast stand-in signatures (tests/helpers/fast-crypto.js): the consensus logic is what is under test.
jest.mock("../../../shared/crypto", () => require("../helpers/fast-crypto")(jest.requireActual("../../../shared/crypto")));
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");
const { initCrypto } = require(path.join(SHARED, "crypto"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { createInProcessCluster } = require(path.join(__dirname, "..", "helpers", "cluster"));
const { historyDigest } = require(path.join(SRC, "consensus", "history-digest"));
const det = require(path.join(SRC, "consensus", "deterministic-commit"));
const { thresholds } = require(path.join(SHARED, "quorum"));
const { DETERMINISTIC_COMMIT_ACTIVATION_ROUND } = require(path.join(SHARED, "constants"));

const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
// Every node logs every round: keep it out of jest's console buffer (a full
// run otherwise holds gigabytes of log lines).
beforeAll(() => { for (const m of ["log", "info", "warn", "error", "debug"]) jest.spyOn(console, m).mockImplementation(() => { }); });
afterAll(() => { jest.restoreAllMocks(); });
let saved;
beforeAll(async () => { await initCrypto(); await loadTypes(); saved = process.env[ENV]; });
afterAll(() => { if (saved === undefined) delete process.env[ENV]; else process.env[ENV] = saved; });
beforeEach(() => jest.useFakeTimers({ doNotFake: ["setImmediate", "queueMicrotask", "nextTick"] }));
afterEach(() => { jest.useRealTimers(); delete process.env[ENV]; });

function rng(seed) {
  let a = seed >>> 0;
  return () => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}

describe("activation helper", () => {
  test("the release round by default, odd round, wave", () => {
    delete process.env[ENV];
    const R = DETERMINISTIC_COMMIT_ACTIVATION_ROUND;
    expect(R % 2).toBe(1);
    expect(det.activationRound()).toBe(R);
    expect(det.activationWave()).toBe((R - 1) / 2);
    expect(det.activeAtRound(R - 1)).toBe(false);
    expect(det.activeAtRound(R)).toBe(true);
    process.env[ENV] = "  ";                        // blank is unset, not off
    expect([det.activationRound(), det.checkActivationConfig()]).toEqual([R, null]);
    process.env[ENV] = "20";
    expect(det.activationRound()).toBe(21);
    expect(det.activationWave()).toBe(10);
    expect(det.activeAtRound(20)).toBe(false);
    expect(det.activeAtRound(21)).toBe(true);
    process.env[ENV] = "junk";
    expect(det.activationRound()).toBe(det.NEVER);
  });

  test("a release that leaves the rule off: never active, at any round", () => {
    delete process.env[ENV];
    jest.isolateModules(() => {
      jest.doMock(path.join(SHARED, "constants"), () => ({ ...jest.requireActual(path.join(SHARED, "constants")), DETERMINISTIC_COMMIT_ACTIVATION_ROUND: Number.MAX_SAFE_INTEGER }));
      const off = require(path.join(SRC, "consensus", "deterministic-commit"));
      expect(off.activationRound()).toBe(off.NEVER);
      expect(off.activationWave()).toBe(Infinity);
      expect(off.activeAtRound(10 ** 12)).toBe(false);
    });
  });

  test("quorum numbers", () => {
    expect(thresholds(6)).toEqual({ n: 6, f: 1, Q: 4, V: 3 });
    for (let n = 1; n <= 1000; n++) expect(thresholds(n).Q).toBe(Math.ceil((2 * n) / 3));
  });
});

/** Commit rows from round R on: everything, including the anchor counter. */
function rowsFrom(node, R) {
  return node.dag.getCommitsInRoundRange(R, Number.MAX_SAFE_INTEGER, 100000)
    .map(c => `${c.round}|${c.consensus_index}|${c.anchor_cert_hash}|${c.state_merkle_root}|${c.txs_merkle_root}`);
}

async function runScenario(seed, { rounds = 70, activation = 15 } = {}) {
  process.env[ENV] = String(activation);
  const rand = rng(seed);
  // Today's clock: the sealed-record requeue in force on the network is in force here.
  const cluster = createInProcessCluster({ nodeCount: 6, startMs: Date.UTC(2026, 11, 20, 12, 0, 0) });
  const submitted = [];
  try {
    for (let t = 0; t < rounds; t++) {
      // Reshuffle a few link delays now and then: messages arrive in
      // different orders on different nodes.
      if (t % 7 === 0) {
        for (let k = 0; k < 4; k++) {
          const a = Math.floor(rand() * 6), b = Math.floor(rand() * 6);
          if (a !== b) cluster.setDelay(a, b, Math.floor(rand() * 3));
        }
      }
      if (rand() < 0.5) submitted.push(cluster.nodes[Math.floor(rand() * 6)].submitTx());
      await cluster.tickRound();
    }
    // Heal and let everything settle: long enough for the sealed-record
    // requeue (30 rounds) and its commit. From the activation a batch names
    // its parents when it is made, so a certificate that lands two rounds
    // late (delays here go up to two rounds) can be left out of every later
    // parent set; its records then commit through the requeue.
    for (let a = 0; a < 6; a++) for (let b = 0; b < 6; b++) if (a !== b) cluster.setDelay(a, b, 0);
    await cluster.tickRounds(45);
    return { cluster, submitted };
  } catch (e) {
    cluster.stop();
    throw e;
  }
}

describe("deterministic commit across the activation", () => {
  test.each([1, 2, 3, 4, 5])("seed %i: identical anchors, counters and state on all six nodes", async (seed) => {
    const R = 15;
    const { cluster, submitted } = await runScenario(seed, { activation: R });
    try {
      const stats = cluster.nodes.map(n => n.bullshark.stats().deterministic);
      for (const s of stats) {
        expect(s.activation_wave).toBe(7);
        expect(s.last_applied_wave).toBeGreaterThan(s.activation_wave + 5);
        expect(s.decider.shadow_errors).toBe(0);
      }
      // Compare over the waves every node has applied: same anchors, same
      // numbers, same anchor times, in the same order.
      const lastWave = Math.min(...stats.map(s => s.last_applied_wave));
      const applied = (n) => n.bullshark.detAppliedAnchors().filter(a => a.wave <= lastWave)
        .map(a => `${a.wave}|${a.anchor}|${a.index}|${a.time}`);
      const ref = applied(cluster.nodes[0]);
      expect(ref.length).toBeGreaterThan(5);
      for (const n of cluster.nodes.slice(1)) expect(applied(n)).toEqual(ref);
      for (const line of ref) {
        const [wave, , index] = line.split("|");
        expect(Number(index)).toBe(Number(wave) + 1);       // anchors numbered by wave (from 1)
      }
      // Commit rows (written when an anchor applies accepted records) agree too.
      const upto = 2 * lastWave + 2;
      const rows = cluster.nodes.map(n => rowsFrom(n, R).filter(l => Number(l.split("|")[0]) <= upto));
      for (const r of rows.slice(1)) expect(r).toEqual(rows[0]);
      const digests = new Set(cluster.nodes.map(n => historyDigest(n.dag, R, upto).digest));
      expect(digests.size).toBe(1);
      // Same state on every node.
      expect(new Set(cluster.nodes.map(n => n.dag.stateRoot())).size).toBe(1);
      // Every submitted transaction committed everywhere (or was rejected).
      for (const id of submitted) {
        const ok = cluster.nodes.every(n => n.dag.getTx(id)) || cluster.commitHandlerRejections.has(id);
        expect({ id, ok }).toEqual({ id, ok: true });
      }
    } finally {
      cluster.stop();
    }
  }, 120000);

  test("a node cut off after the activation catches up to exactly the same anchors", async () => {
    process.env[ENV] = "11";
    const cluster = createInProcessCluster({ nodeCount: 6 });
    try {
      await cluster.tickRounds(12);
      cluster.partition(5);
      for (let t = 0; t < 20; t++) { cluster.nodes[t % 5].submitTx(); await cluster.tickRound(); }
      cluster.heal(5);
      await cluster.feedCertTail(5);
      await cluster.tickRounds(25);
      const stats = cluster.nodes.map(n => n.bullshark.stats().deterministic);
      const lastWave = Math.min(...stats.map(s => s.last_applied_wave));
      expect(lastWave).toBeGreaterThan(15);
      const applied = (n) => n.bullshark.detAppliedAnchors().filter(a => a.wave <= lastWave).map(a => `${a.wave}|${a.anchor}|${a.index}|${a.time}`);
      const ref = applied(cluster.nodes[0]);
      for (const n of cluster.nodes.slice(1)) expect(applied(n)).toEqual(ref);
      expect(new Set(cluster.nodes.map(n => n.dag.stateRoot())).size).toBe(1);
    } finally {
      cluster.stop();
    }
  }, 120000);

  test("a restart resumes from the last applied anchor and leaves later certificates unordered (#385)", async () => {
    process.env[ENV] = "11";
    const { createBullshark } = require(path.join(SRC, "consensus", "bullshark"));
    const participants = require(path.join(SRC, "consensus", "participants"));
    const cluster = createInProcessCluster({ nodeCount: 4 });
    try {
      await cluster.tickRounds(40);
      const node = cluster.nodes[0];
      const st = node.bullshark.stats().deterministic;
      const anchorHash = node.dag.getConsensusMeta("det_last_applied_anchor");
      expect(Number(node.dag.getConsensusMeta("det_last_applied_wave"))).toBe(st.last_applied_wave);
      // The history of the last applied anchor, computed independently.
      const hist = new Set();
      const stack = [node.dag.getCertificate(anchorHash)];
      while (stack.length) {
        const c = stack.pop();
        if (!c || hist.has(c.hash)) continue;
        hist.add(c.hash);
        for (const h of c.parent_hashes || []) stack.push(node.dag.getCertificate(h));
      }
      const total = node.dag.getAllCertificateHashes().length;
      expect(total).toBeGreaterThan(hist.size);   // there are certificates past the anchor
      const restarted = createBullshark({
        dag: node.dag,
        getNodeIds: (r) => participants.getActiveCommittee(node.dag, r),
        onOrderedTxs: () => ({ committed: 0, dropped: 0 }),
      });
      const rs = restarted.stats();
      expect(rs.lastCommittedRound).toBe(2 * st.last_applied_wave + 2);
      expect(rs.orderedCertificates).toBe(hist.size);
    } finally {
      cluster.stop();
    }
  }, 120000);

  test("before the activation nothing changes (the release round is far ahead)", async () => {
    delete process.env[ENV];
    const cluster = createInProcessCluster({ nodeCount: 4 });
    try {
      const id = cluster.nodes[0].submitTx();
      await cluster.tickRounds(30);
      expect(cluster.nodes.every(n => n.dag.getTx(id)) || cluster.commitHandlerRejections.has(id)).toBe(true);
      const st = cluster.nodes[0].bullshark.stats().deterministic;
      expect(st.activation_wave).toBe((DETERMINISTIC_COMMIT_ACTIVATION_ROUND - 1) / 2);
      expect([st.decider, st.last_applied_wave, st.queued]).toEqual([null, -1, 0]);
    } finally {
      cluster.stop();
    }
  }, 60000);
});
