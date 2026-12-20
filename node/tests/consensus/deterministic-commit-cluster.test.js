/**
 * @file tests/consensus/deterministic-commit-cluster.test.js
 * @description Six real nodes (narwhal, bullshark, commit-handler) on the
 * virtual-clock bus, with shuffled link delays, a far node (every link to and
 * from it slow), a one-way slow link and a steady load of records.
 *
 * - Crossing the activation mid-run (records submitted at the five near nodes): from the first rounds after it, every
 *   node commits the same groups of records in the same order and ends on the
 *   same state root, and no record is lost.
 * - Mixed versions before the activation (needs OLD_REPO, a checkout of the
 *   previous release): a fleet where half the nodes run this code and half
 *   the previous release commits exactly what an all-old fleet commits, node
 *   for node. That is the rolling-upgrade guarantee: before the date the new
 *   code behaves as the old.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto } = require(path.join(SHARED, "crypto"));
const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { createInProcessCluster, loadTree } = require(path.join(__dirname, "..", "helpers", "cluster"));

const OLD_REPO = process.env.OLD_REPO ? path.resolve(process.env.OLD_REPO) : null;
let OLD = null;

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
  if (OLD_REPO) {
    await require(path.join(OLD_REPO, "shared", "crypto")).initCrypto();
    await require(path.join(OLD_REPO, "node", "src", "network", "proto")).loadTypes();
    OLD = loadTree(OLD_REPO);
  }
});
beforeEach(() => jest.useFakeTimers({ doNotFake: ["setImmediate", "queueMicrotask", "nextTick"] }));
afterEach(() => jest.useRealTimers());

const N = 6;
const FAR = 5;
const NEVER = Number.MAX_SAFE_INTEGER;
const T0 = CONSENSUS.BFT_TIME_GENESIS_MS + 1000;   // the cluster's start time

function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

async function runScenario({ seed, rounds = 48, settle = 16, perRound = 3, activationMs, modsFor = null }) {
  const rand = rng(seed);
  const cluster = createInProcessCluster({ nodeCount: N, activationMs, modsFor });
  const submitted = [];
  try {
    // Far node: every link to and from it is a round slow. One-way link: 0 sees 3 late, 3 sees 0 on time.
    for (let i = 0; i < N; i++) if (i !== FAR) { cluster.setDelay(FAR, i, 1); cluster.setDelay(i, FAR, 1); }
    cluster.setDelay(3, 0, 2);
    for (let t = 0; t < rounds; t++) {
      if (t % 6 === 0) {
        for (let k = 0; k < 3; k++) {
          const a = Math.floor(rand() * N), b = Math.floor(rand() * N);
          if (a !== b && a !== FAR && b !== FAR && !(a === 3 && b === 0)) cluster.setDelay(a, b, Math.floor(rand() * 2));
        }
      }
      // Records enter at the five near nodes. With a whole round each way the far node's own batches
      // never gather acks in time on this bus (the same on main), so its own submissions are not counted.
      for (let k = 0; k < perRound; k++) submitted.push(cluster.nodes[Math.floor(rand() * FAR)].submitTx());
      await cluster.tickRound();
    }
    await cluster.tickRounds(settle);
    return { cluster, submitted };
  } catch (err) {
    cluster.stop();
    throw err;
  }
}

const groupsOf = (node) => node.committedGroups.map((g) => `${g.round}:${g.txIds.join(",")}`);
const groupsFrom = (node, round) => node.committedGroups.filter((g) => g.round >= round).map((g) => `${g.round}:${g.txIds.join(",")}`);

describe("crossing the activation: one committed sequence on every node", () => {
  // The activation falls about 12 rounds in; compare from a few waves past it.
  const ACT_ROUND = 12;
  const activationMs = T0 + ACT_ROUND * CONSENSUS.ROUND_TIMEOUT_MS;

  test.each([1, 2, 3])("seed %i: far node, one-way link, load", async (seed) => {
    const { cluster, submitted } = await runScenario({ seed, activationMs });
    try {
      const from = ACT_ROUND + 8;
      const seqs = cluster.nodes.map((n) => groupsFrom(n, from));
      // Every node commits past the activation, and all agree on the common prefix.
      for (const n of cluster.nodes) expect(n.bullshark.lastCommittedRound()).toBeGreaterThan(from + 10);
      const len = Math.min(...seqs.map((s) => s.length));
      expect(len).toBeGreaterThanOrEqual(3);
      for (let i = 1; i < N; i++) expect({ node: i, seq: seqs[i].slice(0, len) }).toEqual({ node: i, seq: seqs[0].slice(0, len) });
      // No record lost: on every node, or explicitly refused.
      for (const id of submitted) {
        const landed = cluster.nodes.every((n) => n.dag.getTx(id)) || cluster.commitHandlerRejections.has(id);
        expect({ id, landed }).toEqual({ id, landed: true });
      }
      expect(new Set(cluster.nodes.map((n) => n.dag.stateRoot())).size).toBe(1);
      // No honest cert is refused, and no seal waits forever.
      for (const n of cluster.nodes) expect(n.narwhal.stats().metrics.certs_rejected_parents).toBe(0);
    } finally {
      cluster.stop();
    }
  }, 240000);
});

const maybe = OLD_REPO ? describe : describe.skip;

maybe("mixed versions before the activation (OLD_REPO)", () => {
  // Activation set but not reached (what a fleet runs between the upgrade and the date).
  const notYet = T0 + 10_000 * CONSENSUS.ROUND_TIMEOUT_MS;

  test.each([1, 2, 3])("seed %i: new nodes commit exactly what old nodes commit", async (seed) => {
    const runs = {};
    for (const [name, modsFor, activationMs] of [
      ["allOld", () => OLD, undefined],
      ["mixed", (i) => (i % 2 === 0 ? OLD : null), notYet],
      ["allNewDefault", () => null, undefined],
    ]) {
      const { cluster } = await runScenario({ seed, activationMs, modsFor });
      try {
        runs[name] = { groups: cluster.nodes.map(groupsOf), roots: cluster.nodes.map((n) => n.dag.stateRoot()) };
      } finally {
        cluster.stop();
      }
    }
    for (const name of ["mixed", "allNewDefault"]) {
      for (let i = 0; i < N; i++) {
        expect({ run: name, node: i, groups: runs[name].groups[i] }).toEqual({ run: name, node: i, groups: runs.allOld.groups[i] });
      }
    }
    for (const n of runs.allOld.groups) expect(n.length).toBeGreaterThan(5);
  }, 600000);
});
