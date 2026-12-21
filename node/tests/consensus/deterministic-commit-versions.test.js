/**
 * @file tests/consensus/deterministic-commit-versions.test.js
 * @description This tree against other checkouts, on the in-process cluster
 * with fast stand-in signatures (tests/helpers/fast-crypto.js).
 *
 * Mixed versions (OLD_REPO = a checkout of the release before this one):
 * before the activation round a fleet that is all old, half old and half new
 * (activation set but not reached) and all new (activation unset) commits
 * exactly the same groups of records, node for node, with the same state
 * root. A sensitivity run, where the new nodes switch rules early, must not
 * match, so the comparison does catch a behaviour change.
 *
 * Liveness (LIVENESS_TREES = "name=/path[@R],...", LIVENESS_OUT = a file):
 * under the same far-node, crash and normal runs, anchors committed per 100
 * waves, rounds per 100 ticks and honest certificates no later certificate
 * names, by each tree and by this one, one JSON line per run.
 *
 * Both are skipped without their variables. Seeds: VERSIONS_SEED_FROM / _TO
 * (default 1 to 3); node counts: VERSIONS_NODES (default "6,7").
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

jest.mock("../../../shared/crypto", () => require("../helpers/fast-crypto")(jest.requireActual("../../../shared/crypto")));

const fs = require("fs");
const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");
const FAST = path.join(__dirname, "..", "helpers", "fast-crypto");
const { initCrypto } = require(path.join(SHARED, "crypto"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { loadTree } = require(path.join(__dirname, "..", "helpers", "cluster"));
const { runScenario, ENV } = require(path.join(__dirname, "..", "helpers", "det-scenarios"));

const OLD_REPO = process.env.OLD_REPO ? path.resolve(process.env.OLD_REPO) : null;
// "name=/path" (activation unset) or "name=/path@21" (that tree's round activation set to 21).
const TREES = (process.env.LIVENESS_TREES || "").split(",").filter(Boolean).map((x) => {
  const [name, rest] = x.split("=");
  const [root, at] = rest.split("@");
  return { name, root: path.resolve(root), activation: at ? Number(at) : null };
});
const LIVENESS_OUT = process.env.LIVENESS_OUT || null;
const from = Number(process.env.VERSIONS_SEED_FROM || 1);
const to = Number(process.env.VERSIONS_SEED_TO || 3);
const seeds = [];
for (let s = from; s <= to; s++) seeds.push(s);
const sizes = (process.env.VERSIONS_NODES || "6,7").split(",").map(Number);

/** Another checkout's module set, on the same fast signatures. */
async function loadFastTree(root) {
  const cryptoPath = path.join(root, "shared", "crypto");
  jest.doMock(cryptoPath, () => require(FAST)(jest.requireActual(cryptoPath)));
  await require(cryptoPath).initCrypto();
  await require(path.join(root, "node", "src", "network", "proto")).loadTypes();
  return loadTree(root);
}

// Every node logs every round: keep it out of jest's console buffer (a full
// run otherwise holds gigabytes of log lines).
beforeAll(() => { for (const m of ["log", "info", "warn", "error", "debug"]) jest.spyOn(console, m).mockImplementation(() => { }); });
afterAll(() => { jest.restoreAllMocks(); });
let saved;
const trees = {};
beforeAll(async () => {
  await initCrypto();
  await loadTypes();
  saved = process.env[ENV];
  if (OLD_REPO) trees.old = await loadFastTree(OLD_REPO);
  for (const t of TREES) trees[t.name] = await loadFastTree(t.root);
});
afterAll(() => { if (saved === undefined) delete process.env[ENV]; else process.env[ENV] = saved; });
beforeEach(() => jest.useFakeTimers({ doNotFake: ["setImmediate", "queueMicrotask", "nextTick"] }));
afterEach(() => { jest.useRealTimers(); delete process.env[ENV]; });

const groupsOf = (node) => node.committedGroups.map((g) => `${g.round}:${g.txIds.join(",")}`);

async function fleet(name, seed, nodeCount, modsFor, envActivation) {
  const r = await runScenario(name, {
    seed, nodeCount, past: 80, checks: false, modsFor, envActivation,
    // Old trees have no parent-quorum rule; the back-fill pulls as their sync does.
    admitCert: null,
  });
  try {
    return { groups: r.cluster.nodes.map(groupsOf), roots: r.cluster.nodes.map((n) => n.dag.stateRoot()) };
  } finally {
    r.cluster.stop();
  }
}

const maybeMixed = OLD_REPO ? describe : describe.skip;
maybeMixed("mixed versions before the activation (OLD_REPO)", () => {
  const NOT_YET = 100001;   // set, never reached in these runs
  const cases = [];
  for (const name of ["far", "oneway", "normal"]) for (const n of sizes) for (const s of seeds) cases.push([name, n, s]);

  test.each(cases)("%s, %i nodes, seed %i: all old, half old half new, all new commit the same groups node for node", async (name, n, seed) => {
    const allOld = await fleet(name, seed, n, () => trees.old, null);
    const mixed = await fleet(name, seed, n, (i) => (i % 2 === 0 ? trees.old : null), NOT_YET);
    const allNew = await fleet(name, seed, n, () => null, null);
    for (const [label, run] of [["mixed", mixed], ["allNew", allNew]]) {
      for (let i = 0; i < n; i++) {
        expect({ label, node: i, groups: run.groups[i] }).toEqual({ label, node: i, groups: allOld.groups[i] });
      }
      expect(run.roots).toEqual(allOld.roots);
    }
    for (const g of allOld.groups) expect(g.length).toBeGreaterThan(10);
  }, 600000);

  test("sensitivity: new nodes that switch rules early do not match the old fleet", async () => {
    let differs = 0;
    for (const seed of seeds) {
      const allOld = await fleet("far", seed, 6, () => trees.old, null);
      const early = await fleet("far", seed, 6, (i) => (i % 2 === 0 ? trees.old : null), 11);
      if (JSON.stringify(early.groups) !== JSON.stringify(allOld.groups)) differs++;
    }
    expect(differs).toBe(seeds.length);
  }, 600000);
});

const maybeLive = TREES.length > 0 ? describe : describe.skip;
maybeLive("liveness: anchors committed per 100 waves (LIVENESS_TREES)", () => {
  const cases = [];
  for (const name of ["far", "crash", "normal"]) for (const n of sizes) for (const s of seeds) cases.push([name, n, s]);

  test.each(cases)("%s, %i nodes, seed %i", async (name, n, seed) => {
    const R = 21;
    const runs = [{ tree: "this", modsFor: null, envActivation: R }]
      .concat(TREES.map((t) => ({ tree: t.name, modsFor: () => trees[t.name], envActivation: t.activation })));
    for (const run of runs) {
      const r = await runScenario(name, {
        seed, nodeCount: n, past: 200, checks: false, modsFor: run.modsFor, envActivation: run.envActivation,
        // A tree with a time-based activation: on from the start.
        activationMs: Date.UTC(2026, 11, 20, 12, 0, 0),
        admitCert: run.tree === "this" || run.envActivation ? undefined : null,
      });
      try {
        const p = r.progress;
        const startIdx = p.findIndex((x) => x.round >= R + 10);
        const endIdx = p.length - 31;          // the main loop, before the settle
        const a = p[startIdx], b = p[endIdx];
        const waves = (b.refCommitted - a.refCommitted) / 2;
        const anchors = b.refAnchors - a.refAnchors;
        const rounds = b.round - a.round;
        // Time: one progress sample per tick of the simulated network.
        const ticks = endIdx - startIdx;
        // Certificates of live honest nodes in the window that no stored certificate names.
        const dag0 = r.cluster.nodes[r.honest[0]].dag;
        const inWin = [...dag0.iterateCertsByRoundRange(a.round, b.round)];
        const named = new Set();
        for (const c of dag0.iterateCertsByRoundRange(a.round, b.round + 3)) for (const h of c.parent_hashes || []) named.add(h);
        const honestIds = new Set(r.honest.map((i) => r.cluster.all[i].nodeId));
        const own = inWin.filter((c) => honestIds.has(c.author_node_id));
        const line = {
          scenario: name, nodes: n, seed, tree: run.tree,
          rounds, waves_committed_span: waves, anchors,
          // Over the rounds the network made: anchors per 100 waves of DAG.
          anchors_per_100_waves: rounds > 0 ? Math.round((anchors / (rounds / 2)) * 1000) / 10 : null,
          ticks, rounds_per_100_ticks: ticks > 0 ? Math.round((rounds / ticks) * 1000) / 10 : null,
          honest_certs: own.length, honest_certs_unnamed: own.filter((c) => !named.has(c.hash)).length,
        };
        if (LIVENESS_OUT) fs.appendFileSync(LIVENESS_OUT, JSON.stringify(line) + "\n");
        expect(rounds).toBeGreaterThan(100);
      } finally {
        r.cluster.stop();
      }
    }
  }, 900000);
});

test("versions file loads", () => { expect(typeof runScenario).toBe("function"); });
