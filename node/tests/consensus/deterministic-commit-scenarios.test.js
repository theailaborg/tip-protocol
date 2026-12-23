/**
 * @file tests/consensus/deterministic-commit-scenarios.test.js
 * @description The deterministic commit rule under faults, on six and seven
 * real nodes, every run crossing the activation and staying past it for many
 * waves: normal, a far node, a one-way link, a node cut off and back by
 * certificate replay, by catch-up pull and by snapshot install, a restart
 * mid-wave, a whole-cluster restart, a crashed node, a node that withholds
 * votes, a node that sends certificates short of parents, a node that
 * equivocates (two batches per round, certificates rewritten onto other
 * parents, withheld certificates), committee rotations committed before and
 * after the activation, and heavy load. The pass criteria are in
 * tests/helpers/det-scenarios.js.
 *
 * Default: seed 1. The seed sweep (scripts/det-commit-sweep.sh) runs
 * this file with DET_SEED_FROM / DET_SEED_TO / DET_SCENARIOS / DET_NODES and
 * DET_SWEEP_OUT (one JSON line per run).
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
const { initCrypto } = require(path.join(SHARED, "crypto"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { runScenario, SCENARIOS, ENV } = require(path.join(__dirname, "..", "helpers", "det-scenarios"));

// Every node logs every round: keep it out of jest's console buffer (a full
// run otherwise holds gigabytes of log lines).
beforeAll(() => { for (const m of ["log", "info", "warn", "error", "debug"]) jest.spyOn(console, m).mockImplementation(() => { }); });
afterAll(() => { jest.restoreAllMocks(); });
let saved;
beforeAll(async () => { await initCrypto(); await loadTypes(); saved = process.env[ENV]; });
afterAll(() => { if (saved === undefined) delete process.env[ENV]; else process.env[ENV] = saved; });
beforeEach(() => jest.useFakeTimers({ doNotFake: ["setImmediate", "queueMicrotask", "nextTick"] }));
afterEach(() => { jest.useRealTimers(); delete process.env[ENV]; });

const from = Number(process.env.DET_SEED_FROM || 1);
const to = Number(process.env.DET_SEED_TO || 1);
const names = process.env.DET_SCENARIOS ? process.env.DET_SCENARIOS.split(",") : SCENARIOS;
const sizes = process.env.DET_NODES ? process.env.DET_NODES.split(",").map(Number) : [6, 7];
const out = process.env.DET_SWEEP_OUT || null;

const cases = [];
for (const name of names) for (const n of sizes) for (let s = from; s <= to; s++) {
  // Three nodes leave a two-member committee: both seal every round, so no leader can be left out.
  if (name === "rotation_stall" && n < 4) continue;
  cases.push([name, n, s]);
}
// A far node in a 3-node committee: these seeds lost its records when its
// unreachable certificates waited for the 30-round requeue (not in a sweep
// that names its scenarios or node counts).
if (!process.env.DET_SCENARIOS && !process.env.DET_NODES) {
  for (const s of [1, 15, 17, 44]) cases.push(["far", 3, s]);
}

describe("deterministic commit under faults", () => {
  test.each(cases)("%s, %i nodes, seed %i", async (name, nodeCount, seed) => {
    const t0 = process.hrtime.bigint();
    const r = await runScenario(name, { seed, nodeCount });
    if (out) {
      fs.appendFileSync(out, JSON.stringify({ ...r, ms: Number(process.hrtime.bigint() - t0) / 1e6 }) + "\n");
    }
    expect({ name, nodeCount, seed, failures: r.failures }).toEqual({ name, nodeCount, seed, failures: [] });
  }, 600000);
});
