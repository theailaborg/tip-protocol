/**
 * @file tests/consensus/deterministic-commit-switch.test.js
 * @description Moving a network that runs the deterministic commit rule
 * without parent-bound batches (OLD_REPO, a checkout of that release; R* long
 * past) to this release, with the binding round R_b set past the switch.
 * Variants and pass criteria: tests/helpers/det-switch.js.
 *
 * Without OLD_REPO one run uses this tree for both sides (a later binding
 * round on this release alone, with every process restarted across it).
 * SWITCH_VARIANTS, SWITCH_NODES (default 3,7), SWITCH_SEED_FROM / _TO
 * (default 1) and SWITCH_OUT (one JSON line per run) drive the sweep
 * (scripts/det-switch-sweep.sh). SWITCH_NO_BINDING=1 leaves the binding round
 * unset (a sensitivity run: the switch must then fail).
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
const { runSwitch, VARIANTS, ENV, BIND } = require(path.join(__dirname, "..", "helpers", "det-switch"));

const OLD_REPO = process.env.OLD_REPO ? path.resolve(process.env.OLD_REPO) : null;
const from = Number(process.env.SWITCH_SEED_FROM || 1);
const to = Number(process.env.SWITCH_SEED_TO || 1);
const names = process.env.SWITCH_VARIANTS ? process.env.SWITCH_VARIANTS.split(",") : VARIANTS;
const sizes = process.env.SWITCH_NODES ? process.env.SWITCH_NODES.split(",").map(Number) : [3, 7];
const out = process.env.SWITCH_OUT || null;

async function loadFastTree(root) {
  const cryptoPath = path.join(root, "shared", "crypto");
  jest.doMock(cryptoPath, () => require(FAST)(jest.requireActual(cryptoPath)));
  await require(cryptoPath).initCrypto();
  await require(path.join(root, "node", "src", "network", "proto")).loadTypes();
  return loadTree(root);
}

beforeAll(() => { for (const m of (process.env.SWITCH_DEBUG ? ["info", "warn", "error", "debug"] : ["log", "info", "warn", "error", "debug"])) jest.spyOn(console, m).mockImplementation(() => { }); });
afterAll(() => { jest.restoreAllMocks(); });
const saved = {};
let oldMods = null;
beforeAll(async () => {
  await initCrypto();
  await loadTypes();
  saved[ENV] = process.env[ENV];
  saved[BIND] = process.env[BIND];
  oldMods = OLD_REPO ? await loadFastTree(OLD_REPO) : loadTree(path.resolve(__dirname, "../../.."));
});
afterAll(() => {
  for (const k of [ENV, BIND]) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
});
beforeEach(() => jest.useFakeTimers({ doNotFake: ["setImmediate", "queueMicrotask", "nextTick"] }));
afterEach(() => { jest.useRealTimers(); delete process.env[ENV]; delete process.env[BIND]; });

const cases = [];
if (OLD_REPO) {
  for (const name of names) for (const n of sizes) for (let s = from; s <= to; s++) cases.push([name, n, s]);
} else {
  cases.push(["restart_all", 4, 1]);
}

describe(OLD_REPO ? "switch from the older release (OLD_REPO)" : "a later binding round on this release", () => {
  test.each(cases)("%s, %i nodes, seed %i", async (name, nodeCount, seed) => {
    const t0 = process.hrtime.bigint();
    const noBinding = process.env.SWITCH_NO_BINDING === "1";
    // This tree on both sides crosses R* itself: the index rule is checked from R_b.
    const r = await runSwitch(name, { seed, nodeCount, oldMods, noBinding, indexCheckFromWave: OLD_REPO ? null : "binding" });
    if (out) fs.appendFileSync(out, JSON.stringify({ ...r, old: OLD_REPO ? path.basename(OLD_REPO) : "this", ms: Number(process.hrtime.bigint() - t0) / 1e6 }) + "\n");
    expect({ name, nodeCount, seed, failures: r.failures }).toEqual({ name, nodeCount, seed, failures: [] });
  }, 1800000);
});
