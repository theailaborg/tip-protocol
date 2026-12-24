/**
 * @file tests/sync/snapshot-anchor-time.test.js
 * @description The serving node's last anchor time in a snapshot header is
 * unsigned: the joiner takes it only between the snapshot's own anchor time
 * and its clock plus BATCH_TIME_MAX_AHEAD_MS (the bound an acker puts on a
 * batch time), so a lying server cannot set a far-future time floor.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto } = require(path.join(SHARED, "crypto"));
const { BATCH_TIME_MAX_AHEAD_MS } = require(path.join(SHARED, "constants"));
const { nowMs } = require(path.join(SHARED, "time"));
const { initDAG } = require(path.join(SRC, "dag"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));

const { buildCommittedDag } = require("../helpers/commit-builder");
const { attemptInstall } = require("../helpers/snapshot-install");

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
});

function install(fx, lastAnchorTs) {
  const installed = [];
  const run = attemptInstall(fx.sourceDag, initDAG({ dbPath: ":memory:" }), {
    sourceOptions: { bullshark: { detLastAnchorTime: () => lastAnchorTs } },
    destOptions: { onSnapshotInstalled: (round, index, ts) => installed.push(ts) },
  });
  return { run, installed };
}

describe("the serving node's last anchor time", () => {
  test("a time within the bound is handed to the rule", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const ts = Number(fx.sourceDag.getLatestCommit().cert_timestamp) + 7;
    const { run, installed } = install(fx, ts);
    await run;
    expect(installed).toEqual([ts]);
  });

  test("a time past this node's clock plus the batch-time bound is refused", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const { run, installed } = install(fx, nowMs() + BATCH_TIME_MAX_AHEAD_MS + 60_000);
    await expect(run).rejects.toThrow(/ahead of this node's clock/);
    expect(installed).toEqual([]);
  });
});
