/**
 * @file tests/sync/snapshot-frame-order.test.js
 * @description A snapshot is one header and then its phases in the order they are
 * served, each whole before the next. A stream in any other order is refused
 * before it touches this node's history, a node that holds an unfinished install
 * serves none, and a node does not count as ready while one is written.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared"), SRC = path.resolve(__dirname, "../../src");
const { initCrypto, shake256 } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createStateRootBuilder } = require(path.join(SRC, "consensus", "state-root"));
const { loadTypes, decode, encode } = require(path.join(SRC, "network", "proto"));
const { SNAPSHOT_INSTALL_MARKER_KEY, SNAPSHOT_FRAME_KIND: K } = require(path.join(SHARED, "constants"));
const { createTxsFullRootBuilder } = require(path.join(SRC, "sync", "snapshot-roots"));
const { buildCommittedDag } = require("../helpers/commit-builder");
const { attemptInstall } = require("../helpers/snapshot-install");

const T0 = 1767225600000;
const PHASES = ["STATE", "TX", "COMMIT", "ROTATION", "CERT", "RP"];
let fx;
beforeAll(async () => {
  await initCrypto(); await loadTypes();
  fx = buildCommittedDag({ committeeSize: 2, round: 40, seedTxs: 2, seedCertsFromRound: 10 });
  const head = fx.sourceDag.getLatestCommit();
  fx.sourceDag.saveCommit({ ...head, round: 20, consensus_index: 0, anchor_cert_hash: shake256("earlier"), anchor_batch_hash: shake256("earlier-b") });
});
beforeEach(() => { for (const m of ["log", "warn", "error"]) jest.spyOn(console, m).mockImplementation(() => { }); });
afterEach(() => jest.restoreAllMocks());

const kindOf = (f) => f[4];
const phaseOf = (f) => (kindOf(f) === K.PHASE_END ? decode("SnapshotPhaseEnd", f.subarray(5)).kind : kindOf(f));

/** A node at its own commit 8. */
function own() {
  const dag = initDAG({ dbPath: ":memory:" });
  for (const k of fx.committeeKeys) dag.saveNode({ node_id: k.nodeId, name: k.nodeId, public_key: k.publicKey, status: "active", registered_at: T0 });
  dag.saveCommit({ ...fx.sourceDag.getLatestCommit(), round: 8, consensus_index: 1, anchor_cert_hash: shake256("own"), anchor_batch_hash: shake256("own-b"), state_merkle_root: dag.stateRoot() });
  return dag;
}
const history = (dag) => [...dag.iterateAllCommitsExcept(null)].map((c) => c.round);

test("served in this order, and installed", async () => {
  const dag = own();
  let seen = null;
  await attemptInstall(fx.sourceDag, dag, { chunkSize: 4096, frames: (parts) => { seen = parts.map(phaseOf); return parts; } });
  expect(seen.filter((k, i) => k !== seen[i - 1])).toEqual([K.HEADER, ...PHASES.map((p) => K[p]), K.END]);
  expect(dag.getLatestCommit().round).toBe(40);
});

const moves = [
  ...PHASES.slice(1).map((p) => [`the ${p} phase right after the header`, (parts) => {
    const its = parts.filter((f) => phaseOf(f) === K[p]);
    return [parts[0], ...its, ...parts.slice(1).filter((f) => !its.includes(f))];
  }]),
  ...PHASES.map((p) => [`no ${p} phase`, (parts) => parts.filter((f) => phaseOf(f) !== K[p])]),
  ...PHASES.map((p) => [`the end of the ${p} phase twice`, (parts) => parts.flatMap((f) => (kindOf(f) === K.PHASE_END && phaseOf(f) === K[p] ? [f, f] : [f]))]),
  ["a row after the end of its phase", (parts) => {
    const row = parts.find((f) => kindOf(f) === K.TX), end = parts.findIndex((f) => kindOf(f) === K.PHASE_END && phaseOf(f) === K.TX);
    return [...parts.slice(0, end + 1), row, ...parts.slice(end + 1)];
  }],
  ["a second header", (parts) => [parts[0], ...parts]],
  ["the end right after the header", (parts) => [parts[0], parts[parts.length - 1], ...parts.slice(1, -1)]],
];
test.each(moves)("refused: %s", async (_what, frames) => {
  const dag = own();
  await expect(attemptInstall(fx.sourceDag, dag, { chunkSize: 4096, frames })).rejects.toThrow(/out of order/);
  expect(dag.getLatestCommit()?.round).not.toBe(40);
});

test.each(PHASES.slice(1))("the %s phase right after the header leaves this node's history and no marker", async (p) => {
  const dag = own();
  await attemptInstall(fx.sourceDag, dag, { chunkSize: 4096, frames: moves[PHASES.indexOf(p) - 1][1] }).catch(() => { });
  expect(history(dag)).toEqual([8]);
  expect(dag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY) || "").toBe("");
});

test("a snapshot without one row that breaks off after it replaced this node's history leaves the marker", async () => {
  const dag = own(), empty = Buffer.from(createStateRootBuilder().finalize(), "hex");
  const framed = (kind, body) => { const len = Buffer.alloc(4); len.writeUInt32BE(body.length + 1); return Buffer.concat([len, Buffer.from([kind]), body]); };
  const frames = (parts) => {
    const none = (kind, root) => framed(K.PHASE_END, Buffer.from(encode("SnapshotPhaseEnd", { kind, count: 0, root })));
    return [framed(K.HEADER, Buffer.from(encode("SnapshotHeader", { ...decode("SnapshotHeader", parts[0].subarray(5)), stateMerkleRoot: empty }))),
      none(K.STATE, empty), none(K.TX, Buffer.from(createTxsFullRootBuilder().finalize(), "hex"))];
  };
  await expect(attemptInstall(fx.sourceDag, dag, { chunkSize: 4096, frames })).rejects.toThrow(/missing SnapshotEnd/);
  expect(history(dag)).toEqual([]);
  expect(dag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY)).toBe("in_progress:40:final");
});

test("a node with an unfinished install serves none until it is ended", async () => {
  const src = initDAG({ dbPath: ":memory:" });
  await attemptInstall(fx.sourceDag, src, { chunkSize: 4096 });
  for (const marker of ["in_progress:40", "in_progress:40:final"]) {
    src.setConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY, marker);
    const dag = own();
    await expect(attemptInstall(src, dag, { chunkSize: 4096 })).rejects.toThrow(/declined snapshot/);
    expect(history(dag)).toEqual([8]);
  }
  src.setConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY, "");
  const dag = own();
  await attemptInstall(src, dag, { chunkSize: 4096 });
  expect(dag.getLatestCommit().round).toBe(40);
});

test("a node that a peer makes ready while the end of the install is being stored is handed over like any other", async () => {
  const dag = own(), flush = dag.flushState;
  let state = "syncing", handed = null;
  const narwhal = { joinState: () => state, enterSyncMode: () => { state = "syncing"; }, markSnapshotInstalled: () => { handed = state; } };
  dag.flushState = async () => { await flush(); if ((dag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY) || "") === "" && dag.getLatestCommit().round === 40) state = "ready"; };
  await attemptInstall(fx.sourceDag, dag, { chunkSize: 4096, destOptions: { narwhal } });
  expect(handed).toBe("syncing");
});

test.each([["ready", 1], ["catching_up", 1], ["syncing", 0]])("a node that is %s when the first row comes waits until the install is done", async (state, asked) => {
  const dag = own(), at = [];
  const narwhal = {
    joinState: () => state,
    enterSyncMode: jest.fn(() => { state = "syncing"; }),
    markSnapshotInstalled: () => { at.push(["installed", state]); },
  };
  const save = dag.saveNode;
  dag.saveNode = (r) => { at.push(["row", state]); return save(r); };
  await attemptInstall(fx.sourceDag, dag, { chunkSize: 4096, destOptions: { narwhal } });
  expect(narwhal.enterSyncMode).toHaveBeenCalledTimes(asked);
  expect(new Set(at.map(([, s]) => s))).toEqual(new Set(["syncing"]));
  expect(at.map(([w]) => w)).toEqual(expect.arrayContaining(["row", "installed"]));
});
