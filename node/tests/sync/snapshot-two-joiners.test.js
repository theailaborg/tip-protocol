/**
 * @file tests/sync/snapshot-two-joiners.test.js
 * @description A node on SQLite sends a snapshot row by row. In between it may
 * serve a second joiner, compute a state root or answer /metrics. Each reader
 * needs a cursor of its own. A prepared statement has only one, so a second
 * reader on the same statement ended with "This statement is busy executing a
 * query".
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { computeStateMerkleRoot } = require(path.join(SRC, "consensus", "state-root"));
const { buildCommittedDag } = require("../helpers/commit-builder");
const { attemptInstall } = require("../helpers/snapshot-install");

let dir, files = 0;
const open = [];
const newFile = () => path.join(dir, `${files++}.db`);
const track = (dag) => { open.push(dag); return dag; };

beforeAll(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "two-joiners-"));
  await initCrypto();
  await loadTypes();
});
afterAll(() => {
  for (const dag of open) dag.close?.();
  fs.rmSync(dir, { recursive: true, force: true });
});

function sourceDag() {
  const dag = track(buildCommittedDag({ committeeSize: 3, seedTxs: 5, dbPath: newFile() }).sourceDag);
  expect(dag._store.constructor.name).toBe("SQLiteStore");
  for (const [node, count] of [["tip://node/A", 5], ["tip://node/B", 7]]) dag.setRotationParticipation(node, 0, 0, count);
  return dag;
}

const READERS = [
  ["certificates", (dag) => dag.iterateCertsByRoundRange(0, 1_000_000)],
  ["committee rotations", (dag) => dag.getRotationsFromGenesis()],
  ["rotation participation", (dag) => dag.iterateRotationParticipationForSnapshot()],
  ["entity keys", (dag) => dag.iterateEntityKeys()],
  ["the canonical state", (dag) => dag.iterateCanonicalState({ rawTransfer: true })],
];

describe("SQLite: two readers that take turns", () => {
  test.each(READERS)("%s", (_what, read) => {
    const dag = sourceDag();
    const alone = [...read(dag)];
    expect(alone.length).toBeGreaterThan(0);

    const [a, b] = [read(dag), read(dag)], [rowsA, rowsB] = [[], []];
    for (let step = 0; step <= alone.length; step++) {
      for (const [reader, rows] of [[a, rowsA], [b, rowsB]]) {
        const { value, done } = reader.next();
        if (!done) rows.push(value);
      }
    }
    expect(rowsA).toEqual(alone);
    expect(rowsB).toEqual(alone);
  });
});

describe("SQLite: while a snapshot is sent", () => {
  test("a second joiner is served too, and both install the same state", async () => {
    const source = sourceDag();
    const joiners = [0, 1].map(() => track(initDAG({ dbPath: newFile() })));
    const installs = await Promise.allSettled(joiners.map((dag) => attemptInstall(source, dag, { chunkSize: 512 })));
    expect(installs.map((i) => i.reason?.message || "installed")).toEqual(["installed", "installed"]);
    for (const dag of joiners) expect(computeStateMerkleRoot(dag)).toBe(computeStateMerkleRoot(source));
  });

  test("the state root can be computed, whatever table is being sent", () => {
    const dag = sourceDag();
    const root = computeStateMerkleRoot(dag);
    const tables = new Set();
    for (const { table } of dag.iterateCanonicalState({ rawTransfer: true })) {
      if (tables.has(table)) continue;
      tables.add(table);
      expect([table, computeStateMerkleRoot(dag)]).toEqual([table, root]);
    }
    expect([...tables]).toEqual(expect.arrayContaining(["entity_keys", "protocol_params"]));
  });
});
