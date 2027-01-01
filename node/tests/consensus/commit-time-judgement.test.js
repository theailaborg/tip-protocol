/**
 * @file tests/consensus/commit-time-judgement.test.js
 * @description A record's timestamp is judged by the anchor's time from the
 * deterministic-commit activation, whatever this node's own clock says.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, generateMLDSAKeypair, signTransaction, computeTxId, shake256 } = require(path.join(SHARED, "crypto"));
const { TX_TYPES } = require(path.join(SHARED, "constants"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const { createBullshark } = require(path.join(SRC, "consensus", "bullshark"));
const { validateTransaction } = require(path.join(SRC, "validators", "tx-validator"));

const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
const ACTIVATION = 101;
const ANCHOR = 1_798_000_000_000;
const HOUR = 3_600_000;
const NODE_ID = "tip://node/aaaaaaaaaaaaaaa1";
let kp, saved;

beforeAll(async () => { await initCrypto(); kp = generateMLDSAKeypair(); });
beforeEach(() => { saved = process.env[ENV]; process.env[ENV] = String(ACTIVATION); });
afterEach(() => {
  jest.restoreAllMocks();
  if (saved === undefined) delete process.env[ENV]; else process.env[ENV] = saved;
});

function record(timestamp) {
  const body = {
    tx_type: TX_TYPES.NODE_ENDPOINT_UPDATED, timestamp, prev: [],
    data: { node_id: NODE_ID, api_endpoint: "https://n1.example.com" },
  };
  body.tx_id = computeTxId(body);
  return signTransaction(body, kp.privateKey);
}

// Commits one record on a fresh node whose own clock reads `clock`.
function commitOn(clock, timestamp, round, certTimestamp) {
  jest.spyOn(Date, "now").mockReturnValue(clock);
  const dag = initDAG({ dbPath: ":memory:" });
  dag.saveNode({ node_id: NODE_ID, name: "n1", public_key: kp.publicKey, status: "active", registered_at: 1_767_225_600_000 });
  const handler = createCommitHandler({ dag, scoring: initScoring(dag), config: { nodeId: NODE_ID } });
  const res = handler.commitOrderedTxs([record(timestamp)], round, certTimestamp ? { certTimestamp } : {});
  return { committed: res.committed, root: dag.stateRoot() };
}

describe("a record's timestamp at commit", () => {
  const clocks = [ANCHOR - HOUR, ANCHOR, ANCHOR + 200, ANCHOR + HOUR];

  test.each([
    ["within 60 seconds of the anchor's time", ANCHOR + 60_000, 1],
    ["one millisecond past it", ANCHOR + 60_001, 0],
  ])("%s gives one answer on every clock", (_name, timestamp, expected) => {
    const out = clocks.map((c) => commitOn(c, timestamp, ACTIVATION, ANCHOR));
    expect(out.map((o) => o.committed)).toEqual(clocks.map(() => expected));
    expect(new Set(out.map((o) => o.root)).size).toBe(1);
  });

  // A 10 minute halt, then a record made on a node whose clock is right, then an anchor by an
  // author whose clock is `slow` behind. The anchor's own time is far before the record's.
  test.each([[0], [90_000], [3_600_000]])("an anchor author's clock %i ms slow does not refuse a record", (slow) => {
    process.env[ENV] = "9";
    const NODES = ["a", "b", "c", "d"].map((x) => `tip://node/${x}`), T = ANCHOR, HALT = 600_000;
    const when = (r) => T + r * 1000 + (r >= 12 ? HALT : 0);
    jest.spyOn(Date, "now").mockReturnValue(when(20));
    const rec = record(when(12) - 100), rounds = [[]];
    for (let r = 1; r <= 20; r++) {
      rounds.push(NODES.map((a) => ({
        hash: shake256(`c:${r}:${a}`), round: r, author_node_id: a, parent_hashes: rounds[r - 1].map((p) => p.hash),
        timestamp: when(r) - (a === NODES[2] && r >= 12 ? slow : 0), signature: "00", acknowledgments: [],
        batch: { hash: shake256(`b:${r}:${a}`), txs: r === 12 && a === NODES[1] ? [rec] : [] },
      })));
    }
    const dag = initDAG({ dbPath: ":memory:" });
    dag.saveNode({ node_id: NODE_ID, name: "n1", public_key: kp.publicKey, status: "active", registered_at: 1_767_225_600_000 });
    const handler = createCommitHandler({ dag, scoring: initScoring(dag), config: { nodeId: NODE_ID } });
    const seen = [];
    const b = createBullshark({
      dag, getNodeIds: () => NODES,
      onOrderedTxs: (txs, round, certTimestamp, opts) => {
        const x = handler.commitOrderedTxs(txs, round, { certTimestamp, ...opts });
        seen.push({ aheadOfAnchor: rec.timestamp - certTimestamp, recordsTime: opts.recordsTime, committed: x.committed });
        return x;
      },
    });
    for (let r = 1; r <= 20; r++) {
      for (const c of rounds[r]) dag.saveCertificate(c);
      if (r % 2 === 0) b.onRoundComplete(rounds[r], r);
    }
    expect(seen).toEqual([{ aheadOfAnchor: expect.any(Number), recordsTime: when(12), committed: 1 }]);
    if (slow) expect(seen[0].aheadOfAnchor).toBeGreaterThan(60_000);
  });

  test("a record past both the anchor's time and its own certificate's is refused", () => {
    const dagRun = (ts, recordsTime) => {
      jest.spyOn(Date, "now").mockReturnValue(ANCHOR + HOUR);
      const dag = initDAG({ dbPath: ":memory:" });
      dag.saveNode({ node_id: NODE_ID, name: "n1", public_key: kp.publicKey, status: "active", registered_at: 1_767_225_600_000 });
      return createCommitHandler({ dag, scoring: initScoring(dag), config: { nodeId: NODE_ID } })
        .commitOrderedTxs([record(ts)], ACTIVATION, { certTimestamp: ANCHOR, recordsTime }).committed;
    };
    expect(dagRun(ANCHOR + 90_000 + 60_000, ANCHOR + 90_000)).toBe(1);
    expect(dagRun(ANCHOR + 90_000 + 60_001, ANCHOR + 90_000)).toBe(0);
  });

  test("before the activation this node's clock decides, as before", () => {
    const ts = ANCHOR + 60_001;
    expect(commitOn(ANCHOR, ts, ACTIVATION - 1, ANCHOR).committed).toBe(0);
    expect(commitOn(ANCHOR + 200, ts, ACTIVATION - 1, ANCHOR).committed).toBe(1);
  });

  test("a commit without an anchor time falls back to this node's clock", () => {
    expect(commitOn(ANCHOR, ANCHOR + 60_001, ACTIVATION, 0).committed).toBe(0);
    expect(commitOn(ANCHOR + 200, ANCHOR + 60_001, ACTIVATION, 0).committed).toBe(1);
  });

  test("the API still judges by its own clock", () => {
    jest.spyOn(Date, "now").mockReturnValue(ANCHOR);
    const dag = initDAG({ dbPath: ":memory:" });
    expect(validateTransaction(record(ANCHOR + 60_001), dag, { skipState: true }).errors.join()).toMatch(/in the future/);
  });
});
