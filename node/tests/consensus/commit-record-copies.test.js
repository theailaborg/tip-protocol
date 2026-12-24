/**
 * @file tests/consensus/commit-record-copies.test.js
 * @description From the records round only the record itself decides what
 * becomes of it: a copy whose id or signature is wrong changes nothing for it.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, generateMLDSAKeypair, signTransaction, computeTxId } = require(path.join(SHARED, "crypto"));
const { TX_TYPES } = require(path.join(SHARED, "constants"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const det = require(path.join(SRC, "consensus", "deterministic-commit"));

const ACT = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
const NODE_ID = "tip://node/aaaaaaaaaaaaaaa1";
const T = 1_798_000_000_000;
let kp, stranger, saved;
beforeAll(async () => { await initCrypto(); kp = generateMLDSAKeypair(); stranger = generateMLDSAKeypair(); });
beforeEach(() => { saved = process.env[ACT]; process.env[ACT] = "101"; jest.spyOn(Date, "now").mockReturnValue(T + 1000); });
afterEach(() => { jest.restoreAllMocks(); if (saved === undefined) delete process.env[ACT]; else process.env[ACT] = saved; });

function record(over = {}) {
  const body = { tx_type: TX_TYPES.NODE_ENDPOINT_UPDATED, timestamp: T, prev: [], data: { node_id: NODE_ID, api_endpoint: "https://n1.example.com" }, ...over };
  body.tx_id = computeTxId(body);
  return signTransaction(body, kp.privateKey);
}
function fresh() {
  const dag = initDAG({ dbPath: ":memory:" });
  dag.saveNode({ node_id: NODE_ID, name: "n1", public_key: kp.publicKey, status: "active", registered_at: 1_767_225_600_000 });
  const mempool = createMempool({ dag });
  return { dag, handler: createCommitHandler({ dag, mempool, scoring: initScoring(dag), config: { nodeId: NODE_ID } }) };
}
const COPIES = {
  "another signature": (tx) => ({ ...signTransaction({ ...tx, signature: undefined }, stranger.privateKey), tx_id: tx.tx_id }),
  "no signature": (tx) => ({ ...tx, signature: null }),
  "other content": (tx) => ({ ...tx, data: { ...tx.data, api_endpoint: "https://other.example.com" } }),
  "other content, signed": (tx) => ({ ...signTransaction({ ...tx, signature: undefined, data: { ...tx.data, api_endpoint: "https://other.example.com" } }, stranger.privateKey), tx_id: tx.tx_id }),
  "other content, signed by the same person": (tx) => ({ ...signTransaction({ ...tx, signature: undefined, data: { ...tx.data, api_endpoint: "https://other.example.com" } }, kp.privateKey), tx_id: tx.tx_id }),
  "another time": (tx) => ({ ...tx, timestamp: tx.timestamp + 1 }),
  "another type": (tx) => ({ ...tx, tx_type: "NO_SUCH_TYPE" }),
  "no data": (tx) => ({ ...tx, data: null }),
  "data of another kind": (tx) => ({ ...tx, data: { node_id: { a: 1 }, api_endpoint: [1] } }),
};

describe.each(Object.entries(COPIES))("a copy with %s", (_name, copy) => {
  test("does not stand in the record's way, in the same anchor or a later one", () => {
    const tx = record();
    const same = fresh(), later = fresh();
    same.handler.commitOrderedTxs([copy(tx), tx, copy(tx)], 101, { certTimestamp: T });
    later.handler.commitOrderedTxs([copy(tx)], 101, { certTimestamp: T });
    expect(later.dag.getTx(tx.tx_id)).toBeFalsy();
    expect(later.dag.getTxRejection(tx.tx_id)).toBeFalsy();
    later.handler.commitOrderedTxs([tx], 103, { certTimestamp: T });
    for (const n of [same, later]) expect(n.dag.getTx(tx.tx_id)?.data).toEqual(tx.data);
    expect(later.handler.metrics().copies_passed_over).toBe(1);
  });
});

test("a record that is itself refused still leaves its refusal, whatever copies came before", () => {
  const bad = record({ timestamp: T + 3_600_000 });   // an hour ahead of the anchor
  const n = fresh();
  n.handler.commitOrderedTxs([COPIES["another signature"](bad), bad], 101, { certTimestamp: T });
  expect(n.dag.getTx(bad.tx_id)).toBeFalsy();
  expect(n.dag.getTxRejection(bad.tx_id)).toBeTruthy();
});

test("a copy that is refused for its time as well leaves the record for a later anchor", () => {
  const tx = record({ timestamp: T + 90_000 }), n = fresh();
  n.handler.commitOrderedTxs([COPIES["another signature"](tx)], 101, { certTimestamp: T });
  expect(n.dag.getTxRejection(tx.tx_id)).toBeFalsy();
  expect(n.handler.commitOrderedTxs([tx], 103, { certTimestamp: T + 60_000 }).committed).toBe(1);
});

test("a record twice in one anchor is applied once", () => {
  const tx = record(), n = fresh();
  expect(n.handler.commitOrderedTxs([tx, { ...tx }], 101, { certTimestamp: T }).committed).toBe(1);
  expect(n.handler.metrics().in_anchor_duplicates_skipped).toBe(1);
});

test("it starts at the records round", () => {
  process.env[det.RECORDS_ENV] = "111";
  try {
    const tx = record(), n = fresh();
    n.handler.commitOrderedTxs([COPIES["another signature"](tx)], 109, { certTimestamp: T });
    expect(n.dag.getTxRejection(tx.tx_id)).toBeTruthy();   // as released
  } finally { delete process.env[det.RECORDS_ENV]; }
});
