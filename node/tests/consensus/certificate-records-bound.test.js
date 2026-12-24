/**
 * @file tests/consensus/certificate-records-bound.test.js
 * @description From the records round a batch's hash covers its records as
 * they travel (every field, and their order), so one certificate hash stands
 * for one list of records on every node.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, generateMLDSAKeypair, computeTxId } = require(path.join(SHARED, "crypto"));
const { loadTypes, encode, decode } = require(path.join(SRC, "network", "proto"));
const { serializeCertificate, deserializeCertificate, serializeBatch, deserializeBatch } = require(path.join(SRC, "consensus", "certificate-codec"));
const { createBatch, verifyBatch, createBatchAck, createCertificate, verifyCertificate } = require(path.join(SRC, "consensus", "certificate"));
const { createCertGate } = require(path.join(SRC, "consensus", "cert-gate"));
const { createCryptoPool } = require(path.join(SRC, "lib", "crypto-pool"));
const { initDAG } = require(path.join(SRC, "dag"));
const det = require(path.join(SRC, "consensus", "deterministic-commit"));

const ACT = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND", BIND = det.BINDING_ENV, REC = det.RECORDS_ENV;
const NODES = ["a", "b", "c", "d"].map((x) => `tip://node/${x}`);
const T = 1_790_000_000_000;
const saved = {};
let keys;

beforeAll(async () => { await initCrypto(); await loadTypes(); keys = NODES.map(() => generateMLDSAKeypair()); });
beforeEach(() => { for (const k of [ACT, BIND, REC]) { saved[k] = process.env[k]; delete process.env[k]; } process.env[ACT] = "9"; });
afterEach(() => { for (const k of [ACT, BIND, REC]) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; } });

const keyOf = (id) => keys[NODES.indexOf(id)].publicKey;
function rec(i, over = {}) {
  const t = { tx_type: "REGISTER_CONTENT", timestamp: T + i, data: { n: i, text: "é \ud83d\ude00 \ud800", list: [1, { b: 2, a: 1 }], none: null }, prev: ["p1"], ...over };
  return { tx_id: computeTxId(t), signature: "ab".repeat(3309), ...t };
}
function certOf(round, txs) {
  const b = createBatch(round, NODES[0], txs, keys[0].privateKey, ["x", "y", "z"], T);
  const acks = [0, 1, 2].map((i) => createBatchAck(b.hash, NODES[i], T, keys[i].privateKey));
  return createCertificate(round, NODES[0], b, acks, b.parent_hashes || ["x", "y", "z"], keys[0].privateKey);
}
const travel = (c) => deserializeCertificate(decode("Certificate", encode("Certificate", serializeCertificate(c))));
const copy = (c, change) => { const x = JSON.parse(JSON.stringify(c)); change(x.batch.txs); return x; };
const check = (c) => verifyCertificate(c, keyOf, 3, { committee: NODES });

const CHANGES = {
  "another signature": (t) => { t[0].signature = "cd".repeat(3309); },
  "no signature": (t) => { t[0].signature = null; },
  "other content under the same id": (t) => { t[0].data.n = 99; },
  "a key the id does not cover": (t) => { Object.defineProperty(t[0].data, "__proto__", { value: { x: 1 }, enumerable: true }); },
  "another time": (t) => { t[0].timestamp += 1; },
  "another type": (t) => { t[0].tx_type = "KEY_ROTATED"; },
  "another prev": (t) => { t[0].prev = ["p2"]; },
  "another order": (t) => { t.reverse(); },
  "a record twice": (t) => { t.push(t[0]); },
  "a record less": (t) => { t.pop(); },
  "a record without an id more": (t) => { t.push({ ...t[0], tx_id: "" }); },
  "no data object": (t) => { t[0].data = null; },
};

describe("a certificate's hash stands for one list of records", () => {
  test.each(Object.entries(CHANGES))("refused: %s", (_name, change) => {
    const cert = certOf(11, [rec(1), rec(2)]);
    expect(check(cert)).toEqual({ valid: true });
    const other = copy(cert, change);
    expect(other.hash).toBe(cert.hash);
    expect(check(other).valid).toBe(false);
  });

  test("data null and an empty data object do not share a hash that passes", () => {
    const cert = certOf(11, [rec(1, { data: {} })]);
    expect(check(cert).valid).toBe(true);
    expect(check(copy(cert, (t) => { t[0].data = null; })).valid).toBe(false);
  });

  test("a nesting too deep to read is a refusal, not a crash", () => {
    const cert = certOf(11, [rec(1)]);
    let deep = {};
    for (let i = 0; i < 200_000; i++) deep = { d: deep };
    const other = { ...cert, batch: { ...cert.batch, txs: [{ ...cert.batch.txs[0], data: deep }] } };
    expect(check(other).valid).toBe(false);
  });
});

describe("an honest batch always passes", () => {
  const ODD = {
    "capital letters in the signature": rec(1, { signature: "AB".repeat(3309) }),
    "no prev": rec(2, { prev: undefined }),
    "an undefined value in the data": rec(3, { data: { a: undefined, b: 1 } }),
    "numbers as JSON writes them": rec(4, { data: { a: -0, b: 1e21, c: 0.1 + 0.2, 10: 1, 9: 2 } }),
    "no signature": rec(5, { signature: null }),
    "data keys in another order": rec(6, { data: { z: 1, a: { y: 1, b: 2 } } }),
  };
  test.each(Object.entries(ODD))("on the wire and in the database: %s", (_name, tx) => {
    const parents = ["aa".repeat(32), "bb".repeat(32), "cc".repeat(32)];
    const b = createBatch(11, NODES[0], [tx, rec(9)], keys[0].privateKey, parents, T);
    const got = deserializeBatch(decode("Batch", encode("Batch", serializeBatch(b))));
    expect(verifyBatch(got, keyOf(NODES[0]))).toEqual({ valid: true });
    const acks = [0, 1, 2].map((i) => createBatchAck(b.hash, NODES[i], T, keys[i].privateKey));
    const cert = createCertificate(11, NODES[0], b, acks, b.parent_hashes, keys[0].privateKey);
    const sent = travel(cert);
    expect(check(sent)).toEqual({ valid: true });
    const dag = initDAG({ dbPath: ":memory:" });
    dag.saveCertificate(sent);
    expect(check(JSON.parse(JSON.stringify(dag.getCertificate(cert.hash))))).toEqual({ valid: true });
    expect(check(travel(dag.getCertificate(cert.hash)))).toEqual({ valid: true });
  });
});

describe("when it starts", () => {
  test("before the activation the batch hash is as it was", () => {
    const { shake256 } = require(path.join(SHARED, "crypto"));
    const txs = [rec(1), rec(2)];
    expect(createBatch(8, NODES[0], txs, keys[0].privateKey).hash)
      .toBe(shake256(`batch:8:${NODES[0]}:${txs.map((t) => t.tx_id).sort().join(",")}`));
  });

  test("a later records round keeps certificates between the two rounds valid", () => {
    process.env[REC] = "21";
    expect([det.recordsRound(), det.recordsBoundAtRound(19), det.recordsBoundAtRound(21)]).toEqual([21, false, true]);
    const early = certOf(19, [rec(1)]), late = certOf(21, [rec(1)]);
    expect(check(copy(early, CHANGES["another signature"])).valid).toBe(true);
    expect(check(copy(late, CHANGES["another signature"])).valid).toBe(false);
  });

  test("the setting is checked at the start", () => {
    expect(det.checkRecordsConfig()).toBeNull();
    expect(det.recordsRound()).toBe(9);
    process.env[BIND] = "15";
    expect(det.recordsRound()).toBe(15);
    for (const [v, why] of [["x1", "not a round number"], ["11", "below the binding round"]]) {
      process.env[REC] = v;
      expect(det.checkRecordsConfig()).toContain(why);
      expect(det.recordsRound()).toBe(15);
    }
    delete process.env[ACT]; delete process.env[BIND]; process.env[REC] = "21";
    expect(det.checkRecordsConfig()).toContain("no deterministic-commit activation round");
    expect(det.recordsRound()).toBe(det.NEVER);
  });
});

test("the worker pool judges by the round the node decided on", async () => {
  const pool = createCryptoPool({ size: 1 });       // the worker keeps the environment of this moment
  try {
    process.env[REC] = "21";
    const gate = createCertGate({ getNodeKey: keyOf, getCommittee: () => NODES, cryptoPool: pool });
    const early = certOf(19, [rec(1)]), late = certOf(21, [rec(1)]);
    expect((await gate.verify(early)).valid).toBe(true);
    expect((await gate.verify(late)).valid).toBe(true);
    expect((await gate.verify(copy(late, CHANGES["another signature"]))).valid).toBe(false);
    expect((await gate.verify(late)).valid).toBe(true);   // a refused copy does not stand in the way
  } finally { await pool.shutdown(); }
});
