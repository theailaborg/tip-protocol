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

const fs = require("fs");
const os = require("os");
const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, generateMLDSAKeypair, computeTxId } = require(path.join(SHARED, "crypto"));
const { loadTypes, encode, decode } = require(path.join(SRC, "network", "proto"));
const { serializeCertificate, deserializeCertificate, serializeBatch, deserializeBatch } = require(path.join(SRC, "consensus", "certificate-codec"));
const { createBatch, verifyBatch, createBatchAck, createCertificate, verifyCertificate, recordProblem, BATCH_BYTES_MAX } = require(path.join(SRC, "consensus", "certificate"));
const { createCertGate } = require(path.join(SRC, "consensus", "cert-gate"));
const { createCryptoPool } = require(path.join(SRC, "lib", "crypto-pool"));
const { initDAG } = require(path.join(SRC, "dag"));
const det = require(path.join(SRC, "consensus", "deterministic-commit"));

const ACT = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND", BIND = det.BINDING_ENV, REC = det.RECORDS_ENV;
const NODES = ["a", "b", "c", "d"].map((x) => `tip://node/${x}`);
const T = 1_790_000_000_000;
const saved = {};
let keys, dir;

beforeAll(async () => { await initCrypto(); await loadTypes(); keys = NODES.map(() => generateMLDSAKeypair()); dir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-bound-")); });
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));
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

describe("the size of a batch's records", () => {
  const { CERTIFICATE_MAX_BYTES } = require(path.join(SHARED, "protocol-constants")).CONSENSUS;
  const judged = (round, txs) => verifyBatch(createBatch(round, NODES[0], txs, keys[0].privateKey, ["x"], T), keys[0].publicKey);
  const sized = (bytes) => { const base = JSON.stringify(rec(1, { data: { s: "" } })).length; return rec(1, { data: { s: "a".repeat(bytes - base) } }); };
  test("is counted as written again by a receiver, and leaves room for the acks", () => {
    expect(judged(11, [sized(BATCH_BYTES_MAX)])).toEqual({ valid: true });
    expect(judged(11, [sized(BATCH_BYTES_MAX + 1)]).error).toMatch(/too large/);
    expect(judged(11, [sized(1_000_000), sized(1_000_000)]).error).toMatch(/too large/);
    expect(judged(5, [sized(CERTIFICATE_MAX_BYTES)])).toEqual({ valid: true });       // before the activation nothing changes
    expect(BATCH_BYTES_MAX).toBeLessThan(CERTIFICATE_MAX_BYTES * 0.9);
  });

  test("is judged alike by the worker threads", async () => {
    const pool = createCryptoPool({ size: 1 });
    try {
      const by = (c) => pool.verifyCert(c, Object.fromEntries(NODES.map((id) => [id, keyOf(id)])), 3, { parentsBound: true, recordsBound: true, committee: NODES });
      expect(await by(certOf(11, [rec(1), sized(1_000_000)]))).toEqual({ valid: true });
      expect((await by(certOf(11, [sized(1_000_000), sized(1_000_000)]))).error).toMatch(/too large/);
    } finally { pool.shutdown(); }
  });

  test("a full batch of this node is always within it", () => {
    const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
    const mempool = createMempool(null, {});
    for (let i = 0; i < 400; i++) { const t = rec(i, { data: { i, s: "é".repeat(2000) } }); delete t.prev; expect(mempool.add(t).added).toBe(true); }
    const txs = mempool.drain(500, null, recordProblem);
    expect(txs.length).toBeLessThan(400);
    const got = deserializeBatch(decode("Batch", encode("Batch", serializeBatch(createBatch(11, NODES[0], txs, keys[0].privateKey, ["aa"], T)))));
    expect(verifyBatch(got, keys[0].publicKey)).toEqual({ valid: true });
  });
});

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

  const shaped = (data) => { const c = certOf(11, [rec(1)]); return { ...c, batch: { ...c.batch, txs: [{ ...c.batch.txs[0], data }] } }; };
  const nested = (n) => JSON.parse('{"d":'.repeat(n) + "1" + "}".repeat(n));

  test.each([[64], [1000], [2000], [3000], [200_000]])("a record nested %i deep is refused for its nesting, here and in a worker", async (n) => {
    const error = "Batch invalid: Batch record nests deeper than 64 levels";
    expect(check(shaped(nested(n)))).toEqual({ valid: false, error });
    const pool = createCryptoPool({ size: 1 });
    try {
      const r = await pool.verifyCert(shaped(nested(n)), Object.fromEntries(NODES.map((id) => [id, keyOf(id)])), 3, { parentsBound: true, recordsBound: true, committee: NODES });
      expect(r.valid).toBe(false);
      expect([error, "Certificate cannot be handed to a worker"]).toContain(r.error);
    } finally { await pool.shutdown(); }
  });

  test("a number that is not finite is refused: a database gives it back as null", () => {
    const wire = (n) => JSON.parse(`{"n":${n}}`);
    const cert = certOf(11, [rec(1, { data: wire("null") })]);
    expect(check(cert).valid).toBe(true);
    const other = copy(cert, (t) => { t[0].data = wire("1e400"); });
    expect(check(other)).toEqual({ valid: false, error: "Batch invalid: Batch record holds a number that is not finite" });
  });

  test("the digest is only worked out for a batch its author signed", () => {
    const b = createBatch(11, NODES[0], [rec(1)], keys[0].privateKey, ["x", "y", "z"], T);
    const forged = { ...b, signature: "00".repeat(3309), txs: [{ ...b.txs[0], data: nested(100) }] };
    expect(verifyBatch(forged, keyOf(NODES[0])).error).toBe("Batch signature invalid");
    expect(verifyBatch({ ...forged, signature: b.signature }, keyOf(NODES[0])).error).toContain("nests deeper");
  });
});

describe("what a record in such a batch must be", () => {
  const ok = () => rec(1);
  const CASES = {
    "is not an object": [() => null, () => "x"],
    "has no id or type": [(t) => ({ ...t, tx_id: "" }), (t) => ({ ...t, tx_id: 5 }), (t) => ({ ...t, tx_type: undefined }), (t) => ({ ...t, tx_type: { a: 1 } })],
    "has an id or type that cannot be stored": [(t) => ({ ...t, tx_id: "a\u0000" }), (t) => ({ ...t, tx_type: "X\ud83d" })],
    "has no data object": [(t) => ({ ...t, data: null }), (t) => ({ ...t, data: [] }), (t) => ({ ...t, data: "x" })],
    "has no valid time": [0, -1, 1.5, "1", null, 2 ** 53].map((v) => (t) => ({ ...t, timestamp: v })),
    "has no valid prev list": [(t) => ({ ...t, prev: "p" }), (t) => ({ ...t, prev: [1] }), (t) => ({ ...t, prev: ["\ud83d"] })],
    "has no valid signature form": [(t) => ({ ...t, signature: "zz" }), (t) => ({ ...t, signature: "abc" })],
    "nests deeper than 64 levels": [(t) => ({ ...t, data: JSON.parse(`{"d":`.repeat(100) + "1" + "}".repeat(100)) })],
  };
  test.each(Object.entries(CASES))("%s", (why, changes) => {
    expect(recordProblem(ok())).toBeNull();
    for (const change of changes) {
      const bad = change(ok());
      expect(recordProblem(bad)).toBe(why);
      // A receiver says the same of a batch that holds it, whoever signed it.
      const b = createBatch(9, NODES[0], [ok()], keys[0].privateKey, ["x", "y", "z"], T);
      expect(verifyBatch({ ...b, txs: [bad] }, keyOf(NODES[0]))).toEqual({ valid: false, error: `Batch record ${why}` });
    }
  });
});

describe("an honest batch always passes", () => {
  const ODD = {
    "capital letters in the signature": rec(1, { signature: "AB".repeat(3309) }),
    "no prev": rec(2, { prev: undefined }),
    "an undefined value in the data": rec(3, { data: { a: undefined, b: 1 } }),
    "numbers as JSON writes them": rec(4, { data: { a: -0, b: 1e21, c: 0.1 + 0.2, 10: 1, 9: 2 } }),
    "no signature": rec(5, { signature: null }),
    "text no column can hold": rec(7, { data: { profile_url: "a\u0000", handle: "h".repeat(900), creator_name: "\ud83d", content_type_hint: 5 } }),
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
    const file = path.join(dir, `${cert.hash.slice(0, 12)}.db`);
    let dag = initDAG({ dbPath: file });
    dag.saveCertificate(sent);
    dag.close();
    dag = initDAG({ dbPath: file });
    expect(check(JSON.parse(JSON.stringify(dag.getCertificate(cert.hash))))).toEqual({ valid: true });
    expect(check(travel(dag.getCertificate(cert.hash)))).toEqual({ valid: true });
    dag.close();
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
    delete process.env[ACT]; delete process.env[BIND]; delete process.env[REC];
    const constants = path.join(SHARED, "constants");
    expect(det.recordsRound()).toBe(require(constants).DETERMINISTIC_COMMIT_ACTIVATION_ROUND);
    process.env[REC] = "21";
    jest.isolateModules(() => {                    // a release with no activation
      jest.doMock(constants, () => ({ ...jest.requireActual(constants), DETERMINISTIC_COMMIT_ACTIVATION_ROUND: Number.MAX_SAFE_INTEGER }));
      const off = require(path.join(SRC, "consensus", "deterministic-commit"));
      expect(off.checkRecordsConfig()).toContain("no deterministic-commit activation round");
      expect(off.recordsRound()).toBe(off.NEVER);
    });
    jest.dontMock(constants);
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
