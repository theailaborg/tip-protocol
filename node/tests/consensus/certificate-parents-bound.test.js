/**
 * @file tests/consensus/certificate-parents-bound.test.js
 * @description From the deterministic-commit activation round a batch names
 * the parents its certificate will carry and its hash covers them, so the
 * acks (which sign the batch hash) bind one parent set: one quorum of acks
 * validates exactly one certificate per (round, author). Before the
 * activation the batch, its hash, its wire form and the certificate are
 * main's, byte for byte.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto, generateMLDSAKeypair, shake256, mldsaSign, computeTxId, canonicalJson } = require(path.join(SHARED, "crypto"));
const { nowMs } = require(path.join(SHARED, "time"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { createNarwhal } = require(path.join(SRC, "consensus", "narwhal"));
const {
  createBatch, verifyBatch, createBatchAck, createCertificate, verifyCertificate, batchHashOf, certHashOf, parentsBoundAt,
} = require(path.join(SRC, "consensus", "certificate"));
const { BATCH_TIME_MAX_AHEAD_MS } = require(path.join(SHARED, "constants"));
const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
const {
  serializeBatch, deserializeBatch, serializeBatchAck, serializeCertificate, deserializeCertificate, deserializeBatchAck,
} = require(path.join(SRC, "consensus", "certificate-codec"));
const { createCertGate } = require(path.join(SRC, "consensus", "cert-gate"));
const { loadTypes, encode, decode } = require(path.join(SRC, "network", "proto"));
const { getActiveCommittee } = require(path.join(SRC, "consensus", "participants"));

const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
const R_STAR = 21;
beforeAll(async () => { await initCrypto(); await loadTypes(); });
afterEach(() => { delete process.env[ENV]; });

const A = "tip://node/a", B = "tip://node/b", C = "tip://node/c", D = "tip://node/d";
const IDS = [A, B, C, D];
const KP = {};
beforeAll(() => { for (const id of IDS) KP[id] = generateMLDSAKeypair(); });
const getKey = (id) => (KP[id] ? KP[id].publicKey : null);
const T = 1_800_000_000_000;

function tx(i) {
  const body = { tx_type: "REGISTER_CONTENT", timestamp: T + i, prev: [], data: { ctid: `tip://content/pb-${i}`, content_hash: shake256(`pb-${i}`), seq: i } };
  body.tx_id = computeTxId(body);
  return body;
}
const fakeHash = (s) => shake256(`parent:${s}`);
const acksFor = (batch, ackers) => ackers.map((id, k) => createBatchAck(batch.hash, id, T + k, KP[id].privateKey));
const mainBatchHash = (round, author, txs) => shake256(`batch:${round}:${author}:${txs.map(t => t.tx_id).sort().join(",")}`);
const mainCertHash = (c) => shake256(`cert:${c.round}:${c.author_node_id}:${c.batch.hash}:${[...c.parent_hashes].sort().join(",")}:${c.acknowledgments.map(a => a.acker_node_id).sort().join(",")}:${c.timestamp}`);

describe("before the activation: main's format, produced and accepted", () => {
  test("with no activation set a batch, its hash, its wire bytes and its certificate are main's", () => {
    const txs = [tx(1), tx(2)];
    const b = createBatch(30, A, txs, KP[A].privateKey, [fakeHash(1)]);  // parents ignored
    expect(Object.keys(b).sort()).toEqual(["author_node_id", "hash", "round", "signature", "txs"]);
    expect(b.hash).toBe(mainBatchHash(30, A, txs));
    const wire = serializeBatch(b);
    expect("parentHashes" in wire).toBe(false);
    const mainWire = { round: 30, authorNodeId: A, txs: wire.txs, signature: wire.signature, hash: wire.hash };
    expect(Buffer.from(encode("Batch", wire)).equals(Buffer.from(encode("Batch", mainWire)))).toBe(true);
    expect("parent_hashes" in deserializeBatch(decode("Batch", encode("Batch", wire)))).toBe(false);
    const cert = createCertificate(30, A, b, acksFor(b, [A, B, C]), [fakeHash(1), fakeHash(2)], KP[A].privateKey);
    expect(cert.hash).toBe(mainCertHash(cert));
    expect(cert.batch).toBe(b);
    expect(verifyCertificate(cert, getKey, 3).valid).toBe(true);
  });

  test("with the activation set, a round before it is still main's, and a bound batch hash there is refused", () => {
    process.env[ENV] = String(R_STAR);
    const txs = [tx(3)];
    const b = createBatch(R_STAR - 2, A, txs, KP[A].privateKey);
    expect(b.hash).toBe(mainBatchHash(R_STAR - 2, A, txs));
    const cert = createCertificate(R_STAR - 2, A, b, acksFor(b, [A, B, C]), [fakeHash(1), fakeHash(1)], KP[A].privateKey);
    expect(verifyCertificate(cert, getKey, 3).valid).toBe(true);   // main checks no duplicate parent either

    const bound = { round: R_STAR - 2, author_node_id: A, txs, hash: batchHashOf(R_STAR - 2, A, txs, [], true), signature: null };
    bound.signature = mldsaSign(bound.hash, KP[A].privateKey);
    const c2 = createCertificate(R_STAR - 2, A, bound, acksFor(bound, [A, B, C]), [], KP[A].privateKey);
    expect(verifyCertificate(c2, getKey, 3)).toEqual({ valid: false, error: "Batch invalid: Batch hash mismatch" });
  });

  test("a certificate before the activation is judged as main judges it whatever round its batch claims", () => {
    process.env[ENV] = String(R_STAR);
    // Main hashes the batch by its own round field; a round 25 label inside a round 19 certificate stays main's.
    const b = { round: R_STAR + 4, author_node_id: A, txs: [], hash: mainBatchHash(R_STAR + 4, A, []), signature: null };
    b.signature = mldsaSign(b.hash, KP[A].privateKey);
    const cert = createCertificate(R_STAR - 2, A, b, acksFor(b, [A, B, C]), [fakeHash(1)], KP[A].privateKey);
    expect(verifyCertificate(cert, getKey, 3).valid).toBe(true);
  });
});

describe("from the activation the acks bind one parent set", () => {
  beforeEach(() => { process.env[ENV] = String(R_STAR); });
  const X = [fakeHash("x1"), fakeHash("x2"), fakeHash("x3")];
  const Y = [fakeHash("x1"), fakeHash("x2"), fakeHash("y3")];

  test("the batch carries its parents and its hash covers them", () => {
    expect(parentsBoundAt(R_STAR - 1)).toBe(false);
    expect(parentsBoundAt(R_STAR)).toBe(true);
    const b = createBatch(R_STAR, A, [tx(4)], KP[A].privateKey, [...X].reverse());
    expect(b.parent_hashes).toEqual([...X].sort());
    expect(b.hash).not.toBe(mainBatchHash(R_STAR, A, [tx(4)]));
    expect(b.hash).toBe(batchHashOf(R_STAR, A, [tx(4)], X, true, b.created_at));
    expect(batchHashOf(R_STAR, A, [tx(4)], Y, true, b.created_at)).not.toBe(b.hash);
    expect(batchHashOf(R_STAR, A, [tx(4)], X, true, b.created_at + 1)).not.toBe(b.hash);
    expect(verifyBatch(b, KP[A].publicKey).valid).toBe(true);
    expect(verifyBatch({ ...b, parent_hashes: Y }, KP[A].publicKey).valid).toBe(false);
    expect(verifyBatch({ ...b, created_at: b.created_at + 1 }, KP[A].publicKey).valid).toBe(false);
    expect(() => createBatch(R_STAR, A, [], KP[A].privateKey)).toThrow(/must carry its parents/);
  });

  test("an honest certificate forms and verifies; its batch travels without the parents", () => {
    const b = createBatch(R_STAR, A, [tx(5)], KP[A].privateKey, X);
    const cert = createCertificate(R_STAR, A, b, acksFor(b, [A, B, C]), X, KP[A].privateKey);
    expect(verifyCertificate(cert, getKey, 3).valid).toBe(true);
    expect("parent_hashes" in cert.batch).toBe(false);
    const wire = decode("Certificate", encode("Certificate", serializeCertificate(cert)));
    expect(wire.batch.parentHashes || []).toHaveLength(0);
    const got = deserializeCertificate(wire);
    expect(verifyCertificate(got, getKey, 3).valid).toBe(true);
    // The author's certificate and a receiver's copy store a batch of the same shape (no parents).
    expect(Object.keys(got.batch).sort()).toEqual(Object.keys(cert.batch).sort());
    expect(canonicalJson({ ...got.batch, txs: null })).toBe(canonicalJson({ ...cert.batch, txs: null }));
    // The cert gate judges the bound rule on the certificate's round.
    const gate = createCertGate({ getCommittee: () => [A, B, C], getNodeKey: getKey });
    return gate.verify(got).then((r) => expect(r.valid).toBe(true));
  });

  test("two certificates with different parents for one (round, author) cannot both be valid", () => {
    const b = createBatch(R_STAR + 2, A, [], KP[A].privateKey, X);
    const acks = acksFor(b, [A, B, C]);
    const good = createCertificate(R_STAR + 2, A, b, acks, X, KP[A].privateKey);
    expect(verifyCertificate(good, getKey, 3).valid).toBe(true);
    // The author cannot seal the same acks under another parent set...
    expect(() => createCertificate(R_STAR + 2, A, b, acks, Y, KP[A].privateKey)).toThrow(/parents or time differ/);
    // ...and a certificate forged by hand (hash and signature redone) fails the batch hash.
    const forged = { ...good, parent_hashes: [...Y] };
    forged.hash = certHashOf(forged.round, forged.author_node_id, forged.batch.hash);
    forged.signature = mldsaSign(forged.hash, KP[A].privateKey);
    expect(verifyCertificate(forged, getKey, 3)).toEqual({ valid: false, error: "Batch invalid: Batch hash mismatch" });
    // Through the cert gate (the path gossip, catch-up sync and the snapshot tail share) as well.
    const gate = createCertGate({ getCommittee: () => [A, B, C], getNodeKey: getKey });
    return gate.verify(forged).then((r) => expect(r.valid).toBe(false));
  });

  test("acks for parents X do not validate a certificate on parents Y, even with a batch re-signed for Y", () => {
    const bx = createBatch(R_STAR, A, [tx(6)], KP[A].privateKey, X);
    const by = createBatch(R_STAR, A, [tx(6)], KP[A].privateKey, Y);
    const acksX = acksFor(bx, [A, B, C]);
    const cert = { ...createCertificate(R_STAR, A, by, acksFor(by, [A, B, C]), Y, KP[A].privateKey) };
    cert.acknowledgments = acksX;
    cert.hash = certHashOf(cert.round, cert.author_node_id, cert.batch.hash);
    cert.signature = mldsaSign(cert.hash, KP[A].privateKey);
    expect(verifyCertificate(cert, getKey, 3).valid).toBe(false);
    expect(verifyCertificate(cert, getKey, 3).error).toMatch(/Ack batch_hash mismatch/);
  });

  test("a certificate naming a parent twice, or whose batch is another round's or author's, is refused", () => {
    const dup = [X[0], X[0], X[1]];
    const b = createBatch(R_STAR, A, [], KP[A].privateKey, dup);
    const cert = createCertificate(R_STAR, A, b, acksFor(b, [A, B, C]), dup, KP[A].privateKey);
    expect(verifyCertificate(cert, getKey, 3).error).toMatch(/parent twice/);

    const b2 = createBatch(R_STAR + 2, A, [], KP[A].privateKey, X);
    const c2 = { ...createCertificate(R_STAR + 2, A, b2, acksFor(b2, [A, B, C]), X, KP[A].privateKey), round: R_STAR + 4 };
    c2.hash = certHashOf(c2.round, c2.author_node_id, c2.batch.hash);
    c2.signature = mldsaSign(c2.hash, KP[A].privateKey);
    expect(verifyCertificate(c2, getKey, 3).error).toMatch(/round or author/);
  });

  test("the first bound round is R* exactly: R* - 1 is main's, R* is bound (no round early or late)", () => {
    const early = createBatch(R_STAR - 1, A, [], KP[A].privateKey, X);
    expect(early.hash).toBe(mainBatchHash(R_STAR - 1, A, []));
    expect("parent_hashes" in early).toBe(false);
    const c1 = createCertificate(R_STAR - 1, A, early, acksFor(early, [A, B, C]), Y, KP[A].privateKey);
    expect(verifyCertificate(c1, getKey, 3).valid).toBe(true);            // main's: parents not covered yet
    const onTime = createBatch(R_STAR, A, [], KP[A].privateKey, X);
    expect(onTime.hash).toBe(batchHashOf(R_STAR, A, [], X, true, onTime.created_at));
    // An unbound batch at R* is refused, inside a certificate too.
    const unbound = { round: R_STAR, author_node_id: A, txs: [], hash: mainBatchHash(R_STAR, A, []), signature: null };
    unbound.signature = mldsaSign(unbound.hash, KP[A].privateKey);
    expect(verifyBatch(unbound, KP[A].publicKey).valid).toBe(false);
    const forgedCert = { round: R_STAR, author_node_id: A, batch: unbound, acknowledgments: acksFor(unbound, [A, B, C]), parent_hashes: X, timestamp: T + 1 };
    forgedCert.hash = certHashOf(forgedCert.round, forgedCert.author_node_id, forgedCert.batch.hash);
    forgedCert.signature = mldsaSign(forgedCert.hash, KP[A].privateKey);
    expect(verifyCertificate(forgedCert, getKey, 3).valid).toBe(false);
  });
});

// ── the acker and the proposer, on a real narwhal ─────────────────────────────

const SELF = A;
function build({ activation = 1, seedRounds = 0, nodeCount = 4, seed = null } = {}) {
  if (activation == null) delete process.env[ENV]; else process.env[ENV] = String(activation);
  const dag = initDAG({ inMemory: true });
  for (const id of IDS) dag.saveNode({ node_id: id, name: id, public_key: KP[id].publicKey, status: "active", registered_at: 1767225600000 });
  dag.saveCommitteeRotation({
    rotation_number: 1, effective_round: 1,
    committee: IDS.map((id) => ({ node_id: id, public_key: KP[id].publicKey })),
    prev_rotation: 0, signer_node_ids: [], signatures: [], payload_hash: "test-parents-bound", committed_at: 1767225600000,
  });
  const sent = { acks: [], batches: [], certs: [] };
  const network = {
    TOPICS: { MEMPOOL: "m", CERTIFICATES: "c", CONSENSUS: "x" },
    publish: (topic, buf) => {
      if (topic === "x") sent.acks.push(deserializeBatchAck(decode("BatchAck", buf)));
      if (topic === "m") sent.batches.push(deserializeBatch(decode("Batch", buf)));
      if (topic === "c") sent.certs.push(deserializeCertificate(decode("Certificate", buf)));
    },
    authorizedPeers: () => ({}),
  };
  // Rounds 1..seedRounds: B, C, D certificates on each other (a quorum of 4 is 3).
  const byRound = new Map();
  let prev = [];
  for (let r = 1; r <= seedRounds; r++) {
    const cs = [B, C, D].map((id) => mkCert(r, id, prev.map((c) => c.hash)));
    cs.forEach((c) => dag.saveCertificate(c));
    byRound.set(r, cs);
    prev = cs;
  }
  if (seed) seed({ dag, byRound });
  const narwhal = createNarwhal({
    dag, mempool: createMempool({ dag }), network,
    config: { nodeId: SELF, nodeRegisteredId: SELF, nodePrivateKey: KP[SELF].privateKey, nodePublicKey: KP[SELF].publicKey },
    getNodeKey: getKey,
    getNodeCount: () => nodeCount,
    getCommittee: (r) => getActiveCommittee(dag, r != null ? r : 1),
    onCommit: () => { }, onCertSaved: () => { },
  });
  return { dag, narwhal, sent, byRound };
}
function mkCert(round, author, parents, ackers = [B, C, D]) {
  const b = createBatch(round, author, [], KP[author].privateKey, parents, BATCH_T);
  return createCertificate(round, author, b, acksFor(b, ackers), parents, KP[author].privateKey);
}
// One time for every helper-made batch, so a batch made twice is the same batch.
const BATCH_T = nowMs();
const batchBuf = (round, author, parents, txs = [], t = BATCH_T) => encode("Batch", serializeBatch(createBatch(round, author, txs, KP[author].privateKey, parents, t)));
const certBuf = (c) => encode("Certificate", serializeCertificate(c));
const flush = () => new Promise((r) => setImmediate(r));

describe("from the records round a batch or certificate of too many fields is refused before it is decoded", () => {
  const { messageProblem } = require(path.join(SRC, "consensus", "certificate"));
  const { countFields } = require(path.join(SRC, "network", "proto"));
  const cert = (round, more = {}, batch = {}) => encode("Certificate", { round, authorNodeId: A, batch: { round, authorNodeId: A, ...batch }, ...more });
  const many = (n) => Array(n).fill({});
  beforeEach(() => { process.env[ENV] = String(R_STAR); });

  test("fields are counted at every level", () => {
    // round, author, batch (round, author, two records of one and two fields), one ack of one field, one parent
    const buf = cert(3, { acknowledgments: [{ ackerNodeId: "x" }], parentHashes: [Buffer.from("p")] }, { txs: [{ txId: "a" }, { txId: "b", txType: "c" }] });
    expect(countFields("Certificate", buf)).toEqual({ fields: 13, first: 3 });
    expect(countFields("Batch", encode("Batch", { round: 5, txs: [{ prev: ["a", "b"] }] }))).toEqual({ fields: 4, first: 5 });
    expect(countFields("Certificate", buf, 4).fields).toBe(5);
    expect(() => countFields("Certificate", buf.subarray(0, buf.length - 1))).toThrow();
  });

  test.each([
    ["records", (r) => cert(r, {}, { txs: many(100001) })],
    ["acks", (r) => cert(r, { acknowledgments: many(100001) })],
    ["parents", (r) => cert(r, { parentHashes: Array(100001).fill(Buffer.alloc(0)) })],
    ["fields it does not know", (r) => Buffer.concat([cert(r), Buffer.alloc(200002, Buffer.from([0x78, 0x01]))])],
  ])("%s", (_name, make) => {
    expect(messageProblem("Certificate", make(R_STAR), 1)).toMatch(/more than 100000 fields/);
    // An older round is read as before, until the records round is 100 rounds back.
    expect(messageProblem("Certificate", make(R_STAR - 2), R_STAR + 99)).toBeNull();
    expect(messageProblem("Certificate", make(R_STAR - 2), R_STAR + 100)).toMatch(/more than 100000 fields/);
    delete process.env[ENV];
    expect(messageProblem("Certificate", make(R_STAR), 1e6)).toBeNull();
  });

  test("what cannot be read is refused, and what a batch may hold always passes", () => {
    const whole = cert(R_STAR, {}, { txs: many(120000) });
    expect(messageProblem("Certificate", whole.subarray(0, whole.length - 1))).toMatch(/cannot be read/);
    const parents = [fakeHash(1), fakeHash(2), fakeHash(3)];
    const small = (n, prev = []) => Array.from({ length: n }, (_, i) => ({ tx_id: `t${i}`, tx_type: "X", timestamp: T, prev, data: {}, signature: "00" }));
    const judged = (txs) => { const b = createBatch(R_STAR, A, txs, KP[A].privateKey, parents); return [verifyBatch(b, getKey(A)).error || "ok", messageProblem("Batch", encode("Batch", serializeBatch(b)))]; };
    expect(judged(small(7142))).toEqual(["ok", null]);
    expect(judged(small(7143))[0]).toMatch(/too many records/);
    expect(judged(small(2, Array(16).fill("p")))).toEqual(["ok", null]);
    expect(judged(small(2, Array(17).fill("p")))[0]).toMatch(/no valid prev list/);
    expect(judged(small(2173, Array(16).fill("p")))).toEqual(["ok", null]);
    expect(judged(small(2174, Array(16).fill("p")))[0]).toMatch(/too many records/);
  });

  test("a node takes neither in, by gossip or by catch-up", async () => {
    const { narwhal } = build();
    narwhal.start();
    await narwhal.handleIncomingCertificate(cert(R_STAR, {}, { txs: many(100001) }));
    expect(narwhal.stats().metrics.messages_unreadable).toBe(1);
    narwhal.handleIncomingBatch(encode("Batch", { round: R_STAR, authorNodeId: A, txs: many(100001) }));
    expect(narwhal.stats().metrics.messages_unreadable).toBe(2);
    narwhal.stop();
  });
});

describe("an honest acker signs at most one parent set per (round, author)", () => {
  test("two batches of one author and round with different parents: only the first is acked", async () => {
    const fx = build({ seedRounds: 4 });
    fx.narwhal.start(); fx.narwhal.exitSyncMode(0);
    const r = 5;
    const [pb, pc, pd] = fx.byRound.get(4).map((c) => c.hash);
    fx.narwhal.handleIncomingBatch(batchBuf(r, B, [pb, pc, pd]));
    fx.narwhal.handleIncomingBatch(batchBuf(r, B, [pb, pc]));        // another parent set, still a quorum
    fx.narwhal.handleIncomingBatch(batchBuf(r, B, [pb, pc, pd], [tx(9)]));   // other records
    await flush();
    const first = createBatch(r, B, [], KP[B].privateKey, [pb, pc, pd], BATCH_T).hash;
    const signed = fx.sent.acks.filter((a) => a.acker_node_id === SELF);
    expect(signed.map((a) => a.batch_hash)).toEqual([first]);
    expect(fx.dag.getSeenVote(r, B).batch_hash).toBe(first);
    expect(fx.narwhal.stats().metrics.equivocation_refused).toBe(2);
    fx.narwhal.stop();
  });

  test("parent sets the network would refuse are not signed and leave no vote behind", async () => {
    const fx = build({ seedRounds: 4 });
    fx.narwhal.start(); fx.narwhal.exitSyncMode(0);
    const r4 = fx.byRound.get(4).map((c) => c.hash);
    const r3 = fx.byRound.get(3).map((c) => c.hash);
    // A second round-4 certificate of B (other records): two stored certificates of one author.
    const b2 = createBatch(4, B, [tx(11)], KP[B].privateKey, r3);
    const second = createCertificate(4, B, b2, acksFor(b2, [B, C, D]), r3, KP[B].privateKey);
    fx.dag.saveCertificate(second);
    const bAt4 = fx.byRound.get(4)[0];
    expect(bAt4.author_node_id).toBe(B);
    const cases = [
      [B, [r4[0]]],                              // short of the quorum
      [C, [r4[0], r4[1], r3[2]]],               // a parent of the wrong round
      [D, [bAt4.hash, second.hash, r4[1]]],     // two certificates of one author
      [B, [r4[0], r4[0], r4[1]]],               // a parent twice
      [C, [...r4, fakeHash(1), fakeHash(2)]],   // more parents than nodes
    ];
    for (const [author, parents] of cases) {
      fx.narwhal.handleIncomingBatch(batchBuf(5, author, parents));
      expect(fx.dag.getSeenVote(5, author)).toBeFalsy();
    }
    await flush();
    expect(fx.sent.acks.filter((a) => a.acker_node_id === SELF)).toEqual([]);
    expect(fx.narwhal.stats().metrics.batches_rejected_parents).toBe(cases.length);
    // Nothing recorded, so the same authors' valid batches are still signed.
    fx.narwhal.handleIncomingBatch(batchBuf(5, B, r4));
    await flush();
    expect(fx.sent.acks.filter((a) => a.acker_node_id === SELF)).toHaveLength(1);
    fx.narwhal.stop();
  });

  test("a batch naming a parent not stored yet is held, signed once the parent lands, and shown to the back-fill", async () => {
    const fx = build({ seedRounds: 3 });
    fx.narwhal.start(); fx.narwhal.exitSyncMode(0);
    const r3 = fx.byRound.get(3).map((c) => c.hash);
    const late = mkCert(4, D, r3);                       // not delivered yet
    const p4 = [B, C].map((id) => mkCert(4, id, r3));
    for (const c of p4) await fx.narwhal.handleIncomingCertificate(certBuf(c));
    const parents = [...p4.map((c) => c.hash), late.hash];
    fx.narwhal.handleIncomingBatch(batchBuf(5, B, parents));
    await flush();
    expect(fx.sent.acks.filter((a) => a.acker_node_id === SELF)).toEqual([]);
    expect(fx.dag.getSeenVote(5, B)).toBeFalsy();
    expect(fx.narwhal.stats().metrics.batches_parked_parents).toBe(1);
    expect(fx.narwhal.oldestPendingCert()).toEqual(expect.objectContaining({ round: 5 }));

    await fx.narwhal.handleIncomingCertificate(certBuf(late));
    await flush();
    const want = createBatch(5, B, [], KP[B].privateKey, parents, BATCH_T).hash;
    expect(fx.sent.acks.filter((a) => a.acker_node_id === SELF).map((a) => a.batch_hash)).toEqual([want]);
    expect(fx.dag.getSeenVote(5, B).batch_hash).toBe(want);
    expect(fx.narwhal.stats().metrics.batches_unparked).toBe(1);
    fx.narwhal.stop();
  });

  test("held batches are bounded: one per (round, author), the first one kept", async () => {
    const fx = build({ seedRounds: 3 });
    fx.narwhal.start(); fx.narwhal.exitSyncMode(0);
    const missing = [fakeHash("m1"), fakeHash("m2"), fakeHash("m3")];
    fx.narwhal.handleIncomingBatch(batchBuf(4, B, missing));
    fx.narwhal.handleIncomingBatch(batchBuf(4, B, [fakeHash("m4"), ...missing.slice(1)]));    // the author's second batch
    fx.narwhal.handleIncomingBatch(batchBuf(4, B, missing));                                 // the first again: no new entry
    await flush();
    const st = fx.narwhal.stats();
    expect(st.batchesAwaitingParents).toBe(1);
    expect(st.metrics.batches_parked_parents).toBe(1);
    expect(st.metrics.equivocation_refused).toBe(1);
    expect(fx.dag.getSeenVote(4, B)).toBeFalsy();
    fx.narwhal.stop();
  });

  test("before the activation an acker signs as main does, whatever the batch names", async () => {
    const fx = build({ activation: null, seedRounds: 3 });
    fx.narwhal.start(); fx.narwhal.exitSyncMode(0);
    fx.narwhal.handleIncomingBatch(batchBuf(4, B, [fakeHash("unused")]));
    await flush();
    expect(fx.sent.acks.filter((a) => a.acker_node_id === SELF)).toHaveLength(1);
    expect(fx.narwhal.stats().metrics.batches_rejected_parents).toBe(0);
    fx.narwhal.stop();
  });
});

describe("the proposer from the activation", () => {
  test("its batch names a parent quorum, its certificate names exactly those parents", async () => {
    const fx = build({ seedRounds: 4 });
    fx.narwhal.start(); fx.narwhal.exitSyncMode(0);
    await new Promise((r) => setTimeout(r, 30));
    const mine = fx.sent.batches.filter((b) => b.author_node_id === SELF);
    expect(mine).toHaveLength(1);
    const b = mine[0];
    expect(b.round).toBe(5);
    expect([...b.parent_hashes].sort()).toEqual(fx.byRound.get(4).map((c) => c.hash).sort());
    // A late round-4 certificate arrives before the acks: the certificate still names the batch's parents.
    fx.dag.saveCertificate(mkCert(4, SELF, fx.byRound.get(3).map((c) => c.hash)));
    for (const id of [B, C]) {
      fx.narwhal.handleIncomingAck(encode("BatchAck", serializeBatchAck(createBatchAck(b.hash, id, nowMs(), KP[id].privateKey))));
    }
    await flush();
    const cert = fx.dag.getCertificateByAuthorRound(SELF, 5);
    expect(cert).toBeTruthy();
    expect([...cert.parent_hashes].sort()).toEqual([...b.parent_hashes].sort());
    expect(verifyCertificate(cert, getKey, 3).valid).toBe(true);
    fx.narwhal.stop();
  });

  test("a late ack for its batch after the round moved on seals nothing (no stale batch under the new round)", async () => {
    const fx = build({ seedRounds: 4 });
    fx.narwhal.start(); fx.narwhal.exitSyncMode(0);
    await new Promise((r) => setTimeout(r, 30));
    const b = fx.sent.batches.find((x) => x.author_node_id === SELF);
    expect(b.round).toBe(5);
    // The round completes on B, C and D without this node's certificate; it moves on once its own wait runs out.
    const wait = jest.spyOn(CONSENSUS, "PARENT_WAIT_MS", "get").mockReturnValue(40);
    const p4 = fx.byRound.get(4).map((c) => c.hash);
    for (const id of [B, C, D]) await fx.narwhal.handleIncomingCertificate(certBuf(mkCert(5, id, p4)));
    expect(fx.narwhal.currentRound()).toBe(5);
    await new Promise((r) => setTimeout(r, 80));
    wait.mockRestore();
    expect(fx.narwhal.currentRound()).toBe(6);
    expect(() => {
      for (const id of [B, C]) fx.narwhal.handleIncomingAck(encode("BatchAck", serializeBatchAck(createBatchAck(b.hash, id, nowMs(), KP[id].privateKey))));
    }).not.toThrow();
    await flush();
    expect(fx.dag.getCertificateByAuthorRound(SELF, 6)).toBeFalsy();
    expect(fx.dag.getCertificateByAuthorRound(SELF, 5)).toBeFalsy();
    fx.narwhal.stop();
  });

  test("after a restart in the same round it sends the same batch again (peers that hold it refuse any other)", async () => {
    const fx = build({ seedRounds: 4 });
    fx.narwhal.start(); fx.narwhal.exitSyncMode(0);
    await new Promise((r) => setTimeout(r, 30));
    const before = fx.sent.batches.filter((b) => b.author_node_id === SELF);
    expect(before).toHaveLength(1);
    fx.narwhal.stop();
    // A round-4 certificate lands while it is down: a fresh batch would name other parents.
    fx.dag.saveCertificate(mkCert(4, SELF, fx.byRound.get(3).map((c) => c.hash)));
    const again = createNarwhal({
      dag: fx.dag, mempool: createMempool({ dag: fx.dag }),
      network: { TOPICS: { MEMPOOL: "m", CERTIFICATES: "c", CONSENSUS: "x" }, publish: (t, buf) => { if (t === "m") fx.sent.batches.push(deserializeBatch(decode("Batch", buf))); }, authorizedPeers: () => ({}) },
      config: { nodeId: SELF, nodeRegisteredId: SELF, nodePrivateKey: KP[SELF].privateKey, nodePublicKey: KP[SELF].publicKey },
      getNodeKey: getKey, getNodeCount: () => 4,
      getCommittee: (r) => getActiveCommittee(fx.dag, r != null ? r : 1),
      onCommit: () => { }, onCertSaved: () => { },
    });
    again.start(); again.exitSyncMode(0);
    await new Promise((r) => setTimeout(r, 30));
    const after = fx.sent.batches.filter((b) => b.author_node_id === SELF);
    expect(after).toHaveLength(2);
    expect(after[1].round).toBe(before[0].round);
    expect(after[1].hash).toBe(before[0].hash);
    expect(again.stats().metrics.own_batches_resent).toBe(1);
    again.stop();
  });
});

describe("the proposer waits a little for a member still producing", () => {
  beforeEach(() => jest.useFakeTimers({ doNotFake: ["setImmediate", "queueMicrotask", "nextTick"] }));
  afterEach(() => jest.useRealTimers());

  function withLateD() {
    // Rounds 1..3 full (B, C, D); round 4 has A, B and C (a quorum), D's is on its way.
    let lateD = null;
    const fx = build({
      seedRounds: 3,
      seed: ({ dag, byRound }) => {
        const r3 = byRound.get(3).map((c) => c.hash);
        for (const id of [A, B, C]) dag.saveCertificate(mkCert(4, id, r3));
        lateD = mkCert(4, D, r3);
      },
    });
    return { fx, lateD };
  }

  test("its batch goes out with the late certificate once it lands", async () => {
    const { fx, lateD } = withLateD();
    fx.narwhal.start(); fx.narwhal.exitSyncMode(0);
    await jest.advanceTimersByTimeAsync(10);
    expect(fx.sent.batches.filter((b) => b.author_node_id === SELF)).toHaveLength(0);
    expect(fx.narwhal.stats().metrics.batches_waiting_late_parent).toBe(1);
    await fx.narwhal.handleIncomingCertificate(certBuf(lateD));
    await jest.advanceTimersByTimeAsync(10);
    const mine = fx.sent.batches.filter((b) => b.author_node_id === SELF);
    expect(mine).toHaveLength(1);
    expect(mine[0].round).toBe(5);
    expect(mine[0].parent_hashes).toHaveLength(4);
    expect(mine[0].parent_hashes).toContain(lateD.hash);
    fx.narwhal.stop();
  });

  test("without it, the batch goes out on the quorum when the wait runs out", async () => {
    const { fx } = withLateD();
    fx.narwhal.start(); fx.narwhal.exitSyncMode(0);
    await jest.advanceTimersByTimeAsync(10);
    expect(fx.sent.batches.filter((b) => b.author_node_id === SELF)).toHaveLength(0);
    await jest.advanceTimersByTimeAsync(2100);
    const mine = fx.sent.batches.filter((b) => b.author_node_id === SELF);
    expect(mine).toHaveLength(1);
    expect(mine[0].round).toBe(5);
    expect(mine[0].parent_hashes).toHaveLength(3);
    expect(fx.narwhal.stats().metrics.batches_waiting_late_parent).toBe(1);
    fx.narwhal.stop();
  });
});

describe("from the activation one batch makes one certificate, whichever acks it carries", () => {
  beforeEach(() => { process.env[ENV] = String(R_STAR); });
  const X = [fakeHash("x1"), fakeHash("x2"), fakeHash("x3")];

  test("certificates sealed on different ack quorums of one batch share one hash and the batch's time", () => {
    const b = createBatch(R_STAR + 2, A, [tx(7)], KP[A].privateKey, X, T + 5000);
    const acks = acksFor(b, [A, B, C, D]);
    const one = createCertificate(R_STAR + 2, A, b, [acks[0], acks[1], acks[2]], X, KP[A].privateKey);
    const two = createCertificate(R_STAR + 2, A, b, [acks[1], acks[2], acks[3]], X, KP[A].privateKey);
    expect(one.hash).toBe(two.hash);
    expect(one.hash).toBe(certHashOf(R_STAR + 2, A, b.hash));
    expect([one.timestamp, two.timestamp]).toEqual([T + 5000, T + 5000]);
    expect(verifyCertificate(one, getKey, 3).valid).toBe(true);
    expect(verifyCertificate(two, getKey, 3).valid).toBe(true);
  });

  test("a certificate whose time is not the one its acks signed is refused", () => {
    const b = createBatch(R_STAR + 2, A, [], KP[A].privateKey, X, T + 5000);
    const cert = createCertificate(R_STAR + 2, A, b, acksFor(b, [A, B, C]), X, KP[A].privateKey);
    const moved = { ...cert, timestamp: cert.timestamp + 60000 };
    expect(verifyCertificate(moved, getKey, 3)).toEqual({ valid: false, error: "Batch invalid: Batch hash mismatch" });
  });

  test("the time travels on the batch and once on the certificate", () => {
    const b = createBatch(R_STAR, A, [tx(8)], KP[A].privateKey, X, T + 7000);
    const back = deserializeBatch(decode("Batch", encode("Batch", serializeBatch(b))));
    expect(back.created_at).toBe(T + 7000);
    expect(verifyBatch(back, KP[A].publicKey).valid).toBe(true);
    const cert = createCertificate(R_STAR, A, b, acksFor(b, [A, B, C]), X, KP[A].privateKey);
    expect("created_at" in cert.batch).toBe(false);
    const wire = decode("Certificate", encode("Certificate", serializeCertificate(cert)));
    expect(Number(wire.batch.createdAt || 0)).toBe(0);
    const got = deserializeCertificate(wire);
    expect(got.timestamp).toBe(T + 7000);
    expect("created_at" in got.batch).toBe(false);
    expect(verifyCertificate(got, getKey, 3).valid).toBe(true);
  });

  test("a bound batch without a valid time is not made", () => {
    expect(() => createBatch(R_STAR, A, [], KP[A].privateKey, X, 0)).toThrow(/positive integer ms/);
    expect(() => createBatch(R_STAR, A, [], KP[A].privateKey, X, 1.5)).toThrow(/positive integer ms/);
  });
});

describe("an acker signs a batch only if its time is not too far ahead of its own clock", () => {
  test("a batch timed beyond the limit is not signed and leaves no vote; one within it is signed", async () => {
    const fx = build({ seedRounds: 4 });
    fx.narwhal.start(); fx.narwhal.exitSyncMode(0);
    const parents = fx.byRound.get(4).map((c) => c.hash);
    fx.narwhal.handleIncomingBatch(batchBuf(5, B, parents, [], nowMs() + BATCH_TIME_MAX_AHEAD_MS + 60000));
    await flush();
    expect(fx.sent.acks.filter((a) => a.acker_node_id === SELF)).toHaveLength(0);
    expect(fx.narwhal.stats().metrics.batches_rejected_time).toBe(1);
    expect(fx.dag.getSeenVote(5, B)).toBeFalsy();

    const ok = createBatch(5, B, [], KP[B].privateKey, parents, nowMs() - 600000);   // old is fine
    fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(ok)));
    await flush();
    expect(fx.sent.acks.filter((a) => a.acker_node_id === SELF).map((a) => a.batch_hash)).toEqual([ok.hash]);
    fx.narwhal.stop();
  });

  test("two nodes given the two certificates of one batch in opposite orders hold the same certificate", async () => {
    const run = async (first, second) => {
      const fx = build({ seedRounds: 4 });
      fx.narwhal.start(); fx.narwhal.exitSyncMode(0);
      await fx.narwhal.handleIncomingCertificate(certBuf(first));
      await fx.narwhal.handleIncomingCertificate(certBuf(second));
      const held = fx.dag.getCertificatesByRound(5).filter((c) => c.author_node_id === B);
      fx.narwhal.stop();
      return held.map((c) => `${c.hash}:${c.timestamp}`);
    };
    const parents = build({ seedRounds: 4 }).byRound.get(4).map((c) => c.hash);
    const b = createBatch(5, B, [], KP[B].privateKey, parents, BATCH_T);
    const acks = acksFor(b, [A, B, C, D]);
    const v1 = createCertificate(5, B, b, [acks[0], acks[1], acks[2]], parents, KP[B].privateKey);
    const v2 = createCertificate(5, B, b, [acks[1], acks[2], acks[3]], parents, KP[B].privateKey);
    const onB = await run(v1, v2);
    const onC = await run(v2, v1);
    expect(onB).toHaveLength(1);
    expect(onB).toEqual(onC);
  });
});

describe("a restart never signs a batch whose earlier vote was pruned", () => {
  const lateBatchAcked = async (floor) => {
    const fx = build({ seedRounds: 4, seed: ({ dag }) => { if (floor) dag.setConsensusMeta("narwhal_votes_floor", floor); } });
    fx.narwhal.start(); fx.narwhal.exitSyncMode(0);
    expect(fx.narwhal.currentRound()).toBe(5);
    fx.narwhal.handleIncomingBatch(batchBuf(4, B, fx.byRound.get(3).map((c) => c.hash)));   // late, within the horizon
    await flush();
    const acked = fx.sent.acks.filter((a) => a.acker_node_id === SELF).length;
    fx.narwhal.stop();
    return acked;
  };

  test("a batch below the stored votes floor is refused, even within the late-batch horizon", async () => {
    expect(await lateBatchAcked(5)).toBe(0);
  });

  test("control: with no stored floor the same late batch is signed", async () => {
    expect(await lateBatchAcked(0)).toBe(1);
  });
});
