/**
 * @file tests/consensus/accepted-record-restart.test.js
 * @description A record this node accepted and cut into its own batch is kept
 * when the node stops before the batch is certified: it is batched again after
 * the restart. A record that is already settled or sealed is not sent twice.
 * The same holds from the deterministic-commit activation, and across it.
 * Runs on SQLite, and on Postgres when TIP_CONFORMANCE_PG=1.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");

const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto, generateMLDSAKeypair, shake256, computeTxId } = require(path.join(SHARED, "crypto"));
const { initDAG, initDAGAsync } = require(path.join(SRC, "dag"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { createNarwhal } = require(path.join(SRC, "consensus", "narwhal"));
const { createBatch, createBatchAck, createCertificate } = require(path.join(SRC, "consensus", "certificate"));
const { nowMs } = require(path.join(SHARED, "time"));
const { serializeCertificate, deserializeBatch } = require(path.join(SRC, "consensus", "certificate-codec"));
const { loadTypes, encode, decode } = require(path.join(SRC, "network", "proto"));
const { getActiveCommittee } = require(path.join(SRC, "consensus", "participants"));

const SELF = "tip://node/self";
const B = "tip://node/peerB";
const C = "tip://node/peerC";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let kp;
const dirs = [];

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
  kp = Object.fromEntries([SELF, B, C].map((id) => [id, generateMLDSAKeypair()]));
});
afterAll(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });

function record(i) {
  const body = { tx_type: "REGISTER_CONTENT", timestamp: 1767225600000 + i, prev: [], data: { ctid: `tip://content/restart-${i}`, content_hash: shake256(`restart-${i}`), seq: i } };
  body.tx_id = computeTxId(body);
  return body;
}

// Each store gives a database that can be opened again: opening it twice is a restart.
const STORES = [["sqlite", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-restart-"));
  dirs.push(dir);
  return async () => initDAG({ dbPath: path.join(dir, "tip.db") });
}]];

if (process.env.TIP_CONFORMANCE_PG === "1") {
  const { randomBytes } = require("crypto");
  const { pg } = require("../../knexfile");
  const admin = require("knex")(pg);
  const schemas = [];
  STORES.push(["knex-pg", async () => {
    const schema = `tip_restart_${randomBytes(8).toString("hex")}`;
    await admin.schema.createSchema(schema);
    schemas.push(schema);
    return async () => {
      const dag = await initDAGAsync({ dbDriver: "postgres", dbUrl: { ...pg.connection, options: `-c search_path=${schema}` } });
      // Startup can fall back to memory if the adapter fails to load.
      expect(dag._store.knex).toBeDefined();
      return dag;
    };
  }]);
  afterAll(async () => {
    for (const schema of schemas) await admin.schema.dropSchema(schema, true);
    await admin.destroy();
  });
}

/** One node on one database. boot() again is a restart. */
async function node(makeStore) {
  const open = await makeStore();
  let first = true;
  return async function boot() {
    const dag = await open();
    if (first) {
      first = false;
      for (const id of [SELF, B, C]) dag.saveNode({ node_id: id, name: id, public_key: kp[id].publicKey, status: "active", registered_at: 1767225600000 });
      dag.saveCommitteeRotation({
        rotation_number: 1, effective_round: 1,
        committee: [SELF, B, C].map((id) => ({ node_id: id, public_key: kp[id].publicKey })),
        prev_rotation: 0, signer_node_ids: [], signatures: [], payload_hash: "test-restart", committed_at: 1767225600000,
      });
    }
    const sent = [];
    const mempool = createMempool(dag, { nodeId: SELF });
    const narwhal = createNarwhal({
      dag, mempool,
      network: {
        TOPICS: { MEMPOOL: "tip/mempool", CERTIFICATES: "tip/certificates", CONSENSUS: "tip/consensus" },
        publish: (topic, buf) => { if (topic === "tip/mempool") sent.push(deserializeBatch(decode("Batch", buf))); },
        authorizedPeers: () => ({ [B]: { publicKey: kp[B].publicKey }, [C]: { publicKey: kp[C].publicKey } }),
      },
      config: { nodeId: SELF, nodeRegisteredId: SELF, nodePrivateKey: kp[SELF].privateKey, nodePublicKey: kp[SELF].publicKey },
      getNodeKey: (id) => dag.getNode(id)?.public_key || null,
      getNodeCount: () => 3,
      getCommittee: (round) => getActiveCommittee(dag, round != null ? round : narwhal.currentRound()),
      onCommit: () => {}, onCertSaved: () => {},
    });
    return {
      dag, mempool, narwhal,
      sent,
      sentIn: (id) => sent.some((b) => b.txs.some((t) => t.tx_id === id)),
      /** Where a client's record is now: still queued, in a batch this process sent, rejected, or lost. */
      state(id) {
        if (mempool.has(id)) return "queued";
        if (sent.some((b) => b.txs.some((t) => t.tx_id === id))) return "batched";
        return dag.getTxRejection(id) ? "rejected" : "lost";
      },
      async down() { narwhal.stop(); await dag.flush(); dag.close(); },
    };
  };
}

/** The process dies the moment the records of a batch leave the stored queue: nothing after that is written. */
function dieAsRecordsLeaveTheQueue(n) {
  const { dag } = n;
  const remove = dag.deleteMempoolTxs;
  n.died = false;
  dag.deleteMempoolTxs = (ids) => {
    remove(ids);
    n.died = true;
    for (const write of ["setConsensusMeta", "saveMempoolTx", "saveCertificate", "deleteMempoolTxs"]) dag[write] = () => {};
  };
}

/** The process dies when the batch is stored and its records are still in the stored queue: they are in both places. */
function dieWithTheRecordsInBothPlaces(n) {
  const { dag } = n;
  n.died = false;
  dag.deleteMempoolTxs = () => {
    n.died = true;
    for (const write of ["setConsensusMeta", "saveMempoolTx", "saveCertificate", "deleteMempoolTxs"]) dag[write] = () => {};
  };
}

const ids = (txs) => txs.map((t) => t.tx_id);
/** Where the store alone has the records: in the queue, and in the own batch. */
const stored = (n) => ({ queue: ids(n.dag.getMempoolTxs()), batch: ids(JSON.parse(n.dag.getConsensusMeta("narwhal_own_batch")).txs) });
/** Every record in the batches this process sent; a batch published again counts once. */
const batchedIds = (n) => [...new Map(n.sent.map((b) => [b.hash, b])).values()].flatMap((b) => ids(b.txs));

async function batchedRecord(boot, i) {
  const n = await boot();
  const tx = record(i);
  expect(n.mempool.add(tx).added).toBe(true);
  n.narwhal.start();
  n.narwhal.exitSyncMode(999);
  for (let k = 0; k < 40 && !n.sentIn(tx.tx_id); k++) await sleep(50);
  expect(n.sentIn(tx.tx_id)).toBe(true);      // drained into the node's own batch
  expect(n.mempool.has(tx.tx_id)).toBe(false);
  return { n, tx };
}

describe.each(STORES)("records of an uncertified own batch survive a restart (%s)", (_store, makeStore) => {
  test("control: a record still queued at the restart is restored", async () => {
    const boot = await node(makeStore);
    const a = await boot();
    const tx = record(1);
    a.mempool.add(tx);
    await a.down();
    const b = await boot();
    expect(b.state(tx.tx_id)).toBe("queued");
    await b.down();
  }, 20000);

  test.each([["at the same round", 999], ["at a later round", 1400]])("a record in the node's own uncertified batch is batched again after a restart %s", async (_l, peerRound) => {
    const boot = await node(makeStore);
    const { n, tx } = await batchedRecord(boot, peerRound);
    await n.down();                                   // no certificate was ever sealed
    const b = await boot();
    b.narwhal.start();
    b.narwhal.exitSyncMode(peerRound);
    for (let k = 0; k < 40 && !b.sentIn(tx.tx_id); k++) await sleep(50);
    const s = b.state(tx.tx_id);
    await b.down();
    expect(s).toBe("batched");
  }, 20000);

  test("a node that dies while it cuts the batch keeps the record", async () => {
    const boot = await node(makeStore);
    const a = await boot();
    const tx = record(5);
    a.mempool.add(tx);
    dieAsRecordsLeaveTheQueue(a);
    a.narwhal.start();
    a.narwhal.exitSyncMode(999);
    for (let k = 0; k < 40 && !a.died; k++) await sleep(50);
    expect(a.died).toBe(true);
    await a.down();
    const b = await boot();
    b.narwhal.start();
    const s = b.state(tx.tx_id);
    await b.down();
    expect(s).toBe("queued");
  }, 20000);

  test.each([["the same round", 999], ["a later round", 1400]])("records in both the stored queue and the stored batch are kept once, back in %s", async (_l, peerRound) => {
    const boot = await node(makeStore);
    const a = await boot();
    const want = ids([41, 42, 43].map((i) => { const tx = record(i); a.mempool.add(tx); return tx; }));
    dieWithTheRecordsInBothPlaces(a);
    a.narwhal.start();
    a.narwhal.exitSyncMode(999);
    for (let k = 0; k < 40 && !a.died; k++) await sleep(50);
    await a.down();
    const b = await boot();
    expect(stored(b)).toEqual({ queue: want, batch: want });   // the crash left two copies
    b.narwhal.start();
    const queued = ids(b.mempool.getAll());
    b.narwhal.exitSyncMode(peerRound);
    for (let k = 0; k < 40 && !b.sentIn(want[2]); k++) await sleep(50);
    const got = { queued, batched: batchedIds(b), left: b.mempool.size() };
    await b.down();
    const c = await boot();
    const onDisk = stored(c);
    await c.down();
    expect(got).toEqual({ queued: want, batched: want, left: 0 });
    expect(onDisk).toEqual({ queue: [], batch: want });
  }, 20000);

  test("a node that stops during a sync keeps the record of its uncertified batch", async () => {
    const boot = await node(makeStore);
    const { n, tx } = await batchedRecord(boot, 3);
    n.narwhal.enterSyncMode();
    await n.down();
    const b = await boot();
    b.narwhal.start();
    const s = b.state(tx.tx_id);
    await b.down();
    expect(s).toBe("queued");
  }, 20000);

  test("the first-in order is kept, and a second restart loses nothing", async () => {
    const boot = await node(makeStore);
    const a = await boot();
    const txs = [11, 12, 13].map(record);
    for (const t of txs) a.mempool.add(t);
    a.narwhal.start();
    a.narwhal.exitSyncMode(999);
    for (let k = 0; k < 40 && !a.sentIn(txs[2].tx_id); k++) await sleep(50);
    await a.down();
    const b = await boot();
    b.narwhal.start();
    const order = b.mempool.getAll().map((t) => t.tx_id);
    await b.down();
    expect(order).toEqual(txs.map((t) => t.tx_id));
    const c = await boot();
    c.narwhal.start();
    const again = c.mempool.getAll().map((t) => t.tx_id);
    await c.down();
    expect(again.sort()).toEqual(txs.map((t) => t.tx_id).sort());
  }, 20000);

  test("a record that was committed, rejected or sealed is not put back", async () => {
    const boot = await node(makeStore);
    const a = await boot();
    const [committed, rejected, sealed, open] = [21, 22, 23, 24].map(record);
    for (const t of [committed, rejected, sealed, open]) a.mempool.add(t);
    a.narwhal.start();
    a.narwhal.exitSyncMode(999);
    for (let k = 0; k < 40 && !a.sentIn(open.tx_id); k++) await sleep(50);
    const round = a.narwhal.currentRound();
    a.dag.addTx(committed);
    a.dag.saveTxRejection({ tx_id: rejected.tx_id, tx_type: rejected.tx_type, reason: "test", rejected_at_ms: nowMs(), dropper_node_id: SELF, tx_data: rejected });
    const batch = createBatch(round, SELF, [sealed], kp[SELF].privateKey);
    const acks = [SELF, B].map((id) => createBatchAck(batch.hash, id, nowMs(), kp[id].privateKey));
    a.dag.saveCertificate(createCertificate(round, SELF, batch, acks, [], kp[SELF].privateKey));
    expect([!!a.dag.getTx(committed.tx_id), !!a.dag.getTxRejection(rejected.tx_id)]).toEqual([true, true]);
    await a.down();
    const b = await boot();
    b.narwhal.start();
    const back = b.mempool.getAll().map((t) => t.tx_id);
    await b.down();
    expect(back).toEqual([open.tx_id]);
  }, 20000);

  test("a stored value that cannot be read does not stop the node", async () => {
    const boot = await node(makeStore);
    const a = await boot();
    for (const bad of ["{not json", "null", JSON.stringify({ round: 5 })]) {
      a.dag.setConsensusMeta("narwhal_own_batch", bad);
      expect(() => { a.narwhal.start(); a.narwhal.stop(); }).not.toThrow();
      expect(a.mempool.size()).toBe(0);
    }
    await a.down();
  }, 20000);
});

describe.each(STORES)("the same from the deterministic-commit activation (%s)", (_store, makeStore) => {
  const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
  afterEach(() => { delete process.env[ENV]; });

  const cert = (round, author, parents) => {
    const b = createBatch(round, author, [], kp[author].privateKey, parents);
    return createCertificate(round, author, b, [B, C].map((id) => createBatchAck(b.hash, id, nowMs(), kp[id].privateKey)), parents, kp[author].privateKey);
  };
  /** The peers' certificates of the two rounds below the node's round: a batch names a quorum of parents. */
  async function parents(n) {
    const r = n.narwhal.currentRound();
    const below = [B, C].map((id) => { const c = cert(r - 2, id, []); n.dag.saveCertificate(c); return c.hash; });
    for (const id of [B, C]) await n.narwhal.handleIncomingCertificate(encode("Certificate", serializeCertificate(cert(r - 1, id, below))));
  }
  const until = async (ok) => { for (let k = 0; k < 60 && !ok(); k++) await sleep(50); };

  /** A record in the node's own batch of round 1000, not certified. */
  async function batched(boot, i) {
    const n = await boot();
    const tx = record(i);
    n.mempool.add(tx);
    n.narwhal.start();
    n.narwhal.exitSyncMode(999);
    await parents(n);
    await until(() => n.sentIn(tx.tx_id));
    expect([n.sentIn(tx.tx_id), n.mempool.has(tx.tx_id)]).toEqual([true, false]);
    return { n, tx, batch: n.sent.find((b) => b.txs.length > 0) };
  }

  test("back in the same round: the same batch is sent again, and its record is not queued twice", async () => {
    process.env[ENV] = "1";
    const boot = await node(makeStore);
    const { n, tx, batch } = await batched(boot, 31);
    expect(batch.parent_hashes).toHaveLength(2);
    await n.down();
    const b = await boot();
    b.narwhal.start();
    b.narwhal.exitSyncMode(999);
    await until(() => b.sentIn(tx.tx_id));
    const got = [b.sent.map((x) => x.hash), b.mempool.has(tx.tx_id)];
    await b.down();
    expect(got).toEqual([[batch.hash], false]);
  }, 20000);

  test("the batch is stored once, while its record is still in the stored queue", async () => {
    process.env[ENV] = "1";
    const boot = await node(makeStore);
    const a = await boot();
    const steps = [];
    const { setConsensusMeta, deleteMempoolTxs } = a.dag;
    const tx = record(35);
    a.dag.setConsensusMeta = (key, value) => { if (key === "narwhal_own_batch" && value.includes(tx.tx_id)) steps.push("stored"); setConsensusMeta(key, value); };
    a.dag.deleteMempoolTxs = (ids) => { if (ids.includes(tx.tx_id)) steps.push("left the queue"); deleteMempoolTxs(ids); };
    a.mempool.add(tx);
    a.narwhal.start();
    a.narwhal.exitSyncMode(999);
    await parents(a);
    await until(() => a.sentIn(tx.tx_id));
    await a.down();
    expect(steps).toEqual(["stored", "left the queue"]);
  }, 20000);

  // 1: the batch was cut under the new rule. 1001: it was cut in the last round before it.
  test.each([["", "1"], [", past the activation", "1001"]])("back at a later round%s: the record is batched again", async (_l, activation) => {
    process.env[ENV] = activation;
    const boot = await node(makeStore);
    const { n, tx, batch } = await batched(boot, 32);
    expect(Array.isArray(batch.parent_hashes)).toBe(activation === "1");
    await n.down();
    const b = await boot();
    b.narwhal.start();
    b.narwhal.exitSyncMode(1400);
    await parents(b);
    await until(() => b.sentIn(tx.tx_id));
    const again = b.sent.find((x) => x.txs.some((t) => t.tx_id === tx.tx_id));
    await b.down();
    expect(again && again.round).toBe(1401);
    expect(again.parent_hashes).toHaveLength(2);
  }, 20000);

  test.each([["before", [-1000], true], ["after", [1000], false], ["before and again after", [-1000, 1000], false]])("a refusal noted %s the batch or certificate was made: %j ms, back is %s", async (_l, times, back) => {
    process.env[ENV] = "1";
    const boot = await node(makeStore);
    const { n, tx, batch } = await batched(boot, 41);
    const sealed = record(42);
    const own = createBatch(999, SELF, [sealed], kp[SELF].privateKey, []);
    const c = createCertificate(999, SELF, own, [B, C].map((id) => createBatchAck(own.hash, id, nowMs(), kp[id].privateKey)), [], kp[SELF].privateKey);
    n.dag.saveCertificate(c);
    const refuse = (t, at) => n.dag.saveTxRejection({ tx_id: t.tx_id, tx_type: t.tx_type, reason: "revalidation_failed", rejected_at_ms: at, dropper_node_id: SELF, tx_data: t });
    for (const by of times) { refuse(tx, batch.created_at + by); refuse(sealed, c.timestamp + by); }
    await n.down();
    const b = await boot();
    b.narwhal.start();
    const got = [b.mempool.has(tx.tx_id), b.narwhal.stats().sealedAwaitingCommit, !b.dag.getTxRejection(tx.tx_id), !b.dag.getTxRejection(sealed.tx_id)];
    await b.down();
    expect(got).toEqual([back, back ? 1 : 0, back, back]);
  }, 20000);

  test("a database that cannot take an old refusal away does not stop the start", async () => {
    process.env[ENV] = "1";
    const boot = await node(makeStore);
    const { n, tx, batch } = await batched(boot, 43);
    n.dag.saveTxRejection({ tx_id: tx.tx_id, tx_type: tx.tx_type, reason: "revalidation_failed", rejected_at_ms: batch.created_at - 1000, dropper_node_id: SELF, tx_data: tx });
    await n.down();
    const b = await boot();
    b.dag.deleteTxRejection = () => { throw new Error("busy"); };
    expect(() => b.narwhal.start()).not.toThrow();
    const started = b.narwhal.stats();
    await b.down();
    expect(started).toBeTruthy();
  }, 20000);

  test("records put back after a snapshot keep their order when an earlier one has an old refusal", async () => {
    process.env[ENV] = "1";
    const boot = await node(makeStore);
    const n = await boot();
    const older = record(44), newer = record(45);
    for (const [round, tx] of [[995, older], [996, newer]]) {
      const own = createBatch(round, SELF, [tx], kp[SELF].privateKey, []);
      n.dag.saveCertificate(createCertificate(round, SELF, own, [B, C].map((id) => createBatchAck(own.hash, id, nowMs(), kp[id].privateKey)), [], kp[SELF].privateKey));
    }
    n.dag.saveTxRejection({ tx_id: older.tx_id, tx_type: older.tx_type, reason: "revalidation_failed", rejected_at_ms: nowMs() - 60000, dropper_node_id: SELF, tx_data: older });
    n.dag.setConsensusMeta("narwhal_replay_due", "1");
    await n.down();
    const b = await boot();
    b.narwhal.start();
    const list = JSON.parse(b.dag.getConsensusMeta("narwhal_replay"));
    await b.down();
    expect(list).toEqual([[995, [older.tx_id]], [996, [newer.tx_id]]]);
  }, 20000);

  test("and those of one certificate keep theirs at a second snapshot", async () => {
    process.env[ENV] = "1";
    const boot = await node(makeStore);
    let n = await boot();
    const txs = [46, 47, 48].map(record);
    const own = createBatch(995, SELF, txs, kp[SELF].privateKey, []);
    n.dag.saveCertificate(createCertificate(995, SELF, own, [B, C].map((id) => createBatchAck(own.hash, id, nowMs(), kp[id].privateKey)), [], kp[SELF].privateKey));
    const lists = [];
    for (let k = 0; k < 2; k++) {
      n.dag.setConsensusMeta("narwhal_replay_due", "1");
      if (k === 1) n.dag.saveTxRejection({ tx_id: txs[0].tx_id, tx_type: txs[0].tx_type, reason: "revalidation_failed", rejected_at_ms: nowMs() - 60000, dropper_node_id: SELF, tx_data: txs[0] });
      await n.down();
      n = await boot();
      n.narwhal.start();
      lists.push(JSON.parse(n.dag.getConsensusMeta("narwhal_replay")));
    }
    await n.down();
    expect(lists).toEqual([[[995, ids(txs)]], [[995, ids(txs)]]]);
  }, 20000);

  test("a refusal of a record that waits here is taken away at the start, one of a record to put back stays", async () => {
    process.env[ENV] = "1";
    const boot = await node(makeStore);
    let n = await boot();
    const waiting = record(49), held = record(50), refuse = (t) => n.dag.saveTxRejection({ tx_id: t.tx_id, tx_type: t.tx_type, reason: "revalidation_failed", dropper_node_id: SELF, tx_data: t });
    const own = createBatch(995, SELF, [held], kp[SELF].privateKey, []);
    n.dag.saveCertificate(createCertificate(995, SELF, own, [B, C].map((id) => createBatchAck(own.hash, id, nowMs(), kp[id].privateKey)), [], kp[SELF].privateKey));
    n.dag.setConsensusMeta("narwhal_replay_due", "1");
    await n.down();
    n = await boot();
    n.narwhal.start();                              // held is on the list now
    n.dag.saveMempoolTx(waiting);
    await sleep(5);
    refuse(waiting); refuse(held);
    await n.down();
    n = await boot();
    n.narwhal.start();
    const got = [n.mempool.has(waiting.tx_id), !!n.dag.getTxRejection(waiting.tx_id), !!n.dag.getTxRejection(held.tx_id)];
    await n.down();
    expect(got).toEqual([true, false, true]);
  }, 20000);

  // An own certificate of this round with these records, and an old or new refusal of one record.
  const seal = (n, round, txs) => {
    const own = createBatch(round, SELF, txs, kp[SELF].privateKey, []);
    n.dag.saveCertificate(createCertificate(round, SELF, own, [B, C].map((id) => createBatchAck(own.hash, id, nowMs(), kp[id].privateKey)), [], kp[SELF].privateKey));
  };
  const refuse = (n, t, ago = 0) => n.dag.saveTxRejection({ tx_id: t.tx_id, tx_type: t.tx_type, reason: "revalidation_failed", rejected_at_ms: nowMs() - ago, dropper_node_id: SELF, tx_data: t });

  test("one refused while its certificate's records are out is not judged again after a restart", async () => {
    process.env[ENV] = "1";
    const boot = await node(makeStore);
    let n = await boot();
    const txs = [52, 53].map(record);
    seal(n, 995, [txs[0]]); seal(n, 996, [txs[1]]);
    n.dag.setConsensusMeta("narwhal_replay_due", "1");
    await n.down();
    n = await boot();
    n.narwhal.start();
    n.dag.setConsensusMeta("narwhal_replay_at", JSON.stringify({ done: 1, out: [txs[0].tx_id] }));
    refuse(n, txs[0]);
    await n.down();
    n = await boot();
    n.narwhal.start();
    const got = [n.mempool.has(txs[0].tx_id), !!n.dag.getTxRejection(txs[0].tx_id)];
    await n.down();
    expect(got).toEqual([false, true]);
  }, 20000);

  test("a waiting record with an old refusal joins the records to put back in its turn", async () => {
    process.env[ENV] = "1";
    const boot = await node(makeStore);
    let n = await boot();
    const sealed = record(54), waiting = record(55);
    seal(n, 995, [sealed]);
    n.mempool.add(waiting);
    refuse(n, waiting, 60000);
    n.dag.setConsensusMeta("narwhal_replay_due", "1");
    await n.down();
    n = await boot();
    n.narwhal.start();
    const got = [JSON.parse(n.dag.getConsensusMeta("narwhal_replay")).map(([, t]) => t), !!n.dag.getTxRejection(waiting.tx_id)];
    await n.down();
    expect(got).toEqual([[[sealed.tx_id], [waiting.tx_id]], false]);
  }, 20000);

  test("a waiting record stays when the database cannot take its old refusal away at the start", async () => {
    process.env[ENV] = "1";
    const boot = await node(makeStore);
    let n = await boot();
    const waiting = record(56);
    n.mempool.add(waiting);
    refuse(n, waiting, 60000);
    await n.down();
    n = await boot();
    n.dag.deleteTxRejection = () => { throw new Error("database is locked"); };
    n.narwhal.start();
    const got = [n.mempool.has(waiting.tx_id), !!n.dag.getTxRejection(waiting.tx_id)];
    await n.down();
    expect(got).toEqual([true, true]);
  }, 20000);

  test("before the binding round a certificate's time is its signers' and clears no refusal", async () => {
    process.env[ENV] = "1001";
    const boot = await node(makeStore);
    const n = await boot();
    const tx = record(51);
    const own = createBatch(999, SELF, [tx], kp[SELF].privateKey, []);
    n.dag.saveCertificate(createCertificate(999, SELF, own, [B, C].map((id) => createBatchAck(own.hash, id, nowMs() + 5000, kp[id].privateKey)), [], kp[SELF].privateKey));
    n.dag.saveTxRejection({ tx_id: tx.tx_id, tx_type: tx.tx_type, reason: "revalidation_failed", dropper_node_id: SELF, tx_data: tx });
    await n.down();
    const b = await boot();
    b.narwhal.start();
    const got = [b.narwhal.stats().sealedAwaitingCommit, !!b.dag.getTxRejection(tx.tx_id)];
    await b.down();
    expect(got).toEqual([0, true]);
  }, 20000);

  test("batch attempts for a later round do not read the stored batch back each time", async () => {
    process.env[ENV] = "1";
    const boot = await node(makeStore);
    const { n, tx } = await batched(boot, 36);
    await n.down();
    const b = await boot();
    let reads = 0;
    const get = b.dag.getConsensusMeta;
    b.dag.getConsensusMeta = (key) => { if (key === "narwhal_own_batch") reads++; return get(key); };
    b.narwhal.start();
    b.narwhal.exitSyncMode(1400);
    await parents(b);
    await until(() => b.sentIn(tx.tx_id));
    const attempts = b.narwhal.stats().metrics.seals_waiting_parents;
    const sent = b.sentIn(tx.tx_id);
    await b.down();
    expect(sent).toBe(true);
    expect(attempts).toBeGreaterThan(0);   // it did try while parents were missing
    expect(reads).toBe(1);                 // the restore at start, none per attempt
  }, 20000);

  test("a node that dies while it cuts the batch keeps the record", async () => {
    process.env[ENV] = "1";
    const boot = await node(makeStore);
    const a = await boot();
    const tx = record(34);
    a.mempool.add(tx);
    dieAsRecordsLeaveTheQueue(a);
    a.narwhal.start();
    a.narwhal.exitSyncMode(999);
    await parents(a);
    await until(() => a.died);
    expect(a.died).toBe(true);
    await a.down();
    const b = await boot();
    b.narwhal.start();
    const s = b.state(tx.tx_id);
    await b.down();
    expect(s).toBe("queued");
  }, 20000);

  // 1: cut under the new rule. 1001: cut in the last round before it, back past it.
  test.each([["the same round", "1", 999], ["a later round", "1", 1400], ["a later round, past the activation", "1001", 1400]])("records in both the stored queue and the stored batch are kept once, back in %s", async (_l, activation, peerRound) => {
    process.env[ENV] = activation;
    const boot = await node(makeStore);
    const a = await boot();
    const want = ids([51, 52, 53].map((i) => { const tx = record(i); a.mempool.add(tx); return tx; }));
    dieWithTheRecordsInBothPlaces(a);
    a.narwhal.start();
    a.narwhal.exitSyncMode(999);
    await parents(a);
    await until(() => a.died);
    await a.down();
    const b = await boot();
    expect(stored(b)).toEqual({ queue: want, batch: want });   // the crash left two copies
    const kept = JSON.parse(b.dag.getConsensusMeta("narwhal_own_batch"));
    b.narwhal.start();
    const queued = ids(b.mempool.getAll());
    b.narwhal.exitSyncMode(peerRound);
    if (peerRound !== 999) await parents(b);
    await until(() => b.sentIn(want[2]));
    const got = { queued, batched: batchedIds(b), left: b.mempool.size() };
    const sentHash = b.sent.find((x) => x.txs.length > 0)?.hash;
    await b.down();
    const c = await boot();
    const onDisk = stored(c);
    await c.down();
    expect(got).toEqual({ queued: want, batched: want, left: 0 });
    expect(onDisk).toEqual({ queue: [], batch: want });
    // Back in the round of the stored batch, that very batch goes out.
    expect(sentHash === kept.hash).toBe(peerRound === 999);
  }, 20000);

  test("a node that stops during a sync keeps the record", async () => {
    process.env[ENV] = "1";
    const boot = await node(makeStore);
    const { n, tx } = await batched(boot, 33);
    n.narwhal.enterSyncMode();
    await n.down();
    const b = await boot();
    b.narwhal.start();
    const s = b.state(tx.tx_id);
    await b.down();
    expect(s).toBe("queued");
  }, 20000);
});

describe.each([["before the activation", null], ["from the activation", "1"]])("records no batch can be made from, %s", (_name, act) => {
  const KEY = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
  let was;
  beforeEach(() => { was = process.env[KEY]; if (act) process.env[KEY] = act; else delete process.env[KEY]; });
  afterEach(() => { if (was === undefined) delete process.env[KEY]; else process.env[KEY] = was; });

  test("a stored one is taken out and the others are batched", async () => {
    const n = await (await node(STORES[0][1]))();
    const bad = { ...record(2), data: JSON.parse('{"d":'.repeat(2000) + "1" + "}".repeat(2000)) };
    n.dag.saveMempoolTx(bad);
    for (const i of [1, 3]) n.mempool.add(record(i));
    n.mempool.addFront(bad, nowMs());
    n.narwhal.start();
    try { n.narwhal.exitSyncMode(0); } catch { /* not in sync mode */ }
    for (let t = 0; t < 60 && n.sent.length === 0; t++) await sleep(50);
    expect([1, 3].map((i) => n.state(record(i).tx_id))).toEqual(["batched", "batched"]);
    expect(n.state(bad.tx_id)).toBe("rejected");
    await n.down();
  });

  test("the round still gets its batch, empty, and the records wait", async () => {
    const n = await (await node(STORES[0][1]))();
    n.mempool.add(record(1));
    const drain = n.mempool.drain;
    n.mempool.drain = (limit, store, problemOf) => drain(limit, () => { throw new Error("cannot"); }, problemOf);
    n.narwhal.start();
    try { n.narwhal.exitSyncMode(0); } catch { /* not in sync mode */ }
    for (let t = 0; t < 60 && n.sent.length === 0; t++) await sleep(50);
    expect(n.sent[0].txs).toEqual([]);
    expect(n.state(record(1).tx_id)).toBe("queued");
    expect(n.dag.getMempoolTxs()).toHaveLength(1);
    expect(n.narwhal.stats().metrics.batch_cuts_failed).toBe(1);
    await n.down();
  });

  test("an error after the batch was stored keeps that batch", async () => {
    const n = await (await node(STORES[0][1]))();
    n.mempool.add(record(1));
    const drain = n.mempool.drain;
    n.mempool.drain = (...args) => { drain(...args); throw new Error("after"); };
    n.narwhal.start();
    try { n.narwhal.exitSyncMode(0); } catch { /* not in sync mode */ }
    for (let t = 0; t < 60 && n.sent.length === 0; t++) await sleep(50);
    expect(n.sent[0].txs.map((t) => t.tx_id)).toEqual([record(1).tx_id]);
    await n.down();
  });
});
