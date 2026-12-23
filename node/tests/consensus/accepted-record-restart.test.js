/**
 * @file tests/consensus/accepted-record-restart.test.js
 * @description A record this node accepted and cut into its own batch is kept
 * when the node stops before the batch is certified: it is batched again after
 * the restart. A record that is already settled or sealed is not sent twice.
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
const { deserializeBatch } = require(path.join(SRC, "consensus", "certificate-codec"));
const { loadTypes, decode } = require(path.join(SRC, "network", "proto"));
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
      a.dag.setConsensusMeta("narwhal_own_batch_txs", bad);
      expect(() => { a.narwhal.start(); a.narwhal.stop(); }).not.toThrow();
      expect(a.mempool.size()).toBe(0);
    }
    await a.down();
  }, 20000);
});
