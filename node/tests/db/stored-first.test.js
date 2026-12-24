"use strict";

// What a node must not forget once it has said it (a vote, its own batch) is on disk before
// whenStored() runs the step that says it. On file SQLite through Knex, and on Postgres with TIP_CONFORMANCE_PG=1.

const path = require("path");
const fs = require("fs");
const os = require("os");
const { randomBytes } = require("crypto");
const { initCrypto } = require("../../../shared/crypto");
const { KnexAdapter } = require("../../src/db/knex-adapter");
const { log } = require("../../src/logger");

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "stored-first-"));
let files = 0;
const DATABASES = [["SQLite", async () => {
  const f = path.join(tmp, `${files++}.db`);
  return { open: () => new KnexAdapter("better-sqlite3", { dbName: f }, log), done: async () => {} };
}]];
if (process.env.TIP_CONFORMANCE_PG === "1") {
  const { pg } = require("../../knexfile");
  DATABASES.push(["Postgres", async () => {
    const admin = require("knex")(pg);
    const schema = `first_${randomBytes(8).toString("hex")}`;
    await admin.schema.createSchema(schema);
    return {
      open: () => new KnexAdapter("postgres", { dbUrl: { ...pg.connection, options: `-c search_path=${schema}` } }, log),
      done: async () => { await admin.schema.dropSchema(schema, true); await admin.destroy(); },
    };
  }]);
}
beforeAll(async () => { await initCrypto(); });
afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));

describe.each(DATABASES)("%s", (name, make) => {
  let where, st, exit;
  beforeEach(async () => {
    where = await make();
    st = where.open();
    await st.migrate();
    exit = jest.spyOn(process, "exit").mockImplementation(() => {});
  });
  afterEach(async () => { jest.restoreAllMocks(); await st.close(); await where.done(); });

  const onDisk = async () => ({
    votes: (await st.knex("votes_seen").select("round", "author", "batch_hash").orderBy("round")).map((v) => `${v.round}|${v.author}|${v.batch_hash}`),
    batch: (await st.knex("consensus_meta").where({ key: "b" }).first())?.value,
  });
  const stored = () => new Promise((r) => { st.whenStored(r); });

  test("each step finds what was written before it, in order", async () => {
    const steps = [];
    for (let i = 1; i <= 5; i++) {
      st.recordSeenVote(i, "n", `h${i}`, true);
      st.setConsensusMeta("b", `batch ${i}`, true);
      st.whenStored(() => { steps.push(i); });
    }
    await stored();
    expect(steps).toEqual([1, 2, 3, 4, 5]);
    expect(await onDisk()).toEqual({ votes: [1, 2, 3, 4, 5].map((i) => `${i}|n|h${i}`), batch: "batch 5" });
  });

  test("an older value still on its way in the state queue never lands on top", async () => {
    let release;
    st._ff(() => new Promise((r) => { release = r; }));
    st.setConsensusMeta("b", "old");
    st.setConsensusMeta("b", "new", true);
    setTimeout(() => release(), 100);
    await stored();
    await st.flushState();
    expect((await onDisk()).batch).toBe("new");
  });

  test("a long write in the state queue does not hold it up", async () => {
    if (name === "SQLite") return;              // one connection there
    await st.flushState();
    st.recordSeenVote(1, "n", "h1", true);
    await stored();
    let release;
    st._ff(() => new Promise((r) => { release = r; }));
    st.recordSeenVote(2, "n", "h2", true);
    st.setConsensusMeta("b", "batch 2", true);
    await stored();
    expect(await onDisk()).toEqual({ votes: ["1|n|h1", "2|n|h2"], batch: "batch 2" });
    release();
  });

  test("a value its column cannot hold is stored as well, and read back after a restart", async () => {
    const odd = "nul \u0000 inside";
    st.recordSeenVote(1, odd, "h1", true);
    await stored();
    await st.flushState();
    await st.close();
    st = where.open();
    await st.migrate();
    expect(st.getSeenVote(1, odd)?.batch_hash).toBe("h1");
  });

  test("a write that fails stops the node, and flushState waits for these writes too", async () => {
    st.recordSeenVote(1, "n", "h1", true);
    await st.flushState();
    expect((await onDisk()).votes).toHaveLength(1);
    expect(exit).not.toHaveBeenCalled();
    jest.spyOn(st, "_dbInsertNow").mockRejectedValue(new Error("gone"));
    st.recordSeenVote(2, "n", "h2", true);
    await st.flushState();
    expect(exit).toHaveBeenCalledWith(78);
  });

  test("a step that throws is logged, and the next one still runs", async () => {
    st.recordSeenVote(1, "n", "h1", true);
    st.whenStored(() => { throw new Error("step"); });
    await stored();
    expect(exit).not.toHaveBeenCalled();
  });

  // The rows of the rounds, in the order the node made them, wait for each other and not for a commit.
  const cert = (i) => ({ hash: `c${i}`, round: i, author_node_id: "n", batch: { round: i, author_node_id: "n", txs: [] }, acknowledgments: [], parent_hashes: [], signature: "00", timestamp: 1 });
  const waiting = (i) => ({ tx_id: `t${i}`, tx_type: "X", timestamp: 1, data: {} });
  const rounds = async () => ({
    certs: (await st.knex("certificates").select("hash").orderBy("round")).map((c) => c.hash),
    waiting: (await st.knex("mempool").select("tx_id").orderBy("tx_id")).map((t) => t.tx_id),
  });

  test("a vote is on disk only after the certificates and records it builds on, though the state queue is behind", async () => {
    if (name === "SQLite") return;              // one connection there
    st.recordSeenVote(1, "n", "h1", true);
    await stored();
    let release;
    st._ff(() => new Promise((r) => { release = r; }));
    st.saveCertificate(cert(1));
    st.saveMempoolTx(waiting(1));
    st.saveMempoolTx(waiting(2));
    st.deleteMempoolTxs(["t1"]);
    st.recordSeenVote(2, "n", "h2", true);
    await stored();
    expect({ ...(await rounds()), ...(await onDisk()) }).toEqual({ certs: ["c1"], waiting: ["t2"], votes: ["1|n|h1", "2|n|h2"], batch: undefined });
    release();
  });

  test("a commit reaches the disk only after what the rounds had stored before it", async () => {
    st.recordSeenVote(1, "n", "h1", true);
    await stored();
    let release;
    const insert = st._dbInsertNow.bind(st);
    const order = [];
    jest.spyOn(st, "_dbInsertNow").mockImplementation(async (table, ...rest) => {
      if (table === "certificates") await new Promise((r) => { release = r; });
      await insert(table, ...rest);
      order.push(table);
    });
    st.saveCertificate(cert(1));
    st.runInTransaction(() => { st.setConsensusMeta("committed", "1"); });
    st.saveCertificate(cert(2));
    await new Promise((r) => setTimeout(r, 200));
    expect(order).toEqual([]);
    release();
    await st.flushState();
    expect(order).toEqual(["certificates", "consensus_meta"]);   // both certificates in one statement
    expect((await rounds()).certs).toEqual(["c1", "c2"]);
  });

  test("until the first such vote or batch these rows go through the state queue alone", async () => {
    st.saveCertificate(cert(1));
    st.saveMempoolTx(waiting(1));
    st.recordSeenVote(1, "n", "h1");
    st.setConsensusMeta("b", "x");
    expect(st._logChain).toBeUndefined();
    expect(st._ffPendingSince).toHaveLength(4);
    st.recordSeenVote(2, "n", "h2", true);
    await stored();
    expect({ ...(await rounds()), ...(await onDisk()) }).toEqual({ certs: ["c1"], waiting: ["t1"], votes: ["1|n|h1", "2|n|h2"], batch: "x" });
  });

  test("a row its column cannot hold keeps its place: what follows it waits for it", async () => {
    st.recordSeenVote(1, "n", "h1", true);
    await stored();
    const odd = "nul \u0000 inside";
    st.saveMempoolTx({ ...waiting(1), tx_id: odd });
    st.recordSeenVote(2, "n", "h2", true);
    await stored();
    const kept = async () => Number((await st.knex("odd_rows").where({ table_name: "mempool" }).count({ n: "*" }).first()).n);
    const [inTable, inOdd] = [(await rounds()).waiting.length, await kept()];
    expect(inTable + inOdd).toBe(1);
    st.deleteMempoolTxs([odd]);
    st.saveMempoolTx(waiting(2));
    st.recordSeenVote(3, "n", "h3", true);
    await stored();
    expect((await rounds()).waiting).toEqual(["t2"]);
    expect(await kept()).toBe(0);
  });

  test("rows of the rounds written inside a commit are there with it, and flushState waits for both", async () => {
    st.recordSeenVote(1, "n", "h1", true);
    st.saveMempoolTx(waiting(1));
    st.saveMempoolTx(waiting(2));
    st.runInTransaction(() => { st.setConsensusMeta("committed", "1"); st.deleteMempoolTxs(["t1"]); });
    st.recordSeenVote(2, "n", "h2", true);
    await st.flushState();
    expect((await rounds()).waiting).toEqual(["t2"]);
    expect((await onDisk()).votes).toHaveLength(2);
    expect(st.persistenceStats().queue_depth).toBe(0);
  });

  test("a slow write counts as pending like any other, and does not stop the node by itself", async () => {
    st.recordSeenVote(1, "n", "h1", true);
    await stored();
    let release;
    jest.spyOn(st, "_dbInsertNow").mockImplementationOnce(() => new Promise((r) => { release = r; }));
    st.recordSeenVote(2, "n", "h2", true);
    await new Promise((r) => setTimeout(r, 120));
    st._ff(async () => { });                    // the other queue goes on, and does not hide it
    await new Promise((r) => setTimeout(r, 10));
    const s = st.persistenceStats();
    expect(s.queue_depth).toBe(1);
    expect(s.oldest_pending_ms).toBeGreaterThanOrEqual(100);
    expect(s.last_settled_age_ms).toBeGreaterThanOrEqual(100);
    release();
    await stored();
    expect(st.persistenceStats().queue_depth).toBe(0);
    expect(exit).not.toHaveBeenCalled();
  });

  test("writes that wait go in one transaction, in order; steps between them still find what came before", async () => {
    st.recordSeenVote(1, "n", "h1", true);
    await stored();
    let began = 0;
    st.knex.on("query", (q) => { if (/^begin/i.test(q.sql)) began++; });
    const found = [];
    for (let i = 2; i <= 40; i++) {
      st.saveCertificate(cert(i));
      st.recordSeenVote(i, "n", `h${i}`, true);
      if (i % 10 === 0) st.whenStored(async () => { found.push((await onDisk()).votes.length >= i); });
    }
    await stored();
    expect(found).toEqual([true, true, true, true]);
    expect((await rounds()).certs).toHaveLength(39);
    expect(began).toBe(1);
  });

  test("a write that fails in such a transaction stops the node and leaves none of it", async () => {
    st.recordSeenVote(1, "n", "h1", true);
    await stored();
    const insert = st._dbInsertNow.bind(st);
    jest.spyOn(st, "_dbInsertNow").mockImplementation((table, ...rest) => (table === "votes_seen" ? Promise.reject(new Error("gone")) : insert(table, ...rest)));
    st.saveCertificate(cert(1));
    st.recordSeenVote(2, "n", "h2", true);
    await st.flushState();
    expect(exit).toHaveBeenCalledWith(78);
    expect({ ...(await rounds()), votes: (await onDisk()).votes }).toEqual({ certs: [], waiting: [], votes: ["1|n|h1"] });
  });

  test("rows that come, go and come again in one transaction end as the node has them", async () => {
    st.recordSeenVote(1, "n", "h1", true);
    await stored();
    for (let i = 1; i <= 450; i++) st.saveMempoolTx(waiting(1000 + i));
    st.deleteMempoolTxs(["t1001", "t1002", "t1450"]);
    st.saveMempoolTx(waiting(1002));
    st.saveMempoolTx(waiting(1003));                // there already
    st.setConsensusMeta("b", "x", true);
    st.recordSeenVote(2, "n", "h2", true);
    st.setConsensusMeta("b", "y", true);
    await stored();
    const ids = (await rounds()).waiting;
    expect(ids).toHaveLength(448);
    expect([ids.includes("t1001"), ids.includes("t1002"), ids.includes("t1450")]).toEqual([false, true, false]);
    expect(await onDisk()).toEqual({ votes: ["1|n|h1", "2|n|h2"], batch: "y" });
    expect(st.persistenceStats().queue_depth).toBe(0);
  });

  test("with nothing of the kind written the step runs at once", () => {
    let ran = false;
    st.recordSeenVote(1, "n", "h1");
    st.whenStored(() => { ran = true; });
    expect(ran).toBe(true);
  });
});
