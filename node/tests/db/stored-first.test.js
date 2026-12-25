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
  afterEach(async () => { await st.flushState(); jest.restoreAllMocks(); await st.close(); await where.done(); });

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

  test("a refusal taken away once its record is accepted is gone from the disk too; one that comes after it is there", async () => {
    const note = (id, reason) => st.saveTxRejection({ tx_id: id, reason, dropper_node_id: "n", tx_data: { tx_id: id } });
    note("a", "first"); note("b", "first"); note("c", "first");
    expect([st.deleteTxRejection("a"), st.deleteTxRejection("b"), st.deleteTxRejection("none")]).toEqual([true, true, false]);
    note("b", "second");
    await st.flushState();
    expect((await st.knex("tx_rejections").select("tx_id", "reason").orderBy("tx_id")).map((r) => `${r.tx_id} ${r.reason}`)).toEqual(["b second", "c first"]);
  });

  test("whatever the order of refusals and their removal, in and out of a transaction or a bulk install: the disk ends up as the memory", async () => {
    const ids = ["a", "b", "c", "d"];
    const disk = async () => Object.fromEntries((await st.knex("tx_rejections").select("tx_id", "reason_detail")).map((r) => [r.tx_id, r.reason_detail]));
    for (let seed = 1; seed <= 12; seed++) {
      let x = seed * 7919, bulk = false;
      const rand = (k) => { x = (x * 1103515245 + 12345) & 0x7fffffff; return (x >> 8) % k; };
      const step = (i) => {
        const id = ids[rand(ids.length)];
        if (rand(2)) st.saveTxRejection({ tx_id: id, reason: "revalidation_failed", reason_detail: `${seed}-${i}`, dropper_node_id: "n", tx_data: { tx_id: id } });
        else st.deleteTxRejection(id);
      };
      for (let i = 0; i < 80; i++) {
        const k = rand(10);
        if (k === 0) st.runInTransaction(() => { for (let j = 0; j < 4; j++) step(i * 100 + j); });
        else if (k === 1 && !bulk) { st.beginBulkInstall(); bulk = true; }
        else if (k === 2 && bulk) { st.endBulkInstall(); bulk = false; }
        else if (k === 3 && !bulk) await st.flushState();
        else step(i);
      }
      if (bulk) st.endBulkInstall();
      await st.flushState();
      expect(await disk()).toEqual(Object.fromEntries(ids.map((id) => st.getTxRejection(id)).filter(Boolean).map((r) => [r.tx_id, r.reason_detail])));
    }
  }, 60000);

  test("an older value still on its way in the state queue never lands on top", async () => {
    let release;
    const held = new Promise((r) => { release = r; });
    st._ff(() => held);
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
    const held = new Promise((r) => { release = r; });
    st._ff(() => held);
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
    const held = new Promise((r) => { release = r; });
    st._ff(() => held);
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
    const held = new Promise((r) => { release = r; });
    const insert = st._dbInsertNow.bind(st);
    const order = [];
    jest.spyOn(st, "_dbInsertNow").mockImplementation(async (table, ...rest) => {
      if (table === "certificates") await held;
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

  test("a vote waits for a row that had to take the state queue, whatever waited on the log before", async () => {
    if (name === "SQLite") return;              // one connection there
    const odd = "nul \u0000 inside";
    const held = async (n, before) => {
      st.recordSeenVote(1, "n", "h1", true);
      await stored();
      const blocks = [];
      st._ff(() => new Promise((r) => blocks.push(r)));
      if (before) { st.saveMempoolTx(waiting(1)); st.saveMempoolTx(waiting(2)); }
      st.saveMempoolTx({ ...waiting(3), tx_id: odd + n });
      st.recordSeenVote(n, "n", "h", true);
      let said = false;
      st.whenStored(() => { said = true; });
      await new Promise((r) => setTimeout(r, 200));
      const early = [said, (await onDisk()).votes.includes(`${n}|n|h`)];
      blocks[0]();
      await stored();
      return [early, said, (await onDisk()).votes.includes(`${n}|n|h`)];
    };
    expect(await held(2, false)).toEqual([[false, false], true, true]);
    expect(await held(3, true)).toEqual([[false, false], true, true]);
  });

  test("a row on its way through the log is there before it is dropped, also while odd rows are kept", async () => {
    st.recordSeenVote(1, "n", "h1", true);
    st.saveMempoolTx({ ...waiting(1), data: { x: "a" }, tx_id: "odd \u0000" });
    await st.flushState();
    const insert = st._dbInsertNow.bind(st);
    let release;
    const held = new Promise((r) => { release = r; });
    let first = true;
    jest.spyOn(st, "_dbInsertNow").mockImplementation(async (table, ...rest) => {
      if (table === "mempool" && first) { first = false; await held; }
      return insert(table, ...rest);
    });
    st.saveMempoolTx(waiting(5));
    st.deleteMempoolTxs(["t5"]);
    await new Promise((r) => setTimeout(r, 200));
    release();
    await st.flushState();
    expect((await rounds()).waiting).not.toContain("t5");
  });

  test("stored() waits for a waiting record already taken, before the first vote, after it, and as an odd row", async () => {
    const insert = st._dbInsertNow.bind(st);
    jest.spyOn(st, "_dbInsertNow").mockImplementation(async (...a) => { await new Promise((next) => setTimeout(next, 60)); return insert(...a); });
    const there = async (tx) => {
      st.saveMempoolTx(tx);
      await st.stored();
      if (tx.tx_id.startsWith("odd")) return Number((await st.knex("odd_rows").where({ table_name: "mempool" }).count({ n: "*" }).first()).n) === 1;
      return (await st.knex("mempool").select("tx_id")).some((t) => t.tx_id === tx.tx_id);
    };
    expect(await there(waiting(1))).toBe(true);
    st.recordSeenVote(1, "n", "h1", true);
    expect(await there(waiting(2))).toBe(true);
    expect(await there({ ...waiting(3), tx_id: "odd \u0000" })).toBe(true);
    expect(await there(waiting(4))).toBe(true);
  });

  test("stored() waits for a record taken during a snapshot install, before the first vote and after it", async () => {
    const there = async (n) => { st.saveMempoolTx(waiting(n)); await st.stored(); return (await st.knex("mempool").select("tx_id")).some((t) => t.tx_id === `t${n}`); };
    st.beginBulkInstall();
    expect(await there(1)).toBe(true);
    st.endBulkInstall();
    st.recordSeenVote(1, "n", "h1", true);
    st.beginBulkInstall();
    expect([await there(2), await there(3)]).toEqual([true, true]);
    st.endBulkInstall();
    expect(await there(4)).toBe(true);
  });

  test("a record queued just before a snapshot install begins is stored before stored() settles, and its removal removes it", async () => {
    const rows = async () => (await st.knex("mempool").select("tx_id").orderBy("tx_id")).map((t) => t.tx_id);
    let release;
    const held = new Promise((r) => { release = r; });
    st._ff(() => held);   // a write under way, as when an install begins
    await new Promise((r) => setTimeout(r, 5));
    for (const n of [1, 2, 3]) st.saveMempoolTx(waiting(n));
    st.runInTransaction(() => { st.saveInterest({ slug: "s", label: "S", category: "c", registered_at: 1, registered_by_vp_id: "v", tx_id: "t" }); });
    const there = st.stored();
    st.beginBulkInstall();
    st.deleteMempoolTxs(["t3"]);
    release();
    await there;
    expect((await rows()).slice(0, 2)).toEqual(["t1", "t2"]);
    expect((await st.knex("interests_registry").select("slug")).map((r) => r.slug)).toEqual(["s"]);
    st.endBulkInstall();
    await st.flushState();
    expect(await rows()).toEqual(["t1", "t2"]);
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
    const held = new Promise((r) => { release = r; });
    jest.spyOn(st, "_dbInsertNow").mockImplementationOnce(() => held);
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

  test("a statement holds at most 200 rows, and at most 4 MB", async () => {
    st.recordSeenVote(1, "n", "h1", true);
    await stored();
    const sizes = [];
    const insert = st._dbInsertNow.bind(st);
    jest.spyOn(st, "_dbInsertNow").mockImplementation((table, pk, rows, ...rest) => { sizes.push([table, rows.length]); return insert(table, pk, rows, ...rest); });
    for (let i = 1; i <= 5; i++) st.saveMempoolTx({ ...waiting(i), data: { x: "y".repeat(1_500_000) } });
    for (let i = 2; i <= 451; i++) st.recordSeenVote(i, "n", `h${i}`, true);
    await stored();
    expect(sizes.filter(([t]) => t === "mempool").map(([, n]) => n)).toEqual([2, 2, 1]);
    expect(sizes.filter(([t]) => t === "votes_seen").map(([, n]) => n)).toEqual([200, 200, 50]);
    expect((await rounds()).waiting).toHaveLength(5);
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

  test("a new value replaces an older one its column could not hold", async () => {
    st._odd._cols.get("consensus_meta").value.max = 10;
    const after = async (value) => {
      st.setConsensusMeta("b", value, true);
      await stored();
      const again = where.open();
      await again.migrate();
      const got = again.getConsensusMeta("b");
      await again.close();
      return got;
    };
    for (const v of ["short", "much longer than ten", "short again", "again longer than ten"]) expect(await after(v)).toBe(v);
    // Queued without a wait between them, the last one counts too.
    st.setConsensusMeta("b", "one", true);
    st.setConsensusMeta("b", "two, longer than ten", true);
    expect(await after("three, longer than ten")).toBe("three, longer than ten");
    st.setConsensusMeta("b", "four, longer than ten", true);
    expect(await after("five")).toBe("five");
  });

  test("a record a commit on its way drops, and that waits again, is there afterwards; two that drop the same ones get by", async () => {
    st.recordSeenVote(1, "n", "h1", true);
    for (const i of [1, 2, 3]) st.saveMempoolTx(waiting(i));
    await st.flushState();
    const slow = () => st._ff(() => new Promise((r) => setTimeout(r, 150)));
    st.runInTransaction(() => { slow(); st.deleteMempoolTxs(["t1", "t2"]); slow(); });
    st.saveMempoolTx(waiting(1));
    st.deleteMempoolTxs(["t2", "t1"]);
    st.saveMempoolTx(waiting(1));
    let said = false;
    st.recordSeenVote(2, "n", "h2", true);
    st.whenStored(() => { said = true; });
    await st.flushState();
    expect((await rounds()).waiting).toEqual(["t1", "t3"]);
    expect(said).toBe(true);
    expect(exit).not.toHaveBeenCalled();
    expect(st._dropping.size).toBe(0);
  });

  test("a vote does not wait for a commit that drops other records", async () => {
    if (name === "SQLite") return;              // one connection there
    st.recordSeenVote(1, "n", "h1", true);
    for (const i of [1, 2]) st.saveMempoolTx(waiting(i));
    await st.flushState();
    let release;
    const held = new Promise((r) => { release = r; });
    st.runInTransaction(() => { st.deleteMempoolTxs(["t1"]); st._ff(() => held); });
    st.deleteMempoolTxs(["t2"]);
    st.recordSeenVote(2, "n", "h2", true);
    await stored();
    expect((await onDisk()).votes).toContain("2|n|h2");
    release();
  });

  test("a record dropped again while its commit is on its way holds up nothing", async () => {
    if (name === "SQLite") return;              // one connection there
    st.recordSeenVote(1, "n", "h1", true);
    for (const i of [1, 2]) st.saveMempoolTx(waiting(i));
    await st.flushState();
    let release;
    const held = new Promise((r) => { release = r; });
    st.runInTransaction(() => { st.deleteMempoolTxs(["t1"]); st._ff(() => held); });
    st.deleteMempoolTxs(["t1", "t2"]);
    st.deleteMempoolTxs(["t1"]);
    st.recordSeenVote(2, "n", "h2", true);
    await stored();
    expect((await onDisk()).votes).toContain("2|n|h2");
    expect((await rounds()).waiting).toEqual(["t1"]);
    release();
    await st.flushState();
    expect((await rounds()).waiting).toEqual([]);
    // It comes back while such a commit is on its way, and goes again.
    st.saveMempoolTx(waiting(1));
    st.runInTransaction(() => { st.deleteMempoolTxs(["t1"]); st._ff(() => new Promise((r) => setTimeout(r, 100))); });
    st.saveMempoolTx(waiting(1));
    st.deleteMempoolTxs(["t1"]);
    await st.flushState();
    expect((await rounds()).waiting).toEqual([]);
  });

  test("a record that a commit drops and takes again, or whose drop was undone, can be dropped after it", async () => {
    st.recordSeenVote(1, "n", "h1", true);
    for (const i of [1, 2]) st.saveMempoolTx(waiting(i));
    await st.flushState();
    const slow = () => st._ff(() => new Promise((r) => setTimeout(r, 100)));
    st.runInTransaction(() => {
      slow();
      st.deleteMempoolTxs(["t1"]);
      st.saveMempoolTx(waiting(1));
      expect(() => st.runInTransaction(() => { st.deleteMempoolTxs(["t2"]); throw new Error("undone"); })).toThrow("undone");
    });
    st.deleteMempoolTxs(["t1", "t2"]);
    await st.flushState();
    expect((await rounds()).waiting).toEqual([]);
    expect(st._dropping.size).toBe(0);
  });

  test("a drop undone in a commit leaves its earlier drops noted, and a row that came back through the state queue goes again", async () => {
    st.recordSeenVote(1, "n", "h1", true);
    st.saveMempoolTx(waiting(1));
    await st.flushState();
    const slow = () => st._ff(() => new Promise((r) => setTimeout(r, 100)));
    st.runInTransaction(() => {
      slow();
      st.deleteMempoolTxs(["t1"]);
      expect(() => st.runInTransaction(() => { throw new Error("undone"); })).toThrow("undone");
    });
    expect([...st._dropping.keys()]).toEqual(["mempool|t1"]);
    st.saveMempoolTx(waiting(1));
    await st.flushState();
    expect((await rounds()).waiting).toEqual(["t1"]);

    st.runInTransaction(() => { slow(); st.deleteMempoolTxs(["t1"]); });
    st.runInTransaction(() => { st.saveMempoolTx(waiting(1)); });
    st.deleteMempoolTxs(["t1"]);
    await st.flushState();
    expect((await rounds()).waiting).toEqual([]);
  });

  test.each(["certificates", "votes"])("what the rounds wrote before a prune is there for it (%s)", async (which) => {
    if (name === "SQLite") return;              // one connection there
    st.recordSeenVote(1, "n", "h1", true);
    await st.flushState();
    const insert = st._dbInsertRows.bind(st);
    jest.spyOn(st, "_dbInsertRows").mockImplementation(async (...a) => { await new Promise((r) => setTimeout(r, 150)); return insert(...a); });
    st.saveCertificate(cert(5));
    st.recordSeenVote(5, "n", "h5", true);
    if (which === "votes") st.pruneVotesSeenBefore(8); else st.pruneCertificatesBefore(8);
    await st.flushState();
    expect(which === "votes" ? (await onDisk()).votes : (await rounds()).certs).toEqual([]);
  });

  test("a state queue with nothing in it is not stuck, however long ago its last write was", () => {
    st._ffLastSettledMs -= 3_600_000;
    st._logLastSettledMs -= 3_600_000;
    expect(st.persistenceStats().last_settled_age_ms).toBe(0);
  });

  test("a vote during a bulk install waits for the rows buffered before it", async () => {
    for (const begun of [false, true]) {
      if (begun) { st.recordSeenVote(1, "n", "h1", true); await st.flushState(); }
      st.beginBulkInstall();
      st.saveCertificate(cert(begun ? 7 : 5));
      st.recordSeenVote(begun ? 8 : 6, "n", "h", true);
      await stored();
      expect((await rounds()).certs).toContain(begun ? "c7" : "c5");
      expect((await onDisk()).votes).toContain(begun ? "8|n|h" : "6|n|h");
      await st.endBulkInstall();
    }
  });

  test("a queue that goes on, or that waits for one that does, does not count as stuck", async () => {
    st.recordSeenVote(1, "n", "h1", true);
    await stored();
    const insert = st._dbInsertNow.bind(st);
    jest.spyOn(st, "_dbInsertNow").mockImplementation(async (...a) => { await new Promise((r) => setTimeout(r, 60)); return insert(...a); });
    let age = 0;
    const look = setInterval(() => { age = Math.max(age, st.persistenceStats().last_settled_age_ms); }, 5);
    for (let i = 2; i <= 11; i++) {             // ten statements in one transaction, and a commit that waits for them
      st.setConsensusMeta(`k${i}`, "x", true);
    }
    st.runInTransaction(() => { st.setConsensusMeta("committed", "1"); });
    await st.flushState();
    expect(age).toBeLessThan(400);
    age = 0;
    for (let i = 0; i < 10; i++) st._ff(() => new Promise((r) => setTimeout(r, 60)));
    st.saveMempoolTx({ ...waiting(1), tx_id: "odd \u0000" });
    st.recordSeenVote(20, "n", "h", true);      // waits for the state queue, which goes on
    await st.flushState();
    clearInterval(look);
    expect(age).toBeLessThan(400);
  });

  test("there are connections for each queue, the search index and reads, whatever the setting", async () => {
    const small = new KnexAdapter("better-sqlite3", { dbName: path.join(tmp, "pool.db"), dbPoolMax: 1 }, log);
    expect(small.knex.client.pool.max).toBe(4);
    await small.close();
    if (name !== "Postgres") return;
    const pg1 = new KnexAdapter("postgres", { dbUrl: require("../../knexfile").pg.connection, dbPoolMax: 1 }, log);
    expect(pg1.knex.client.pool.max).toBe(4);
    await pg1.close();
  });

  test("with nothing of the kind written the step runs at once", () => {
    let ran = false;
    st.recordSeenVote(1, "n", "h1");
    st.whenStored(() => { ran = true; });
    expect(ran).toBe(true);
  });
});

test("the synchronous SQLite store flushes a vote and an own batch to the disk, and only those", () => {
  const { SQLiteStore } = require("../../src/dag");
  const store = new SQLiteStore(path.join(tmp, "sync.db"));
  const at = [];
  const run = (stmt) => { const real = store._stmts[stmt]; store._stmts[stmt] = { run: (...a) => { at.push(store.db.pragma("synchronous", { simple: true })); return real.run(...a); } }; };
  run("saveSeenVote");
  run("setConsensusMeta");
  store.recordSeenVote(1, "n", "h");
  store.recordSeenVote(2, "n", "h", true);
  store.setConsensusMeta("b", "x");
  store.setConsensusMeta("b", "y", true);
  store.db.transaction(() => store.setConsensusMeta("b", "z", true))();
  expect(at).toEqual([1, 2, 1, 2, 1]);
  expect(store.db.pragma("synchronous", { simple: true })).toBe(1);
  store.close();
});
