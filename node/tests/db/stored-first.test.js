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

  test("with nothing of the kind written the step runs at once", () => {
    let ran = false;
    st.recordSeenVote(1, "n", "h1");
    st.whenStored(() => { ran = true; });
    expect(ran).toBe(true);
  });
});
