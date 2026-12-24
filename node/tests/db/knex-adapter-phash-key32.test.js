"use strict";

// phash_key32 on the Knex adapter: keys only for usable codes, a failed key
// write never stops the node, and the backfill fills older rows and resumes.

const path = require("path");
const fs = require("fs");
const os = require("os");
const { KnexAdapter } = require("../../src/db/knex-adapter");
const { storeKeys32 } = require("../../src/perceptual/key32");

const warns = [];
const logStub = { info() {}, warn(m) { warns.push(m); }, error() {} };

function code(ctid, frame, quality, pdq) {
  const row = { ctid, component_idx: 0, frame, profile: "cf-image-1", modality: "image", ts: null, quality, pdq };
  for (let c = 0; c < 16; c++) row[`c${c}`] = parseInt(pdq.slice(c * 4, c * 4 + 4), 16);
  return row;
}
const settle = (a) => new Promise((r) => setTimeout(r, 50)).then(() => a._ffChain).then(() => new Promise((r) => setTimeout(r, 50)));

describe("phash_key32 on the Knex adapter", () => {
  let a; let dir;
  beforeEach(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-key32-"));
    a = new KnexAdapter("better-sqlite3", { dbName: path.join(dir, "k.db") }, logStub);
    await a.migrate();
    warns.length = 0;
  });
  afterEach(async () => { await a.knex.destroy(); fs.rmSync(dir, { recursive: true, force: true }); });

  test("keys are written for usable codes only", async () => {
    a.savePhashCodes([code("OH-a", 0, 90, "ab".repeat(32)), code("OH-flat", 0, 5, "00".repeat(32))]);
    await settle(a);
    const rows = await a.knex("phash_key32").select("tip_ctid", "key");
    expect(rows.every((r) => r.tip_ctid === "OH-a")).toBe(true);
    expect(rows.map((r) => Number(r.key)).sort((x, y) => x - y)).toEqual(storeKeys32("ab".repeat(32)).sort((x, y) => x - y));
  });

  test("a failed key write warns and never exits the node", async () => {
    const exit = jest.spyOn(process, "exit").mockImplementation(() => { throw new Error("exit called"); });
    await a.knex.schema.dropTable("phash_key32");
    a.savePhashCodes([code("OH-b", 0, 90, "cd".repeat(32))]);
    await settle(a);
    expect(exit).not.toHaveBeenCalled();
    expect(warns.some((w) => /phash_key32 write skipped/.test(w))).toBe(true);
    expect((await a.knex("phash_code").count({ n: "*" }))[0].n).toBe(1);
    exit.mockRestore();
  });

  test("the backfill fills older rows in batches, resumes from its cursor and finishes once", async () => {
    const rows = [];
    for (let i = 0; i < 25; i++) rows.push({ ...code(`OH-${String(i).padStart(3, "0")}`, 0, 90, (i + 16).toString(16).padStart(2, "0").repeat(32)) });
    rows.push(code("OH-low", 0, 3, "11".repeat(32)));
    await a.knex("phash_code").insert(rows.map(({ ctid, ...r }) => ({ tip_ctid: ctid, ...r })));   // as if written before 030
    expect(a.phashKey32Ready()).toBe(false);
    // Stop after the first batch, as a crash would.
    await a.knex("phash_key32_state").insert({ id: 1, done: false, rows_done: 0 });
    const first = await a.knex("phash_code").select("tip_ctid", "component_idx", "frame").orderBy([{ column: "tip_ctid" }, { column: "component_idx" }, { column: "frame" }]).limit(10);
    const last = first[first.length - 1];
    await a.knex("phash_key32_state").where({ id: 1 }).update({ after_ctid: last.tip_ctid, after_component_idx: last.component_idx, after_frame: last.frame, rows_done: 10 });
    const r = await a.backfillPhashKey32({ batch: 7, pauseMs: 0 });
    expect(r.done).toBe(true);
    expect(a.phashKey32Ready()).toBe(true);
    const keyed = await a.knex("phash_key32").distinct("tip_ctid");
    expect(keyed.length).toBe(15);                         // the 15 rows after the cursor; the low-quality one is left out
    const again = await a.backfillPhashKey32({ batch: 7, pauseMs: 0 });
    expect(again.done).toBe(true);
  });
});
