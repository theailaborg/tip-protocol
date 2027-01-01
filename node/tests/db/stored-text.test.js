"use strict";

// Text a database cannot hold as it stands, and index rows it refuses: the node keeps
// running, and what it reads after a restart is what it had in memory.

const path = require("path");
const fs = require("fs");
const os = require("os");
const { initCrypto } = require("../../../shared/crypto");
const { initDAG } = require("../../src/dag");
const { KnexAdapter } = require("../../src/db/knex-adapter");
const { createRejectionSink } = require("../../src/consensus/tx-rejection-sink");
const { ingestFingerprint } = require("../../src/perceptual/ingest");
const { noteText } = require("../../src/lib/db-text");
const { log } = require("../../src/logger");

const TIP = "tip://id/US-aabbccdd11223344";
const ODD = ["cut \ud83d", "\udc00 first", "nul \u0000 inside", "\u0001json:\"x\"", "\u0001json:", "fine \ud83d\ude00", "\ud83d".repeat(700)];

describe("db-text", () => {
  test("notes always fit", () => {
    expect(noteText("a\u0000b\ud83d", 10)).toBe("a?b\ufffd");
    expect(noteText("x".repeat(9) + "\ud83d\ude00", 10)).toBe("x".repeat(9));
    for (const s of ["\u0000", "\ud83d", "\ud83d\ude00", "\u20ac", "x"]) expect(Buffer.byteLength(noteText(s.repeat(900), 512))).toBeLessThanOrEqual(512);
    expect(noteText({ toString: 1 }, 64)).toBe('{"toString":1}');
    expect(noteText(null, 5)).toBeNull();
  });
});

const rows = (dag, s) => {
  dag.saveIdentity({ tip_id: TIP, region: "US", public_key: "aa", root_public_key: "aa", vp_id: "tip://vp/v", verification_tier: "T1",
    founding: false, status: "active", registered_at: 1767225600000, tx_id: "a".repeat(64), creator_name: s });
  dag.savePlatformLink({ id: `${TIP}::github`, tip_id: TIP, platform: "github", handle: s, profile_url: s, status: "active", linked_at: 1,
    verified_at: 1, unlinked_at: null, unlink_tx_id: null, node_id: "tip://node/n", tx_id: "b".repeat(64) });
  dag.savePrescanReview({ review_id: "r1", ctid: "tip://c/OH-1", creator_tip_id: TIP, assigned_reviewer: TIP, triggered_at_round: 1,
    triggered_at_ms: 1, state: "triggered", decision_note: s });
};
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "stored-text-"));
let files = 0;
const file = () => path.join(tmp, `${files++}.db`);
afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));
const read = (dag) => [dag.getIdentity(TIP).creator_name, dag.getPlatformLink(TIP, "github").handle,
  dag.getPlatformLinksByTipId(TIP)[0].profile_url, dag.getPrescanReview("r1").decision_note];

describe.each(["SQLite store", "Knex store"])("%s", (kind) => {
  beforeAll(() => initCrypto());
  const opener = (f) => async () => {
    if (kind === "SQLite store") return initDAG({ dbPath: f });
    const store = new KnexAdapter("better-sqlite3", { dbName: f }, log);
    await store.migrate();
    store.flushed = () => store.flush();
    return store;
  };
  const settle = async (d) => { if (d.flushed) await d.flushed(); };

  test.each(ODD.map((s, i) => [i, s]))("text %i has the same value and state root after a restart", async (_i, s) => {
    const open = opener(file());
    const a = await open();
    rows(a, s);
    await settle(a);
    const root = a.stateRoot();
    expect(read(a)).toEqual([s, s, s, s]);
    const b = await open();
    expect(read(b)).toEqual([s, s, s, s]);
    expect(b.stateRoot()).toBe(root);
    b.rebuildStateTree?.();
    expect(b.stateRoot()).toBe(root);
  });
});

describe("SQLite file", () => {
  test("no value can be taken for an escaped one", async () => {
    await initCrypto();
    const f = file();
    const a = initDAG({ dbPath: f });
    const markOf = (file) => { const raw = new (require("better-sqlite3"))(file); try { return raw.prepare("SELECT mark FROM text_mark").pluck().get(); } finally { raw.close(); } };
    const mark = markOf(f);
    const other = file();
    initDAG({ dbPath: other }); initDAG({ dbPath: f });
    expect(markOf(other)).not.toBe(mark);
    expect(markOf(f)).toBe(mark);
    rows(a, "\u0001json:\"x\"");   // a file written before this release holds such text as it is
    const raw = new (require("better-sqlite3"))(f);
    expect(raw.prepare("SELECT creator_name AS n FROM identities WHERE tip_id=?").get(TIP).n).toBe("\u0001json:\"x\"");
    raw.close();
  });
});

describe("stores agree", () => {
  test("the same rows give the same root in memory, SQLite and Knex", async () => {
    await initCrypto();
    for (const s of ODD) {
      const mem = initDAG({ dbPath: ":memory:" });
      const lite = initDAG({ dbPath: file() });
      const knex = new KnexAdapter("better-sqlite3", { dbName: file() }, log);
      await knex.migrate();
      rows(mem, s); rows(lite, s); rows(knex, s);
      await knex.flush();
      const fresh = (st) => JSON.stringify([...st.iterateCanonicalState()].filter((r) => ["identities", "platform_links", "prescan_reviews"].includes(r.table) && JSON.stringify(r.row).includes(TIP)));
      const base = mem._store || mem;
      expect(fresh(knex.mirror)).toBe(fresh(base));
      expect(fresh(lite._store || lite)).toBe(fresh(base));
      expect(fresh(base)).toContain(JSON.stringify(s).slice(1, -1));
      knex.close();
    }
  });
});

describe("a write the database refuses", () => {
  let exit, dag, store;
  beforeEach(async () => {
    await initCrypto();
    exit = jest.spyOn(process, "exit").mockImplementation(() => {});
    store = new KnexAdapter("better-sqlite3", { dbName: file() }, log);
    await store.migrate();
    dag = store;
  });
  afterEach(() => { exit.mockRestore(); store.close(); });
  // A missing table: an error of its own, unlike a trigger, which reads as a duplicate row.
  const refuse = (table) => store.knex.raw(`alter table ${table} rename to ${table}_gone`);
  const image = { kind: "image", tier: "full", profile: "cf-image-1", quality: 80, pdq: "ab".repeat(32) };

  test.each(["perceptual_fingerprint", "phash_code"])("%s: the item is left out, the node runs on", async (table) => {
    await refuse(table);
    await ingestFingerprint(dag, image, { ctid: "tip://c/OH-1", createdAt: 1 });
    await store.flush();
    expect(exit).not.toHaveBeenCalled();
    rows(dag, "after");
    await store.flush();
    expect((await store.knex("platform_links").select("*")).length).toBe(1);
  });

  test("a record's own table still stops the node", async () => {
    await refuse("platform_links");
    rows(dag, "x");
    await store.flush();
    expect(exit).toHaveBeenCalledWith(78);
  });

  test("an index write during a commit or a bulk install is not part of either", async () => {
    await refuse("phash_code");
    dag.runInTransaction(() => {
      rows(dag, "kept");
      dag.savePhashCodes([{ ctid: "tip://c/OH-1", component_idx: 0, frame: 0, profile: "p", modality: "image", quality: 80, pdq: image.pdq }]);
    });
    await store.flush();
    expect((await store.knex("platform_links").select("*")).length).toBe(1);
    store.beginBulkInstall();
    dag.savePerceptualFingerprint({ ctid: "tip://c/OH-2", component_idx: 0, modality: "image", profile: "p", pipeline: "{}", quality: 1, fingerprint: "{}", created_at: 1 });
    await store.flush();
    expect((await store.knex("perceptual_fingerprint").select("*")).length).toBe(1);
    store.endBulkInstall();
    await store.flush();
    expect(exit).not.toHaveBeenCalled();
  });

  test("a rejected record is noted whatever it holds", async () => {
    const persist = createRejectionSink({ dag, nodeId: "tip://node/n" });
    const bad = [
      { tx_id: "x".repeat(500), tx_type: "NOPE\u0000", data: {} },
      { tx_id: "id\u0000\ud83d", tx_type: "T".repeat(500), data: { tip_id: "\u0000".repeat(900) } },
      { tx_id: { toString: 1 }, tx_type: { a: 1 }, data: { tip_id: { b: 1 } } },
      { tx_id: "revoke", tx_type: "REVOKE_VOLUNTARY", data: { tip_id: "t\u0000".repeat(600) } },
      { tx_id: "revoke2", tx_type: "REVOKE_VOLUNTARY", data: { tip_id: { c: 1 } } },
    ];
    for (const tx of bad) persist(tx, "revalidation_failed", `detail \u0000 ${"d".repeat(5000)}`, { round: 1 });
    await store.flush();
    expect(exit).not.toHaveBeenCalled();
    const saved = await store.knex("tx_rejections").select("*");
    expect(saved.length).toBe(bad.length);
    for (const r of saved) {
      expect(r.tx_id.length).toBeLessThanOrEqual(128);
      expect((r.tx_type || "").length).toBeLessThanOrEqual(64);
      expect((r.subject_tip_id || "").length).toBeLessThanOrEqual(512);
      expect(r.reason_detail.length).toBeLessThanOrEqual(2000);
      for (const v of Object.values(r)) if (typeof v === "string") expect(/\u0000|\p{Surrogate}/u.test(v)).toBe(false);
    }
  });
});
