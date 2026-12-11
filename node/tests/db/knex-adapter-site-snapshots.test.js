/**
 * @file tests/db/knex-adapter-site-snapshots.test.js
 * @description site_snapshots through the KnexAdapter, the path mainnet runs
 * (Postgres behind Knex): writes land in the DB in the mirror's canonical
 * shape, a repeat save changes nothing, the parity probe agrees, and a restart
 * hydrates the rows and the per-domain head so the chain rule and the state
 * root survive a reboot.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const fs = require("fs");
const os = require("os");
const { KnexAdapter } = require("../../src/db/knex-adapter");
const { computeStateMerkleRoot } = require("../../src/consensus/state-root");

const logStub = { info() { }, warn() { }, error() { } };
const T0 = 1794672650000;
const hex = (c) => c.repeat(64);

function snap(domain, seq, prev, txId, over = {}) {
  return {
    tx_id: txId, domain, seq, prev_snapshot_tx: prev, root: hex("a"), page_count: 30,
    template_hash: hex("b"), profile: "cf-web-1", wacz_hash: hex("c"), pack_hash: hex("d"),
    ai_signals_hash: hex("e"), captured_at: T0 + seq, signer_tip_id: "tip://id/US-aaaaaaaaaaaaaaaa",
    witness_vp_id: null, registered_at: T0 + 1000 * seq, ...over,
  };
}

describe("site_snapshots on the KnexAdapter", () => {
  let tmpDir, dbFile, a;

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-knex-site-"));
    dbFile = path.join(tmpDir, "site.db");
    a = new KnexAdapter("better-sqlite3", { dbName: dbFile }, logStub);
    await a.migrate();
  });

  afterAll(async () => {
    try { a.close(); } catch { /* ignore */ }
    if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  test("writes land in the DB in canonical shape; a repeat save changes nothing", async () => {
    a.saveSiteSnapshot(snap("theailab.org", 1, null, hex("1")));
    a.saveSiteSnapshot(snap("theailab.org", 2, hex("1"), hex("2"), { witness_vp_id: "tip://vp/US-0e7db4040667073a" }));
    a.saveSiteSnapshot(snap("theailab.org", 2, hex("1"), hex("2"), { root: hex("f") }));
    await a.flush();
    const rows = await a.knex("site_snapshots").orderBy("seq").select("*");
    expect(rows.map(r => [r.tx_id, Number(r.seq), r.prev_snapshot_tx, r.root, r.witness_vp_id, Number(r.registered_at)])).toEqual([
      [hex("1"), 1, null, hex("a"), null, T0 + 1000],
      [hex("2"), 2, hex("1"), hex("a"), "tip://vp/US-0e7db4040667073a", T0 + 2000],
    ]);
    expect(a.getLatestSiteSnapshot("theailab.org").tx_id).toBe(hex("2"));
    expect(a.getSiteSnapshot(hex("2")).root).toBe(hex("a"));
  });

  test("parity probe agrees on site_snapshots row counts", async () => {
    await a._ffChain;
    const exit = jest.spyOn(process, "exit").mockImplementation(() => { throw new Error("exit called"); });
    try {
      expect(a._paritySnapshot().site_snapshots).toBe(2);
      a._enqueueParityProbe();
      await a._ffChain;
      expect(exit).not.toHaveBeenCalled();
    } finally {
      exit.mockRestore();
    }
  });

  test("site pages and ingest state (off-DAG) go straight to the DB and read back from it", async () => {
    a.saveSitePages([{
      page_key: `site:${hex("2")}:0123456789abcdef`, snapshot_tx: hex("2"), domain: "theailab.org", seq: 2,
      url: "https://theailab.org/about", text_hash: hex("a"), page_hash: hex("b"), offsite: false,
      changed: true, kept: 0.75, paragraph_keys: "aa bb cc", created_at: T0,
    }]);
    a.saveSiteIngest({ snapshot_tx: hex("2"), domain: "theailab.org", seq: 2, state: "failed", attempts: 1, next_attempt_at: T0, last_error: "pack_unavailable: x", updated_at: T0 });
    await a.flush();
    const page = await a.getSitePage(`site:${hex("2")}:0123456789abcdef`);
    expect([page.url, Number(page.changed), Number(page.kept), page.paragraph_keys]).toEqual(["https://theailab.org/about", 1, 0.75, "aa bb cc"]);
    expect((await a.listSitePages(hex("2"))).map(r => r.page_key)).toEqual([`site:${hex("2")}:0123456789abcdef`]);
    expect((await a.listSiteIngestsDue(T0)).map(r => r.snapshot_tx)).toEqual([hex("2")]);
    a.saveSiteIngest({ snapshot_tx: hex("2"), domain: "theailab.org", seq: 2, state: "done", attempts: 2, next_attempt_at: 0, pages: 30, offsite: 0, source: "https://archive.test", updated_at: T0 + 1 });
    await a.flush();
    expect(await a.getSiteIngest(hex("2"))).toEqual(expect.objectContaining({ state: "done", source: "https://archive.test" }));
    expect(await a.listSiteIngestsDue(T0 + 10)).toEqual([]);
    expect(a.listSiteSnapshotsAfter("", 10).map(r => r.seq)).toEqual([1, 2]);
  });

  test("page labels and label counts persist; pages page by URL, filtered by label and by address text", async () => {
    const tx = hex("7");
    const page = (n, over) => ({
      page_key: `site:${tx}:${String(n).repeat(16)}`, snapshot_tx: tx, domain: "theailab.org", seq: 7,
      url: `https://theailab.org/p_${n}`, text_hash: hex("a"), page_hash: hex("b"), offsite: false,
      paragraph_keys: "", created_at: T0, ...over,
    });
    a.saveSitePages([
      page(1, { origin_code: "OH", origin_at: T0, origin_changes: 0 }),
      page(2, { origin_code: "AA", origin_at: T0, origin_changes: 1 }),
      page(3, {}),
      page(4, { url: "https://theailab.org/pq1" }),
    ]);
    a.saveSiteIngest({ snapshot_tx: tx, domain: "theailab.org", seq: 7, state: "done", attempts: 1, next_attempt_at: 0, labels: '{"OH":1,"AA":1,"AG":0,"MX":0,"none":1}', site_label: "MX", updated_at: T0 });
    await a.flush();
    expect(await a.getSitePage(page(2).page_key)).toEqual(expect.objectContaining({ origin_code: "AA", origin_changes: 1 }));
    expect(await a.getSiteIngest(tx)).toEqual(expect.objectContaining({ site_label: "MX", labels: '{"OH":1,"AA":1,"AG":0,"MX":0,"none":1}' }));
    const urls = async (opts) => (await a.listSitePagesPaged(tx, { limit: 10, ...opts })).map((r) => r.url.slice(-3));
    expect(await urls({})).toEqual(["p_1", "p_2", "p_3", "pq1"]);
    expect(await urls({ limit: 2 })).toEqual(["p_1", "p_2"]);
    expect(await urls({ cursor: "https://theailab.org/p_1" })).toEqual(["p_2", "p_3", "pq1"]);
    expect(await urls({ label: "none" })).toEqual(["p_3", "pq1"]);
    expect(await urls({ label: "AA" })).toEqual(["p_2"]);
    expect(await urls({ q: "P_3" })).toEqual(["p_3"]);
    // "_" is a LIKE wildcard; searched as text it must match the character itself, not "q".
    expect(await urls({ q: "p_1" })).toEqual(["p_1"]);
    expect(await urls({ q: "p3" })).toEqual([]);
  });

  test("a private snapshot keeps visibility in the DB; a page keeps its proof", async () => {
    a.saveSiteSnapshot(snap("private.example", 1, null, hex("5"), { visibility: "private" }));
    a.saveSitePages([{
      page_key: `site:${hex("5")}:0123456789abcdef`, snapshot_tx: hex("5"), domain: "private.example", seq: 1,
      url: "https://private.example/", text_hash: hex("a"), page_hash: hex("b"), offsite: false,
      changed: null, kept: null, paragraph_keys: "", proof: "l" + hex("c"), created_at: T0,
    }]);
    await a.flush();
    const row = await a.knex("site_snapshots").where({ tx_id: hex("5") }).first();
    expect(row.visibility).toBe("private");
    expect((await a.knex("site_snapshots").where({ tx_id: hex("1") }).first()).visibility).toBeNull();
    expect(a.getSiteSnapshot(hex("5")).visibility).toBe("private");
    expect(a.getSiteSnapshot(hex("1"))).not.toHaveProperty("visibility");
    expect((await a.getSitePage(`site:${hex("5")}:0123456789abcdef`)).proof).toBe("l" + hex("c"));
  });

  test("rows, the per-domain head and the state root survive an adapter restart", async () => {
    await a.flush();
    const rootBefore = computeStateMerkleRoot(a);
    a.close();

    const b = new KnexAdapter("better-sqlite3", { dbName: dbFile }, logStub);
    await b.migrate();
    try {
      expect(b.getLatestSiteSnapshot("theailab.org")).toEqual(snap("theailab.org", 2, hex("1"), hex("2"), { witness_vp_id: "tip://vp/US-0e7db4040667073a" }));
      expect(b.listSiteSnapshots("theailab.org", { limit: 5 }).map(r => r.seq)).toEqual([2, 1]);
      expect(b.getSiteSnapshot(hex("5")).visibility).toBe("private");
      expect(computeStateMerkleRoot(b)).toBe(rootBefore);
    } finally {
      b.close();
    }
    a = new KnexAdapter("better-sqlite3", { dbName: dbFile }, logStub);
    await a.migrate();
  });
});
