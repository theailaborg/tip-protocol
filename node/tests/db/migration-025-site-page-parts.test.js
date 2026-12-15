/**
 * @file tests/db/migration-025-site-page-parts.test.js
 * @description Migration 025 moves each page's index pointer into site_page_part as its
 * text part (no hash, so it is indexed once more, then reused), drops 022's columns,
 * rolls back with the pointers restored, and tolerates a boot from schema.sql.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const os = require("os");
const fs = require("fs");
const knexLib = require("knex");

const MIGRATIONS_DIR = path.resolve(__dirname, "../../src/db/migrations");
const SCHEMA_SQL = path.resolve(__dirname, "../../src/db/schema.sql");
const NAME = "025_site_page_parts.js";
const hex = (c) => c.repeat(64);

let tmpDir;
beforeAll(() => { tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-mig-025-")); });
afterAll(() => { if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true }); });

function open(file) {
  return knexLib({
    client: "better-sqlite3",
    connection: { filename: path.join(tmpDir, file) },
    useNullAsDefault: true,
    migrations: { directory: MIGRATIONS_DIR, loadExtensions: [".js"] },
  });
}

const key = (tx, n) => `site:${hex(tx)}:${String(n).repeat(16)}`;
const page = (tx, seq, n, over = {}) => ({
  page_key: key(tx, n), snapshot_tx: hex(tx), domain: "p.example", seq, url: `https://p.example/${n}`,
  text_hash: hex("a"), page_hash: hex("b"), offsite: 0, changed: null, kept: null,
  paragraph_keys: "", proof: null, created_at: 1794672700000, index_key: key(tx, n), index_hash: hex("c"), ...over,
});

test("from 024: pointers become text parts, off-site pages get none, the columns go; down restores them", async () => {
  const k = open("upgrade.db");
  try {
    await k.migrate.latest();
    await k.migrate.down({ name: NAME });
    expect(await k.schema.hasTable("site_page_part")).toBe(false);
    await k("site_page").insert([
      page("1", 1, 1),
      page("2", 2, 1, { index_key: key("1", 1) }),
      page("2", 2, 2),
      page("2", 2, 3, { offsite: 1, index_key: null, index_hash: null }),
    ]);

    await k.migrate.up({ name: NAME });
    expect(await k.schema.hasColumn("site_page", "index_key")).toBe(false);
    expect(await k.schema.hasColumn("site_page", "index_hash")).toBe(false);
    const parts = await k("site_page_part").orderBy(["page_key", "store_key"]).select("*");
    expect(parts.map((r) => [r.page_key, r.store_key, r.part_hash, r.kind, Number(r.seq), r.snapshot_tx])).toEqual([
      [key("1", 1), key("1", 1), null, "text", 1, hex("1")],
      [key("2", 1), key("1", 1), null, "text", 2, hex("2")],
      [key("2", 2), key("2", 2), null, "text", 2, hex("2")],
    ]);
    expect(await k("site_page").count({ n: "*" }).first()).toEqual({ n: 4 });

    await k.migrate.down({ name: NAME });
    expect(await k.schema.hasTable("site_page_part")).toBe(false);
    const back = Object.fromEntries((await k("site_page").select("page_key", "index_key")).map((r) => [r.page_key, r.index_key]));
    expect(back).toEqual({ [key("1", 1)]: key("1", 1), [key("2", 1)]: key("1", 1), [key("2", 2)]: key("2", 2), [key("2", 3)]: null });

    await k.migrate.latest();
    expect(await k.schema.hasTable("site_page_part")).toBe(true);
    expect(await k.schema.hasColumn("site_page", "index_key")).toBe(false);
  } finally {
    await k.destroy();
  }
});

test("a boot where schema.sql already made the table runs the migration without error", async () => {
  const k = open("schema-first.db");
  try {
    const sql = fs.readFileSync(SCHEMA_SQL, "utf8");
    for (const stmt of sql.split(/;\s*\n/).map(s => s.trim()).filter(Boolean)) await k.raw(stmt);
    await k.migrate.latest();
    expect(await k.schema.hasTable("site_page_part")).toBe(true);
    expect(await k.schema.hasColumn("site_page", "index_key")).toBe(false);
  } finally {
    await k.destroy();
  }
});
