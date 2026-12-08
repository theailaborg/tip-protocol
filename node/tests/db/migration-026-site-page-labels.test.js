/**
 * @file tests/db/migration-026-site-page-labels.test.js
 * @description Migration 026 adds each page's label state and each ingest row's label counts,
 * and clears the site index (pages, parts, site index rows, ingest state) so every snapshot is
 * indexed again in seq order; other index rows stay. Rolls back, and tolerates a boot from
 * schema.sql.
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
const NAME = "026_site_page_labels.js";
const hex = (c) => c.repeat(64);
const T = 1794672700000;

let tmpDir;
beforeAll(() => { tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-mig-026-")); });
afterAll(() => { if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true }); });

function open(file) {
  return knexLib({
    client: "better-sqlite3",
    connection: { filename: path.join(tmpDir, file) },
    useNullAsDefault: true,
    migrations: { directory: MIGRATIONS_DIR, loadExtensions: [".js"] },
  });
}

const siteKey = `site:${hex("1")}:${"1".repeat(16)}`;
const postKey = "tip://c/OH-0123456789abcd-c2ee";

test("from 025: label columns are added, the site index is cleared and other index rows stay; down drops the columns", async () => {
  const k = open("upgrade.db");
  try {
    await k.migrate.latest();
    await k.migrate.down({ name: NAME });
    expect(await k.schema.hasColumn("site_page", "origin_code")).toBe(false);
    expect(await k.schema.hasColumn("site_ingest", "labels")).toBe(false);
    await k("site_page").insert({
      page_key: siteKey, snapshot_tx: hex("1"), domain: "p.example", seq: 1, url: "https://p.example/1",
      text_hash: hex("a"), page_hash: hex("b"), offsite: 0, changed: null, kept: null, paragraph_keys: "", proof: null, created_at: T,
    });
    await k("site_page_part").insert({ page_key: siteKey, store_key: siteKey, part_hash: hex("c"), kind: "text", seq: 1, snapshot_tx: hex("1") });
    await k("site_ingest").insert({ snapshot_tx: hex("1"), domain: "p.example", seq: 1, state: "done", attempts: 1, next_attempt_at: 0, pages: 1, offsite: 0, updated_at: T });
    for (const ctid of [siteKey, postKey]) {
      await k("minhash_band").insert({ profile: "cf-text-3", band_idx: 0, band_hash: 7, tip_ctid: ctid });
      await k("perceptual_fingerprint").insert({ tip_ctid: ctid, component_idx: 0, modality: "text", profile: "cf-text-3", pipeline: "p", quality: null, fingerprint: "{}", created_at: T });
    }

    await k.migrate.up({ name: NAME });
    for (const col of ["origin_code", "origin_at", "origin_changes"]) expect(await k.schema.hasColumn("site_page", col)).toBe(true);
    for (const col of ["labels", "site_label"]) expect(await k.schema.hasColumn("site_ingest", col)).toBe(true);
    for (const table of ["site_page", "site_page_part", "site_ingest"]) expect(await k(table).count({ n: "*" }).first()).toEqual({ n: 0 });
    expect((await k("minhash_band").select("tip_ctid")).map((r) => r.tip_ctid)).toEqual([postKey]);
    expect((await k("perceptual_fingerprint").select("tip_ctid")).map((r) => r.tip_ctid)).toEqual([postKey]);

    await k.migrate.down({ name: NAME });
    expect(await k.schema.hasColumn("site_page", "origin_code")).toBe(false);
    expect(await k.schema.hasColumn("site_ingest", "site_label")).toBe(false);
    await k.migrate.latest();
    expect(await k.schema.hasColumn("site_page", "origin_changes")).toBe(true);
  } finally {
    await k.destroy();
  }
});

test("a boot where schema.sql already made the columns runs the migration without error", async () => {
  const k = open("schema-first.db");
  try {
    const sql = fs.readFileSync(SCHEMA_SQL, "utf8");
    for (const stmt of sql.split(/;\s*\n/).map(s => s.trim()).filter(Boolean)) await k.raw(stmt);
    await k.migrate.latest();
    expect(await k.schema.hasColumn("site_page", "origin_code")).toBe(true);
    expect(await k.schema.hasColumn("site_ingest", "labels")).toBe(true);
  } finally {
    await k.destroy();
  }
});
