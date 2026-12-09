/**
 * @file tests/db/migration-017-identity-org-id-basis.test.js
 * @description Migration 017 adds the nullable identities.org_id_basis column,
 * leaves existing rows null (so their state-root leaf is unchanged), rolls back
 * cleanly, re-applies, and does not crash a boot where schema.sql already
 * created the column (the SQLite path runs schema.sql before knex migrations).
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
const NAME = "017_identity_org_id_basis.js";

let tmpDir;
beforeAll(() => { tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-mig-017-")); });
afterAll(() => { if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true }); });

function open(file) {
  return knexLib({
    client: "better-sqlite3",
    connection: { filename: path.join(tmpDir, file) },
    useNullAsDefault: true,
    migrations: { directory: MIGRATIONS_DIR, loadExtensions: [".js"] },
  });
}

const ROW = {
  tip_id: "tip://id/US-aaaaaaaaaaaaaaaa", region: "US", verification_tier: "T1",
  tip_id_type: "organization", status: "active", registered_at: 1783036800000,
};

test("up adds a nullable column that existing rows leave null; down removes it; up restores it", async () => {
  const k = open("fresh.db");
  try {
    await k.migrate.latest();
    expect(await k.schema.hasColumn("identities", "org_id_basis")).toBe(true);

    await k("identities").insert(ROW);
    const [row] = await k("identities").where({ tip_id: ROW.tip_id });
    expect(row.org_id_basis).toBeNull();

    await k.migrate.down({ name: NAME });
    expect(await k.schema.hasColumn("identities", "org_id_basis")).toBe(false);
    await k.migrate.up({ name: NAME });
    expect(await k.schema.hasColumn("identities", "org_id_basis")).toBe(true);
    const [{ n }] = await k("identities").count({ n: "*" });
    expect(Number(n)).toBe(1);
  } finally {
    await k.destroy();
  }
});

test("a database built from schema.sql already has the column, and latest() still succeeds", async () => {
  const k = open("from-schema.db");
  try {
    for (const stmt of fs.readFileSync(SCHEMA_SQL, "utf8").split(/;\s*\n/).map((s) => s.trim()).filter(Boolean)) {
      await k.raw(stmt);
    }
    expect(await k.schema.hasColumn("identities", "org_id_basis")).toBe(true);
    await expect(k.migrate.latest()).resolves.toBeDefined();
  } finally {
    await k.destroy();
  }
});
