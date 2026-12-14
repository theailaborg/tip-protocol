/**
 * @file tests/db/migration-029-org-members-roles-claim.test.js
 * @description Migration 029 adds the nullable org_members.roles_claim column,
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
const NAME = "029_org_members_roles_claim.js";

let tmpDir;
beforeAll(() => { tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-mig-029-")); });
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
  invite_tx_id: "inv-1", org_tip_id: "tip://id/US-aaaaaaaaaaaaaaaa", member_tip_id: "tip://id/IN-bbbbbbbbbbbbbbbb",
  role: "author", status: "active", invited_at: 1783036800000,
};

test("up adds a nullable column that existing rows leave null; down removes it; up restores it", async () => {
  const k = open("fresh.db");
  try {
    await k.migrate.latest();
    expect(await k.schema.hasColumn("org_members", "roles_claim")).toBe(true);

    await k("org_members").insert(ROW);
    const [row] = await k("org_members").where({ invite_tx_id: ROW.invite_tx_id });
    expect(row.roles_claim).toBeNull();

    await k.migrate.down({ name: NAME });
    expect(await k.schema.hasColumn("org_members", "roles_claim")).toBe(false);
    await k.migrate.up({ name: NAME });
    expect(await k.schema.hasColumn("org_members", "roles_claim")).toBe(true);
    const [{ n }] = await k("org_members").count({ n: "*" });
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
    expect(await k.schema.hasColumn("org_members", "roles_claim")).toBe(true);
    await expect(k.migrate.latest()).resolves.toBeDefined();
  } finally {
    await k.destroy();
  }
});
