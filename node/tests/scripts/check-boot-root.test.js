"use strict";

// scripts/check-boot-root.js, run as an upgrade runs it: it must give the root a start gives.

const path = require("path");
const fs = require("fs");
const os = require("os");
const { spawnSync } = require("child_process");
const { randomBytes } = require("crypto");
const { initCrypto } = require("../../../shared/crypto");
const { KnexAdapter } = require("../../src/db/knex-adapter");
const { log } = require("../../src/logger");

const SCRIPT = path.resolve(__dirname, "../../../scripts/check-boot-root.js");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "boot-root-"));
beforeAll(async () => { await initCrypto(); });
afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));

// On file SQLite, and on Postgres with TIP_CONFORMANCE_PG=1.
const DATABASES = [["SQLite", async () => {
  const f = path.join(tmp, "a.db");
  return { open: () => new KnexAdapter("better-sqlite3", { dbName: f }, log), env: { DB_DRIVER: "better-sqlite3", DB_NAME: f, DATABASE_URL: "" }, done: async () => {} };
}]];
if (process.env.TIP_CONFORMANCE_PG === "1") {
  const { pg } = require("../../knexfile");
  DATABASES.push(["Postgres", async () => {
    const admin = require("knex")(pg);
    const schema = `gate_${randomBytes(8).toString("hex")}`;
    await admin.schema.createSchema(schema);
    const c = pg.connection;
    const url = `postgres://${encodeURIComponent(c.user)}:${encodeURIComponent(c.password)}@${c.host}:${c.port}/${c.database}?options=${encodeURIComponent(`-c search_path=${schema}`)}`;
    return {
      open: () => new KnexAdapter("postgres", { dbUrl: url }, log), env: { DB_DRIVER: "postgres", DATABASE_URL: url },
      done: async () => { await admin.schema.dropSchema(schema, true); await admin.destroy(); },
    };
  }]);
}

test.each(DATABASES)("%s: a row its column cannot hold counts, with and without --migrate; a wrong root is told apart from a peer that moved on", async (_name, make) => {
  const where = await make();
  const check = (...args) => {
    const r = spawnSync(process.execPath, [SCRIPT, ...args], { cwd: tmp, encoding: "utf8", env: { ...process.env, ...where.env } });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  const st = where.open();
  await st.migrate();
  st.saveInterest({ slug: "plain", label: "Plain", category: "c", registered_at: 1, registered_by_vp_id: "v", tx_id: "t1" });
  st.saveInterest({ slug: "odd", label: "a\u0000b", category: "c", registered_at: 1, registered_by_vp_id: "v", tx_id: "t2" });
  await st.flushState();
  expect(await st.knex("odd_rows").count({ n: "*" })).toEqual([{ n: 1 }]);
  const root = st.mirror.stateRoot();
  st.saveCommit({ round: 7, anchor_cert_hash: "a", leader_node_id: "n", committee: [], consensus_index: 1, state_merkle_root: root, txs_merkle_root: "t", cert_timestamp: 1, committed_at: 1, anchor_batch_hash: "b", support_count: 1 });
  await st.flushState();
  await st.close();

  expect(check("--expect", root)).toMatchObject({ code: 0, out: expect.stringContaining("MATCH: safe to restart") });
  expect(check("--migrate", "--expect", root)).toMatchObject({ code: 0 });
  const later = check("--migrate", "--expect", "f".repeat(64));
  expect(later.code).toBe(1);
  expect(later.out).toContain("as its own last commit, round 7, left it");
  expect(later.out).toContain("MISMATCH");

  // As after a while on a release that does not know odd_rows: the row in the table is the newer one.
  const both = where.open();
  await both.knex("interests_registry").insert({ ...(await both.knex("interests_registry").where({ slug: "plain" }).first()), slug: "odd", label: "newer" });
  await both.close();
  const reader = where.open();
  await reader.hydrateOnly();
  const newer = reader.mirror.stateRoot();
  await reader.close();
  expect(newer).not.toBe(root);
  expect(check("--expect", newer).code).toBe(0);
  expect(check("--expect", root).code).toBe(1);
  const left = where.open();
  expect((await left.knex("odd_rows").where({ table_name: "interests_registry" })).length).toBe(1);   // it only read
  await left.knex("consensus_meta").insert({ key: "snapshot_install_state", value: "in_progress:7" });
  await left.close();
  const half = check("--migrate", "--expect", newer);
  expect(half).toMatchObject({ code: 1, out: expect.stringContaining("install is not finished") });
  expect(half.out).not.toContain("MATCH: safe");

  const again = where.open();
  expect((await again.knex("odd_rows").where({ table_name: "interests_registry" })).length).toBe(0);  // --migrate does what a start does
  await again.knex("consensus_meta").where({ key: "snapshot_install_state" }).del();
  await again.knex("interests_registry").where({ slug: "plain" }).del();
  await again.close();
  const broken = check("--expect", root);
  expect(broken.code).toBe(1);
  expect(broken.out).toContain("does not rebuild to its own last commit either");
  await where.done();
}, 60000);
