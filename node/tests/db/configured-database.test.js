/**
 * @file tests/db/configured-database.test.js
 * @description A node whose configured database cannot be opened stops.
 *
 * It used to go on with the SQLite file in its data directory, or with memory:
 * a new chain from genesis, reported as "connected (postgres)", while the real
 * database fell behind. Seen on three nodes at once, after a build that did not
 * know the migrations their databases already carried.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto } = require(path.join(SHARED, "crypto"));
const { initDAGAsync, MemoryStore, SQLiteStore } = require(path.join(SRC, "dag"));
const db = require(path.join(SRC, "db", "index"));
const { KnexAdapter } = require(path.join(SRC, "db", "knex-adapter"));

let dir, dbPath, connect, migrate;
beforeAll(initCrypto);
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-configured-db-"));
  dbPath = path.join(dir, "tip.db");
  connect = jest.spyOn(KnexAdapter.prototype, "connect").mockResolvedValue();
  migrate = jest.spyOn(KnexAdapter.prototype, "migrate").mockResolvedValue();
});
afterEach(() => {
  jest.useRealTimers();
  jest.restoreAllMocks();
  fs.rmSync(dir, { recursive: true, force: true });
});

const refused = (text = "connect ECONNREFUSED 127.0.0.1:5432") => Object.assign(new Error(text), { code: "ECONNREFUSED" });
/** A database that is down refuses whatever is asked of it. */
const down = (text) => { for (const call of [connect, migrate]) call.mockImplementation(async () => { throw refused(text); }); };

/** Start as the node does, let the pauses pass at once, and say what came out. */
async function start(dbDriver = "postgres") {
  jest.useFakeTimers({ doNotFake: ["nextTick", "setImmediate"] });
  let outcome = null;
  initDAGAsync({ dbDriver, dbPath }).then((dag) => { outcome = { dag }; }, (error) => { outcome = { error }; });
  let waited = 0;
  while (!outcome && waited < 600) { await jest.advanceTimersByTimeAsync(1000); waited++; }
  jest.useRealTimers();
  return { ...outcome, waited };
}

describe("the configured database cannot be opened", () => {
  test("a migration this release does not know: the node stops at once, on no other store", async () => {
    migrate.mockRejectedValue(new Error("The migration directory is corrupt, the following files are missing: 031_newer.js"));
    const { error, dag } = await start();
    expect(dag).toBeUndefined();
    expect(error.message).toMatch(/postgres.*031_newer\.js/);
    expect(migrate).toHaveBeenCalledTimes(1);
    expect(fs.existsSync(dbPath)).toBe(false);
  });

  test("a database that does not answer: the node waits about two minutes, then stops", async () => {
    down();
    const { error, waited } = await start();
    expect(error.cause.code).toBe("ECONNREFUSED");
    expect(waited).toBeGreaterThanOrEqual(110);
    expect(waited).toBeLessThanOrEqual(130);
    expect(migrate).not.toHaveBeenCalled();
    expect(fs.existsSync(dbPath)).toBe(false);
  });

  test("an error without a text is still named", async () => {
    down("");
    const { error } = await start();
    expect(error.message).toContain("ECONNREFUSED");
  });

  test("an adapter that cannot be loaded stops the node", () => {
    const file = path.join(SRC, "db", "knex-adapter");
    jest.isolateModules(() => {
      jest.doMock(file, () => { throw new Error("Cannot find module 'pg'"); });
      const { createStore } = require(path.join(SRC, "db", "index"));
      expect(() => createStore({ dbDriver: "postgres" })).toThrow("Cannot find module 'pg'");
    });
    jest.dontMock(file);
  });

  test.each(["postgresql", "pg", "sqlite3"])("a DB_DRIVER that is not known (%s) stops the node", async (name) => {
    const { error } = await start(name);
    expect(error.message).toMatch(new RegExp(`"${name}" is not known`));
    expect(fs.existsSync(dbPath)).toBe(false);
  });
});

describe("the start still works", () => {
  test("a database that comes up while the node waits is opened", async () => {
    for (let i = 0; i < 8; i++) connect.mockRejectedValueOnce(refused());
    const store = Object.assign(new MemoryStore(), { connect, migrate });   // stands for the adapter, writes nowhere
    jest.spyOn(db, "createStore").mockReturnValue(store);
    const { dag, error } = await start();
    expect(error).toBeUndefined();
    expect(dag._store).toBe(store);
    expect(connect).toHaveBeenCalledTimes(9);
    expect(migrate).toHaveBeenCalledTimes(1);
  });

  test("DB_DRIVER=sqlite opens the local file", async () => {
    const dag = await initDAGAsync({ dbDriver: "sqlite", dbPath });
    expect(dag._store).toBeInstanceOf(SQLiteStore);
    dag.close();
  });
});
