"use strict";

// A node starts on its own database or not at all, and its image holds the libraries that were tested.

const fs = require("fs");
const os = require("os");
const path = require("path");
const { initCrypto } = require("../../shared/crypto");
const { initDAGAsync } = require("../src/dag");
const ROOT = path.resolve(__dirname, "../..");

beforeAll(() => initCrypto());

describe("a start without the database", () => {
  test("a database server that does not answer stops the start", async () => {
    jest.useFakeTimers({ doNotFake: ["nextTick", "setImmediate", "queueMicrotask"] });
    try {
      const start = initDAGAsync({ dbDriver: "postgres", dbUrl: "postgres://nobody@127.0.0.1:1/none" });
      let error;
      start.catch((e) => { error = e; });
      for (let i = 0; i < 20000 && !error; i++) { jest.advanceTimersByTime(50); await new Promise((r) => setImmediate(r)); }
      expect(error && error.message).toMatch(/^The configured database \(postgres\) cannot be opened: .*ECONNREFUSED/);
    } finally { jest.useRealTimers(); }
  }, 60000);

  test("a SQLite file that cannot be opened stops the start, memory on request does not", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "start-"));
    try {
      expect(await initDAGAsync({ dbDriver: "sqlite", dbPath: dir }).then(() => "started", () => "stopped")).toBe("stopped");
      const dag = await initDAGAsync({ dbDriver: "sqlite", dbPath: ":memory:" });
      expect(dag.count()).toBeGreaterThan(0);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  test("a missing SQLite driver stops the start", async () => {
    let isolated;
    jest.isolateModules(() => {
      jest.doMock("better-sqlite3", () => { throw new Error("not installed"); });
      require("./jest-setup");
      isolated = { dag: require("../src/dag"), crypto: require("../../shared/crypto") };
    });
    jest.dontMock("better-sqlite3");
    await isolated.crypto.initCrypto();
    const start = (dbPath) => isolated.dag.initDAGAsync({ dbDriver: "sqlite", dbPath }).then(() => "started", (e) => e.message);
    expect(await start("/nowhere/tip.db")).toBe("The SQLite database /nowhere/tip.db could not be opened");
    expect(await start(":memory:")).toBe("started");
  });
});

describe("node/image-lock.json", () => {
  const read = (f) => JSON.parse(fs.readFileSync(path.join(ROOT, f), "utf8"));
  test("is made for the dependencies of node/package.json (else run scripts/update-image-lock.sh)", () => {
    const lock = read("node/image-lock.json").packages;
    const pkg = read("node/package.json");
    expect(lock.node.dependencies).toEqual(pkg.dependencies);
    expect(lock.node.devDependencies).toEqual(pkg.devDependencies);
    for (const [name, p] of Object.entries(lock)) if (name.includes("node_modules/") && !p.link) expect([name, typeof p.integrity]).toEqual([name, "string"]);
  });
  test("both stages of the image use one exact Node.js release", () => {
    const from = fs.readFileSync(path.join(ROOT, "Dockerfile"), "utf8").match(/^FROM node:\S+/gm);
    expect(from).toHaveLength(2);
    expect(new Set(from).size).toBe(1);
    expect(from[0]).toMatch(/^FROM node:\d+\.\d+\.\d+-alpine$/);
  });
});
