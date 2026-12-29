/**
 * @file tests/db/knex-cert-window.test.js
 * @description Certificates kept for a joiner live in the database, not in memory.
 *
 * A snapshot source keeps every certificate its joiner will need. Memory must
 * still hold only the normal window, a restart must load only that window, and
 * the joiner must still receive every certificate below it.
 *
 * Runs on file SQLite through Knex, and on a server database when
 * TIP_CONFORMANCE_PG=1 and DB_* are set.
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
const { initCrypto, shake256 } = require(path.join(SHARED, "crypto"));
const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
const { KnexAdapter } = require(path.join(SRC, "db", "knex-adapter"));
const { createBullshark } = require(path.join(SRC, "consensus", "bullshark"));
const { computeStateMerkleRoot } = require(path.join(SRC, "consensus", "state-root"));
const { createSyncHandler } = require(path.join(SRC, "sync", "sync-handler"));
const { loadTypes, encode, decode } = require(path.join(SRC, "network", "proto"));
const { parseLengthPrefixedFrames } = require(path.join(SRC, "network", "framing"));
const { createStreamPair } = require("../helpers/stream-pair");

const NODE_ID = "tip://node/n1";
const WINDOW = CONSENSUS.GC_DEPTH;
const GC_LAG = 2 * CONSENSUS.GC_INTERVAL_COMMITS;   // rounds that can pass between two GC runs
const T0 = CONSENSUS.BFT_TIME_GENESIS_MS + 1000;

beforeAll(async () => {
  // The window is then the genesis gc_depth, so the tests need hundreds of rounds, not thousands.
  jest.spyOn(CONSENSUS, "CERT_RETENTION_MIN_ROUNDS", "get").mockReturnValue(1);
  await initCrypto();
  await loadTypes();
});
afterAll(() => jest.restoreAllMocks());

const pg = process.env.TIP_CONFORMANCE_PG === "1";
const backends = [["file SQLite through Knex", "better-sqlite3"]];
if (pg) backends.push(["Postgres", "postgres"]);

describe.each(backends)("certificate window on %s", (_name, driver) => {
  let dir, open;

  beforeEach(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-cert-window-"));
    open = [];
    if (driver === "postgres") {
      const s = await connect();
      for (const t of ["certificates", "commits", "consensus_meta", "nodes", "odd_rows"]) await s.knex(t).delete();
      await close(s);
    }
  });
  afterEach(async () => {
    for (const s of [...open]) await close(s);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  async function connect() {
    const config = driver === "postgres"
      ? { dbHost: process.env.DB_HOST, dbPort: Number(process.env.DB_PORT || 5432), dbName: process.env.DB_NAME, dbUser: process.env.DB_USER, dbPassword: process.env.DB_PASSWORD }
      : { dbName: path.join(dir, "node.db"), dbPoolMin: 1, dbPoolMax: 1 };
    const store = new KnexAdapter(driver, config);
    await store.migrate();
    open.push(store);
    return store;
  }
  async function close(store) {
    open = open.filter(s => s !== store);
    await store.flush();
    await store.knex.destroy();
  }

  const hashOf = (round) => shake256(`cert:${round}:${NODE_ID}`);
  const makeCert = (round) => ({
    hash: hashOf(round), round, author_node_id: NODE_ID,
    batch: { round, author_node_id: NODE_ID, txs: [], signature: "00" },
    acknowledgments: [], parent_hashes: round > 1 ? [hashOf(round - 1)] : [],
    signature: "00", timestamp: T0 + round,
  });

  function chain(store, pin) {
    store.saveNode({ node_id: NODE_ID, name: "n1", public_key: "00", status: "active", registered_at: 1767225600000 });
    const bullshark = createBullshark({
      dag: store, getNodeIds: () => [NODE_ID], onOrderedTxs: () => { }, certRetentionFloor: () => pin.floor,
    });
    let head = store.getLatestRound();
    return {
      bullshark,
      runTo(round, eachRound = () => { }) {
        while (head < round) {
          const cert = makeCert(++head);
          store.saveCertificate(cert);
          if (head % 2 === 0) bullshark.onRoundComplete([cert], head);
          eachRound(head);
        }
      },
    };
  }

  // What a joiner receives when it asks for everything from `fromRound`.
  async function ask(store, fromRound) {
    const handler = createSyncHandler({ dag: store, network: { handle: () => { }, openStream: async () => { throw new Error("not used"); } } });
    const { client, server } = createStreamPair();
    const serving = handler.handleIncomingSync(server, "joiner");
    await client.sink((async function* () {
      yield encode("SyncRequest", { fromRound, toRound: 0, merkleRoot: new Uint8Array(), batchSize: 100 });
    })());
    const chunks = [];
    for await (const chunk of client.source) chunks.push(chunk.subarray ? chunk.subarray() : chunk);
    await serving;
    const frames = parseLengthPrefixedFrames(Buffer.concat(chunks));
    return {
      header: decode("SyncResponseHeader", frames[0]),
      rounds: frames.slice(1, -1).map(f => Number(decode("Certificate", f).round)),
    };
  }
  const range = (from, to) => Array.from({ length: to - from + 1 }, (_, i) => from + i);

  test("while a joiner is served, memory stays at the window and the joiner still gets every certificate", async () => {
    const store = await connect();
    const pin = { floor: 0 };
    const net = chain(store, pin);
    net.runTo(200);
    pin.floor = 101;
    const head = 101 + 2 * WINDOW - GC_LAG;   // the joiner is almost two windows behind
    let most = 0;
    net.runTo(head, () => { most = Math.max(most, store.certificateCount()); });

    expect(net.bullshark.lastCommittedRound()).toBeGreaterThan(head - 4);
    expect(most).toBeLessThanOrEqual(WINDOW + 2 * GC_LAG);

    const { header, rounds } = await ask(store, 101);
    expect(header.snapshotRequired).toBe(false);
    expect(rounds).toEqual(range(101, head));
  }, 120000);

  test("a start over many windows of certificates loads one window and keeps the same state", async () => {
    let store = await connect();
    const pin = { floor: 1 };
    const net = chain(store, pin);
    net.runTo(5 * WINDOW);
    const stateRoot = computeStateMerkleRoot(store);
    await close(store);

    store = await connect();
    expect(store.certificateCount()).toBeLessThanOrEqual(WINDOW + 101);
    expect(store.getLatestRound()).toBe(5 * WINDOW);
    expect(computeStateMerkleRoot(store)).toBe(stateRoot);

    // the commit rule resumes at the same round, with everything in the window
    const after = createBullshark({ dag: store, getNodeIds: () => [NODE_ID], onOrderedTxs: () => { } });
    expect(after.lastCommittedRound()).toBe(5 * WINDOW);
    expect(store.getCertificatesByRound(4 * WINDOW)).toHaveLength(1);

    // and a joiner that needs the older rounds is still served, from the database
    const { header, rounds } = await ask(store, WINDOW);
    expect(header.snapshotRequired).toBe(false);
    expect(rounds).toEqual(range(WINDOW, 5 * WINDOW));
  }, 120000);

  test("commits far behind the stored certificates: everything still to be ordered is loaded", async () => {
    process.env.TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND = "1";
    try {
      let store = await connect();
      for (let r = 1; r <= 4 * WINDOW; r++) store.saveCertificate(makeCert(r));
      store.setConsensusMeta("det_last_applied_wave", WINDOW);   // its votes are in round 2 * WINDOW + 2
      store.setConsensusMeta("det_last_applied_anchor", hashOf(2 * WINDOW + 1));
      await close(store);

      store = await connect();
      expect(store.getEarliestCertRound()).toBeLessThanOrEqual(WINDOW + 2);
      expect(store.getEarliestCertRound()).toBeGreaterThan(1);
      const after = createBullshark({ dag: store, getNodeIds: () => [NODE_ID], onOrderedTxs: () => { } });
      expect(after.lastCommittedRound()).toBe(2 * WINDOW + 2);
    } finally { delete process.env.TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND; }
  }, 120000);

  test("before the new commit rule starts, commits far behind are resumed where they stopped", async () => {
    process.env.TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND = "1000001";
    try {
      let store = await connect();
      const net = chain(store, { floor: 0 });
      net.runTo(200);
      const committed = net.bullshark.lastCommittedRound();
      expect(Number(store.getConsensusMeta("det_prev_anchor_round"))).toBe(committed);
      // rounds go on without a commit, for longer than one window
      for (let r = 201; r <= 4 * WINDOW; r++) store.saveCertificate(makeCert(r));
      await close(store);

      store = await connect();
      const after = createBullshark({ dag: store, getNodeIds: () => [NODE_ID], onOrderedTxs: () => { } });
      expect(after.lastCommittedRound()).toBe(committed);
      expect(store.getCertificatesByRound(committed + 1)).toHaveLength(1);
    } finally { delete process.env.TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND; }
  }, 120000);

  test("once nothing is kept for a joiner the rows go too, and a late request starts from a snapshot", async () => {
    const store = await connect();
    const pin = { floor: 101 };
    const net = chain(store, pin);
    net.runTo(3 * WINDOW);
    pin.floor = 0;
    net.runTo(3 * WINDOW + 2 * GC_LAG);
    await store.flush();
    const { lo } = await store.knex("certificates").min({ lo: "round" }).first();
    expect(Number(lo)).toBe(store.getEarliestCertRound());

    const { header, rounds } = await ask(store, 101);
    expect(header.snapshotRequired).toBe(true);
    expect(rounds).toEqual([]);
  }, 120000);

  test("a certificate its table cannot hold is served from below the window too", async () => {
    let store = await connect();
    const net = chain(store, { floor: 1 });
    const longId = "tip://node/" + "n".repeat(600);
    store.saveCertificate({ ...makeCert(1), hash: shake256("long"), author_node_id: longId });
    net.runTo(2 * WINDOW);
    expect((await ask(store, 1)).rounds.slice(0, 2)).toEqual([1, 1]);
    await close(store);

    store = await connect();
    expect(store.getCertificate(shake256("long"))).toBeNull();   // below the window: not in memory
    const { header, rounds } = await ask(store, 1);
    expect(header.snapshotRequired).toBe(false);
    expect(rounds).toEqual([1, ...range(1, 2 * WINDOW)]);
  }, 120000);

  test("rounds dropped while a joiner is reading end the read with an error, not a gap", async () => {
    const store = await connect();
    const net = chain(store, { floor: 101 });
    net.runTo(3 * WINDOW);
    const read = store.streamCertificates(101, 3 * WINDOW);
    expect((await read.next()).value.round).toBe(101);
    store.pruneCertificatesBefore(2 * WINDOW);
    await expect((async () => { for await (const c of read) void c; })()).rejects.toThrow(/no longer stored/);
  }, 120000);
});
