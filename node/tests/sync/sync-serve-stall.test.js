/**
 * @file tests/sync/sync-serve-stall.test.js
 * @description A cert-tail serve ends when its reader stops reading, so the
 * peer stops counting as served (the transport rebuild and the heartbeat
 * eviction stand down only while it does); a requester that gives up resets
 * its stream, since a plain close never tells the sender to stop.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");

const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto, shake256 } = require(path.join(SHARED, "crypto"));
const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createSyncHandler } = require(path.join(SRC, "sync", "sync-handler"));
const { loadTypes, encode } = require(path.join(SRC, "network", "proto"));

const STALL = CONSENSUS.SYNC_TOTAL_TIMEOUT_MS;

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
});

function fakeCert(round) {
  const hash = shake256(`cert:${round}`);
  return {
    hash,
    round,
    author_node_id: "tip://node/n1",
    batch: { round, author_node_id: "tip://node/n1", txs: [], signature: "00" },
    acknowledgments: [],
    parent_hashes: [],
    signature: "00",
  };
}

// Rounds 10-15, one cert each: a full reply is 8 frames (header, 6 certs, footer).
function servingHandler() {
  const dag = initDAG({ dbPath: ":memory:" });
  for (let r = 10; r <= 15; r++) dag.saveCertificate(fakeCert(r));
  return createSyncHandler({ dag, network: { handle: () => { } } });
}

// The serving side of a stream. The reader takes `take` frames then stops reading
// (the send window never refills, and an abort on a dead link does not settle it),
// waits `gapMs` before each next frame, or resets the stream after `resetAfter`.
function readerStream({ take = Infinity, gapMs = 0, resetAfter = Infinity } = {}) {
  const s = { taken: 0, aborted: null };
  s.source = (async function* () {
    yield encode("SyncRequest", { fromRound: 10, toRound: 0, merkleRoot: new Uint8Array(), batchSize: 100 });
  })();
  s.sink = async (src) => {
    for await (const _frame of src) {
      if (s.taken >= resetAfter) throw new Error("stream reset");
      if (s.taken >= take) await new Promise(() => { });
      s.taken++;
      if (gapMs) await new Promise((r) => setTimeout(r, gapMs));
    }
  };
  s.abort = (err) => { s.aborted = err; };
  s.close = () => { };
  return s;
}

describe("a cert-tail serve whose reader stops reading", () => {
  beforeEach(() => jest.useFakeTimers({ doNotFake: ["nextTick", "setImmediate"] }));
  afterEach(() => jest.useRealTimers());

  test("ends within the stall bound, aborts the stream, and the peer no longer counts as served", async () => {
    const sync = servingHandler();
    const s = readerStream({ take: 1 });
    let settled = false;
    sync.handleIncomingSync(s, "peer-x").then(() => { settled = true; });
    await jest.advanceTimersByTimeAsync(0);
    expect(s.taken).toBe(1);
    expect(sync.isServingTo("peer-x")).toBe(true);

    await jest.advanceTimersByTimeAsync(STALL - 1);
    expect(s.aborted).toBeNull();
    expect(settled).toBe(false);

    await jest.advanceTimersByTimeAsync(2);
    expect(s.aborted).toBeInstanceOf(Error);
    expect(settled).toBe(true);
    expect(sync.isServingTo("peer-x")).toBe(false);
  });

  test("a slow reader that keeps taking frames is served in full, well past one stall bound", async () => {
    const sync = servingHandler();
    const s = readerStream({ gapMs: Math.floor(STALL * 0.6) });
    let settled = false;
    sync.handleIncomingSync(s, "peer-x").then(() => { settled = true; });
    await jest.advanceTimersByTimeAsync(2 * STALL);
    expect(settled).toBe(false);
    expect(sync.isServingTo("peer-x")).toBe(true);
    while (!settled) await jest.advanceTimersByTimeAsync(STALL / 10);
    expect(s.aborted).toBeNull();
    expect(s.taken).toBe(8);
    expect(sync.isServingTo("peer-x")).toBe(true);   // the delivered tail drains
  });

  test("a reader that resets the stream leaves nothing draining", async () => {
    const sync = servingHandler();
    await sync.handleIncomingSync(readerStream({ resetAfter: 1 }), "peer-x");
    expect(sync.isServingTo("peer-x")).toBe(false);
  });

  test("a requester that resets before its request is read ends the serve without an error", async () => {
    const sync = servingHandler();
    const s = readerStream();
    s.source = (async function* () { throw new Error("stream reset"); })();
    await expect(sync.handleIncomingSync(s, "peer-x")).resolves.toBeUndefined();
    expect(sync.isServingTo("peer-x")).toBe(false);
  });

  test("one stalled serve does not clear another serve still streaming to the same peer", async () => {
    const sync = servingHandler();
    const stuck = readerStream({ take: 1 });
    const slow = readerStream({ gapMs: Math.floor(STALL * 0.6) });
    sync.handleIncomingSync(stuck, "peer-x");
    sync.handleIncomingSync(slow, "peer-x");
    await jest.advanceTimersByTimeAsync(STALL + 1);
    expect(stuck.aborted).toBeInstanceOf(Error);
    expect(slow.aborted).toBeNull();
    expect(sync.isServingTo("peer-x")).toBe(true);
  });
});

describe("a requester that gives up on a sync", () => {
  // The requesting side of a stream: the request is accepted, then the source
  // yields `chunks` and waits; only an abort ends it.
  function peerStream(chunks = []) {
    const s = { aborted: null };
    let fail;
    const ended = new Promise((_, reject) => { fail = reject; });
    ended.catch(() => { });
    s.sink = async (src) => { for await (const _req of src) { /* request sent */ } };
    s.source = (async function* () { yield* chunks; await ended; })();
    s.abort = (err) => { s.aborted = err; fail(err); };
    s.close = () => { };
    return s;
  }

  function requester(stream) {
    const dag = initDAG({ dbPath: ":memory:" });
    return createSyncHandler({ dag, network: { handle: () => { }, openStream: async () => stream } });
  }

  test("after a stall, resets the stream instead of closing it", async () => {
    const s = peerStream();
    const result = await requester(s).syncFromPeer("peer-z", { fromRound: 1, totalTimeoutMs: 50 });
    expect(result.imported).toBe(0);
    expect(s.aborted).toBeInstanceOf(Error);
  });

  test("after refusing an oversized reply, resets the stream", async () => {
    const s = peerStream([new Uint8Array(64)]);
    const result = await requester(s).syncFromPeer("peer-z", { fromRound: 1, maxResponseBytes: 16, totalTimeoutMs: 5000 });
    expect(result.imported).toBe(0);
    expect(s.aborted).toBeInstanceOf(Error);
  });
});
