/**
 * @file tests/consensus/mempool.test.js
 * @description Mempool unit tests, with focus on `addFront` — the
 * front-prepending insert added in #64 to support orphan-batch
 * requeueing without starving the original (older) submission.
 *
 * Coverage map:
 *   1. baseline `add` + `drain` ordering (FIFO via Map insertion order)
 *      — pinned because `addFront` only preserves "older = drained
 *      first" semantics if the underlying `drain` honors insertion
 *      order. Lock the contract `addFront` relies on.
 *   2. `addFront` happy path — single front-loaded tx drains before
 *      any back-added tx, with custom `receivedAt` honored.
 *   3. `addFront` rejection paths — duplicate, mempool_full,
 *      missing tx_id.
 *   4. multi-tx requeue under reverse-iteration — caller-side pattern
 *      from `narwhal._resetRoundState` preserves original batch FIFO
 *      after the txs come back through `addFront`.
 *   5. `addFront` side effects — onTxAdded callback fires (so Narwhal
 *      wakes from idle), counters increment, dag.saveMempoolTx is
 *      called for crash recovery.
 *   6. age-based eviction respects the caller-supplied `receivedAt`
 *      so an orphan-requeued tx doesn't get a fresh TTL it didn't
 *      earn (would mask starvation).
 *
 * Why this matters: the "narwhal-stale-batch" regression (#64) only
 * holds end-to-end if `addFront` preserves submit order on requeue.
 * If a future refactor drops the Map-pivot or appends instead of
 * prepends, the orphan tx ages out behind newer arrivals and the
 * silent-loss bug returns under load — these tests are the seal.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { nowMs, nowIso, toIso } = require("../../../shared/time");

const path = require("path");

const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initDAG } = require(path.join(SRC, "dag"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { TX_REJECTION_REASON } = require(path.join(SHARED, "constants"));

// ── Helpers ────────────────────────────────────────────────────────────────

function makeTx(id, extra = {}) {
  return { tx_id: id, type: "TEST", payload: { n: id }, ...extra };
}

function ids(txs) { return txs.map(t => t.tx_id); }

// ═══════════════════════════════════════════════════════════════════════════
// 1. Baseline add + drain — pin FIFO insertion-order semantics.
//    addFront's correctness rests on this invariant; if a refactor breaks
//    Map insertion-order drain, addFront silently degrades and the
//    orphan-tx starvation bug returns. This is the seal.
// ═══════════════════════════════════════════════════════════════════════════

// Owner-bearing tx for lane tests: `owner` field + explicit `prev`. The stub
// ownerOf below reads `tx.owner`, so these unit tests exercise lane logic
// without the full signature-resolution machinery.
function laneTx(id, owner, prev) {
  return { tx_id: id, tx_type: "REGISTER_CONTENT", owner, prev: prev ? [prev] : [], data: {} };
}
function laneMempool() {
  return createMempool(initDAG({ dbPath: ":memory:" }), { ownerOf: (tx) => (tx.owner ? { entityType: "id", entityId: tx.owner } : null) });
}

describe("mempool.tombstone: dead tx_ids stay dead (gossip resurrection guard)", () => {
  test("a tombstoned id is rejected by add and addFront", () => {
    const mp = laneMempool();
    mp.tombstone("dead-1");
    expect(mp.add(laneTx("dead-1", "bob", "HEAD"))).toEqual({ added: false, reason: "tombstoned" });
    expect(mp.addFront(laneTx("dead-1", "bob", "HEAD"))).toEqual({ added: false, reason: "tombstoned" });
    expect(mp.size()).toBe(0);
    // A different id is unaffected.
    expect(mp.add(laneTx("alive-1", "bob", "HEAD"))).toEqual({ added: true });
  });

  test("tombstoning a pending tx removes it from the mempool", () => {
    const mp = laneMempool();
    mp.add(laneTx("t1", "bob", "HEAD"));
    mp.add(laneTx("t2", "bob", "t1"));
    mp.tombstone("t1");
    expect(mp.has("t1")).toBe(false);
    expect(mp.size()).toBe(1);
    expect(mp.add(laneTx("t1", "bob", "HEAD"))).toEqual({ added: false, reason: "tombstoned" });
  });
});

describe("mempool — baseline FIFO drain order (addFront's substrate)", () => {
  test("drain returns txs in add() order", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);

    mempool.add(makeTx("A"));
    mempool.add(makeTx("B"));
    mempool.add(makeTx("C"));

    expect(ids(mempool.drain(10))).toEqual(["A", "B", "C"]);
    expect(mempool.size()).toBe(0);
  });

  test("drain respects limit, leaves the rest in original order", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);
    for (const id of ["A", "B", "C", "D"]) mempool.add(makeTx(id));

    expect(ids(mempool.drain(2))).toEqual(["A", "B"]);
    expect(mempool.size()).toBe(2);
    expect(ids(mempool.drain(10))).toEqual(["C", "D"]);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// 2. addFront happy path
// ═══════════════════════════════════════════════════════════════════════════

describe("mempool.drain — byte budget (oversize-batch halt guard)", () => {
  const { CONSENSUS } = require(path.join(__dirname, "../../../shared/protocol-constants"));

  test("drain stops at the byte budget before the tx-count cap", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);
    // Six txs sized so ~4 fit the 85% budget, whatever the cert cap is.
    const big = "x".repeat(Math.floor(CONSENSUS.CERTIFICATE_MAX_BYTES * 0.85 / 4));
    for (const id of ["A", "B", "C", "D", "E", "F"]) mempool.add(makeTx(id, { blob: big }));

    const batch = mempool.drain(500);   // count cap far above the byte cap
    const bytes = batch.reduce((n, t) => n + Buffer.byteLength(JSON.stringify(t)), 0);
    expect(bytes).toBeLessThanOrEqual(CONSENSUS.CERTIFICATE_MAX_BYTES);
    expect(batch.length).toBeLessThan(6);   // budget cut it short
    expect(mempool.size()).toBeGreaterThan(0);
  });

  test("an over-budget tx is rejected at add (would head-of-line block drain)", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);
    const r = mempool.add(makeTx("solo", { blob: "y".repeat(CONSENSUS.CERTIFICATE_MAX_BYTES) }));   // over budget by construction
    expect(r.added).toBe(false);
    expect(r.reason).toBe("tx_too_large");
    expect(mempool.size()).toBe(0);
  });

  test("one that comes back is measured too, and one already on disk holds up nothing", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const large = (id) => makeTx(id, { blob: "z".repeat(CONSENSUS.CERTIFICATE_MAX_BYTES) });
    dag.saveMempoolTx(large("stored"));
    dag.saveMempoolTx(makeTx("behind"));
    const mempool = createMempool(dag);
    expect(mempool.size()).toBe(2);
    expect(mempool.addFront(large("back"), nowMs())).toEqual({ added: false, reason: "tx_too_large" });
    expect(ids(mempool.drain(10))).toEqual(["behind"]);
    expect([mempool.size(), dag.getMempoolTxs().length]).toEqual([0, 0]);
    for (const id of ["stored", "back"]) expect(dag.getTxRejection(id)).toMatchObject({ reason: TX_REJECTION_REASON.MEMPOOL_RECORD_SHAPE });
  });

  test("a size the record itself names counts for nothing", () => {
    const mempool = createMempool(initDAG({ dbPath: ":memory:" }));
    const half = "w".repeat(Math.floor(CONSENSUS.CERTIFICATE_MAX_BYTES * 0.5));
    for (const id of ["A", "B"]) mempool.addFront({ ...makeTx(id, { blob: half }), _wireBytes: 1 }, nowMs());
    expect(mempool.drain(10)).toHaveLength(1);
  });
});

describe("mempool.addFront — happy path", () => {
  test("prepends a single tx so it drains FIRST, ahead of pre-existing entries", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);

    mempool.add(makeTx("B"));
    mempool.add(makeTx("C"));

    // A was orphaned from a stale-batch round and is being requeued.
    // It must drain before B and C even though it's added last.
    const r = mempool.addFront(makeTx("A"), nowMs() - 10_000);
    expect(r).toEqual({ added: true });

    expect(ids(mempool.drain(10))).toEqual(["A", "B", "C"]);
  });

  test("returns {added:true} and updates received_total counter", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);
    const before = mempool.stats().counters.received_total;

    expect(mempool.addFront(makeTx("X"), nowMs())).toEqual({ added: true });
    expect(mempool.stats().counters.received_total).toBe(before + 1);
    expect(mempool.size()).toBe(1);
  });

  test("preserves the caller-supplied receivedAt (no fresh TTL on requeue)", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    // 1s TTL — very tight so we can verify eviction behavior precisely.
    const mempool = createMempool(dag, { maxTxAgeSec: 1 });

    // Tx was originally received 5s ago; if addFront resets the clock,
    // it would survive the next drain() eviction sweep and starve newer
    // arrivals. Old timestamp must persist so eviction triggers.
    mempool.addFront(makeTx("OLD"), nowMs() - 5000);
    mempool.add(makeTx("NEW"));

    // drain() runs _evictStale first; the 5s-old front entry must be
    // evicted, leaving NEW as the only drainable tx.
    expect(ids(mempool.drain(10))).toEqual(["NEW"]);
    expect(mempool.stats().counters.evicted_total).toBe(1);
  });

  test("missing receivedAt falls back to now() — no crash, just a fresh stamp", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);

    // Caller may legitimately not have an original timestamp (e.g.
    // peer-relay path); the function must not throw.
    expect(mempool.addFront(makeTx("Y"))).toEqual({ added: true });
    expect(mempool.stats().oldestAgeSec).not.toBeNull();
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// 3. addFront rejection paths
// ═══════════════════════════════════════════════════════════════════════════

describe("mempool.addFront — rejection paths", () => {
  test("rejects tx without tx_id and increments rejected_total", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);
    const before = mempool.stats().counters.rejected_total;

    const r = mempool.addFront({ type: "NO_ID" });
    expect(r).toEqual({ added: false, reason: "tx missing tx_id" });
    expect(mempool.stats().counters.rejected_total).toBe(before + 1);
  });

  test("rejects null tx", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);
    expect(mempool.addFront(null)).toEqual({ added: false, reason: "tx missing tx_id" });
  });

  test("dedup: returns {added:false, reason:'duplicate'} without rejecting (not a counter event)", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);
    mempool.add(makeTx("DUP"));

    const rejectedBefore = mempool.stats().counters.rejected_total;
    const r = mempool.addFront(makeTx("DUP"), nowMs() - 1000);

    expect(r).toEqual({ added: false, reason: "duplicate" });
    // Not a "rejected_total" event — duplicates are common after partial
    // requeue / double-submit and are noise, not flow-control failures.
    expect(mempool.stats().counters.rejected_total).toBe(rejectedBefore);
    // And original drain order must NOT change (existing entry stays put).
    expect(ids(mempool.drain(10))).toEqual(["DUP"]);
  });

  test("mempool_full: rejects when at capacity and counts as rejection", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag, { maxSize: 2 });
    mempool.add(makeTx("A"));
    mempool.add(makeTx("B"));

    const r = mempool.addFront(makeTx("C"), nowMs());
    expect(r).toEqual({ added: false, reason: "mempool_full" });
    expect(mempool.stats().counters.rejected_total).toBe(1);
    expect(mempool.size()).toBe(2);
    // One that was accepted here before goes back all the same; new ones still find no room.
    expect(mempool.addFront(makeTx("D"), nowMs(), { accepted: true })).toEqual({ added: true });
    expect(mempool.add(makeTx("E"))).toEqual({ added: false, reason: "mempool_full" });
    expect(ids(mempool.drain(10))).toEqual(["D", "A", "B"]);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// 4. Multi-tx orphan-requeue under reverse-iteration
//    Mirrors the actual call-site pattern in narwhal._resetRoundState:
//      for (let i = orphanedTxs.length - 1; i >= 0; i--) {
//        mempool.addFront(orphanedTxs[i], nowMs());
//      }
//    After reverse-iteration the orphaned batch must drain in its
//    ORIGINAL order (T0, T1, T2, ...), ahead of any newer arrivals.
// ═══════════════════════════════════════════════════════════════════════════

describe("mempool.addFront — orphan-batch requeue (reverse-iteration pattern from narwhal._resetRoundState)", () => {
  test("3-tx orphaned batch drains in original FIFO order ahead of newer txs", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);

    // After self's orphaned batch was cleared, the mempool already has
    // newer arrivals from the post-orphan window.
    mempool.add(makeTx("NEW1"));
    mempool.add(makeTx("NEW2"));

    // Orphaned batch (in submit order) — requeue caller-side reverse loop.
    const orphaned = [makeTx("OLD1"), makeTx("OLD2"), makeTx("OLD3")];
    for (let i = orphaned.length - 1; i >= 0; i--) {
      const r = mempool.addFront(orphaned[i], nowMs());
      expect(r).toEqual({ added: true });
    }

    // Drain order: orphaned txs in their original FIFO, then newer arrivals.
    expect(ids(mempool.drain(10))).toEqual(["OLD1", "OLD2", "OLD3", "NEW1", "NEW2"]);
  });

  test("requeue into empty mempool yields original FIFO", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);

    const orphaned = [makeTx("T0"), makeTx("T1"), makeTx("T2"), makeTx("T3")];
    for (let i = orphaned.length - 1; i >= 0; i--) mempool.addFront(orphaned[i], nowMs());

    expect(ids(mempool.drain(10))).toEqual(["T0", "T1", "T2", "T3"]);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// 5. Side effects — Narwhal wakeup callback + disk persistence
// ═══════════════════════════════════════════════════════════════════════════

describe("mempool.addFront — side effects (callback, persistence)", () => {
  test("invokes onTxAdded so Narwhal wakes from idle", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);
    const seen = [];
    mempool.onTxAdded((tx) => seen.push(tx.tx_id));

    mempool.addFront(makeTx("WAKE"), nowMs());
    expect(seen).toEqual(["WAKE"]);
  });

  test("does NOT invoke onTxAdded on duplicate or full rejection", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag, { maxSize: 1 });
    mempool.add(makeTx("X"));
    const seen = [];
    mempool.onTxAdded((tx) => seen.push(tx.tx_id));

    mempool.addFront(makeTx("X"), nowMs());      // duplicate
    mempool.addFront(makeTx("FULL"), nowMs());   // mempool_full
    expect(seen).toEqual([]);
  });

  test("persists to dag.saveMempoolTx so a restart still sees the requeued tx", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool1 = createMempool(dag);
    mempool1.add(makeTx("B"));
    mempool1.addFront(makeTx("A"), nowMs() - 5000);

    // Simulate restart — second mempool instance restores from the same
    // dag. Order of restore is whatever the dag returns; for SQLite-backed
    // dag it's `ORDER BY received_at ASC`. The functional invariant we
    // care about: the front-loaded tx survives the restart at all.
    const mempool2 = createMempool(dag);
    expect(mempool2.size()).toBe(2);
    expect(mempool2.has("A")).toBe(true);
    expect(mempool2.has("B")).toBe(true);
  });

  test("survives dag.saveMempoolTx throwing — in-memory state is still updated", () => {
    // Disk failure during requeue must not abort the in-memory enqueue —
    // the tx still drains in the next round; we just lose crash recovery
    // for it. The function logs and continues.
    const flakeyDag = {
      saveMempoolTx: () => { throw new Error("disk full"); },
      getMempoolTxs: () => [],
      deleteMempoolTxs: () => { },
    };
    const mempool = createMempool(flakeyDag);

    expect(mempool.addFront(makeTx("RESCUE"), nowMs())).toEqual({ added: true });
    expect(mempool.size()).toBe(1);
    expect(ids(mempool.drain(10))).toEqual(["RESCUE"]);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// 6. tx_rejections wiring — mempool_full drops are recorded for replay
//    Seals the no-loss invariant at the mempool admit boundary: a tx
//    that the API admitted but the mempool refused must leave a row in
//    `tx_rejections` so the outcome endpoint can answer "what happened".
// ═══════════════════════════════════════════════════════════════════════════

describe("mempool — tx_rejections wiring on mempool_full", () => {
  test("add() at capacity records a mempool_full rejection with full tx body", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag, { maxSize: 1, nodeId: "tip://node/test" });

    mempool.add(makeTx("FIRST"));
    const rejected = makeTx("REJECTED", { tx_type: "REGISTER_IDENTITY" });
    const r = mempool.add(rejected);
    expect(r).toEqual({ added: false, reason: "mempool_full" });

    const row = dag.getTxRejection("REJECTED");
    expect(row).not.toBeNull();
    expect(row.reason).toBe(TX_REJECTION_REASON.MEMPOOL_FULL);
    expect(row.dropper_node_id).toBe("tip://node/test");
    expect(row.tx_type).toBe("REGISTER_IDENTITY");
    // Full tx body preserved for operator-initiated replay.
    expect(row.tx_data).toEqual(rejected);
    // Detail captures the cap that was breached (operators can correlate
    // mempool_full bursts with the configured limit at the time).
    expect(row.reason_detail).toContain("cap=1");
  });

  test("addFront() at capacity records a mempool_full rejection (front-load tag in detail)", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag, { maxSize: 1, nodeId: "tip://node/test" });
    mempool.add(makeTx("FIRST"));

    const r = mempool.addFront(makeTx("ORPHAN"), nowMs() - 5000);
    expect(r).toEqual({ added: false, reason: "mempool_full" });

    const row = dag.getTxRejection("ORPHAN");
    expect(row.reason).toBe(TX_REJECTION_REASON.MEMPOOL_FULL);
    expect(row.reason_detail).toContain("front-load");
  });

  test("duplicate add does NOT create a tx_rejection row (tx is still alive)", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag, { nodeId: "tip://node/test" });

    mempool.add(makeTx("DUP"));
    const r = mempool.add(makeTx("DUP"));
    expect(r).toEqual({ added: false, reason: "duplicate" });

    // The original tx is still pending; no loss to record. Recording one
    // here would leave a misleading "this tx was rejected" row alongside
    // a still-live mempool entry, breaking the outcome endpoint contract.
    expect(dag.getTxRejection("DUP")).toBeNull();
    expect(dag.countTxRejections()).toBe(0);
  });

  test("a record accepted after a refusal is no longer noted as refused; one that is not accepted still is", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag, { maxSize: 1, nodeId: "tip://node/test" });
    const note = (id) => dag.saveTxRejection({ tx_id: id, reason: TX_REJECTION_REASON.REVALIDATION_FAILED, dropper_node_id: "x" });
    note("AGAIN"); note("NOT");
    expect([mempool.add(makeTx("AGAIN")).added, mempool.add(makeTx("NOT")).added]).toEqual([true, false]);
    expect([dag.getTxRejection("AGAIN"), dag.getTxRejection("NOT").reason]).toEqual([null, TX_REJECTION_REASON.REVALIDATION_FAILED]);
    note("AGAIN");
    expect(mempool.add(makeTx("AGAIN"))).toEqual({ added: false, reason: "duplicate" });
    expect(dag.getTxRejection("AGAIN")).not.toBeNull();
  });

  test("a database that cannot take the note away does not hold the record up", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    dag.deleteTxRejection = () => { throw new Error("busy"); };
    const mempool = createMempool(dag, { nodeId: "tip://node/test" });
    expect(mempool.add(makeTx("BUSY")).added).toBe(true);
    expect([mempool.has("BUSY"), !!dag.getMempoolTx("BUSY")]).toEqual([true, true]);
  });

  test("nor does one that cannot be read", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    dag.getTxRejection = () => { throw new Error("busy"); };
    const mempool = createMempool(dag, { nodeId: "tip://node/test" });
    expect(mempool.add(makeTx("UNREAD")).added).toBe(true);
    expect(mempool.drain(10)).toHaveLength(1);
  });

  test("and takes it away with a later batch, but never a refusal that came after", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag, { nodeId: "tip://node/test" });
    const refuse = (id, at) => dag.saveTxRejection({ tx_id: id, tx_type: "X", reason: "revalidation_failed", rejected_at_ms: at, dropper_node_id: "n", tx_data: makeTx(id) });
    refuse("OLD", 1000); refuse("LATER", 1000);              // LATER is refused again once accepted
    const real = dag.deleteTxRejection;
    dag.deleteTxRejection = () => { throw new Error("busy"); };
    for (const id of ["OLD", "LATER"]) expect(mempool.add(makeTx(id)).added).toBe(true);
    mempool.drain(10);
    expect([!!dag.getTxRejection("OLD"), !!dag.getTxRejection("LATER")]).toEqual([true, true]);
    refuse("LATER", 2000);
    dag.deleteTxRejection = real;
    mempool.drain(10);
    expect([dag.getTxRejection("OLD"), dag.getTxRejection("LATER").rejected_at_ms]).toEqual([null, 2000]);
    refuse("OLD", 3000);
    mempool.drain(10);
    expect(dag.getTxRejection("OLD").rejected_at_ms).toBe(3000);
    const read = jest.fn(dag.getTxRejection);
    dag.getTxRejection = read;
    mempool.drain(10);
    expect(read).not.toHaveBeenCalled();           // done with both
  });

  test("missing tx_id is logged but not persisted (no PK to index)", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag, { nodeId: "tip://node/test" });

    const r = mempool.add({ tx_type: "INVALID" });
    expect(r).toEqual({ added: false, reason: "tx missing tx_id" });
    expect(dag.countTxRejections()).toBe(0);
  });

  test("nodeId defaults to 'unknown' when not configured (test fixtures stay simple)", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag, { maxSize: 1 });  // no nodeId
    mempool.add(makeTx("FIRST"));
    mempool.add(makeTx("REJ"));
    expect(dag.getTxRejection("REJ").dropper_node_id).toBe("unknown");
  });
});

describe("mempool — tx_rejections wiring on TTL eviction", () => {
  test("_evictStale (via drain) records mempool_ttl_expired with full body for each evicted tx", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    // 1s TTL — short window so the test can plant pre-aged entries via
    // addFront's caller-supplied receivedAt without sleeping.
    const mempool = createMempool(dag, { maxTxAgeSec: 1, nodeId: "tip://node/test" });

    const stale1 = makeTx("STALE-1", { tx_type: "REGISTER_IDENTITY" });
    const stale2 = makeTx("STALE-2", { tx_type: "REGISTER_CONTENT" });
    const fresh = makeTx("FRESH", { tx_type: "REGISTER_IDENTITY" });

    // Both planted with receivedAt 5s in the past — well past 1s TTL.
    mempool.addFront(stale1, nowMs() - 5000);
    mempool.addFront(stale2, nowMs() - 5000);
    mempool.add(fresh);

    // drain() runs _evictStale on entry. Stale entries are removed and
    // a tx_rejection row is written for each. Fresh tx survives.
    expect(ids(mempool.drain(10))).toEqual(["FRESH"]);
    expect(mempool.stats().counters.evicted_total).toBe(2);

    // Each evicted tx has a rejection row stamped with our nodeId, the
    // canonical TTL reason, the configured TTL in detail, and the full
    // tx body (so a future replay path can re-validate + re-submit).
    for (const stale of [stale1, stale2]) {
      const row = dag.getTxRejection(stale.tx_id);
      expect(row).not.toBeNull();
      expect(row.reason).toBe(TX_REJECTION_REASON.MEMPOOL_TTL_EXPIRED);
      expect(row.dropper_node_id).toBe("tip://node/test");
      expect(row.tx_type).toBe(stale.tx_type);
      expect(row.reason_detail).toContain("ttl=1s");
      expect(row.tx_data).toEqual(stale);
    }
    // Fresh (drained) tx must NOT appear in rejections.
    expect(dag.getTxRejection("FRESH")).toBeNull();
    expect(dag.countTxRejections()).toBe(2);
  });

  test("the disk row of an expired record goes, unless another part still answers for it", () => {
    const dag = initDAG({ inMemory: true });
    const mempool = createMempool(dag, { maxTxAgeSec: 1 });
    const [gone, kept] = [makeTx("ttl-gone"), makeTx("ttl-kept")];
    mempool.keepStored(() => new Set([kept.tx_id]));
    for (const t of [gone, kept]) { dag.saveMempoolTx(t); mempool.addFront(t, nowMs() - 5000); }
    expect(mempool.drain(10)).toEqual([]);
    expect([gone, kept].map((t) => mempool.has(t.tx_id))).toEqual([false, false]);
    expect([gone, kept].map((t) => !!dag.getMempoolTx(t.tx_id))).toEqual([false, true]);
  });

  test("getAll() also triggers eviction wiring (mempool gossip path)", () => {
    // _evictStale is called from both drain() and getAll(); the gossip
    // path uses getAll, so a tx that ages out without ever being drained
    // must still leave a rejection row. Catches a future refactor that
    // moves the wiring into drain() only.
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag, { maxTxAgeSec: 1, nodeId: "tip://node/test" });

    const stale = makeTx("AGED");
    mempool.addFront(stale, nowMs() - 5000);

    expect(mempool.getAll()).toEqual([]);  // evicted out from under getAll
    expect(dag.getTxRejection("AGED").reason).toBe(TX_REJECTION_REASON.MEMPOOL_TTL_EXPIRED);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// 7. Module surface — export shape
// ═══════════════════════════════════════════════════════════════════════════

describe("mempool — exported surface", () => {
  test("addFront is part of the returned API alongside add/drain/etc.", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);
    // Sanity guard: a refactor that drops `addFront` from the return
    // literal would silently make narwhal._resetRoundState fall back to
    // a hard error at call time — explicit assertion here catches it
    // at suite startup instead.
    for (const name of ["add", "addFront", "drain", "remove", "has", "getAll", "size", "clear", "stats", "onTxAdded"]) {
      expect(typeof mempool[name]).toBe("function");
    }
  });
});

describe("a record no batch can carry", () => {
  const nested = (n) => JSON.parse('{"d":'.repeat(n) + "1" + "}".repeat(n));

  test("is refused when it is added", () => {
    const mempool = createMempool(null, {});
    for (const payload of [nested(100), nested(5000), { a: Infinity }]) {
      expect(mempool.add(makeTx("bad", { payload }))).toEqual({ added: false, reason: TX_REJECTION_REASON.MEMPOOL_RECORD_SHAPE });
    }
    expect(mempool.add(makeTx("good", { payload: nested(20) })).added).toBe(true);
    expect(mempool.size()).toBe(1);
  });

  test("leaves the mempool and the disk when it was there from before a restart, and holds up nothing", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    for (const tx of [makeTx("a"), makeTx("bad", { tx_type: "TEST", payload: nested(2000) }), makeTx("b")]) dag.saveMempoolTx(tx);
    const mempool = createMempool(dag, {});
    expect(mempool.size()).toBe(3);
    expect(ids(mempool.drain(10))).toEqual(["a", "b"]);
    expect([mempool.size(), dag.getMempoolTxs().length]).toEqual([0, 0]);
    expect(dag.getTxRejection("bad")).toMatchObject({ reason: TX_REJECTION_REASON.MEMPOOL_RECORD_SHAPE });
  });

  test("the caller's own check decides too", () => {
    const mempool = createMempool(null, {});
    for (const id of ["a", "b", "c"]) mempool.add(makeTx(id));
    expect(ids(mempool.drain(10, null, (tx) => (tx.tx_id === "b" ? "not this one" : null)))).toEqual(["a", "c"]);
    expect(mempool.size()).toBe(0);
  });

  test("records stay, in order and on disk, when the batch could not be made", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag, {});
    for (const id of ["a", "b", "c"]) mempool.add(makeTx(id));
    expect(() => mempool.drain(2, () => { throw new Error("no batch"); })).toThrow("no batch");
    expect([mempool.size(), dag.getMempoolTxs().length]).toEqual([3, 3]);
    expect(ids(mempool.drain(10))).toEqual(["a", "b", "c"]);
    expect(dag.getMempoolTxs()).toHaveLength(0);
  });
});

describe("records on disk while they are elsewhere", () => {
  const stored = (dag) => dag.getMempoolTxs().map((t) => t.tx_id).sort();
  test("a drain whose batch is not stored leaves them on disk until forget()", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);
    for (const id of ["a", "b"]) mempool.add(makeTx(id));
    expect(ids(mempool.drain(10, () => false, () => null))).toEqual(["a", "b"]);
    expect([mempool.size(), stored(dag)]).toEqual([0, ["a", "b"]]);
    mempool.addFront(makeTx("b"), nowMs());
    mempool.forget(["a", "b"]);
    expect(stored(dag)).toEqual(["b"]);           // it waits here again
    expect(ids(mempool.drain(10, () => undefined, () => null))).toEqual(["b"]);
    expect(stored(dag)).toEqual([]);
  });

  test("takeOut takes those the caller says yes to, and only from memory", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);
    for (const id of ["a", "b"]) mempool.add(makeTx(id));
    expect(ids(mempool.takeOut(["a", "b", "c"], (id, held) => held.tx_id === id && id !== "b"))).toEqual(["a"]);
    expect([mempool.has("a"), mempool.has("b"), stored(dag)]).toEqual([false, true, ["a", "b"]]);
  });
});

describe("mempool.addLast: what waits for the sake of another node", () => {
  test("rides after this node's own, also after what came later, and is on disk", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag);
    expect(mempool.addLast(makeTx("kept"))).toEqual({ added: true });
    expect(mempool.addLast(makeTx("kept"))).toEqual({ added: false, reason: "duplicate" });
    mempool.add(makeTx("own1"));
    mempool.add(makeTx("own2"));
    expect(dag.getMempoolTxs().map((t) => t.tx_id).sort()).toEqual(["kept", "own1", "own2"]);
    expect(mempool.drain(2).map((t) => t.tx_id)).toEqual(["own1", "own2"]);
    expect(mempool.drain(2).map((t) => t.tx_id)).toEqual(["kept"]);
    expect(dag.getMempoolTxs()).toEqual([]);
  });

  test("stays last when its batch comes back and after a restart, and waits longer than the rest", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const open = () => createMempool(dag, { nodeId: "me", maxTxAgeSec: 1 });
    const score = (id, node) => ({ ...makeTx(id), tx_type: "SCORE_UPDATE", data: { node_id: node } });
    let mempool = open();
    mempool.add(makeTx("own"));
    mempool.addLast(score("other", "you"));
    const [own, other] = mempool.drain(2);
    for (const tx of [own, score("mine", "me"), other]) mempool.addFront(tx);
    expect(mempool.drain(2).map((t) => t.tx_id)).toEqual(["mine", "own"]);
    for (const tx of [own, other]) mempool.addFront(tx);
    mempool = open();
    expect(mempool.drain(2).map((t) => t.tx_id)).toEqual(["own", "other"]);
    mempool.addFront(own, nowMs() - 5_000);
    mempool.addFront(other, nowMs() - 5_000);
    expect(mempool.drain(2).map((t) => t.tx_id)).toEqual(["other"]);
    mempool.addFront(other, nowMs() - 3_700_000);
    expect(mempool.drain(2)).toEqual([]);
    mempool.tombstone("gone");
    expect(mempool.addLast(score("gone", "you"))).toEqual({ added: false, reason: "tombstoned" });
  });

  test("only so many, and only small ones; this node's own always find room", () => {
    const mempool = createMempool(initDAG({ dbPath: ":memory:" }));
    expect(mempool.addLast(makeTx("large", { blob: "x".repeat(33_000) })).added).toBe(false);
    for (let i = 0; i < 1_000; i++) expect(mempool.addLast(makeTx(`k${i}`)).added).toBe(true);
    expect(mempool.addLast(makeTx("one more")).added).toBe(false);
    expect(mempool.add(makeTx("own")).added).toBe(true);
    expect(mempool.addFront(makeTx("own back"), nowMs()).added).toBe(true);
    const small = createMempool(initDAG({ dbPath: ":memory:" }), { maxSize: 1 });
    small.add(makeTx("own"));
    expect(small.addLast(makeTx("k")).added).toBe(false);
  });
});

describe("mempool expiry pause (a syncing node cannot batch what it holds)", () => {
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));

  test("nothing is evicted while expiry is paused, however old", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag, { maxTxAgeSec: 1 });
    mempool.addFront(makeTx("OLD"), nowMs() - 5000);
    mempool.pauseExpiry();
    expect(ids(mempool.getAll())).toEqual(["OLD"]);
    expect(mempool.stats().counters.evicted_total).toBe(0);
  });

  test("after a pause longer than the TTL, records live on, then age from the resume", async () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const mempool = createMempool(dag, { maxTxAgeSec: 1 });
    mempool.add(makeTx("BEFORE"));
    mempool.pauseExpiry();
    await wait(1500);
    mempool.add(makeTx("DURING"));
    mempool.resumeExpiry();
    expect(ids(mempool.getAll()).sort()).toEqual(["BEFORE", "DURING"]);
    await wait(1300);
    expect(ids(mempool.getAll())).toEqual([]);
    expect(mempool.stats().counters.evicted_total).toBe(2);
  });
});

describe("mempool.add: a record the database does not take is not accepted", () => {
  test("it is refused so the client tries again, and the next try is taken", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const save = dag.saveMempoolTx;
    let busy = true;
    const seen = [];
    dag.saveMempoolTx = (tx) => { if (busy) throw new Error("This database connection is busy"); return save(tx); };
    const mempool = createMempool(dag, {});
    mempool.onTxAdded?.((tx) => seen.push(tx.tx_id));
    expect(mempool.add(makeTx("A"))).toEqual({ added: false, reason: "persistence_backpressure" });
    expect([ids(mempool.getAll()), seen, mempool.stats().counters.received_total]).toEqual([[], [], 0]);
    busy = false;
    expect(mempool.add(makeTx("A"))).toEqual({ added: true });
    expect([ids(mempool.getAll()), dag.getMempoolTxs().map((t) => t.tx_id)]).toEqual([["A"], ["A"]]);
  });
});
