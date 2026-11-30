/**
 * @file tests/db/lookup-lists.test.js
 * @description Lookups by TIP-ID and CTID on the in-memory store (and the
 * Postgres mirror) read per-owner lists (2.9.16). Every read must return the
 * same rows, in the same order, as a walk over every row: Trust Score replay
 * keeps timestamp ties in read order, so order is part of consensus. Covers
 * every write path, a random run of thousands of writes, the startup check
 * and its fallback, the sampled self-check, identical service answers with
 * the lists on and off, and lookup time that stays flat as the store grows.
 */
"use strict";

const path = require("path");
const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");

const { initDAG, MemoryStore, _lookupLists } = require(path.join(SRC, "dag"));
const { subjectTipIds } = require(path.join(SRC, "tx-attribution"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createIdentityService } = require(path.join(SRC, "services", "identity-service"));
const { TX_TYPES } = require(path.join(SHARED, "constants"));

const T = 1795000000000;
const tip = (i) => `tip://id/IN-${String(i).padStart(16, "0")}`;
const ctidOf = (i) => `tip://c/OH-${String(i).padStart(14, "a")}-0001`;

// The walks every list must equal, written out here so the test does not
// lean on the code under test.
const walk = {
  byTipId: (store, id) => store.getAllTxs().filter(t => t.data?.tip_id === id || t.data?.signer_tip_id === id || t.data?.author_tip_id === id),
  bySubject: (store, id) => store.getAllTxs().filter(t => subjectTipIds(t).includes(id)),
  byTypeCtid: (store, type, c) => store.getAllTxs().filter(t => t.tx_type === type && t.data?.ctid === c),
  byAuthor: (store, id) => [...store._content.values()].filter(c => c.author_tip_id === id),
  bylined: (store, id) => [...store._content.values()].filter(c => c.author_tip_id !== id && Array.isArray(c.authors) && c.authors.some(a => a && a.tip_id === id)),
};
const txIds = (rows) => rows.map(t => t.tx_id);
const ctids = (rows) => rows.map(c => c.ctid);
// Activity sorts its rows; compare that sort over the walk too.
const activitySort = (rows) => rows.slice().sort((a, b) => {
  const d = Number(b.timestamp) - Number(a.timestamp);
  if (d !== 0) return d;
  const ap = a.tx_type === "SCORE_UPDATE" ? 0 : 1, bp = b.tx_type === "SCORE_UPDATE" ? 0 : 1;
  if (ap !== bp) return ap - bp;
  return a.tx_id < b.tx_id ? 1 : -1;
});

function expectAllMatch(store, owners, ctidList) {
  for (const id of owners) {
    expect(txIds(store.getTxsByTipId(id))).toEqual(txIds(walk.byTipId(store, id)));
    expect(txIds(store.getTxsBySubject(id))).toEqual(txIds(activitySort(walk.bySubject(store, id))));
    expect(ctids(store.getContentByAuthor(id))).toEqual(ctids(walk.byAuthor(store, id)));
    expect(ctids(store.getContentBylined(id))).toEqual(ctids(walk.bylined(store, id)));
  }
  for (const c of ctidList) {
    for (const type of [TX_TYPES.CONTENT_VERIFIED, TX_TYPES.CONTENT_DISPUTED, TX_TYPES.REGISTER_CONTENT]) {
      expect(txIds(store.getTxsByTypeAndCtid(type, c))).toEqual(txIds(walk.byTypeCtid(store, type, c)));
    }
  }
  expect(store.verifyLookupIndexes()).toEqual({ content: true, txs: true });
}

function content(i, author, bylines = [], extra = {}) {
  return {
    ctid: ctidOf(i), author_tip_id: author, signer_tip_id: author, content_hash: `h${i}`,
    origin_code: "OH", status: "verified", registered_at: T + i, tx_id: null,
    authors: [{ tip_id: author }, ...bylines.map(b => ({ tip_id: b }))], ...extra,
  };
}

describe("lookup lists, write paths", () => {
  test("transactions by TIP-ID, subject and CTID match the walk through save, overwrite, delete and clear", () => {
    const store = new MemoryStore();
    const owners = [tip(1), tip(2), tip(3)];
    const cs = [ctidOf(1), ctidOf(2)];
    store.saveTx({ tx_id: "a", tx_type: TX_TYPES.REGISTER_IDENTITY, timestamp: T, data: { tip_id: tip(1) } });
    store.saveTx({ tx_id: "b", tx_type: TX_TYPES.REGISTER_CONTENT, timestamp: T + 1, data: { signer_tip_id: tip(1), author_tip_id: tip(2), ctid: cs[0] } });
    store.saveTx({ tx_id: "c", tx_type: TX_TYPES.CONTENT_VERIFIED, timestamp: T + 2, data: { verifier_tip_id: tip(3), ctid: cs[0] } });
    store.saveTx({ tx_id: "d", tx_type: TX_TYPES.CONTENT_DISPUTED, timestamp: T + 2, data: { disputer_tip_id: tip(3), author_tip_id: tip(2), ctid: cs[1] } });
    store.saveTx({ tx_id: "e", tx_type: TX_TYPES.SCORE_UPDATE, timestamp: T + 2, data: { tip_id: tip(2), delta: 5 } });
    expectAllMatch(store, owners, cs);
    expect(store.hasVerification(cs[0], tip(3))).toBe(true);
    expect(store.hasVerification(cs[1], tip(3))).toBe(false);
    expect(store.hasDispute(cs[1], tip(3))).toBe(true);
    expect(store.hasDispute(cs[0], tip(3))).toBe(false);

    // Overwrite with the same owners keeps the map position.
    store.saveTx({ tx_id: "b", tx_type: TX_TYPES.REGISTER_CONTENT, timestamp: T + 1, data: { signer_tip_id: tip(1), author_tip_id: tip(2), ctid: cs[0] } });
    expectAllMatch(store, owners, cs);
    // Overwrite that moves owners: the gained owner's list keeps map order.
    store.saveTx({ tx_id: "a", tx_type: TX_TYPES.REGISTER_IDENTITY, timestamp: T, data: { tip_id: tip(2) } });
    expect(txIds(store.getTxsByTipId(tip(2)))[0]).toBe("a");
    expectAllMatch(store, owners, cs);
    // Delete, then re-add: the key goes last, as it does in the map.
    store._txs.delete("b");
    expectAllMatch(store, owners, cs);
    store.saveTx({ tx_id: "b", tx_type: TX_TYPES.REGISTER_CONTENT, timestamp: T + 1, data: { signer_tip_id: tip(1), author_tip_id: tip(2), ctid: cs[0] } });
    expect(txIds(store.getTxsByTipId(tip(2))).slice(-1)[0]).toBe("b");
    expectAllMatch(store, owners, cs);
    // Pruning to a kept set goes through the same delete.
    store.pruneTransactionsExcept(new Set(["a", "c"]));
    expectAllMatch(store, owners, cs);
    store._txs.clear();
    expectAllMatch(store, owners, cs);
    expect(store.getTxsByTipId(tip(1))).toEqual([]);
  });

  test("content by author and by byline match the walk through save, status changes, owner change, delete and clear", () => {
    const store = new MemoryStore();
    const owners = [tip(1), tip(2), tip(3), tip(4)];
    store.saveContent(content(1, tip(1), [tip(2)]));
    store.saveContent(content(2, tip(2), [tip(1), tip(3)]));
    store.saveContent(content(3, tip(1)));
    store.saveContent(content(4, tip(3), [tip(3), tip(2), tip(2)]));   // self byline and a repeat count once
    expectAllMatch(store, owners, []);
    store.updateContentStatus(ctidOf(1), "disputed");
    expectAllMatch(store, owners, []);
    // A record whose author changes keeps its place in the new author's list.
    store.saveContent(content(1, tip(4), [tip(2)]));
    store.saveContent(content(5, tip(4)));
    expect(ctids(store.getContentByAuthor(tip(4)))).toEqual([ctidOf(1), ctidOf(5)]);
    expectAllMatch(store, owners, []);
    store._content.delete(ctidOf(2));
    expectAllMatch(store, owners, []);
    store._content.clear();
    expectAllMatch(store, owners, []);
  });

  test("a lookup with no TIP-ID or CTID string walks every row, as before", () => {
    const store = new MemoryStore();
    store.saveTx({ tx_id: "a", tx_type: TX_TYPES.SCORE_UPDATE, timestamp: T, data: { delta: 1 } });
    store.saveTx({ tx_id: "b", tx_type: TX_TYPES.SCORE_UPDATE, timestamp: T, data: { tip_id: tip(1), delta: 1 } });
    expect(txIds(store.getTxsByTipId(undefined))).toEqual(txIds(walk.byTipId(store, undefined)));
    expect(txIds(store.getTxsByTypeAndCtid(TX_TYPES.SCORE_UPDATE, undefined))).toEqual(["a", "b"]);
  });
});

describe("lookup lists, random writes", () => {
  // Small seeded generator so a failure reproduces.
  function rng(seed) { let x = seed >>> 0; return () => { x = (x * 1664525 + 1013904223) >>> 0; return x / 2 ** 32; }; }

  test.each([[1], [7], [42]])("3,000 mixed writes (seed %i) keep every list equal to the walk, in order", (seed) => {
    const r = rng(seed);
    const pick = (n) => Math.floor(r() * n);
    const store = new MemoryStore();
    const owners = Array.from({ length: 8 }, (_, i) => tip(i + 1));
    const cs = Array.from({ length: 6 }, (_, i) => ctidOf(i + 1));
    const types = [TX_TYPES.REGISTER_CONTENT, TX_TYPES.CONTENT_VERIFIED, TX_TYPES.CONTENT_DISPUTED, TX_TYPES.SCORE_UPDATE, TX_TYPES.REGISTER_IDENTITY];
    for (let step = 1; step <= 3000; step++) {
      const op = pick(10);
      if (op < 5) {
        const type = types[pick(types.length)];
        store.saveTx({
          tx_id: `t${pick(400)}`, tx_type: type, timestamp: T + pick(50),
          data: {
            tip_id: r() < 0.5 ? owners[pick(8)] : undefined, signer_tip_id: r() < 0.4 ? owners[pick(8)] : undefined,
            author_tip_id: r() < 0.5 ? owners[pick(8)] : undefined, verifier_tip_id: owners[pick(8)],
            disputer_tip_id: owners[pick(8)], ctid: r() < 0.7 ? cs[pick(6)] : undefined, delta: 1,
          },
        });
      } else if (op < 6) {
        store._txs.delete(`t${pick(400)}`);
      } else if (op < 9) {
        const bylines = Array.from({ length: pick(3) }, () => owners[pick(8)]);
        store.saveContent(content(pick(120), owners[pick(8)], bylines));
      } else {
        store._content.delete(ctidOf(pick(120)));
      }
      if (step % 100 === 0) expectAllMatch(store, owners, cs);
    }
  });
});

describe("lookup lists, startup check and fallback", () => {
  afterEach(() => { delete process.env.TIP_INDEX_SELFCHECK; });

  test("a list that disagrees is found at startup and the store walks every row instead", () => {
    const store = new MemoryStore();
    store.saveTx({ tx_id: "a", tx_type: TX_TYPES.SCORE_UPDATE, timestamp: T, data: { tip_id: tip(1), delta: 1 } });
    store.saveTx({ tx_id: "b", tx_type: TX_TYPES.SCORE_UPDATE, timestamp: T, data: { tip_id: tip(1), delta: 2 } });
    store.saveContent(content(1, tip(1)));
    store._txs._byTipId._lists.get(tip(1)).reverse();       // break the order on purpose
    expect(store.verifyLookupIndexes()).toEqual({ content: true, txs: false });
    expect(txIds(store.getTxsByTipId(tip(1)))).toEqual(["a", "b"]);
    store._content._byAuthor._lists.delete(tip(1));          // lose a list on purpose
    expect(store.verifyLookupIndexes()).toEqual({ content: false, txs: false });
    expect(ctids(store.getContentByAuthor(tip(1)))).toEqual([ctidOf(1)]);
  });

  test("the dag runs the check when it opens, and exposes it", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    expect(dag.verifyLookupIndexes()).toEqual({ content: true, txs: true });
    dag.close();
  });

  test("with TIP_INDEX_SELFCHECK a sampled lookup that disagrees switches that kind to the walk", () => {
    const store = new MemoryStore();
    store.saveTx({ tx_id: "a", tx_type: TX_TYPES.SCORE_UPDATE, timestamp: T, data: { tip_id: tip(1), delta: 1 } });
    store.saveTx({ tx_id: "b", tx_type: TX_TYPES.SCORE_UPDATE, timestamp: T, data: { tip_id: tip(1), delta: 2 } });
    store._txs._byTipId._lists.get(tip(1)).reverse();
    process.env.TIP_INDEX_SELFCHECK = "1";
    expect(txIds(store.getTxsByTipId(tip(1)))).toEqual(["a", "b"]);
    expect(store._lookupIndexOk.txs).toBe(false);
    delete process.env.TIP_INDEX_SELFCHECK;
    expect(txIds(store.getTxsByTipId(tip(1)))).toEqual(["a", "b"]);
  });
});

describe("lookup lists, writes never fail and bulk deletes stay fast", () => {
  test("if working out a row's owners throws, the write still succeeds and lookups walk every row", () => {
    const store = new MemoryStore();
    store.saveTx({ tx_id: "a", tx_type: TX_TYPES.SCORE_UPDATE, timestamp: T, data: { tip_id: tip(1), delta: 1 } });
    const bad = { tx_id: "b", tx_type: TX_TYPES.SCORE_UPDATE, timestamp: T, data: {} };
    let calls = 0;   // fails while being indexed, reads normally afterwards
    Object.defineProperty(bad.data, "tip_id", { enumerable: true, get() { if (calls++ === 0) throw new Error("boom"); return undefined; } });
    expect(() => store._txs.set("b", bad)).not.toThrow();
    expect(store._txs.healthy()).toBe(false);
    expect(txIds(store.getTxsByTipId(tip(1)))).toEqual(["a"]);
    expect(store._lookupIndexOk.txs).toBe(false);
    expect(store.verifyLookupIndexes().txs).toBe(false);
  });

  test("a record with 200,000 authors (possible before the byline cap) is indexed quickly and correctly", () => {
    const store = new MemoryStore();
    const many = Array.from({ length: 200000 }, (_, i) => tip(i % 150000));
    const t0 = process.hrtime.bigint();
    store.saveContent(content(1, tip(0), many));
    expect(Number(process.hrtime.bigint() - t0) / 1e6).toBeLessThan(2000);
    expect(store._content.healthy()).toBe(true);
    expect(ctids(store.getContentBylined(tip(149999)))).toEqual([ctidOf(1)]);
    expect(store.getContentBylined(tip(0))).toEqual([]);   // the author is not their own byline
    expect(store.verifyLookupIndexes().content).toBe(true);
  });

  test("snapshot-install prunes delete thousands of rows in one pass and the lists still match", () => {
    const store = new MemoryStore();
    const owners = [tip(1), tip(2)];
    const keep = new Set();
    for (let i = 0; i < 30000; i++) {
      const id = `t${i}`;
      store.saveTx({ tx_id: id, tx_type: TX_TYPES.SCORE_UPDATE, timestamp: T + i, data: { tip_id: owners[i % 2], ctid: ctidOf(i % 3), delta: 1 } });
      if (i % 3 === 0) keep.add(id);
    }
    const t0 = process.hrtime.bigint();
    const removed = store.pruneTransactionsExcept(keep);
    expect(Number(process.hrtime.bigint() - t0) / 1e6).toBeLessThan(2000);
    expect(removed).toHaveLength(20000);
    expectAllMatch(store, owners, [ctidOf(0), ctidOf(1), ctidOf(2)]);

    // Superseded REGISTER_CONTENT txs: only the record's own tx stays.
    store.saveContent(content(1, tip(1), [], { tx_id: "keep_me" }));
    store.saveTx({ tx_id: "old_reg", tx_type: TX_TYPES.REGISTER_CONTENT, timestamp: T, data: { signer_tip_id: tip(1), ctid: ctidOf(1) } });
    store.saveTx({ tx_id: "keep_me", tx_type: TX_TYPES.REGISTER_CONTENT, timestamp: T + 1, data: { signer_tip_id: tip(1), ctid: ctidOf(1) } });
    expect(store.pruneSupersededContentTxs()).toEqual(["old_reg"]);
    expectAllMatch(store, owners, [ctidOf(1)]);
  });

  test("pruning canonical state keeps the content lists equal to the walk", () => {
    const store = new MemoryStore();
    for (let i = 1; i <= 50; i++) store.saveContent(content(i, tip(i % 3), [tip((i + 1) % 3)]));
    const keep = new Map([["content", new Set(Array.from({ length: 50 }, (_, i) => i + 1).filter(i => i % 2).map(i => ctidOf(i)))]]);
    store.pruneCanonicalStateExcept(keep);
    expect(store._content.size).toBe(25);
    expectAllMatch(store, [tip(0), tip(1), tip(2)], []);
  });
});

describe("lookup lists, answers are unchanged", () => {
  // The same data in two dags; the second has its lists switched off by a
  // failed startup check, so it answers from the full walk as 2.9.15 did.
  function build() {
    const dag = initDAG({ dbPath: ":memory:" });
    const ids = [tip(1), tip(2), tip(3)];
    ids.forEach((id, i) => dag.saveIdentity({
      tip_id: id, region: "IN", public_key: "00", root_public_key: "00", vp_id: "tip://vp/v1",
      verification_tier: "T1", founding: false, status: "active", registered_at: T + i,
    }));
    const store = dag._store;
    let n = 0;
    // Score updates with equal timestamps and deltas that hit the score
    // bounds, so a change of order would change the replayed score.
    for (const d of [400, -900, 300, 700, -50, 900, -1000, 25]) {
      store.saveTx({ tx_id: `s${String(++n).padStart(3, "0")}`, tx_type: TX_TYPES.SCORE_UPDATE, timestamp: T + 10 + (n % 2), data: { tip_id: tip(1), delta: d, reason: `r${n}` } });
    }
    store.saveTx({ tx_id: "v1", tx_type: TX_TYPES.CONTENT_VERIFIED, timestamp: T + 11, data: { verifier_tip_id: tip(1), ctid: ctidOf(1) } });
    store.saveTx({ tx_id: "x1", tx_type: TX_TYPES.CONTENT_DISPUTED, timestamp: T + 11, data: { disputer_tip_id: tip(2), author_tip_id: tip(1), ctid: ctidOf(1) } });
    store.saveContent(content(1, tip(1), [tip(2)]));
    store.saveContent(content(2, tip(2), [tip(1)]));
    store.saveContent(content(3, tip(1)));
    return { dag, ids };
  }
  function service(dag) {
    const scoring = initScoring(dag, {});
    return createIdentityService({ dag, scoring, config: {}, submitTx: () => {} });
  }

  test("TIP-ID, history and activity answers are identical with the lists on and off", () => {
    const on = build(), off = build();
    off.dag._store._txs._byTipId._lists.clear();
    off.dag._store._content._byAuthor._lists.clear();
    expect(off.dag.verifyLookupIndexes()).toEqual({ content: false, txs: false });
    const a = service(on.dag), b = service(off.dag);
    for (const id of on.ids) {
      expect(JSON.stringify(a.resolve(id))).toBe(JSON.stringify(b.resolve(id)));
      expect(JSON.stringify(a.getHistory(id))).toBe(JSON.stringify(b.getHistory(id)));
      expect(JSON.stringify(a.getActivity(id, {}))).toBe(JSON.stringify(b.getActivity(id, {})));
    }
    on.dag.close(); off.dag.close();
  });
});

describe("lookup lists, speed", () => {
  // Lists hold about 20 rows per owner at every size, so a lookup reads the
  // same amount whether the store holds 10,000 or 200,000 transactions. The
  // old walk read every row, 20 times more at the larger size.
  function timeLookups(n) {
    const txs = new _lookupLists.TxMap();
    const owners = Math.max(1, Math.floor(n / 20));
    for (let i = 0; i < n; i++) {
      txs.set(`t${i}`, { tx_id: `t${i}`, tx_type: TX_TYPES.SCORE_UPDATE, timestamp: T + i, data: { tip_id: tip(i % owners), ctid: ctidOf(i % owners) } });
    }
    const t0 = process.hrtime.bigint();
    let rows = 0;
    for (let k = 0; k < 2000; k++) rows += txs.byTipId(tip((k * 7919) % owners)).length + txs.byCtid(ctidOf((k * 104729) % owners)).length;
    return { ms: Number(process.hrtime.bigint() - t0) / 1e6, rows };
  }

  test("lookup time at 200,000 transactions stays close to the time at 10,000", () => {
    timeLookups(10000);                      // warm up
    const small = timeLookups(10000);
    const large = timeLookups(200000);
    expect(large.rows).toBe(small.rows);     // same work per lookup
    expect(large.ms).toBeLessThan(small.ms * 5 + 25);
  });
});
