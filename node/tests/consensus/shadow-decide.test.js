/**
 * @file tests/consensus/shadow-decide.test.js
 * @description The read-only shadow of the next commit rule: thresholds,
 * direct and linked commits, skipped waves, waiting on an incomplete view, and
 * the property that matters most, two nodes that receive the same certificates
 * in different orders decide every wave the same way.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto, shake256 } = require(path.join(SHARED, "crypto"));
const { createShadowDecider, thresholds, proposeRoundOf } = require(path.join(SRC, "consensus", "shadow-decide"));

beforeAll(async () => { await initCrypto(); });

const NODES = ["n0", "n1", "n2", "n3", "n4", "n5"];

/** Seeded PRNG (mulberry32) so failures replay. */
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function cert(round, author, parents) {
  return { round, author_node_id: author, parent_hashes: parents, hash: shake256(`c:${round}:${author}:${parents.join(",")}`) };
}

/** A store the decider reads, filled as certificates "arrive". */
function store(committee = NODES) {
  const byHash = new Map();
  return {
    add(c) { byHash.set(c.hash, c); },
    has(h) { return byHash.has(h); },
    decider() {
      return createShadowDecider({
        getCertificate: (h) => byHash.get(h) || null,
        getCertificateByAuthorRound: (a, r) => [...byHash.values()].find(c => c.author_node_id === a && c.round === r) || null,
        getCertificatesByRound: (r) => [...byHash.values()].filter(c => c.round === r),
        committeeAt: () => committee,
      });
    },
  };
}

const leaderOfWave = (w) => NODES[w % NODES.length];

describe("thresholds", () => {
  test("Q is the smallest q with 2q - n > f, V = n - Q + 1", () => {
    expect(thresholds(4)).toEqual({ n: 4, f: 1, Q: 3, V: 2 });
    expect(thresholds(6)).toEqual({ n: 6, f: 1, Q: 4, V: 3 });
    expect(thresholds(7)).toEqual({ n: 7, f: 2, Q: 5, V: 3 });
    expect(thresholds(31)).toEqual({ n: 31, f: 10, Q: 21, V: 11 });
    expect(thresholds(100)).toEqual({ n: 100, f: 33, Q: 67, V: 34 });
    // Any Q-parent set meets any V-vote set: V + Q > n.
    for (let n = 1; n <= 120; n++) { const t = thresholds(n); expect(t.V + t.Q).toBeGreaterThan(n); }
  });
});

describe("direct and linked commits at n = 6", () => {
  // Rounds 1..2 (wave 0), anchor = n0's cert at round 1.
  function wave0(votesForAnchor) {
    const s = store();
    const r1 = NODES.map(a => cert(1, a, []));
    r1.forEach(c => s.add(c));
    const anchor = r1[0];
    const others = r1.slice(1, 5).map(c => c.hash);        // four non-anchor parents
    const r2 = NODES.map((a, i) => cert(2, a, i < votesForAnchor ? [anchor.hash, ...others.slice(0, 3)] : others));
    r2.forEach(c => s.add(c));
    return { s, anchor, r1, r2 };
  }

  test("2 votes are not enough (the 6-node trap): no direct commit", () => {
    const { s } = wave0(2);
    const d = s.decider();
    expect(d.advance(2)).toEqual([]);
    expect(d.decisionAt(0)).toBeUndefined();
  });

  test("3 votes commit the anchor directly", () => {
    const { s, anchor } = wave0(3);
    const d = s.decider();
    const out = d.advance(2);
    expect(out).toEqual([{ wave: 0, round: 1, anchor: anchor.hash, leader: "n0", direct: true }]);
  });

  test("an anchor short of votes is committed later through a path, oldest first", () => {
    const { s, anchor, r2 } = wave0(2);
    const d = s.decider();
    d.advance(2);                                             // floor at wave 0, nothing yet
    // Wave 1: rounds 3 and 4; leader n1. Round 3 certs all point at round 2,
    // including the two that voted for wave 0's anchor.
    const r3 = NODES.map(a => cert(3, a, r2.slice(0, 4).map(c => c.hash)));
    r3.forEach(c => s.add(c));
    const a1 = r3[1];
    const r4 = NODES.map(a => cert(4, a, [a1.hash, ...r3.filter(c => c !== a1).slice(0, 3).map(c => c.hash)]));
    r4.forEach(c => s.add(c));
    const out = d.advance(4);
    expect(out.map(o => [o.wave, o.anchor, o.direct])).toEqual([[0, anchor.hash, false], [1, a1.hash, true]]);
  });

  test("an anchor no later anchor reaches is skipped", () => {
    const { s, r1 } = wave0(0);
    const d = s.decider();
    d.advance(2);
    const notAnchor = r1.slice(1, 5).map(c => c.hash);
    const r2b = NODES.map(a => cert(2, a, notAnchor));       // nobody references n0
    r2b.forEach(c => s.add(c));
    const r3 = NODES.map(a => cert(3, a, r2b.slice(0, 4).map(c => c.hash)));
    r3.forEach(c => s.add(c));
    const a1 = r3[1];
    const r4 = NODES.map(a => cert(4, a, [a1.hash, ...r3.filter(c => c !== a1).slice(0, 3).map(c => c.hash)]));
    r4.forEach(c => s.add(c));
    const out = d.advance(4);
    expect(out.map(o => o.wave)).toEqual([1]);
    expect(d.decisionAt(0)).toEqual({ anchor: null, leader: "n0", direct: false });
  });

  test("a missing certificate on the path makes the decision wait, then it is taken", () => {
    const { r1, r2 } = wave0(2);
    const r3 = NODES.map(a => cert(3, a, r2.slice(0, 4).map(c => c.hash)));
    const a1 = r3[1];
    const r4 = NODES.map(a => cert(4, a, [a1.hash, ...r3.filter(c => c !== a1).slice(0, 3).map(c => c.hash)]));
    // The view lacks both round-2 voters, so a path to wave 0's anchor can be
    // neither confirmed nor ruled out.
    const view = store();
    r1.forEach(c => view.add(c));
    r2.slice(2).forEach(c => view.add(c));
    r3.forEach(c => view.add(c));
    r4.forEach(c => view.add(c));
    const d = view.decider();
    d.advance(2);
    expect(d.advance(4)).toEqual([]);
    expect(d.stats().shadow_undecided_waits).toBe(1);
    view.add(r2[0]); view.add(r2[1]);
    expect(d.advance(4).map(o => o.wave)).toEqual([0, 1]);
  });
});

/**
 * Build an honest-style DAG: each round, a random subset of at least Q nodes
 * produce a certificate; each names a random set of at least Q certificates
 * of the previous round (always Q parents, as the next rule will require).
 */
function randomDag(seed, rounds) {
  const rand = rng(seed);
  const { Q } = thresholds(NODES.length);
  const all = [];
  let prev = [];
  for (let r = 1; r <= rounds; r++) {
    const producers = NODES.filter(() => rand() < 0.85);
    while (producers.length < Q) { const m = NODES.find(n => !producers.includes(n)); producers.push(m); }
    const cur = [];
    for (const a of producers) {
      let parents = [];
      if (prev.length > 0) {
        const shuffled = [...prev].sort(() => rand() - 0.5);
        const k = Q + Math.floor(rand() * (prev.length - Q + 1));
        parents = shuffled.slice(0, Math.min(k, prev.length)).map(c => c.hash);
      }
      cur.push(cert(r, a, parents));
    }
    all.push(...cur);
    prev = cur;
  }
  return all;
}

/** Deliver certificates parents-first in a random order, deciding at random moments. */
function runNode(all, seed) {
  const rand = rng(seed);
  const s = store();
  const d = s.decider();
  d.advance(2);
  const pending = [...all];
  while (pending.length > 0) {
    const ready = pending.filter(c => c.parent_hashes.every(h => s.has(h)));
    const pick = ready[Math.floor(rand() * ready.length)];
    pending.splice(pending.indexOf(pick), 1);
    s.add(pick);
    if (rand() < 0.3) d.advance(pick.round + (pick.round % 2));
  }
  const maxRound = Math.max(...all.map(c => c.round));
  d.advance(maxRound - (maxRound % 2));
  return d;
}

describe("a decision that throws", () => {
  test("is reported to onError on every attempt, counted, and decides nothing", () => {
    const seen = [];
    const d = createShadowDecider({
      getCertificate: () => null,
      getCertificateByAuthorRound: () => null,
      getCertificatesByRound: () => [],
      committeeAt: () => { throw new Error("committee read failed"); },
      onError: (err, round) => seen.push([err.message, round]),
    });
    expect(d.advance(4)).toEqual([]);
    expect(d.advance(6)).toEqual([]);
    expect(seen).toEqual([["committee read failed", 4], ["committee read failed", 6]]);
    expect(d.stats().shadow_errors).toBe(2);
  });

  test("a failing onError does not escape the decider", () => {
    const d = createShadowDecider({
      getCertificate: () => null,
      getCertificateByAuthorRound: () => null,
      getCertificatesByRound: () => [],
      committeeAt: () => { throw new Error("committee read failed"); },
      onError: () => { throw new Error("logger down"); },
    });
    expect(() => d.advance(4)).not.toThrow();
  });
});

describe("determinism: arrival order never changes a decision", () => {
  test.each(Array.from({ length: 60 }, (_, i) => i + 1))("seed %i: two nodes decide every shared wave alike", (seed) => {
    const all = randomDag(seed, 40);
    const a = runNode(all, seed * 101);
    const b = runNode(all, seed * 7919);
    const last = Math.min(a.stats().shadow_last_committed_wave, b.stats().shadow_last_committed_wave);
    expect(last).toBeGreaterThan(5);
    // The decision is which anchor (or none); whether this node saw it
    // directly or through a later anchor is a local note and may differ.
    const pick = (x) => (x ? { anchor: x.anchor, leader: x.leader } : x);
    for (let w = 0; w <= last; w++) {
      expect({ w, d: pick(b.decisionAt(w)) }).toEqual({ w, d: pick(a.decisionAt(w)) });
    }
    expect(a.digest(0, last).digest).toBe(b.digest(0, last).digest);
  });

  test("every committed anchor is a real leader certificate", () => {
    const all = randomDag(99, 40);
    const d = runNode(all, 5);
    for (let w = 0; w <= d.stats().shadow_last_committed_wave; w++) {
      const x = d.decisionAt(w);
      if (x && x.anchor) {
        const c = all.find(k => k.hash === x.anchor);
        expect(c.round).toBe(proposeRoundOf(w));
        expect(c.author_node_id).toBe(leaderOfWave(w));
      }
    }
  });
});

describe("shadow rule inside the real cluster (read-only)", () => {
  const { loadTypes } = require(path.join(SRC, "network", "proto"));
  const { createInProcessCluster } = require(path.join(__dirname, "..", "helpers", "cluster"));
  beforeAll(async () => { await loadTypes(); });
  beforeEach(() => jest.useFakeTimers({ doNotFake: ["setImmediate", "queueMicrotask", "nextTick"] }));
  afterEach(() => jest.useRealTimers());

  test("every node decides the same anchors, and the live rule never commits a different one", async () => {
    const cluster = createInProcessCluster({ nodeCount: 6 });
    try {
      await cluster.tickRounds(3);
      for (let i = 0; i < 6; i++) cluster.nodes[i % 6].submitTx();
      // Some reordering between nodes.
      cluster.setDelay(0, 3, 1);
      cluster.setDelay(4, 1, 1);
      await cluster.tickRounds(40);
      const shadows = cluster.nodes.map(n => n.bullshark.stats().shadow);
      for (const sh of shadows) {
        expect(sh).not.toBeNull();
        expect(sh.shadow_errors).toBe(0);
        expect(sh.compare.anchor_mismatch).toBe(0);
        expect(sh.shadow_direct_commits).toBeGreaterThan(0);
      }
      const lo = Math.max(...shadows.map(s => s.shadow_floor_wave));
      const hi = Math.min(...shadows.map(s => s.shadow_last_committed_wave));
      expect(hi).toBeGreaterThan(lo);
      const digests = new Set(cluster.nodes.map(n => n.bullshark.shadowDigest(lo, hi).digest));
      expect(digests.size).toBe(1);
    } finally {
      cluster.stop();
    }
  }, 180_000); // Six nodes can take over a minute on a shared runner.
});
