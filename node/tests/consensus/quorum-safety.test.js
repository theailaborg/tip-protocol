/**
 * @file tests/consensus/quorum-safety.test.js
 * @description The safety arithmetic of shared/quorum.js, checked rather than
 * assumed. For a committee of n with f = floor((n - 1) / 3) faulty members:
 *
 *   - any quorum (Q members) meets any direct-commit vote set (V members):
 *     a later anchor's parent quorum always holds a voter, so it reaches
 *     every anchor some node committed directly;
 *   - any two quorums share an honest member (2Q - n > f);
 *   - V is the smallest such vote count: with V - 1 votes a quorum can miss
 *     every voter, so a node could commit an anchor another node skips;
 *   - the honest members alone make a quorum and a vote set (liveness);
 *   - certificate.js computeQuorum is the same Q.
 *
 * Exhaustive over every pair of member sets for n = 4 to 10, by arithmetic
 * up to n = 1000.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const { thresholds, quorumSize, directCommitVotes } = require(path.resolve(__dirname, "../../../shared/quorum"));
const { computeQuorum } = require(path.resolve(__dirname, "../../src/consensus/certificate"));

/** Every k-subset of 0..n-1 as a bit mask. */
function subsets(n, k) {
  const out = [];
  for (let m = 0; m < (1 << n); m++) {
    let c = 0;
    for (let x = m; x; x &= x - 1) c++;
    if (c === k) out.push(m);
  }
  return out;
}
const popcount = (m) => { let c = 0; for (let x = m; x; x &= x - 1) c++; return c; };

describe("shared/quorum.js thresholds", () => {
  test("known values", () => {
    expect(thresholds(4)).toEqual({ n: 4, f: 1, Q: 3, V: 2 });
    expect(thresholds(6)).toEqual({ n: 6, f: 1, Q: 4, V: 3 });
    expect(thresholds(7)).toEqual({ n: 7, f: 2, Q: 5, V: 3 });
    expect(thresholds(10)).toEqual({ n: 10, f: 3, Q: 7, V: 4 });
    expect(thresholds(31)).toEqual({ n: 31, f: 10, Q: 21, V: 11 });
    expect(thresholds(100)).toEqual({ n: 100, f: 33, Q: 67, V: 34 });
    expect(thresholds(0)).toEqual({ n: 0, f: 0, Q: 0, V: 0 });
  });

  test.each([4, 5, 6, 7, 8, 9, 10])("n = %i: every quorum meets every vote set, every two quorums share an honest member (exhaustive)", (n) => {
    const { f, Q, V } = thresholds(n);
    const qs = subsets(n, Q);
    const vs = subsets(n, V);
    let disjoint = 0, thin = 0, allFaulty = 0, pairs = 0;
    for (const q of qs) for (const v of vs) if ((q & v) === 0) disjoint++;
    // Two quorums overlap in more than f members, whichever f are faulty.
    const faulty = subsets(n, f);
    for (const a of qs) {
      for (const b of qs) {
        pairs++;
        const common = a & b;
        if (popcount(common) <= f) thin++;
        for (const bad of faulty) if ((common & ~bad) === 0) allFaulty++;
      }
    }
    expect({ n, disjoint, thin, allFaulty }).toEqual({ n, disjoint: 0, thin: 0, allFaulty: 0 });
    expect(pairs).toBe(qs.length * qs.length);
  });

  test.each([4, 5, 6, 7, 8, 9, 10])("n = %i: V is the smallest safe vote count, Q the smallest safe quorum (exhaustive)", (n) => {
    const { f, Q, V } = thresholds(n);
    // With V - 1 votes some quorum misses every voter.
    const missed = subsets(n, Q).some(q => subsets(n, V - 1).some(v => (q & v) === 0));
    expect(missed).toBe(true);
    // With Q - 1, two quorums can overlap in f members only (all of them faulty).
    if (Q - 1 >= 1) {
      const thin = subsets(n, Q - 1).some(a => subsets(n, Q - 1).some(b => popcount(a & b) <= f));
      expect(thin).toBe(true);
    }
  });

  test("n = 1 to 1000: Q + V > n, 2Q - n > f, honest members reach Q and V, computeQuorum agrees", () => {
    for (let n = 1; n <= 1000; n++) {
      const { f, Q, V } = thresholds(n);
      expect(Q + V).toBe(n + 1);
      expect(2 * Q - n).toBeGreaterThan(f);
      expect(Q).toBeLessThanOrEqual(n - f);
      expect(V).toBeLessThanOrEqual(n - f);
      expect(V).toBeGreaterThanOrEqual(1);
      expect(quorumSize(n)).toBe(Q);
      expect(directCommitVotes(n)).toBe(V);
      expect(computeQuorum(n)).toBe(Q);
      expect(Q).toBe(Math.ceil((2 * n) / 3));
    }
  });

  test("f + 1 votes is not safe in general (n = 6 needs 3, not 2)", () => {
    const { f, V } = thresholds(6);
    expect(f + 1).toBe(2);
    expect(V).toBe(3);
  });
});
