/**
 * @file shared/quorum.js
 * @description The committee thresholds, in one place.
 *
 *   f = floor((n - 1) / 3)        faulty members tolerated
 *   Q = smallest q with 2q - n > f  quorum: any two quorums share an honest member
 *                                  (equals ceil(2n/3) for every n up to 1,000)
 *   V = n - Q + 1                  votes for a direct commit: any Q-set meets any V-set
 *
 * n = 4: Q 3, V 2. n = 6: Q 4, V 3. n = 7: Q 5, V 3. n = 31: Q 21, V 11.
 * n = 100: Q 67, V 34. Never write 2f+1 or f+1 in place of these: they are
 * the right numbers only when n = 3f + 1 (at n = 6, f + 1 = 2 votes is unsafe).
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

/** @returns {{ n:number, f:number, Q:number, V:number }} */
function thresholds(n) {
  const size = Math.max(0, Math.floor(Number(n) || 0));
  if (size === 0) return { n: 0, f: 0, Q: 0, V: 0 };
  const f = Math.floor((size - 1) / 3);
  let q = 1;
  while (2 * q - size <= f) q++;
  return { n: size, f, Q: q, V: size - q + 1 };
}

const quorumSize = (n) => thresholds(n).Q;
const directCommitVotes = (n) => thresholds(n).V;

module.exports = { thresholds, quorumSize, directCommitVotes };
