/**
 * @file @tip-protocol/node/src/consensus/parent-quorum.js
 * @description The parent-quorum rule of the deterministic commit, shared by
 * every path that stores a certificate and by the proposer.
 *
 * From the deterministic-commit activation round (judged on the certificate's
 * own round, so every node judges a certificate alike) a certificate must
 * reference a quorum of distinct committee authors of the previous round.
 * Gossip refuses a certificate short of it once its parents are stored;
 * catch-up sync and the snapshot tail refuse the same certificates, or a
 * certificate refused on gossip could still enter a node's DAG through a pull.
 * The proposer leaves such a certificate out of its own parents, so an honest
 * certificate never depends on one.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { quorumSize } = require("../../../shared/quorum");
const { activeAtRound } = require("./deterministic-commit");

/** True when `parents` hold a quorum of distinct committee authors at round - 1. */
function hasParentQuorum(round, parents, committeeAt) {
  if (round <= 1) return true;
  const committee = new Set(committeeAt(round - 1) || []);
  const authors = new Set();
  for (const p of parents) {
    if (p && p.round === round - 1 && committee.has(p.author_node_id)) authors.add(p.author_node_id);
  }
  return authors.size >= quorumSize(committee.size);
}

/**
 * Reason to refuse `cert` under the parent-quorum rule, or null to accept.
 * Refuses only what is decidable here: fewer distinct parent hashes than the
 * quorum, or every parent stored and short of the quorum. With a parent not
 * stored the certificate is accepted as before (a snapshot tail starts with
 * certificates whose parents lie below the cut); the commit rule never walks
 * over a missing parent, and the proposer re-checks before referencing it.
 */
function parentQuorumRefusal(cert, { getCertificate, committeeAt }) {
  if (!cert || !Number.isInteger(cert.round) || cert.round <= 1) return null;
  if (!activeAtRound(cert.round)) return null;
  const hashes = [...new Set(cert.parent_hashes || [])];
  const quorum = quorumSize((committeeAt(cert.round - 1) || []).length);
  if (hashes.length < quorum) {
    return `references ${hashes.length} parents, fewer than the round ${cert.round - 1} committee quorum of ${quorum}`;
  }
  const parents = [];
  for (const h of hashes) {
    let p = null;
    try { p = getCertificate(h); } catch { p = null; }
    if (!p) return null;
    parents.push(p);
  }
  if (hasParentQuorum(cert.round, parents, committeeAt)) return null;
  return `fewer than a quorum of round ${cert.round - 1} committee parents`;
}

module.exports = { hasParentQuorum, parentQuorumRefusal };
