/**
 * @file @tip-protocol/node/src/consensus/parent-quorum.js
 * @description The parent-quorum rule of the deterministic commit, shared by
 * every path that stores a certificate.
 *
 * From DETERMINISTIC_COMMIT_ACTIVATION_MS (judged on the certificate's own
 * timestamp, so every node judges a certificate alike) a certificate must
 * reference a quorum of the previous round's committee. Gossip refuses a
 * certificate short of it once its parents are in the DAG; catch-up sync and
 * the snapshot tail must refuse the same certificates, or a certificate
 * refused on gossip could still enter a node's DAG through a pull and the
 * nodes' DAGs, and so their commits, would differ.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { computeQuorum } = require("./certificate");

/** True when `parents` hold a quorum of distinct committee authors at round - 1. */
function hasParentQuorum(round, parents, committeeAt) {
  const committee = new Set(committeeAt(round - 1) || []);
  const authors = new Set();
  for (const p of parents) {
    if (p && p.round === round - 1 && committee.has(p.author_node_id)) authors.add(p.author_node_id);
  }
  return authors.size >= computeQuorum(committee.size);
}

/**
 * Reason to refuse `cert` under the parent-quorum rule, or null to accept.
 * Refuses only what is decidable here: fewer parent hashes than the quorum,
 * or every parent present and short of the quorum. With a parent missing the
 * certificate is accepted as before; the anchor walk never commits over a
 * missing parent, and the parent's arrival does not change the verdict.
 */
function parentQuorumRefusal(cert, { getCertificate, committeeAt, activationMs }) {
  if (!cert || !Number.isInteger(cert.round) || cert.round <= 1) return null;
  if (!(Number(cert.timestamp) >= activationMs)) return null;
  const hashes = [...new Set(cert.parent_hashes || [])];
  const quorum = computeQuorum((committeeAt(cert.round - 1) || []).length);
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
