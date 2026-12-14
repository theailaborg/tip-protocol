/**
 * @file @tip-protocol/node/src/consensus/history-digest.js
 * @description A fingerprint of this node's committed history over a round
 * range, so operators can compare every node and confirm they hold the same
 * ordered history (same anchors at the same consensus indexes, same state and
 * transaction roots). Read-only; one bounded indexed read per call.
 *
 * The digest chains one line per commit row in round order:
 *   d_0 = shake256("tip-history-digest-v1")
 *   d_i = shake256(d_{i-1} + "|" + consensus_index + "|" + round + "|"
 *                  + anchor_cert_hash + "|" + leader_node_id + "|"
 *                  + state_merkle_root + "|" + txs_merkle_root)
 * Two nodes with the same rows in the range return the same digest; the
 * first differing row is found by halving the range. state_digest chains the
 * same lines without consensus_index, so a node whose anchor counter drifted
 * but whose applied history is identical is told apart from a real split.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { shake256 } = require("../../../shared/crypto");

const HISTORY_DIGEST_MAX_ROWS = 5000;

function _line(c) {
  return [
    Number(c.consensus_index || 0), Number(c.round || 0),
    c.anchor_cert_hash || "", c.leader_node_id || "",
    c.state_merkle_root || "", c.txs_merkle_root || "",
  ].join("|");
}

/**
 * @param {Array<Object>} rows  commit rows in ascending round order
 * @returns {{ count:number, digest:string, first:Object|null, last:Object|null }}
 */
// Same chain without consensus_index: what each commit applied. Nodes may
// count anchors differently (the index is a local counter today) while
// holding identical state; this digest separates the two.
function _stateLine(c) {
  return [
    Number(c.round || 0), c.anchor_cert_hash || "", c.leader_node_id || "",
    c.state_merkle_root || "", c.txs_merkle_root || "",
  ].join("|");
}

function digestCommitRows(rows) {
  let d = shake256("tip-history-digest-v1");
  let sd = shake256("tip-history-state-digest-v1");
  for (const c of rows) { d = shake256(`${d}|${_line(c)}`); sd = shake256(`${sd}|${_stateLine(c)}`); }
  const brief = (c) => (c ? {
    round: Number(c.round), consensus_index: Number(c.consensus_index || 0),
    anchor_cert_hash: c.anchor_cert_hash || null, state_merkle_root: c.state_merkle_root || null,
  } : null);
  return { count: rows.length, digest: d, state_digest: sd, first: brief(rows[0]), last: brief(rows[rows.length - 1]) };
}

/**
 * Digest of the commit rows with round in [fromRound, toRound], at most
 * HISTORY_DIGEST_MAX_ROWS rows. `truncated` says the range held more; the
 * caller asks again from `last.round + 1`.
 */
function historyDigest(dag, fromRound, toRound) {
  const rows = dag.getCommitsInRoundRange(fromRound, toRound, HISTORY_DIGEST_MAX_ROWS + 1);
  const truncated = rows.length > HISTORY_DIGEST_MAX_ROWS;
  const used = truncated ? rows.slice(0, HISTORY_DIGEST_MAX_ROWS) : rows;
  return { from_round: fromRound, to_round: toRound, truncated, ...digestCommitRows(used) };
}

module.exports = { historyDigest, digestCommitRows, HISTORY_DIGEST_MAX_ROWS };
