/**
 * @file @tip-protocol/node/src/consensus/participants.js
 * @description Active committee derivation under the #75 rotation-period model.
 *
 * Core property: committee membership is FIXED within a rotation period
 * and changes only at deterministic boundaries. Both `getActiveCommittee`
 * and the next-rotation computation read from BFT-attested state
 * (committee_history + rotation_participation), not from local
 * cert-history. This eliminates §4 / #72 / #74 divergence at the source.
 *
 * Two functions:
 *   - getActiveCommittee(round): pure lookup against committee_history.
 *     Returns the committee in effect at round R (= the latest rotation
 *     whose effective_round ≤ R). Bit-identical answer on every node.
 *
 *   - computeNextRotationCommittee(rotationNumber): called by bullshark at
 *     a rotation boundary. Reads rotation_participation tally for the
 *     just-finished rotation, applies threshold, returns the committee
 *     for the next rotation. Genesis members exempt from threshold.
 *
 * Determinism guarantees:
 *   - committee_history is BFT-committed via COMMITTEE_ROTATION tx
 *   - rotation_participation is incremented on every anchor commit, with
 *     bit-identical values across all nodes (because every node sees the
 *     same anchor cert at consensus_index N — same leader, same acks)
 *   - genesis_committee is fixed at genesis, identical on every node
 *   - threshold = ceil(maxBuckets * MIN_PARTICIPATION_PCT/100) is
 *     the same number on every node
 *   - Therefore: same input → same output, no flap, no divergence.
 *
 * What changed vs. pre-#75:
 *   - No more cert-history span check (was source of #74 GC-driven flap)
 *   - No more registered-set fallback (was source of #72 dead-peer ghost)
 *   - No more per-round derivation (was source of §4 mid-round quorum jump)
 *   - Committee_history is now the authoritative source — and it is
 *     populated deterministically by bullshark at rotation boundaries.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { CONSENSUS } = require("../../../shared/protocol-constants");
const { getGenesisCommittee } = require("../genesis");
const { activeAtRound } = require("./deterministic-commit");

/**
 * Active committee at the given round.
 *
 * Pure lookup: returns the `committee` field of the latest rotation in
 * `committee_history` whose `effective_round ≤ round`. Genesis seeds
 * rotation 0 with `effective_round = 0`, so any `round ≥ 0` resolves
 * to at least the genesis committee.
 *
 * Falls back to `genesis_committee ∩ registered_active` if no rotation
 * exists for the requested round (e.g. very early bootstrap before
 * initDAG has written rotation 0, or in unit tests with no DAG).
 *
 * @param {Object} dag    DAG facade with getCommitteeAtRound + getAllNodes + isRevoked
 * @param {number} round  Round to query
 * @param {number} [_K]   Unused (kept for API compatibility with pre-#75 callers)
 * @returns {string[]}    Sorted node_ids of the active committee
 */
// Round for "the committee in force now"; a missing round matches no row on SQLite.
const LATEST_ROUND = Number.MAX_SAFE_INTEGER;

function getActiveCommittee(dag, round, _K) {
  // Read the active rotation directly from committee_history. This is the
  // BFT-committed authoritative source — same answer on every node.
  let rotationCommittee = null;
  if (typeof dag.getCommitteeAtRound === "function") {
    const rec = dag.getCommitteeAtRound(round);
    if (rec && Array.isArray(rec.committee)) {
      rotationCommittee = rec.committee.map(m => m.node_id);
    }
  }

  if (rotationCommittee && rotationCommittee.length > 0) {
    // From the deterministic-commit activation the committee is exactly the
    // committed rotation: the registry filter below reads today's registry,
    // so two nodes looking at the same round at different times could
    // disagree. A suspended member leaves at the next rotation instead.
    // It starts one round early (R* - 1): the first certificates under the
    // rule are checked for a parent quorum against that round's committee.
    if (activeAtRound(round + 1)) return [...rotationCommittee].sort();
    // Filter against current registry: a rotation might list a node that
    // has subsequently been suspended/revoked. The chain-of-trust walker
    // verifies the rotation chain cryptographically; runtime quorum
    // additionally gates on current operational status.
    const registered = _registeredActiveSet(dag);
    return rotationCommittee.filter(id => registered.has(id)).sort();
  }

  // Fallback: chain hasn't bootstrapped rotation 0 yet, or unit-test
  // harness with no DAG. Use genesis ∩ registered_active.
  const genesis = getGenesisCommittee();
  const registered = _registeredActiveSet(dag);
  return [...genesis].filter(id => registered.has(id)).sort();
}

/**
 * Compute the committee for the next rotation, called by bullshark at
 * a rotation boundary.
 *
 * Reads `rotation_participation` for `finishingRotation` (the rotation
 * that just ended). For each author, the count is "how many of that
 * rotation's anchors had me as leader OR ack-signer." Authors meeting
 * the threshold OR in genesis_committee qualify, subject to current
 * registered+active status.
 *
 *   threshold = ceil(maxBuckets * MIN_PARTICIPATION_PCT / 100)
 *
 * where maxBuckets is the highest DISTINCT-presence-bucket count in the
 * finishing rotation's tally: the best-observed wall-clock presence for that
 * period. On a full day that is all 24 buckets (bar = 17 hours of presence);
 * on an outage-shortened day the bar drops for everyone equally, so a
 * network-wide halt never strips honest members through no fault of theirs.
 * Deterministic: every node reads the same bit-identical tally rows.
 *
 * @param {Object} dag                DAG facade
 * @param {number} finishingRotation  The rotation_number that just finished
 * @returns {Array<{node_id, public_key}>}  Sorted committee for the next rotation
 */
function computeNextRotationCommittee(dag, finishingRotation) {
  const pct = CONSENSUS.COMMITTEE_ROTATION_PARTICIPATION_PCT_OF_INTERVAL;

  const tallies = (typeof dag.getRotationParticipation === "function")
    ? dag.getRotationParticipation(finishingRotation)
    : [];
  const maxBuckets = tallies.reduce((m, t) => Math.max(m, t.buckets || 0), 0);
  const threshold = Math.max(1, Math.ceil((maxBuckets * pct) / 100));

  const registered = _registeredActiveSet(dag);
  const genesis = getGenesisCommittee();

  // Genesis members get a free pass (always in committee while
  // registered+active), matching the bootstrap chicken-and-egg argument:
  // someone has to be in the committee at chain start before anyone has
  // accumulated participation.
  const next = new Set();
  for (const id of genesis) {
    if (registered.has(id)) next.add(id);
  }

  // Solo-mode bootstrap exception: if the finishing rotation's committee
  // had only 1 member, no non-genesis node can have accumulated
  // participation — their certs are never walked in a solo-mode anchor
  // commit (solo anchor only references its own cert chain). Admit all
  // registered+active nodes so the cluster can expand beyond single-node
  // mode. Deterministic: every node reads the same committee_history and
  // sees the same finishingRotation committee size.
  const _finishingRot = (typeof dag.getCommitteeRotation === "function")
    ? dag.getCommitteeRotation(finishingRotation)
    : null;
  const _finishingSize = _finishingRot && Array.isArray(_finishingRot.committee)
    ? _finishingRot.committee.length
    : null;

  if (_finishingSize !== null && _finishingSize <= 1) {
    // Bootstrap: admit everyone registered+active regardless of participation.
    for (const id of registered) next.add(id);
  } else {
    // Normal multi-node mode: late joiners admitted by participation threshold.
    for (const { node_id, buckets } of tallies) {
      if ((buckets || 0) >= threshold && registered.has(node_id)) {
        next.add(node_id);
      }
    }
  }

  // Resolve pubkeys from current nodes table for committee_history record.
  const out = [];
  for (const node_id of [...next].sort()) {
    const node = (typeof dag.getNode === "function") ? dag.getNode(node_id) : null;
    if (!node || !node.public_key) continue;  // can't include without pubkey
    out.push({ node_id, public_key: node.public_key });
  }
  return out;
}

function _registeredActiveSet(dag) {
  const out = new Set();
  if (typeof dag.getAllNodes !== "function") return out;
  for (const n of dag.getAllNodes()) {
    if (n.status === "active" && (typeof dag.isRevoked !== "function" || !dag.isRevoked(n.node_id))) {
      out.add(n.node_id);
    }
  }
  return out;
}

/**
 * Total registered (active, non-revoked) node count.
 * @param {Object} dag  DAG store
 * @returns {number}
 */
function getNodeCount(dag) {
  return _registeredActiveSet(dag).size;
}

/**
 * Time-based epoch boundary index of a BFT timestamp:
 *
 *   epochIndexOfTime(T) = floor((T - BFT_TIME_GENESIS_MS) / EPOCH_DURATION_MS)
 *
 * A rotation is due when a committed anchor's timestamp lands in a later
 * index than the latest rotation record's committed_at. Deterministic:
 * anchor timestamps are BFT-median values every node commits identically.
 *
 * @param {number} tsMs  BFT timestamp (epoch ms)
 * @returns {number} boundary index (0 for anything at/before genesis time)
 */
function epochIndexOfTime(tsMs) {
  const genesis = CONSENSUS.BFT_TIME_GENESIS_MS;
  const duration = CONSENSUS.EPOCH_DURATION_MS;
  if (typeof tsMs !== "number" || !Number.isFinite(tsMs) || tsMs <= genesis) return 0;
  return Math.floor((tsMs - genesis) / duration);
}

module.exports = { LATEST_ROUND,
  getActiveCommittee,
  computeNextRotationCommittee,
  getNodeCount,
  epochIndexOfTime,
};
