/**
 * @file @tip-protocol/node/src/consensus/held-history.js
 * @description Is a node that is behind also different, or only behind?
 *
 * A node that restarts while the network keeps committing holds an older state
 * than its peers, so the live state roots differ although nothing is wrong. The
 * state roots of two different rounds cannot tell the two cases apart; those of
 * one round can. The joining node asks a peer for the state root it had at the
 * joining node's own committed round. The same root there means our history is
 * a prefix of the peer's, and only its later certificates are missing.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { CONSENSUS } = require("../../../shared/protocol-constants");
const { activeAtRound } = require("./deterministic-commit");

/**
 * True when our state is the one `peer` had at our committed round.
 * Only when the deterministic commit rule was already in force where this
 * process began to order. A node that resumed before the activation replays old
 * rounds in which two nodes may commit different anchors, and rebuilds its
 * ordered set from an anchor of the old rule: it takes the snapshot.
 *
 * @param {Object} peer  parsed sync-status of a peer asked for `committedRound`
 * @param {number} committedRound  our committed round when we asked
 * @param {string} stateRoot       our live state root at that moment
 * @param {number} orderingBase    bullshark.orderingBaseRound()
 */
function peerHoldsOurHistory(peer, committedRound, stateRoot, orderingBase) {
  return activeAtRound(orderingBase)
    && !!stateRoot
    && String(peer.join_state || "ready") === "ready"
    && Number(peer.at_round || 0) === Number(committedRound)
    && String(peer.at_state_root || "") === String(stateRoot);
}

/** True when what is left to pull is what a ready node pulls in passing. */
function withinCatchUpTolerance(roundsBehind) {
  return roundsBehind <= CONSENSUS.SYNC_FROM_PEER_TOLERANCE_ROUNDS;
}

module.exports = { peerHoldsOurHistory, withinCatchUpTolerance };
