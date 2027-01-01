/**
 * @file consensus/cert-window.js
 * @description How many rounds of certificates a node keeps, in one place: the
 * GC, the start-up load and the catch-up reads must agree on it.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { CONSENSUS } = require("../../../shared/protocol-constants");

// Rounds read at once when certificates are streamed to a peer.
const CERT_PAGE_ROUNDS = 50;

// Loaded below the window at start: the GC counts from the last committed round, a little
// behind the last stored one, and still has to look at those rounds before it drops them.
const CERT_LOAD_MARGIN_ROUNDS = 100;

/** The larger of the genesis depth and the node-local floor. */
function certRetainRounds() {
  return Math.max(Number(CONSENSUS.GC_DEPTH) || 0, Number(CONSENSUS.CERT_RETENTION_MIN_ROUNDS || 0));
}

module.exports = { certRetainRounds, CERT_PAGE_ROUNDS, CERT_LOAD_MARGIN_ROUNDS };
