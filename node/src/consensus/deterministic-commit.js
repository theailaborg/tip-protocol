/**
 * @file @tip-protocol/node/src/consensus/deterministic-commit.js
 * @description When the deterministic commit rule (Phase 1) is in force.
 *
 * One activation round R* (odd: a propose round), from
 * DETERMINISTIC_COMMIT_ACTIVATION_ROUND, overridable for test networks with
 * TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND. Rules switch on certificate
 * rounds, never on a clock, so every node switches at the same point of the
 * DAG. W* = (R* - 1) / 2 is the first wave decided by the new rule.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { DETERMINISTIC_COMMIT_ACTIVATION_ROUND } = require("../../../shared/constants");

const NEVER = Number.MAX_SAFE_INTEGER;

/** Activation round R*, always odd; NEVER when off. Read on every call (tests change the env). */
function activationRound() {
  const raw = process.env.TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND;
  let r = (raw != null && raw !== "") ? Number(raw) : DETERMINISTIC_COMMIT_ACTIVATION_ROUND;
  if (!Number.isSafeInteger(r) || r < 1) return NEVER;
  if (r >= NEVER) return NEVER;
  if (r % 2 === 0) r += 1;
  return r;
}

/** True when certificates of round `r` fall under the new rules. */
function activeAtRound(r) {
  const a = activationRound();
  return a !== NEVER && Number(r) >= a;
}

/** First wave decided by the new rule (W*), or Infinity when off. */
function activationWave() {
  const a = activationRound();
  return a === NEVER ? Infinity : (a - 1) / 2;
}

/**
 * May the rule decide wave `w` yet? A rotation takes effect at least
 * ROTATION_ACTIVATION_LEAD_ROUNDS after the anchor that commits it
 * (business-rules), so every committee wave w reads (rounds 2w to 2w + 2) is
 * fixed once its vote round is within LEAD rounds of the last applied
 * anchor. Rotations committed under the old rule are applied before the
 * activation, so the round before it counts as applied.
 */
function canDecideWave(w, lastCommittedRound) {
  const lead = require("../../../shared/protocol-constants").CONSENSUS.ROTATION_ACTIVATION_LEAD_ROUNDS;
  return 2 * w + 2 <= Math.max(Number(lastCommittedRound) || 0, activationRound() - 1) + lead;
}

module.exports = { activationRound, activeAtRound, activationWave, canDecideWave, NEVER };
