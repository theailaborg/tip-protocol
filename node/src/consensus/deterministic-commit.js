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
  let r = (raw != null && String(raw).trim() !== "") ? Number(raw) : DETERMINISTIC_COMMIT_ACTIVATION_ROUND;
  if (!Number.isSafeInteger(r) || r < 1) return NEVER;
  if (r >= NEVER) return NEVER;
  if (r % 2 === 0) r += 1;
  return r;
}

/** Startup check: null when the activation setting is usable, else the reason (a typo must not read as off). */
function checkActivationConfig() {
  const raw = process.env.TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND;
  if (raw == null || String(raw).trim() === "") return null;
  if (!/^[0-9]+$/.test(String(raw).trim())) return `TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND="${raw}" is not a round number`;
  if (Number(String(raw).trim()) >= NEVER) return `TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND="${raw}" is past the last usable round`;
  return null;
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

// ─── Binding round R_b (parent-bound batches) ─────────────────────────────────
//
// From R_b a batch names its parents and its hash covers them (acks bind one
// parent set), and an anchor's consensus index is its wave + 1. By default
// R_b = R*: one activation, as released. A network that already ran the rule
// from R* without these two changes (its stored certificates past R* carry
// batches whose hash does not cover the parents, and its commit rows past R*
// use index = wave) sets TIP_DETERMINISTIC_COMMIT_BINDING_ROUND to a later
// round, the same on every node, so every node can move to this release
// before R_b and every stored certificate and commit row stays valid.
// Between R* and R_b the node keeps that earlier behaviour: an unbound batch
// hash, the seal on a parent quorum, index = wave, votes counted on the
// propose round's committee. Only for such a network: one that crosses R*
// with this release sets no binding round (index = wave there could meet
// the old rule's counter at R*).
const BINDING_ENV = "TIP_DETERMINISTIC_COMMIT_BINDING_ROUND";

/** An env round as an odd safe integer, null when unset, NaN when unusable. */
function _envRound(name) {
  const raw = process.env[name];
  if (raw == null || String(raw).trim() === "") return null;
  const s = String(raw).trim();
  if (!/^[0-9]+$/.test(s)) return NaN;
  let r = Number(s);
  if (!Number.isSafeInteger(r) || r < 1 || r >= NEVER) return NaN;
  if (r % 2 === 0) r += 1;
  return r;
}

/**
 * Binding round R_b (odd), NEVER when the rule is off. R* unless the env sets
 * a later round; a value below R* or unusable is refused at startup
 * (checkBindingConfig) and reads as R* here.
 */
function bindingRound() {
  const a = activationRound();
  if (a === NEVER) return NEVER;
  const b = _envRound(BINDING_ENV);
  if (b === null || !Number.isSafeInteger(b) || b < a) return a;
  return b;
}

/** True when batches of round `r` name their parents (and anchors index wave + 1). */
function bindingActiveAtRound(r) {
  const b = bindingRound();
  return b !== NEVER && Number(r) >= b;
}

/** First wave whose anchor is indexed wave + 1 and counts votes on the vote round's committee. */
function bindingWave() {
  const b = bindingRound();
  return b === NEVER ? Infinity : (b - 1) / 2;
}

/**
 * Startup check: null when the binding setting is usable, else the reason.
 * A typo must stop the node, not fall back to R* (which would judge every
 * stored certificate past R* by the bound hash).
 */
function checkBindingConfig() {
  const b = _envRound(BINDING_ENV);
  if (b === null) return null;
  if (!Number.isSafeInteger(b)) return `${BINDING_ENV}="${process.env[BINDING_ENV]}" is not a round number`;
  const a = activationRound();
  if (a === NEVER) return `${BINDING_ENV} is set but no deterministic-commit activation round is`;
  if (b < a) return `${BINDING_ENV} ${b} is below the activation round ${a}`;
  return null;
}

// ─── Records round (batches that cover their records whole) ───────────────────
//
// From it a batch's hash covers every record as sent and their order
// (certificate.js recordsDigest), not only the record ids. By default it is the
// binding round. A network whose stored certificates past the binding round do
// not cover the records sets TIP_DETERMINISTIC_COMMIT_RECORDS_ROUND to a later
// round, the same on every node.
const RECORDS_ENV = "TIP_DETERMINISTIC_COMMIT_RECORDS_ROUND";

/** Records round (odd), NEVER when the rule is off; the binding round unless the env sets a later one. */
function recordsRound() {
  const b = bindingRound();
  if (b === NEVER) return NEVER;
  const r = _envRound(RECORDS_ENV);
  return r === null || !Number.isSafeInteger(r) || r < b ? b : r;
}

/** True when the hash of a batch of round `r` covers its records whole. */
function recordsBoundAtRound(r) {
  const x = recordsRound();
  return x !== NEVER && Number(r) >= x;
}

/** Startup check: null when the records setting is usable, else the reason. */
function checkRecordsConfig() {
  const r = _envRound(RECORDS_ENV);
  if (r === null) return null;
  if (!Number.isSafeInteger(r)) return `${RECORDS_ENV}="${process.env[RECORDS_ENV]}" is not a round number`;
  const b = bindingRound();
  if (b === NEVER) return `${RECORDS_ENV} is set but no deterministic-commit activation round is`;
  if (r < b) return `${RECORDS_ENV} ${r} is below the binding round ${b}`;
  return null;
}

module.exports = {
  activationRound, activeAtRound, activationWave, canDecideWave,
  checkActivationConfig, bindingRound, bindingActiveAtRound, bindingWave, checkBindingConfig, BINDING_ENV,
  recordsRound, recordsBoundAtRound, checkRecordsConfig, RECORDS_ENV,
  NEVER,
};
