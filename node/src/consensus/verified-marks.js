/**
 * @file consensus/verified-marks.js
 * @description Records whose signatures this node already verified, so the
 * commit does not verify them again. A mark is used once.
 *
 * From the deterministic-commit activation a mark counts only for the exact
 * signatures and keys that were verified: the commit resolves them again (no
 * signature work) and falls back to the full check when anything differs.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { shake256, canonicalJson } = require("../../../shared/crypto");
const { collectTxSignatureInputs } = require("../schemas/_common");
const { SCHEMA_FOR_TX_TYPE } = require("../schemas/_schema-map");
const { activeAtRound } = require("./deterministic-commit");

/** Digest of everything a signature check depends on: message, signature, key, algorithm. */
function inputsDigest(inputs) {
  return shake256(canonicalJson(inputs.map(i => [String(i.message), i.signature, i.publicKey, String(i.algorithm || "")])));
}

function createVerifiedMarks({ dag, cap }) {
  const marks = new Map();   // tx_id -> digest of the verified inputs, or null when only the API vouched

  function resolve(tx) {
    return collectTxSignatureInputs(tx, SCHEMA_FOR_TX_TYPE[tx.tx_type] ?? null, dag);
  }

  return {
    resolve,

    /** `inputs` are the ones that verified; without them the mark counts before the activation only. */
    mark(txId, inputs = null) {
      if (!marks.has(txId) && marks.size >= cap) marks.delete(marks.keys().next().value);
      marks.set(txId, inputs ? inputsDigest(inputs) : null);
    },

    /** True when the commit at `round` may skip the signature check of `tx`. The mark is spent either way. */
    consume(tx, round) {
      if (!marks.has(tx.tx_id)) return false;
      const digest = marks.get(tx.tx_id);
      marks.delete(tx.tx_id);
      if (!activeAtRound(round)) return true;
      if (!digest) return false;
      try {
        const now = resolve(tx);
        return !!now.ok && inputsDigest(now.inputs) === digest;
      } catch { return false; }
    },

    size: () => marks.size,
  };
}

module.exports = { createVerifiedMarks, inputsDigest };
