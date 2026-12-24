/**
 * @file @tip-protocol/node/src/consensus/cert-gate.js
 * @description One certificate check shared by every path that stores a
 * certificate: live gossip, catch-up sync and the snapshot tail.
 *
 * A certificate is accepted on a pulled path exactly when it would be
 * accepted from gossip: same committee lookup at the certificate's round,
 * same ack quorum, same signature, batch, ack and timestamp checks
 * (verifyCertificate). Nothing here changes which certificates the network
 * accepts; it closes the paths that stored certificates without any check.
 *
 * A batch whose signature this node already checked on arrival is not
 * checked again inside its certificate (the hash is still recomputed).
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { verifyCertificate, computeQuorum, parentsBoundAt } = require("./certificate");
const { recordsBoundAtRound } = require("./deterministic-commit");

// Enough for many rounds of batches at the committee sizes the network runs;
// an entry holds one signature string (about 6.6 KB of hex).
const VERIFIED_BATCH_CACHE_CAP = 512;

/**
 * @param {Object}   opts
 * @param {Function} opts.getCommittee  (round) => sorted node ids at that round
 * @param {Function} opts.getNodeKey    (nodeId) => public key hex or null
 * @param {Object}   [opts.cryptoPool]  off-thread verifier ({ verifyCert })
 */
function createCertGate({ getCommittee, getNodeKey, cryptoPool = null }) {
  if (typeof getCommittee !== "function") throw new Error("createCertGate: getCommittee is required");
  if (typeof getNodeKey !== "function") throw new Error("createCertGate: getNodeKey is required");

  const _verifiedBatches = new Map(); // batch.hash -> { author, signature }
  const _metrics = { verified: 0, rejected: 0, batch_reuse: 0 };

  /** Record a batch whose signature was checked on arrival. */
  function noteVerifiedBatch(batch) {
    if (!batch || !batch.hash || !batch.signature || !batch.author_node_id) return;
    if (_verifiedBatches.has(batch.hash)) _verifiedBatches.delete(batch.hash);
    else if (_verifiedBatches.size >= VERIFIED_BATCH_CACHE_CAP) {
      _verifiedBatches.delete(_verifiedBatches.keys().next().value);
    }
    _verifiedBatches.set(batch.hash, { author: batch.author_node_id, signature: batch.signature });
  }

  function _batchAlreadyVerified(cert) {
    const b = cert && cert.batch;
    if (!b || !b.hash) return false;
    const seen = _verifiedBatches.get(b.hash);
    return !!seen && seen.author === cert.author_node_id && seen.author === b.author_node_id
      && seen.signature === b.signature;
  }

  /**
   * Full check of one certificate.
   * @returns {Promise<{valid:boolean, error?:string, committee:string[], quorum:number}>}
   */
  async function verify(cert) {
    if (!cert || typeof cert !== "object" || !cert.hash || !Number.isInteger(cert.round)) {
      _metrics.rejected++;
      return { valid: false, error: "Certificate missing hash or round", committee: [], quorum: 0 };
    }
    const committee = getCommittee(cert.round) || [];
    const quorum = computeQuorum(committee.length);
    const batchVerified = _batchAlreadyVerified(cert);
    if (batchVerified) _metrics.batch_reuse++;
    // Judged here, on the certificate's round, and handed to the worker.
    const parentsBound = parentsBoundAt(cert.round);
    const recordsBound = recordsBoundAtRound(cert.round);
    const ackCommittee = parentsBound ? committee : undefined;

    let result = null;
    if (cryptoPool && typeof cryptoPool.verifyCert === "function") {
      const pubkeyMap = {};
      const add = (id) => { if (id && !(id in pubkeyMap)) pubkeyMap[id] = getNodeKey(id); };
      add(cert.author_node_id);
      for (const ack of (cert.acknowledgments || [])) add(ack && ack.acker_node_id);
      result = await cryptoPool.verifyCert(cert, pubkeyMap, quorum, { batchVerified, parentsBound, recordsBound, committee: ackCommittee });
    } else {
      result = verifyCertificate(cert, getNodeKey, quorum, { batchVerified, parentsBound, recordsBound, committee: ackCommittee });
    }
    if (!result || !result.valid) {
      _metrics.rejected++;
      return { valid: false, error: (result && result.error) || "Certificate check failed", committee, quorum };
    }
    _metrics.verified++;
    return { valid: true, committee, quorum };
  }

  function stats() {
    return { ..._metrics, verified_batch_cache: _verifiedBatches.size };
  }

  return { verify, noteVerifiedBatch, stats };
}

module.exports = { createCertGate, VERIFIED_BATCH_CACHE_CAP };
