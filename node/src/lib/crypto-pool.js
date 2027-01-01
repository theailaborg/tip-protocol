/**
 * @file @tip-protocol/node/src/lib/crypto-pool.js
 * @description worker_threads pool for off-thread ML-DSA verification.
 * Certificate verify is off the consensus critical path; a catch-up / rejoin
 * burst of synchronous verifies is what blocks the event loop. Offloading it to
 * workers keeps the main loop responsive during the burst.
 *
 * Pool size 0 => disabled: verifyCert runs synchronously on the caller's thread
 * (still returns a Promise), so the call sites are uniform and the feature can be
 * turned off without code changes. A worker death falls back to sync too, so a
 * pool failure can never stall consensus.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { Worker } = require("worker_threads");
const os = require("os");
const path = require("path");
const { verifyCertificate } = require("../consensus/certificate");
const { verifyWithAlgorithm } = require("../../../shared/crypto");
const { getLogger } = require("../logger");

const log = getLogger("tip.crypto-pool");

function _syncVerify(cert, pubkeyMap, quorum, opts) {
  const getKey = (id) => pubkeyMap[id] || null;
  return verifyCertificate(cert, getKey, quorum, opts);
}

function _syncVerifyRaw(items) {
  try {
    return (items || []).every(it => verifyWithAlgorithm(it.message, it.signature, it.publicKey, it.algorithm));
  } catch { return false; }
}

/**
 * @param {Object} [opts]
 * @param {number} [opts.size]    worker count; default cpus-2; 0 disables (sync)
 * @param {boolean}[opts.enabled] master switch; false => size 0
 */
function createCryptoPool({ size, enabled = true } = {}) {
  // Capped at 3: verify shares the host with the main loop, DB driver, and other
  // pools. 1-core host gets 0 (sync). Override via TIP_CRYPTO_POOL_SIZE.
  const cpus = os.cpus().length || 1;
  const resolved = size != null ? size : (cpus >= 2 ? Math.min(3, Math.max(1, cpus - 2)) : 0);
  const N = enabled ? Math.max(0, resolved) : 0;

  const workers = [];
  const pending = new Map(); // id -> { resolve }
  let nextId = 1, rr = 0;

  function _onMessage(msg) {
    if (msg.ready) return;
    const p = pending.get(msg.id);
    if (p) { pending.delete(msg.id); p.resolve(msg.result); }
  }
  function _onError(err) {
    log.warn(`crypto worker error: ${err.message}`);
    for (const [id, p] of pending) { pending.delete(id); p.resolve(null); } // null => caller sync-fallbacks
  }

  for (let i = 0; i < N; i++) {
    const w = new Worker(path.join(__dirname, "crypto-worker.js"));
    w.on("message", _onMessage);
    w.on("error", _onError);
    w.unref(); // pool must not keep the process alive
    workers.push(w);
  }
  if (N > 0) log.info(`Crypto pool: ${N} verify worker(s) online`);
  else log.info("Crypto pool: disabled (verify runs on the main thread)");

  // postMessage copies its argument and throws on one it cannot copy (nested
  // too deep): that task gets `failed` as its answer.
  function _post(id, failed, w, msg) {
    try { w.postMessage(msg); } catch (err) {
      log.warn(`crypto worker task refused: ${err.message}`);
      _onMessage({ id, result: failed });
    }
  }

  // Sync-verifies inline when disabled or when a worker dropped the task, so a
  // pool failure can never stall consensus.
  function verifyCert(cert, pubkeyMap, quorum, { batchVerified = false, parentsBound, recordsBound, committee } = {}) {
    const opts = { batchVerified: batchVerified === true };
    if (parentsBound !== undefined) opts.parentsBound = parentsBound === true;
    if (recordsBound !== undefined) opts.recordsBound = recordsBound === true;
    if (Array.isArray(committee)) opts.committee = committee;
    if (N === 0) return Promise.resolve(_syncVerify(cert, pubkeyMap, quorum, opts));
    const id = nextId++;
    const w = workers[rr++ % N];
    return new Promise((resolve) => {
      pending.set(id, { resolve });
      _post(id, { valid: false, error: "Certificate cannot be handed to a worker" }, w, { id, type: "verifyCert", cert, pubkeyMap, quorum, batchVerified: opts.batchVerified, parentsBound: opts.parentsBound, recordsBound: opts.recordsBound, committee: opts.committee });
    }).then((result) => result || _syncVerify(cert, pubkeyMap, quorum, opts));
  }

  // Raw pre-resolved signature tuples (tx pre-verification). null from a dead
  // worker falls back to sync , a pool failure can never produce a false pass.
  function verifyRaw(items) {
    if (N === 0) return Promise.resolve(_syncVerifyRaw(items));
    const id = nextId++;
    const w = workers[rr++ % N];
    return new Promise((resolve) => {
      pending.set(id, { resolve });
      _post(id, null, w, { id, type: "verifyRaw", items });
    }).then((result) => (result === null ? _syncVerifyRaw(items) : result === true));
  }

  function shutdown() {
    for (const w of workers) { try { w.terminate(); } catch { /* ignore */ } }
  }

  return { verifyCert, verifyRaw, shutdown, size: N };
}

module.exports = { createCryptoPool };
