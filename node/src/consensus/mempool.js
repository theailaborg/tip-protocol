/**
 * @file @tip-protocol/node/src/consensus/mempool.js
 * @description Persistent transaction mempool for Narwhal consensus.
 *
 * Holds validated transactions that have been accepted via the API
 * but not yet included in a certificate (and thus not yet ordered/committed).
 *
 * Features:
 *   - Disk persistence: every tx written to SQLite via dag.saveMempoolTx()
 *   - Restored on restart: reloads pending txs from disk
 *   - Dedup by tx_id (no duplicate txs)
 *   - Max size cap (reject when full)
 *   - Drain: returns and removes txs for certificate creation
 *   - Age-based eviction (txs older than TTL are dropped)
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { nowMs } = require("../../../shared/time");

const { CONSENSUS } = require("../../../shared/protocol-constants");
const { TX_REJECTION_REASON, TX_TYPES } = require("../../../shared/constants");
const { createRejectionSink } = require("./tx-rejection-sink");
const { recordShapeProblem } = require("../lib/record-shape");
const { BATCH_BYTES_MAX } = require("./certificate");
const { getLogger } = require("../logger");

const log = getLogger("tip.mempool");

// Put back for another node (addLast): a score change with its signature is under 8 KB. It may
// wait as long as its cause may take (SCORE_CAUSE_WAIT_MS), also behind a node that is always busy.
const LAST_AGE_MS = 3_600_000;
const LAST_TX_BYTES_MAX = 32_768;
const LAST_TXS_MAX = 1_000;

/**
 * @param {Object}  dag               DAG instance (for disk persistence)
 * @param {Object}  [options]         Override genesis defaults (mainly for testing)
 * @param {number}  [options.maxSize]
 * @param {number}  [options.maxTxAgeSec]
 * @param {string}  [options.nodeId]  Stamped onto tx_rejection rows as
 *                                    `dropper_node_id`. Falls back to
 *                                    "unknown" for tests that don't
 *                                    care about attribution.
 */
function createMempool(dag, options = {}) {
  const maxSize = options.maxSize || CONSENSUS.MEMPOOL_MAX_SIZE;
  const maxTxAgeSec = options.maxTxAgeSec || CONSENSUS.MEMPOOL_TX_TTL_SECONDS;

  // tx_rejections sink (#64) — shared with commit-handler so every
  // drop site in the codebase produces identically-shaped rows.
  const _persistRejection = createRejectionSink({ dag, nodeId: options.nodeId });

  /** @type {Map<string, { tx: Object, receivedAt: number, last?: boolean }>} */
  const _pending = new Map();

  // Another node's score change rides after this node's own, however it came back here.
  const _isLast = (tx) => tx.tx_type === TX_TYPES.SCORE_UPDATE && !!options.nodeId && !!tx.data?.node_id && tx.data.node_id !== options.nodeId;

  // Gossip has no drop memory: without tombstones peers re-add dead copies
  // forever (~3.2k foreign drops per peer per burst, 2026-07-12). Pruned
  // after maxTxAgeSec, once every live copy has aged out of peers' mempools.
  /** @type {Map<string, number>} */
  const _tombstones = new Map();

  // Refusals of records accepted since that the database could not take away yet: id to the time of the refusal.
  /** @type {Map<string, number>} */
  const _oldRefusals = new Map();

  function _clearRefusal(txId, at = null) {
    if (!dag || typeof dag.deleteTxRejection !== "function") return;
    let row = null;
    try {
      row = dag.getTxRejection(txId);
      if (row && (at === null || row.rejected_at_ms === at)) dag.deleteTxRejection(txId);
      _oldRefusals.delete(txId);
    } catch (err) {
      if (row) _oldRefusals.set(txId, row.rejected_at_ms);
      log.warn(`Rejection cleanup failed for ${txId}, tried again with the next batch: ${err.message}`);
    }
  }

  /** @type {Function|null} Callback when a tx is added (used by Narwhal to wake from idle) */
  let _onTxAdded = null;

  // Cumulative counters for observability — gauges miss fast tx flow because
  // a tx typically lives in the mempool for ~2-4s while Prometheus scrapes
  // at ~5s intervals. Counters never miss; rate(received_total[1m]) gives
  // submission rate, rate(drained_total[1m]) gives commit rate.
  const _counters = { received_total: 0, drained_total: 0, evicted_total: 0, rejected_total: 0 };

  // ── Restore from disk on startup ────────────────────────────────────────
  if (dag && typeof dag.getMempoolTxs === "function") {
    try {
      const persisted = dag.getMempoolTxs();
      for (const tx of persisted) {
        if (tx && tx.tx_id) {
          _pending.set(tx.tx_id, { tx, receivedAt: nowMs(), last: _isLast(tx) });
        }
      }
      if (persisted.length > 0) {
        log.info(`Mempool restored ${persisted.length} pending txs from disk`);
      }
    } catch (err) {
      log.warn(`Mempool restore failed: ${err.message}`);
    }
  }

  /**
   * Add a validated tx to the mempool.
   * Persists to disk immediately for crash recovery.
   * @param {Object} tx  A validated transaction (must have tx_id)
   * @returns {{ added: boolean, reason?: string }}
   */
  function add(tx) {
    if (!tx || !tx.tx_id) {
      _counters.rejected_total++;
      return { added: false, reason: "tx missing tx_id" };
    }

    if (_tombstones.has(tx.tx_id)) {
      _counters.rejected_total++;
      return { added: false, reason: "tombstoned" };
    }

    if (_pending.has(tx.tx_id)) {
      _counters.rejected_total++;
      return { added: false, reason: "duplicate" };
    }

    if (_pending.size >= maxSize) {
      _counters.rejected_total++;
      _persistRejection(tx, TX_REJECTION_REASON.MEMPOOL_FULL, `cap=${maxSize}`);
      log.warn(`Mempool full (${maxSize}), rejecting tx ${tx.tx_id}`);
      return { added: false, reason: "mempool_full" };
    }

    // Persistence backpressure: memory ahead of disk. Refuse new client work
    // (503, client retries) so the queue drains instead of a fail-stop. Requeue
    // (addFront) and gossip (cert path) bypass this; they must not be dropped.
    if (dag && typeof dag.isPersistenceOverloaded === "function" && dag.isPersistenceOverloaded()) {
      _counters.rejected_total++;
      return { added: false, reason: "persistence_backpressure" };
    }

    const problem = recordShapeProblem(tx);
    if (problem) {
      _counters.rejected_total++;
      log.warn(`Rejecting tx ${tx.tx_id}: ${problem}`);
      return { added: false, reason: TX_REJECTION_REASON.MEMPOOL_RECORD_SHAPE };
    }

    const tooLarge = _sizeProblem(tx);
    if (tooLarge) {
      _counters.rejected_total++;
      log.warn(`Rejecting tx ${tx.tx_id}: ${tooLarge}`);
      return { added: false, reason: "tx_too_large" };
    }

    // On disk first: a record the database does not take now is not accepted, and the client sends it again.
    if (dag && typeof dag.saveMempoolTx === "function") {
      try { dag.saveMempoolTx(tx); } catch (err) {
        _counters.rejected_total++;
        log.warn(`Mempool persist failed for ${tx.tx_id}, not accepted: ${err.message}`);
        return { added: false, reason: "persistence_backpressure" };
      }
    }
    _pending.set(tx.tx_id, { tx, receivedAt: nowMs() });
    _counters.received_total++;
    // Accepted now: an earlier refusal says nothing about it any more.
    _clearRefusal(tx.tx_id);

    // Notify listener (Narwhal wakes from idle)
    if (_onTxAdded) _onTxAdded(tx);

    return { added: true };
  }

  const _txBytes = (tx) => Buffer.byteLength(JSON.stringify(tx));

  /** A tx larger than a batch may be can never ride a valid cert, and would hold up all behind it. */
  function _sizeProblem(tx, bytes = _txBytes(tx)) {
    return bytes > _batchByteBudget() ? `holds ${bytes} bytes, more than a batch may` : null;
  }

  function _setAside(txId, tx, problem) {
    _pending.delete(txId);
    _counters.rejected_total++;
    log.warn(`Taking tx ${txId} out of the mempool: ${problem}`);
    // Without its body, which may be what cannot be stored.
    _persistRejection({ tx_id: txId, tx_type: tx.tx_type }, TX_REJECTION_REASON.MEMPOOL_RECORD_SHAPE, problem);
    if (dag && typeof dag.deleteMempoolTxs === "function") {
      try { dag.deleteMempoolTxs([txId]); } catch (err) {
        log.warn(`Mempool disk cleanup failed: ${err.message}`);
      }
    }
  }

  /**
   * Drain up to `limit` txs from the mempool for certificate creation.
   * Removes drained txs from memory and disk. Evicts stale txs first.
   * @param {number} limit  Max txs to drain
   * @param {(txs: Array<Object>) => void} [store]  Called with the drained txs
   *   while they are still on disk: a caller that stores them again does it
   *   here, so a process that dies in between leaves them in one place at least.
   *   If it throws, they stay in the mempool, in their order. If it returns false
   *   they stay on disk only, until the caller stored them and calls forget().
   * @param {(tx: Object) => string|null} [problemOf]  A tx it names a problem
   *   for could not be in a batch that peers accept: it is taken out for good
   * @returns {Array<Object>}  The drained txs
   */
  // 85% of the cert cap: headroom for 2f+1 acks + parent refs + framing
  // (~3.4KB/ack covers committees to ~60). A full-count batch of large
  // post-quantum-signed txs can otherwise exceed CERTIFICATE_MAX_BYTES and
  // peers reject the cert, stalling consensus (live halt, 2026-07-04).
  const _batchByteBudget = () => Math.min(Math.floor(CONSENSUS.CERTIFICATE_MAX_BYTES * 0.85), BATCH_BYTES_MAX - 100_000);

  function drain(limit = CONSENSUS.MAX_TXS_PER_CERTIFICATE, store = null, problemOf = recordShapeProblem) {
    for (const [id, at] of [..._oldRefusals]) _clearRefusal(id, at);
    _evictStale();

    const byteBudget = _batchByteBudget();
    const drained = [];
    const drainedIds = [];
    let bytes = 0;

    const _take = (txId, entry, sz) => {
      if (drained.length > 0 && bytes + sz > byteBudget) return false;
      drained.push(entry.tx);
      drainedIds.push(txId);
      bytes += sz;
      return true;
    };

    // No owner-chain: the cert DAG is the order. Drain in insertion order up to
    // the count + byte budget, those put back for other nodes last; consensus
    // fixes the final ordering.
    const all = [..._pending];
    const inOrder = all.filter(([, e]) => !e.last).concat(all.filter(([, e]) => e.last));
    for (const [txId, entry] of inOrder) {
      if (drained.length >= limit) break;
      let problem = problemOf(entry.tx);
      const sz = problem ? 0 : _txBytes(entry.tx);
      problem = problem || _sizeProblem(entry.tx, sz);
      if (problem) { _setAside(txId, entry.tx, problem); continue; }
      if (!_take(txId, entry, sz)) break;
    }

    const stored = !(store && drained.length > 0) || store(drained) !== false;

    // Remove from memory
    for (const id of drainedIds) _pending.delete(id);
    _counters.drained_total += drained.length;

    // Remove from disk
    if (stored && drainedIds.length > 0 && dag && typeof dag.deleteMempoolTxs === "function") {
      try { dag.deleteMempoolTxs(drainedIds); } catch (err) {
        log.warn(`Mempool disk cleanup failed: ${err.message}`);
      }
    }

    if (drained.length > 0) {
      log.debug(`Mempool drained ${drained.length} txs (${_pending.size} remaining)`);
    }

    return drained;
  }

  /**
   * Remove specific tx_ids from the mempool (memory + disk).
   * Used when txs are committed via a certificate from another node.
   * @param {Array<string>} txIds
   * @param {(id: string, held: Object) => boolean} [goes]  A waiting tx it says no to stays
   * @returns {number}  Count of removed txs
   */
  function remove(txIds, goes = null) {
    let removed = 0;
    const toDelete = [];
    for (const id of txIds) {
      if (goes && _pending.has(id) && !goes(id, _pending.get(id).tx)) continue;
      if (_pending.delete(id)) {
        removed++;
        toDelete.push(id);
      }
    }
    if (toDelete.length > 0 && dag && typeof dag.deleteMempoolTxs === "function") {
      try { dag.deleteMempoolTxs(toDelete); } catch (err) {
        log.warn(`Mempool disk remove failed: ${err.message}`);
      }
    }
    return removed;
  }

  /**
   * Like remove(), but they stay on disk until forget(): a restart has them waiting again.
   * @returns {Array<Object>}  The txs taken out
   */
  function takeOut(txIds, goes = null) {
    const out = [];
    for (const id of txIds) {
      const held = _pending.get(id);
      if (!held || (goes && !goes(id, held.tx))) continue;
      _pending.delete(id);
      out.push(held.tx);
    }
    return out;
  }

  /** Take txs off the disk, except those that wait here (again). */
  function forget(txIds) {
    const ids = txIds.filter((id) => !_pending.has(id));
    if (ids.length > 0 && dag && typeof dag.deleteMempoolTxs === "function") {
      try { dag.deleteMempoolTxs(ids); } catch (err) {
        log.warn(`Mempool disk remove failed: ${err.message}`);
      }
    }
  }

  /**
   * Check if a tx_id is in the mempool.
   * @param {string} txId
   * @returns {boolean}
   */
  function has(txId) {
    return _pending.has(txId);
  }

  /**
   * Get all pending txs (without removing).
   * Used for mempool gossip — sharing pending txs with peers.
   * @returns {Array<Object>}
   */
  function getAll() {
    _evictStale();
    return Array.from(_pending.values()).map(e => e.tx);
  }

  /**
   * Current mempool size.
   * @returns {number}
   */
  function size() {
    return _pending.size;
  }

  /**
   * Clear all pending txs (memory + disk).
   */
  function clear() {
    const ids = Array.from(_pending.keys());
    _pending.clear();
    if (ids.length > 0 && dag && typeof dag.deleteMempoolTxs === "function") {
      try { dag.deleteMempoolTxs(ids); } catch (err) {
        log.warn(`Mempool disk clear failed: ${err.message}`);
      }
    }
  }

  /**
   * Remove txs that have been in the mempool too long.
   * Cleans both memory and disk.
   */
  /**
   * Mark a tx_id permanently dead (rebuilt away, foreign-signed stale, or
   * revalidation-failed); late copies from gossip/peer batches are rejected.
   * @param {string} txId
   */
  function tombstone(txId) {
    if (typeof txId !== "string" || txId.length === 0) return;
    _tombstones.set(txId, nowMs());
    if (_pending.delete(txId) && dag && typeof dag.deleteMempoolTxs === "function") {
      try { dag.deleteMempoolTxs([txId]); } catch (err) {
        log.warn(`Mempool tombstone disk cleanup failed: ${err.message}`);
      }
    }
  }

  function isTombstoned(txId) {
    return _tombstones.has(txId);
  }

  // A syncing node cannot batch, so the age of what it holds stops counting
  // until it is ready again; otherwise a long snapshot install drops them.
  let _expiryPausedAt = 0;
  function pauseExpiry() {
    if (!_expiryPausedAt) _expiryPausedAt = nowMs();
  }
  function resumeExpiry() {
    if (!_expiryPausedAt) return;
    const now = nowMs();
    for (const entry of _pending.values()) entry.receivedAt += now - Math.max(entry.receivedAt, _expiryPausedAt);
    _expiryPausedAt = 0;
  }

  // Ids of records another part still answers for: one that expires leaves memory, but not the disk.
  let _answeredFor = () => null;
  function keepStored(fn) { _answeredFor = fn; }

  function _evictStale() {
    if (_expiryPausedAt) return;
    const cutoff = nowMs() - (maxTxAgeSec * 1000);
    for (const [txId, at] of _tombstones) {
      if (at < cutoff) _tombstones.delete(txId);
    }
    const evicted = [];  // [{ txId, tx }] — keep the body for tx_rejections
    for (const [txId, entry] of _pending) {
      if (entry.receivedAt < cutoff - (entry.last ? LAST_AGE_MS : 0)) {
        _pending.delete(txId);
        evicted.push({ txId, tx: entry.tx });
      }
    }
    if (evicted.length > 0) {
      _counters.evicted_total += evicted.length;
      log.info(`Mempool evicted ${evicted.length} stale txs (older than ${maxTxAgeSec}s)`);

      // Each TTL eviction is a canonical silent-loss event: the API
      // returned tip_id to a client, the tx aged out before being
      // batched, the client would otherwise GET 404 forever. Record
      // each so the outcome endpoint can answer "what happened".
      const detail = `ttl=${maxTxAgeSec}s`;
      for (const e of evicted) {
        _persistRejection(e.tx, TX_REJECTION_REASON.MEMPOOL_TTL_EXPIRED, detail);
      }

      const kept = _answeredFor();
      const evictedIds = evicted.map(e => e.txId).filter((id) => !(kept && kept.has(id)));
      if (dag && typeof dag.deleteMempoolTxs === "function") {
        try { dag.deleteMempoolTxs(evictedIds); } catch (err) {
          log.warn(`Mempool disk eviction failed: ${err.message}`);
        }
      }
    }
  }

  /**
   * Mempool stats for monitoring.
   * @returns {{ size: number, maxSize: number, oldestAgeSec: number | null }}
   */
  function stats() {
    let oldestAge = null;
    for (const entry of _pending.values()) {
      const age = (nowMs() - entry.receivedAt) / 1000;
      if (oldestAge === null || age > oldestAge) oldestAge = age;
    }
    return {
      size: _pending.size,
      maxSize,
      // null only when mempool is empty. A just-added entry has age ~0;
      // truthy-checking `oldestAge` would round 0 to null and conflate
      // "no entries" with "entries present but fresh".
      oldestAgeSec: oldestAge === null ? null : Math.round(oldestAge),
      // Cumulative counters — never miss transient tx flow that the
      // gauge sees-only-at-scrape-time. rate(received_total[1m]) =
      // submission rate; rate(drained_total[1m]) = commit-into-batch
      // rate; ratio of drained:received over a window ≈ throughput.
      counters: { ..._counters },
    };
  }

  /**
   * Register a callback for when a tx is added.
   * @param {Function} fn  Called with (tx) when a new tx enters the mempool
   */
  function onTxAdded(fn) { _onTxAdded = fn; }

  /**
   * Re-insert an orphaned tx at the FRONT of the drain order — used by
   * narwhal._resetRoundState when our own batch advances uncertified
   * (#64). The tx was originally submitted earlier than every current
   * mempool entry; appending it would put it behind newer arrivals and
   * starve it indefinitely under load. Prepending preserves the
   * "older = drained first" semantics. The receivedAt is preserved
   * from the caller (the original submit time, not "now") so age-based
   * eviction also behaves correctly.
   *
   * Cost: O(n) Map rebuild. Only fires on natural orphan events, which
   * are rare in healthy operation; under load each occurrence
   * represents one tx-bearing round that didn't certify, not a
   * per-tx hot path.
   *
   * @param {Object} tx           A validated transaction (must have tx_id)
   * @param {number} receivedAt   Original submit timestamp (epoch ms)
   * @param {Object} [opts]
   * @param {boolean} [opts.accepted]  It waited here before and left in a batch: it goes back even
   *   when the mempool is full. No more come back than were under way, and add() takes no new ones meanwhile.
   * @returns {{ added: boolean, reason?: string }}
   */
  function addFront(tx, receivedAt, { accepted = false } = {}) {
    if (!tx || !tx.tx_id) {
      _counters.rejected_total++;
      return { added: false, reason: "tx missing tx_id" };
    }
    if (_tombstones.has(tx.tx_id)) {
      _counters.rejected_total++;
      return { added: false, reason: "tombstoned" };
    }
    if (_pending.has(tx.tx_id)) {
      // Already in mempool — common after partial requeue or double-submit.
      // Not an error; just leave the existing entry in place.
      return { added: false, reason: "duplicate" };
    }
    if (_pending.size >= maxSize && !accepted) {
      _counters.rejected_total++;
      _persistRejection(tx, TX_REJECTION_REASON.MEMPOOL_FULL, `cap=${maxSize} (front-load)`);
      log.warn(`Mempool full (${maxSize}), rejecting front-load tx ${tx.tx_id}`);
      return { added: false, reason: "mempool_full" };
    }
    // A record that comes back from a peer's certificate was never measured here.
    const tooLarge = _sizeProblem(tx);
    if (tooLarge) {
      _setAside(tx.tx_id, tx, tooLarge);
      return { added: false, reason: "tx_too_large" };
    }

    // Rebuild the Map with this entry first to preserve insertion-order
    // semantics for `drain()`. JS Maps don't expose a prepend; pivoting
    // through a fresh Map is the standard pattern.
    const restored = new Map();
    restored.set(tx.tx_id, { tx, receivedAt: receivedAt || nowMs(), last: _isLast(tx) });
    for (const [k, v] of _pending) restored.set(k, v);
    _pending.clear();
    for (const [k, v] of restored) _pending.set(k, v);

    _counters.received_total++;

    if (dag && typeof dag.saveMempoolTx === "function") {
      try { dag.saveMempoolTx(tx); } catch (err) {
        log.warn(`Mempool persist failed for ${tx.tx_id}: ${err.message}`);
      }
    }
    if (_onTxAdded) _onTxAdded(tx);
    return { added: true };
  }

  /**
   * Put back a tx of another node, which may be gone: it rides when a batch has room after
   * this node's own, and only so many of them are kept, of so many bytes.
   * @param {Object} tx
   * @returns {{ added: boolean, reason?: string }}
   */
  function addLast(tx) {
    if (!tx || !tx.tx_id || _pending.has(tx.tx_id)) return { added: false, reason: "duplicate" };
    if (_tombstones.has(tx.tx_id)) return { added: false, reason: "tombstoned" };
    let waiting = 0;
    for (const e of _pending.values()) if (e.last) waiting++;
    const bytes = _txBytes(tx);
    if (bytes > LAST_TX_BYTES_MAX || waiting >= LAST_TXS_MAX || _pending.size >= maxSize) {
      _counters.rejected_total++;
      log.warn(`Not keeping tx ${tx.tx_id} (${tx.tx_type}, ${bytes} bytes) for another node, ${waiting} wait already`);
      return { added: false, reason: "not_kept" };
    }
    _pending.set(tx.tx_id, { tx, receivedAt: nowMs(), last: true });
    if (dag && typeof dag.saveMempoolTx === "function") {
      try { dag.saveMempoolTx(tx); } catch (err) {
        log.warn(`Mempool persist failed for ${tx.tx_id}: ${err.message}`);
      }
    }
    if (_onTxAdded) _onTxAdded(tx);
    return { added: true };
  }

  /**
   * Find (without removing) a pending COMMITTEE_ROTATION tx whose
   * payload targets `rotation_number`. Used by rotation-coordinator's
   * tx repair to serve the assembled tx to peers whose aggregation
   * never reached quorum. Returns null if not found.
   */
  function peekRotationTx(rotation_number) {
    for (const entry of _pending.values()) {
      const tx = entry.tx;
      if (tx?.tx_type !== "COMMITTEE_ROTATION") continue;
      const rn = tx?.data?.rotation_number;
      if (Number(rn) === Number(rotation_number)) return tx;
    }
    return null;
  }

  return { add, addFront, addLast, drain, remove, takeOut, forget, has, getAll, size, clear, stats, onTxAdded, keepStored, peekRotationTx, tombstone, isTombstoned, pauseExpiry, resumeExpiry };
}

module.exports = { createMempool };
